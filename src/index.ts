import { Hono } from "hono";
import { syncAccessPolicy } from "./cloudflare.ts";
import { parseTargets } from "./config.ts";
import { logEvent } from "./logger.ts";
import {
  authenticateBasic,
  noStore,
  rateLimit,
  rejectHead,
  validateIpUpdate,
} from "./middleware.ts";
import type { AppBindings, SyncResponseBody } from "./types.ts";

function hasGetResponse(err: unknown): err is { getResponse: () => Response } {
  return (
    typeof err === "object" &&
    err !== null &&
    "getResponse" in err &&
    typeof err.getResponse === "function"
  );
}

export function createApp(fetchImpl: typeof fetch = fetch): Hono<AppBindings> {
  const app = new Hono<AppBindings>();

  app.use("*", noStore);

  app.get("/health", (c) => c.json({ ok: true }, 200));
  app.all("/health", (c) => {
    c.header("Allow", "GET");
    return c.json({ ok: false, error: "Method not allowed" }, 405);
  });

  app.on(
    ["GET", "POST", "PUT"],
    "/update",
    rejectHead,
    rateLimit,
    authenticateBasic,
    validateIpUpdate,
    async (c) => {
      let targets;
      try {
        targets = parseTargets(c.env);
      } catch (error) {
        const reason = error instanceof Error ? error.message : String(error);
        logEvent({ event: "config_error", reason });
        return c.json({ ok: false, error: reason }, 500);
      }

      const plan = c.get("ipUpdate");
      const results = await Promise.all(
        targets.map((target) => syncAccessPolicy(target, plan, fetchImpl)),
      );

      const allOk = results.every((r) => r.status !== "error");
      logEvent({
        event: "ip_sync_completed",
        ok: allOk,
        callerIp: c.req.header("CF-Connecting-IP") ?? null,
        cidrs: plan.requestedCidrs,
        results,
      });

      const body: SyncResponseBody = {
        ok: allOk,
        cidrs: plan.requestedCidrs,
        results,
      };

      return c.json(body, allOk ? 200 : 502);
    },
  );

  app.all("/update", (c) => {
    c.header("Allow", "GET, POST, PUT");
    return c.json({ ok: false, error: "Method not allowed" }, 405);
  });

  app.notFound((c) => c.json({ ok: false, error: "Not found" }, 404));

  app.onError((err, c) => {
    if (hasGetResponse(err)) {
      return err.getResponse();
    }
    logEvent({ event: "unhandled_error", error: err.message });
    return c.json({ ok: false, error: "Internal server error" }, 500);
  });

  return app;
}

const app = createApp();

export default app;
