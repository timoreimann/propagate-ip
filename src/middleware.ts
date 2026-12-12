import { basicAuth } from "hono/basic-auth";
import { createMiddleware } from "hono/factory";
import { verifyCredentials } from "./auth.ts";
import { isJsonObject, shouldVerifyCallerIp } from "./config.ts";
import {
  formatRateLimitKey,
  getPresentIpParam,
  ipv4ToCidr,
  normalizePublicIpv4,
  normalizePublicIpv6,
  parsePublicIpv6Cidr,
  verifyCallerIp,
} from "./ip.ts";
import type { CallerIpVerificationInput, ParsedIpv6Cidr } from "./ip.ts";
import { logEvent } from "./logger.ts";
import type {
  AppBindings,
  FamilyUpdate,
  PublicCidr,
  PublicCidrList,
  PublicIpv4,
  PublicIpv6,
} from "./types.ts";

interface ExtractedIpSuccess {
  readonly ok: true;
  readonly hasIpv4: boolean;
  readonly hasIpv6: boolean;
  rawIpv4?: string;
  rawIpv6?: string;
  rawCallerIpv6?: string;
}

type ExtractedIpParams =
  | ExtractedIpSuccess
  | {
      readonly ok: false;
      readonly error: string;
    };

interface MutableCallerIpVerificationInput {
  ipv4?: PublicIpv4;
  ipv6Cidr?: ParsedIpv6Cidr;
  callerIpv6?: PublicIpv6;
}

export const noStore = createMiddleware<AppBindings>(async (c, next) => {
  await next();
  c.res.headers.set("Cache-Control", "no-store");
});

/**
 * Hono dispatches HEAD requests to matching GET routes by default.
 * Reject HEAD explicitly on /update so probes never trigger policy writes.
 */
export const rejectHead = createMiddleware<AppBindings>(async (c, next) => {
  if (c.req.method === "HEAD") {
    c.header("Allow", "GET, POST, PUT");
    return c.body(null, 405);
  }
  await next();
});

const DEFAULT_RATE_LIMIT_PERIOD_SECONDS = "10";

export const rateLimit = createMiddleware<AppBindings>(async (c, next) => {
  const limiter = c.env.RATE_LIMITER;
  if (limiter) {
    const callerIp = c.req.header("CF-Connecting-IP")?.trim() || null;
    const { success } = await limiter.limit({ key: formatRateLimitKey(callerIp) });
    if (!success) {
      logEvent({ event: "rate_limited", callerIp });
      const retryAfter =
        c.env.RATE_LIMIT_PERIOD_SECONDS?.trim() || DEFAULT_RATE_LIMIT_PERIOD_SECONDS;
      c.header("Retry-After", retryAfter);
      return c.json({ ok: false, error: "Too many requests" }, 429);
    }
  }
  await next();
});

export const authenticateBasic = createMiddleware<AppBindings>(async (c, next) => {
  const expectedUsername = c.env.USERNAME?.trim();
  const expectedPassword = c.env.PASSWORD?.trim();
  if (!expectedUsername || !expectedPassword) {
    const reason = "Server misconfiguration: USERNAME / PASSWORD not set";
    logEvent({ event: "config_error", reason });
    return c.json({ ok: false, error: reason }, 500);
  }

  const middleware = basicAuth({
    realm: "propagate-ip",
    invalidUserMessage: { ok: false, error: "Unauthorized" },
    verifyUser: (username, password) =>
      verifyCredentials(username, password, expectedUsername, expectedPassword),
  });

  try {
    return await middleware(c, next);
  } catch (error) {
    logEvent({
      event: "auth_failed",
      callerIp: c.req.header("CF-Connecting-IP") ?? null,
    });
    throw error;
  }
});

async function extractIpParams(
  request: Request,
  query: (name: string) => string | undefined,
): Promise<ExtractedIpParams> {
  if (request.method === "POST" || request.method === "PUT") {
    const contentType = request.headers.get("Content-Type")?.toLowerCase() ?? "";
    if (contentType.includes("application/json")) {
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return { ok: false, error: "Invalid JSON request body" };
      }
      if (!isJsonObject(body)) {
        return { ok: false, error: "JSON request body must be an object" };
      }

      const hasIpv4 = "ipv4" in body;
      const hasIpv6 = "ipv6" in body;

      for (const key of ["ipv4", "ipv6", "caller_ipv6"] as const) {
        const value = body[key];
        if (value !== undefined && value !== null && typeof value !== "string") {
          return { ok: false, error: `Field "${key}" must be a string or null` };
        }
      }

      const result: ExtractedIpSuccess = { ok: true, hasIpv4, hasIpv6 };
      if (typeof body.ipv4 === "string") {
        result.rawIpv4 = body.ipv4;
      }
      if (typeof body.ipv6 === "string") {
        result.rawIpv6 = body.ipv6;
      }
      if (typeof body.caller_ipv6 === "string") {
        result.rawCallerIpv6 = body.caller_ipv6;
      }
      return result;
    }
  }

  const ipv4 = query("ipv4");
  const ipv6 = query("ipv6");
  const callerIpv6 = query("caller_ipv6");

  const result: ExtractedIpSuccess = {
    ok: true,
    hasIpv4: ipv4 !== undefined,
    hasIpv6: ipv6 !== undefined,
  };
  if (ipv4 !== undefined) {
    result.rawIpv4 = ipv4;
  }
  if (ipv6 !== undefined) {
    result.rawIpv6 = ipv6;
  }
  if (callerIpv6 !== undefined) {
    result.rawCallerIpv6 = callerIpv6;
  }
  return result;
}

function toNonEmptyCidrList(cidrs: ReadonlyArray<PublicCidr>): PublicCidrList | null {
  const [first, ...rest] = cidrs;
  if (first === undefined) {
    return null;
  }
  return [first, ...rest];
}

export const validateIpUpdate = createMiddleware<AppBindings>(async (c, next) => {
  const callerIp = c.req.header("CF-Connecting-IP") ?? null;
  const extracted = await extractIpParams(c.req.raw, (name) => c.req.query(name));
  if (!extracted.ok) {
    logEvent({ event: "validation_failed", reason: extracted.error, callerIp });
    return c.json({ ok: false, error: extracted.error }, 400);
  }

  let normalizedIpv4: PublicIpv4 | undefined;
  let ipv4Update: FamilyUpdate = extracted.hasIpv4 ? { action: "clear" } : { action: "keep" };
  const presentIpv4 = getPresentIpParam(extracted.rawIpv4);
  if (presentIpv4 !== undefined) {
    const parsed = normalizePublicIpv4(presentIpv4);
    if (!parsed) {
      const reason = `Invalid or non-public ipv4: ${presentIpv4}`;
      logEvent({ event: "validation_failed", reason, callerIp });
      return c.json({ ok: false, error: reason }, 400);
    }
    normalizedIpv4 = parsed;
    ipv4Update = { action: "set", cidr: ipv4ToCidr(parsed) };
  }

  let parsedIpv6Cidr: ParsedIpv6Cidr | undefined;
  let ipv6Update: FamilyUpdate = extracted.hasIpv6 ? { action: "clear" } : { action: "keep" };
  const presentIpv6 = getPresentIpParam(extracted.rawIpv6);
  if (presentIpv6 !== undefined) {
    const parsed = parsePublicIpv6Cidr(presentIpv6);
    if (!parsed) {
      const reason = `Invalid, non-public, or too-broad ipv6/prefix: ${presentIpv6}`;
      logEvent({ event: "validation_failed", reason, callerIp });
      return c.json({ ok: false, error: reason }, 400);
    }
    parsedIpv6Cidr = parsed;
    ipv6Update = { action: "set", cidr: parsed.cidr };
  }

  let normalizedCallerIpv6: PublicIpv6 | undefined;
  const presentCallerIpv6 = getPresentIpParam(extracted.rawCallerIpv6);
  if (presentCallerIpv6 !== undefined) {
    const parsed = normalizePublicIpv6(presentCallerIpv6);
    if (!parsed) {
      const reason = `Invalid or non-public caller_ipv6: ${presentCallerIpv6}`;
      logEvent({ event: "validation_failed", reason, callerIp });
      return c.json({ ok: false, error: reason }, 400);
    }
    normalizedCallerIpv6 = parsed;
  }

  const collectedCidrs: Array<PublicCidr> = [];
  if (ipv4Update.action === "set") {
    collectedCidrs.push(ipv4Update.cidr);
  }
  if (ipv6Update.action === "set") {
    collectedCidrs.push(ipv6Update.cidr);
  }

  const requestedCidrs = toNonEmptyCidrList(collectedCidrs);
  if (!requestedCidrs) {
    const reason = "At least one valid public ipv4 or ipv6 prefix must be provided";
    logEvent({ event: "validation_failed", reason, callerIp });
    return c.json({ ok: false, error: reason }, 400);
  }

  if (shouldVerifyCallerIp(c.env)) {
    const verificationInput: MutableCallerIpVerificationInput = {};
    if (normalizedIpv4 !== undefined) {
      verificationInput.ipv4 = normalizedIpv4;
    }
    if (parsedIpv6Cidr !== undefined) {
      verificationInput.ipv6Cidr = parsedIpv6Cidr;
    }
    if (normalizedCallerIpv6 !== undefined) {
      verificationInput.callerIpv6 = normalizedCallerIpv6;
    }

    const input: CallerIpVerificationInput = verificationInput;
    const verification = verifyCallerIp(callerIp, input);
    if (!verification.ok) {
      logEvent({
        event: "caller_ip_rejected",
        reason: verification.reason,
        callerIp,
        cidrs: requestedCidrs,
      });
      return c.json(
        { ok: false, error: `Caller IP verification failed: ${verification.reason}` },
        403,
      );
    }
  }

  c.set("ipUpdate", {
    ipv4: ipv4Update,
    ipv6: ipv6Update,
    requestedCidrs,
  });
  await next();
});
