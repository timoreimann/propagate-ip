import { exports } from "cloudflare:workers";
import { describe, expect, it, vi } from "vite-plus/test";
import { createApp } from "./index.ts";
import type { AccessPolicy, AppEnv, SyncResponseBody } from "./types.ts";

const baseEnv: AppEnv = {
  USERNAME: "sync-client",
  PASSWORD: "super-secret-password",
  VERIFY_CALLER_IP: "true",
  CF_TARGETS: JSON.stringify([
    {
      name: "account-a",
      accountId: "acc-1",
      policyId: "pol-1",
      apiToken: "token-acc-1",
    },
    {
      name: "account-b",
      accountId: "acc-2",
      policyId: "pol-2",
      appId: "app-2",
      apiToken: "token-acc-2",
    },
  ]),
};

function makeAuthHeader(user = "sync-client", pass = "super-secret-password"): string {
  return `Basic ${btoa(`${user}:${pass}`)}`;
}

function makePolicyResponse(policy: Partial<AccessPolicy>): Response {
  const full: AccessPolicy = {
    id: "pol-id",
    name: "Home IP",
    decision: "bypass",
    include: [{ ip: { ip: "1.2.3.4/32" } }],
    exclude: [],
    require: [],
    ...policy,
  };
  return new Response(JSON.stringify({ success: true, result: full, errors: [] }), { status: 200 });
}

describe("hono app", () => {
  it("responds to /health with no-store and rejects unknown paths or methods", async () => {
    const app = createApp();

    const health = await app.request("/health", {}, baseEnv);
    expect(health.status).toBe(200);
    expect(health.headers.get("Cache-Control")).toBe("no-store");
    expect(await health.json()).toEqual({ ok: true });

    const notFound = await app.request("/", {}, baseEnv);
    expect(notFound.status).toBe(404);
    expect(notFound.headers.get("Cache-Control")).toBe("no-store");

    const badMethod = await app.request("/update", { method: "DELETE" }, baseEnv);
    expect(badMethod.status).toBe(405);
    expect(badMethod.headers.get("Allow")).toBe("GET, POST, PUT");
  });

  it("rejects HEAD /update with 405 without triggering updates", async () => {
    const mockFetch = vi.fn<typeof fetch>();
    const app = createApp(mockFetch);

    const headRes = await app.request(
      "/update?ipv4=93.184.216.34",
      {
        method: "HEAD",
        headers: {
          Authorization: makeAuthHeader(),
          "CF-Connecting-IP": "93.184.216.34",
        },
      },
      baseEnv,
    );

    expect(headRes.status).toBe(405);
    expect(headRes.headers.get("Allow")).toBe("GET, POST, PUT");
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it("rate-limits /update before Basic Auth using IPv4 or IPv6 /64 keys", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    const mockFetch = vi.fn<typeof fetch>(async () => makePolicyResponse({ id: "pol-1" }));
    const limitMock = vi
      .fn<RateLimit["limit"]>()
      .mockResolvedValueOnce({ success: false })
      .mockResolvedValueOnce({ success: true })
      .mockResolvedValueOnce({ success: true })
      .mockResolvedValueOnce({ success: true })
      .mockResolvedValueOnce({ success: false });
    const app = createApp(mockFetch);
    const rateLimitedEnv: AppEnv = {
      ...baseEnv,
      RATE_LIMIT_PERIOD_SECONDS: "60",
      RATE_LIMITER: { limit: limitMock },
    };

    try {
      // Blocked before Basic Auth even when credentials are missing
      const blocked = await app.request(
        "/update?ipv4=93.184.216.34",
        { headers: { "CF-Connecting-IP": "93.184.216.34" } },
        rateLimitedEnv,
      );
      expect(blocked.status).toBe(429);
      expect(blocked.headers.get("Retry-After")).toBe("60");
      expect(blocked.headers.get("Cache-Control")).toBe("no-store");
      expect(await blocked.json()).toEqual({ ok: false, error: "Too many requests" });
      expect(limitMock).toHaveBeenNthCalledWith(1, { key: "propagate-ip:93.184.216.34" });
      expect(mockFetch).not.toHaveBeenCalled();
      expect(JSON.stringify(warnSpy.mock.calls[0]?.[0])).toContain('"event":"rate_limited"');

      // Allowed IPv4 request proceeds to Basic Auth and sync
      const allowed = await app.request(
        "/update?ipv4=93.184.216.34",
        {
          headers: {
            Authorization: makeAuthHeader(),
            "CF-Connecting-IP": "93.184.216.34",
          },
        },
        rateLimitedEnv,
      );
      expect(allowed.status).toBe(200);
      expect(limitMock).toHaveBeenNthCalledWith(2, { key: "propagate-ip:93.184.216.34" });

      // Rotating IPv6 host addresses inside the same /64 share one rate-limit bucket
      await app.request(
        "/update?ipv6=2606:2800:220:ffff::/64",
        { headers: { "CF-Connecting-IP": "2606:2800:220:ffff::1" } },
        rateLimitedEnv,
      );
      await app.request(
        "/update?ipv6=2606:2800:220:ffff::/64",
        { headers: { "CF-Connecting-IP": "2606:2800:220:ffff:1234:5678:9abc:def0" } },
        rateLimitedEnv,
      );
      expect(limitMock).toHaveBeenNthCalledWith(3, {
        key: "propagate-ip:2606:2800:220:ffff::/64",
      });
      expect(limitMock).toHaveBeenNthCalledWith(4, {
        key: "propagate-ip:2606:2800:220:ffff::/64",
      });

      // Missing CF-Connecting-IP still goes through the limiter under the fallback key
      const missingHeader = await app.request("/update?ipv4=93.184.216.34", {}, rateLimitedEnv);
      expect(missingHeader.status).toBe(429);
      expect(limitMock).toHaveBeenNthCalledWith(5, { key: "propagate-ip:unknown" });
    } finally {
      warnSpy.mockRestore();
    }
  });

  it("returns generic 500 error body while logging unhandled error details", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const app = createApp();
    app.get("/boom", () => {
      throw new Error("sensitive-internal-detail");
    });

    try {
      const res = await app.request("/boom", {}, baseEnv);
      expect(res.status).toBe(500);
      expect(await res.json()).toEqual({ ok: false, error: "Internal server error" });
      expect(errorSpy).toHaveBeenCalledTimes(1);
      expect(JSON.stringify(errorSpy.mock.calls[0]?.[0])).toContain("sensitive-internal-detail");
    } finally {
      errorSpy.mockRestore();
    }
  });

  it("challenges missing or invalid Basic Auth with WWW-Authenticate header", async () => {
    const app = createApp();

    const missing = await app.request("/update?ipv4=93.184.216.34", {}, baseEnv);
    expect(missing.status).toBe(401);
    expect(missing.headers.get("WWW-Authenticate")).toBe('Basic realm="propagate-ip"');
    expect(missing.headers.get("Cache-Control")).toBe("no-store");
    expect(await missing.json()).toEqual({ ok: false, error: "Unauthorized" });

    const wrong = await app.request(
      "/update?ipv4=93.184.216.34",
      { headers: { Authorization: makeAuthHeader("sync-client", "wrong-password") } },
      baseEnv,
    );
    expect(wrong.status).toBe(401);
  });

  it("returns 500 when USERNAME or PASSWORD is not configured", async () => {
    const app = createApp();
    const res = await app.request("/update?ipv4=93.184.216.34", {}, {});
    expect(res.status).toBe(500);
  });

  it("rejects requests when CF-Connecting-IP does not match reported IPs", async () => {
    const app = createApp();
    const res = await app.request(
      "/update?ipv4=93.184.216.34&ipv6=2606:2800:220:100::/56",
      {
        headers: {
          Authorization: makeAuthHeader(),
          "CF-Connecting-IP": "1.1.1.1",
        },
      },
      baseEnv,
    );
    expect(res.status).toBe(403);
  });

  it("updates policies across two different Cloudflare accounts in parallel", async () => {
    const calls: Array<{ url: string; method: string; auth: string | null; body?: unknown }> = [];

    const mockFetch = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === "string" ? input : "href" in input ? input.href : input.url;
      const method = init?.method ?? "GET";
      const headers = new Headers(init?.headers);
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ url, method, auth: headers.get("Authorization"), body });

      if (url.includes("/acc-1/")) {
        return makePolicyResponse({ id: "pol-1", name: "Account 1 Home IP" });
      }
      return makePolicyResponse({ id: "pol-2", name: "Account 2 Home IP" });
    });

    const app = createApp(mockFetch);
    const res = await app.request(
      "/update?ipv4=93.184.216.34&ipv6=2606:2800:220:100::/56&caller_ipv6=2606:2800:220:ffff:1234:5678:9abc:def0",
      {
        headers: {
          Authorization: makeAuthHeader(),
          "CF-Connecting-IP": "2606:2800:220:ffff:1234:5678:9abc:def0",
        },
      },
      baseEnv,
    );

    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const body = await res.json<SyncResponseBody>();
    expect(body.ok).toBe(true);
    expect(body.cidrs).toEqual(["93.184.216.34/32", "2606:2800:220:100::/56"]);
    expect(body.results).toHaveLength(2);
    expect(body.results.every((r) => r.status === "updated")).toBe(true);

    const acc1Put = calls.find((c) => c.url.includes("/acc-1/") && c.method === "PUT");
    expect(acc1Put?.url).toBe(
      "https://api.cloudflare.com/client/v4/accounts/acc-1/access/policies/pol-1",
    );
    expect(acc1Put?.auth).toBe("Bearer token-acc-1");

    const acc2Put = calls.find((c) => c.url.includes("/acc-2/") && c.method === "PUT");
    expect(acc2Put?.url).toBe(
      "https://api.cloudflare.com/client/v4/accounts/acc-2/access/apps/app-2/policies/pol-2",
    );
    expect(acc2Put?.auth).toBe("Bearer token-acc-2");

    const firstResult = body.results[0];
    expect(firstResult?.status).toBe("updated");
    if (firstResult?.status === "updated") {
      expect(firstResult.previousCidrs).toEqual(["1.2.3.4/32"]);
    }
  });

  it("emits structured sync logs without leaking credentials or API tokens", async () => {
    const infoSpy = vi.spyOn(console, "info").mockImplementation(() => {});
    const mockFetch = vi.fn<typeof fetch>(async () => makePolicyResponse({ id: "pol-1" }));
    const app = createApp(mockFetch);

    try {
      const res = await app.request(
        "/update?ipv4=93.184.216.34",
        {
          headers: {
            Authorization: makeAuthHeader(),
            "CF-Connecting-IP": "93.184.216.34",
          },
        },
        baseEnv,
      );
      expect(res.status).toBe(200);
      expect(infoSpy).toHaveBeenCalledTimes(1);

      const logged = JSON.stringify(infoSpy.mock.calls[0]?.[0]);
      expect(logged).toContain('"event":"ip_sync_completed"');
      expect(logged).toContain(
        '"message":"IP sync (ok): 93.184.216.34/32 [account-a=updated, account-b=updated]"',
      );
      expect(logged).toContain('"previousCidrs":["1.2.3.4/32"]');
      expect(logged).toContain('"cidrs":["93.184.216.34/32"]');
      expect(logged).not.toContain("super-secret-password");
      expect(logged).not.toContain("token-acc-1");
      expect(logged).not.toContain("token-acc-2");
    } finally {
      infoSpy.mockRestore();
    }
  });

  it("returns 502 if one account fails while reporting the other account's success", async () => {
    const mockFetch = vi.fn<typeof fetch>(async (input) => {
      const url = typeof input === "string" ? input : "href" in input ? input.href : input.url;
      if (url.includes("/acc-1/")) {
        return makePolicyResponse({ id: "pol-1" });
      }
      return new Response(
        JSON.stringify({
          success: false,
          result: null,
          errors: [{ code: 10_000, message: "Invalid token" }],
        }),
        { status: 401 },
      );
    });

    const app = createApp(mockFetch);
    const res = await app.request(
      "/update?ipv4=93.184.216.34",
      {
        headers: {
          Authorization: makeAuthHeader(),
          "CF-Connecting-IP": "93.184.216.34",
        },
      },
      baseEnv,
    );

    expect(res.status).toBe(502);
    const body = await res.json<SyncResponseBody>();
    expect(body.ok).toBe(false);
    expect(body.results[0]?.status).toBe("updated");
    const second = body.results[1];
    expect(second?.status).toBe("error");
    if (second?.status === "error") {
      expect(second.error).toContain("Invalid token");
    }
  });

  it("ignores absent 0.0.0.0 placeholder when valid IPv6 prefix is provided and clears existing IPv4", async () => {
    const mockFetch = vi.fn<typeof fetch>(async () =>
      makePolicyResponse({
        id: "pol-1",
        include: [{ ip: { ip: "1.2.3.4/32" } }, { ip: { ip: "2606:2800:220:200::/56" } }],
      }),
    );
    const app = createApp(mockFetch);

    const res = await app.request(
      "/update?ipv4=0.0.0.0&ipv6=2606:2800:220:100::/64",
      { headers: { Authorization: makeAuthHeader() } },
      { ...baseEnv, VERIFY_CALLER_IP: "false" },
    );

    expect(res.status).toBe(200);
    const body = await res.json<SyncResponseBody>();
    expect(body.cidrs).toEqual(["2606:2800:220:100::/64"]);
    const first = body.results[0];
    expect(first?.status).toBe("updated");
    if (first?.status === "updated") {
      expect(first.cidrs).toEqual(["2606:2800:220:100::/64"]);
    }
  });

  it("preserves omitted address family in query and JSON updates, and clears on JSON null", async () => {
    const mockFetch = vi.fn<typeof fetch>(async () =>
      makePolicyResponse({
        id: "pol-1",
        include: [{ ip: { ip: "1.2.3.4/32" } }, { ip: { ip: "2606:2800:220:200::/56" } }],
      }),
    );
    const app = createApp(mockFetch);

    // Query omits ipv6 -> existing IPv6 CIDR is preserved
    const queryRes = await app.request(
      "/update?ipv4=93.184.216.34",
      {
        headers: {
          Authorization: makeAuthHeader(),
          "CF-Connecting-IP": "93.184.216.34",
        },
      },
      baseEnv,
    );
    expect(queryRes.status).toBe(200);
    const queryBody = await queryRes.json<SyncResponseBody>();
    expect(queryBody.cidrs).toEqual(["93.184.216.34/32"]);
    const queryFirst = queryBody.results[0];
    expect(queryFirst?.status).toBe("updated");
    if (queryFirst?.status === "updated") {
      expect(queryFirst.cidrs).toEqual(["93.184.216.34/32", "2606:2800:220:200::/56"]);
    }

    // JSON omits ipv6 -> preserves IPv6; JSON passes ipv6: null -> clears IPv6
    const jsonClearRes = await app.request(
      "/update",
      {
        method: "PUT",
        headers: {
          Authorization: makeAuthHeader(),
          "Content-Type": "application/json",
          "CF-Connecting-IP": "93.184.216.34",
        },
        body: JSON.stringify({ ipv4: "93.184.216.34", ipv6: null }),
      },
      baseEnv,
    );
    expect(jsonClearRes.status).toBe(200);
    const jsonClearBody = await jsonClearRes.json<SyncResponseBody>();
    const jsonFirst = jsonClearBody.results[0];
    expect(jsonFirst?.status).toBe("updated");
    if (jsonFirst?.status === "updated") {
      expect(jsonFirst.cidrs).toEqual(["93.184.216.34/32"]);
    }

    // Non-string JSON IP field is rejected with 400
    const badJsonField = await app.request(
      "/update",
      {
        method: "PUT",
        headers: {
          Authorization: makeAuthHeader(),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ ipv4: 12_345 }),
      },
      { ...baseEnv, VERIFY_CALLER_IP: "false" },
    );
    expect(badJsonField.status).toBe(400);
  });

  it("supports POST and PUT /update with a JSON payload", async () => {
    const mockFetch = vi.fn<typeof fetch>(async () => makePolicyResponse({ id: "pol-1" }));
    const app = createApp(mockFetch);

    for (const method of ["POST", "PUT"] as const) {
      const res = await app.request(
        "/update",
        {
          method,
          headers: {
            Authorization: makeAuthHeader(),
            "Content-Type": "application/json",
            "CF-Connecting-IP": "2606:2800:220:ffff:1234:5678:9abc:def0",
          },
          body: JSON.stringify({
            ipv4: "93.184.216.34",
            ipv6: "2606:2800:220:100::/56",
            caller_ipv6: "2606:2800:220:ffff:1234:5678:9abc:def0",
          }),
        },
        baseEnv,
      );

      expect(res.status).toBe(200);
      const body = await res.json<SyncResponseBody>();
      expect(body.ok).toBe(true);
      expect(body.cidrs).toEqual(["93.184.216.34/32", "2606:2800:220:100::/56"]);
    }
  });

  it("rejects private IPv4 or missing IPs with 400", async () => {
    const app = createApp();

    const privateRes = await app.request(
      "/update?ipv4=192.168.178.1",
      { headers: { Authorization: makeAuthHeader() } },
      { ...baseEnv, VERIFY_CALLER_IP: "false" },
    );
    expect(privateRes.status).toBe(400);

    const emptyRes = await app.request(
      "/update?ipv4=0.0.0.0&ipv6=::/0",
      { headers: { Authorization: makeAuthHeader() } },
      { ...baseEnv, VERIFY_CALLER_IP: "false" },
    );
    expect(emptyRes.status).toBe(400);
  });

  it("serves requests through the live workerd entrypoint", async () => {
    expect(exports.default).toBeDefined();

    const health = await exports.default!.fetch("https://worker.example/health");
    expect(health.status).toBe(200);
    expect(await health.json()).toEqual({ ok: true });

    const unauth = await exports.default!.fetch(
      "https://worker.example/update?ipv4=93.184.216.34",
      {
        headers: { "CF-Connecting-IP": "93.184.216.34" },
      },
    );
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get("WWW-Authenticate")).toBe('Basic realm="propagate-ip"');
  });
});
