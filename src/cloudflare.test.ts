import { describe, expect, it, vi } from "vite-plus/test";
import { buildPolicyUrl, buildUpdatedPolicyPayload, syncAccessPolicy } from "./cloudflare.ts";
import { isPublicCidr } from "./ip.ts";
import type {
  AccessPolicy,
  AccessPolicyTarget,
  FamilyUpdate,
  IpUpdatePlan,
  PublicCidr,
} from "./types.ts";

function cidr(value: string): PublicCidr {
  if (!isPublicCidr(value)) {
    throw new Error(`Test fixture is not a valid public CIDR: ${value}`);
  }
  return value;
}

function makePlan(opts: { ipv4?: FamilyUpdate; ipv6?: FamilyUpdate }): IpUpdatePlan {
  const ipv4: FamilyUpdate = opts.ipv4 ?? { action: "keep" };
  const ipv6: FamilyUpdate = opts.ipv6 ?? { action: "keep" };
  const requested: Array<PublicCidr> = [];
  if (ipv4.action === "set") {
    requested.push(ipv4.cidr);
  }
  if (ipv6.action === "set") {
    requested.push(ipv6.cidr);
  }
  const [first, ...rest] = requested;
  if (first === undefined) {
    throw new Error("makePlan requires at least one 'set' family update");
  }
  return { ipv4, ipv6, requestedCidrs: [first, ...rest] };
}

const reusableTarget: AccessPolicyTarget = {
  name: "account-a",
  accountId: "acc-111",
  policyId: "pol-111",
  apiToken: "tok-111",
  ruleSection: "include",
};

const appScopedTarget: AccessPolicyTarget = {
  name: "account-b",
  accountId: "acc-222",
  policyId: "pol-222",
  appId: "app-222",
  apiToken: "tok-222",
  ruleSection: "require",
};

const samplePolicy: AccessPolicy = {
  id: "pol-111",
  uid: "pol-111",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-11-30T10:47:00Z",
  app_count: 3,
  reusable: true,
  name: "Home IP",
  decision: "bypass",
  session_duration: "24h",
  include: [
    { email: { email: "admin@example.com" } },
    { ip: { ip: "93.184.216.1/32" } },
    { ip: { ip: "2606:2800:220:200::/56" } },
  ],
  exclude: [],
  require: [],
};

describe("cloudflare access policy sync", () => {
  it("builds reusable and app-scoped policy URLs", () => {
    expect(buildPolicyUrl(reusableTarget)).toBe(
      "https://api.cloudflare.com/client/v4/accounts/acc-111/access/policies/pol-111",
    );
    expect(buildPolicyUrl(appScopedTarget)).toBe(
      "https://api.cloudflare.com/client/v4/accounts/acc-222/access/apps/app-222/policies/pol-222",
    );
  });

  it("replaces only IP rules, preserves non-IP rules, and strips read-only fields", () => {
    const update = buildUpdatedPolicyPayload(
      samplePolicy,
      makePlan({
        ipv4: { action: "set", cidr: cidr("93.184.216.34/32") },
        ipv6: { action: "set", cidr: cidr("2606:2800:220:100::/56") },
      }),
      "include",
    );

    expect(update.status).toBe("updated");
    if (update.status !== "updated") {
      throw new Error("Expected policy payload to change");
    }
    const { payload } = update;
    expect(payload).not.toHaveProperty("id");
    expect(payload).not.toHaveProperty("uid");
    expect(payload).not.toHaveProperty("created_at");
    expect(payload).not.toHaveProperty("updated_at");
    expect(payload).not.toHaveProperty("app_count");
    expect(payload).not.toHaveProperty("reusable");
    expect(payload.name).toBe("Home IP");
    expect(payload.decision).toBe("bypass");
    expect(payload.session_duration).toBe("24h");
    expect(payload.include).toEqual([
      { email: { email: "admin@example.com" } },
      { ip: { ip: "93.184.216.34/32" } },
      { ip: { ip: "2606:2800:220:100::/56" } },
    ]);
  });

  it("preserves omitted address family and clears explicitly cleared family", () => {
    const keepIpv6 = buildUpdatedPolicyPayload(
      samplePolicy,
      makePlan({
        ipv4: { action: "set", cidr: cidr("93.184.216.34/32") },
        ipv6: { action: "keep" },
      }),
      "include",
    );
    expect(keepIpv6.status).toBe("updated");
    if (keepIpv6.status === "updated") {
      expect(keepIpv6.cidrs).toEqual(["93.184.216.34/32", "2606:2800:220:200::/56"]);
    }

    const clearIpv6 = buildUpdatedPolicyPayload(
      samplePolicy,
      makePlan({
        ipv4: { action: "set", cidr: cidr("93.184.216.34/32") },
        ipv6: { action: "clear" },
      }),
      "include",
    );
    expect(clearIpv6.status).toBe("updated");
    if (clearIpv6.status === "updated") {
      expect(clearIpv6.cidrs).toEqual(["93.184.216.34/32"]);
    }

    const keepIpv4 = buildUpdatedPolicyPayload(
      samplePolicy,
      makePlan({
        ipv4: { action: "keep" },
        ipv6: { action: "set", cidr: cidr("2606:2800:220:100::/56") },
      }),
      "include",
    );
    expect(keepIpv4.status).toBe("updated");
    if (keepIpv4.status === "updated") {
      expect(keepIpv4.cidrs).toEqual(["93.184.216.1/32", "2606:2800:220:100::/56"]);
    }
  });

  it("rejects multiple resulting CIDRs when ruleSection is require", async () => {
    const dualStack = buildUpdatedPolicyPayload(
      samplePolicy,
      makePlan({
        ipv4: { action: "set", cidr: cidr("93.184.216.34/32") },
        ipv6: { action: "set", cidr: cidr("2606:2800:220:100::/56") },
      }),
      "require",
    );
    expect(dualStack.status).toBe("error");

    const requirePolicyWithIpv6: AccessPolicy = {
      ...samplePolicy,
      include: [],
      require: [{ ip: { ip: "2606:2800:220:200::/56" } }],
    };

    // Single-family IPv4 update while keeping existing IPv6 also yields 2 CIDRs in `require`
    const combinedRequire = buildUpdatedPolicyPayload(
      requirePolicyWithIpv6,
      makePlan({
        ipv4: { action: "set", cidr: cidr("93.184.216.34/32") },
        ipv6: { action: "keep" },
      }),
      "require",
    );
    expect(combinedRequire.status).toBe("error");

    // Single resulting CIDR in `require` is allowed
    const singleRequire = buildUpdatedPolicyPayload(
      requirePolicyWithIpv6,
      makePlan({
        ipv4: { action: "set", cidr: cidr("93.184.216.34/32") },
        ipv6: { action: "clear" },
      }),
      "require",
    );
    expect(singleRequire.status).toBe("updated");

    // Verify syncAccessPolicy does not call PUT when require rejects multi-CIDR
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValueOnce(
      new Response(JSON.stringify({ success: true, result: requirePolicyWithIpv6, errors: [] }), {
        status: 200,
      }),
    );
    const result = await syncAccessPolicy(
      appScopedTarget,
      makePlan({
        ipv4: { action: "set", cidr: cidr("93.184.216.34/32") },
        ipv6: { action: "set", cidr: cidr("2606:2800:220:100::/56") },
      }),
      mockFetch,
    );
    expect(result.status).toBe("error");
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it("detects unchanged CIDRs and skips unnecessary updates", () => {
    const update = buildUpdatedPolicyPayload(
      samplePolicy,
      makePlan({
        ipv4: { action: "set", cidr: cidr("93.184.216.1/32") },
        ipv6: { action: "set", cidr: cidr("2606:2800:220:200::/56") },
      }),
      "include",
    );
    expect(update).toEqual({
      status: "unchanged",
      cidrs: ["93.184.216.1/32", "2606:2800:220:200::/56"],
    });
  });

  it("performs GET then PUT with timeout signals when CIDRs changed", async () => {
    const mockFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ success: true, result: samplePolicy, errors: [] }), {
          status: 200,
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ success: true, result: samplePolicy, errors: [] }), {
          status: 200,
        }),
      );

    const result = await syncAccessPolicy(
      reusableTarget,
      makePlan({
        ipv4: { action: "set", cidr: cidr("93.184.216.34/32") },
        ipv6: { action: "set", cidr: cidr("2606:2800:220:100::/56") },
      }),
      mockFetch,
    );

    expect(result.status).toBe("updated");
    if (result.status === "updated") {
      expect(result.previousCidrs).toEqual(["93.184.216.1/32", "2606:2800:220:200::/56"]);
      expect(result.cidrs).toEqual(["93.184.216.34/32", "2606:2800:220:100::/56"]);
    }
    expect(mockFetch).toHaveBeenCalledTimes(2);
    expect(mockFetch.mock.calls[0]?.[1]?.method).toBe("GET");
    expect(mockFetch.mock.calls[0]?.[1]?.signal).toBeDefined();
    expect(mockFetch.mock.calls[1]?.[1]?.method).toBe("PUT");
    expect(mockFetch.mock.calls[1]?.[1]?.signal).toBeDefined();
  });

  it("skips PUT when policy already contains the same CIDRs", async () => {
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValueOnce(
      new Response(JSON.stringify({ success: true, result: samplePolicy, errors: [] }), {
        status: 200,
      }),
    );

    const result = await syncAccessPolicy(
      reusableTarget,
      makePlan({
        ipv4: { action: "set", cidr: cidr("93.184.216.1/32") },
        ipv6: { action: "set", cidr: cidr("2606:2800:220:200::/56") },
      }),
      mockFetch,
    );

    expect(result.status).toBe("unchanged");
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it("returns structured error on Cloudflare API failure", async () => {
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          success: false,
          result: null,
          errors: [{ code: 10_000, message: "Authentication error" }],
        }),
        { status: 403 },
      ),
    );

    const result = await syncAccessPolicy(
      reusableTarget,
      makePlan({ ipv4: { action: "set", cidr: cidr("93.184.216.34/32") } }),
      mockFetch,
    );
    expect(result.status).toBe("error");
    if (result.status === "error") {
      expect(result.error).toContain("HTTP 403");
      expect(result.error).toContain("Authentication error");
    }
  });
});
