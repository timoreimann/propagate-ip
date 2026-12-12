import { env as processEnv, loadEnvFile } from "node:process";
import { cloudflare } from "@cloudflare/vite-plugin";
import { bindings } from "cf/config";
import { createServer } from "vite-plus";
import type { ViteDevServer } from "vite-plus";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { buildPolicyUrl, isIpRule } from "./cloudflare.ts";
import { isJsonObject, parseTargets } from "./config.ts";
import { normalizePublicIpv4, normalizePublicIpv6 } from "./ip.ts";
import type { AccessPolicyTarget, JsonObject, SyncResponseBody } from "./types.ts";

const CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4";
const EPHEMERAL_POLICY_PREFIX = "propagate-ip-e2e-";
const STALE_POLICY_AGE_MS = 60 * 60 * 1000;
const INITIAL_DUMMY_CIDR = "198.51.100.1/32";

const READ_ONLY_FIELDS = new Set([
  "id",
  "uid",
  "created_at",
  "updated_at",
  "app_count",
  "reusable",
]);

function loadOptionalEnvFile(path: string): void {
  try {
    loadEnvFile(path);
  } catch (error) {
    if (!(
      typeof error === "object" &&
      error !== null &&
      "code" in error &&
      error.code === "ENOENT"
    )) {
      throw error;
    }
  }
}

loadOptionalEnvFile(".env");
loadOptionalEnvFile(".dev.vars");

interface E2eAccount {
  readonly name: string;
  readonly accountId: string;
  readonly apiToken: string;
}

interface PolicySnapshot {
  readonly target: AccessPolicyTarget;
  readonly payload: JsonObject;
}

function parseE2eAccounts(raw: string): Array<E2eAccount> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("E2E_CF_ACCOUNTS is not valid JSON.");
  }
  if (!Array.isArray(parsed) || parsed.length === 0) {
    throw new Error("E2E_CF_ACCOUNTS must be a non-empty JSON array.");
  }

  return parsed.map((entry: unknown, index) => {
    const label = `account_${index + 1}`;
    if (!isJsonObject(entry)) {
      throw new Error(`Invalid E2E_CF_ACCOUNTS entry (${label}): expected a JSON object`);
    }
    const name = typeof entry.name === "string" && entry.name.trim() ? entry.name.trim() : label;
    const accountId =
      typeof entry.accountId === "string" && entry.accountId.trim()
        ? entry.accountId.trim()
        : undefined;
    const apiToken =
      typeof entry.apiToken === "string" && entry.apiToken.trim()
        ? entry.apiToken.trim()
        : undefined;

    if (!accountId || !apiToken) {
      throw new Error(
        `Invalid E2E_CF_ACCOUNTS entry (${name}): "accountId" and "apiToken" are required`,
      );
    }

    return { name, accountId, apiToken };
  });
}

async function fetchTraceIp(url: string): Promise<string | null> {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
    if (!res.ok) {
      return null;
    }
    const text = await res.text();
    const match = /^ip=(.+)$/m.exec(text);
    return match?.[1]?.trim() ?? null;
  } catch {
    return null;
  }
}

async function fetchPolicyResult(target: AccessPolicyTarget): Promise<JsonObject> {
  const res = await fetch(buildPolicyUrl(target), {
    headers: {
      Authorization: `Bearer ${target.apiToken}`,
      "Content-Type": "application/json",
    },
  });
  const body: unknown = await res.json();
  if (!res.ok || !isJsonObject(body) || body.success !== true || !isJsonObject(body.result)) {
    throw new Error(`Failed to fetch policy for ${target.name} (HTTP ${res.status})`);
  }
  return body.result;
}

async function createEphemeralPolicy(
  account: E2eAccount,
  runId: string,
): Promise<AccessPolicyTarget> {
  const res = await fetch(
    `${CLOUDFLARE_API_BASE}/accounts/${encodeURIComponent(account.accountId)}/access/policies`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${account.apiToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        name: `${EPHEMERAL_POLICY_PREFIX}${runId}`,
        decision: "allow",
        include: [{ ip: { ip: INITIAL_DUMMY_CIDR } }],
      }),
    },
  );
  const body: unknown = await res.json().catch(() => null);
  if (
    !res.ok ||
    !isJsonObject(body) ||
    body.success !== true ||
    !isJsonObject(body.result) ||
    typeof body.result.id !== "string"
  ) {
    throw new Error(
      `Failed to create ephemeral Access policy in account "${account.name}" (HTTP ${res.status})`,
    );
  }

  return {
    name: account.name,
    accountId: account.accountId,
    policyId: body.result.id,
    apiToken: account.apiToken,
    ruleSection: "include",
  };
}

async function deleteEphemeralPolicy(target: AccessPolicyTarget): Promise<void> {
  const res = await fetch(buildPolicyUrl(target), {
    method: "DELETE",
    headers: {
      Authorization: `Bearer ${target.apiToken}`,
      "Content-Type": "application/json",
    },
  });
  const body: unknown = await res.json().catch(() => null);
  if (!res.ok || !isJsonObject(body) || body.success !== true) {
    throw new Error(
      `Failed to delete ephemeral policy ${target.policyId} in "${target.name}" (HTTP ${res.status})`,
    );
  }
}

async function restorePolicySnapshot(snapshot: PolicySnapshot): Promise<void> {
  const res = await fetch(buildPolicyUrl(snapshot.target), {
    method: "PUT",
    headers: {
      Authorization: `Bearer ${snapshot.target.apiToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(snapshot.payload),
  });
  const body: unknown = await res.json().catch(() => null);
  if (!res.ok || !isJsonObject(body) || body.success !== true) {
    throw new Error(
      `Failed to restore policy ${snapshot.target.policyId} in "${snapshot.target.name}" (HTTP ${res.status})`,
    );
  }
}

async function sweepStaleEphemeralPolicies(account: E2eAccount): Promise<void> {
  try {
    const cutoff = Date.now() - STALE_POLICY_AGE_MS;
    const staleIds: Array<string> = [];
    let page = 1;
    let totalPages = 1;

    while (page <= totalPages) {
      const res = await fetch(
        `${CLOUDFLARE_API_BASE}/accounts/${encodeURIComponent(account.accountId)}/access/policies?page=${page}&per_page=100`,
        {
          headers: {
            Authorization: `Bearer ${account.apiToken}`,
            "Content-Type": "application/json",
          },
        },
      );
      const body: unknown = await res.json().catch(() => null);
      if (!res.ok || !isJsonObject(body) || body.success !== true || !Array.isArray(body.result)) {
        break;
      }

      if (isJsonObject(body.result_info) && typeof body.result_info.total_pages === "number") {
        totalPages = body.result_info.total_pages;
      }

      for (const item of body.result) {
        if (
          isJsonObject(item) &&
          typeof item.id === "string" &&
          typeof item.name === "string" &&
          item.name.startsWith(EPHEMERAL_POLICY_PREFIX) &&
          typeof item.created_at === "string"
        ) {
          const createdMs = Date.parse(item.created_at);
          if (!Number.isNaN(createdMs) && createdMs < cutoff) {
            staleIds.push(item.id);
          }
        }
      }

      page += 1;
    }

    for (const policyId of staleIds) {
      await deleteEphemeralPolicy({
        name: account.name,
        accountId: account.accountId,
        policyId,
        apiToken: account.apiToken,
        ruleSection: "include",
      }).catch(() => {});
    }
  } catch {
    // Best-effort cleanup only
  }
}

function toWritablePolicyPayload(policy: JsonObject): JsonObject {
  const payload: JsonObject = {};
  for (const [key, value] of Object.entries(policy)) {
    if (!READ_ONLY_FIELDS.has(key) && value !== undefined) {
      payload[key] = value;
    }
  }
  return payload;
}

describe("propagate-ip E2E", () => {
  const explicitBaseUrl = processEnv.E2E_BASE_URL?.trim().replace(/\/+$/, "");
  const rawE2eAccounts = processEnv.E2E_CF_ACCOUNTS?.trim();
  const isEphemeralMode = !explicitBaseUrl && Boolean(rawE2eAccounts);

  let devServer: ViteDevServer | undefined;
  let baseUrl = explicitBaseUrl ?? "http://localhost:8787";
  let isLocal = true;
  let verifyCallerIp = true;
  let username = "";
  let password = "";
  let targets: Array<AccessPolicyTarget> = [];
  const ephemeralTargets: Array<AccessPolicyTarget> = [];
  const snapshots: Array<PolicySnapshot> = [];

  let testIpv4: string | undefined;
  let testIpv6: string | undefined;
  let testCallerIpv6: string | undefined;

  beforeAll(async () => {
    if (isEphemeralMode) {
      const accounts = parseE2eAccounts(rawE2eAccounts!);
      const runId = crypto.randomUUID().slice(0, 12);

      await Promise.all(accounts.map((account) => sweepStaleEphemeralPolicies(account)));

      const creationResults = await Promise.allSettled(
        accounts.map((account) => createEphemeralPolicy(account, runId)),
      );
      const creationErrors: Array<string> = [];
      for (const settled of creationResults) {
        if (settled.status === "fulfilled") {
          ephemeralTargets.push(settled.value);
        } else {
          creationErrors.push(
            settled.reason instanceof Error ? settled.reason.message : String(settled.reason),
          );
        }
      }
      if (creationErrors.length > 0) {
        throw new Error(`Failed to create all ephemeral policies: ${creationErrors.join("; ")}`);
      }
      targets = [...ephemeralTargets];

      username = `e2e-${runId}`;
      password = `${crypto.randomUUID()}-${crypto.randomUUID()}`;
      verifyCallerIp = true;
      isLocal = true;

      const targetsJson = JSON.stringify(
        ephemeralTargets.map((t) => ({
          name: t.name,
          accountId: t.accountId,
          policyId: t.policyId,
          apiToken: t.apiToken,
          ruleSection: t.ruleSection,
        })),
      );

      devServer = await createServer({
        configFile: false,
        plugins: [
          cloudflare({
            inspectorPort: false,
            persistState: false,
            types: { generate: false },
            config: (loaded) => ({
              ...loaded,
              worker: {
                ...loaded.worker,
                env: {
                  ...loaded.worker.env,
                  USERNAME: bindings.text(username),
                  PASSWORD: bindings.text(password),
                  CF_TARGETS: bindings.text(targetsJson),
                  VERIFY_CALLER_IP: bindings.text("true"),
                },
              },
            }),
          }),
        ],
        server: { host: "127.0.0.1", port: 0 },
        logLevel: "silent",
      });
      await devServer.listen();

      const localUrl = devServer.resolvedUrls?.local[0];
      if (!localUrl) {
        throw new Error("Failed to determine local dev server URL for E2E test");
      }
      baseUrl = localUrl.replace(/\/+$/, "");

      testIpv4 = "93.184.216.34";
      testIpv6 = "2606:2800:220:100::/56";
      testCallerIpv6 = "2606:2800:220:ffff:1234:5678:9abc:def0";
      return;
    }

    // External / Remote server mode (E2E_BASE_URL or running local `cf dev`)
    const envUsername = processEnv.USERNAME?.trim();
    const envPassword = processEnv.PASSWORD?.trim();
    if (!envUsername || !envPassword) {
      throw new Error(
        "Set E2E_CF_ACCOUNTS (for ephemeral mode) or USERNAME + PASSWORD (for external/remote mode).",
      );
    }

    username = envUsername;
    password = envPassword;

    const parsedUrl = new URL(baseUrl);
    isLocal = parsedUrl.hostname === "localhost" || parsedUrl.hostname === "127.0.0.1";

    // In remote mode, use dedicated E2E_VERIFY_CALLER_IP (default true) so local
    // .dev.vars VERIFY_CALLER_IP="false" never silently skips the 403 mismatch check.
    const rawVerify = isLocal
      ? (processEnv.E2E_VERIFY_CALLER_IP ?? processEnv.VERIFY_CALLER_IP)
      : processEnv.E2E_VERIFY_CALLER_IP;
    verifyCallerIp = rawVerify?.trim().toLowerCase() !== "false";

    if (processEnv.CF_TARGETS?.trim()) {
      targets = parseTargets({ CF_TARGETS: processEnv.CF_TARGETS });
    }

    const envIpv4 = processEnv.E2E_IPV4?.trim();
    if (envIpv4) {
      testIpv4 = envIpv4;
    } else {
      const detectedV4 = await fetchTraceIp("https://1.1.1.1/cdn-cgi/trace");
      const validV4 = detectedV4 ? normalizePublicIpv4(detectedV4) : null;
      if (validV4) {
        testIpv4 = validV4;
      }
    }

    const envIpv6 = processEnv.E2E_IPV6?.trim();
    if (envIpv6) {
      testIpv6 = envIpv6;
    }

    const envCallerIpv6 = processEnv.E2E_CALLER_IPV6?.trim();
    if (envCallerIpv6) {
      testCallerIpv6 = envCallerIpv6;
    } else {
      const detectedV6 = await fetchTraceIp("https://[2606:4700:4700::1111]/cdn-cgi/trace");
      const validV6 = detectedV6 ? normalizePublicIpv6(detectedV6) : null;
      if (validV6) {
        testCallerIpv6 = validV6;
      }
    }

    if (!testIpv4 && !testIpv6) {
      throw new Error("Could not detect public IPv4 and neither E2E_IPV4 nor E2E_IPV6 is set.");
    }

    const keepChanges = processEnv.E2E_KEEP_CHANGES?.trim().toLowerCase() === "true";
    if (!keepChanges && targets.length > 0) {
      for (const target of targets) {
        const policy = await fetchPolicyResult(target);
        snapshots.push({ target, payload: toWritablePolicyPayload(policy) });
      }
    }
  });

  afterAll(async () => {
    const cleanupErrors: Array<string> = [];

    try {
      const deleteResults = await Promise.allSettled(
        ephemeralTargets.map((target) => deleteEphemeralPolicy(target)),
      );
      for (const settled of deleteResults) {
        if (settled.status === "rejected") {
          cleanupErrors.push(
            settled.reason instanceof Error ? settled.reason.message : String(settled.reason),
          );
        }
      }

      const restoreResults = await Promise.allSettled(
        snapshots.map((snapshot) => restorePolicySnapshot(snapshot)),
      );
      for (const settled of restoreResults) {
        if (settled.status === "rejected") {
          cleanupErrors.push(
            settled.reason instanceof Error ? settled.reason.message : String(settled.reason),
          );
        }
      }
    } finally {
      if (devServer) {
        await devServer.close();
      }
    }

    if (cleanupErrors.length > 0) {
      throw new Error(`E2E cleanup/restore failed: ${cleanupErrors.join("; ")}`);
    }
  });

  function buildQueryString(): string {
    const params = new URLSearchParams();
    if (testIpv4) {
      params.set("ipv4", testIpv4);
    }
    if (testIpv6) {
      params.set("ipv6", testIpv6);
    }
    if (testCallerIpv6) {
      params.set("caller_ipv6", testCallerIpv6);
    }
    return params.toString();
  }

  function buildAuthHeaders(callerIpOverride?: string, contentType?: string): Headers {
    const headers = new Headers({
      Authorization: `Basic ${btoa(`${username}:${password}`)}`,
    });
    if (contentType) {
      headers.set("Content-Type", contentType);
    }
    if (isLocal) {
      const callerIp = callerIpOverride ?? testIpv4 ?? testCallerIpv6;
      if (callerIp) {
        headers.set("CF-Connecting-IP", callerIp);
      }
    }
    return headers;
  }

  it("responds to GET /health with no-store", async () => {
    const res = await fetch(`${baseUrl}/health`);
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(await res.json()).toEqual({ ok: true });
  });

  it("rejects missing and invalid credentials with 401 + Basic challenge", async () => {
    const missing = await fetch(`${baseUrl}/update?ipv4=93.184.216.34`);
    expect(missing.status).toBe(401);
    expect(missing.headers.get("WWW-Authenticate")).toBe('Basic realm="propagate-ip"');
    expect(missing.headers.get("Cache-Control")).toBe("no-store");

    const invalid = await fetch(`${baseUrl}/update?ipv4=93.184.216.34`, {
      headers: { Authorization: `Basic ${btoa(`${username}:definitely-wrong-password`)}` },
    });
    expect(invalid.status).toBe(401);
  });

  it("returns 405 with Allow header for unsupported HTTP methods including HEAD", async () => {
    const delRes = await fetch(`${baseUrl}/update`, { method: "DELETE" });
    expect(delRes.status).toBe(405);
    expect(delRes.headers.get("Allow")).toBe("GET, POST, PUT");

    const headRes = await fetch(`${baseUrl}/update?ipv4=93.184.216.34`, {
      method: "HEAD",
      headers: buildAuthHeaders(),
    });
    expect(headRes.status).toBe(405);
    expect(headRes.headers.get("Allow")).toBe("GET, POST, PUT");
  });

  it("rejects private IPv4 addresses with 400", async () => {
    const res = await fetch(`${baseUrl}/update?ipv4=192.168.178.1`, {
      headers: buildAuthHeaders(),
    });
    expect(res.status).toBe(400);
  });

  it("blocks mismatched caller IP with 403 when VERIFY_CALLER_IP is active", async () => {
    if (!verifyCallerIp) {
      return;
    }

    const res = await fetch(`${baseUrl}/update?ipv4=1.1.1.1`, {
      headers: buildAuthHeaders("8.8.8.8"),
    });
    expect(res.status).toBe(403);
  });

  it("propagates IP(s) via GET /update, is idempotent on repeat, and supports PUT JSON", async () => {
    const query = buildQueryString();
    const initialCallerIp = isEphemeralMode ? testCallerIpv6 : undefined;

    const first = await fetch(`${baseUrl}/update?${query}`, {
      headers: buildAuthHeaders(initialCallerIp),
    });
    expect(first.status).toBe(200);
    expect(first.headers.get("Cache-Control")).toBe("no-store");
    const firstBody = await first.json<SyncResponseBody>();
    expect(firstBody.ok).toBe(true);
    expect(firstBody.results.length).toBeGreaterThan(0);

    if (isEphemeralMode) {
      expect(firstBody.results.every((r) => r.status === "updated")).toBe(true);
    } else {
      expect(
        firstBody.results.every((r) => r.status === "updated" || r.status === "unchanged"),
      ).toBe(true);
    }

    // Verify directly against Cloudflare Access API if targets are known locally
    for (const target of targets) {
      const policy = await fetchPolicyResult(target);
      const rawRules = policy[target.ruleSection];
      expect(Array.isArray(rawRules)).toBe(true);
      if (Array.isArray(rawRules)) {
        const policyCidrs = rawRules
          .filter(isJsonObject)
          .filter(isIpRule)
          .map((rule) => rule.ip.ip.toLowerCase());
        for (const expectedCidr of firstBody.cidrs) {
          expect(policyCidrs).toContain(expectedCidr.toLowerCase());
        }
        if (isEphemeralMode) {
          expect(policyCidrs).not.toContain(INITIAL_DUMMY_CIDR);
        }
      }
    }

    // Second identical GET must be a no-op ("unchanged")
    const second = await fetch(`${baseUrl}/update?${query}`, {
      headers: buildAuthHeaders(),
    });
    expect(second.status).toBe(200);
    const secondBody = await second.json<SyncResponseBody>();
    expect(secondBody.ok).toBe(true);
    expect(secondBody.results.every((r) => r.status === "unchanged")).toBe(true);

    // PUT with JSON payload should also succeed and be unchanged
    const jsonPayload: JsonObject = {};
    if (testIpv4) {
      jsonPayload.ipv4 = testIpv4;
    }
    if (testIpv6) {
      jsonPayload.ipv6 = testIpv6;
    }
    if (testCallerIpv6) {
      jsonPayload.caller_ipv6 = testCallerIpv6;
    }

    const putRes = await fetch(`${baseUrl}/update`, {
      method: "PUT",
      headers: buildAuthHeaders(undefined, "application/json"),
      body: JSON.stringify(jsonPayload),
    });
    expect(putRes.status).toBe(200);
    const putBody = await putRes.json<SyncResponseBody>();
    expect(putBody.ok).toBe(true);
    expect(putBody.results.every((r) => r.status === "unchanged")).toBe(true);
  });
});
