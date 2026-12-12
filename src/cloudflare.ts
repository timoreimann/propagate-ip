import { isJsonObject } from "./config.ts";
import type {
  AccessPolicy,
  AccessPolicyRule,
  AccessPolicyTarget,
  FamilyUpdate,
  IpRule,
  IpUpdatePlan,
  JsonObject,
  RuleSection,
  SyncTargetResult,
} from "./types.ts";

const CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4";
const CLOUDFLARE_API_TIMEOUT_MS = 10_000;

const READ_ONLY_POLICY_FIELDS = new Set([
  "id",
  "uid",
  "created_at",
  "updated_at",
  "app_count",
  "reusable",
]);

export type UpdatedPolicyPayload =
  | {
      readonly status: "unchanged";
      readonly cidrs: ReadonlyArray<string>;
    }
  | {
      readonly status: "updated";
      readonly previousCidrs: ReadonlyArray<string>;
      readonly cidrs: ReadonlyArray<string>;
      readonly payload: JsonObject;
    }
  | {
      readonly status: "error";
      readonly error: string;
    };

type PolicyApiResponse =
  | { readonly success: true; readonly result: AccessPolicy }
  | { readonly success: false };

function buildTargetMeta(target: AccessPolicyTarget) {
  const base = {
    name: target.name,
    accountId: target.accountId,
    policyId: target.policyId,
    ruleSection: target.ruleSection,
  };
  return target.appId !== undefined ? { ...base, appId: target.appId } : base;
}

export function buildPolicyUrl(target: AccessPolicyTarget): string {
  const accountId = encodeURIComponent(target.accountId);
  const policyId = encodeURIComponent(target.policyId);

  if (target.appId) {
    const appId = encodeURIComponent(target.appId);
    return `${CLOUDFLARE_API_BASE}/accounts/${accountId}/access/apps/${appId}/policies/${policyId}`;
  }

  return `${CLOUDFLARE_API_BASE}/accounts/${accountId}/access/policies/${policyId}`;
}

export function isIpRule(rule: AccessPolicyRule): rule is IpRule {
  if (!isJsonObject(rule)) {
    return false;
  }
  const ipObj = rule.ip;
  return isJsonObject(ipObj) && typeof ipObj.ip === "string";
}

function isIpv6CidrString(cidr: string): boolean {
  return cidr.includes(":");
}

function resolveFamilyRules(
  existingRules: ReadonlyArray<IpRule>,
  update: FamilyUpdate,
): ReadonlyArray<IpRule> {
  switch (update.action) {
    case "keep":
      return existingRules;
    case "clear":
      return [];
    case "set":
      return [{ ip: { ip: update.cidr } }];
  }
}

function sameCidrSet(a: ReadonlyArray<string>, b: ReadonlyArray<string>): boolean {
  const setA = new Set(a.map((v) => v.toLowerCase()));
  const setB = new Set(b.map((v) => v.toLowerCase()));
  if (setA.size !== setB.size) {
    return false;
  }
  for (const item of setA) {
    if (!setB.has(item)) {
      return false;
    }
  }
  return true;
}

export function buildUpdatedPolicyPayload(
  existing: AccessPolicy,
  plan: IpUpdatePlan,
  ruleSection: RuleSection,
): UpdatedPolicyPayload {
  const currentRules = existing[ruleSection] ?? [];
  const existingIpRules = currentRules.filter(isIpRule);
  const existingCidrs = existingIpRules.map((rule) => rule.ip.ip);

  const existingIpv4Rules = existingIpRules.filter((rule) => !isIpv6CidrString(rule.ip.ip));
  const existingIpv6Rules = existingIpRules.filter((rule) => isIpv6CidrString(rule.ip.ip));

  const nextIpRules: Array<IpRule> = [
    ...resolveFamilyRules(existingIpv4Rules, plan.ipv4),
    ...resolveFamilyRules(existingIpv6Rules, plan.ipv6),
  ];
  const nextCidrs = nextIpRules.map((rule) => rule.ip.ip);

  if (ruleSection === "require" && nextCidrs.length > 1) {
    return {
      status: "error",
      error:
        'Cloudflare Access "require" uses AND logic and cannot match multiple IP rules simultaneously; use "include" (e.g. a dedicated Reusable Policy) or send a single address family',
    };
  }

  if (sameCidrSet(existingCidrs, nextCidrs)) {
    return { status: "unchanged", cidrs: nextCidrs };
  }

  const preservedRules = currentRules.filter((rule) => !isIpRule(rule));

  const payload: JsonObject = {};
  for (const [key, value] of Object.entries(existing)) {
    if (!READ_ONLY_POLICY_FIELDS.has(key) && value !== undefined) {
      payload[key] = value;
    }
  }

  payload[ruleSection] = [...preservedRules, ...nextIpRules];

  return {
    status: "updated",
    previousCidrs: existingCidrs,
    cidrs: nextCidrs,
    payload,
  };
}

function formatCloudflareError(status: number, body: unknown): string {
  if (isJsonObject(body) && Array.isArray(body.errors) && body.errors.length > 0) {
    const messages = body.errors
      .map((err) => {
        if (isJsonObject(err) && err.message !== undefined) {
          const code = err.code !== undefined ? `[${String(err.code)}] ` : "";
          return `${code}${String(err.message)}`;
        }
        return String(err);
      })
      .join("; ");
    return `HTTP ${status}: ${messages}`;
  }
  return `HTTP ${status}`;
}

function isAccessPolicy(value: unknown): value is AccessPolicy {
  return (
    isJsonObject(value) &&
    typeof value.name === "string" &&
    typeof value.decision === "string" &&
    Array.isArray(value.include)
  );
}

function parsePolicyApiResponse(body: unknown): PolicyApiResponse {
  if (!isJsonObject(body) || body.success !== true || !isAccessPolicy(body.result)) {
    return { success: false };
  }
  return {
    success: true,
    result: body.result,
  };
}

export async function syncAccessPolicy(
  target: AccessPolicyTarget,
  plan: IpUpdatePlan,
  fetchImpl: typeof fetch = fetch,
): Promise<SyncTargetResult> {
  const url = buildPolicyUrl(target);
  const meta = buildTargetMeta(target);
  const headers = {
    Authorization: `Bearer ${target.apiToken}`,
    "Content-Type": "application/json",
  };

  try {
    const getResponse = await fetchImpl(url, {
      method: "GET",
      headers,
      signal: AbortSignal.timeout(CLOUDFLARE_API_TIMEOUT_MS),
    });
    const rawGetBody: unknown = await getResponse.json().catch(() => null);
    const getBody = parsePolicyApiResponse(rawGetBody);

    if (!getResponse.ok || !getBody.success) {
      return {
        ...meta,
        status: "error",
        error: `Failed to fetch policy: ${formatCloudflareError(getResponse.status, rawGetBody)}`,
      };
    }

    const update = buildUpdatedPolicyPayload(getBody.result, plan, target.ruleSection);

    if (update.status === "error") {
      return {
        ...meta,
        status: "error",
        error: update.error,
      };
    }

    if (update.status === "unchanged") {
      return {
        ...meta,
        status: "unchanged",
        cidrs: update.cidrs,
      };
    }

    const putResponse = await fetchImpl(url, {
      method: "PUT",
      headers,
      body: JSON.stringify(update.payload),
      signal: AbortSignal.timeout(CLOUDFLARE_API_TIMEOUT_MS),
    });
    const rawPutBody: unknown = await putResponse.json().catch(() => null);
    const putBody = parsePolicyApiResponse(rawPutBody);

    if (!putResponse.ok || !putBody.success) {
      return {
        ...meta,
        status: "error",
        error: `Failed to update policy: ${formatCloudflareError(putResponse.status, rawPutBody)}`,
      };
    }

    return {
      ...meta,
      status: "updated",
      previousCidrs: update.previousCidrs,
      cidrs: update.cidrs,
    };
  } catch (error) {
    return {
      ...meta,
      status: "error",
      error: error instanceof Error ? error.message : String(error),
    };
  }
}
