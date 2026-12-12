import type { AccessPolicyTarget, AppEnv, JsonObject, RuleSection } from "./types.ts";

export function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function shouldVerifyCallerIp(env: AppEnv): boolean {
  return env.VERIFY_CALLER_IP?.trim().toLowerCase() !== "false";
}

function readOptionalString(record: JsonObject, key: string, label: string): string | undefined {
  const value = record[key];
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== "string") {
    throw new Error(`Invalid CF_TARGETS entry (${label}): "${key}" must be a string`);
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function readRequiredString(record: JsonObject, key: string, label: string): string {
  const value = readOptionalString(record, key, label);
  if (!value) {
    throw new Error(`Invalid CF_TARGETS entry (${label}): missing required "${key}"`);
  }
  return value;
}

export function parseTargets(env: AppEnv): Array<AccessPolicyTarget> {
  const raw = env.CF_TARGETS;
  if (raw === undefined || raw === null || (typeof raw === "string" && raw.trim() === "")) {
    throw new Error(
      "CF_TARGETS is not configured. Provide a JSON array of target Cloudflare Access policies.",
    );
  }

  let parsed: unknown;
  if (typeof raw === "string") {
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new Error("CF_TARGETS is not valid JSON.");
    }
  } else {
    parsed = raw;
  }

  if (!Array.isArray(parsed) || parsed.length === 0) {
    throw new Error("CF_TARGETS must be a non-empty JSON array.");
  }

  return parsed.map((entry: unknown, index) => {
    const defaultLabel = `target_${index + 1}`;
    if (!isJsonObject(entry)) {
      throw new Error(`Invalid CF_TARGETS entry (${defaultLabel}): expected a JSON object`);
    }

    const name = readOptionalString(entry, "name", defaultLabel) ?? defaultLabel;
    const accountId = readRequiredString(entry, "accountId", name);
    const policyId = readRequiredString(entry, "policyId", name);
    const apiToken = readRequiredString(entry, "apiToken", name);
    const appId = readOptionalString(entry, "appId", name);
    const rawSection = readOptionalString(entry, "ruleSection", name)?.toLowerCase();

    let ruleSection: RuleSection = "include";
    if (rawSection) {
      if (rawSection !== "include" && rawSection !== "require") {
        throw new Error(
          `Invalid CF_TARGETS entry (${name}): "ruleSection" must be "include" or "require"`,
        );
      }
      ruleSection = rawSection;
    }

    const base: AccessPolicyTarget = {
      name,
      accountId,
      policyId,
      apiToken,
      ruleSection,
    };

    return appId !== undefined ? { ...base, appId } : base;
  });
}
