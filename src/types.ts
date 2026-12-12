export type RuleSection = "include" | "require";

export type AccessPolicyDecision = "allow" | "deny" | "bypass" | "non_identity" | (string & {});

declare const PublicIpv4Brand: unique symbol;
declare const PublicIpv6Brand: unique symbol;
declare const PublicCidrBrand: unique symbol;

/** A validated, globally routable IPv4 address (e.g. `93.184.216.34`). */
export type PublicIpv4 = string & { readonly [PublicIpv4Brand]: true };

/** A validated, globally routable IPv6 address in canonical RFC 5952 form. */
export type PublicIpv6 = string & { readonly [PublicIpv6Brand]: true };

/** A validated, globally routable IPv4 `/32` or IPv6 `/48`–`/128` CIDR block. */
export type PublicCidr = `${string}/${number}` & { readonly [PublicCidrBrand]: true };

export type NonEmptyReadonlyArray<T> = readonly [T, ...Array<T>];
export type PublicCidrList = NonEmptyReadonlyArray<PublicCidr>;

export type FamilyUpdate =
  | { readonly action: "keep" }
  | { readonly action: "clear" }
  | { readonly action: "set"; readonly cidr: PublicCidr };

export interface IpUpdatePlan {
  readonly ipv4: FamilyUpdate;
  readonly ipv6: FamilyUpdate;
  readonly requestedCidrs: PublicCidrList;
}

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | ReadonlyArray<JsonValue> | JsonObject;
export interface JsonObject {
  [key: string]: JsonValue | undefined;
}

/**
 * Runtime Worker environment derived from `cloudflare.config.ts` via `cf workers types`.
 * Fields are optional here so missing secrets are validated gracefully at runtime and in unit tests.
 */
export type AppEnv = Partial<Omit<Cloudflare.Env, "CF_TARGETS" | "VERIFY_CALLER_IP">> & {
  readonly CF_TARGETS?: string | ReadonlyArray<JsonValue>;
  readonly VERIFY_CALLER_IP?: string;
};

export interface AppVariables {
  readonly ipUpdate: IpUpdatePlan;
}

export interface AppBindings {
  Bindings: AppEnv;
  Variables: AppVariables;
}

export interface AccessPolicyTarget {
  readonly name: string;
  readonly accountId: string;
  readonly policyId: string;
  readonly apiToken: string;
  readonly appId?: string;
  readonly ruleSection: RuleSection;
}

export type IpRule = {
  readonly ip: {
    readonly ip: string;
  };
};

export type AccessPolicyRule = IpRule | JsonObject;

export interface AccessPolicy {
  readonly id?: string;
  readonly uid?: string;
  readonly created_at?: string;
  readonly updated_at?: string;
  readonly app_count?: number;
  readonly reusable?: boolean;
  readonly name: string;
  readonly decision: AccessPolicyDecision;
  readonly include: ReadonlyArray<AccessPolicyRule>;
  readonly exclude?: ReadonlyArray<AccessPolicyRule>;
  readonly require?: ReadonlyArray<AccessPolicyRule>;
  readonly session_duration?: string;
  readonly precedence?: number;
  readonly approval_required?: boolean;
  readonly approval_groups?: ReadonlyArray<JsonValue>;
  readonly purpose_justification_required?: boolean;
  readonly purpose_justification_prompt?: string;
  readonly isolation_required?: boolean;
  readonly connection_rules?: JsonObject;
  readonly mfa_config?: JsonObject;
  readonly [key: string]: JsonValue | undefined;
}

interface SyncTargetResultBase {
  readonly name: string;
  readonly accountId: string;
  readonly policyId: string;
  readonly appId?: string;
  readonly ruleSection: RuleSection;
}

export type SyncTargetResult =
  | (SyncTargetResultBase & {
      readonly status: "updated";
      readonly previousCidrs: ReadonlyArray<string>;
      readonly cidrs: ReadonlyArray<string>;
    })
  | (SyncTargetResultBase & {
      readonly status: "unchanged";
      readonly cidrs: ReadonlyArray<string>;
    })
  | (SyncTargetResultBase & {
      readonly status: "error";
      readonly error: string;
    });

export interface SyncResponseBody {
  readonly ok: boolean;
  readonly cidrs: PublicCidrList;
  readonly results: ReadonlyArray<SyncTargetResult>;
}
