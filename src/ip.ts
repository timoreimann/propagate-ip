import type { PublicCidr, PublicIpv4, PublicIpv6 } from "./types.ts";

const IPV4_MAX = 0xff_ff_ff_ffn;
const IPV6_MAX = (1n << 128n) - 1n;
const MIN_IPV6_PREFIX_LENGTH = 48;
const MAX_IPV6_PREFIX_LENGTH = 128;
const IPV6_RATE_LIMIT_PREFIX_LENGTH = 64;
const IPV4_MAPPED_IPV6_PREFIX = 0xff_ffn;

export interface ParsedIpv6Cidr {
  readonly cidr: PublicCidr;
  readonly network: bigint;
  readonly prefixLength: number;
}

export interface CallerIpVerificationInput {
  readonly ipv4?: PublicIpv4;
  readonly ipv6Cidr?: ParsedIpv6Cidr;
  readonly callerIpv6?: PublicIpv6;
}

export type CallerIpVerificationResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: string };

export function isAbsentIpParam(value: string | null | undefined): boolean {
  if (!value) {
    return true;
  }
  const trimmed = value.trim().toLowerCase();
  return (
    trimmed === "" ||
    trimmed === "none" ||
    trimmed === "0.0.0.0" ||
    trimmed === "::" ||
    trimmed === "::/0" ||
    /^<[^>]+>$/.test(trimmed)
  );
}

export function getPresentIpParam(value: string | null | undefined): string | undefined {
  if (!value || isAbsentIpParam(value)) {
    return undefined;
  }
  return value;
}

export function parseIpv4(input: string): bigint | null {
  const trimmed = input.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 4) {
    return null;
  }

  let result = 0n;
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) {
      return null;
    }
    const octet = Number(part);
    if (octet < 0 || octet > 255) {
      return null;
    }
    result = (result << 8n) | BigInt(octet);
  }

  return result;
}

function formatIpv4(value: bigint): string {
  const a = Number((value >> 24n) & 0xffn);
  const b = Number((value >> 16n) & 0xffn);
  const c = Number((value >> 8n) & 0xffn);
  const d = Number(value & 0xffn);
  return `${a}.${b}.${c}.${d}`;
}

export function isPublicIpv4(value: bigint): boolean {
  if (value < 0n || value > IPV4_MAX) {
    return false;
  }

  const a = Number((value >> 24n) & 0xffn);
  const b = Number((value >> 16n) & 0xffn);
  const c = Number((value >> 8n) & 0xffn);

  // 0.0.0.0/8 (this network)
  if (a === 0) {
    return false;
  }
  // 10.0.0.0/8 (RFC 1918)
  if (a === 10) {
    return false;
  }
  // 100.64.0.0/10 (CGNAT, RFC 6598)
  if (a === 100 && b >= 64 && b <= 127) {
    return false;
  }
  // 127.0.0.0/8 (loopback)
  if (a === 127) {
    return false;
  }
  // 169.254.0.0/16 (link-local)
  if (a === 169 && b === 254) {
    return false;
  }
  // 172.16.0.0/12 (RFC 1918)
  if (a === 172 && b >= 16 && b <= 31) {
    return false;
  }
  // 192.0.0.0/24 (IETF protocol assignments)
  if (a === 192 && b === 0 && c === 0) {
    return false;
  }
  // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 0 && c === 2) {
    return false;
  }
  // 192.168.0.0/16 (RFC 1918)
  if (a === 192 && b === 168) {
    return false;
  }
  // 198.18.0.0/15 (benchmarking)
  if (a === 198 && (b === 18 || b === 19)) {
    return false;
  }
  // 198.51.100.0/24 (TEST-NET-2)
  if (a === 198 && b === 51 && c === 100) {
    return false;
  }
  // 203.0.113.0/24 (TEST-NET-3)
  if (a === 203 && b === 0 && c === 113) {
    return false;
  }
  // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved/broadcast)
  if (a >= 224) {
    return false;
  }

  return true;
}

function isBrandedPublicIpv4(value: string): value is PublicIpv4 {
  const parsed = parseIpv4(value);
  return parsed !== null && isPublicIpv4(parsed);
}

export function normalizePublicIpv4(input: string): PublicIpv4 | null {
  const trimmed = input.trim();
  return isBrandedPublicIpv4(trimmed) ? trimmed : null;
}

export function parseIpv6(input: string): bigint | null {
  const trimmed = input.trim().toLowerCase();
  if (!trimmed || trimmed.includes("%")) {
    return null;
  }

  const doubleColonParts = trimmed.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  const leftRaw = doubleColonParts[0] ?? "";
  const rightRaw = doubleColonParts[1] ?? "";
  const leftParts = leftRaw ? leftRaw.split(":") : [];
  const rightParts = doubleColonParts.length === 2 && rightRaw ? rightRaw.split(":") : [];

  if (doubleColonParts.length === 1) {
    if (leftParts.length !== 8) {
      return null;
    }
  } else if (leftParts.length + rightParts.length >= 8) {
    return null;
  }

  const missingGroups =
    doubleColonParts.length === 2 ? 8 - (leftParts.length + rightParts.length) : 0;
  const groups = [...leftParts, ...Array<string>(missingGroups).fill("0"), ...rightParts];

  if (groups.length !== 8) {
    return null;
  }

  let result = 0n;
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) {
      return null;
    }
    result = (result << 16n) | BigInt(Number.parseInt(group, 16));
  }

  return result;
}

export function formatIpv6(value: bigint): string {
  const groups: Array<number> = [];
  for (let shift = 112n; shift >= 0n; shift -= 16n) {
    groups.push(Number((value >> shift) & 0xff_ffn));
  }

  // RFC 5952: compress the longest run of consecutive zero groups (length >= 2)
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;

  for (let i = 0; i < groups.length; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen++;
      }
      if (curLen > bestLen && curLen >= 2) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }

  if (bestStart === -1) {
    return groups.map((g) => g.toString(16)).join(":");
  }

  const before = groups
    .slice(0, bestStart)
    .map((g) => g.toString(16))
    .join(":");
  const after = groups
    .slice(bestStart + bestLen)
    .map((g) => g.toString(16))
    .join(":");

  return `${before}::${after}`;
}

export function isPublicIpv6(value: bigint): boolean {
  if (value < 0n || value > IPV6_MAX) {
    return false;
  }

  // Only allow Global Unicast addresses (2000::/3)
  if (value >> 125n !== 1n) {
    return false;
  }

  // Reject documentation range 2001:db8::/32
  if (value >> 96n === 0x20_01_0d_b8n) {
    return false;
  }

  return true;
}

function isBrandedPublicIpv6(value: string): value is PublicIpv6 {
  const parsed = parseIpv6(value);
  return parsed !== null && isPublicIpv6(parsed);
}

function createIpv6Mask(prefixLength: number): bigint {
  if (prefixLength === 0) {
    return 0n;
  }
  const hostBits = BigInt(128 - prefixLength);
  return (IPV6_MAX >> hostBits) << hostBits;
}

export function isPublicCidr(value: string): value is PublicCidr {
  const slashIndex = value.indexOf("/");
  if (slashIndex === -1) {
    return false;
  }
  const addressPart = value.slice(0, slashIndex);
  const prefixPart = value.slice(slashIndex + 1);
  if (!/^(0|[1-9]\d{0,2})$/.test(prefixPart)) {
    return false;
  }
  const prefixLength = Number(prefixPart);

  const ipv4 = parseIpv4(addressPart);
  if (ipv4 !== null) {
    return prefixLength === 32 && isPublicIpv4(ipv4);
  }

  const ipv6 = parseIpv6(addressPart);
  if (ipv6 !== null) {
    return (
      prefixLength >= MIN_IPV6_PREFIX_LENGTH &&
      prefixLength <= MAX_IPV6_PREFIX_LENGTH &&
      isPublicIpv6(ipv6)
    );
  }

  return false;
}

export function ipv4ToCidr(ipv4: PublicIpv4): PublicCidr {
  const candidate = `${ipv4}/32`;
  if (!isPublicCidr(candidate)) {
    throw new Error(`Invalid public IPv4 CIDR: ${candidate}`);
  }
  return candidate;
}

export function parsePublicIpv6Cidr(input: string): ParsedIpv6Cidr | null {
  const trimmed = input.trim();
  const slashIndex = trimmed.indexOf("/");

  let addressPart: string;
  let prefixLength: number;

  if (slashIndex === -1) {
    addressPart = trimmed;
    prefixLength = 128;
  } else {
    addressPart = trimmed.slice(0, slashIndex);
    const prefixPart = trimmed.slice(slashIndex + 1);
    if (!/^(0|[1-9]\d{0,2})$/.test(prefixPart)) {
      return null;
    }
    prefixLength = Number(prefixPart);
  }

  if (prefixLength < MIN_IPV6_PREFIX_LENGTH || prefixLength > MAX_IPV6_PREFIX_LENGTH) {
    return null;
  }

  const parsed = parseIpv6(addressPart);
  if (parsed === null || !isPublicIpv6(parsed)) {
    return null;
  }

  const mask = createIpv6Mask(prefixLength);
  const network = parsed & mask;
  const candidate = `${formatIpv6(network)}/${prefixLength}`;

  if (!isPublicCidr(candidate)) {
    return null;
  }

  return {
    cidr: candidate,
    network,
    prefixLength,
  };
}

export function normalizePublicIpv6(input: string): PublicIpv6 | null {
  const parsed = parseIpv6(input);
  if (parsed === null || !isPublicIpv6(parsed)) {
    return null;
  }
  const formatted = formatIpv6(parsed);
  return isBrandedPublicIpv6(formatted) ? formatted : null;
}

export function isIpv6InCidr(ipv6: string, cidr: ParsedIpv6Cidr): boolean {
  const parsed = parseIpv6(ipv6);
  if (parsed === null) {
    return false;
  }
  const mask = createIpv6Mask(cidr.prefixLength);
  return (parsed & mask) === cidr.network;
}

/**
 * Verifies that the request's CF-Connecting-IP matches either:
 * - the reported IPv4 address (when the client connects over IPv4), OR
 * - the reported caller_ipv6 address or IPv6 prefix (when the client connects over IPv6).
 */
export function verifyCallerIp(
  callerIp: string | null,
  input: CallerIpVerificationInput,
): CallerIpVerificationResult {
  if (!callerIp || !callerIp.trim()) {
    return { ok: false, reason: "Missing CF-Connecting-IP header" };
  }

  const trimmedCaller = callerIp.trim();

  const callerV4 = parseIpv4(trimmedCaller);
  if (callerV4 !== null) {
    if (!input.ipv4) {
      return {
        ok: false,
        reason: "Request arrived via IPv4 but no ipv4 parameter was provided",
      };
    }
    const targetV4 = parseIpv4(input.ipv4);
    if (targetV4 !== null && callerV4 === targetV4) {
      return { ok: true };
    }
    return {
      ok: false,
      reason: `Caller IPv4 (${trimmedCaller}) does not match reported ipv4 (${input.ipv4})`,
    };
  }

  const callerV6 = parseIpv6(trimmedCaller);
  if (callerV6 !== null) {
    if (input.callerIpv6) {
      const expectedCallerV6 = parseIpv6(input.callerIpv6);
      if (expectedCallerV6 !== null && callerV6 === expectedCallerV6) {
        return { ok: true };
      }
    }

    if (input.ipv6Cidr && isIpv6InCidr(trimmedCaller, input.ipv6Cidr)) {
      return { ok: true };
    }

    return {
      ok: false,
      reason: `Caller IPv6 (${trimmedCaller}) does not match reported caller_ipv6 or ipv6 prefix`,
    };
  }

  return { ok: false, reason: `Invalid CF-Connecting-IP header: ${trimmedCaller}` };
}

/**
 * Builds a normalized per-caller rate-limit key:
 * - IPv4 (including IPv4-mapped IPv6 `::ffff:0:0/96`): canonical IPv4 address
 * - IPv6: canonical `/64` network prefix so rotating host IDs inside a `/64`
 *   allocation share a single bucket
 * - Missing or unparseable value: `"unknown"` fallback (never bypasses the limiter)
 */
export function formatRateLimitKey(callerIp: string | null): string {
  const trimmed = callerIp?.trim();
  if (!trimmed) {
    return "propagate-ip:unknown";
  }

  const ipv4 = parseIpv4(trimmed);
  if (ipv4 !== null) {
    return `propagate-ip:${formatIpv4(ipv4)}`;
  }

  const lower = trimmed.toLowerCase();
  if (lower.startsWith("::ffff:")) {
    const mappedIpv4 = parseIpv4(lower.slice("::ffff:".length));
    if (mappedIpv4 !== null) {
      return `propagate-ip:${formatIpv4(mappedIpv4)}`;
    }
  }

  const ipv6 = parseIpv6(trimmed);
  if (ipv6 !== null) {
    if (ipv6 >> 32n === IPV4_MAPPED_IPV6_PREFIX) {
      return `propagate-ip:${formatIpv4(ipv6 & IPV4_MAX)}`;
    }
    const network = ipv6 & createIpv6Mask(IPV6_RATE_LIMIT_PREFIX_LENGTH);
    return `propagate-ip:${formatIpv6(network)}/${IPV6_RATE_LIMIT_PREFIX_LENGTH}`;
  }

  return "propagate-ip:unknown";
}
