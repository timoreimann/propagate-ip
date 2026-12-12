import { describe, expect, it } from "vite-plus/test";
import {
  formatIpv6,
  formatRateLimitKey,
  isAbsentIpParam,
  normalizePublicIpv4,
  normalizePublicIpv6,
  parseIpv6,
  parsePublicIpv6Cidr,
  verifyCallerIp,
} from "./ip.ts";

describe("ip utilities", () => {
  it("recognizes absent or unexpanded template placeholders", () => {
    expect(isAbsentIpParam(null)).toBe(true);
    expect(isAbsentIpParam("")).toBe(true);
    expect(isAbsentIpParam("0.0.0.0")).toBe(true);
    expect(isAbsentIpParam("::")).toBe(true);
    expect(isAbsentIpParam("::/0")).toBe(true);
    expect(isAbsentIpParam("none")).toBe(true);
    expect(isAbsentIpParam("<ip6lanprefix>")).toBe(true);
    expect(isAbsentIpParam("93.184.216.34")).toBe(false);
  });

  it("accepts public IPv4 addresses and rejects private/reserved/malformed ones", () => {
    expect(normalizePublicIpv4("93.184.216.34")).toBe("93.184.216.34");
    expect(normalizePublicIpv4("1.1.1.1")).toBe("1.1.1.1");

    expect(normalizePublicIpv4("10.0.0.1")).toBeNull();
    expect(normalizePublicIpv4("127.0.0.1")).toBeNull();
    expect(normalizePublicIpv4("169.254.1.1")).toBeNull();
    expect(normalizePublicIpv4("172.16.0.1")).toBeNull();
    expect(normalizePublicIpv4("192.168.178.1")).toBeNull();
    expect(normalizePublicIpv4("100.64.0.1")).toBeNull();
    expect(normalizePublicIpv4("192.0.2.1")).toBeNull();
    expect(normalizePublicIpv4("224.0.0.1")).toBeNull();
    expect(normalizePublicIpv4("01.2.3.4")).toBeNull();
    expect(normalizePublicIpv4("999.1.1.1")).toBeNull();
  });

  it("parses, normalizes, and masks public IPv6 CIDRs", () => {
    const cidr56 = parsePublicIpv6Cidr("2606:2800:220:100::/56");
    expect(cidr56?.cidr).toBe("2606:2800:220:100::/56");
    expect(cidr56?.prefixLength).toBe(56);

    // Masks host bits cleanly
    const masked = parsePublicIpv6Cidr("2606:2800:220:100:1234::abcd/64");
    expect(masked?.cidr).toBe("2606:2800:220:100::/64");

    // Bare IPv6 becomes /128
    const single = parsePublicIpv6Cidr("2606:2800:0220:ffff:1234:5678:9abc:def0");
    expect(single?.cidr).toBe("2606:2800:220:ffff:1234:5678:9abc:def0/128");

    // Rejects overly broad prefixes (< /48), non-public, and documentation ranges
    expect(parsePublicIpv6Cidr("2606:2800::/32")).toBeNull();
    expect(parsePublicIpv6Cidr("::/0")).toBeNull();
    expect(parsePublicIpv6Cidr("fe80::/64")).toBeNull();
    expect(parsePublicIpv6Cidr("fc00::/64")).toBeNull();
    expect(parsePublicIpv6Cidr("2001:db8:1234::/48")).toBeNull();
  });

  it("formats IPv6 addresses according to RFC 5952", () => {
    const val = parseIpv6("2606:2800:0000:0000:0000:0000:0000:0001");
    expect(val).not.toBeNull();
    expect(formatIpv6(val!)).toBe("2606:2800::1");
    expect(normalizePublicIpv6("2606:2800:0220:ffff:1234:5678:9abc:def0")).toBe(
      "2606:2800:220:ffff:1234:5678:9abc:def0",
    );
  });

  it("verifies caller IP for IPv4, caller_ipv6, and IPv6 prefix connections", () => {
    const ipv4 = normalizePublicIpv4("93.184.216.34")!;
    const ipv6Cidr = parsePublicIpv6Cidr("2606:2800:220:100::/56")!;
    const callerIpv6 = normalizePublicIpv6("2606:2800:220:ffff:1234:5678:9abc:def0")!;
    const input = {
      ipv4,
      ipv6Cidr,
      callerIpv6,
    };

    // Connecting via IPv4
    expect(verifyCallerIp("93.184.216.34", input)).toEqual({ ok: true });
    expect(verifyCallerIp("93.184.216.99", input).ok).toBe(false);

    // Connecting via separate caller_ipv6 (outside the delegated /56 prefix)
    expect(verifyCallerIp("2606:2800:0220:ffff:1234:5678:9abc:def0", input)).toEqual({ ok: true });

    // Connecting via an address inside the IPv6 /56 prefix
    expect(verifyCallerIp("2606:2800:220:1ab:1:2:3:4", input)).toEqual({ ok: true });

    // Connecting via an unrelated IPv6 address
    expect(verifyCallerIp("2606:2800:9999:1111::1", input).ok).toBe(false);

    // Missing header
    expect(verifyCallerIp(null, input).ok).toBe(false);
  });

  it("normalizes rate-limit keys per IPv4 address and per IPv6 /64 prefix", () => {
    // IPv4 stays keyed per full address
    expect(formatRateLimitKey("93.184.216.34")).toBe("propagate-ip:93.184.216.34");
    expect(formatRateLimitKey(" 93.184.216.34 ")).toBe("propagate-ip:93.184.216.34");

    // Distinct IPv6 addresses in the same /64 collapse to one key regardless of formatting
    expect(formatRateLimitKey("2606:2800:220:ffff:1234:5678:9abc:def0")).toBe(
      "propagate-ip:2606:2800:220:ffff::/64",
    );
    expect(formatRateLimitKey("2606:2800:220:ffff::1")).toBe(
      "propagate-ip:2606:2800:220:ffff::/64",
    );
    expect(formatRateLimitKey("2606:2800:0220:FFFF:0000:0000:0000:abcd")).toBe(
      "propagate-ip:2606:2800:220:ffff::/64",
    );

    // Different /64 gets its own bucket
    expect(formatRateLimitKey("2606:2800:220:fffe::1")).toBe(
      "propagate-ip:2606:2800:220:fffe::/64",
    );

    // IPv4-mapped IPv6 normalizes to canonical IPv4
    expect(formatRateLimitKey("::ffff:93.184.216.34")).toBe("propagate-ip:93.184.216.34");
    expect(formatRateLimitKey("::ffff:5db8:d822")).toBe("propagate-ip:93.184.216.34");

    // Missing, blank, or unparseable headers fall back to a shared bucket
    expect(formatRateLimitKey(null)).toBe("propagate-ip:unknown");
    expect(formatRateLimitKey("")).toBe("propagate-ip:unknown");
    expect(formatRateLimitKey("   ")).toBe("propagate-ip:unknown");
    expect(formatRateLimitKey("not-an-ip")).toBe("propagate-ip:unknown");
  });
});
