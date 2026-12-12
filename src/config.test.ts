import { describe, expect, it } from "vite-plus/test";
import { parseTargets, shouldVerifyCallerIp } from "./config.ts";

describe("config", () => {
  it("parses valid CF_TARGETS JSON string with optional fields and defaults", () => {
    const targets = parseTargets({
      CF_TARGETS: JSON.stringify([
        {
          name: "personal",
          accountId: "acc-1",
          policyId: "pol-1",
          apiToken: "tok-1",
        },
        {
          accountId: "acc-2",
          policyId: "pol-2",
          appId: "app-2",
          ruleSection: "require",
          apiToken: "tok-2",
        },
      ]),
    });

    expect(targets).toEqual([
      {
        name: "personal",
        accountId: "acc-1",
        policyId: "pol-1",
        apiToken: "tok-1",
        ruleSection: "include",
      },
      {
        name: "target_2",
        accountId: "acc-2",
        policyId: "pol-2",
        appId: "app-2",
        apiToken: "tok-2",
        ruleSection: "require",
      },
    ]);
  });

  it("also accepts a pre-parsed array for CF_TARGETS", () => {
    const targets = parseTargets({
      CF_TARGETS: [{ accountId: "acc-1", policyId: "pol-1", apiToken: "tok-1" }],
    });

    expect(targets).toHaveLength(1);
    expect(targets[0]?.name).toBe("target_1");
  });

  it("throws descriptive errors on missing, malformed, or incomplete CF_TARGETS", () => {
    expect(() => parseTargets({})).toThrow("CF_TARGETS is not configured");
    expect(() => parseTargets({ CF_TARGETS: "not-json" })).toThrow("not valid JSON");
    expect(() => parseTargets({ CF_TARGETS: "[]" })).toThrow("non-empty JSON array");
    expect(() => parseTargets({ CF_TARGETS: "{}" })).toThrow("non-empty JSON array");
    expect(() =>
      parseTargets({
        CF_TARGETS: JSON.stringify([{ name: "bad", accountId: "acc-1", policyId: "pol-1" }]),
      }),
    ).toThrow('missing required "apiToken"');
    expect(() =>
      parseTargets({
        CF_TARGETS: JSON.stringify([
          {
            name: "bad",
            accountId: "acc-1",
            policyId: "pol-1",
            apiToken: "tok-1",
            ruleSection: "exclude",
          },
        ]),
      }),
    ).toThrow('"ruleSection" must be "include" or "require"');
  });

  it("enables caller IP verification by default unless set to false", () => {
    expect(shouldVerifyCallerIp({})).toBe(true);
    expect(shouldVerifyCallerIp({ VERIFY_CALLER_IP: "true" })).toBe(true);
    expect(shouldVerifyCallerIp({ VERIFY_CALLER_IP: "false" })).toBe(false);
    expect(shouldVerifyCallerIp({ VERIFY_CALLER_IP: "FALSE" })).toBe(false);
  });
});
