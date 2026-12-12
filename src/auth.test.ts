import { describe, expect, it } from "vite-plus/test";
import { timingSafeEqualString, verifyCredentials } from "./auth.ts";

describe("auth", () => {
  it("compares strings in constant time across equal and unequal lengths", async () => {
    expect(await timingSafeEqualString("secret123", "secret123")).toBe(true);
    expect(await timingSafeEqualString("secret123", "secret124")).toBe(false);
    expect(await timingSafeEqualString("short", "much-longer-secret")).toBe(false);
  });

  it("verifies valid and invalid credentials including passwords with colons", async () => {
    expect(await verifyCredentials("myuser", "sec:ret:pass", "myuser", "sec:ret:pass")).toBe(true);
    expect(await verifyCredentials("myuser", "wrong", "myuser", "sec:ret:pass")).toBe(false);
    expect(await verifyCredentials("wrong", "sec:ret:pass", "myuser", "sec:ret:pass")).toBe(false);
  });
});
