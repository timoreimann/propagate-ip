import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vite-plus";

export default defineConfig({
  plugins: [
    cloudflareTest({
      config: true,
      miniflare: {
        bindings: {
          USERNAME: "test-user",
          PASSWORD: "test-password",
          CF_TARGETS: JSON.stringify([
            {
              name: "test-target",
              accountId: "acc-test",
              policyId: "pol-test",
              apiToken: "tok-test",
            },
          ]),
        },
      },
    }),
  ],
  test: {
    include: ["src/**/*.test.ts"],
    exclude: ["src/**/*.e2e.test.ts"],
  },
});
