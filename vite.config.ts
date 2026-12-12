import cloudflareOxlint from "@cloudflare/oxlint-config/vite-plus";
import { cloudflare } from "@cloudflare/vite-plugin";
import { defineConfig } from "vite-plus";

export default defineConfig({
  plugins: [cloudflare()],
  fmt: {
    printWidth: 100,
    tabWidth: 2,
    useTabs: false,
    semi: true,
    singleQuote: false,
    trailingComma: "all",
  },
  lint: {
    ...cloudflareOxlint,
    ignorePatterns: [
      ...cloudflareOxlint.ignorePatterns,
      "dist/**",
      ".cloudflare/**",
      ".wrangler/**",
    ],
    overrides: [
      ...(cloudflareOxlint.overrides ?? []),
      {
        // Structured Workers Observability logs intentionally use console.{info,warn,error}.
        files: ["src/logger.ts"],
        rules: {
          "no-console": "off",
        },
      },
    ],
    options: {
      typeAware: true,
      typeCheck: true,
    },
  },
});
