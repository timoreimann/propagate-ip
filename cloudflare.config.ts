import { env, loadEnvFile } from "node:process";
import { bindings, defineConfig } from "cf/config";

const RATE_LIMIT_MAX_REQUESTS = 15;
const RATE_LIMIT_PERIOD_SECONDS = 10;

try {
  loadEnvFile(".env");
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

const customDomains = (env.CUSTOM_DOMAIN ?? "")
  .split(",")
  .map((domain) => domain.trim())
  .filter(Boolean);

const rateLimitNamespace = env.RATE_LIMIT_NAMESPACE?.trim() || "1001";

const baseWorker = {
  name: "propagate-ip",
  compatibilityDate: "2026-12-12",
  entrypoint: "src/index.ts",
  observability: {
    enabled: true,
  },
  env: {
    USERNAME: bindings.secret(),
    PASSWORD: bindings.secret(),
    CF_TARGETS: bindings.secret(),
    VERIFY_CALLER_IP: bindings.text("true"),
    RATE_LIMIT_PERIOD_SECONDS: bindings.text(String(RATE_LIMIT_PERIOD_SECONDS)),
    RATE_LIMITER: bindings.rateLimit({
      namespace: rateLimitNamespace,
      simple: { limit: RATE_LIMIT_MAX_REQUESTS, period: RATE_LIMIT_PERIOD_SECONDS },
    }),
  },
};

export default defineConfig({
  worker:
    customDomains.length > 0
      ? {
          ...baseWorker,
          workersDev: false,
          domains: customDomains,
        }
      : baseWorker,
});
