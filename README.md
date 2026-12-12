# propagate-ip

A Cloudflare Worker (built with **Hono**) that receives dynamic public IPv4 addresses and IPv6 prefixes over an authenticated HTTP endpoint and propagates them to external targets. Today, it supports **Cloudflare Access Policies** across one or more Cloudflare accounts; conceptually, the worker is structured so additional target types can be added in the future.

## Features

- **Generic HTTP interface**: Accepts `ipv4`, `ipv6`, and optional `caller_ipv6` via `GET`, `POST`, or `PUT /update` (query parameters or JSON body), plus `GET /health`. Works with router Custom DynDNS clients, cron jobs, scripts, or webhooks.
- **Authentication, rate limiting & caller IP check**: Applies approximate per-caller rate limiting via a Cloudflare Workers Rate Limiting binding (`15` req / `10s` per IPv4 address or IPv6 `/64` prefix per Cloudflare location, before auth), HTTP Basic Auth (`401` + `WWW-Authenticate: Basic` challenge, SHA-256 constant-time comparison), and a `CF-Connecting-IP` sanity check enabled by default (`VERIFY_CALLER_IP`).
- **Multi-account Cloudflare Access sync**: Updates any number of Reusable or App-scoped Access Policies (in `include` or `require`) across separate Cloudflare accounts in parallel using a single `CF_TARGETS` JSON secret.
- **Safe Read-Modify-Write & idempotent**: Preserves non-IP rules (including `ip_list` rules) and policy metadata, strips read-only fields, preserves an omitted address family on single-family updates, and skips `PUT` when the CIDR set has not changed.
- **Structured Observability logging**: Emits JSON log events (`ip_sync_completed` with `previousCidrs` → `cidrs`, `rate_limited`, `auth_failed`, `caller_ip_rejected`, `validation_failed`) without ever logging credentials or API tokens.

## Prerequisites (Cloudflare Access Targets)

In **each** Cloudflare account whose Access Policy should be updated:

1. Create an **API Token** (recommended: _Manage Account → Account API Tokens_, or _My Profile → API Tokens_):
   - **Permission**: `Account` → `Access: Apps and Policies` → `Edit`
   - **Account Resources**: Include only that specific account
2. Create or pick an Access Policy — ideally a **dedicated Reusable Policy** (e.g. `Home IP`) — and note its `accountId`, `policyId`, and (only for app-scoped policies) `appId`. `propagate-ip` manages all inline `ip` rules in the configured `ruleSection`; any manually added `ip` rules in that section will be replaced on updates (keep static IPs in a separate policy or an `ip_list` rule).

## Configuration

Worker configuration lives in [`cloudflare.config.ts`](./cloudflare.config.ts).

### Runtime Secrets & Variables

Set these in Cloudflare under **Worker → Settings → Variables and Secrets** (or via `cf workers secrets update`):

| Variable           | Type   | Required | Description                                                                                                                                                                                                   |
| ------------------ | ------ | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `USERNAME`         | Secret | Yes      | HTTP Basic Auth username                                                                                                                                                                                      |
| `PASSWORD`         | Secret | Yes      | HTTP Basic Auth password (use a long random secret)                                                                                                                                                           |
| `CF_TARGETS`       | Secret | Yes      | JSON array of target Cloudflare Access Policies (see below)                                                                                                                                                   |
| `VERIFY_CALLER_IP` | Var    | No       | `"true"` (default) or `"false"` — verifies `CF-Connecting-IP` matches the reported IP for the connection's address family (defense-in-depth; a strong random `PASSWORD` remains the primary security control) |

**`CF_TARGETS` schema:**

```json
[
  {
    "name": "account-a",
    "accountId": "account-1-id",
    "policyId": "policy-1-id",
    "apiToken": "cf-api-token-for-account-1"
  },
  {
    "name": "account-b",
    "accountId": "account-2-id",
    "policyId": "policy-2-id",
    "appId": "optional-app-id",
    "ruleSection": "include",
    "apiToken": "cf-api-token-for-account-2"
  }
]
```

- `accountId`, `policyId`, `apiToken`: required strings.
- `name`: optional label for responses and logs (defaults to `target_1`, `target_2`, …).
- `appId`: optional; omit for Reusable Policies, set for app-scoped policies.
- `ruleSection`: optional; `"include"` (default) or `"require"`. Note that Cloudflare Access evaluates `require` rules with **AND** logic, so `ruleSection: "require"` only supports a single IP rule (single address family). For dual-stack `require` rules, use a Cloudflare Access Group or a dedicated Reusable Policy with `"include"`.

Example CLI upload:

```bash
pnpm exec cf workers secrets update USERNAME --worker propagate-ip --type secret_text --text "..."
pnpm exec cf workers secrets update PASSWORD --worker propagate-ip --type secret_text --text "..."
pnpm exec cf workers secrets update CF_TARGETS --worker propagate-ip --type secret_text --text "$(cat targets.json)"
```

### Build-Time Variables (Optional)

| Variable               | Type   | Description                                                                                                                                                                                                                                                          |
| ---------------------- | ------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CUSTOM_DOMAIN`        | Var    | Bind custom domain(s) (comma-separated) and disable `*.workers.dev` without committing personal domains. Set in CI build vars, in a git-ignored `.env` (see [`.env.example`](./.env.example)), or inline (`CUSTOM_DOMAIN=propagate-ip.example.com pnpm run deploy`). |
| `RATE_LIMIT_NAMESPACE` | Var    | Optional positive integer namespace ID for the `RATE_LIMITER` Workers Rate Limiting binding (defaults to `"1001"`). Override if another Worker in the same account already uses namespace `1001`.                                                                    |
| `E2E_CF_ACCOUNTS`      | Secret | JSON array of `{ name, accountId, apiToken }` for isolated ephemeral E2E runs (`pnpm run test:e2e`).                                                                                                                                                                 |

## API Usage

All responses include `Cache-Control: no-store`.

- **`GET /health`** — Unauthenticated liveness check (`200 { "ok": true }`).
- **`GET` / `POST` / `PUT /update`** — Authenticated IP propagation endpoint. Accepts parameters via query string (`GET`/`POST`/`PUT`) or `application/json` body (`POST`/`PUT`):
  - `ipv4`: Public IPv4 address (stored as `/32`)
  - `ipv6`: Public IPv6 CIDR (`/48`–`/128`) or address (stored as `/128`)
  - `caller_ipv6`: Optional outbound IPv6 address used solely for `VERIFY_CALLER_IP` when the client's outbound IPv6 differs from its delegated `ipv6` prefix

  **Single-family updates:** Omitting `ipv4` or `ipv6` preserves existing rules of the omitted address family (useful for clients that update IPv4 and IPv6 in separate requests, such as OpenWrt `ddns-scripts`). Passing an explicit empty or placeholder value (`ipv4=0.0.0.0`, `ipv6=::/0`, empty string, or JSON `null`) clears that address family. With `VERIFY_CALLER_IP` enabled (default), single-family clients must connect over the same address family they report (e.g. `curl -4` / `curl -6`, or `force_ipversion` in OpenWrt `ddns-scripts`), otherwise an IPv4-only update arriving over IPv6 is rejected with `403`. Note also that if a dual-stack router later drops one family and stops sending that parameter altogether, the previously stored CIDR of the omitted family will remain until explicitly cleared.

  **Security & concurrency notes:**
  - `VERIFY_CALLER_IP` only checks `CF-Connecting-IP` against the connection's address family — and when `caller_ipv6` is supplied, any IPv6 caller matching `caller_ipv6` can still submit arbitrary `ipv4` and `ipv6` values. Treat `VERIFY_CALLER_IP` as a lightweight sanity check against misconfigured clients, not a substitute for a high-entropy `PASSWORD` (e.g. 32+ random bytes).
  - `/update` applies a built-in **Workers Rate Limiting binding** (`RATE_LIMITER`, `15` requests per `10s` per IPv4 address or IPv6 `/64` prefix, returning `429 Too Many Requests` + `Retry-After`) before Basic Auth — this works on both `*.workers.dev` and custom domains. Because Workers Rate Limiting counters are approximate and scoped per Cloudflare location (colo), treat this as throttling rather than a strict global cap and always rely on a high-entropy `PASSWORD`. On a custom domain (`CUSTOM_DOMAIN`), you can optionally also add a **Cloudflare WAF Rate Limiting rule** on `/update` (and a Custom Rule blocking paths outside `/update` and `/health`) to drop abusive traffic at the edge before Worker invocation.
  - Concurrent `/update` requests are last-write-wins against Cloudflare's Access API; this is not an issue for typical single-router setups.

```bash
# Query parameters (GET / POST / PUT)
curl -u "$USERNAME:$PASSWORD" \
  "https://propagate-ip.example.com/update?ipv4=93.184.216.34&ipv6=2606:2800:220:100::/56"

# JSON body (POST / PUT)
curl -X PUT -u "$USERNAME:$PASSWORD" \
  -H "Content-Type: application/json" \
  -d '{"ipv4":"93.184.216.34","ipv6":"2606:2800:220:100::/56"}' \
  "https://propagate-ip.example.com/update"
```

### Example: Router Custom DynDNS (FRITZ!Box)

Under **Internet → Freigaben → DynDNS → Benutzerdefiniert**:

- **Update-URL:**
  ```text
  https://propagate-ip.example.com/update?ipv4=<ipaddr>&ipv6=<ip6lanprefix>&caller_ipv6=<ip6addr>
  ```
- **Domainname:** Required by FRITZ!OS (cannot be left blank); enter e.g. `propagate-ip.example.com`. `propagate-ip` ignores this field. FRITZ!OS performs a DNS lookup on it after updates; because it resolves to Cloudflare instead of your home IP, FRITZ!OS may log a harmless warning and periodically retry (which is a safe no-op thanks to idempotent `unchanged` handling). If you already use **MyFRITZ!** (or another hostname that resolves to your home IP), entering your `<id>.myfritz.net` hostname here makes FRITZ!OS's DNS check pass and avoids periodic retries — do not enable remote HTTPS access to the FRITZ!Box UI solely for this.
- **Benutzername / Kennwort:** Your `USERNAME` and `PASSWORD` secrets (sent automatically via HTTP Basic Auth over HTTPS).

_(Passing `caller_ipv6=<ip6addr>` lets `VERIFY_CALLER_IP` accept updates sent from the router's WAN IPv6 address while still writing the delegated `<ip6lanprefix>` to your Access Policies.)_

## Deployment

### Option A: Cloudflare Workers Builds (recommended)

1. Push the repository to GitHub (or GitLab) and connect it in **Cloudflare Dashboard → Workers & Pages → Create** (or an existing Worker's **Settings → Builds → Connect**):
   - **Production build command:** `pnpm run check && pnpm run build` _(or `pnpm run check && pnpm run test:e2e && pnpm run build` with `E2E_CF_ACCOUNTS` configured)_
   - **Production deploy command:** `pnpm exec cf deploy --prebuilt --force`
   - **Preview build command:** `pnpm run check` _(or `pnpm run check && pnpm run test:e2e`)_
   - **Preview deploy command:** `pnpm exec cf previews deploy`
2. Configure the [Runtime Secrets](#runtime-secrets--variables) (required before the first production deploy) and optional [Build-Time Variables](#build-time-variables-optional).

### Option B: Direct CLI (or external CI)

Configure the [Runtime Secrets](#runtime-secrets--variables), then run:

```bash
pnpm install
pnpm run check
pnpm run deploy
```

## Local Development & E2E Testing

```bash
cp .dev.vars.example .dev.vars
# Fill in local test values in .dev.vars (git-ignored)

pnpm dev
```

### Running the E2E Suite (`pnpm run test:e2e`)

The E2E suite ([`src/index.e2e.test.ts`](./src/index.e2e.test.ts)) is excluded from `pnpm run check` and supports two modes:

1. **Ephemeral Mode (collision-free, recommended for local & CI):**
   Set `E2E_CF_ACCOUNTS` (no `policyId` needed):

   ```bash
   E2E_CF_ACCOUNTS='[{"name":"account-a","accountId":"...","apiToken":"..."}]' \
   pnpm run test:e2e
   ```

   Per run, the suite creates an unattached temporary Reusable Access Policy (`propagate-ip-e2e-<id>`) per account, boots the Worker in-process via Vite+ & `@cloudflare/vite-plugin` on a random local port with random credentials, verifies live updates and idempotency against the Cloudflare Access API, and deletes all temporary policies in `afterAll` (plus best-effort cleanup of stale `propagate-ip-e2e-*` policies older than 1 hour).

2. **Remote / External Mode (smoke-testing a deployed Worker or running `pnpm dev`):**
   ```bash
   E2E_BASE_URL="https://propagate-ip.example.com" \
   E2E_IPV6="2606:2800:220:100::/56" \
   USERNAME="..." PASSWORD="..." \
   pnpm run test:e2e
   ```
   _(`E2E_IPV4` and `E2E_CALLER_IPV6` are auto-detected via Cloudflare's trace endpoint if omitted. Set `E2E_VERIFY_CALLER_IP=false` only if the remote Worker disables `VERIFY_CALLER_IP`. When `CF_TARGETS` is also set locally, policies are verified and restored in `afterAll` unless `E2E_KEEP_CHANGES=true`.)_

## Scripts

Powered by **Vite+ (`vp`)** with **`@cloudflare/oxlint-config/vite-plus`** and **`cf`**:

- `pnpm run check` — regenerate Cloudflare types, run `vp check` (format + type-aware lint + typecheck), and run `workerd` tests
- `pnpm run types` — regenerate `.cloudflare/types/index.d.ts` from `cloudflare.config.ts`
- `pnpm run fmt` / `pnpm run fmt:check` — format / check formatting via `vp fmt`
- `pnpm run lint` / `pnpm run lint:fix` — lint via `vp lint`
- `pnpm run typecheck` — regenerate Cloudflare types and run typecheck via `vp check --no-fmt --no-lint`
- `pnpm run test` / `pnpm run test:watch` — run unit & `workerd` tests via `vp test`
- `pnpm run test:e2e` — run E2E tests (ephemeral mode via `E2E_CF_ACCOUNTS` or external/remote mode via `E2E_BASE_URL`)
- `pnpm run build` — build Worker bundle via `cf build` (Vite+ & `@cloudflare/vite-plugin`)
- `pnpm run deploy` — build and deploy via `cf deploy`

## License

[MIT](./LICENSE)
