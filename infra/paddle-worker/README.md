# WebBotAuth Paddle license fulfillment Worker

Cloudflare Worker that receives Paddle Billing webhooks, issues and renews the WebBotAuth Commercial License certificate, and keeps the license register in D1.

This Worker only handles paid **Commercial License** orders (Commercial Standard and, via `ALLOWED_PRICE_IDS`, grandfathered/Enterprise price IDs). Under the 1.2.0 licensing model a Commercial License is required for organizations (with Affiliates) at or above USD 1,000,000 Annual Gross Revenue and optional for smaller organizations; the free Small Business License is self-certified and has no certificate, License ID, order or Worker flow, and the Worker performs no revenue verification, telemetry or license enforcement. `TERMS_VERSION` and `LICENSE_VERSION` in `wrangler.toml` must match `site/assets/config.js` (currently `2027-01-01`); existing D1 rows keep the versions recorded at purchase.

## Endpoints

- `GET /health` — deep health check: verifies D1 (`SELECT 1` + aggregate counts) and returns `{ ok, status: "ok"|"degraded"|"error", service, time, checks: { d1: { ok, latency_ms } }, backlog: { failed, needs_review, processing_stale, alerts_unsent } }` with `Cache-Control: no-store`. HTTP 503 only when D1 is unavailable (`code: "d1_unavailable"`); unresolved backlog returns HTTP 200 with `status: "degraded"` and `ok: false`. Responses never include IDs, emails, error text or secrets. While failed/needs_review events or unsent alerts exist, `/health` creates at most one digest alert per UTC day / new backlog set and retries pending/failed outbox alerts at most once every 5 minutes.
- `POST /paddle/webhook` — verifies `Paddle-Signature` (HMAC-SHA256 over `<ts>:<rawBody>`, 300 s tolerance), claims the event idempotently in `webhook_events`, and processes the Paddle Billing lifecycle events below.

## Flow

1. `transaction.completed`, first purchase (no licence matches `subscription_id`):
   - fetch transaction + customer from the Paddle API, verify `status=completed`, allowlisted price (`STANDARD_PRICE_ID` and optional comma/space-separated `ALLOWED_PRICE_IDS`), acceptance fields in `custom_data`, and customer email;
   - allocate `WBA-YYYY-NNNN`, render the certificate (HTML + text), insert the licence as `pending` and a `license_transactions` row (`kind=initial`), send the certificate email via Resend (BCC `ADMIN_EMAIL`), then mark the licence `active`.
2. `transaction.completed`, renewal (transaction `subscription_id` matches an existing licence by `paddle_subscription_id`):
   - verify price (stored `price_id` or allowlisted price) and customer match; extend `term_end = max(term_end, billing_period.ends_at - 1 day)` (falls back to subscription `current_billing_period.ends_at`); never creates a second licence or bumps the license counter;
   - keep `licenses.paddle_transaction_id` as the original transaction, regenerate certificate with the same license ID, original `issued_at`/`term_start`, new `term_end` and a latest-renewal line; send one renewal email per `license_transactions` row (`kind=renewal`), keyed by the transaction id so retries do not extend or email twice;
   - renewals on a `revoked` licence and price/customer mismatches become `needs_review` with a critical/warning admin alert.
3. `subscription.updated` / `subscription.canceled` / `subscription.past_due` / `subscription.paused` / `subscription.resumed`:
   - `active`/`resumed` → `active`; `past_due` → `past_due`; `canceled`/`paused` → `canceled` (valid to `term_end`, not revoked); `paused` is distinguished in `status_reason`;
   - `scheduled_change.action=cancel` while active records `scheduled_cancel_at` without changing status; events older than `status_updated_at` are ignored; `revoked` is terminal;
   - past_due sends one warning alert per UTC day (`dunning:<sub_id>:<date>`); cancel/pause sends one warning alert (`subscription_canceled:<sub_id>`); no buyer email is sent for cancel/past_due.
4. `transaction.payment_failed` / `transaction.past_due`: with a subscription linked to a licence → `past_due` (ordered, no term change, no buyer email, daily dunning alert); one-off failures without a subscription are ignored; orphan subscription events become `needs_review`.
5. `adjustment.created` / `adjustment.updated`:
   - approved `refund` or `chargeback`: find the licence via `license_transactions.transaction_id` (so renewal refunds hit the original licence), mark `revoked` with `revoked_reason` (`refund:…` / `chargeback:…`), cancel the Paddle subscription (best effort; failure is logged/redacted and produces a `cancel_failed` alert), send one revocation email, and emit a warning/critical `adjustment:<id>:approved` alert;
   - `chargeback_warning`: alert only; `reversed` / `chargeback_reverse` / `credit_reverse`: critical `needs_review` alert without auto-reinstating; pending/rejected/`credit` adjustments are no-ops.
6. Unknown event types return HTTP 200 and are recorded as `result='ignored_unknown_event'` without alerts. Idempotency: `webhook_events.event_id` claims prevent concurrent duplicates, `failed`/`needs_review` events can be re-claimed (e.g. Paddle dashboard replay), stale `processing` claims older than 10 minutes are reclaimed, and `license_transactions.transaction_id` is the ledger primary key. Transient Paddle/DB/Resend failures return HTTP 500 and mark the event `failed` with a redacted error.
7. Admin alerts are written to the `alerts` outbox first (`dedupe_key` unique), then sent via Resend to `ADMIN_EMAIL`; send failures mark the alert `failed` with a redacted `last_error` and never roll back business state. Logs/responses/alerts never contain secrets, raw `custom_data` or webhook bodies.

## Files

- `src/index.js` — Worker code (`handleWebhook(request, env, deps)`, `handleHealth(env, deps)`, injectable `db`/`paddle`/`mail`/`clock` for tests).
- `migrations/0001_init.sql` — initial D1 schema (already applied remotely; never edit).
- `migrations/0002_lifecycle.sql` — additive lifecycle schema: licence lifecycle columns/indexes, `license_transactions` ledger (backfilled from existing licences), `webhook_events` lifecycle columns, `alerts` outbox. Apply before deploying this Worker.
- `wrangler.toml` — Worker config (D1 binding, custom domain `api.codeblinders.dev`, vars including `TERMS_VERSION` / `LICENSE_VERSION` = `2027-01-01`). Optional non-secret `ALLOWED_PRICE_IDS` can be added to `[vars]` for grandfathered/enterprise price IDs.
- `test/*.test.mjs` + `test/helpers/` — offline tests using Node 22 `node:sqlite` wrapped as a D1 fake, fake Paddle/Resend/clock fixtures.

## Migrations and deploy order

- `migrations/0001_init.sql` has already been applied remotely — never edit it.
- `migrations/0002_lifecycle.sql` is additive and must be applied **exactly once** to D1 **before** deploying the lifecycle Worker (D1 migrations are forward-only). It backfills existing licences into `license_transactions` as `kind='initial'`.
- Recommended order: export/back up D1 (and run the duplicate `paddle_subscription_id` precheck) → apply `0002` → verify tables/columns and that backfilled `license_transactions` count equals `licenses` count → deploy the new Worker → add the lifecycle events to the Paddle notification destination.
- During the gap the previous Worker keeps working against the additive schema. Rolling back code by redeploying the previous Worker is safe; rolling back the schema requires a D1 Time Travel/export restore with explicit owner approval (never `DROP` production tables).

## Setup (Cloudflare + Resend + Paddle)

```powershell
cd infra\paddle-worker
npx wrangler@latest login
npx wrangler@latest d1 create webbotauth-licenses
# copy the printed database_id into wrangler.toml
npx wrangler@latest d1 migrations apply webbotauth-licenses --remote
npx wrangler@latest deploy

# Secrets (never commit them):
npx wrangler@latest secret put PADDLE_API_KEY
npx wrangler@latest secret put PADDLE_WEBHOOK_SECRET
npx wrangler@latest secret put RESEND_API_KEY
```

Local tests need Node 22.13+ (`engines.node`); no `.dev.vars` or real secrets are needed:

```powershell
npm ci
npm test
npm audit --omit=dev --audit-level=high
npm audit --audit-level=high
```

Sandbox test: temporarily set `PADDLE_API_KEY`/`PADDLE_WEBHOOK_SECRET` to sandbox values and override `PADDLE_API_BASE`, `STANDARD_PRICE_ID` for the sandbox: the cleanest way is a separate `[env.sandbox]` section in `wrangler.toml` (same D1 or a separate sandbox D1) or a temporary deploy with `--var PADDLE_API_BASE:https://sandbox-api.paddle.com --var STANDARD_PRICE_ID:pri_...`. Never point tests or sandbox smoke checks at production D1/Resend.

## Paddle notification destination

- URL: `https://api.codeblinders.dev/paddle/webhook`
- Events: `transaction.completed`, `subscription.updated`, `subscription.canceled`, `subscription.past_due`, `subscription.paused`, `subscription.resumed`, `transaction.payment_failed`, `transaction.past_due`, `adjustment.created`, `adjustment.updated`
- Copy the destination secret into `PADDLE_WEBHOOK_SECRET` (`wrangler secret put`).

## Resend

- Verify domain `codeblinders.dev` in Resend (DKIM + SPF records in Cloudflare DNS; merge with existing Cloudflare Email Routing SPF rather than creating a second SPF record).
- Set `RESEND_API_KEY` secret in the Worker.
- `MAIL_FROM` default: `WebBotAuth <sales@codeblinders.dev>`.
- Update `site/privacy.html` recipients section to mention the email delivery provider (Resend) before enabling live sending.

## Secrets and safety

Never commit `PADDLE_API_KEY`, `PADDLE_WEBHOOK_SECRET`, or `RESEND_API_KEY`. Use `wrangler secret put` only. The Worker uses a raw request body for signature verification and constant-time signature comparison; signatures older than 5 minutes are rejected. Do not create `.dev.vars` in the repo; `webhook_events.error`, `alerts.last_error` and logs are redacted and contain no raw `custom_data`.
