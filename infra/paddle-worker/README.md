# WebBotAuth Paddle license fulfillment Worker

Cloudflare Worker that receives Paddle Billing webhooks and automatically issues and emails the WebBotAuth Commercial License certificate, while keeping a license register in D1.

## Endpoints

- `GET /health` → `{ "ok": true, "service": "webbotauth-license-api" }`
- `POST /paddle/webhook` → verifies `Paddle-Signature` (HMAC-SHA256 over `<ts>:<rawBody>`), processes `transaction.completed`, `adjustment.created` and `adjustment.updated`.

## Flow

1. `transaction.completed`: fetch transaction + customer from Paddle API, verify acceptance data in `custom_data`, require the configured Standard price ID, allocate `WBA-YYYY-NNNN`, generate certificate (HTML + text), save to D1, send email with `.txt` certificate attachment via Resend (BCC `ADMIN_EMAIL`).
2. `adjustment.created` / `adjustment.updated` for `action=refund` and `status=approved`: mark license `revoked`, cancel the Paddle subscription (best effort), send revocation email.
3. Manual review: missing acceptance data, non-standard price or missing customer email marks the event `needs_review` and emails `ADMIN_EMAIL`; the operator can issue the certificate manually.
4. Idempotency: `webhook_events.event_id` prevents duplicate processing; `licenses.paddle_transaction_id` prevents duplicate certificates. Failed email after DB insert is retried by Paddle webhook retry.

## Files

- `src/index.js` — Worker code.
- `migrations/0001_init.sql` — D1 schema (run once).
- `wrangler.toml` — Worker config (D1 binding, custom domain `api.codeblinders.dev`, vars).
- `test/worker.test.mjs` — unit tests (`node --test`).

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

Sandbox test: temporarily set `PADDLE_API_KEY`/`PADDLE_WEBHOOK_SECRET` to sandbox values and override `PADDLE_API_BASE`, `STANDARD_PRICE_ID` for the sandbox:
the cleanest way is a separate `[env.sandbox]` section in `wrangler.toml` (same D1 or a separate sandbox D1) or a temporary deploy with `--var PADDLE_API_BASE:https://sandbox-api.paddle.com --var STANDARD_PRICE_ID:pri_...`.

## Paddle notification destination

- URL: `https://api.codeblinders.dev/paddle/webhook`
- Events: `transaction.completed`, `adjustment.created`, `adjustment.updated`
- Copy the destination secret into `PADDLE_WEBHOOK_SECRET` (`wrangler secret put`).

## Resend

- Verify domain `codeblinders.dev` in Resend (DKIM + SPF records in Cloudflare DNS; merge with existing Cloudflare Email Routing SPF rather than creating a second SPF record).
- Set `RESEND_API_KEY` secret in the Worker.
- `MAIL_FROM` default: `WebBotAuth <sales@codeblinders.dev>`.
- Update `site/privacy.html` recipients section to mention the email delivery provider (Resend) before enabling live sending.

## Secrets and safety

Never commit `PADDLE_API_KEY`, `PADDLE_WEBHOOK_SECRET`, or `RESEND_API_KEY`. Use `wrangler secret put` only. The Worker uses a raw request body for signature verification and constant-time signature comparison; signatures older than 5 minutes are rejected.
