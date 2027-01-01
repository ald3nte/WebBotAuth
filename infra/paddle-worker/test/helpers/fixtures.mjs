import { createHmac } from "node:crypto";

export const TEST_WEBHOOK_SECRET = "pdl_ntfset_test_webhook_secret_value";
export const STANDARD_PRICE_ID = "pri_standard_test";
export const OTHER_PRICE_ID = "pri_other_test";
export const LEGACY_PRICE_ID = "pri_legacy_test";

export const BASE_ENV = {
  PADDLE_WEBHOOK_SECRET: TEST_WEBHOOK_SECRET,
  PADDLE_API_KEY: "pdl_live_apikey_test_secret_value",
  RESEND_API_KEY: "re_test_secret_value",
  STANDARD_PRICE_ID,
  ALLOWED_PRICE_IDS: `${LEGACY_PRICE_ID}, pri_enterprise_test`,
  ADMIN_EMAIL: "sales@codeblinders.dev",
  SUPPORT_EMAIL: "support@codeblinders.dev",
  MAIL_FROM: "WebBotAuth <sales@codeblinders.dev>",
  PUBLIC_SITE_URL: "https://webbotauth.codeblinders.dev",
  TERMS_VERSION: "2027-01-01",
  LICENSE_VERSION: "2027-01-01",
};

export function signBody(body, ts, secret = TEST_WEBHOOK_SECRET) {
  const signature = createHmac("sha256", secret).update(`${ts}:${body}`, "utf8").digest("hex");
  return `ts=${ts};h1=${signature}`;
}

export function makeEvent(eventType, data, options = {}) {
  return {
    event_id: options.eventId || `evt_${eventType.replaceAll(".", "_")}_1`,
    event_type: eventType,
    occurred_at: options.occurredAt || "2026-12-30T12:00:00.000Z",
    data,
  };
}

export function makeTransaction(overrides = {}) {
  const id = overrides.id || "txn_1";
  return {
    id,
    status: "completed",
    customer_id: "ctm_1",
    customer_email: "buyer@example.com",
    subscription_id: "sub_1",
    currency_code: "USD",
    invoice_number: "INV-10001",
    origin: "web",
    items: [{ price: { id: STANDARD_PRICE_ID }, quantity: 1 }],
    details: { totals: { grand_total: "19900", currency_code: "USD" } },
    billing_period: {
      starts_at: "2026-12-30T00:00:00.000Z",
      ends_at: "2027-12-30T00:00:00.000Z",
    },
    custom_data: {
      terms_version: "2027-01-01",
      license_version: "2027-01-01",
      terms_hash: "a".repeat(64),
      license_hash: "b".repeat(64),
      accepted_at: "2026-12-30T11:59:00.000Z",
      checkout_reference: "ref-123",
      purchaser_confirmed: true,
      immediate_performance_consent: true,
      source: "site",
    },
    ...overrides,
  };
}

export function makeCustomer(overrides = {}) {
  return {
    id: "ctm_1",
    email: "buyer@example.com",
    name: "ACME <Sp. z o.o.>",
    ...overrides,
  };
}

export function makeSubscription(overrides = {}) {
  return {
    id: "sub_1",
    status: "active",
    customer_id: "ctm_1",
    current_billing_period: {
      starts_at: "2026-12-30T00:00:00.000Z",
      ends_at: "2027-12-30T00:00:00.000Z",
    },
    items: [{ price: { id: STANDARD_PRICE_ID } }],
    management_urls: { view_subscription: "https://example.test/manage/sub_1" },
    ...overrides,
  };
}

export function makeAdjustment(overrides = {}) {
  return {
    id: "adj_1",
    action: "refund",
    status: "approved",
    transaction_id: "txn_1",
    reason: "customer_request",
    ...overrides,
  };
}

export async function deliverEvent(handleWebhook, event, env, deps, options = {}) {
  const body = options.rawBody ?? JSON.stringify(event);
  const clock = deps.clock;
  const nowSeconds = Math.floor((options.now || clock.now()).getTime() / 1000);
  const signature = Object.hasOwn(options, "signature")
    ? options.signature
    : signBody(body, nowSeconds, options.secret || env.PADDLE_WEBHOOK_SECRET);
  const headers = { "content-type": "application/json" };
  if (signature !== null) headers["paddle-signature"] = signature;
  const request = new Request("https://api.test/paddle/webhook", { method: "POST", headers, body });
  return handleWebhook(request, env, deps);
}
