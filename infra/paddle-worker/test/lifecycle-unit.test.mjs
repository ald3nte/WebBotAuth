import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import {
  verifyPaddleSignature,
  buildCertificateData,
  renderCertificateText,
  renderCertificateHtml,
  renderRenewalEmailHtml,
  renderRenewalEmailText,
  renderLicenseEmailHtml,
  renderLicenseEmailText,
  redactSecrets,
  allowedPriceIds,
  periodEndFromIso,
  termDurationMonths,
  createPaddleClient,
  hmacSha256Hex,
} from "../src/index.js";
import { createFakeD1, applyMigrations, migrationSql } from "./helpers/fake-d1.mjs";
import { signBody, TEST_WEBHOOK_SECRET, BASE_ENV, STANDARD_PRICE_ID, LEGACY_PRICE_ID } from "./helpers/fixtures.mjs";

const NOW_SECONDS = 1_800_000_000;

test("signature verification handles valid, multiple h1, tampering, wrong secret, stale and garbage", async () => {
  const body = JSON.stringify({ event_id: "evt_sig", event_type: "transaction.completed" });
  const header = signBody(body, NOW_SECONDS);
  assert.equal(await verifyPaddleSignature(body, header, TEST_WEBHOOK_SECRET, { nowSeconds: NOW_SECONDS }), true);
  assert.equal(await verifyPaddleSignature(body, header, TEST_WEBHOOK_SECRET, { nowSeconds: NOW_SECONDS + 300 }), true);
  assert.equal(await verifyPaddleSignature(body, header, TEST_WEBHOOK_SECRET, { nowSeconds: NOW_SECONDS + 301 }), false);
  assert.equal(await verifyPaddleSignature(body, header, TEST_WEBHOOK_SECRET, { nowSeconds: NOW_SECONDS - 301 }), false);

  const oldH1 = (await hmacSha256Hex("old_secret", `${NOW_SECONDS}:${body}`));
  const rotated = `${header};h1=${oldH1}`;
  assert.equal(await verifyPaddleSignature(body, rotated, TEST_WEBHOOK_SECRET, { nowSeconds: NOW_SECONDS }), true);

  assert.equal(await verifyPaddleSignature(`${body} `, header, TEST_WEBHOOK_SECRET, { nowSeconds: NOW_SECONDS }), false);
  assert.equal(await verifyPaddleSignature(body, signBody(body, NOW_SECONDS, "wrong_secret"), TEST_WEBHOOK_SECRET, { nowSeconds: NOW_SECONDS }), false);
  assert.equal(await verifyPaddleSignature(body, "", TEST_WEBHOOK_SECRET, { nowSeconds: NOW_SECONDS }), false);
  assert.equal(await verifyPaddleSignature(body, "garbage", TEST_WEBHOOK_SECRET, { nowSeconds: NOW_SECONDS }), false);
  assert.equal(await verifyPaddleSignature(body, "ts=abc;h1=deadbeef", TEST_WEBHOOK_SECRET, { nowSeconds: NOW_SECONDS }), false);
  assert.equal(await verifyPaddleSignature("", header, TEST_WEBHOOK_SECRET, { nowSeconds: NOW_SECONDS }), false);
  assert.equal(await verifyPaddleSignature(body, header, "", { nowSeconds: NOW_SECONDS }), false);
});

test("0002 migration applies to a fresh 0001 database with all lifecycle schema", () => {
  const db = createFakeD1();
  const licenseColumns = db.rawAll("PRAGMA table_info(licenses)").map((row) => row.name);
  for (const column of [
    "paddle_customer_id",
    "price_id",
    "current_period_start",
    "current_period_end",
    "next_billed_at",
    "scheduled_cancel_at",
    "status_updated_at",
    "status_reason",
    "last_event_at",
  ]) {
    assert.ok(licenseColumns.includes(column), `licenses.${column}`);
  }
  const indexNames = db.rawAll("PRAGMA index_list(licenses)").map((row) => row.name);
  assert.ok(indexNames.includes("idx_licenses_subscription"));
  assert.ok(indexNames.includes("idx_licenses_customer"));

  const ledgerColumns = db.rawAll("PRAGMA table_info(license_transactions)").map((row) => row.name);
  for (const column of [
    "transaction_id",
    "license_id",
    "paddle_subscription_id",
    "paddle_customer_id",
    "kind",
    "price_id",
    "amount_cents",
    "currency_code",
    "period_start",
    "period_end",
    "event_id",
    "email_sent_at",
    "email_kind",
    "created_at",
  ]) {
    assert.ok(ledgerColumns.includes(column), `license_transactions.${column}`);
  }
  const ledgerIndexes = db.rawAll("PRAGMA index_list(license_transactions)").map((row) => row.name);
  assert.ok(ledgerIndexes.includes("idx_license_transactions_license"));
  assert.ok(ledgerIndexes.includes("idx_license_transactions_subscription"));

  const webhookColumns = db.rawAll("PRAGMA table_info(webhook_events)").map((row) => row.name);
  for (const column of ["occurred_at", "attempts", "result", "license_id", "notified_at"]) {
    assert.ok(webhookColumns.includes(column), `webhook_events.${column}`);
  }
  const webhookIndexes = db.rawAll("PRAGMA index_list(webhook_events)").map((row) => row.name);
  assert.ok(webhookIndexes.includes("idx_webhook_events_status"));

  const alertColumns = db.rawAll("PRAGMA table_info(alerts)").map((row) => row.name);
  for (const column of [
    "id",
    "dedupe_key",
    "kind",
    "severity",
    "event_id",
    "license_id",
    "subject",
    "body",
    "status",
    "attempts",
    "created_at",
    "last_attempt_at",
    "sent_at",
    "last_error",
  ]) {
    assert.ok(alertColumns.includes(column), `alerts.${column}`);
  }
  const alertIndexes = db.rawAll("PRAGMA index_list(alerts)").map((row) => row.name);
  assert.ok(alertIndexes.includes("idx_alerts_status"));
  // dedupe_key is UNIQUE (auto-index).
  const uniqueAlertIndexes = db.rawAll("PRAGMA index_list(alerts)").filter((row) => row.unique === 1);
  assert.equal(uniqueAlertIndexes.length, 1);
  db.close();
});

test("0002 migration backfills existing 0001 rows safely and preserves statuses", () => {
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec(migrationSql("0001_init.sql"));
  const insert = sqlite.prepare(
    `INSERT INTO licenses (
      license_id, paddle_transaction_id, paddle_subscription_id, customer_email, customer_name,
      tier, licensed_entity, amount_cents, currency_code, issued_at, term_start, term_end,
      status, email_sent_at, certificate_text, certificate_html, raw_custom_data
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  insert.run(
    "WBA-2026-0001", "txn_legacy_1", "sub_legacy_1", "legacy1@example.com", "Legacy One",
    "Commercial Standard", "Legacy One", 19900, "USD", "2026-01-15T10:00:00.000Z", "2026-01-15", "2027-01-14",
    "active", "2026-01-15T10:01:00.000Z", "cert text", "cert html", "{}",
  );
  insert.run(
    "WBA-2026-0002", "txn_legacy_2", "sub_legacy_2", "legacy2@example.com", "Legacy Two",
    "Commercial Standard", "Legacy Two", 19900, "USD", "2026-02-01T10:00:00.000Z", "2026-02-01", "2027-01-31",
    "pending", null, "cert text", "cert html", "{}",
  );
  insert.run(
    "WBA-2026-0003", "txn_legacy_3", null, "legacy3@example.com", "Legacy Three",
    "Commercial Standard", "Legacy Three", 19900, "USD", "2026-03-01T10:00:00.000Z", "2026-03-01", "2027-02-28",
    "revoked", "2026-03-01T10:01:00.000Z", "cert text", "cert html", "{}",
  );
  sqlite.prepare("INSERT INTO webhook_events (event_id, event_type, received_at, status, error) VALUES (?, ?, ?, ?, ?)")
    .run("evt_legacy_1", "transaction.completed", "2026-01-15T10:00:00.000Z", "completed", null);

  sqlite.exec(migrationSql("0002_lifecycle.sql"));

  const statuses = sqlite.prepare("SELECT license_id, status FROM licenses ORDER BY license_id").all();
  assert.deepEqual(statuses.map((row) => [row.license_id, row.status]), [
    ["WBA-2026-0001", "active"],
    ["WBA-2026-0002", "pending"],
    ["WBA-2026-0003", "revoked"],
  ]);
  const newColumns = sqlite.prepare("SELECT paddle_customer_id, price_id, status_updated_at FROM licenses WHERE license_id = 'WBA-2026-0001'").get();
  assert.equal(newColumns.paddle_customer_id, null);
  assert.equal(newColumns.price_id, null);
  assert.equal(newColumns.status_updated_at, null);

  const ledger = sqlite.prepare("SELECT * FROM license_transactions ORDER BY transaction_id").all();
  assert.equal(ledger.length, 3);
  assert.deepEqual(
    ledger.map((row) => ({
      transaction_id: row.transaction_id,
      license_id: row.license_id,
      subscription: row.paddle_subscription_id,
      kind: row.kind,
      amount: row.amount_cents,
      currency: row.currency_code,
      start: row.period_start,
      end: row.period_end,
      email_sent_at: row.email_sent_at,
      email_kind: row.email_kind,
      created_at: row.created_at,
    })),
    [
      {
        transaction_id: "txn_legacy_1", license_id: "WBA-2026-0001", subscription: "sub_legacy_1", kind: "initial",
        amount: 19900, currency: "USD", start: "2026-01-15", end: "2027-01-14",
        email_sent_at: "2026-01-15T10:01:00.000Z", email_kind: "initial", created_at: "2026-01-15T10:00:00.000Z",
      },
      {
        transaction_id: "txn_legacy_2", license_id: "WBA-2026-0002", subscription: "sub_legacy_2", kind: "initial",
        amount: 19900, currency: "USD", start: "2026-02-01", end: "2027-01-31",
        email_sent_at: null, email_kind: null, created_at: "2026-02-01T10:00:00.000Z",
      },
      {
        transaction_id: "txn_legacy_3", license_id: "WBA-2026-0003", subscription: null, kind: "initial",
        amount: 19900, currency: "USD", start: "2026-03-01", end: "2027-02-28",
        email_sent_at: "2026-03-01T10:01:00.000Z", email_kind: "initial", created_at: "2026-03-01T10:00:00.000Z",
      },
    ],
  );
  const legacyEvent = sqlite.prepare("SELECT attempts, result, license_id, notified_at, occurred_at FROM webhook_events WHERE event_id = 'evt_legacy_1'").get();
  assert.deepEqual({ ...legacyEvent }, { attempts: 0, result: null, license_id: null, notified_at: null, occurred_at: null });

  // Backfill statement itself is idempotent if rerun.
  const backfill = migrationSql("0002_lifecycle.sql").match(/INSERT OR IGNORE INTO license_transactions[\s\S]*?;/)[0];
  sqlite.exec(backfill);
  sqlite.exec(backfill);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM license_transactions").get().n, 3);
  // Alerts dedupe_key uniqueness works.
  sqlite.exec("INSERT INTO alerts (dedupe_key, kind, subject, body, created_at) VALUES ('k1', 'test', 's', 'b', '2026-12-30T00:00:00.000Z')");
  sqlite.exec("INSERT INTO alerts (dedupe_key, kind, subject, body, created_at) VALUES ('k1', 'test', 's', 'b', '2026-12-30T00:00:00.000Z') ON CONFLICT(dedupe_key) DO NOTHING");
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM alerts").get().n, 1);
  sqlite.close();
});

test("migrations can be applied twice in sequence on the same connection via helper (fresh 0001 then 0002)", () => {
  const sqlite = new DatabaseSync(":memory:");
  applyMigrations(sqlite, ["0001_init.sql"]);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM licenses").get().n, 0);
  applyMigrations(sqlite, ["0002_lifecycle.sql"]);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM license_transactions").get().n, 0);
  sqlite.close();
});

test("initial certificate rendering keeps stable layout and renewal adds term/renewal line", () => {
  const tx = {
    id: "txn_01test",
    customer_email: "buyer@example.com",
    subscription_id: "sub_01test",
    currency_code: "USD",
    invoice_number: "INV-10001",
    details: { totals: { grand_total: "19900", currency_code: "USD" } },
  };
  const initial = buildCertificateData({
    tx,
    customer: { email: "buyer@example.com", name: "ACME <Sp. z o.o.>" },
    licenseId: "WBA-2026-0001",
    issuedAt: "2026-12-28T10:00:00.000Z",
    customData: {
      terms_version: "2027-01-01",
      license_version: "2027-01-01",
      checkout_reference: "ref-123",
      accepted_at: "2026-12-28T09:59:00.000Z",
    },
    env: BASE_ENV,
  });
  assert.equal(termDurationMonths(initial.termStart, initial.termEnd), 12);
  const initialText = renderCertificateText(initial);
  const initialHtml = renderCertificateHtml(initial);
  assert.match(initialText, /Term:\s+2026-12-28 to 2027-12-27 \(12 months\)/);
  assert.doesNotMatch(initialText, /Latest renewal/);
  assert.match(initialHtml, /2026-12-28 to 2027-12-27 \(12 months\)/);
  assert.doesNotMatch(initialHtml, /Latest renewal/);
  assert.equal(initialText.split("\n").find((line) => line.startsWith("Term:")), "Term:               2026-12-28 to 2027-12-27 (12 months)");

  const renewed = buildCertificateData({
    tx,
    customer: { email: "buyer@example.com", name: "ACME <Sp. z o.o.>" },
    licenseId: "WBA-2026-0001",
    issuedAt: "2026-12-28T10:00:00.000Z",
    customData: { terms_version: "2027-01-01", license_version: "2027-01-01", checkout_reference: "ref-123", accepted_at: "2026-12-28T09:59:00.000Z" },
    env: BASE_ENV,
    termStart: "2026-12-28",
    termEnd: "2028-12-27",
    latestRenewal: { transactionId: "txn_01renew", date: "2027-12-28", amount: "199.00", currency: "USD" },
  });
  assert.equal(termDurationMonths(renewed.termStart, renewed.termEnd), 24);
  const renewedText = renderCertificateText(renewed);
  assert.match(renewedText, /Term:\s+2026-12-28 to 2028-12-27 \(24 months\)/);
  assert.doesNotMatch(renewedText, /\(12 months\)/);
  assert.match(renewedText, /Latest renewal:\s+txn_01renew \(2027-12-28, 199\.00 USD\)/);
  assert.match(renewedText, /Purchase reference: txn_01test/);
  const renewedHtml = renderCertificateHtml(renewed);
  assert.match(renewedHtml, /2026-12-28 to 2028-12-27 \(24 months\)/);
  assert.match(renewedHtml, /Latest renewal/);
  assert.match(renewedHtml, /txn_01renew \(2027-12-28, 199\.00 USD\)/);
});

test("renewal email renderers follow R12a LicenseId copy rules and include renewal details", () => {
  const license = {
    license_id: "WBA-2026-0001",
    customer_email: "buyer@example.com",
    customer_name: "ACME <Sp. z o.o.>",
    licensed_entity: "ACME <Sp. z o.o.>",
    tier: "Commercial Standard",
    currency_code: "USD",
    term_start: "2026-12-28",
    term_end: "2028-12-27",
    paddle_transaction_id: "txn_01test",
    terms_version: "2027-01-01",
    license_version: "2027-01-02",
  };
  const renewal = { transactionId: "txn_01renew", date: "2027-12-28", amount: "199.00", currency: "USD" };
  const managementHtml = '<div id="manage">Manage your subscription</div>';
  const managementText = "Manage your subscription: https://example.test/manage";
  const html = renderRenewalEmailHtml(license, renewal, managementHtml, BASE_ENV);
  const text = renderRenewalEmailText(license, renewal, managementText, BASE_ENV);
  for (const body of [html, text]) {
    assert.match(body, /WBA-2026-0001/);
    assert.match(body, /required configuration step/);
    assert.match(body, /does not validate or enforce/);
    assert.match(body, /txn_01renew/);
    assert.match(body, /2027-12-28/);
    assert.match(body, /199\.00 USD/);
    assert.match(body, /2026-12-28 to 2028-12-27 \(24 months\)/);
    assert.match(body, /USD 1,000,000 Annual Gross\s+Revenue/);
    assert.match(body, /2027-01-01 \/ 2027-01-02/);
    assert.doesNotMatch(body, /Community License/);
    assert.match(body, /Manage your subscription/);
    for (const line of body.split("\n")) {
      if (/LicenseId|License\s+ID/i.test(line)) {
        assert.doesNotMatch(line, /\boptional\b|\binformational\b|\bnot required\b/i);
      }
    }
    assert.doesNotMatch(body, /\(12 months\)/);
  }
  assert.match(html, /ACME &lt;Sp\. z o\.o\.&gt;/);
  assert.match(text, /YOUR LICENSE ID: WBA-2026-0001/);
  // Initial email templates keep the R12a wording too.
  const initialHtml = renderLicenseEmailHtml(license, managementHtml, BASE_ENV);
  const initialText = renderLicenseEmailText(license, managementText, BASE_ENV);
  for (const body of [initialHtml, initialText]) {
    assert.match(body, /required configuration step/);
    assert.match(body, /does not validate or enforce/);
  }
});

test("redaction strips credentials and provider tokens", () => {
  const secret = "pdl_ntfset_test_webhook_secret_value";
  const raw = `Authorization: Bearer ${secret} key=pdl_live_apikey_abc123 resend=re_abc123 whsec_xyz ${"x".repeat(900)}`;
  const redacted = redactSecrets(raw, 300);
  assert.doesNotMatch(redacted, /pdl_|re_abc123|whsec_xyz/);
  assert.match(redacted, /Bearer \[redacted\]/);
  assert.ok(redacted.length <= 300);
  assert.equal(redactSecrets(undefined), "");
});

test("allowlist, period end and Paddle client helpers", async () => {
  const prices = allowedPriceIds({ STANDARD_PRICE_ID, ALLOWED_PRICE_IDS: `${LEGACY_PRICE_ID}, pri_enterprise_test` });
  assert.deepEqual([...prices].sort(), [LEGACY_PRICE_ID, "pri_enterprise_test", STANDARD_PRICE_ID].sort());
  assert.equal(periodEndFromIso("2028-01-01T00:00:00.000Z"), "2027-12-31");
  assert.equal(periodEndFromIso("not-a-date"), null);
  assert.equal(periodEndFromIso(null), null);

  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    return new Response(JSON.stringify({ data: { id: "sub_1", status: "active" } }), { status: 200 });
  };
  const client = createPaddleClient({ PADDLE_API_KEY: "pdl_live_apikey_test_value", PADDLE_API_BASE: "https://sandbox-api.paddle.test" }, fetchImpl);
  await client.getTransaction("txn_1");
  await client.getCustomer("ctm_1");
  await client.getSubscription("sub_1");
  await client.cancelSubscription("sub_1");
  assert.deepEqual(calls.map((call) => call.url), [
    "https://sandbox-api.paddle.test/transactions/txn_1",
    "https://sandbox-api.paddle.test/customers/ctm_1",
    "https://sandbox-api.paddle.test/subscriptions/sub_1",
    "https://sandbox-api.paddle.test/subscriptions/sub_1/cancel",
  ]);
  assert.equal(calls[0].init.headers.Authorization, "Bearer pdl_live_apikey_test_value");
  assert.equal(calls[3].init.method, "POST");
  assert.deepEqual(JSON.parse(calls[3].init.body), { effective_from: "immediately" });
});
