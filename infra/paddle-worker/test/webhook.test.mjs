import test from "node:test";
import assert from "node:assert/strict";
import { handleWebhook, handleHealth } from "../src/index.js";
import { createFakeD1 } from "./helpers/fake-d1.mjs";
import { createFakeMail } from "./helpers/fake-mail.mjs";
import { createFakePaddle } from "./helpers/fake-paddle.mjs";
import { createClock } from "./helpers/clock.mjs";
import {
  BASE_ENV,
  TEST_WEBHOOK_SECRET,
  STANDARD_PRICE_ID,
  OTHER_PRICE_ID,
  LEGACY_PRICE_ID,
  makeAdjustment,
  makeCustomer,
  makeEvent,
  makeSubscription,
  makeTransaction,
  deliverEvent,
  signBody,
} from "./helpers/fixtures.mjs";

const INITIAL_OCCURRED = "2026-12-30T12:00:00.000Z";

function setup(options = {}) {
  const db = createFakeD1();
  const mail = createFakeMail();
  const paddle = createFakePaddle({
    transactions: options.transactions || { txn_1: makeTransaction() },
    customers: options.customers || { ctm_1: makeCustomer() },
    subscriptions: options.subscriptions || { sub_1: makeSubscription() },
  });
  const clock = createClock(options.clockIso || INITIAL_OCCURRED);
  const env = { ...BASE_ENV, ...(options.env || {}) };
  const deps = { db, paddle, mail, clock };
  return { db, mail, paddle, clock, env, deps };
}

async function post(h, event, options = {}) {
  return deliverEvent(handleWebhook, event, h.env, h.deps, options);
}

async function buyInitial(h, options = {}) {
  const event = makeEvent("transaction.completed", { id: options.txId || "txn_1" }, {
    eventId: options.eventId || "evt_initial",
    occurredAt: options.occurredAt || INITIAL_OCCURRED,
  });
  return post(h, event);
}

function addRenewalTx(h, id, overrides = {}) {
  h.paddle.transactions[id] = makeTransaction({
    id,
    subscription_id: "sub_1",
    customer_id: "ctm_1",
    custom_data: undefined,
    invoice_number: `INV-${id}`,
    billing_period: {
      starts_at: "2027-12-30T00:00:00.000Z",
      ends_at: "2028-12-30T00:00:00.000Z",
    },
    ...overrides,
  });
}

function licenseRow(h) {
  return h.db.rawGet("SELECT * FROM licenses ORDER BY id LIMIT 1");
}

function alertRows(h) {
  return h.db.rawAll("SELECT * FROM alerts ORDER BY id");
}

function buyerEmails(h) {
  return h.mail.sent.filter((message) => message.to === "buyer@example.com");
}

function decodeFirstAttachment(email) {
  return Buffer.from(email.attachments[0].content, "base64").toString("utf8");
}

function ledgerRows(h) {
  return h.db.rawAll("SELECT * FROM license_transactions ORDER BY created_at, transaction_id");
}

test("invalid signature, missing fields and bad JSON are rejected without DB writes", async () => {
  const h = setup();
  const event = makeEvent("transaction.completed", { id: "txn_1" }, { eventId: "evt_sig" });

  const badSecret = await post(h, event, { secret: "wrong_secret" });
  assert.equal(badSecret.status, 401);
  assert.deepEqual(await badSecret.json(), { error: "invalid signature" });

  const tampered = await post(h, event, { rawBody: JSON.stringify({ ...event, event_id: "evt_other" }), signature: (() => {
    const body = JSON.stringify(event);
    const ts = Math.floor(h.clock.now().getTime() / 1000);
    return signBody(body, ts);
  })() });
  assert.equal(tampered.status, 401);

  const staleTs = Math.floor(h.clock.now().getTime() / 1000) - 301;
  const staleBody = JSON.stringify(event);
  const stale = await post(h, event, { signature: signBody(staleBody, staleTs) });
  assert.equal(stale.status, 401);

  const missingHeader = await post(h, event, { signature: null });
  assert.equal(missingHeader.status, 401);

  assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM webhook_events").n, 0);
  assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM licenses").n, 0);
  assert.equal(buyerEmails(h).length, 0);

  const badJsonBody = "{not valid json";
  const ts = Math.floor(h.clock.now().getTime() / 1000);
  const badJson = await deliverEvent(handleWebhook, {}, h.env, h.deps, {
    rawBody: badJsonBody,
    signature: signBody(badJsonBody, ts),
  });
  assert.equal(badJson.status, 400);
  assert.deepEqual(await badJson.json(), { error: "invalid json" });

  const missingFields = await post(h, { event_id: "evt_missing_type", occurred_at: INITIAL_OCCURRED, data: {} });
  assert.equal(missingFields.status, 400);
  assert.deepEqual(await missingFields.json(), { error: "invalid event" });
  assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM webhook_events").n, 0);
  assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM licenses").n, 0);
});

test("first purchase issues one active licence, one ledger row and one email; replay is a no-op", async () => {
  const h = setup();
  const res = await buyInitial(h);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true });

  assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM licenses").n, 1);
  const license = licenseRow(h);
  assert.equal(license.license_id, "WBA-2026-0001");
  assert.equal(license.status, "active");
  assert.equal(license.paddle_subscription_id, "sub_1");
  assert.equal(license.paddle_customer_id, "ctm_1");
  assert.equal(license.price_id, STANDARD_PRICE_ID);
  assert.equal(license.term_start, "2026-12-30");
  assert.equal(license.term_end, "2027-12-29");
  assert.equal(h.db.rawGet("SELECT last_number FROM license_counters WHERE year = 2026").last_number, 1);
  assert.equal(license.email_sent_at, INITIAL_OCCURRED);
  assert.equal(license.resend_email_id, "re_fake_1");

  const ledger = ledgerRows(h);
  assert.equal(ledger.length, 1);
  assert.equal(ledger[0].transaction_id, "txn_1");
  assert.equal(ledger[0].license_id, "WBA-2026-0001");
  assert.equal(ledger[0].kind, "initial");
  assert.equal(ledger[0].price_id, STANDARD_PRICE_ID);
  assert.equal(ledger[0].amount_cents, 19900);
  assert.equal(ledger[0].currency_code, "USD");
  assert.equal(ledger[0].email_sent_at, INITIAL_OCCURRED);
  assert.equal(ledger[0].email_kind, "initial");

  assert.equal(buyerEmails(h).length, 1);
  const email = h.mail.sent[0];
  assert.equal(email.to, "buyer@example.com");
  assert.deepEqual(email.bcc, ["sales@codeblinders.dev"]);
  assert.match(email.subject, /Your WebBotAuth license WBA-2026-0001/);
  assert.equal(email.attachments.length, 2);
  assert.deepEqual(email.attachments.map((a) => a.filename), [
    "WebBotAuth-License-WBA-2026-0001.txt",
    "WebBotAuth-Certificate-WBA-2026-0001.html",
  ]);
  assert.match(email.html, /required configuration step/);
  assert.match(email.html, /does not validate or enforce/);
  assert.match(email.text, /required configuration step/);
  assert.match(email.html, /2026-12-30 to 2027-12-29 \(12 months\)/);

  const webhook = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_initial'");
  assert.equal(webhook.status, "completed");
  assert.equal(webhook.result, "license_issued");
  assert.equal(webhook.license_id, "WBA-2026-0001");
  assert.equal(webhook.attempts, 1);
  assert.equal(alertRows(h).length, 0);

  // Exact replay of the same event: no second licence, no second email.
  const replay = await buyInitial(h);
  assert.equal(replay.status, 200);
  assert.deepEqual(await replay.json(), { ok: true, duplicate: true });
  assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM licenses").n, 1);
  assert.equal(buyerEmails(h).length, 1);
  assert.equal(h.db.rawGet("SELECT last_number FROM license_counters WHERE year = 2026").last_number, 1);
});

test("first purchase price, acceptance or email gaps become needs_review with one alert and no licence", async () => {
  // Non-allowlisted price.
  {
    const h = setup({
      transactions: {
        txn_1: makeTransaction({ items: [{ price: { id: OTHER_PRICE_ID }, quantity: 1 }] }),
      },
    });
    const res = await buyInitial(h);
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { ok: true, status: "needs_review" });
    assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM licenses").n, 0);
    assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM license_transactions").n, 0);
    const alerts = alertRows(h);
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0].kind, "needs_review");
    assert.equal(alerts[0].severity, "warning");
    assert.equal(alerts[0].status, "sent");
    assert.equal(alerts[0].dedupe_key, "needs_review:evt_initial");
    const event = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_initial'");
    assert.equal(event.status, "needs_review");
    assert.match(event.error, /Non-standard price/);
    assert.ok(event.notified_at);
    assert.equal(h.mail.sent.length, 1);
    assert.equal(h.mail.sent[0].to, "sales@codeblinders.dev");
  }
  // Missing acceptance data; raw custom_data must not be echoed.
  {
    const h = setup({
      transactions: {
        txn_1: makeTransaction({
          custom_data: {
            terms_version: "2026-12-27",
            license_version: "2026-12-27",
            secret_marker: "RAW_CUSTOM_DATA_MARKER",
          },
        }),
      },
    });
    const res = await buyInitial(h);
    assert.equal(res.status, 200);
    assert.equal((await res.json()).status, "needs_review");
    assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM licenses").n, 0);
    const alerts = alertRows(h);
    assert.equal(alerts.length, 1);
    assert.match(alerts[0].body, /Missing acceptance data/);
    assert.doesNotMatch(alerts[0].body, /RAW_CUSTOM_DATA_MARKER/);
    const event = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_initial'");
    assert.match(event.error, /terms_hash/);
    assert.doesNotMatch(event.error, /RAW_CUSTOM_DATA_MARKER/);
  }
  // Missing buyer email.
  {
    const h = setup({
      transactions: { txn_1: makeTransaction({ customer_email: null }) },
      customers: { ctm_1: makeCustomer({ email: null, name: "No Email" }) },
    });
    const res = await buyInitial(h);
    assert.equal(res.status, 200);
    assert.equal((await res.json()).status, "needs_review");
    assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM licenses").n, 0);
    const alerts = alertRows(h);
    assert.equal(alerts.length, 1);
    assert.match(alerts[0].body, /Customer email missing/);
  }
});

test("renewal by subscription_id extends the same licence, regenerates certificate and sends one renewal email", async () => {
  const h = setup();
  await buyInitial(h);
  h.clock.advance(86_400_000 * 365 + 5 * 60_000);
  addRenewalTx(h, "txn_2");
  const res = await post(h, makeEvent("transaction.completed", { id: "txn_2" }, {
    eventId: "evt_renewal_1",
    occurredAt: "2027-12-30T12:05:00.000Z",
  }));
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true });

  assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM licenses").n, 1);
  const license = licenseRow(h);
  assert.equal(license.license_id, "WBA-2026-0001");
  assert.equal(h.db.rawGet("SELECT last_number FROM license_counters WHERE year = 2026").last_number, 1);
  assert.equal(license.status, "active");
  assert.equal(license.term_start, "2026-12-30");
  assert.equal(license.term_end, "2028-12-29");
  assert.equal(license.paddle_transaction_id, "txn_1");
  assert.equal(license.price_id, STANDARD_PRICE_ID);
  assert.match(license.certificate_text, /Term:\s+2026-12-30 to 2028-12-29 \(24 months\)/);
  assert.match(license.certificate_text, /Latest renewal:\s+txn_2 \(2027-12-30, 199\.00 USD\)/);
  assert.doesNotMatch(license.certificate_text, /\(12 months\)/);
  assert.match(license.certificate_html, /2026-12-30 to 2028-12-29 \(24 months\)/);
  assert.match(license.certificate_html, /Latest renewal/);

  const ledger = ledgerRows(h);
  assert.equal(ledger.length, 2);
  const renewal = ledger.find((row) => row.kind === "renewal");
  assert.equal(renewal.transaction_id, "txn_2");
  assert.equal(renewal.license_id, "WBA-2026-0001");
  assert.equal(renewal.paddle_subscription_id, "sub_1");
  assert.equal(renewal.period_start, "2027-12-30");
  assert.equal(renewal.period_end, "2028-12-29");
  assert.equal(renewal.amount_cents, 19900);
  assert.equal(renewal.currency_code, "USD");
  assert.equal(renewal.email_sent_at, "2027-12-30T12:05:00.000Z");
  assert.equal(renewal.email_kind, "renewal");

  assert.equal(buyerEmails(h).length, 2);
  assert.equal(buyerEmails(h).length, 2);
  const email = buyerEmails(h)[1];
  assert.equal(email.to, "buyer@example.com");
  assert.match(email.subject, /WBA-2026-0001 renewed/);
  assert.equal(email.attachments.length, 2);
  assert.deepEqual(email.attachments.map((a) => a.filename), [
    "WebBotAuth-License-WBA-2026-0001.txt",
    "WebBotAuth-Certificate-WBA-2026-0001.html",
  ]);
  const decodedCert = Buffer.from(email.attachments[0].content, "base64").toString("utf8");
  assert.match(decodedCert, /2026-12-30 to 2028-12-29 \(24 months\)/);
  assert.match(email.html, /required configuration step/);
  assert.match(email.html, /does not validate or enforce/);
  assert.match(email.text, /txn_2/);
  assert.doesNotMatch(email.text, /\(12 months\)/);

  assert.equal(alertRows(h).length, 0);
  const webhook = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_renewal_1'");
  assert.equal(webhook.status, "completed");
  assert.equal(webhook.result, "renewal_processed");
  assert.equal(webhook.license_id, "WBA-2026-0001");
});

test("renewal email failure returns 500 and retry resends without extending twice", async () => {
  const h = setup();
  await buyInitial(h);
  addRenewalTx(h, "txn_2");
  h.clock.advance(86_400_000 * 365 + 5 * 60_000);
  h.mail.failNext(1);
  const event = makeEvent("transaction.completed", { id: "txn_2" }, {
    eventId: "evt_renewal_fail",
    occurredAt: "2027-12-30T12:05:00.000Z",
  });
  const first = await post(h, event);
  assert.equal(first.status, 500);
  assert.deepEqual(await first.json(), { error: "processing failed" });

  const afterFail = licenseRow(h);
  assert.equal(afterFail.term_end, "2028-12-29");
  const failedLedger = ledgerRows(h).find((row) => row.transaction_id === "txn_2");
  assert.equal(failedLedger.email_sent_at, null);
  assert.equal(failedLedger.email_kind, null);
  const failedEvent = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_renewal_fail'");
  assert.equal(failedEvent.status, "failed");
  assert.match(failedEvent.error, /\[redacted/);
  assert.doesNotMatch(failedEvent.error, /re_test_secret_value|pdl_live_apikey_test_secret_value/);
  assert.equal(buyerEmails(h).length, 1);

  h.clock.advanceMinutes(1);
  const retry = await post(h, event);
  assert.equal(retry.status, 200);
  assert.deepEqual(await retry.json(), { ok: true });
  assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM licenses").n, 1);
  assert.equal(licenseRow(h).term_end, "2028-12-29");
  const renewals = ledgerRows(h).filter((row) => row.kind === "renewal");
  assert.equal(renewals.length, 1);
  assert.equal(renewals[0].email_sent_at, "2027-12-30T12:06:00.000Z");
  assert.equal(buyerEmails(h).length, 2);
  assert.equal(buyerEmails(h).length, 2);
  const retried = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_renewal_fail'");
  assert.equal(retried.status, "completed");
  assert.equal(retried.attempts, 2);
  assert.equal(retried.result, "renewal_email_sent");
});

test("older renewal does not shorten term; renewal price mismatch needs review without extension", async () => {
  const h = setup();
  await buyInitial(h);
  h.clock.advance(86_400_000 * 365);
  addRenewalTx(h, "txn_2");
  assert.equal((await post(h, makeEvent("transaction.completed", { id: "txn_2" }, {
    eventId: "evt_renewal_2",
    occurredAt: "2027-12-30T12:05:00.000Z",
  }))).status, 200);
  assert.equal(licenseRow(h).term_end, "2028-12-29");

  addRenewalTx(h, "txn_3", {
    billing_period: {
      starts_at: "2027-12-31T00:00:00.000Z",
      ends_at: "2028-06-01T00:00:00.000Z",
    },
  });
  h.clock.advanceMinutes(5);
  const older = await post(h, makeEvent("transaction.completed", { id: "txn_3" }, {
    eventId: "evt_renewal_older",
    occurredAt: "2027-12-31T00:00:00.000Z",
  }));
  assert.equal(older.status, 200);
  assert.equal(licenseRow(h).term_end, "2028-12-29");
  assert.ok(ledgerRows(h).some((row) => row.transaction_id === "txn_3" && row.period_end === "2028-05-31"));
  assert.equal(buyerEmails(h).length, 3);

  addRenewalTx(h, "txn_4", {
    items: [{ price: { id: "pri_not_allowed_test" }, quantity: 1 }],
    billing_period: {
      starts_at: "2028-12-30T00:00:00.000Z",
      ends_at: "2029-12-30T00:00:00.000Z",
    },
  });
  h.clock.advanceMinutes(5);
  const mismatch = await post(h, makeEvent("transaction.completed", { id: "txn_4" }, {
    eventId: "evt_renewal_price",
    occurredAt: "2028-12-30T00:05:00.000Z",
  }));
  assert.equal(mismatch.status, 200);
  assert.deepEqual(await mismatch.json(), { ok: true, status: "needs_review" });
  assert.equal(licenseRow(h).term_end, "2028-12-29");
  assert.equal(ledgerRows(h).filter((row) => row.transaction_id === "txn_4").length, 0);
  assert.equal(buyerEmails(h).length, 3);
  const alerts = alertRows(h);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].kind, "needs_review");
  assert.equal(alerts[0].dedupe_key, "needs_review:evt_renewal_price");
  assert.match(alerts[0].body, /Renewal price mismatch/);
  const eventRow = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_renewal_price'");
  assert.equal(eventRow.status, "needs_review");
});

test("renewal on a revoked licence does not reactivate or extend it and raises a critical review alert", async () => {
  const h = setup();
  await buyInitial(h);
  await post(h, makeEvent("adjustment.created", makeAdjustment({
    id: "adj_refund_1",
    action: "refund",
    status: "approved",
    transaction_id: "txn_1",
  }), { eventId: "evt_refund_1", occurredAt: "2027-01-05T10:00:00.000Z" }));
  assert.equal(licenseRow(h).status, "revoked");
  assert.equal(buyerEmails(h).length, 2);
  assert.equal(alertRows(h).length, 1);

  addRenewalTx(h, "txn_2");
  h.clock.advance(86_400_000 * 365);
  const res = await post(h, makeEvent("transaction.completed", { id: "txn_2" }, {
    eventId: "evt_renewal_revoked",
    occurredAt: "2027-12-30T12:05:00.000Z",
  }));
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true, status: "needs_review" });
  const license = licenseRow(h);
  assert.equal(license.status, "revoked");
  assert.equal(license.term_end, "2027-12-29");
  assert.equal(buyerEmails(h).length, 2);
  const ledger = ledgerRows(h);
  assert.equal(ledger.length, 2);
  const noted = ledger.find((row) => row.transaction_id === "txn_2");
  assert.equal(noted.kind, "renewal");
  assert.equal(noted.email_sent_at, null);
  assert.equal(noted.email_kind, null);
  const alerts = alertRows(h);
  assert.equal(alerts.length, 2);
  const review = alerts.find((row) => row.dedupe_key === "needs_review:evt_renewal_revoked");
  assert.equal(review.kind, "needs_review");
  assert.equal(review.severity, "critical");
  const eventRow = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_renewal_revoked'");
  assert.equal(eventRow.status, "needs_review");
  assert.equal(eventRow.result, "needs_review");
});

test("duplicate completed events are no-ops, stale processing rows are reclaimed and fresh ones return in_progress", async () => {
  const h = setup();
  const now = h.clock.now().toISOString();
  h.db.rawRun(
    "INSERT INTO webhook_events (event_id, event_type, received_at, status, occurred_at, attempts, result) VALUES (?, ?, ?, 'completed', ?, 1, 'license_issued')",
    "evt_done", "transaction.completed", now, now,
  );
  const duplicate = await post(h, makeEvent("transaction.completed", { id: "txn_missing" }, {
    eventId: "evt_done",
    occurredAt: now,
  }));
  assert.equal(duplicate.status, 200);
  assert.deepEqual(await duplicate.json(), { ok: true, duplicate: true });
  assert.equal(buyerEmails(h).length, 0);

  const staleAt = new Date(h.clock.now().getTime() - 11 * 60_000).toISOString();
  h.db.rawRun(
    "INSERT INTO webhook_events (event_id, event_type, received_at, status, occurred_at, attempts) VALUES (?, ?, ?, 'processing', ?, 1)",
    "evt_stale", "custom.unknown", staleAt, staleAt,
  );
  const reclaimed = await post(h, makeEvent("custom.unknown", { id: "x" }, { eventId: "evt_stale" }));
  assert.equal(reclaimed.status, 200);
  assert.deepEqual(await reclaimed.json(), { ok: true });
  const staleRow = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_stale'");
  assert.equal(staleRow.status, "completed");
  assert.equal(staleRow.attempts, 2);
  assert.equal(staleRow.result, "ignored_unknown_event");

  h.db.rawRun(
    "INSERT INTO webhook_events (event_id, event_type, received_at, status, occurred_at, attempts) VALUES (?, ?, ?, 'processing', ?, 1)",
    "evt_in_progress", "custom.unknown", now, now,
  );
  const inProgress = await post(h, makeEvent("custom.unknown", { id: "x" }, { eventId: "evt_in_progress" }));
  assert.equal(inProgress.status, 200);
  assert.deepEqual(await inProgress.json(), { ok: true, in_progress: true });
  const processingRow = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_in_progress'");
  assert.equal(processingRow.status, "processing");
  assert.equal(processingRow.attempts, 1);
});

test("subscription.canceled sets canceled without changing term, emails nobody and alerts once", async () => {
  const h = setup();
  await buyInitial(h);
  h.clock.advanceHours(24);
  const event = makeEvent("subscription.canceled", makeSubscription({
    status: "canceled",
    current_billing_period: {
      starts_at: "2026-12-30T00:00:00.000Z",
      ends_at: "2027-12-30T00:00:00.000Z",
    },
  }), { eventId: "evt_sub_canceled", occurredAt: "2026-12-31T12:00:00.000Z" });
  const res = await post(h, event);
  assert.equal(res.status, 200);
  const license = licenseRow(h);
  assert.equal(license.status, "canceled");
  assert.equal(license.status_reason, "canceled");
  assert.equal(license.term_end, "2027-12-29");
  assert.equal(buyerEmails(h).length, 1);
  const alerts = alertRows(h);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].kind, "subscription_canceled");
  assert.equal(alerts[0].severity, "warning");
  assert.equal(alerts[0].dedupe_key, "subscription_canceled:sub_1");
  assert.equal(alerts[0].status, "sent");
  assert.match(alerts[0].body, /Term remains valid until 2027-12-29/);
  assert.equal(h.db.rawGet("SELECT result FROM webhook_events WHERE event_id = 'evt_sub_canceled'").result, "subscription_canceled");

  const replay = await post(h, event);
  assert.equal(replay.status, 200);
  assert.deepEqual(await replay.json(), { ok: true, duplicate: true });
  assert.equal(alertRows(h).length, 1);

  // A different event_id for the same cancellation does not duplicate the alert.
  h.clock.advanceHours(1);
  const updated = await post(h, makeEvent("subscription.updated", makeSubscription({ status: "canceled" }), {
    eventId: "evt_sub_canceled_2",
    occurredAt: "2026-12-31T13:00:00.000Z",
  }));
  assert.equal(updated.status, 200);
  assert.equal(alertRows(h).length, 1);
  assert.equal(h.mail.attempts.length, 2); // initial buyer email + one alert attempt
});

test("past_due and payment_failed mark past_due with one daily alert; active recovers", async () => {
  const h = setup();
  await buyInitial(h);
  h.clock.advanceHours(24);
  const pastDue = await post(h, makeEvent("subscription.past_due", makeSubscription({ status: "past_due" }), {
    eventId: "evt_past_due",
    occurredAt: "2026-12-31T12:00:00.000Z",
  }));
  assert.equal(pastDue.status, 200);
  let license = licenseRow(h);
  assert.equal(license.status, "past_due");
  assert.equal(license.status_reason, "past_due");
  assert.equal(license.term_end, "2027-12-29");
  assert.equal(buyerEmails(h).length, 1);
  let alerts = alertRows(h);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].kind, "dunning");
  assert.equal(alerts[0].dedupe_key, "dunning:sub_1:2026-12-31");
  assert.equal(alerts[0].severity, "warning");

  h.clock.advanceHours(1);
  const paymentFailed = await post(h, makeEvent("transaction.payment_failed", {
    id: "txn_dunning_1",
    subscription_id: "sub_1",
    customer_id: "ctm_1",
  }, { eventId: "evt_payment_failed", occurredAt: "2026-12-31T13:00:00.000Z" }));
  assert.equal(paymentFailed.status, 200);
  license = licenseRow(h);
  assert.equal(license.status, "past_due");
  assert.equal(buyerEmails(h).length, 1);
  alerts = alertRows(h);
  assert.equal(alerts.length, 1);
  assert.equal(h.mail.attempts.length, 2); // initial + single alert attempt

  h.clock.advanceHours(24);
  const active = await post(h, makeEvent("subscription.updated", makeSubscription({ status: "active" }), {
    eventId: "evt_active_again",
    occurredAt: "2027-01-01T13:00:00.000Z",
  }));
  assert.equal(active.status, 200);
  license = licenseRow(h);
  assert.equal(license.status, "active");
  assert.equal(license.status_reason, null);
  assert.equal(license.term_end, "2027-12-29");
  assert.equal(alertRows(h).length, 1);
  assert.equal(buyerEmails(h).length, 1);

  // One-off failed checkout (no subscription) is ignored.
  const oneOff = await post(h, makeEvent("transaction.payment_failed", { id: "txn_oneoff" }, {
    eventId: "evt_oneoff_failed",
    occurredAt: "2027-01-01T14:00:00.000Z",
  }));
  assert.equal(oneOff.status, 200);
  const row = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_oneoff_failed'");
  assert.equal(row.status, "completed");
  assert.equal(row.result, "ignored_no_subscription");
  assert.equal(alertRows(h).length, 1);
});

test("paused maps to canceled, resumed recovers, scheduled cancel keeps status active and stale past_due is ignored", async () => {
  const h = setup();
  await buyInitial(h);
  h.clock.advanceHours(24);

  const scheduled = await post(h, makeEvent("subscription.updated", makeSubscription({
    status: "active",
    scheduled_change: { action: "cancel", effective_at: "2027-12-01T00:00:00.000Z" },
  }), { eventId: "evt_scheduled_cancel", occurredAt: "2026-12-31T12:00:00.000Z" }));
  assert.equal(scheduled.status, 200);
  let license = licenseRow(h);
  assert.equal(license.status, "active");
  assert.equal(license.scheduled_cancel_at, "2027-12-01");
  assert.equal(license.status_updated_at, "2026-12-31T12:00:00.000Z");
  assert.equal(alertRows(h).length, 0);
  assert.equal(buyerEmails(h).length, 1);

  // Older event must not overwrite the newer active state.
  const stale = await post(h, makeEvent("subscription.updated", makeSubscription({ status: "past_due" }), {
    eventId: "evt_stale_past_due",
    occurredAt: "2026-12-30T23:00:00.000Z",
  }));
  assert.equal(stale.status, 200);
  assert.equal(h.db.rawGet("SELECT result FROM webhook_events WHERE event_id = 'evt_stale_past_due'").result, "ignored_out_of_order");
  license = licenseRow(h);
  assert.equal(license.status, "active");
  assert.equal(alertRows(h).length, 0);

  h.clock.advanceHours(1);
  const paused = await post(h, makeEvent("subscription.paused", makeSubscription({ status: "paused" }), {
    eventId: "evt_paused",
    occurredAt: "2026-12-31T13:00:00.000Z",
  }));
  assert.equal(paused.status, 200);
  license = licenseRow(h);
  assert.equal(license.status, "canceled");
  assert.equal(license.status_reason, "paused");
  assert.equal(license.term_end, "2027-12-29");
  let alerts = alertRows(h);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].dedupe_key, "subscription_canceled:sub_1");
  assert.equal(alerts[0].status, "sent");

  h.clock.advanceHours(1);
  const resumed = await post(h, makeEvent("subscription.resumed", makeSubscription({ status: "active" }), {
    eventId: "evt_resumed",
    occurredAt: "2026-12-31T14:00:00.000Z",
  }));
  assert.equal(resumed.status, 200);
  license = licenseRow(h);
  assert.equal(license.status, "active");
  assert.equal(license.status_reason, null);
  assert.equal(alertRows(h).length, 1);
  assert.equal(buyerEmails(h).length, 1);
});

test("approved chargeback revokes the licence, cancels the subscription, emails the buyer and sends a critical alert", async () => {
  const h = setup();
  await buyInitial(h);
  h.clock.advanceHours(24);
  const res = await post(h, makeEvent("adjustment.created", makeAdjustment({
    id: "adj_cb",
    action: "chargeback",
    status: "approved",
    transaction_id: "txn_1",
    reason: "fraud",
  }), { eventId: "evt_chargeback", occurredAt: "2026-12-31T12:00:00.000Z" }));
  assert.equal(res.status, 200);
  const license = licenseRow(h);
  assert.equal(license.status, "revoked");
  assert.equal(license.revoked_reason, "chargeback:fraud");
  assert.equal(license.revoked_adjustment_id, "adj_cb");
  assert.equal(license.term_end, "2027-12-29");
  assert.deepEqual(h.paddle.cancelCalls, ["sub_1"]);

  assert.equal(buyerEmails(h).length, 2);
  const email = buyerEmails(h)[1];
  assert.equal(email.to, "buyer@example.com");
  assert.match(email.subject, /revoked after chargeback/);
  assert.match(email.text, /chargeback/);
  assert.match(email.html, /txn_1/);

  const alerts = alertRows(h);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].kind, "adjustment_approved");
  assert.equal(alerts[0].severity, "critical");
  assert.equal(alerts[0].dedupe_key, "adjustment:adj_cb:approved");
  assert.equal(alerts[0].status, "sent");
  const eventRow = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_chargeback'");
  assert.equal(eventRow.status, "completed");
  assert.equal(eventRow.result, "revoked_chargeback");
  assert.equal(eventRow.license_id, "WBA-2026-0001");
});

test("approved refund on a renewal transaction revokes the original licence via ledger; refund without licence needs review", async () => {
  const h = setup();
  await buyInitial(h);
  h.clock.advance(86_400_000 * 365);
  addRenewalTx(h, "txn_2");
  await post(h, makeEvent("transaction.completed", { id: "txn_2" }, {
    eventId: "evt_renewal_2",
    occurredAt: "2027-12-30T12:05:00.000Z",
  }));
  assert.equal(buyerEmails(h).length, 2);

  h.clock.advanceHours(24);
  const refund = await post(h, makeEvent("adjustment.created", makeAdjustment({
    id: "adj_renewal_refund",
    action: "refund",
    status: "approved",
    transaction_id: "txn_2",
    reason: "customer_request",
  }), { eventId: "evt_refund_renewal", occurredAt: "2027-12-31T12:05:00.000Z" }));
  assert.equal(refund.status, 200);
  assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM licenses").n, 1);
  const license = licenseRow(h);
  assert.equal(license.status, "revoked");
  assert.equal(license.revoked_reason, "refund:customer_request");
  assert.equal(license.revoked_adjustment_id, "adj_renewal_refund");
  assert.deepEqual(h.paddle.cancelCalls, ["sub_1"]);
  assert.equal(buyerEmails(h).length, 3);
  assert.match(buyerEmails(h)[2].subject, /revoked after refund/);
  let alerts = alertRows(h);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].kind, "adjustment_approved");
  assert.equal(alerts[0].severity, "warning");
  assert.equal(alerts[0].dedupe_key, "adjustment:adj_renewal_refund:approved");

  h.clock.advanceHours(1);
  const orphan = await post(h, makeEvent("adjustment.created", makeAdjustment({
    id: "adj_orphan",
    action: "refund",
    status: "approved",
    transaction_id: "txn_manual_unknown",
  }), { eventId: "evt_refund_orphan", occurredAt: "2027-12-31T13:05:00.000Z" }));
  assert.equal(orphan.status, 200);
  assert.deepEqual(await orphan.json(), { ok: true, status: "needs_review" });
  assert.equal(buyerEmails(h).length, 3);
  alerts = alertRows(h);
  assert.equal(alerts.length, 2);
  const review = alerts.find((row) => row.dedupe_key === "needs_review:evt_refund_orphan");
  assert.equal(review.kind, "needs_review");
  assert.match(review.body, /no automatically issued license/);
  const eventRow = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_refund_orphan'");
  assert.equal(eventRow.status, "needs_review");
  assert.equal(licenseRow(h).status, "revoked");
});

test("chargeback warnings alert only, reversals need review without reinstating, and pending/rejected/credit are no-ops", async () => {
  const h = setup();
  await buyInitial(h);

  const warning = await post(h, makeEvent("adjustment.created", makeAdjustment({
    id: "adj_warn",
    action: "chargeback_warning",
    status: "approved",
    transaction_id: "txn_1",
  }), { eventId: "evt_cb_warning", occurredAt: "2027-01-01T10:00:00.000Z" }));
  assert.equal(warning.status, 200);
  assert.equal(licenseRow(h).status, "active");
  let alerts = alertRows(h);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].kind, "chargeback_warning");
  assert.equal(alerts[0].severity, "critical");
  assert.equal(alerts[0].dedupe_key, "chargeback_warning:adj_warn");
  assert.equal(buyerEmails(h).length, 1);

  const chargeback = await post(h, makeEvent("adjustment.created", makeAdjustment({
    id: "adj_cb2",
    action: "chargeback",
    status: "approved",
    transaction_id: "txn_1",
  }), { eventId: "evt_cb_2", occurredAt: "2027-01-02T10:00:00.000Z" }));
  assert.equal(chargeback.status, 200);
  assert.equal(licenseRow(h).status, "revoked");
  assert.equal(buyerEmails(h).length, 2);
  alerts = alertRows(h);
  assert.equal(alerts.length, 2);

  const reverse = await post(h, makeEvent("adjustment.updated", makeAdjustment({
    id: "adj_cb2",
    action: "chargeback_reverse",
    status: "approved",
    transaction_id: "txn_1",
  }), { eventId: "evt_cb_reverse", occurredAt: "2027-01-03T10:00:00.000Z" }));
  assert.equal(reverse.status, 200);
  assert.deepEqual(await reverse.json(), { ok: true, status: "needs_review" });
  assert.equal(licenseRow(h).status, "revoked");
  assert.equal(buyerEmails(h).length, 2);
  alerts = alertRows(h);
  assert.equal(alerts.length, 3);
  const reverseAlert = alerts.find((row) => row.dedupe_key === "needs_review:evt_cb_reverse");
  assert.equal(reverseAlert.severity, "critical");
  assert.equal(reverseAlert.kind, "needs_review");

  const reversedStatus = await post(h, makeEvent("adjustment.updated", makeAdjustment({
    id: "adj_cb2",
    action: "chargeback",
    status: "reversed",
    transaction_id: "txn_1",
  }), { eventId: "evt_cb_reversed_status", occurredAt: "2027-01-04T10:00:00.000Z" }));
  assert.equal(reversedStatus.status, 200);
  assert.equal((await reversedStatus.json()).status, "needs_review");
  assert.equal(licenseRow(h).status, "revoked");
  alerts = alertRows(h);
  assert.equal(alerts.length, 4);

  for (const [eventId, adjustment, occurredAt] of [
    ["evt_refund_pending", makeAdjustment({ id: "adj_pending", status: "pending_approval", action: "refund" }), "2027-01-05T10:00:00.000Z"],
    ["evt_refund_rejected", makeAdjustment({ id: "adj_rejected", status: "rejected", action: "refund" }), "2027-01-06T10:00:00.000Z"],
    ["evt_credit", makeAdjustment({ id: "adj_credit", status: "approved", action: "credit" }), "2027-01-07T10:00:00.000Z"],
  ]) {
    const res = await post(h, makeEvent("adjustment.updated", adjustment, { eventId, occurredAt }));
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { ok: true });
    const row = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = ?", eventId);
    assert.equal(row.status, "completed");
    assert.equal(row.result, "ignored_adjustment");
  }
  assert.equal(alertRows(h).length, 4);
  assert.equal(buyerEmails(h).length, 2);
  assert.equal(licenseRow(h).status, "revoked");
});

test("unknown event types return 200 and are recorded as ignored_unknown_event with no alert", async () => {
  const h = setup();
  const res = await post(h, makeEvent("customer.updated", { id: "ctm_1" }, { eventId: "evt_unknown" }));
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true });
  const row = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_unknown'");
  assert.equal(row.status, "completed");
  assert.equal(row.result, "ignored_unknown_event");
  assert.equal(alertRows(h).length, 0);
  assert.equal(buyerEmails(h).length, 0);
  assert.equal(h.mail.attempts.length, 0);
});

test("Paddle API failure and DB insert failure return 500 with failed event and redacted error", async () => {
  {
    const h = setup();
    h.paddle.failTransaction(true);
    const res = await buyInitial(h);
    assert.equal(res.status, 500);
    assert.deepEqual(await res.json(), { error: "processing failed" });
    const row = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_initial'");
    assert.equal(row.status, "failed");
    assert.match(row.error, /Paddle API 500/);
    assert.match(row.error, /\[redacted/);
    assert.doesNotMatch(row.error, /pdl_live_apikey_test_secret_value|re_test_secret_value|Bearer pdl/);
    assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM licenses").n, 0);
    assert.equal(buyerEmails(h).length, 0);
  }
  {
    const h = setup();
    h.db.failWhen = (sql) => (sql.startsWith("INSERT INTO licenses")
      ? "D1 insert failed Authorization: Bearer pdl_live_apikey_test_secret_value re_test_secret_value"
      : false);
    const res = await buyInitial(h);
    assert.equal(res.status, 500);
    const row = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_initial'");
    assert.equal(row.status, "failed");
    assert.doesNotMatch(row.error, /pdl_live_apikey_test_secret_value|re_test_secret_value|Bearer pdl/);
    assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM licenses").n, 0);
    assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM license_transactions").n, 0);
    assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM alerts").n, 0);
  }
});

test("admin alert send failure does not roll back business state and is surfaced by health", async () => {
  const h = setup();
  await buyInitial(h);
  h.clock.advanceHours(24);
  h.mail.failNext(1);
  const res = await post(h, makeEvent("subscription.canceled", makeSubscription({ status: "canceled" }), {
    eventId: "evt_cancel_alert_fail",
    occurredAt: "2026-12-31T12:00:00.000Z",
  }));
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true });
  assert.equal(licenseRow(h).status, "canceled");
  assert.equal(buyerEmails(h).length, 1);
  const alerts = alertRows(h);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].status, "failed");
  assert.equal(alerts[0].attempts, 1);
  assert.match(alerts[0].last_error, /\[redacted_paddle\]/);
  assert.doesNotMatch(alerts[0].last_error, /re_test_secret_value|pdl_live_apikey_test_secret_value/);
  const eventRow = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_cancel_alert_fail'");
  assert.equal(eventRow.status, "completed");
  assert.equal(eventRow.error, null);

  h.mail.failAlways(true);
  const health = await handleHealth(h.env, h.deps);
  assert.equal(health.status, 200);
  const body = await health.json();
  assert.equal(body.ok, false);
  assert.equal(body.status, "degraded");
  assert.ok(body.backlog.alerts_unsent >= 1);
});

test("logs, errors, alerts and responses never contain secrets, raw custom data or raw webhook bodies", async () => {
  const originalError = console.error;
  const logged = [];
  console.error = (...args) => {
    logged.push(args.map((value) => (value instanceof Error ? value.message : String(value))).join(" "));
  };
  try {
    // Alert/needs_review path: raw custom data must not leak.
    {
      const h = setup({
        transactions: {
          txn_1: makeTransaction({
            custom_data: {
              terms_version: "2026-12-27",
              raw_body_secret_marker: "RAW_BODY_MARKER_XYZ",
            },
          }),
        },
      });
      const event = makeEvent("transaction.completed", { id: "txn_1" }, { eventId: "evt_redact_1" });
      const res = await buyInitial(h);
      assert.equal(res.status, 200);
      const resText = await res.text();
      assert.doesNotMatch(resText, /RAW_BODY_MARKER_XYZ|pdl_live_apikey_test_secret_value|re_test_secret_value|pdl_ntfset_test_webhook_secret_value/);
      const alerts = alertRows(h);
      assert.equal(alerts.length, 1);
      for (const alert of alerts) {
        assert.doesNotMatch(`${alert.subject}\n${alert.body}`, /RAW_BODY_MARKER_XYZ|pdl_live_apikey_test_secret_value|re_test_secret_value|pdl_ntfset_test_webhook_secret_value/);
      }
      for (const sent of h.mail.sent) {
        assert.doesNotMatch(`${sent.subject}\n${sent.text}\n${sent.html}`, /RAW_BODY_MARKER_XYZ|pdl_live_apikey_test_secret_value|re_test_secret_value|pdl_ntfset_test_webhook_secret_value/);
      }
      const eventRow = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_initial'");
      assert.ok(eventRow);
      assert.doesNotMatch(String(eventRow.error), /RAW_BODY_MARKER_XYZ|pdl_live_apikey_test_secret_value|re_test_secret_value/);
    }
    // Failure path: provider errors with credentials are redacted before storage/logging.
    {
      const h = setup();
      h.paddle.failTransaction(true, `Paddle API 500: Bearer pdl_live_apikey_test_secret_value re_test_secret_value ${TEST_WEBHOOK_SECRET}`);
      const res = await buyInitial(h);
      assert.equal(res.status, 500);
      const resText = await res.text();
      assert.doesNotMatch(resText, /pdl_live_apikey_test_secret_value|re_test_secret_value|pdl_ntfset_test_webhook_secret_value/);
      const row = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_initial'");
      assert.doesNotMatch(`${row.error}`, /pdl_live_apikey_test_secret_value|re_test_secret_value|pdl_ntfset_test_webhook_secret_value/);
    }
    const allLogs = logged.join("\n");
    assert.doesNotMatch(allLogs, /RAW_BODY_MARKER_XYZ|pdl_live_apikey_test_secret_value|re_test_secret_value|pdl_ntfset_test_webhook_secret_value/);
  } finally {
    console.error = originalError;
  }
});

test("missing or mismatched subscription/customer links need review and never create duplicate licences", async () => {
  // Orphan transaction.payment_failed subscription -> needs_review alert.
  {
    const h = setup();
    await buyInitial(h);
    const res = await post(h, makeEvent("transaction.payment_failed", {
      id: "txn_orphan_dunning",
      subscription_id: "sub_orphan",
      customer_id: "ctm_1",
    }, { eventId: "evt_orphan_dunning", occurredAt: "2027-01-01T10:00:00.000Z" }));
    assert.equal(res.status, 200);
    assert.equal((await res.json()).status, "needs_review");
    assert.equal(alertRows(h).length, 1);
    assert.equal(alertRows(h)[0].dedupe_key, "needs_review:evt_orphan_dunning");
  }
  // Subscription event with no matching licence -> needs_review alert, no licence created.
  {
    const h = setup();
    const res = await post(h, makeEvent("subscription.updated", makeSubscription({ id: "sub_unknown" }), {
      eventId: "evt_sub_unknown",
      occurredAt: "2027-01-01T10:00:00.000Z",
    }));
    assert.equal(res.status, 200);
    assert.equal((await res.json()).status, "needs_review");
    assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM licenses").n, 0);
    assert.equal(alertRows(h).length, 1);
    assert.match(alertRows(h)[0].body, /No license found for subscription sub_unknown/);
  }
  // Renewal transaction for another customer on the same subscription -> needs_review, no extension/email.
  {
    const h = setup();
    await buyInitial(h);
    addRenewalTx(h, "txn_2", { customer_id: "ctm_other" });
    h.clock.advance(86_400_000 * 365);
    const res = await post(h, makeEvent("transaction.completed", { id: "txn_2" }, {
      eventId: "evt_renewal_wrong_customer",
      occurredAt: "2027-12-30T12:05:00.000Z",
    }));
    assert.equal(res.status, 200);
    assert.equal((await res.json()).status, "needs_review");
    assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM licenses").n, 1);
    assert.equal(licenseRow(h).term_end, "2027-12-29");
    assert.equal(buyerEmails(h).length, 1);
    const alerts = alertRows(h);
    assert.equal(alerts.length, 1);
    assert.match(alerts[0].body, /Customer mismatch/);
  }
  // Subscription-id-less subscription-origin transaction is not treated as a first purchase.
  {
    const h = setup({
      transactions: {
        txn_recurring: makeTransaction({ id: "txn_recurring", subscription_id: null, origin: "subscription_recurring" }),
      },
    });
    const res = await post(h, makeEvent("transaction.completed", { id: "txn_recurring" }, {
      eventId: "evt_recurring_no_sub",
      occurredAt: "2027-01-01T10:00:00.000Z",
    }));
    assert.equal(res.status, 200);
    assert.equal((await res.json()).status, "needs_review");
    assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM licenses").n, 0);
    assert.equal(alertRows(h).length, 1);
  }
  // Legacy licence with NULL price_id can renew using an allowlisted (grandfathered) price.
  // (See also concurrency/revocation regression tests below.)
  {
    const h = setup({ transactions: { txn_legacy: makeTransaction({ id: "txn_legacy" }) } });
    await buyInitial(h, { txId: "txn_legacy", eventId: "evt_legacy_initial" });
    h.db.rawRun("UPDATE licenses SET price_id = NULL, paddle_customer_id = NULL WHERE paddle_transaction_id = 'txn_legacy'");
    h.clock.advance(86_400_000 * 365);
    addRenewalTx(h, "txn_legacy_renewal", {
      items: [{ price: { id: LEGACY_PRICE_ID }, quantity: 1 }],
    });
    const res = await post(h, makeEvent("transaction.completed", { id: "txn_legacy_renewal" }, {
      eventId: "evt_legacy_renewal",
      occurredAt: "2027-12-30T12:05:00.000Z",
    }));
    assert.equal(res.status, 200);
    assert.equal(licenseRow(h).term_end, "2028-12-29");
    assert.equal(licenseRow(h).price_id, LEGACY_PRICE_ID);
    assert.equal(licenseRow(h).paddle_customer_id, "ctm_1");
    assert.equal(buyerEmails(h).length, 2);
  }
});

test("concurrent revocation after renewal read keeps revoked terminal: no extension, ledger noted, no renewal email", async () => {
  const h = setup();
  await buyInitial(h);
  addRenewalTx(h, "txn_2");
  h.clock.advance(86_400_000 * 365);
  let revoked = false;
  h.db.afterQuery = async (sql, params, result) => {
    if (!revoked && sql.startsWith("SELECT * FROM licenses WHERE paddle_subscription_id") && Array.isArray(result) && result.length === 1 && result[0].status === "active") {
      revoked = true;
      h.db.rawRun(
        "UPDATE licenses SET status = 'revoked', revoked_at = ?, revoked_reason = ?, status_reason = ?, status_updated_at = ? WHERE license_id = ?",
        "2027-12-30T12:00:00.000Z", "refund:concurrent", "refund:concurrent", "2027-12-30T12:00:00.000Z", result[0].license_id,
      );
    }
  };
  const res = await post(h, makeEvent("transaction.completed", { id: "txn_2" }, {
    eventId: "evt_renewal_race_read",
    occurredAt: "2027-12-30T12:05:00.000Z",
  }));
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true, status: "needs_review" });
  const license = licenseRow(h);
  assert.equal(license.status, "revoked");
  assert.equal(license.revoked_reason, "refund:concurrent");
  assert.equal(license.term_end, "2027-12-29");
  assert.doesNotMatch(license.certificate_text, /Latest renewal/);
  assert.equal(buyerEmails(h).length, 1);
  const ledger = ledgerRows(h);
  assert.equal(ledger.length, 2);
  const noted = ledger.find((row) => row.transaction_id === "txn_2");
  assert.equal(noted.kind, "renewal");
  assert.equal(noted.email_sent_at, null);
  assert.equal(noted.email_kind, null);
  const alerts = alertRows(h);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].kind, "needs_review");
  assert.equal(alerts[0].severity, "critical");
  assert.equal(alerts[0].dedupe_key, "needs_review:evt_renewal_race_read");
  assert.equal(h.db.rawGet("SELECT status FROM webhook_events WHERE event_id = 'evt_renewal_race_read'").status, "needs_review");
});

test("concurrent revocation after renewal write prevents certificate regeneration and renewal email", async () => {
  const h = setup();
  await buyInitial(h);
  addRenewalTx(h, "txn_2");
  h.clock.advance(86_400_000 * 365);
  let revoked = false;
  h.db.afterQuery = async (sql, params, result) => {
    if (!revoked && sql.includes("term_end = CASE WHEN term_end >= ?") && result?.meta?.changes === 1) {
      revoked = true;
      h.db.rawRun(
        "UPDATE licenses SET status = 'revoked', revoked_at = ?, revoked_reason = ?, status_reason = ?, status_updated_at = ? WHERE paddle_subscription_id = 'sub_1'",
        "2027-12-30T12:00:00.000Z", "chargeback:concurrent", "chargeback:concurrent", "2027-12-30T12:00:00.000Z",
      );
    }
  };
  const res = await post(h, makeEvent("transaction.completed", { id: "txn_2" }, {
    eventId: "evt_renewal_race_write",
    occurredAt: "2027-12-30T12:05:00.000Z",
  }));
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true, status: "needs_review" });
  const license = licenseRow(h);
  assert.equal(license.status, "revoked");
  assert.equal(license.revoked_reason, "chargeback:concurrent");
  // The guarded write extended the term before revocation won, but the certificate was not regenerated and no email was sent.
  assert.doesNotMatch(license.certificate_text, /Latest renewal/);
  assert.doesNotMatch(license.certificate_html, /Latest renewal/);
  assert.equal(buyerEmails(h).length, 1);
  const noted = ledgerRows(h).find((row) => row.transaction_id === "txn_2");
  assert.equal(noted.email_sent_at, null);
  assert.equal(noted.email_kind, null);
  const alerts = alertRows(h);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].kind, "needs_review");
  assert.equal(alerts[0].severity, "critical");
  assert.equal(alerts[0].dedupe_key, "needs_review:evt_renewal_race_write");
});

test("two concurrent renewals with different periods converge on max term_end and neither sends a stale certificate", async () => {
  const h = setup();
  await buyInitial(h);
  h.clock.advance(86_400_000 * 365 + 5 * 60_000);
  // txn_A has the shorter period but reads the licence first and is paused mid-flight.
  addRenewalTx(h, "txn_A", {
    billing_period: {
      starts_at: "2027-12-30T00:00:00.000Z",
      ends_at: "2028-06-01T00:00:00.000Z",
    },
  });
  addRenewalTx(h, "txn_B", {
    billing_period: {
      starts_at: "2027-12-30T00:00:00.000Z",
      ends_at: "2028-12-30T00:00:00.000Z",
    },
  });
  let releaseGate;
  const gate = new Promise((resolve) => { releaseGate = resolve; });
  let signalPaused;
  const paused = new Promise((resolve) => { signalPaused = resolve; });
  let pausedOnce = false;
  h.db.afterQuery = async (sql, params, result) => {
    if (!pausedOnce && sql.startsWith("SELECT * FROM licenses WHERE paddle_subscription_id") && Array.isArray(result) && result.length === 1 && result[0].status === "active") {
      pausedOnce = true;
      // Let the test start the second renewal only after the first read completed.
      signalPaused();
      await gate;
    }
  };
  const firstPromise = post(h, makeEvent("transaction.completed", { id: "txn_A" }, {
    eventId: "evt_renewal_A",
    occurredAt: "2027-12-30T12:05:00.000Z",
  }));
  await paused;
  const second = await post(h, makeEvent("transaction.completed", { id: "txn_B" }, {
    eventId: "evt_renewal_B",
    occurredAt: "2027-12-30T12:06:00.000Z",
  }));
  assert.equal(second.status, 200);
  assert.deepEqual(await second.json(), { ok: true });
  releaseGate();
  const first = await firstPromise;
  assert.equal(first.status, 200);
  assert.deepEqual(await first.json(), { ok: true });

  assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM licenses").n, 1);
  const license = licenseRow(h);
  assert.equal(license.status, "active");
  assert.equal(license.term_end, "2028-12-29");
  assert.match(license.certificate_text, /Term:\s+2026-12-30 to 2028-12-29 \(24 months\)/);
  assert.doesNotMatch(license.certificate_text, /2028-05-31/);

  const renewals = ledgerRows(h).filter((row) => row.kind === "renewal");
  assert.equal(renewals.length, 2);
  assert.deepEqual(
    renewals.map((row) => [row.transaction_id, row.period_end, Boolean(row.email_sent_at), row.email_kind]).sort(),
    [
      ["txn_A", "2028-05-31", true, "renewal"],
      ["txn_B", "2028-12-29", true, "renewal"],
    ],
  );

  const emails = buyerEmails(h);
  assert.equal(emails.length, 3);
  for (const txnId of ["txn_A", "txn_B"]) {
    const email = emails.find((message) => String(message.text).includes(`Renewal reference:  ${txnId}`));
    assert.ok(email, `missing renewal email for ${txnId}`);
    assert.equal(email.attachments.length, 2);
    const cert = decodeFirstAttachment(email);
    assert.match(cert, /Term:\s+2026-12-30 to 2028-12-29 \(24 months\)/);
    assert.match(cert, new RegExp(`Latest renewal:\\s+${txnId} `));
    assert.doesNotMatch(cert, /2028-05-31/);
    assert.match(email.text, /2026-12-30 to 2028-12-29 \(24 months\)/);
  }
  assert.equal(alertRows(h).length, 0);
});

test("subscription and dunning status writes racing a revocation never overwrite revoked and emit no alert", async () => {
  // subscription.canceled racing a revocation.
  {
    const h = setup();
    await buyInitial(h);
    h.clock.advanceHours(24);
    let revoked = false;
    h.db.afterQuery = async (sql, params, result) => {
      if (!revoked && sql.startsWith("SELECT * FROM licenses WHERE paddle_subscription_id") && Array.isArray(result) && result.length === 1) {
        revoked = true;
        h.db.rawRun(
          "UPDATE licenses SET status = 'revoked', revoked_at = ?, revoked_reason = ?, status_reason = ?, status_updated_at = ? WHERE license_id = ?",
          "2026-12-31T12:00:00.000Z", "refund:concurrent", "refund:concurrent", "2026-12-31T12:00:00.000Z", result[0].license_id,
        );
      }
    };
    const res = await post(h, makeEvent("subscription.canceled", makeSubscription({ status: "canceled" }), {
      eventId: "evt_cancel_race",
      occurredAt: "2026-12-31T12:00:00.000Z",
    }));
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { ok: true });
    const license = licenseRow(h);
    assert.equal(license.status, "revoked");
    assert.equal(license.revoked_reason, "refund:concurrent");
    assert.equal(alertRows(h).length, 0);
    assert.equal(buyerEmails(h).length, 1);
    const eventRow = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_cancel_race'");
    assert.equal(eventRow.status, "completed");
    assert.equal(eventRow.result, "ignored_revoked");
  }
  // transaction.payment_failed racing a revocation.
  {
    const h = setup();
    await buyInitial(h);
    h.clock.advanceHours(24);
    let revoked = false;
    h.db.afterQuery = async (sql, params, result) => {
      if (!revoked && sql.startsWith("SELECT * FROM licenses WHERE paddle_subscription_id") && Array.isArray(result) && result.length === 1) {
        revoked = true;
        h.db.rawRun(
          "UPDATE licenses SET status = 'revoked', revoked_at = ?, revoked_reason = ?, status_reason = ?, status_updated_at = ? WHERE license_id = ?",
          "2026-12-31T12:00:00.000Z", "chargeback:concurrent", "chargeback:concurrent", "2026-12-31T12:00:00.000Z", result[0].license_id,
        );
      }
    };
    const res = await post(h, makeEvent("transaction.payment_failed", {
      id: "txn_dunning_race",
      subscription_id: "sub_1",
      customer_id: "ctm_1",
    }, { eventId: "evt_dunning_race", occurredAt: "2026-12-31T12:00:00.000Z" }));
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { ok: true });
    const license = licenseRow(h);
    assert.equal(license.status, "revoked");
    assert.equal(license.revoked_reason, "chargeback:concurrent");
    assert.equal(alertRows(h).length, 0);
    const eventRow = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_dunning_race'");
    assert.equal(eventRow.status, "completed");
    assert.equal(eventRow.result, "ignored_revoked");
  }
});

test("adjustment racing a concurrent revocation returns handled already_revoked without failing, alert duplication or email", async () => {
  const h = setup();
  await buyInitial(h);
  h.clock.advanceHours(1);
  let revoked = false;
  // Inject the concurrent winner after findLicenseForTransaction read the active row but
  // before revokeForAdjustment's guarded UPDATE runs.
  h.db.afterQuery = async (sql, params, result) => {
    if (!revoked && sql.startsWith("SELECT * FROM licenses WHERE license_id = ?") && result?.status === "active") {
      revoked = true;
      h.db.rawRun(
        "UPDATE licenses SET status = 'revoked', revoked_at = ?, revoked_reason = ?, revoked_adjustment_id = ?, status_reason = ?, status_updated_at = ? WHERE license_id = ?",
        "2026-12-30T12:10:00.000Z", "refund:concurrent", "adj_race", "refund:concurrent", "2026-12-30T12:10:00.000Z", result.license_id,
      );
    }
  };
  const res = await post(h, makeEvent("adjustment.created", makeAdjustment({
    id: "adj_race",
    action: "refund",
    status: "approved",
    transaction_id: "txn_1",
    reason: "same adjustment concurrent delivery",
  }), { eventId: "evt_refund_race", occurredAt: "2026-12-30T13:00:00.000Z" }));
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true });

  const license = licenseRow(h);
  assert.equal(license.status, "revoked");
  assert.equal(license.revoked_reason, "refund:concurrent");
  assert.equal(license.revoked_adjustment_id, "adj_race");

  const eventRow = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_refund_race'");
  assert.equal(eventRow.status, "completed");
  assert.equal(eventRow.error, null);
  assert.equal(eventRow.result, "already_revoked");
  assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM webhook_events WHERE status = 'failed'").n, 0);

  const alerts = alertRows(h);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].kind, "adjustment_approved");
  assert.equal(alerts[0].dedupe_key, "adjustment:adj_race:approved");
  assert.equal(alerts[0].status, "sent");

  // Only the initial purchase email exists; the losing concurrent delivery sends no duplicate revocation email.
  assert.equal(buyerEmails(h).length, 1);
  assert.match(buyerEmails(h)[0].subject, /certificate and next steps/);
  assert.deepEqual(h.paddle.cancelCalls, []);
});

test("initial email failure followed by revocation: event retry and duplicate completed replay never send the certificate", async () => {
  // Retry of a failed initial transaction.completed after a refund revoked the pending licence.
  {
    const h = setup();
    h.mail.failNext(1);
    const event = makeEvent("transaction.completed", { id: "txn_1" }, { eventId: "evt_initial", occurredAt: INITIAL_OCCURRED });
    const failed = await post(h, event);
    assert.equal(failed.status, 500);
    let license = licenseRow(h);
    assert.equal(license.status, "pending");
    assert.equal(license.email_sent_at, null);
    assert.equal(buyerEmails(h).length, 0);

    h.clock.advanceHours(1);
    const refund = await post(h, makeEvent("adjustment.created", makeAdjustment({
      id: "adj_refund_pending",
      action: "refund",
      status: "approved",
      transaction_id: "txn_1",
    }), { eventId: "evt_refund_pending", occurredAt: "2026-12-30T13:00:00.000Z" }));
    assert.equal(refund.status, 200);
    license = licenseRow(h);
    assert.equal(license.status, "revoked");
    assert.equal(license.status, "revoked");
    assert.equal(license.email_sent_at, null);
    assert.equal(buyerEmails(h).length, 1);
    assert.match(buyerEmails(h)[0].subject, /revoked after refund/);
    assert.equal(buyerEmails(h)[0].attachments, undefined);
    const alertCountAfterRefund = alertRows(h).length;

    h.clock.advanceMinutes(1);
    const retry = await post(h, event);
    assert.equal(retry.status, 200);
    assert.deepEqual(await retry.json(), { ok: true });
    license = licenseRow(h);
    assert.equal(license.status, "revoked");
    assert.equal(license.email_sent_at, null);
    assert.equal(buyerEmails(h).length, 1);
    assert.equal(alertRows(h).length, alertCountAfterRefund);
    const eventRow = h.db.rawGet("SELECT * FROM webhook_events WHERE event_id = 'evt_initial'");
    assert.equal(eventRow.status, "completed");
    assert.equal(eventRow.result, "skipped_revoked");
    assert.equal(h.db.rawGet("SELECT email_sent_at FROM license_transactions WHERE transaction_id = 'txn_1'").email_sent_at, null);

    // A duplicate completed delivery also skips the revoked licence.
    const duplicate = await post(h, event);
    assert.equal(duplicate.status, 200);
    assert.deepEqual(await duplicate.json(), { ok: true, duplicate: true });
    assert.equal(licenseRow(h).status, "revoked");
    assert.equal(buyerEmails(h).length, 1);
  }
  // Duplicate completed path directly (webhook row already completed while email was unsent).
  {
    const h = setup();
    h.mail.failNext(1);
    const event = makeEvent("transaction.completed", { id: "txn_1" }, { eventId: "evt_initial", occurredAt: INITIAL_OCCURRED });
    assert.equal((await post(h, event)).status, 500);
    h.db.rawRun("UPDATE webhook_events SET status = 'completed', error = NULL WHERE event_id = 'evt_initial'");
    h.clock.advanceHours(1);
    await post(h, makeEvent("adjustment.created", makeAdjustment({
      id: "adj_refund_pending_2",
      action: "chargeback",
      status: "approved",
      transaction_id: "txn_1",
    }), { eventId: "evt_chargeback_pending", occurredAt: "2026-12-30T13:00:00.000Z" }));
    assert.equal(licenseRow(h).status, "revoked");
    assert.equal(buyerEmails(h).length, 1);
    const duplicate = await post(h, event);
    assert.equal(duplicate.status, 200);
    assert.deepEqual(await duplicate.json(), { ok: true, duplicate: true });
    assert.equal(licenseRow(h).status, "revoked");
    assert.equal(licenseRow(h).email_sent_at, null);
    assert.equal(buyerEmails(h).length, 1);
  }
});

test("alert subject and body redact free-form adjustment reasons (PII and credentials)", async () => {
  const h = setup();
  await buyInitial(h);
  h.clock.advanceHours(1);
  const rawReason = "customer buyer@example.com Bearer pdl_live_apikey_test_secret_value re_test_secret_value";
  const res = await post(h, makeEvent("adjustment.created", makeAdjustment({
    id: "adj_redact_reason",
    action: "refund",
    status: "approved",
    transaction_id: "txn_1",
    reason: rawReason,
  }), { eventId: "evt_redact_reason", occurredAt: "2026-12-30T13:00:00.000Z" }));
  assert.equal(res.status, 200);
  const alerts = alertRows(h);
  assert.equal(alerts.length, 1);
  const combined = `${alerts[0].subject}\n${alerts[0].body}`;
  assert.doesNotMatch(combined, /buyer@example\.com|pdl_live_apikey_test_secret_value|re_test_secret_value/);
  assert.match(combined, /\[redacted_email\]/);
  assert.match(combined, /Reason: customer \[redacted_email\]/);
  assert.doesNotMatch(licenseRow(h).revoked_reason, /buyer@example\.com|pdl_live_apikey_test_secret_value|re_test_secret_value/);
  const sentAlert = h.mail.sent.find((message) => message.to === "sales@codeblinders.dev");
  assert.ok(sentAlert);
  assert.doesNotMatch(`${sentAlert.subject}\n${sentAlert.text}\n${sentAlert.html}`, /buyer@example\.com|pdl_live_apikey_test_secret_value|re_test_secret_value/);
});
