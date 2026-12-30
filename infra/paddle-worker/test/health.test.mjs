import test from "node:test";
import assert from "node:assert/strict";
import worker, { handleHealth } from "../src/index.js";
import { createFakeD1 } from "./helpers/fake-d1.mjs";
import { createFakeMail } from "./helpers/fake-mail.mjs";
import { createClock } from "./helpers/clock.mjs";
import { BASE_ENV } from "./helpers/fixtures.mjs";

function setupHealth(options = {}) {
  const db = options.db || createFakeD1();
  const mail = options.mail || createFakeMail();
  const clock = createClock(options.clockIso || "2026-12-30T12:00:00.000Z");
  const env = { ...BASE_ENV, DB: db, ...(options.env || {}) };
  const deps = { db, mail, clock };
  return { db, mail, clock, env, deps };
}

function insertEvent(db, values) {
  const row = {
    event_id: "evt_x",
    event_type: "transaction.completed",
    received_at: "2026-12-30T12:00:00.000Z",
    processed_at: "2026-12-30T12:00:00.000Z",
    status: "failed",
    error: "reason",
    occurred_at: "2026-12-30T12:00:00.000Z",
    attempts: 1,
    result: null,
    license_id: null,
    notified_at: null,
    ...values,
  };
  db.rawRun(
    `INSERT INTO webhook_events (event_id, event_type, received_at, processed_at, status, error, occurred_at, attempts, result, license_id, notified_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    row.event_id, row.event_type, row.received_at, row.processed_at, row.status, row.error,
    row.occurred_at, row.attempts, row.result, row.license_id, row.notified_at,
  );
}

test("clean health returns 200 ok with D1 check, zero backlog and no-store", async () => {
  const h = setupHealth();
  const res = await handleHealth(h.env, h.deps);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "no-store");
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.status, "ok");
  assert.equal(body.service, "webbotauth-license-api");
  assert.equal(body.time, "2026-12-30T12:00:00.000Z");
  assert.equal(body.checks.d1.ok, true);
  assert.equal(typeof body.checks.d1.latency_ms, "number");
  assert.ok(body.checks.d1.latency_ms >= 0);
  assert.deepEqual(body.backlog, { failed: 0, needs_review: 0, processing_stale: 0, alerts_unsent: 0 });
  assert.equal(h.mail.sent.length, 0);
  assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM alerts").n, 0);

  // Default worker route uses handleHealth and the same response shape.
  const routeRes = await worker.fetch(new Request("https://api.test/health"), h.env);
  assert.equal(routeRes.status, 200);
  assert.equal(routeRes.headers.get("cache-control"), "no-store");
  const routeBody = await routeRes.json();
  assert.equal(routeBody.status, "ok");
  assert.equal(routeBody.checks.d1.ok, true);
});

test("D1 failure returns 503 error without leaking internal error text", async () => {
  const db = createFakeD1();
  db.failWhen = (sql) => (sql.includes("SELECT 1 AS ok")
    ? "D1 internal failure: table licenses corrupted at secret_path pdl_live_apikey_test_secret_value"
    : false);
  const h = setupHealth({ db });
  const originalError = console.error;
  const logged = [];
  console.error = (...args) => logged.push(args.map(String).join(" "));
  try {
    const res = await handleHealth(h.env, h.deps);
    assert.equal(res.status, 503);
    assert.equal(res.headers.get("cache-control"), "no-store");
    const text = await res.text();
    assert.doesNotMatch(text, /corrupted|secret_path|pdl_live_apikey_test_secret_value|D1 internal/);
    const body = JSON.parse(text);
    assert.equal(body.ok, false);
    assert.equal(body.status, "error");
    assert.equal(body.code, "d1_unavailable");
    assert.equal(body.service, "webbotauth-license-api");
    assert.equal(body.checks.d1.ok, false);
    assert.deepEqual(body.backlog, { failed: 0, needs_review: 0, processing_stale: 0, alerts_unsent: 0 });
    assert.equal(h.mail.sent.length, 0);
    assert.doesNotMatch(logged.join("\n"), /pdl_live_apikey_test_secret_value/);
  } finally {
    console.error = originalError;
  }
});

test("failed and needs_review rows produce one digest alert, set notified_at and expose counts only", async () => {
  const h = setupHealth();
  insertEvent(h.db, {
    event_id: "evt_fail_1",
    status: "failed",
    error: "Paddle API 500: Bearer pdl_live_apikey_secret_123 buyer@example.com",
    license_id: "WBA-2026-0001",
  });
  insertEvent(h.db, {
    event_id: "evt_review_1",
    event_type: "subscription.updated",
    status: "needs_review",
    error: "Missing acceptance data: terms_hash",
  });
  insertEvent(h.db, {
    event_id: "evt_stale_1",
    status: "processing",
    received_at: "2026-12-30T11:40:00.000Z",
    error: null,
  });
  insertEvent(h.db, {
    event_id: "evt_fresh_processing",
    status: "processing",
    received_at: "2026-12-30T11:58:00.000Z",
    error: null,
  });
  insertEvent(h.db, {
    event_id: "evt_done_1",
    status: "completed",
    error: null,
  });

  const res = await handleHealth(h.env, h.deps);
  assert.equal(res.status, 200);
  const text = await res.text();
  for (const forbidden of [
    "evt_fail_1", "evt_review_1", "evt_stale_1", "WBA-2026-0001", "buyer@example.com",
    "pdl_live_apikey_secret_123", "Paddle API", "terms_hash", "SQL", "webhook_events",
  ]) {
    assert.ok(!text.includes(forbidden), `health response leaked ${forbidden}`);
  }
  const body = JSON.parse(text);
  assert.equal(body.ok, false);
  assert.equal(body.status, "degraded");
  assert.equal(body.checks.d1.ok, true);
  assert.deepEqual(body.backlog, { failed: 1, needs_review: 1, processing_stale: 1, alerts_unsent: 0 });

  assert.equal(h.mail.sent.length, 1);
  const digest = h.mail.sent[0];
  assert.equal(digest.to, "sales@codeblinders.dev");
  assert.match(digest.subject, /Health digest/);
  assert.match(digest.text, /evt_fail_1/);
  assert.match(digest.text, /evt_review_1/);
  assert.match(digest.text, /evt_stale_1/);
  assert.match(digest.text, /processing/);
  assert.doesNotMatch(digest.text, /buyer@example\.com|pdl_live_apikey_secret_123/);
  const alerts = h.db.rawAll("SELECT * FROM alerts ORDER BY id");
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].kind, "health_digest");
  assert.equal(alerts[0].status, "sent");
  assert.equal(alerts[0].attempts, 1);
  assert.match(alerts[0].dedupe_key, /^health_digest:2026-12-30:/);

  const notifiedFail = h.db.rawGet("SELECT notified_at FROM webhook_events WHERE event_id = 'evt_fail_1'");
  const notifiedReview = h.db.rawGet("SELECT notified_at FROM webhook_events WHERE event_id = 'evt_review_1'");
  const notifiedStale = h.db.rawGet("SELECT notified_at FROM webhook_events WHERE event_id = 'evt_stale_1'");
  assert.equal(notifiedFail.notified_at, "2026-12-30T12:00:00.000Z");
  assert.equal(notifiedReview.notified_at, "2026-12-30T12:00:00.000Z");
  assert.equal(notifiedStale.notified_at, "2026-12-30T12:00:00.000Z");

  // Same day/second call: no second alert or email while the notified set is unchanged.
  h.clock.advanceMinutes(1);
  const second = await handleHealth(h.env, h.deps);
  assert.equal(second.status, 200);
  const secondBody = await second.json();
  assert.deepEqual(secondBody.backlog, { failed: 1, needs_review: 1, processing_stale: 1, alerts_unsent: 0 });
  assert.equal(h.mail.sent.length, 1);
  assert.equal(h.db.rawGet("SELECT COUNT(*) AS n FROM alerts").n, 1);

  // Next UTC day: one new digest; old notified rows become eligible again after 24 h.
  h.clock.advanceHours(25);
  const third = await handleHealth(h.env, h.deps);
  assert.equal(third.status, 200);
  const thirdBody = await third.json();
  assert.deepEqual(thirdBody.backlog, { failed: 1, needs_review: 1, processing_stale: 2, alerts_unsent: 0 });
  assert.equal(h.mail.sent.length, 2);
  const allAlerts = h.db.rawAll("SELECT * FROM alerts ORDER BY id");
  assert.equal(allAlerts.length, 2);
  assert.match(allAlerts[1].dedupe_key, /^health_digest:2026-12-31:/);
});

test("digest send failure leaves notified_at unset, reports alerts_unsent and throttles retries to 5 minutes", async () => {
  const h = setupHealth();
  insertEvent(h.db, { event_id: "evt_fail_retry", status: "failed", error: "Paddle API 500" });
  h.mail.failAlways(true);
  const originalError = console.error;
  console.error = () => {};
  try {
    const first = await handleHealth(h.env, h.deps);
    assert.equal(first.status, 200);
    const firstBody = await first.json();
    assert.equal(firstBody.ok, false);
    assert.equal(firstBody.status, "degraded");
    assert.equal(firstBody.backlog.failed, 1);
    assert.ok(firstBody.backlog.alerts_unsent >= 1);
    assert.equal(h.mail.attempts.length, 1);
    const alert = h.db.rawGet("SELECT * FROM alerts WHERE kind = 'health_digest'");
    assert.equal(alert.status, "failed");
    assert.equal(alert.attempts, 1);
    assert.match(alert.last_error, /\[redacted\]/);
    assert.doesNotMatch(alert.last_error, /re_test_secret_value|pdl_live_apikey_test_secret_value/);
    assert.equal(h.db.rawGet("SELECT notified_at FROM webhook_events WHERE event_id = 'evt_fail_retry'").notified_at, null);

    // Within 5 minutes: no new send attempt.
    h.clock.advanceMinutes(1);
    const throttled = await handleHealth(h.env, h.deps);
    assert.equal(throttled.status, 200);
    const throttledBody = await throttled.json();
    assert.ok(throttledBody.backlog.alerts_unsent >= 1);
    assert.equal(h.mail.attempts.length, 1);

    // After 5 minutes: retry attempt happens (still failing).
    h.clock.advanceMinutes(4);
    const retried = await handleHealth(h.env, h.deps);
    assert.equal(retried.status, 200);
    assert.equal(h.mail.attempts.length, 2);
    assert.equal(h.db.rawGet("SELECT attempts FROM alerts WHERE kind = 'health_digest'").attempts, 2);

    // Transport recovers; after throttle window the failed digest is retried and sent.
    h.mail.failAlways(false);
    h.clock.advanceMinutes(5);
    const recovered = await handleHealth(h.env, h.deps);
    assert.equal(recovered.status, 200);
    const recoveredBody = await recovered.json();
    assert.equal(recoveredBody.backlog.failed, 1);
    assert.equal(recoveredBody.backlog.alerts_unsent, 0);
    assert.equal(recoveredBody.ok, false);
    assert.equal(recoveredBody.status, "degraded");
    assert.equal(h.mail.sent.length, 1);
    assert.equal(h.db.rawGet("SELECT status FROM alerts WHERE kind = 'health_digest'").status, "sent");
    assert.equal(
      h.db.rawGet("SELECT notified_at FROM webhook_events WHERE event_id = 'evt_fail_retry'").notified_at,
      h.clock.now().toISOString(),
    );
  } finally {
    console.error = originalError;
  }
});

test("pending outbox alerts surface in backlog and are retried by health", async () => {
  const h = setupHealth();
  h.db.rawRun(
    "INSERT INTO alerts (dedupe_key, kind, severity, subject, body, status, created_at) VALUES (?, ?, ?, ?, ?, 'pending', ?)",
    "manual:test", "manual", "warning", "Manual test alert", "Body", "2026-12-29T12:00:00.000Z",
  );
  const res = await handleHealth(h.env, h.deps);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.backlog.alerts_unsent, 0);
  const alert = h.db.rawGet("SELECT * FROM alerts WHERE dedupe_key = 'manual:test'");
  assert.equal(alert.status, "sent");
  const sentSubjects = h.mail.sent.map((message) => message.subject);
  assert.ok(sentSubjects.some((subject) => subject.includes("Manual test alert")));
  // Digest also built for the unsent alert set.
  assert.ok(sentSubjects.some((subject) => subject.includes("Health digest")));
});

test("health counts only -- backlog exceeds zero becomes degraded with HTTP 200", async () => {
  const h = setupHealth();
  insertEvent(h.db, { event_id: "evt_review_only", status: "needs_review", error: "Renewal price mismatch" });
  const res = await handleHealth(h.env, h.deps);
  assert.equal(res.status, 200);
  const text = await res.text();
  assert.ok(!text.includes("evt_review_only"));
  assert.ok(!text.includes("Renewal price mismatch"));
  const body = JSON.parse(text);
  assert.equal(body.ok, false);
  assert.equal(body.status, "degraded");
  assert.deepEqual(body.backlog, { failed: 0, needs_review: 1, processing_stale: 0, alerts_unsent: 0 });
});
