-- WebBotAuth license lifecycle: renewals, subscription state, ledger, alerts outbox.
-- Additive migration: safe to apply on top of 0001_init.sql with existing production rows.
-- Never edit 0001_init.sql. Apply this migration before deploying the lifecycle worker.

ALTER TABLE licenses ADD COLUMN paddle_customer_id TEXT;
ALTER TABLE licenses ADD COLUMN price_id TEXT;
ALTER TABLE licenses ADD COLUMN current_period_start TEXT;
ALTER TABLE licenses ADD COLUMN current_period_end TEXT;
ALTER TABLE licenses ADD COLUMN next_billed_at TEXT;
ALTER TABLE licenses ADD COLUMN scheduled_cancel_at TEXT;
ALTER TABLE licenses ADD COLUMN status_updated_at TEXT;
ALTER TABLE licenses ADD COLUMN status_reason TEXT;
ALTER TABLE licenses ADD COLUMN last_event_at TEXT;

CREATE INDEX IF NOT EXISTS idx_licenses_subscription ON licenses (paddle_subscription_id);
CREATE INDEX IF NOT EXISTS idx_licenses_customer ON licenses (paddle_customer_id);

CREATE TABLE IF NOT EXISTS license_transactions (
  transaction_id TEXT PRIMARY KEY,
  license_id TEXT NOT NULL,
  paddle_subscription_id TEXT,
  paddle_customer_id TEXT,
  kind TEXT NOT NULL CHECK(kind IN ('initial','renewal')),
  price_id TEXT,
  amount_cents INTEGER,
  currency_code TEXT,
  period_start TEXT,
  period_end TEXT,
  event_id TEXT,
  email_sent_at TEXT,
  email_kind TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_license_transactions_license ON license_transactions (license_id);
CREATE INDEX IF NOT EXISTS idx_license_transactions_subscription ON license_transactions (paddle_subscription_id);

-- Backfill existing licenses as initial ledger rows. INSERT OR IGNORE keeps this safe to rerun
-- on rows that already have a ledger entry.
INSERT OR IGNORE INTO license_transactions (
  transaction_id,
  license_id,
  paddle_subscription_id,
  paddle_customer_id,
  kind,
  price_id,
  amount_cents,
  currency_code,
  period_start,
  period_end,
  event_id,
  email_sent_at,
  email_kind,
  created_at
)
SELECT
  paddle_transaction_id,
  license_id,
  paddle_subscription_id,
  NULL,
  'initial',
  NULL,
  amount_cents,
  currency_code,
  term_start,
  term_end,
  NULL,
  email_sent_at,
  CASE WHEN email_sent_at IS NOT NULL THEN 'initial' ELSE NULL END,
  issued_at
FROM licenses
WHERE paddle_transaction_id IS NOT NULL;

ALTER TABLE webhook_events ADD COLUMN occurred_at TEXT;
ALTER TABLE webhook_events ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE webhook_events ADD COLUMN result TEXT;
ALTER TABLE webhook_events ADD COLUMN license_id TEXT;
ALTER TABLE webhook_events ADD COLUMN notified_at TEXT;

CREATE INDEX IF NOT EXISTS idx_webhook_events_status ON webhook_events (status);

CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  dedupe_key TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'warning',
  event_id TEXT,
  license_id TEXT,
  subject TEXT NOT NULL,
  body TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  last_attempt_at TEXT,
  sent_at TEXT,
  last_error TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts (status);
