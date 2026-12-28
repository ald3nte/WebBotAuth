-- WebBotAuth license register + idempotency for Paddle webhooks.

CREATE TABLE IF NOT EXISTS license_counters (
  year INTEGER PRIMARY KEY,
  last_number INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS licenses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  license_id TEXT NOT NULL UNIQUE,
  paddle_transaction_id TEXT NOT NULL UNIQUE,
  paddle_subscription_id TEXT,
  customer_email TEXT NOT NULL,
  customer_name TEXT,
  tier TEXT NOT NULL,
  licensed_entity TEXT,
  amount_cents INTEGER,
  currency_code TEXT,
  invoice_number TEXT,
  checkout_reference TEXT,
  terms_version TEXT,
  license_version TEXT,
  terms_hash TEXT,
  license_hash TEXT,
  accepted_at TEXT,
  purchaser_confirmed INTEGER NOT NULL DEFAULT 0,
  immediate_performance_consent INTEGER NOT NULL DEFAULT 0,
  issued_at TEXT NOT NULL,
  term_start TEXT NOT NULL,
  term_end TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  email_sent_at TEXT,
  resend_email_id TEXT,
  revoked_at TEXT,
  revoked_reason TEXT,
  revoked_adjustment_id TEXT,
  certificate_text TEXT NOT NULL,
  certificate_html TEXT NOT NULL,
  raw_custom_data TEXT
);

CREATE INDEX IF NOT EXISTS idx_licenses_transaction ON licenses (paddle_transaction_id);
CREATE INDEX IF NOT EXISTS idx_licenses_status ON licenses (status);

CREATE TABLE IF NOT EXISTS webhook_events (
  event_id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  received_at TEXT NOT NULL,
  processed_at TEXT,
  status TEXT NOT NULL,
  error TEXT
);
