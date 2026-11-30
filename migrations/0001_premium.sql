CREATE TABLE installations (
  id TEXT PRIMARY KEY, x TEXT NOT NULL, y TEXT NOT NULL, play_owner TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL, seen_at INTEGER NOT NULL
);
CREATE TABLE challenges (
  id TEXT PRIMARY KEY, installation_id TEXT NOT NULL, expires_at INTEGER NOT NULL
);
CREATE INDEX challenges_expiry ON challenges(expires_at);

CREATE TABLE rate_buckets (
  key TEXT NOT NULL, window INTEGER NOT NULL, hits INTEGER NOT NULL,
  PRIMARY KEY (key, window)
);
CREATE INDEX rate_expiry ON rate_buckets(window);

CREATE TABLE purchases (
  id TEXT PRIMARY KEY, sealed_token TEXT NOT NULL,
  installation_id TEXT NOT NULL REFERENCES installations(id),
  linked_id TEXT, plan TEXT, test INTEGER NOT NULL CHECK (test IN (0,1)),
  expires_at INTEGER NOT NULL, active INTEGER NOT NULL CHECK (active IN (0,1)),
  checked_at INTEGER NOT NULL
);
CREATE INDEX purchases_owner ON purchases(installation_id, active, expires_at);
CREATE INDEX purchases_retention ON purchases(checked_at);
CREATE TABLE purchase_successors (id TEXT PRIMARY KEY, successor_id TEXT NOT NULL, replaced_at INTEGER NOT NULL);
CREATE INDEX purchase_successors_retention ON purchase_successors(replaced_at);
CREATE TABLE purchase_locks (id TEXT PRIMARY KEY, lease TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE INDEX purchase_locks_expiry ON purchase_locks(expires_at);

CREATE TABLE acknowledgments (
  purchase_id TEXT PRIMARY KEY REFERENCES purchases(id) ON DELETE CASCADE,
  deadline INTEGER NOT NULL, next_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX acknowledgments_due ON acknowledgments(next_at);

CREATE TABLE notifications (
  id TEXT PRIMARY KEY, purchase_id TEXT, sealed_token TEXT, received_at INTEGER NOT NULL,
  next_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, done INTEGER NOT NULL DEFAULT 0 CHECK (done IN (0,1))
);
CREATE INDEX notifications_due ON notifications(done, next_at);
CREATE INDEX notifications_retention ON notifications(received_at);

CREATE TABLE review_codes (code_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, revoked_at INTEGER);
CREATE TABLE reviews (
  installation_id TEXT PRIMARY KEY REFERENCES installations(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL REFERENCES review_codes(code_hash), expires_at INTEGER NOT NULL
);
CREATE INDEX reviews_code ON reviews(code_hash);
CREATE TABLE entitlements (
  id TEXT PRIMARY KEY, installation_id TEXT NOT NULL REFERENCES installations(id) ON DELETE CASCADE,
  purchase_id TEXT REFERENCES purchases(id) ON DELETE CASCADE,
  review_code TEXT REFERENCES review_codes(code_hash) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL, revoked_at INTEGER,
  CHECK ((purchase_id IS NULL) <> (review_code IS NULL))
);
CREATE INDEX entitlements_purchase ON entitlements(purchase_id);
CREATE INDEX entitlements_review ON entitlements(review_code);
CREATE INDEX entitlements_expiry ON entitlements(expires_at);
