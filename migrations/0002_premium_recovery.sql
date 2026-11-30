CREATE TABLE premium_holders (
  id TEXT PRIMARY KEY,
  anchor TEXT NOT NULL UNIQUE REFERENCES installations(id),
  binding TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL
);
CREATE TABLE premium_devices (
  installation_id TEXT PRIMARY KEY REFERENCES installations(id),
  holder_id TEXT NOT NULL REFERENCES premium_holders(id),
  authorized_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE INDEX premium_devices_holder ON premium_devices(holder_id, revoked_at);
CREATE TABLE recovery_codes (
  holder_id TEXT PRIMARY KEY REFERENCES premium_holders(id),
  digest TEXT NOT NULL UNIQUE
);
CREATE TABLE pairing_challenges (
  id TEXT PRIMARY KEY,
  holder_id TEXT NOT NULL REFERENCES premium_holders(id),
  authorizer TEXT NOT NULL REFERENCES installations(id),
  target TEXT NOT NULL REFERENCES installations(id),
  expires_at INTEGER NOT NULL,
  operation_id TEXT NOT NULL,
  consumed_at INTEGER,
  UNIQUE(authorizer, operation_id)
);
CREATE INDEX pairing_expiry ON pairing_challenges(expires_at);
CREATE TABLE premium_operations (
  installation_id TEXT NOT NULL REFERENCES installations(id),
  operation_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  holder_id TEXT NOT NULL REFERENCES premium_holders(id),
  created_at INTEGER NOT NULL,
  PRIMARY KEY(installation_id, operation_id)
);
CREATE INDEX premium_operations_expiry ON premium_operations(created_at);
