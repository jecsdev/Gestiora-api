ALTER TABLE acknowledgments ADD COLUMN lease TEXT;
ALTER TABLE acknowledgments ADD COLUMN lease_until INTEGER NOT NULL DEFAULT 0;
CREATE INDEX acknowledgments_deadline ON acknowledgments(deadline, next_at);
ALTER TABLE notifications ADD COLUMN lease TEXT;
ALTER TABLE notifications ADD COLUMN lease_until INTEGER NOT NULL DEFAULT 0;
ALTER TABLE notifications ADD COLUMN event_type TEXT;
ALTER TABLE notifications ADD COLUMN order_id TEXT;
ALTER TABLE notifications ADD COLUMN event_time TEXT;
ALTER TABLE notifications ADD COLUMN refund_type INTEGER;
ALTER TABLE notifications ADD COLUMN resolution TEXT;
CREATE INDEX notifications_backlog ON notifications(done, received_at);


CREATE TABLE purchase_aliases (
  digest TEXT PRIMARY KEY,
  purchase_id TEXT NOT NULL
);
CREATE INDEX purchase_aliases_id ON purchase_aliases(purchase_id);
CREATE TABLE key_migrations (
  rotation TEXT NOT NULL,
  target TEXT NOT NULL,
  last_row INTEGER NOT NULL,
  done INTEGER NOT NULL,
  PRIMARY KEY(rotation, target)
);