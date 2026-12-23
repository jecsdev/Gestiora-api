-- Only new, unpurchased checkouts are eligible. Never infer history from retention.
CREATE TABLE provisional_holders (
  anchor TEXT PRIMARY KEY REFERENCES premium_holders(anchor),
  detached INTEGER NOT NULL DEFAULT 0 CHECK (detached IN (0, 1))
);
