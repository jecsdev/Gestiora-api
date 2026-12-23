-- NULL identifies an administrator. Keep the opaque purchase ID even after retention cleanup.
ALTER TABLE premium_devices ADD COLUMN access_purchase TEXT;

-- Existing devices are historical. New keys start NULL until their first paid entitlement.
ALTER TABLE premium_devices ADD COLUMN first_activation_at INTEGER DEFAULT 0;
CREATE INDEX premium_first_activation ON premium_devices(holder_id, first_activation_at);
