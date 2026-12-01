-- REFERENCE ONLY. No D1 database has been created or connected.
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS pc_auth_devices (
  key_id TEXT PRIMARY KEY,
  uid TEXT NOT NULL,
  slot INTEGER NOT NULL CHECK (slot IN (1, 2)),
  public_jwk TEXT NOT NULL,
  epoch INTEGER NOT NULL CHECK (epoch >= 1),
  status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
  approved_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS pc_auth_active_slots ON pc_auth_devices(uid, slot) WHERE status = 'active';
CREATE TABLE IF NOT EXISTS pc_auth_nonces (
  nonce TEXT PRIMARY KEY,
  uid TEXT NOT NULL,
  key_id TEXT NOT NULL,
  device_epoch INTEGER NOT NULL,
  payload_hash TEXT NOT NULL,
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE INDEX IF NOT EXISTS pc_auth_nonce_expiry ON pc_auth_nonces(expires_at);
-- Expired nonce rows may be deleted by scheduled maintenance after expiry.
-- Device approval/replacement MUST be done through a trusted out-of-band
-- operator. Do not expose an approve/enroll route protected only by shared login.
