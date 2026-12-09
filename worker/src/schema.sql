CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS clock (id INTEGER PRIMARY KEY, time INTEGER NOT NULL);
INSERT OR IGNORE INTO clock VALUES (1, 0);
CREATE TABLE IF NOT EXISTS phones (
  phone TEXT PRIMARY KEY, key BLOB NOT NULL, token TEXT NOT NULL,
  token_hash TEXT UNIQUE NOT NULL, signed_at INTEGER NOT NULL,
  min_epoch INTEGER NOT NULL DEFAULT 0, unregistered_at INTEGER
);
CREATE INDEX IF NOT EXISTS phones_unregistered ON phones(unregistered_at)
  WHERE unregistered_at IS NOT NULL;
CREATE TABLE IF NOT EXISTS pending (
  phone TEXT PRIMARY KEY, token TEXT NOT NULL, token_hash TEXT NOT NULL,
  proof TEXT UNIQUE NOT NULL, expires INTEGER NOT NULL, signed_at INTEGER NOT NULL,
  min_epoch INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS pending_token ON pending(token_hash);
CREATE INDEX IF NOT EXISTS pending_expiry ON pending(expires);
CREATE TABLE IF NOT EXISTS sending (
  id INTEGER PRIMARY KEY, phone TEXT NOT NULL, token TEXT NOT NULL, token_hash TEXT NOT NULL,
  proof TEXT UNIQUE NOT NULL, expires INTEGER NOT NULL, signed_at INTEGER NOT NULL,
  min_epoch INTEGER NOT NULL DEFAULT 0
);
-- No sends from a previous object instance can still complete.
DELETE FROM sending;
CREATE VIEW IF NOT EXISTS claims AS
  SELECT phone, token, token_hash, proof, expires, signed_at, min_epoch FROM pending
  UNION ALL SELECT phone, token, token_hash, proof, expires, signed_at, min_epoch FROM sending;
CREATE TABLE IF NOT EXISTS pushes (phone TEXT NOT NULL, token_hash TEXT NOT NULL, sent_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS pushes_sent_at ON pushes(sent_at);
CREATE INDEX IF NOT EXISTS pushes_phone ON pushes(phone);
CREATE INDEX IF NOT EXISTS pushes_token ON pushes(token_hash);
CREATE TABLE IF NOT EXISTS challenges (phone TEXT NOT NULL, token_hash TEXT NOT NULL, sent_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS challenges_sent_at ON challenges(sent_at);
CREATE INDEX IF NOT EXISTS challenges_phone ON challenges(phone);
CREATE INDEX IF NOT EXISTS challenges_token ON challenges(token_hash);
CREATE TABLE IF NOT EXISTS replays (
  phone TEXT NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(phone, nonce)
);
CREATE INDEX IF NOT EXISTS replay_expiry ON replays(expires);
CREATE TABLE IF NOT EXISTS revoked (
  phone TEXT NOT NULL, grant_id TEXT NOT NULL, grant_epoch INTEGER NOT NULL,
  expires INTEGER NOT NULL, PRIMARY KEY(phone, grant_id)
);
CREATE INDEX IF NOT EXISTS revoked_expiry ON revoked(expires);
CREATE INDEX IF NOT EXISTS revoked_phone_epoch ON revoked(phone, grant_epoch);
CREATE TABLE IF NOT EXISTS revocations (phone TEXT NOT NULL, sent_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS revocations_sent_at ON revocations(sent_at);
CREATE INDEX IF NOT EXISTS revocations_phone ON revocations(phone);
-- Record the schema version last so a partial init fails closed on the next open.
INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', 1);
