-- A session that a passkey signed in ends when the passkey is deleted.
ALTER TABLE sessions ADD COLUMN passkey_id BIGINT REFERENCES passkeys (id) ON DELETE CASCADE;
CREATE INDEX sessions_passkey_id_idx ON sessions (passkey_id) WHERE passkey_id IS NOT NULL;
