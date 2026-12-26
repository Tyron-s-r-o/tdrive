-- Install tag (2026-12-12): one device row per app install. A client may send a random 32-byte
-- install secret in the device descriptor; the server stores only
-- SHA-256("tdrive.install-tag.v1" || 0x00 || account_id || secret), so the value is useless
-- outside this account and the raw secret never reaches the database. A sign-in with the same
-- tag replaces the account's earlier device rows with that tag (their sessions, push tokens and
-- upload tokens go with them through the foreign keys). Old clients send no tag: NULL, as before.
ALTER TABLE devices ADD COLUMN install_tag BLOB CHECK (install_tag IS NULL OR length(install_tag) = 32);
CREATE INDEX devices_by_install_tag ON devices (account_id, install_tag) WHERE install_tag IS NOT NULL;
