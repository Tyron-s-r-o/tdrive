-- A passkey dies with its web device (16-23 review, finding High; SERVER-SPEC 12.8).
--
-- In 0010 `web_credentials.device_id` was nullable with ON DELETE SET NULL, and a sign-in with a
-- passkey whose device was gone created a fresh device: removing a device (or "sign out
-- everywhere", a password change with revocation, a recovery) did not revoke the passkey, so it
-- kept giving read access the owner could not take back. Now the column is NOT NULL and cascades,
-- so deleting the device deletes its passkeys in the same transaction. Rows without a device are
-- dropped (they could only come from 0010's SET NULL).
--
-- SQLite cannot change a column's constraints in place, so the table is rebuilt
-- (https://sqlite.org/lang_altertable.html#otheralter). No other table references
-- web_credentials, so the rebuild runs inside sqlx's transaction with foreign keys on.

CREATE TABLE web_credentials_rebuilt (
    credential_id  BLOB    PRIMARY KEY CHECK (length(credential_id) BETWEEN 1 AND 1023),
    account_id     BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    user_handle    BLOB    NOT NULL CHECK (length(user_handle) = 16),
    passkey        TEXT    NOT NULL,
    wrapped_mk     BLOB    NOT NULL CHECK (length(wrapped_mk) BETWEEN 1 AND 512),
    device_id      BLOB    NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    created_at     INTEGER NOT NULL,
    last_used_at   INTEGER
) STRICT;

INSERT INTO web_credentials_rebuilt
    (credential_id, account_id, user_handle, passkey, wrapped_mk, device_id, created_at, last_used_at)
SELECT c.credential_id, c.account_id, c.user_handle, c.passkey, c.wrapped_mk, c.device_id, c.created_at, c.last_used_at
FROM web_credentials c
WHERE c.device_id IS NOT NULL
  AND EXISTS (SELECT 1 FROM devices d WHERE d.id = c.device_id AND d.account_id = c.account_id);

DROP TABLE web_credentials;
ALTER TABLE web_credentials_rebuilt RENAME TO web_credentials;

CREATE INDEX web_credentials_by_account ON web_credentials (account_id);
CREATE INDEX web_credentials_by_device ON web_credentials (device_id);
