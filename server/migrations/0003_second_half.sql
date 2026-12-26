-- tdrive-server schema v3: second half of phase 6 (push relay, upload tokens) and the upload
-- gateway (roadmap phase 11). See .planning/phases/06-server/06-03-SUMMARY.md.
-- 0001 and 0002 are unchanged; this migration only adds.

-- Upload tokens (upload-scope bearer tokens, SERVER-SPEC 1.6, 6.2): minted by the main API for an authenticated
-- device, accepted only by the upload listener. Only SHA-256(token) is stored. Removing the
-- device (sign-out) or the account revokes its tokens through the foreign keys.
CREATE TABLE upload_tokens (
    token_hash   BLOB    PRIMARY KEY CHECK (length(token_hash) = 32),
    account_id   BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    device_id    BLOB    NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    mode         TEXT    NOT NULL CHECK (mode IN ('ciphertext', 'seal_on_receipt')),
    max_bytes    INTEGER NOT NULL CHECK (max_bytes > 0),
    single_use   INTEGER NOT NULL CHECK (single_use IN (0, 1)),
    uses         INTEGER NOT NULL DEFAULT 0 CHECK (uses >= 0),
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
) STRICT;
CREATE INDEX upload_tokens_by_account ON upload_tokens (account_id);
CREATE INDEX upload_tokens_by_device ON upload_tokens (device_id);
CREATE INDEX upload_tokens_by_expiry ON upload_tokens (expires_at);

-- Every blob an upload writes into the inbox (SERVER-SPEC 9.35): the envelope and one blob per
-- segment for "Automatic" uploads, a single blob for "Encrypted on device" uploads. `sha256`
-- is over the ciphertext bytes and is compared with `sha256sum` on the box before the blob is
-- renamed into place.
CREATE TABLE gateway_upload_blobs (
    upload_id   BLOB    NOT NULL REFERENCES gateway_uploads (id) ON DELETE CASCADE,
    ord         INTEGER NOT NULL CHECK (ord >= 0),
    name        TEXT    NOT NULL,
    size        INTEGER NOT NULL CHECK (size >= 0),
    sha256      BLOB    NOT NULL CHECK (length(sha256) = 32),
    stored_at   INTEGER,
    PRIMARY KEY (upload_id, ord)
) STRICT;

-- Transfer bookkeeping of the delivery worker.
ALTER TABLE gateway_uploads ADD COLUMN next_attempt_at INTEGER;
ALTER TABLE gateway_uploads ADD COLUMN stored_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE gateway_uploads ADD COLUMN completed_at INTEGER;
CREATE INDEX gateway_uploads_by_state ON gateway_uploads (state, next_attempt_at);
CREATE INDEX gateway_uploads_by_device ON gateway_uploads (device_id);

-- Push relay role (SERVER-SPEC 5.4): self-hosted installations allowed to forward wake-ups.
-- No account data: an installation is a random id and the hash of its secret.
CREATE TABLE relay_installations (
    id           BLOB    PRIMARY KEY CHECK (length(id) = 16),
    secret_hash  BLOB    NOT NULL UNIQUE CHECK (length(secret_hash) = 32),
    created_at   INTEGER NOT NULL,
    disabled_at  INTEGER
) STRICT;
