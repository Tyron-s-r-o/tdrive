-- Upload gateway state (roadmap phase 11; design only, no endpoints yet).
-- See .planning/phases/06-server/SERVER-SPEC.md, sections 2 and 6.
-- Kept in a separate migration so it can be revised before the first public release.

-- SSH credentials the gateway uses to write into the account's Storage Box inbox.
CREATE TABLE gateway_credentials (
    account_id            BLOB    PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    host                  TEXT    NOT NULL,
    port                  INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    username              TEXT    NOT NULL,
    inbox_path            TEXT    NOT NULL,
    host_key_fingerprint  TEXT    NOT NULL, -- pinned "SHA256:..." supplied by the client
    ssh_public_key        TEXT    NOT NULL, -- OpenSSH one-line format, installed by the client
    ssh_private_key_ct    BLOB    NOT NULL, -- encrypted with the server's gateway key-encryption key
    created_at            INTEGER NOT NULL,
    verified_at           INTEGER
) STRICT;

-- One row per resumable upload resource.
CREATE TABLE gateway_uploads (
    id               BLOB    PRIMARY KEY CHECK (length(id) = 16), -- also the unguessable URL token
    account_id       BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    device_id        BLOB    NOT NULL CHECK (length(device_id) = 16),
    mode             TEXT    NOT NULL CHECK (mode IN ('ciphertext', 'seal_on_receipt')),
    state            TEXT    NOT NULL CHECK (state IN ('receiving', 'received', 'transferring', 'stored', 'failed', 'cancelled')),
    target_name      TEXT    NOT NULL, -- random blob name inside the inbox
    client_meta_ct   BLOB,             -- opaque client metadata echoed back on completion
    declared_length  INTEGER CHECK (declared_length IS NULL OR declared_length >= 0),
    durable_offset   INTEGER NOT NULL DEFAULT 0 CHECK (durable_offset >= 0),
    sha256           BLOB    CHECK (sha256 IS NULL OR length(sha256) = 32), -- of the bytes written to the box
    attempts         INTEGER NOT NULL DEFAULT 0,
    last_error       TEXT,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    expires_at       INTEGER NOT NULL
) STRICT;
CREATE INDEX gateway_uploads_by_account_state ON gateway_uploads (account_id, state);
CREATE INDEX gateway_uploads_by_expiry ON gateway_uploads (expires_at);
