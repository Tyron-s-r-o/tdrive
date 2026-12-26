-- tdrive-server schema v1: accounts, key material, devices, sessions, push, op log.
-- Authoritative description (incl. ciphertext/plaintext classification of every column):
-- .planning/phases/06-server/SERVER-SPEC.md, section 2.
--
-- Conventions
--   * ids are random 16-byte BLOBs (UUIDv4); never sequential, never time-ordered
--   * times are INTEGER unix seconds (UTC)
--   * *_ct columns are client-side ciphertext the server cannot decrypt
--   * STRICT tables; foreign keys are enforced (PRAGMA foreign_keys = ON per connection)

-- Instance-level facts: instance id, fingerprint of the OPAQUE server setup, schema notes.
CREATE TABLE server_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE accounts (
    id                    BLOB    PRIMARY KEY CHECK (length(id) = 16),
    -- normalised e-mail (trimmed, NFC, lower-cased); needed for login lookup and mail delivery
    email                 TEXT    NOT NULL UNIQUE,
    email_verified_at     INTEGER NOT NULL,
    status                TEXT    NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    -- OPAQUE (RFC 9807) cipher-suite/KSF parameter set the client must use
    opaque_suite          INTEGER NOT NULL,
    -- OPAQUE registration record (client public key, masking key, envelope)
    opaque_record         BLOB    NOT NULL,
    -- op-log bookkeeping (see spec section 3)
    op_head_seq           INTEGER NOT NULL DEFAULT 0 CHECK (op_head_seq >= 0),
    op_compacted_through  INTEGER NOT NULL DEFAULT 0 CHECK (op_compacted_through >= 0),
    op_bytes              INTEGER NOT NULL DEFAULT 0 CHECK (op_bytes >= 0),
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL,
    CHECK (op_compacted_through <= op_head_seq)
) STRICT;

-- Wrapped key material. One row per account, replaced atomically (optimistic `version`).
CREATE TABLE key_bundles (
    account_id                   BLOB    PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    version                      INTEGER NOT NULL CHECK (version >= 1),
    format                       INTEGER NOT NULL,
    wrapped_master_key_ct        BLOB    NOT NULL, -- AEAD(KEK from OPAQUE export_key, master key)
    recovery_wrapped_master_ct   BLOB    NOT NULL, -- AEAD(key from recovery phrase, master key)
    recovery_auth_hash           BLOB    NOT NULL CHECK (length(recovery_auth_hash) = 32),
    public_key                   BLOB    NOT NULL, -- X25519 public key (public by design; future sharing)
    wrapped_private_key_ct       BLOB    NOT NULL, -- AEAD(master-derived key, X25519 secret key)
    updated_at                   INTEGER NOT NULL
) STRICT;

-- Storage Box connection (provider, host, user, SSH private key) — opaque ciphertext.
CREATE TABLE storage_connections (
    account_id  BLOB    PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    version     INTEGER NOT NULL CHECK (version >= 1),
    blob_ct     BLOB    NOT NULL,
    updated_at  INTEGER NOT NULL
) STRICT;

-- Short-lived e-mail verification challenges (signup, recovery, e-mail change).
CREATE TABLE email_challenges (
    id           BLOB    PRIMARY KEY CHECK (length(id) = 16),
    purpose      TEXT    NOT NULL CHECK (purpose IN ('signup', 'recovery', 'email_change')),
    email        TEXT    NOT NULL,
    account_id   BLOB    REFERENCES accounts (id) ON DELETE CASCADE,
    code_hash    BLOB    NOT NULL CHECK (length(code_hash) = 32), -- HMAC-SHA256(server secret, id || code)
    attempts     INTEGER NOT NULL DEFAULT 0,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    consumed_at  INTEGER
) STRICT;
CREATE INDEX email_challenges_by_email ON email_challenges (email, purpose);
CREATE INDEX email_challenges_by_expiry ON email_challenges (expires_at);

-- Single-use tickets that bridge multi-step flows (signup, re-auth, recovery).
CREATE TABLE auth_tickets (
    token_hash   BLOB    PRIMARY KEY CHECK (length(token_hash) = 32),
    purpose      TEXT    NOT NULL CHECK (purpose IN ('signup', 'reauth', 'recovery')),
    -- signup: pre-allocated id of the account being created (no FK: row does not exist yet)
    account_id   BLOB    NOT NULL CHECK (length(account_id) = 16),
    email        TEXT,
    session_id   BLOB,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    consumed_at  INTEGER
) STRICT;
CREATE INDEX auth_tickets_by_expiry ON auth_tickets (expires_at);

CREATE TABLE devices (
    id               BLOB    PRIMARY KEY CHECK (length(id) = 16),
    account_id       BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    platform         TEXT    NOT NULL CHECK (platform IN ('ios', 'ipados', 'macos', 'android', 'windows', 'linux', 'other')),
    client_version   TEXT    NOT NULL,
    display_name_ct  BLOB,
    created_at       INTEGER NOT NULL,
    last_seen_day    INTEGER NOT NULL -- unix day number, deliberately coarse
) STRICT;
CREATE INDEX devices_by_account ON devices (account_id);

-- Bearer tokens are never stored; only SHA-256(token).
CREATE TABLE sessions (
    id            BLOB    PRIMARY KEY CHECK (length(id) = 16),
    account_id    BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    device_id     BLOB    NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    kind          TEXT    NOT NULL CHECK (kind IN ('device', 'upload')),
    token_hash    BLOB    NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    created_at    INTEGER NOT NULL,
    last_used_day INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL
) STRICT;
CREATE INDEX sessions_by_device ON sessions (device_id);
CREATE INDEX sessions_by_account ON sessions (account_id);
CREATE INDEX sessions_by_expiry ON sessions (expires_at);

CREATE TABLE push_tokens (
    device_id      BLOB    NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    kind           TEXT    NOT NULL CHECK (kind IN ('apns_background', 'apns_fileprovider')),
    account_id     BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    token          BLOB    NOT NULL,
    environment    TEXT    NOT NULL CHECK (environment IN ('production', 'sandbox')),
    topic          TEXT    NOT NULL,
    -- client-chosen random value echoed in the payload so a multi-account app knows which
    -- profile to sync; for File Provider pushes this is the NSFileProviderDomain identifier
    routing_hint   TEXT    NOT NULL,
    registered_at  INTEGER NOT NULL,
    last_push_at   INTEGER,
    PRIMARY KEY (device_id, kind)
) STRICT;
CREATE INDEX push_tokens_by_token ON push_tokens (token);
CREATE INDEX push_tokens_by_account ON push_tokens (account_id);

-- The ordered, encrypted operation log. payload_ct is opaque to the server.
CREATE TABLE op_log (
    account_id    BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    seq           INTEGER NOT NULL CHECK (seq > 0),
    device_id     BLOB    NOT NULL CHECK (length(device_id) = 16), -- no FK: survives device revocation
    client_op_id  BLOB    NOT NULL CHECK (length(client_op_id) = 16),
    payload_hash  BLOB    NOT NULL CHECK (length(payload_hash) = 32), -- SHA-256(payload_ct), idempotency check
    payload_ct    BLOB    NOT NULL,
    received_at   INTEGER NOT NULL,
    PRIMARY KEY (account_id, seq)
) STRICT;
CREATE UNIQUE INDEX op_log_idempotency ON op_log (account_id, client_op_id);

-- Snapshots that clients wrote to the Storage Box and registered here; drive compaction.
CREATE TABLE snapshots (
    account_id  BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    seq         INTEGER NOT NULL CHECK (seq > 0),
    device_id   BLOB    NOT NULL CHECK (length(device_id) = 16),
    locator_ct  BLOB    NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (account_id, seq)
) STRICT;
