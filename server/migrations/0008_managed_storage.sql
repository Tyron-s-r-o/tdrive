-- Managed storage (phase 25): "slots" are sub-accounts of the operator's own Hetzner Storage Box,
-- created from the admin API and bound to one account with an invite code. The server keeps one
-- Ed25519 key per slot (to measure usage with `du`) and, until the user's app has connected, the
-- sub-account password. Both are encrypted with the gateway key-encryption key:
--   ssh_private_key_ct = nonce || XChaCha20-Poly1305(seed), AAD "tdrive-server/managed-slot-key/v1" || slot id
--   password_ct        = nonce || XChaCha20-Poly1305(password), AAD "tdrive-server/managed-slot-password/v1" || slot id
-- The invite code itself is never stored: invite_hash = HMAC(server key "managed-invite", code body).
-- Deleting an account keeps the slot (the directory on the box is the owner's to clean up) but
-- forgets which account it belonged to (ON DELETE SET NULL).
CREATE TABLE managed_slots (
    id                    BLOB    PRIMARY KEY CHECK (length(id) = 16),
    label                 TEXT    NOT NULL CHECK (length(label) BETWEEN 1 AND 320),
    state                 TEXT    NOT NULL CHECK (state IN ('provisioning', 'ready', 'claimed', 'error')),
    quota_bytes           INTEGER NOT NULL CHECK (quota_bytes > 0),
    storage_box_id        INTEGER NOT NULL,
    subaccount_id         INTEGER,          -- Hetzner's id, once the create call answered
    username              TEXT,             -- e.g. u123456-sub3, once known
    server                TEXT,             -- SSH host of the sub-account, once known
    home_directory        TEXT    NOT NULL, -- <home_prefix>/<slot id>, relative to the box root
    host_key_fingerprint  TEXT,             -- "SHA256:...", pinned at provisioning (TOFU)
    ssh_public_key        TEXT,             -- OpenSSH line of the slot key
    ssh_private_key_ct    BLOB,
    password_ct           BLOB,             -- NULL once wiped
    invite_hash           BLOB    UNIQUE CHECK (invite_hash IS NULL OR length(invite_hash) = 32),
    invite_expires_at     INTEGER,
    account_id            BLOB    UNIQUE REFERENCES accounts (id) ON DELETE SET NULL,
    claimed_at            INTEGER,
    used_bytes            INTEGER CHECK (used_bytes IS NULL OR used_bytes >= 0),
    measured_at           INTEGER,
    readonly              INTEGER NOT NULL DEFAULT 0 CHECK (readonly IN (0, 1)),
    last_error            TEXT    CHECK (last_error IS NULL OR length(last_error) <= 600),
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL
) STRICT;
CREATE INDEX managed_slots_by_state ON managed_slots (state);
