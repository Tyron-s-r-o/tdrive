-- The web client (phase 27, plans 27-03): the web box reader, passkeys and web sessions.
-- Nothing here decrypts anything: the server stores an SSH key it reads ciphertext with, public
-- keys of passkeys, and per passkey a blob that is opaque to it (MK wrapped under the passkey's
-- PRF output in the browser, docs/format/keys.md §7).

-- The web box reader of an account (one at most): as share_readers (0007), but its directory is
-- the account's storage root, so the browser can read blobs/, packs/, thumbs/ and meta/ snapshots
-- through GET /v1/box/o/{class}/{name}. Preferably installed on a read-only Storage Box sub-account
-- whose directory is the storage root (then root_dir is ''), else on the main account. The seed is
-- encrypted with the gateway key-encryption key under the AAD label "tdrive-server/web-reader/v1"
-- || account_id.
CREATE TABLE web_readers (
    account_id            BLOB    PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    host                  TEXT    NOT NULL,
    port                  INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    username              TEXT    NOT NULL,
    root_dir              TEXT    NOT NULL, -- relative to the login directory; '' = the login directory
    host_key_fingerprint  TEXT    NOT NULL, -- pinned "SHA256:..." supplied by the client
    ssh_public_key        TEXT    NOT NULL, -- OpenSSH line, comment "tdrive-web-reader <host> day-<n>"
    ssh_private_key_ct    BLOB    NOT NULL, -- nonce || XChaCha20-Poly1305(seed)
    created_at            INTEGER NOT NULL,
    verified_at           INTEGER           -- serving requires it; a new key resets it
) STRICT;

-- Passkeys of the web client (WebAuthn). `passkey` is the relying-party record of the
-- maintained WebAuthn library (public key, counter, flags; JSON). `wrapped_mk` is opaque to the
-- server. `device_id` is the one web device a sign-in with this passkey reuses (NULL once that
-- device was removed: the next sign-in creates a new one). `user_handle` is a random per-account
-- WebAuthn user id (the same for all passkeys of an account).
CREATE TABLE web_credentials (
    credential_id  BLOB    PRIMARY KEY CHECK (length(credential_id) BETWEEN 1 AND 1023),
    account_id     BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    user_handle    BLOB    NOT NULL CHECK (length(user_handle) = 16),
    passkey        TEXT    NOT NULL,
    wrapped_mk     BLOB    NOT NULL CHECK (length(wrapped_mk) BETWEEN 1 AND 512),
    device_id      BLOB    REFERENCES devices (id) ON DELETE SET NULL,
    created_at     INTEGER NOT NULL,
    last_used_at   INTEGER
) STRICT;
CREATE INDEX web_credentials_by_account ON web_credentials (account_id);
CREATE INDEX web_credentials_by_device ON web_credentials (device_id) WHERE device_id IS NOT NULL;

-- Idle expiry of web sessions (sessions of `web` devices: 30 min without a request, 12 h
-- absolute; [web_app] session_idle_secs / session_absolute_secs). Unix seconds of the last
-- request, written at most every few seconds; NULL until the first request after creation.
-- Unused for other platforms.
ALTER TABLE sessions ADD COLUMN last_used_at INTEGER;
