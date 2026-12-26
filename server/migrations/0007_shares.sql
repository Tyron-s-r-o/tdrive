-- Share links (phase 23, SERVER-SPEC 11.1). The sender's device writes an encrypted share folder on
-- its own box and registers it here; the server reads it with a read-only "share reader" key and
-- serves the ciphertext to holders of the link's access token. Nothing here decrypts anything.

-- The share reader key of an account (one at most). The seed is encrypted with the gateway
-- key-encryption key under the AAD label "tdrive-server/share-reader/v1" || account_id.
CREATE TABLE share_readers (
    account_id            BLOB    PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    host                  TEXT    NOT NULL,
    port                  INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    username              TEXT    NOT NULL,
    shares_dir            TEXT    NOT NULL, -- relative to the login directory; '' = the login directory
    host_key_fingerprint  TEXT    NOT NULL, -- pinned "SHA256:..." supplied by the client
    ssh_public_key        TEXT    NOT NULL, -- OpenSSH line, comment "tdrive-share-reader <host> day-<n>"
    ssh_private_key_ct    BLOB    NOT NULL, -- nonce || XChaCha20-Poly1305(seed)
    created_at            INTEGER NOT NULL,
    verified_at           INTEGER           -- serving requires it; a new key resets it
) STRICT;

-- One row per registered share. The id is SHA-256("tdrive/v1/share/id" || public key)[0..16],
-- checked at registration; the public key itself is not stored. No view or download counts.
CREATE TABLE shares (
    id               BLOB    PRIMARY KEY CHECK (length(id) = 16),
    account_id       BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    kind             INTEGER NOT NULL CHECK (kind IN (1, 2)), -- 1 photos, 2 files
    access_hash      BLOB    NOT NULL CHECK (length(access_hash) = 32), -- SHA-256(access token)
    created_at       INTEGER NOT NULL,
    expires_at       INTEGER NOT NULL,
    revoked_at       INTEGER,          -- final
    taken_down_at    INTEGER,          -- operator takedown (CLI); can be undone
    takedown_reason  TEXT,
    manifest_name    TEXT    NOT NULL, -- the only m- name served for the share
    record           BLOB    NOT NULL CHECK (length(record) BETWEEN 1 AND 32768), -- sealed, opaque
    record_version   INTEGER NOT NULL CHECK (record_version >= 1)
) STRICT;
CREATE INDEX shares_by_account ON shares (account_id, created_at);
CREATE INDEX shares_by_expiry ON shares (expires_at);

-- Ids that can never be registered again (a revoked or taken-down URL cannot come back).
-- No account, no time.
CREATE TABLE share_tombstones (
    id  BLOB PRIMARY KEY CHECK (length(id) = 16)
) STRICT;

-- Reports from the viewer or the apps (notice and action). No IP, no user agent. Text has every
-- "#" + 43 base64url characters replaced by "#[link key removed]". Deleted after
-- shares.report_retention_days, and with the account's shares at account deletion.
CREATE TABLE share_reports (
    id           INTEGER PRIMARY KEY,
    share_id     BLOB    NOT NULL CHECK (length(share_id) = 16),
    created_at   INTEGER NOT NULL,
    category     TEXT    NOT NULL CHECK (category IN ('illegal_content', 'copyright', 'malware', 'abuse', 'other')),
    text         TEXT    CHECK (text IS NULL OR length(CAST(text AS BLOB)) <= 2000),
    contact      TEXT    CHECK (contact IS NULL OR length(CAST(contact AS BLOB)) <= 254),
    token_valid  INTEGER NOT NULL CHECK (token_valid IN (0, 1))
) STRICT;
CREATE INDEX share_reports_by_share ON share_reports (share_id, created_at);
CREATE INDEX share_reports_by_time ON share_reports (created_at);

-- Ciphertext bytes served per account and UTC day; kept 8 days. The only traffic figure kept.
CREATE TABLE share_egress_daily (
    account_id  BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    day         INTEGER NOT NULL,
    bytes       INTEGER NOT NULL CHECK (bytes >= 0),
    PRIMARY KEY (account_id, day)
) STRICT;

-- Accounts the operator blocked from sharing (repeat abuse): no new shares, live shares answer 451.
CREATE TABLE share_account_blocks (
    account_id  BLOB    PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL,
    reason      TEXT    NOT NULL
) STRICT;
