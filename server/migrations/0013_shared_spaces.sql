-- Shared albums between accounts (phase 36, docs/format/shared-albums.md, SERVER-SPEC 13).
-- The server stores each album's signed, hash-chained log (entries are opaque except their clear
-- header), the membership it implies, invites (only SHA-256 of the invite token, never the secret),
-- pending join requests, and the owner's album box key. It streams ciphertext from the owner's box
-- to members and writes member contributions to the album inbox. Nothing here decrypts anything.

-- One row per album. Deleting the owner's account deletes the album for everyone (cascade).
CREATE TABLE spaces (
    id                   BLOB    PRIMARY KEY CHECK (length(id) = 16),
    owner_id             BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    head_seq             INTEGER NOT NULL CHECK (head_seq >= 0),
    head_hash            BLOB    NOT NULL CHECK (length(head_hash) = 32),
    signed_head          BLOB,             -- the owner's latest signed head (136 bytes), opaque
    contribution_limit   INTEGER NOT NULL DEFAULT 0 CHECK (contribution_limit >= 0), -- bytes
    contributed_bytes    INTEGER NOT NULL DEFAULT 0 CHECK (contributed_bytes >= 0),
    closed_at            INTEGER,
    created_at           INTEGER NOT NULL
) STRICT;
CREATE INDEX spaces_by_owner ON spaces (owner_id);

-- Members, owner included. `card` is the account's identity card (144 bytes, self-signed) that
-- the owner's AddMember entry carried; the server checks entry signatures with it. A removal is
-- final for this row (a re-invite makes it active again through a new AddMember).
CREATE TABLE space_members (
    space_id     BLOB    NOT NULL REFERENCES spaces (id) ON DELETE CASCADE,
    account_id   BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    card         BLOB    NOT NULL CHECK (length(card) = 144),
    role         TEXT    NOT NULL CHECK (role IN ('owner', 'member')),
    joined_at    INTEGER NOT NULL,
    removed_at   INTEGER,
    PRIMARY KEY (space_id, account_id)
) STRICT;
CREATE INDEX space_members_by_account ON space_members (account_id);

-- The log. `entry` is the whole signed entry (header ‖ body ‖ signature).
CREATE TABLE space_log (
    space_id     BLOB    NOT NULL REFERENCES spaces (id) ON DELETE CASCADE,
    seq          INTEGER NOT NULL CHECK (seq >= 0),
    author_id    BLOB    NOT NULL CHECK (length(author_id) = 16),
    kind         INTEGER NOT NULL,
    entry        BLOB    NOT NULL CHECK (length(entry) BETWEEN 182 AND 262326),
    created_at   INTEGER NOT NULL,
    PRIMARY KEY (space_id, seq)
) STRICT;

-- Invites: the owner's device keeps the secret; the server keeps SHA-256 of the derived token.
CREATE TABLE space_invites (
    id           BLOB    PRIMARY KEY CHECK (length(id) = 16),
    space_id     BLOB    NOT NULL REFERENCES spaces (id) ON DELETE CASCADE,
    token_hash   BLOB    NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    expires_at   INTEGER NOT NULL,
    created_at   INTEGER NOT NULL
) STRICT;
CREATE INDEX space_invites_by_space ON space_invites (space_id);

-- Join requests waiting for the owner's device (which checks the MAC with the invite secret).
CREATE TABLE space_joins (
    space_id     BLOB    NOT NULL REFERENCES spaces (id) ON DELETE CASCADE,
    account_id   BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    invite_id    BLOB    NOT NULL,
    card         BLOB    NOT NULL CHECK (length(card) = 144),
    mac          BLOB    NOT NULL CHECK (length(mac) = 32),
    created_at   INTEGER NOT NULL,
    PRIMARY KEY (space_id, account_id)
) STRICT;

-- The owner's album box key (one per account): like share_readers, but its scope is the
-- `spaces/` folder (read album folders, write album inboxes). The seed is encrypted with the
-- gateway key-encryption key under the AAD label "tdrive-server/space-box/v1" || account_id.
CREATE TABLE space_box_keys (
    account_id            BLOB    PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    host                  TEXT    NOT NULL,
    port                  INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    username              TEXT    NOT NULL,
    spaces_dir            TEXT    NOT NULL, -- relative to the login directory, ends in "spaces"
    host_key_fingerprint  TEXT    NOT NULL,
    ssh_public_key        TEXT    NOT NULL,
    ssh_private_key_ct    BLOB    NOT NULL,
    created_at            INTEGER NOT NULL,
    verified_at           INTEGER
) STRICT;

-- Objects members wrote to an album inbox (no overwrite, quota, who wrote it).
CREATE TABLE space_inbox (
    space_id     BLOB    NOT NULL REFERENCES spaces (id) ON DELETE CASCADE,
    name         TEXT    NOT NULL,
    uploader_id  BLOB    NOT NULL CHECK (length(uploader_id) = 16),
    size         INTEGER NOT NULL CHECK (size >= 0),
    created_at   INTEGER NOT NULL,
    PRIMARY KEY (space_id, name)
) STRICT;
