-- Shared albums, production hardening (phase 36 code review H1, H2, M3; 2026-12-22).
--
-- H1: joins wait for the owner's explicit Allow. Invites last at most 7 days (enforced in code)
-- and carry the invite secret sealed under a key only the owner's devices can derive from the
-- account's master key (`sealed_secret`, opaque here), so any of the owner's full devices can
-- check a join's MAC and approve it. The server never holds the secret in usable form.
ALTER TABLE space_invites ADD COLUMN sealed_secret BLOB
    CHECK (sealed_secret IS NULL OR length(sealed_secret) BETWEEN 40 AND 128);

-- M3: bytes of log entries per album and per member (the server's byte budget).
ALTER TABLE spaces ADD COLUMN log_bytes INTEGER NOT NULL DEFAULT 0 CHECK (log_bytes >= 0);
ALTER TABLE space_members ADD COLUMN log_bytes INTEGER NOT NULL DEFAULT 0 CHECK (log_bytes >= 0);
UPDATE spaces SET log_bytes = (SELECT coalesce(sum(length(entry)), 0) FROM space_log l WHERE l.space_id = spaces.id);
UPDATE space_members SET log_bytes = (SELECT coalesce(sum(length(entry)), 0) FROM space_log l
    WHERE l.space_id = space_members.space_id AND l.author_id = space_members.account_id);

-- H2: on Tyron storage (managed slots) the album key is not a key of the slot. The server creates
-- two Hetzner sub-accounts per owner, restricted by the box itself:
--   read  — read-only, home `<slot home>/<drive root>/spaces` (album folders and inboxes);
--   write — read-write, home `<slot home>/<drive root>/spaces/inbox` (contributions only; no
--           library file is reachable from it, not even through the album folders' hard links).
-- `mode` of space_box_keys: 'own' (an own Storage Box: the app installs the key in the main
-- account, the restriction is in software), 'managed' (the two sub-accounts above) or
-- 'managed_slot' (the sub-account cap was reached: the server installs an album key in the slot
-- itself, restricted in software as on an own box).
ALTER TABLE space_box_keys ADD COLUMN mode TEXT NOT NULL DEFAULT 'own'
    CHECK (mode IN ('own', 'managed', 'managed_slot'));
ALTER TABLE space_box_keys ADD COLUMN write_username TEXT;
ALTER TABLE space_box_keys ADD COLUMN inbox_dir TEXT;
ALTER TABLE space_box_keys ADD COLUMN write_host TEXT;
ALTER TABLE space_box_keys ADD COLUMN write_host_key TEXT;

-- The Hetzner sub-accounts of album access. No foreign key to accounts on purpose: when the
-- account (or its slot) goes, the row stays until the background job has deleted both
-- sub-accounts at Hetzner.
CREATE TABLE space_subaccounts (
    account_id        BLOB    PRIMARY KEY CHECK (length(account_id) = 16),
    slot_id           BLOB    NOT NULL CHECK (length(slot_id) = 16),
    spaces_dir        TEXT    NOT NULL, -- `<drive root>/spaces`, relative to the slot's home
    state             TEXT    NOT NULL CHECK (state IN ('provisioning', 'ready', 'error', 'deleting')),
    read_subaccount   INTEGER,
    read_username     TEXT,
    write_subaccount  INTEGER,
    write_username    TEXT,
    server            TEXT,
    attempts          INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_at           INTEGER,
    last_error        TEXT    CHECK (last_error IS NULL OR length(last_error) <= 600),
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
) STRICT;
