-- Removing a slot's data and sub-account in the background (phase 25 follow-up, owner decision
-- 2026-12-21): deleting an account (or the admin deleting a slot) marks the slot `deleting` in the
-- same transaction; a background job empties the slot's folder over SFTP with the slot's own key,
-- deletes the Hetzner sub-account and then the row. It retries with backoff and survives restarts
-- (all its state is here); after `GIVE_UP` (7 days) of failures the slot goes to `delete_failed`.
--
--   delete_requested_at  when the removal was asked for (the give-up clock)
--   delete_path          what to delete, relative to the slot's login directory: '.' = everything in
--                        the sub-account's home (slots the server created, home <prefix>/<slot id>),
--                        'tdrive/<32 hex>' = only the deleted account's folder (adopted sub-accounts,
--                        whose home may hold other data), NULL = no data (only the sub-account)
--   delete_attempts      failed attempts so far
--   delete_next_at       earliest time of the next attempt
--   data_deleted_at      when the folder was emptied (a retry then only deletes the sub-account)
--
-- SQLite cannot change the `state` CHECK in place, so the table is rebuilt
-- (https://sqlite.org/lang_altertable.html#otheralter). No table references managed_slots, so the
-- rebuild runs inside sqlx's transaction with foreign keys on (like 0011).

CREATE TABLE managed_slots_rebuilt (
    id                    BLOB    PRIMARY KEY CHECK (length(id) = 16),
    label                 TEXT    NOT NULL CHECK (length(label) BETWEEN 1 AND 320),
    state                 TEXT    NOT NULL CHECK (state IN ('provisioning', 'ready', 'claimed', 'error', 'deleting', 'delete_failed')),
    quota_bytes           INTEGER NOT NULL CHECK (quota_bytes > 0),
    storage_box_id        INTEGER NOT NULL,
    subaccount_id         INTEGER,
    username              TEXT,
    server                TEXT,
    home_directory        TEXT    NOT NULL,
    host_key_fingerprint  TEXT,
    ssh_public_key        TEXT,
    ssh_private_key_ct    BLOB,
    password_ct           BLOB,
    invite_hash           BLOB    UNIQUE CHECK (invite_hash IS NULL OR length(invite_hash) = 32),
    invite_expires_at     INTEGER,
    account_id            BLOB    UNIQUE REFERENCES accounts (id) ON DELETE SET NULL,
    claimed_at            INTEGER,
    used_bytes            INTEGER CHECK (used_bytes IS NULL OR used_bytes >= 0),
    measured_at           INTEGER,
    readonly              INTEGER NOT NULL DEFAULT 0 CHECK (readonly IN (0, 1)),
    last_error            TEXT    CHECK (last_error IS NULL OR length(last_error) <= 600),
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL,
    delete_requested_at   INTEGER,
    delete_path           TEXT    CHECK (delete_path IS NULL OR length(delete_path) BETWEEN 1 AND 200),
    delete_attempts       INTEGER NOT NULL DEFAULT 0 CHECK (delete_attempts >= 0),
    delete_next_at        INTEGER,
    data_deleted_at       INTEGER
) STRICT;

INSERT INTO managed_slots_rebuilt
    (id, label, state, quota_bytes, storage_box_id, subaccount_id, username, server, home_directory,
     host_key_fingerprint, ssh_public_key, ssh_private_key_ct, password_ct, invite_hash,
     invite_expires_at, account_id, claimed_at, used_bytes, measured_at, readonly, last_error,
     created_at, updated_at)
SELECT id, label, state, quota_bytes, storage_box_id, subaccount_id, username, server, home_directory,
     host_key_fingerprint, ssh_public_key, ssh_private_key_ct, password_ct, invite_hash,
     invite_expires_at, account_id, claimed_at, used_bytes, measured_at, readonly, last_error,
     created_at, updated_at
FROM managed_slots;

DROP TABLE managed_slots;
ALTER TABLE managed_slots_rebuilt RENAME TO managed_slots;

CREATE INDEX managed_slots_by_state ON managed_slots (state);
CREATE INDEX managed_slots_removal_due ON managed_slots (delete_next_at) WHERE state = 'deleting';
