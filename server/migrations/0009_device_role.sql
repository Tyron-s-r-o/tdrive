-- no-transaction
-- Device role (phase 16, plan 16-05; SERVER-SPEC 2.6 and 2.6.1) and the `web` platform.
--
-- `role` is 'full' (every device so far) or 'viewer' (a paired TV, or a sign-in that asked for
-- less): the server refuses a viewer session every route outside its allow-list. `web` joins the
-- platforms for a browser client, which registers as a viewer device.
--
-- SQLite cannot change a column's CHECK in place, so `devices` is rebuilt with the documented
-- procedure (https://sqlite.org/lang_altertable.html#otheralter). Dropping the old table with
-- foreign keys on would cascade into sessions, push tokens and upload tokens, and foreign keys
-- can only be switched off outside a transaction: hence `-- no-transaction` above and an explicit
-- transaction here, so the rebuild is all or nothing.
--
-- The first statement in the transaction adds `role` to the old table. If this script ever ran a
-- second time (a crash after COMMIT but before sqlx recorded the migration), that statement fails
-- with "duplicate column name" and nothing changes, instead of a rebuild that would reset every
-- role to 'full'. The operator then records version 9 in `_sqlx_migrations` by hand.
PRAGMA foreign_keys = OFF;

BEGIN IMMEDIATE;

ALTER TABLE devices ADD COLUMN role TEXT NOT NULL DEFAULT 'full' CHECK (role IN ('full', 'viewer'));

CREATE TABLE devices_rebuilt (
    id               BLOB    PRIMARY KEY CHECK (length(id) = 16),
    account_id       BLOB    NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    platform         TEXT    NOT NULL CHECK (platform IN ('ios', 'ipados', 'macos', 'android', 'windows', 'linux', 'other', 'web')),
    client_version   TEXT    NOT NULL,
    display_name_ct  BLOB,
    created_at       INTEGER NOT NULL,
    last_seen_day    INTEGER NOT NULL, -- unix day number, deliberately coarse
    install_tag      BLOB    CHECK (install_tag IS NULL OR length(install_tag) = 32), -- 0006
    role             TEXT    NOT NULL DEFAULT 'full' CHECK (role IN ('full', 'viewer'))
) STRICT;

INSERT INTO devices_rebuilt
    (id, account_id, platform, client_version, display_name_ct, created_at, last_seen_day, install_tag, role)
SELECT id, account_id, platform, client_version, display_name_ct, created_at, last_seen_day, install_tag, role
FROM devices;

DROP TABLE devices;
ALTER TABLE devices_rebuilt RENAME TO devices;

CREATE INDEX devices_by_account ON devices (account_id);
CREATE INDEX devices_by_install_tag ON devices (account_id, install_tag) WHERE install_tag IS NOT NULL;

COMMIT;

PRAGMA foreign_keys = ON;
