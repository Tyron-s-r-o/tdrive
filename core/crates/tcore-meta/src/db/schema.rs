// SPDX-License-Identifier: Apache-2.0
//! Schema migrations. Forward-only: each entry moves the database from version `i` to
//! `i + 1` inside one transaction together with `PRAGMA user_version`. An applied migration is
//! never edited; a change is a new entry. A migration that needs more than SQL (decoding stored
//! records) has a data step in [`after`], run in the same transaction.

use rusqlite::Connection;

use crate::error::MetaResult;

/// The migrations, in order. `MIGRATIONS[0]` creates schema version 1.
pub const MIGRATIONS: &[&str] = &[V1, V2, V3, V4, V5, V6, V7, V8];

/// Schema version this build migrates to.
#[allow(clippy::cast_possible_truncation, reason = "a handful of migrations")]
pub const SCHEMA_VERSION: u32 = MIGRATIONS.len() as u32;

/// Schema version 1.
///
/// Stamps are 32-byte blobs: `seq u64 BE ‖ device[16] ‖ counter u64 BE`.
const V1: &str = r"
CREATE TABLE kv (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
) STRICT, WITHOUT ROWID;

-- Remote tree: the materialised, verified op log.
CREATE TABLE r_node (
    id       BLOB PRIMARY KEY,
    kind     INTEGER NOT NULL,
    parent   BLOB NOT NULL,
    name     TEXT NOT NULL,
    name_key TEXT NOT NULL,
    created  BLOB NOT NULL,
    placed   BLOB NOT NULL,
    content  BLOB,
    head     BLOB,
    trash    BLOB,
    trash_at INTEGER
) STRICT, WITHOUT ROWID;
CREATE INDEX r_node_parent ON r_node (parent, name_key);

CREATE TABLE r_tomb (
    id      BLOB PRIMARY KEY,
    kind    INTEGER NOT NULL,
    parent  BLOB NOT NULL,
    name    TEXT NOT NULL,
    deleted BLOB NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE r_version (
    node  BLOB NOT NULL,
    ord   INTEGER NOT NULL,
    id    BLOB NOT NULL,
    stamp BLOB NOT NULL,
    body  BLOB NOT NULL,
    PRIMARY KEY (node, ord)
) STRICT, WITHOUT ROWID;
CREATE INDEX r_version_id ON r_version (id);

CREATE TABLE r_meta (
    node  BLOB NOT NULL,
    key   TEXT NOT NULL,
    value BLOB NOT NULL,
    PRIMARY KEY (node, key)
) STRICT, WITHOUT ROWID;

-- Blob reference counts of the remote tree; `released` = position of the op that dropped the
-- count to zero (garbage collection waits until every device has seen that position).
CREATE TABLE r_blob (
    blob     BLOB PRIMARY KEY,
    refs     INTEGER NOT NULL,
    released INTEGER
) STRICT, WITHOUT ROWID;

-- Local view: nodes that differ from the remote tree because of pending ops
-- (present = 0: the node is gone in the local view).
CREATE TABLE l_node (
    id       BLOB PRIMARY KEY,
    present  INTEGER NOT NULL,
    kind     INTEGER,
    parent   BLOB,
    name     TEXT,
    head     BLOB,
    trashed  INTEGER,
    size     INTEGER
) STRICT, WITHOUT ROWID;
CREATE INDEX l_node_parent ON l_node (parent);

-- Verification state.
CREATE TABLE chain (
    seq  INTEGER PRIMARY KEY,
    hash BLOB NOT NULL
) STRICT;
CREATE TABLE device_chain (
    device    BLOB PRIMARY KEY,
    counter   INTEGER NOT NULL,
    last_hash BLOB NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE device_op (
    device  BLOB NOT NULL,
    counter INTEGER NOT NULL,
    hash    BLOB NOT NULL,
    seq     INTEGER NOT NULL,
    PRIMARY KEY (device, counter)
) STRICT, WITHOUT ROWID;
CREATE TABLE cp_seen (
    device   BLOB PRIMARY KEY,
    revision INTEGER NOT NULL,
    seq      INTEGER NOT NULL,
    retired  INTEGER NOT NULL,
    leases   BLOB NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE commitment (
    device BLOB NOT NULL,
    seq    INTEGER NOT NULL,
    hash   BLOB NOT NULL,
    PRIMARY KEY (device, seq)
) STRICT, WITHOUT ROWID;

-- Outbox: this device's ops in authoring order (local_id).
-- state: 0 = waiting for blobs, 1 = ready to seal, 2 = sealed (seq set once acknowledged).
CREATE TABLE outbox (
    local_id     INTEGER PRIMARY KEY,
    op_id        BLOB NOT NULL UNIQUE,
    target       BLOB NOT NULL,
    op           BLOB NOT NULL,
    base_seq     INTEGER NOT NULL,
    authored_ms  INTEGER NOT NULL,
    state        INTEGER NOT NULL,
    counter      INTEGER UNIQUE,
    payload      BLOB,
    payload_hash BLOB,
    seq          INTEGER
) STRICT;
CREATE INDEX outbox_target ON outbox (target);

-- Blobs an outbox op needs on storage before it may be sealed.
CREATE TABLE op_blob (
    local_id INTEGER NOT NULL,
    blob     BLOB NOT NULL,
    PRIMARY KEY (local_id, blob)
) STRICT, WITHOUT ROWID;
CREATE INDEX op_blob_blob ON op_blob (blob);

-- Uploads of this device. state: 0 = pending, 1 = durable on storage (sha256 set).
CREATE TABLE upload (
    blob   BLOB PRIMARY KEY,
    kind   INTEGER NOT NULL,
    spec   BLOB NOT NULL,
    state  INTEGER NOT NULL,
    sha256 BLOB,
    size   INTEGER
) STRICT;

-- Small-file entries staged for a pack (ciphertext, already encrypted).
CREATE TABLE pack_entry (
    pack   BLOB NOT NULL,
    offset INTEGER NOT NULL,
    bytes  BLOB NOT NULL,
    PRIMARY KEY (pack, offset)
) STRICT, WITHOUT ROWID;

-- Blob leases of this device (published = listed in a checkpoint written to the box).
CREATE TABLE lease (
    blob      BLOB PRIMARY KEY,
    published INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- Content cache: which versions are on this device.
-- state: 0 = wanted, 1 = cached.
CREATE TABLE cache (
    version     BLOB PRIMARY KEY,
    state       INTEGER NOT NULL,
    bytes       INTEGER NOT NULL,
    last_access INTEGER NOT NULL,
    pinned      INTEGER NOT NULL,
    path        TEXT
) STRICT, WITHOUT ROWID;

-- Transfer queue of tcore-transfer (QueueStore).
CREATE TABLE transfer_job (
    id     INTEGER PRIMARY KEY,
    record BLOB NOT NULL
) STRICT;

INSERT INTO r_node (id, kind, parent, name, name_key, created, placed)
VALUES (zeroblob(16), 1, zeroblob(16), '', '', zeroblob(32), zeroblob(32));
";

/// Schema version 2: what the apps list besides names.
///
/// - `l_node.modified`: modification time of the head version (sorting by date).
/// - `l_node.conflict_of`: the local view predicts this node as the "(conflict)" copy of
///   another (a pending own edit lost against a remote one).
/// - `conflict_copy`: content-conflict copies created by applying the verified log, with the
///   file they split from. Local bookkeeping only; a device that bootstrapped from a snapshot
///   does not know copies created before the snapshot (their name still says "(conflict)").
const V2: &str = r"
ALTER TABLE l_node ADD COLUMN modified INTEGER;
ALTER TABLE l_node ADD COLUMN conflict_of BLOB;
CREATE TABLE conflict_copy (
    node     BLOB PRIMARY KEY,
    original BLOB NOT NULL
) STRICT, WITHOUT ROWID;
";

/// Schema version 3: the photo library (`docs/format/photos.md`).
///
/// Trigger bodies avoid `INSERT OR IGNORE`: an outer statement's conflict clause (the upserts
/// of `r_meta`) overrides the one inside a trigger.
/// - `p_asset`: local index of the assets in the remote tree (timeline, sections, duplicates),
///   maintained from `p_dirty`, which triggers on `r_node` / `r_meta` fill whenever a child of
///   the library root or a `p.*` attribute changes (`db::photo::refresh_index`).
/// - `p_adoption`: gateway uploads this device is adopting or adopted (keyed by inbox name).
const V3: &str = r"
CREATE TABLE p_asset (
    id       BLOB PRIMARY KEY,
    t        INTEGER NOT NULL,
    tz       INTEGER,
    ymd      INTEGER NOT NULL,
    kind     INTEGER NOT NULL,
    fav      INTEGER NOT NULL,
    hidden   INTEGER NOT NULL,
    trashed  INTEGER NOT NULL,
    width    INTEGER NOT NULL,
    height   INTEGER NOT NULL,
    duration INTEGER NOT NULL,
    digest   BLOB
) STRICT, WITHOUT ROWID;
CREATE INDEX p_asset_time ON p_asset (trashed, hidden, t DESC, id DESC);
CREATE INDEX p_asset_day ON p_asset (trashed, hidden, ymd, fav, t);
CREATE INDEX p_asset_digest ON p_asset (digest) WHERE digest IS NOT NULL;

CREATE TABLE p_dirty (
    id BLOB PRIMARY KEY
) STRICT, WITHOUT ROWID;

INSERT OR IGNORE INTO p_dirty SELECT id FROM r_node WHERE parent = X'7f0c3a525e8b4c1d9a6e2b7d40f1c001';

CREATE TRIGGER p_node_ins AFTER INSERT ON r_node WHEN NEW.parent = X'7f0c3a525e8b4c1d9a6e2b7d40f1c001'
BEGIN INSERT INTO p_dirty (id) SELECT NEW.id WHERE NOT EXISTS (SELECT 1 FROM p_dirty WHERE id = NEW.id); END;
CREATE TRIGGER p_node_upd AFTER UPDATE ON r_node WHEN NEW.parent = X'7f0c3a525e8b4c1d9a6e2b7d40f1c001' OR OLD.parent = X'7f0c3a525e8b4c1d9a6e2b7d40f1c001'
BEGIN INSERT INTO p_dirty (id) SELECT NEW.id WHERE NOT EXISTS (SELECT 1 FROM p_dirty WHERE id = NEW.id); END;
CREATE TRIGGER p_node_del AFTER DELETE ON r_node WHEN OLD.parent = X'7f0c3a525e8b4c1d9a6e2b7d40f1c001'
BEGIN INSERT INTO p_dirty (id) SELECT OLD.id WHERE NOT EXISTS (SELECT 1 FROM p_dirty WHERE id = OLD.id); END;
CREATE TRIGGER p_meta_ins AFTER INSERT ON r_meta WHEN substr(NEW.key, 1, 2) = 'p.'
BEGIN INSERT INTO p_dirty (id) SELECT NEW.node WHERE NOT EXISTS (SELECT 1 FROM p_dirty WHERE id = NEW.node); END;
CREATE TRIGGER p_meta_upd AFTER UPDATE ON r_meta WHEN substr(NEW.key, 1, 2) = 'p.'
BEGIN INSERT INTO p_dirty (id) SELECT NEW.node WHERE NOT EXISTS (SELECT 1 FROM p_dirty WHERE id = NEW.node); END;
CREATE TRIGGER p_meta_del AFTER DELETE ON r_meta WHEN substr(OLD.key, 1, 2) = 'p.'
BEGIN INSERT INTO p_dirty (id) SELECT OLD.node WHERE NOT EXISTS (SELECT 1 FROM p_dirty WHERE id = OLD.node); END;

CREATE TABLE p_adoption (
    name     BLOB PRIMARY KEY,
    upload   BLOB,
    state    INTEGER NOT NULL,
    request  BLOB NOT NULL,
    asset    BLOB NOT NULL,
    resource BLOB NOT NULL,
    staged   TEXT,
    digest   BLOB,
    size     INTEGER,
    error    TEXT,
    updated  INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX p_adoption_upload ON p_adoption (upload);
";

/// Schema version 4: the timeline index by media class and size.
///
/// - `p_asset.media`: the asset's class for filtering — 2 video (kind flag video), 1 screenshot
///   (not a video), 0 photo (everything else: Live Photos, bursts, RAW …). Every asset is in
///   exactly one class, so a filter is a set of classes.
/// - `p_asset.bytes`: plaintext bytes of the asset's resources (head versions of the files in
///   it), for library totals.
/// - `p_asset_media` pages one class (or merges a few) by time without sorting; `p_asset_day`
///   gains `media`, so sections and counts of a class stay index-only.
/// - Triggers mark an asset when a file inside it is created, changed, moved or deleted (its
///   size changes the asset's bytes).
/// - Existing rows get their class at once and are all marked for recomputation (bytes): the
///   next query refreshes them from the remote tree; nothing is downloaded or re-imported.
const V4: &str = r"
ALTER TABLE p_asset ADD COLUMN media INTEGER NOT NULL DEFAULT 0;
ALTER TABLE p_asset ADD COLUMN bytes INTEGER NOT NULL DEFAULT 0;
UPDATE p_asset SET media = CASE WHEN kind & 2 != 0 THEN 2 WHEN kind & 8 != 0 THEN 1 ELSE 0 END;
DROP INDEX p_asset_day;
CREATE INDEX p_asset_day ON p_asset (trashed, hidden, ymd, fav, t, media);
CREATE INDEX p_asset_media ON p_asset (trashed, hidden, media, t DESC, id DESC);

CREATE TRIGGER p_res_ins AFTER INSERT ON r_node
WHEN EXISTS (SELECT 1 FROM r_node a WHERE a.id = NEW.parent AND a.parent = X'7f0c3a525e8b4c1d9a6e2b7d40f1c001')
BEGIN INSERT INTO p_dirty (id) SELECT NEW.parent WHERE NOT EXISTS (SELECT 1 FROM p_dirty WHERE id = NEW.parent); END;
CREATE TRIGGER p_res_upd AFTER UPDATE ON r_node
WHEN NOT (NEW.parent = X'7f0c3a525e8b4c1d9a6e2b7d40f1c001' AND OLD.parent = X'7f0c3a525e8b4c1d9a6e2b7d40f1c001')
BEGIN
INSERT INTO p_dirty (id) SELECT NEW.parent
  WHERE NOT EXISTS (SELECT 1 FROM p_dirty WHERE id = NEW.parent)
    AND EXISTS (SELECT 1 FROM r_node a WHERE a.id = NEW.parent AND a.parent = X'7f0c3a525e8b4c1d9a6e2b7d40f1c001');
INSERT INTO p_dirty (id) SELECT OLD.parent
  WHERE OLD.parent != NEW.parent
    AND NOT EXISTS (SELECT 1 FROM p_dirty WHERE id = OLD.parent)
    AND EXISTS (SELECT 1 FROM r_node a WHERE a.id = OLD.parent AND a.parent = X'7f0c3a525e8b4c1d9a6e2b7d40f1c001');
END;
CREATE TRIGGER p_res_del AFTER DELETE ON r_node
WHEN EXISTS (SELECT 1 FROM r_node a WHERE a.id = OLD.parent AND a.parent = X'7f0c3a525e8b4c1d9a6e2b7d40f1c001')
BEGIN INSERT INTO p_dirty (id) SELECT OLD.parent WHERE NOT EXISTS (SELECT 1 FROM p_dirty WHERE id = OLD.parent); END;

INSERT INTO p_dirty (id) SELECT a.id FROM p_asset a WHERE NOT EXISTS (SELECT 1 FROM p_dirty d WHERE d.id = a.id);
";

/// Schema version 5: attributes by key. Album membership is an attribute of the album keyed by
/// the member (`photo::member_key`): "which albums hold this photo" was a scan of every attribute
/// of the library (`r_meta` is keyed by node first) on every photo detail and every import
/// confirmation.
const V5: &str = r"
CREATE INDEX r_meta_key ON r_meta (key);
";

/// Schema version 6: display times of folders.
///
/// - `r_node.modified`: the newest author's wall clock (unix ms) among the ops that created,
///   renamed or moved the node, or added, removed or renamed one of its entries (Finder's folder
///   date). Maintained by the apply rules (`TreeWrite::touch`); display only, not part of the
///   canonical state. Files keep showing their head version's modification time.
/// - Existing folders are filled by [`after`] from what the tree records (the newest time among
///   their entries: file versions, subfolders, trash marks); the op log's clocks of past ops are
///   not stored locally, so a folder with nothing inside stays without a time until it changes.
/// - `l_node.digest`: the local view's `tdrive.sha256` attribute of a file (format revision 5),
///   so a pending upload lists its digest; the remote side reads `r_meta` by key.
/// - `diag_log`: a bounded local diagnostics log (upload failures, staging clean-up), never
///   synced; entries name nodes and staged copies by id, never by file name or path.
const V6: &str = r"
ALTER TABLE r_node ADD COLUMN modified INTEGER;
ALTER TABLE l_node ADD COLUMN digest BLOB;
CREATE TABLE diag_log (
    id     INTEGER PRIMARY KEY,
    at_ms  INTEGER NOT NULL,
    kind   TEXT NOT NULL,
    detail TEXT NOT NULL
) STRICT;
";

/// Schema version 7: the local change journal (`db::changes`).
///
/// - `x_change`: one row per node whose listed state changed, keyed by a growing position
///   (`seq`, never reused: `AUTOINCREMENT`). A node changed again moves to a new position (its
///   older row is deleted), so the journal holds at most one row per node. Local only: never
///   synced, not part of the format; it feeds the File Provider working set and Spotlight.
/// - Triggers on `r_node` (the log-applied tree), `l_node` (the local overlay of pending ops),
///   the content digest attribute in `r_meta` and the outbox state of a pending upload (the
///   entry's "uploading") cover every code path that changes what a listing shows: apply,
///   submit, rebase, snapshot import, trash purge. Updates that change none of the listed
///   columns are not journalled.
/// - `x_change_floor`: positions at or below it were pruned; an anchor below it has expired.
///   It starts at 1 and the positions at 2, so anchor 0 ("nothing seen") is always expired.
const V7: &str = r"
CREATE TABLE x_change (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id  BLOB NOT NULL
) STRICT;
CREATE INDEX x_change_id ON x_change (id);
CREATE TABLE x_change_floor (
    k   INTEGER PRIMARY KEY CHECK (k = 0),
    seq INTEGER NOT NULL
) STRICT;
INSERT INTO x_change_floor (k, seq) VALUES (0, 1);
INSERT INTO sqlite_sequence (name, seq) VALUES ('x_change', 1);

CREATE TRIGGER x_r_ins AFTER INSERT ON r_node
BEGIN DELETE FROM x_change WHERE id = NEW.id; INSERT INTO x_change (id) VALUES (NEW.id); END;
CREATE TRIGGER x_r_upd AFTER UPDATE ON r_node
WHEN OLD.kind IS NOT NEW.kind OR OLD.parent IS NOT NEW.parent OR OLD.name IS NOT NEW.name
  OR OLD.head IS NOT NEW.head OR OLD.trash IS NOT NEW.trash OR OLD.modified IS NOT NEW.modified
BEGIN DELETE FROM x_change WHERE id = NEW.id; INSERT INTO x_change (id) VALUES (NEW.id); END;
CREATE TRIGGER x_r_del AFTER DELETE ON r_node
BEGIN DELETE FROM x_change WHERE id = OLD.id; INSERT INTO x_change (id) VALUES (OLD.id); END;

CREATE TRIGGER x_l_ins AFTER INSERT ON l_node
BEGIN DELETE FROM x_change WHERE id = NEW.id; INSERT INTO x_change (id) VALUES (NEW.id); END;
CREATE TRIGGER x_l_upd AFTER UPDATE ON l_node
BEGIN DELETE FROM x_change WHERE id = NEW.id; INSERT INTO x_change (id) VALUES (NEW.id); END;
CREATE TRIGGER x_l_del AFTER DELETE ON l_node
BEGIN DELETE FROM x_change WHERE id = OLD.id; INSERT INTO x_change (id) VALUES (OLD.id); END;

-- A pending new file or version whose content reached the storage stops uploading.
CREATE TRIGGER x_o_upd AFTER UPDATE OF state ON outbox
WHEN OLD.state = 0 AND NEW.state != 0 AND substr(NEW.op, 1, 1) IN (x'02', x'03')
BEGIN DELETE FROM x_change WHERE id = NEW.target; INSERT INTO x_change (id) VALUES (NEW.target); END;

CREATE TRIGGER x_m_ins AFTER INSERT ON r_meta WHEN NEW.key = 'tdrive.sha256'
BEGIN DELETE FROM x_change WHERE id = NEW.node; INSERT INTO x_change (id) VALUES (NEW.node); END;
CREATE TRIGGER x_m_upd AFTER UPDATE ON r_meta WHEN NEW.key = 'tdrive.sha256' AND OLD.value IS NOT NEW.value
BEGIN DELETE FROM x_change WHERE id = NEW.node; INSERT INTO x_change (id) VALUES (NEW.node); END;
CREATE TRIGGER x_m_del AFTER DELETE ON r_meta WHEN OLD.key = 'tdrive.sha256'
BEGIN DELETE FROM x_change WHERE id = OLD.node; INSERT INTO x_change (id) VALUES (OLD.node); END;
";

/// Schema version 8: photos hidden from the Library by albums (`p.nolib`,
/// `docs/format/photos.md`).
///
/// `p_asset.hidden` becomes three-valued: 0 shown, 1 hidden per photo (`p.hidden`), 2 hidden
/// from the timeline because the asset is a member of an album (not in the trash) carrying
/// `p.nolib`, or of any album while the albums root carries it (the account-wide setting), and
/// is not itself in the trash. Timeline, sections and counts keep asking `hidden = 0` on the
/// same indexes; the Hidden album keeps asking `hidden = 1`.
///
/// Triggers mark the assets whose value may change: a membership added or changed while its
/// album (or the albums root) is flagged, any membership removed (an album deletion removes its
/// attributes in no particular order), an album's flag set, changed or cleared (its members),
/// the albums root's flag (every album member), and an album trashed or restored (its members).
const V8: &str = r"
CREATE TRIGGER p_member_ins AFTER INSERT ON r_meta
WHEN substr(NEW.key, 1, 2) = 'm.' AND length(NEW.key) = 34
  AND (EXISTS (SELECT 1 FROM r_meta f WHERE f.node = NEW.node AND f.key = 'p.nolib') OR EXISTS (SELECT 1 FROM r_meta g WHERE g.node = X'7f0c3a525e8b4c1d9a6e2b7d40f1c002' AND g.key = 'p.nolib'))
BEGIN INSERT INTO p_dirty (id) SELECT unhex(substr(NEW.key, 3))
  WHERE unhex(substr(NEW.key, 3)) IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM p_dirty WHERE id = unhex(substr(NEW.key, 3))); END;
CREATE TRIGGER p_member_upd AFTER UPDATE ON r_meta
WHEN substr(NEW.key, 1, 2) = 'm.' AND length(NEW.key) = 34
  AND (EXISTS (SELECT 1 FROM r_meta f WHERE f.node = NEW.node AND f.key = 'p.nolib') OR EXISTS (SELECT 1 FROM r_meta g WHERE g.node = X'7f0c3a525e8b4c1d9a6e2b7d40f1c002' AND g.key = 'p.nolib'))
BEGIN INSERT INTO p_dirty (id) SELECT unhex(substr(NEW.key, 3))
  WHERE unhex(substr(NEW.key, 3)) IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM p_dirty WHERE id = unhex(substr(NEW.key, 3))); END;
CREATE TRIGGER p_member_del AFTER DELETE ON r_meta
WHEN substr(OLD.key, 1, 2) = 'm.' AND length(OLD.key) = 34
BEGIN INSERT INTO p_dirty (id) SELECT unhex(substr(OLD.key, 3))
  WHERE unhex(substr(OLD.key, 3)) IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM p_dirty WHERE id = unhex(substr(OLD.key, 3))); END;

CREATE TRIGGER p_nolib_ins AFTER INSERT ON r_meta WHEN NEW.key = 'p.nolib' AND NEW.node != X'7f0c3a525e8b4c1d9a6e2b7d40f1c002'
BEGIN INSERT INTO p_dirty (id) SELECT unhex(substr(m.key, 3)) FROM r_meta m
  WHERE m.node = NEW.node AND m.key >= 'm.' AND m.key < 'm/' AND length(m.key) = 34
    AND unhex(substr(m.key, 3)) IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM p_dirty d WHERE d.id = unhex(substr(m.key, 3))); END;
CREATE TRIGGER p_nolib_upd AFTER UPDATE ON r_meta WHEN NEW.key = 'p.nolib' AND NEW.node != X'7f0c3a525e8b4c1d9a6e2b7d40f1c002'
BEGIN INSERT INTO p_dirty (id) SELECT unhex(substr(m.key, 3)) FROM r_meta m
  WHERE m.node = NEW.node AND m.key >= 'm.' AND m.key < 'm/' AND length(m.key) = 34
    AND unhex(substr(m.key, 3)) IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM p_dirty d WHERE d.id = unhex(substr(m.key, 3))); END;
CREATE TRIGGER p_nolib_del AFTER DELETE ON r_meta WHEN OLD.key = 'p.nolib' AND OLD.node != X'7f0c3a525e8b4c1d9a6e2b7d40f1c002'
BEGIN INSERT INTO p_dirty (id) SELECT unhex(substr(m.key, 3)) FROM r_meta m
  WHERE m.node = OLD.node AND m.key >= 'm.' AND m.key < 'm/' AND length(m.key) = 34
    AND unhex(substr(m.key, 3)) IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM p_dirty d WHERE d.id = unhex(substr(m.key, 3))); END;
CREATE TRIGGER p_nolib_all_ins AFTER INSERT ON r_meta WHEN NEW.key = 'p.nolib' AND NEW.node = X'7f0c3a525e8b4c1d9a6e2b7d40f1c002'
BEGIN INSERT INTO p_dirty (id) SELECT DISTINCT unhex(substr(m.key, 3)) FROM r_meta m
  WHERE m.key >= 'm.' AND m.key < 'm/' AND length(m.key) = 34
    AND unhex(substr(m.key, 3)) IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM p_dirty d WHERE d.id = unhex(substr(m.key, 3))); END;
CREATE TRIGGER p_nolib_all_upd AFTER UPDATE ON r_meta WHEN NEW.key = 'p.nolib' AND NEW.node = X'7f0c3a525e8b4c1d9a6e2b7d40f1c002'
BEGIN INSERT INTO p_dirty (id) SELECT DISTINCT unhex(substr(m.key, 3)) FROM r_meta m
  WHERE m.key >= 'm.' AND m.key < 'm/' AND length(m.key) = 34
    AND unhex(substr(m.key, 3)) IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM p_dirty d WHERE d.id = unhex(substr(m.key, 3))); END;
CREATE TRIGGER p_nolib_all_del AFTER DELETE ON r_meta WHEN OLD.key = 'p.nolib' AND OLD.node = X'7f0c3a525e8b4c1d9a6e2b7d40f1c002'
BEGIN INSERT INTO p_dirty (id) SELECT DISTINCT unhex(substr(m.key, 3)) FROM r_meta m
  WHERE m.key >= 'm.' AND m.key < 'm/' AND length(m.key) = 34
    AND unhex(substr(m.key, 3)) IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM p_dirty d WHERE d.id = unhex(substr(m.key, 3))); END;
CREATE TRIGGER p_nolib_trash AFTER UPDATE OF trash ON r_node
WHEN OLD.trash IS NOT NEW.trash
BEGIN INSERT INTO p_dirty (id) SELECT unhex(substr(m.key, 3)) FROM r_meta m
  WHERE m.node = NEW.id AND m.key >= 'm.' AND m.key < 'm/' AND length(m.key) = 34
    AND unhex(substr(m.key, 3)) IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM p_dirty d WHERE d.id = unhex(substr(m.key, 3))); END;
";

/// The data step of migration `version` (1-based), if it has one; runs in its transaction.
///
/// # Errors
///
/// SQLite failures.
pub fn after(conn: &Connection, version: usize) -> MetaResult<()> {
    if version == 6 {
        super::tree::backfill_modified(conn)?;
    }
    Ok(())
}
