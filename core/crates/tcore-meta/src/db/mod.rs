// SPDX-License-Identifier: Apache-2.0
//! The local database of one account profile: SQLite through `rusqlite` with the SQLite
//! amalgamation compiled in (`bundled`).
//!
//! # Durability and crash consistency
//!
//! - WAL journal, `synchronous = FULL`: a committed transaction survives a process kill and a
//!   power loss. A process kill between any two statements of a transaction leaves the last
//!   committed state (SQLite's atomic commit); every multi-step change of the engine is one
//!   transaction ([`Db::transaction`]), and every external effect is idempotent and re-derived
//!   from the database after a restart.
//! - Tests inject crashes between statements with a [`CrashHook`]: the hook makes the current
//!   call fail with [`MetaError::InjectedCrash`], the open transaction is dropped (rolled back)
//!   and the caller behaves as if the process had died.
//!
//! # Memory
//!
//! Page cache capped at 2 MiB, no memory-mapped I/O, temporary tables in memory: the database
//! fits the budget of an app extension; the tree is never loaded as a whole.

pub mod changes;
pub mod photo;
mod queue;
mod schema;
mod state;
mod tree;

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use rusqlite::{OptionalExtension, params};

pub use changes::{CHANGE_JOURNAL_KEEP, ChangesPage};
pub use queue::{SqliteQueueStore, decode_job_record, encode_job_record};
pub use schema::{MIGRATIONS, SCHEMA_VERSION};
pub use state::{
    BlobRecord, CONTENT_DIGEST_ATTR, ChainOf, CheckpointSeen, Confirmed, DEVICE_OP_HISTORY,
    HaltRecord, K_CP_REVISION, LocalEntry, LocalUsage, OutboxRow, OutboxState, StateRead,
    UploadRow, decode_stamp, encode_stamp, export_tree,
};
pub use tree::SqlTree;

/// The SQLite connection type of [`Db::conn`], for callers without a direct `rusqlite` dependency.
pub use rusqlite::Connection;

use crate::error::{MetaError, MetaResult};

/// Decides whether to crash at a labelled point (tests).
pub type CrashHook = Arc<dyn Fn(&'static str) -> bool + Send + Sync>;

/// The database of one account profile.
pub struct Db {
    conn: Connection,
    crash: Option<CrashHook>,
}

impl fmt::Debug for Db {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Db").field("crash_hook", &self.crash.is_some()).finish_non_exhaustive()
    }
}

/// How long a connection waits for another connection's write lock before failing. Several
/// connections share one profile file (the engine, the facade's reader, the transfer queue);
/// every write is a short `BEGIN IMMEDIATE` transaction or a single statement, so waiting is
/// always the right answer and an error means something held the lock far too long.
pub const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Settings every connection to a profile file gets. The busy timeout comes first: even
/// switching to WAL can meet a lock held by another connection.
///
/// # Errors
///
/// SQLite failures.
pub fn configure(conn: &Connection, file: bool) -> MetaResult<()> {
    conn.busy_timeout(BUSY_TIMEOUT)?;
    if file {
        conn.pragma_update(None, "journal_mode", "WAL")?;
    }
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "cache_size", -2048)?;
    conn.pragma_update(None, "mmap_size", 0)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    Ok(())
}

/// Caps the SQLite page cache of `conn` at `kib` KiB (at least 64; [`configure`] sets 2 MiB).
/// For memory-tight processes (an app extension); every connection has its own cache.
///
/// # Errors
///
/// SQLite failures.
pub fn set_cache_kib(conn: &Connection, kib: u32) -> MetaResult<()> {
    conn.pragma_update(None, "cache_size", -i64::from(kib.max(64)))?;
    Ok(())
}

/// Applies the pending migrations of `migrations` to `conn`, each in its own transaction.
///
/// # Errors
///
/// [`MetaError::SchemaTooNew`] if the file is newer than `migrations`; SQLite failures.
pub fn migrate(conn: &mut Connection, migrations: &[&str]) -> MetaResult<u32> {
    let known = u32::try_from(migrations.len()).unwrap_or(u32::MAX);
    let current: u32 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if current > known {
        return Err(MetaError::SchemaTooNew { found: current, supported: known });
    }
    for (i, sql) in migrations.iter().enumerate().skip(current as usize) {
        // Immediate: a deferred transaction that reads and then writes fails at once (not
        // after the busy timeout) when another connection wrote in between.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute_batch(sql)?;
        schema::after(&tx, i + 1)?;
        tx.pragma_update(None, "user_version", i64::try_from(i + 1).unwrap_or(i64::MAX))?;
        tx.commit()?;
    }
    Ok(known)
}

impl Db {
    /// Opens (creating if needed) the database file at `path` and migrates it.
    ///
    /// # Errors
    ///
    /// SQLite failures; [`MetaError::SchemaTooNew`].
    pub fn open(path: impl AsRef<Path>) -> MetaResult<Self> {
        let mut conn = Connection::open(path)?;
        configure(&conn, true)?;
        migrate(&mut conn, MIGRATIONS)?;
        Ok(Self { conn, crash: None })
    }

    /// An in-memory database (tests and the simulation; "crashes" keep the connection).
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn open_in_memory() -> MetaResult<Self> {
        let mut conn = Connection::open_in_memory()?;
        configure(&conn, false)?;
        migrate(&mut conn, MIGRATIONS)?;
        Ok(Self { conn, crash: None })
    }

    /// Wraps an existing connection and migrates it.
    ///
    /// # Errors
    ///
    /// SQLite failures; [`MetaError::SchemaTooNew`].
    pub fn from_connection(mut conn: Connection) -> MetaResult<Self> {
        migrate(&mut conn, MIGRATIONS)?;
        Ok(Self { conn, crash: None })
    }

    /// Installs or clears the crash-injection hook.
    pub fn set_crash_hook(&mut self, hook: Option<CrashHook>) {
        self.crash = hook;
    }

    /// The schema version of the file.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn schema_version(&self) -> MetaResult<u32> {
        Ok(self.conn.pragma_query_value(None, "user_version", |r| r.get(0))?)
    }

    /// Read access outside a transaction (one statement is atomic by itself).
    #[must_use]
    pub const fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Begins a write transaction (`BEGIN IMMEDIATE`).
    ///
    /// # Errors
    ///
    /// SQLite failures; [`MetaError::InjectedCrash`].
    pub fn transaction(&mut self) -> MetaResult<Tx<'_>> {
        let crash = self.crash.clone();
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let tx = Tx { tx, crash };
        tx.hook("tx.begin")?;
        Ok(tx)
    }

    /// Copies the whole database into `dest` (tests: "restore the device from a backup").
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn backup_to(&self, dest: &mut Self) -> MetaResult<()> {
        let backup = rusqlite::backup::Backup::new(&self.conn, &mut dest.conn)?;
        backup.run_to_completion(256, std::time::Duration::ZERO, None)?;
        Ok(())
    }
}

/// A write transaction. Dropped without [`Tx::commit`] it rolls back.
pub struct Tx<'a> {
    tx: rusqlite::Transaction<'a>,
    crash: Option<CrashHook>,
}

impl fmt::Debug for Tx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tx").finish_non_exhaustive()
    }
}

impl Tx<'_> {
    /// A crash-injection point.
    ///
    /// # Errors
    ///
    /// [`MetaError::InjectedCrash`] if the hook fires.
    pub fn hook(&self, at: &'static str) -> MetaResult<()> {
        if self.crash.as_ref().is_some_and(|h| h(at)) {
            return Err(MetaError::InjectedCrash(at));
        }
        Ok(())
    }

    /// Commits.
    ///
    /// # Errors
    ///
    /// SQLite failures; [`MetaError::InjectedCrash`] (before the commit: nothing is written).
    pub fn commit(self) -> MetaResult<()> {
        self.hook("tx.commit")?;
        self.tx.commit()?;
        Ok(())
    }

    /// The underlying connection.
    #[must_use]
    pub fn conn(&self) -> &Connection {
        &self.tx
    }

    /// The remote tree as a [`crate::tree::TreeWrite`] store.
    #[must_use]
    pub fn tree(&self) -> SqlTree<'_> {
        SqlTree::new(&self.tx, self.crash.as_ref())
    }

    /// The remote tree while applying the op at `seq`.
    #[must_use]
    pub fn tree_at(&self, seq: u64) -> SqlTree<'_> {
        SqlTree::new(&self.tx, self.crash.as_ref()).at(seq)
    }

    /// A value from the key-value table.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn kv_get(&self, key: &str) -> MetaResult<Option<Vec<u8>>> {
        kv_get(&self.tx, key)
    }

    /// Stores a value in the key-value table.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn kv_set(&self, key: &str, value: &[u8]) -> MetaResult<()> {
        self.tx.execute(
            "INSERT INTO kv (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = ?2",
            params![key, value],
        )?;
        Ok(())
    }

    /// Removes a value.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn kv_del(&self, key: &str) -> MetaResult<()> {
        self.tx.execute("DELETE FROM kv WHERE key = ?1", params![key])?;
        Ok(())
    }

    /// A `u64` from the key-value table (0 if absent).
    ///
    /// # Errors
    ///
    /// SQLite failures; malformed value.
    pub fn kv_u64(&self, key: &str) -> MetaResult<u64> {
        kv_u64(&self.tx, key)
    }

    /// Removes every value whose key starts with `prefix`.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn kv_del_prefix(&self, prefix: &str) -> MetaResult<()> {
        self.tx.execute("DELETE FROM kv WHERE substr(key, 1, length(?1)) = ?1", params![prefix])?;
        Ok(())
    }

    /// Stores a `u64`.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn kv_set_u64(&self, key: &str, v: u64) -> MetaResult<()> {
        self.kv_set(key, &v.to_be_bytes())
    }
}

/// Reads a key-value entry.
///
/// # Errors
///
/// SQLite failures.
pub fn kv_get(conn: &Connection, key: &str) -> MetaResult<Option<Vec<u8>>> {
    Ok(conn
        .query_row("SELECT value FROM kv WHERE key = ?1", params![key], |r| r.get(0))
        .optional()?)
}

/// Key-value entries whose key starts with `prefix`, by key.
///
/// # Errors
///
/// SQLite failures.
pub fn kv_prefix(conn: &Connection, prefix: &str) -> MetaResult<Vec<(String, Vec<u8>)>> {
    let mut st = conn.prepare_cached(
        "SELECT key, value FROM kv WHERE substr(key, 1, length(?1)) = ?1 ORDER BY key",
    )?;
    let rows = st
        .query_map(params![prefix], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Reads a `u64` key-value entry (0 if absent).
///
/// # Errors
///
/// SQLite failures; malformed value.
pub fn kv_u64(conn: &Connection, key: &str) -> MetaResult<u64> {
    match kv_get(conn, key)? {
        None => Ok(0),
        Some(v) => {
            let arr: [u8; 8] = v
                .as_slice()
                .try_into()
                .map_err(|_| MetaError::Db(format!("kv {key} is not a u64")))?;
            Ok(u64::from_be_bytes(arr))
        }
    }
}

/// Entries kept in the diagnostics log ([`diag_add`]); older ones are dropped.
pub const DIAG_LOG_KEEP: i64 = 1000;

/// One entry of the local diagnostics log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagEntry {
    /// When (unix ms).
    pub at_ms: u64,
    /// What happened (`upload_failed`, `staging_removed`, …).
    pub kind: String,
    /// Details: ids, codes, ages; never file names or paths.
    pub detail: String,
}

/// Appends to the local diagnostics log (bounded to [`DIAG_LOG_KEEP`] entries).
///
/// # Errors
///
/// SQLite failures.
pub fn diag_add(conn: &Connection, at_ms: u64, kind: &str, detail: &str) -> MetaResult<()> {
    conn.prepare_cached("INSERT INTO diag_log (at_ms, kind, detail) VALUES (?1, ?2, ?3)")?
        .execute(params![i64::try_from(at_ms).unwrap_or(i64::MAX), kind, detail])?;
    conn.prepare_cached("DELETE FROM diag_log WHERE id <= (SELECT max(id) FROM diag_log) - ?1")?
        .execute(params![DIAG_LOG_KEEP])?;
    Ok(())
}

/// The newest `limit` entries of the diagnostics log, newest first.
///
/// # Errors
///
/// SQLite failures.
pub fn diag_recent(conn: &Connection, limit: usize) -> MetaResult<Vec<DiagEntry>> {
    let mut st =
        conn.prepare_cached("SELECT at_ms, kind, detail FROM diag_log ORDER BY id DESC LIMIT ?1")?;
    let rows = st
        .query_map(params![i64::try_from(limit).unwrap_or(i64::MAX)], |r| {
            Ok(DiagEntry {
                at_ms: u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
                kind: r.get(1)?,
                detail: r.get(2)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_are_forward_only_and_idempotent() {
        let mut conn = Connection::open_in_memory().unwrap();
        assert_eq!(migrate(&mut conn, MIGRATIONS).unwrap(), SCHEMA_VERSION);
        let v: u32 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(v, SCHEMA_VERSION);
        // Re-running changes nothing.
        migrate(&mut conn, MIGRATIONS).unwrap();
        let roots: i64 = conn.query_row("SELECT count(*) FROM r_node", [], |r| r.get(0)).unwrap();
        assert_eq!(roots, 1);
        // A later migration keeps the data and bumps the version.
        conn.execute("INSERT INTO kv (key, value) VALUES ('x', x'01')", []).unwrap();
        let mut next: Vec<&str> = MIGRATIONS.to_vec();
        next.push("ALTER TABLE cache ADD COLUMN note TEXT;");
        assert_eq!(migrate(&mut conn, &next).unwrap(), SCHEMA_VERSION + 1);
        let x: Vec<u8> =
            conn.query_row("SELECT value FROM kv WHERE key = 'x'", [], |r| r.get(0)).unwrap();
        assert_eq!(x, vec![1]);
        // A build that knows fewer migrations refuses the newer file.
        assert_eq!(
            migrate(&mut conn, MIGRATIONS),
            Err(MetaError::SchemaTooNew { found: SCHEMA_VERSION + 1, supported: SCHEMA_VERSION })
        );
    }

    #[test]
    fn a_failing_migration_leaves_the_previous_version() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn, MIGRATIONS).unwrap();
        let mut next: Vec<&str> = MIGRATIONS.to_vec();
        next.push("CREATE TABLE t1 (a INTEGER); THIS IS NOT SQL;");
        assert!(migrate(&mut conn, &next).is_err());
        let v: u32 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(v, SCHEMA_VERSION);
        let t1: i64 = conn
            .query_row("SELECT count(*) FROM sqlite_master WHERE name = 't1'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(t1, 0, "the half-applied migration was rolled back");
    }

    #[test]
    fn file_database_reopens_at_the_same_version() {
        let dir = std::env::temp_dir().join(format!("tcore-meta-db-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profile.sqlite3");
        let _ = std::fs::remove_file(&path);
        {
            let mut db = Db::open(&path).unwrap();
            let tx = db.transaction().unwrap();
            tx.kv_set_u64("k", 42).unwrap();
            tx.commit().unwrap();
        }
        {
            let mut db = Db::open(&path).unwrap();
            assert_eq!(db.schema_version().unwrap(), SCHEMA_VERSION);
            assert_eq!(kv_u64(db.conn(), "k").unwrap(), 42);
            // An uncommitted transaction (process killed before commit) leaves nothing.
            let tx = db.transaction().unwrap();
            tx.kv_set_u64("k", 7).unwrap();
            drop(tx);
            assert_eq!(kv_u64(db.conn(), "k").unwrap(), 42);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_all_lists_every_present_node_but_the_root() {
        use crate::{NodeId, NodeKind};
        let entry = |id: u8,
                     present: bool,
                     kind: NodeKind,
                     parent: NodeId,
                     trashed: bool,
                     size: Option<u64>| LocalEntry {
            id: NodeId([id; 16]),
            present,
            kind,
            parent,
            name: format!("n{id}"),
            head: None,
            trashed,
            size,
            modified_ms: size.map(|_| 1),
            conflict_of: None,
            content_digest: None,
            uploading: false,
        };
        let mut db = Db::open_in_memory().unwrap();
        assert!(db.conn().local_all().unwrap().is_empty(), "the root is not listed");
        let folder = NodeId([1; 16]);
        let tx = db.transaction().unwrap();
        tx.local_replace(&[
            entry(1, true, NodeKind::Folder, NodeId::ROOT, true, None),
            entry(2, true, NodeKind::File, folder, false, Some(700)),
            entry(3, false, NodeKind::File, NodeId::ROOT, false, Some(5)),
        ])
        .unwrap();
        tx.commit().unwrap();
        let mut all = db.conn().local_all().unwrap();
        all.sort_by_key(|e| e.id);
        assert_eq!(
            all.iter().map(|e| (e.id.0[0], e.trashed, e.size)).collect::<Vec<_>>(),
            [(1, true, None), (2, false, Some(700))]
        );
    }

    #[test]
    fn crash_hook_rolls_back() {
        let mut db = Db::open_in_memory().unwrap();
        db.set_crash_hook(Some(Arc::new(|at| at == "tx.commit")));
        let tx = db.transaction().unwrap();
        tx.kv_set_u64("k", 1).unwrap();
        assert_eq!(tx.commit(), Err(MetaError::InjectedCrash("tx.commit")));
        assert_eq!(kv_u64(db.conn(), "k").unwrap(), 0);
    }
}
