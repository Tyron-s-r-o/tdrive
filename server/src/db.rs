// SPDX-License-Identifier: AGPL-3.0-or-later
//! SQLite connection pool, embedded migrations and small shared helpers.

use std::str::FromStr;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Sqlite, SqlitePool, Transaction};

use crate::config::DatabaseConfig;

/// Migrations embedded into the binary at compile time (forward-only, checksummed).
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Opens (and creates, if needed) the database file with the pragmas the server relies on.
///
/// # Errors
///
/// Fails if the parent directory cannot be created or the database cannot be opened.
pub async fn connect(config: &DatabaseConfig) -> Result<SqlitePool, sqlx::Error> {
    if let Some(parent) = config.path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        // Private, like the secrets and temp directories.
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(parent)?;
    }
    create_private_file(&config.path)?;
    let options = SqliteConnectOptions::new().filename(&config.path).create_if_missing(true);
    pool(options, config).await
}

/// Opens a private in-memory database (tests and tooling).
///
/// # Errors
///
/// Fails if `SQLite` cannot open an in-memory database.
pub async fn connect_in_memory() -> Result<SqlitePool, sqlx::Error> {
    let options = SqliteConnectOptions::from_str("sqlite::memory:")?;
    let config = DatabaseConfig {
        // Every connection to `:memory:` is a separate database, so keep exactly one.
        max_connections: 1,
        ..DatabaseConfig::default()
    };
    pool(options, &config).await
}

/// Creates the database file with mode 0600 if it does not exist yet; SQLite then creates the
/// WAL and shared-memory files with the same mode. An existing file with group or other
/// access is narrowed to 0600.
fn create_private_file(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let mode = std::fs::metadata(path)?.permissions().mode();
                if mode & 0o077 != 0 {
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & 0o700))?;
                    tracing::warn!(path = %path.display(), "database file was readable by others; changed to 0600");
                }
            }
            Err(e) => return Err(e),
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// After deleting an account: moves the WAL into the database file and truncates it, so the
/// deleted rows (overwritten with zeros, `secure_delete`) do not linger in the WAL either.
/// Best effort; readers may delay a complete checkpoint.
pub async fn scrub_after_delete(pool: &SqlitePool) {
    if let Err(err) = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(pool).await {
        tracing::warn!(error = %err, "WAL checkpoint after a deletion failed");
    }
}

async fn pool(
    options: SqliteConnectOptions,
    config: &DatabaseConfig,
) -> Result<SqlitePool, sqlx::Error> {
    let options = options
        // WAL: readers never block the single writer.
        .journal_mode(SqliteJournalMode::Wal)
        // FULL: an acknowledged op-log append must survive power loss, otherwise a sequence
        // number could be handed out twice.
        .synchronous(SqliteSynchronous::Full)
        .foreign_keys(true)
        // Deleted content is overwritten with zeros, so a deleted account's e-mail address, keys
        // and op payloads do not stay readable in free pages.
        .pragma("secure_delete", "ON")
        .busy_timeout(Duration::from_millis(config.busy_timeout_ms));
    SqlitePoolOptions::new().max_connections(config.max_connections).connect_with(options).await
}

/// Applies all pending migrations.
///
/// # Errors
///
/// Fails if a migration fails or an already-applied migration was modified (checksum mismatch).
pub async fn migrate(pool: &SqlitePool) -> Result<(), sqlx::migrate::MigrateError> {
    MIGRATOR.run(pool).await
}

/// Cheap liveness probe used by `/healthz`.
///
/// # Errors
///
/// Fails if no connection can be acquired or the query fails.
pub async fn ping(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query_scalar::<_, i64>("SELECT 1").fetch_one(pool).await.map(|_| ())
}

/// Starts a write transaction with `BEGIN IMMEDIATE`, which takes SQLite's writer lock up
/// front. Every read-then-write transaction must use it: a deferred transaction that reads and
/// then writes fails with `SQLITE_BUSY` (not retried by the busy handler) when another writer
/// committed in between.
///
/// # Errors
///
/// Fails if no connection is available or the lock cannot be taken within the busy timeout.
pub async fn begin_immediate(
    pool: &SqlitePool,
) -> Result<Transaction<'static, Sqlite>, sqlx::Error> {
    pool.begin_with("BEGIN IMMEDIATE").await
}

/// Reads a `server_meta` value.
///
/// # Errors
///
/// Database errors.
pub async fn meta_get(pool: &SqlitePool, key: &str) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT value FROM server_meta WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await
}

/// Writes a `server_meta` value.
///
/// # Errors
///
/// Database errors.
pub async fn meta_set(pool: &SqlitePool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO server_meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(pool)
        .await
        .map(|_| ())
}

/// Instance facts reported in `/v1/meta`.
#[derive(Debug, Clone)]
pub struct InstanceInfo {
    /// Random id of this server instance, created on first start.
    pub instance_id: String,
    /// Bumped by the operator after restoring a backup.
    pub restore_epoch: i64,
}

/// Loads (creating on first start) the instance id and restore epoch.
///
/// # Errors
///
/// Database errors.
pub async fn instance_info(pool: &SqlitePool) -> Result<InstanceInfo, sqlx::Error> {
    sqlx::query("INSERT OR IGNORE INTO server_meta (key, value) VALUES ('instance_id', ?)")
        .bind(crate::crypto::uuid_string(&crate::crypto::new_id()))
        .execute(pool)
        .await?;
    sqlx::query("INSERT OR IGNORE INTO server_meta (key, value) VALUES ('restore_epoch', '0')")
        .execute(pool)
        .await?;
    let instance_id = meta_get(pool, "instance_id").await?.unwrap_or_default();
    let restore_epoch =
        meta_get(pool, "restore_epoch").await?.and_then(|v| v.parse().ok()).unwrap_or(0);
    Ok(InstanceInfo { instance_id, restore_epoch })
}
