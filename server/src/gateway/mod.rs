// SPDX-License-Identifier: AGPL-3.0-or-later
//! The upload gateway: a dedicated HTTP/1.1 listener for
//! the IETF resumable-upload protocol as iOS `PhotoKit` background uploads speak it, sealing on
//! receipt, and delivery of the sealed blobs into the account's Storage Box inbox over SFTP.
//!
//! - [`http1`], [`protocol`]: framing and draft dialects (interop 3–11 and header-less);
//! - [`listener`]: TLS, connection limits, the request handlers (OPTIONS, creation with `104`,
//!   offset retrieval, append, cancel);
//! - [`upload`]: the in-memory resource and its sinks (sealing or pass-through);
//! - [`transfer`]: the delivery worker (`.part` + rename, `sha256sum`, back-off, budgets);
//! - [`sftp`], [`keys`]: the SFTP client and the per-account SSH keys;
//! - [`ops`]: start-up warnings for the operating rules (swap, core dumps, temp disk).
//!
//! What a compromised server can do with this capability, and what limits it, is documented in
//! `server/README.md` ("Upload gateway: what the server can do with your storage").

pub mod http1;
pub mod keys;
pub mod listener;
pub mod ops;
pub mod protocol;
pub mod sftp;
pub mod transfer;
pub mod upload;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tcore_format::content::ContentParams;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::AppState;
use crate::config::GatewayConfig;
use crate::crypto::hex;
use crate::ratelimit::TokenBuckets;

pub use keys::GatewayKek;
pub use upload::Mode;

/// Test and tooling hooks for the gateway (production uses the defaults).
#[derive(Debug, Clone, Copy)]
pub struct GatewayOptions {
    /// Content parameters of sealed uploads. Production writes format 1.0 (`V1`: 1 MiB blocks,
    /// 256 MiB segments); tests use small blocks to cross segment boundaries quickly.
    pub content_params: ContentParams,
}

impl Default for GatewayOptions {
    fn default() -> Self {
        Self { content_params: ContentParams::V1 }
    }
}

/// Temp-disk accounting: bytes written or reserved per account and in total.
#[derive(Debug)]
pub struct Ledger {
    inner: Mutex<(u64, HashMap<[u8; 16], u64>)>,
    account_cap: u64,
    global_cap: u64,
}

/// Which temp-disk limit a charge hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Full {
    /// `gateway.account_temp_bytes` (`429`).
    Account,
    /// The global cap (`503`).
    Global,
}

impl Ledger {
    fn new(account_cap: u64, global_cap: u64) -> Self {
        Self { inner: Mutex::new((0, HashMap::new())), account_cap, global_cap }
    }

    /// Charges `n` bytes to `account` if both limits allow it.
    ///
    /// # Errors
    ///
    /// [`Full`] naming the limit that would be exceeded (nothing is charged).
    pub fn try_charge(&self, account: &[u8; 16], n: u64) -> Result<(), Full> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let (global, per) = &mut *guard;
        let mine = per.get(account).copied().unwrap_or(0);
        if mine.saturating_add(n) > self.account_cap {
            return Err(Full::Account);
        }
        if global.saturating_add(n) > self.global_cap {
            return Err(Full::Global);
        }
        *global += n;
        *per.entry(*account).or_default() += n;
        crate::metrics::gateway_temp_bytes(i64::try_from(*global).unwrap_or(i64::MAX));
        Ok(())
    }

    /// Charges unconditionally (start-up reconciliation of what is already on disk).
    pub fn force_charge(&self, account: &[u8; 16], n: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let (global, per) = &mut *guard;
        *global += n;
        *per.entry(*account).or_default() += n;
        crate::metrics::gateway_temp_bytes(i64::try_from(*global).unwrap_or(i64::MAX));
    }

    /// Releases `n` bytes of `account`.
    pub fn release(&self, account: &[u8; 16], n: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let (global, per) = &mut *guard;
        *global = global.saturating_sub(n);
        if let Some(v) = per.get_mut(account) {
            *v = v.saturating_sub(n);
            if *v == 0 {
                per.remove(account);
            }
        }
        crate::metrics::gateway_temp_bytes(i64::try_from(*global).unwrap_or(i64::MAX));
    }

    /// Bytes charged in total.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).0
    }

    /// The global cap in bytes (`global_temp_bytes`, or 80 % of the free space at start-up).
    #[must_use]
    pub fn global_cap(&self) -> u64 {
        self.global_cap
    }
}

/// Whether `host` may be a delivery target under `gateway.storage_host_suffixes`: with an empty
/// list every host (that passes the address checks); otherwise the host, lower-cased and without
/// a trailing dot, must end with one of the suffixes, each of which starts with a dot (so
/// `evilyour-storagebox.de` does not match `.your-storagebox.de`).
#[must_use]
pub fn host_allowed(host: &str, suffixes: &[String]) -> bool {
    if suffixes.is_empty() {
        return true;
    }
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    suffixes.iter().any(|suffix| {
        let suffix = suffix.to_ascii_lowercase();
        suffix.starts_with('.') && host.len() > suffix.len() && host.ends_with(&suffix)
    })
}

/// Seconds until the next UTC midnight, at least 60: the `Retry-After` of a daily-quota refusal.
#[must_use]
pub fn secs_to_next_utc_day(now: i64) -> u64 {
    u64::try_from(86_400 - now.rem_euclid(86_400)).unwrap_or(86_400).max(60)
}

/// Body bytes received per account and UTC day (`gateway.account_bytes_per_day`; 0 = off, and
/// then nothing is counted or stored).
///
/// The totals live in memory and are loaded from `gateway_daily_bytes` the first time an
/// account is seen on a day; receiving uploads add to them piece by piece and write their share
/// to the table at most every [`DAILY_FLUSH_BYTES`] or [`DAILY_FLUSH_INTERVAL`] and when the
/// request ends, so a restart forgets little.
#[derive(Debug)]
pub struct DailyBytes {
    cap: u64,
    used: Mutex<HashMap<[u8; 16], (i64, u64)>>,
}

/// An upload writes its received bytes to `gateway_daily_bytes` after this many …
pub const DAILY_FLUSH_BYTES: u64 = 8 << 20;
/// … or after this long, whichever comes first.
pub const DAILY_FLUSH_INTERVAL: Duration = Duration::from_secs(10);

impl DailyBytes {
    fn new(cap: u64) -> Self {
        Self { cap, used: Mutex::new(HashMap::new()) }
    }

    /// Whether a quota is configured.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.cap > 0
    }

    /// The quota in bytes (0 = unlimited).
    #[must_use]
    pub fn cap(&self) -> u64 {
        self.cap
    }

    /// Bytes `account` used on `day` (stored total plus what receiving uploads have not written
    /// yet). A database error counts as 0: the quota never blocks uploads because of it.
    pub async fn used(&self, db: &sqlx::SqlitePool, account: &[u8; 16], day: i64) -> u64 {
        if let Some((d, bytes)) = lock(&self.used).get(account).copied()
            && d == day
        {
            return bytes;
        }
        let stored: Option<i64> = sqlx::query_scalar(
            "SELECT bytes FROM gateway_daily_bytes WHERE account_id = ? AND day = ?",
        )
        .bind(&account[..])
        .bind(day)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
        let stored = stored.and_then(|b| u64::try_from(b).ok()).unwrap_or(0);
        let mut map = lock(&self.used);
        match map.get(account).copied() {
            // Another request loaded (and maybe added to) it meanwhile.
            Some((d, bytes)) if d == day => bytes,
            _ => {
                map.insert(*account, (day, stored));
                stored
            }
        }
    }

    /// Counts `n` received bytes of `account` on `day`.
    pub fn add(&self, account: &[u8; 16], day: i64, n: u64) {
        let mut map = lock(&self.used);
        match map.get_mut(account) {
            Some((d, bytes)) if *d == day => *bytes = bytes.saturating_add(n),
            _ => {
                map.insert(*account, (day, n));
            }
        }
    }

    /// Adds `n` bytes to the stored total of `account` on `day`.
    pub async fn flush(db: &sqlx::SqlitePool, account: &[u8; 16], day: i64, n: u64) {
        if n == 0 {
            return;
        }
        let result = sqlx::query(
            "INSERT INTO gateway_daily_bytes (account_id, day, bytes) VALUES (?, ?, ?) \
             ON CONFLICT (account_id, day) DO UPDATE SET bytes = bytes + excluded.bytes",
        )
        .bind(&account[..])
        .bind(day)
        .bind(i64::try_from(n).unwrap_or(i64::MAX))
        .execute(db)
        .await;
        if let Err(err) = result {
            // Also the normal end of an upload whose account was deleted meanwhile.
            tracing::debug!(error = %err, "gateway: daily byte count not stored");
        }
    }

    /// Forgets totals of earlier days and of a deleted account.
    fn prune(&self, today: i64) {
        lock(&self.used).retain(|_, (day, _)| *day >= today);
    }

    fn forget(&self, account: &[u8; 16]) {
        lock(&self.used).remove(account);
    }
}

/// Gateway state shared by the listener, the API and the delivery worker.
#[derive(Debug)]
pub struct Gateway {
    /// `[gateway]`.
    pub config: GatewayConfig,
    /// Content parameters of sealed uploads.
    pub params: ContentParams,
    /// Encrypts the SSH private keys at rest.
    pub kek: GatewayKek,
    /// Uploads that are receiving (complete ones live in the database only).
    pub uploads: Mutex<HashMap<[u8; 16], Arc<upload::Entry>>>,
    /// Temp-disk accounting.
    pub ledger: Ledger,
    /// Body bytes per account and UTC day (`account_bytes_per_day`).
    pub daily: DailyBytes,
    /// Bodies streaming right now, per account.
    pub active: Mutex<HashMap<[u8; 16], usize>>,
    /// Accounts deleted while work for them was in flight.
    pub purged: Mutex<HashSet<[u8; 16]>>,
    /// Wakes the delivery worker.
    pub wake: Notify,
    /// Idle SFTP connections per account.
    pub conns: transfer::ConnCache,
    /// Upload creations per account and hour.
    pub creations: TokenBuckets,
    /// `POST /v1/gateway/verify` per account and hour.
    pub verifies: TokenBuckets,
    /// Per-account circuit breakers of delivery.
    pub breakers: transfer::Breakers,
    /// Outbound connection budgets (delivery and `verify`).
    pub pools: transfer::Pools,
    /// Fired late in a graceful shutdown: in-flight bodies stop at the next piece, sync and
    /// park (ciphertext uploads resume after the restart).
    pub park: CancellationToken,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Gateway {
    /// Builds the gateway for `config`.
    #[must_use]
    pub fn new(config: GatewayConfig, kek: GatewayKek, options: GatewayOptions) -> Self {
        let global_cap = if config.global_temp_bytes > 0 {
            config.global_temp_bytes
        } else {
            default_global_cap(&config.temp_dir)
        };
        Self {
            ledger: Ledger::new(config.account_temp_bytes, global_cap),
            daily: DailyBytes::new(config.account_bytes_per_day),
            creations: TokenBuckets::per(
                "gateway_creations",
                config.uploads_per_account_per_hour,
                Duration::from_hours(1),
            ),
            verifies: TokenBuckets::per(
                "gateway_verify",
                config.verify_per_account_per_hour,
                Duration::from_hours(1),
            ),
            breakers: transfer::Breakers::default(),
            pools: transfer::Pools::new(&config),
            params: options.content_params,
            kek,
            uploads: Mutex::new(HashMap::new()),
            active: Mutex::new(HashMap::new()),
            purged: Mutex::new(HashSet::new()),
            wake: Notify::new(),
            conns: transfer::ConnCache::default(),
            park: CancellationToken::new(),
            config,
        }
    }

    /// The temp directory of one upload.
    #[must_use]
    pub fn upload_dir(&self, id: &[u8; 16]) -> PathBuf {
        self.config.temp_dir.join(hex(id))
    }

    /// The in-memory entry of a receiving upload.
    #[must_use]
    pub fn entry(&self, id: &[u8; 16]) -> Option<Arc<upload::Entry>> {
        lock(&self.uploads).get(id).cloned()
    }

    pub(crate) fn insert(&self, entry: Arc<upload::Entry>) {
        lock(&self.uploads).insert(entry.id, entry);
    }

    pub(crate) fn remove(&self, id: &[u8; 16]) {
        lock(&self.uploads).remove(id);
    }

    /// Whether the account was deleted while work was in flight.
    #[must_use]
    pub fn is_purged(&self, account: &[u8; 16]) -> bool {
        lock(&self.purged).contains(account)
    }

    /// Starts streaming a body for `account` if fewer than the limit are streaming.
    pub(crate) fn begin_active(&self, account: &[u8; 16]) -> Option<ActiveGuard<'_>> {
        let mut map = lock(&self.active);
        let n = map.entry(*account).or_default();
        if *n >= self.config.account_receiving_uploads {
            return None;
        }
        *n += 1;
        crate::metrics::gateway_active_uploads(1);
        Some(ActiveGuard { gateway: self, account: *account })
    }

    /// Removes everything of a deleted account: receiving uploads (their sealed file keys go
    /// with the sinks), temp files, cached SFTP connections. Database rows are already gone.
    pub async fn purge_account(&self, db: &sqlx::SqlitePool, account: [u8; 16]) {
        lock(&self.purged).insert(account);
        let entries: Vec<Arc<upload::Entry>> =
            lock(&self.uploads).values().filter(|e| e.account == account).cloned().collect();
        for entry in entries {
            entry.bump();
            let mut inner = entry.inner.lock().await;
            inner.dead = Some("account deleted");
            inner.sink = None;
            self.ledger.release(&account, inner.charged);
            inner.charged = 0;
            drop(inner);
            self.remove(&entry.id);
            let _ = tokio::fs::remove_dir_all(&entry.dir).await;
        }
        // Uploads that were complete (no entry) still have temp directories; their rows are
        // gone, so they are orphans now.
        let _ = self.remove_orphans(db).await;
        self.conns.drop_account(&account).await;
        self.breakers.forget(&account);
        self.daily.forget(&account);
    }

    /// Deletes temp directories that belong to no upload that still needs them.
    async fn remove_orphans(&self, db: &sqlx::SqlitePool) -> Result<(), sqlx::Error> {
        let live: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT id FROM gateway_uploads WHERE state IN ('receiving', 'received', 'transferring', 'failed')",
        )
        .fetch_all(db)
        .await?;
        let known: HashSet<String> = live
            .iter()
            .map(|id| hex(id))
            .chain(lock(&self.uploads).keys().map(|id| hex(id)))
            .collect();
        let Ok(mut dir) = tokio::fs::read_dir(&self.config.temp_dir).await else { return Ok(()) };
        while let Ok(Some(entry)) = dir.next_entry().await {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.len() == 32
                && name.bytes().all(|b| b.is_ascii_hexdigit())
                && !known.contains(&name)
            {
                let _ = tokio::fs::remove_dir_all(entry.path()).await;
            }
        }
        Ok(())
    }
}

/// Counts a streaming body; released on drop.
#[derive(Debug)]
pub struct ActiveGuard<'a> {
    gateway: &'a Gateway,
    account: [u8; 16],
}

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        let mut map = lock(&self.gateway.active);
        if let Some(n) = map.get_mut(&self.account) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.account);
            }
        }
        crate::metrics::gateway_active_uploads(-1);
    }
}

/// Free space of the filesystem that holds `dir` (or its parent while `dir` does not exist), via
/// `df -Pk` (no `statvfs` in std without unsafe code).
pub(crate) fn free_bytes(dir: &Path) -> Option<u64> {
    let probe = if dir.exists() {
        dir.to_path_buf()
    } else {
        dir.parent().map_or_else(|| PathBuf::from("."), Path::to_path_buf)
    };
    let out = std::process::Command::new("df").arg("-Pk").arg(&probe).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let available_kib = text
        .lines()
        .nth(1)
        .and_then(|l| l.split_whitespace().nth(3))
        .and_then(|v| v.parse::<u64>().ok())?;
    Some(available_kib.saturating_mul(1024))
}

/// 80 % of the free space of the temp directory's filesystem at start-up;
/// 32 GiB if it cannot be measured.
fn default_global_cap(dir: &Path) -> u64 {
    free_bytes(dir).map_or(32 << 30, |free| free / 10 * 8)
}

type ReconcileRow = (Vec<u8>, Vec<u8>, String, String, i64);

/// Creates the temp directory and reconciles it with the database after a (re)start:
///
/// - receiving sealed uploads cannot continue (the file key was in RAM): marked `failed`
///   (`interrupted_by_restart`) and their temp files deleted, so `HEAD` answers `404` and the
///   client starts over (provisional);
/// - receiving ciphertext uploads stay resumable from their durable offset;
/// - `transferring` goes back to `received` (delivery restarts the unfinished blob);
/// - completed uploads keep their temp files and are charged to the ledger;
/// - directories without a live upload are deleted.
///
/// # Errors
///
/// Database or filesystem errors.
pub async fn reconcile(state: &AppState, gateway: &Gateway) -> anyhow::Result<()> {
    create_private_dir(&gateway.config.temp_dir)?;
    let now = state.now();
    let rows: Vec<ReconcileRow> = sqlx::query_as(
        "SELECT id, account_id, mode, state, durable_offset FROM gateway_uploads \
         WHERE state IN ('receiving', 'received', 'transferring')",
    )
    .fetch_all(&state.db)
    .await?;
    let mut kept = 0usize;
    for (id, account, mode, upload_state, _durable) in rows {
        let (Ok(id), Ok(account)) =
            (<[u8; 16]>::try_from(id.as_slice()), <[u8; 16]>::try_from(account.as_slice()))
        else {
            continue;
        };
        let dir = gateway.upload_dir(&id);
        if upload_state == "receiving" && mode == Mode::Sealed.as_str() {
            sqlx::query(
                "UPDATE gateway_uploads SET state = 'failed', last_error = 'interrupted_by_restart', updated_at = ? WHERE id = ?",
            )
            .bind(now)
            .bind(&id[..])
            .execute(&state.db)
            .await?;
            let _ = tokio::fs::remove_dir_all(&dir).await;
            crate::metrics::gateway_upload("discarded_on_restart");
            continue;
        }
        if upload_state == "transferring" {
            sqlx::query("UPDATE gateway_uploads SET state = 'received' WHERE id = ?")
                .bind(&id[..])
                .execute(&state.db)
                .await?;
        }
        // Exactly what is on disk: a resumed ciphertext upload takes this over as its charge
        // (`listener::live_entry`), so nothing is counted twice.
        gateway.ledger.force_charge(&account, dir_size(&dir).await);
        kept += 1;
    }
    gateway.remove_orphans(&state.db).await?;
    tracing::info!(uploads = kept, "upload gateway temp directory reconciled");
    Ok(())
}

pub(crate) async fn dir_size(dir: &Path) -> u64 {
    let mut total = 0;
    if let Ok(mut rd) = tokio::fs::read_dir(dir).await {
        while let Ok(Some(e)) = rd.next_entry().await {
            if let Ok(m) = e.metadata().await {
                total += m.len();
            }
        }
    }
    total
}

/// Creates a directory with mode 0700 (temp files hold photos' ciphertext and sizes).
///
/// # Errors
///
/// Filesystem errors.
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Marks uploads that outlived `max_age` (still receiving) as expired and deletes their temp
/// files; forgets finished rows 30 days after they expired. Runs every minute.
///
/// # Errors
///
/// Database errors.
pub async fn expire(state: &AppState, gateway: &Gateway) -> Result<(), sqlx::Error> {
    let now = state.now();
    let expired: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT id, account_id FROM gateway_uploads WHERE state = 'receiving' AND expires_at <= ?",
    )
    .bind(now)
    .fetch_all(&state.db)
    .await?;
    for (id, account) in expired {
        let (Ok(id), Ok(account)) =
            (<[u8; 16]>::try_from(id.as_slice()), <[u8; 16]>::try_from(account.as_slice()))
        else {
            continue;
        };
        if let Some(entry) = gateway.entry(&id) {
            entry.bump();
            let mut inner = entry.inner.lock().await;
            inner.dead = Some("expired");
            inner.sink = None;
            gateway.ledger.release(&account, inner.charged);
            inner.charged = 0;
            drop(inner);
            gateway.remove(&id);
        } else {
            gateway.ledger.release(&account, dir_size(&gateway.upload_dir(&id)).await);
        }
        let _ = tokio::fs::remove_dir_all(gateway.upload_dir(&id)).await;
        sqlx::query("UPDATE gateway_uploads SET state = 'failed', last_error = 'expired', updated_at = ? WHERE id = ?")
            .bind(now)
            .bind(&id[..])
            .execute(&state.db)
            .await?;
        crate::metrics::gateway_upload("expired");
        tracing::info!(upload = %state.upload_tag(&id), "gateway upload expired");
    }
    // Complete uploads that could not be delivered within `delivery_max_age_secs` (a box that
    // is gone, or keeps refusing): failed, temp files deleted.
    let undeliverable: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT id, account_id FROM gateway_uploads WHERE state = 'received' AND completed_at <= ?",
    )
    .bind(now - gateway.config.delivery_max_age_secs)
    .fetch_all(&state.db)
    .await?;
    for (id, account) in undeliverable {
        let (Ok(id), Ok(account)) =
            (<[u8; 16]>::try_from(id.as_slice()), <[u8; 16]>::try_from(account.as_slice()))
        else {
            continue;
        };
        let done = sqlx::query(
            "UPDATE gateway_uploads SET state = 'failed', last_error = 'delivery_expired', updated_at = ? WHERE id = ? AND state = 'received'",
        )
        .bind(now)
        .bind(&id[..])
        .execute(&state.db)
        .await?
        .rows_affected();
        if done == 1 {
            let dir = gateway.upload_dir(&id);
            gateway.ledger.release(&account, dir_size(&dir).await);
            let _ = tokio::fs::remove_dir_all(&dir).await;
            crate::metrics::gateway_upload("delivery_expired");
        }
    }
    // Failed uploads keep their temp files until they expire, then lose them.
    let failed: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT id, account_id FROM gateway_uploads WHERE state = 'failed' AND expires_at <= ? \
         AND last_error NOT IN ('cleaned', 'delivery_expired')",
    )
    .bind(now)
    .fetch_all(&state.db)
    .await?;
    for (id, account) in failed {
        let (Ok(id), Ok(account)) =
            (<[u8; 16]>::try_from(id.as_slice()), <[u8; 16]>::try_from(account.as_slice()))
        else {
            continue;
        };
        let dir = gateway.upload_dir(&id);
        gateway.ledger.release(&account, dir_size(&dir).await);
        let _ = tokio::fs::remove_dir_all(&dir).await;
        sqlx::query("UPDATE gateway_uploads SET last_error = 'cleaned' WHERE id = ?")
            .bind(&id[..])
            .execute(&state.db)
            .await?;
    }
    sqlx::query("DELETE FROM gateway_uploads WHERE state IN ('stored', 'cancelled', 'failed') AND expires_at <= ?")
        .bind(now - 30 * 86_400)
        .execute(&state.db)
        .await?;
    Ok(())
}

/// Starts the gateway's background work (delivery worker, expiry) on the state's tasks.
pub fn spawn_background(state: &AppState, gateway: &Arc<Gateway>) {
    transfer::spawn(state, gateway);
    let state2 = state.clone();
    let gw = gateway.clone();
    state.tasks.spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_mins(1));
        loop {
            tokio::select! {
                () = state2.shutdown.cancelled() => break,
                _ = tick.tick() => {
                    if let Err(err) = expire(&state2, &gw).await {
                        tracing::error!(error = %err, "gateway expiry pass failed");
                    }
                    gw.conns.close_idle(Duration::from_mins(1)).await;
                    gw.daily.prune(state2.clock.today());
                }
            }
        }
    });
}
