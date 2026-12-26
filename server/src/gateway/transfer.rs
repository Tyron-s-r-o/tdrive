// SPDX-License-Identifier: AGPL-3.0-or-later
//! Delivery of finished uploads to the Storage Box inbox.
//!
//! For every blob of a `received` upload (envelope and segments, or the one ciphertext blob):
//! write `<inbox>/<name>.part` in order from the temp file, `fsync@openssh.com`, close, check the
//! size, compare `sha256sum` on the box with the hash computed while receiving, rename to
//! `<inbox>/<name>`, record it. When every blob is stored the upload becomes `stored`, the temp
//! files go, and the account's devices learn it from the WebSocket event
//! `gateway_upload_stored` and a background push.
//!
//! Budgets: at most `gateway.sftp_connections_per_account` connections per account (2 by
//! default) and `sftp_connections_global` in total; one connection carries
//! uploads one after another and is closed after a minute idle. Failures back off exponentially
//! from `retry_initial_secs` to `retry_max_secs`; "busy" (connection refused by a limit) does not
//! count as an attempt; after `retry_max_attempts` the upload is `failed` and its temp files are
//! kept until it expires. While storage is slow or down, temp disk fills up and the listener
//! answers new uploads with `429`/`503` + `Retry-After` (back-pressure).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::Gateway;
use super::sftp::{self, Error};
use super::upload::BlobInfo;
use crate::AppState;
use crate::realtime::Event;

/// Consecutive `Busy` results after which `Busy` counts against an upload's attempts.
const BUSY_GRACE: u32 = 5;

/// Due uploads looked at per scheduling pass (at most `sftp_connections_per_account` per
/// account, so one account's backlog never hides another's work).
const DISPATCH_ROWS: i64 = 4096;

#[derive(Debug, Clone, Copy)]
struct BreakerState {
    failures: u32,
    open_until: i64,
}

/// Per-account circuit breakers: after a failed delivery attempt an
/// account's whole backlog waits `breaker_initial_secs`, doubling per consecutive failure up to
/// `retry_max_secs`; a success closes the breaker. Accounts with failures also share a smaller
/// pool of connections (`sftp_connections_failing`).
#[derive(Debug, Default)]
pub struct Breakers(Mutex<HashMap<[u8; 16], BreakerState>>);

impl Breakers {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 16], BreakerState>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Consecutive failures of `account` (0 when healthy).
    #[must_use]
    pub fn failures(&self, account: &[u8; 16]) -> u32 {
        self.lock().get(account).map_or(0, |s| s.failures)
    }

    fn is_open(&self, account: &[u8; 16], now: i64) -> bool {
        self.lock().get(account).is_some_and(|s| s.open_until > now)
    }

    /// Records a failure; returns the failure count and until when the breaker is open.
    fn fail(&self, account: &[u8; 16], now: i64, initial: u64, max: u64) -> (u32, i64) {
        let mut map = self.lock();
        if map.len() >= 100_000 && !map.contains_key(account) {
            map.retain(|_, s| s.open_until > now);
        }
        let s = map.entry(*account).or_insert(BreakerState { failures: 0, open_until: 0 });
        s.failures = s.failures.saturating_add(1);
        let exp = s.failures.saturating_sub(1).min(30);
        let wait = initial.max(1).saturating_mul(1u64 << exp).min(max.max(1));
        s.open_until = now.saturating_add(i64::try_from(wait).unwrap_or(i64::MAX));
        (s.failures, s.open_until)
    }

    fn succeed(&self, account: &[u8; 16]) {
        self.lock().remove(account);
    }

    /// Forgets an account (deleted, gateway disabled or re-enabled).
    pub fn forget(&self, account: &[u8; 16]) {
        self.lock().remove(account);
    }
}

/// Idle SFTP connections per account.
#[derive(Debug, Default)]
pub struct ConnCache {
    idle: tokio::sync::Mutex<HashMap<[u8; 16], Vec<sftp::Conn>>>,
    permits: Mutex<HashMap<[u8; 16], Arc<Semaphore>>>,
}

impl ConnCache {
    fn account_permits(&self, account: &[u8; 16], per_account: usize) -> Arc<Semaphore> {
        self.permits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(*account)
            .or_insert_with(|| Arc::new(Semaphore::new(per_account)))
            .clone()
    }

    async fn take(&self, account: &[u8; 16]) -> Option<sftp::Conn> {
        let mut idle = self.idle.lock().await;
        let list = idle.get_mut(account)?;
        while let Some(conn) = list.pop() {
            if conn.is_alive() {
                return Some(conn);
            }
        }
        None
    }

    async fn put(&self, account: [u8; 16], mut conn: sftp::Conn) {
        conn.last_used = tokio::time::Instant::now();
        self.idle.lock().await.entry(account).or_default().push(conn);
    }

    /// Closes connections idle for longer than `after`.
    pub async fn close_idle(&self, after: Duration) {
        let mut stale = Vec::new();
        {
            let mut idle = self.idle.lock().await;
            for list in idle.values_mut() {
                let (old, keep): (Vec<_>, Vec<_>) =
                    list.drain(..).partition(|c| c.last_used.elapsed() >= after || !c.is_alive());
                *list = keep;
                stale.extend(old);
            }
            idle.retain(|_, l| !l.is_empty());
        }
        for conn in stale {
            conn.close().await;
        }
    }

    /// Closes every cached connection of an account (gateway disabled, account deleted, key
    /// rotated).
    pub async fn drop_account(&self, account: &[u8; 16]) {
        let conns = self.idle.lock().await.remove(account).unwrap_or_default();
        for conn in conns {
            conn.close().await;
        }
    }
}

/// Starts the delivery worker.
pub fn spawn(state: &AppState, gateway: &Arc<Gateway>) {
    let state = state.clone();
    let gateway = gateway.clone();
    let tasks = state.tasks.clone();
    tasks.spawn(async move { run(state, gateway).await });
}

/// Outbound connection budgets, shared by delivery and `verify`.
#[derive(Debug)]
pub struct Pools {
    global: Arc<Semaphore>,
    /// Shared by accounts whose last attempts failed (a subset of `global`).
    failing: Arc<Semaphore>,
}

impl Pools {
    /// Budgets of `[gateway]`.
    #[must_use]
    pub fn new(config: &crate::config::GatewayConfig) -> Self {
        Self {
            global: Arc::new(Semaphore::new(config.sftp_connections_global)),
            failing: Arc::new(Semaphore::new(config.sftp_connections_failing)),
        }
    }
}

/// Permits held while a connection to an account's storage is open.
#[derive(Debug)]
pub struct Permits {
    _account: OwnedSemaphorePermit,
    _global: OwnedSemaphorePermit,
    _failing: Option<OwnedSemaphorePermit>,
}

/// Permits for `POST /v1/gateway/verify`: the account's and a global connection permit, as for a
/// delivery, waiting at most `wait`.
pub async fn verify_permits(
    gateway: &Gateway,
    account: &[u8; 16],
    wait: Duration,
) -> Option<Permits> {
    let per_account =
        gateway.conns.account_permits(account, gateway.config.sftp_connections_per_account);
    let acquire = async {
        let a = per_account.acquire_owned().await.ok()?;
        let g = gateway.pools.global.clone().acquire_owned().await.ok()?;
        Some(Permits { _account: a, _global: g, _failing: None })
    };
    tokio::time::timeout(wait, acquire).await.ok().flatten()
}

async fn run(state: AppState, gateway: Arc<Gateway>) {
    let pools = &gateway.pools;
    let running: Arc<Mutex<HashSet<[u8; 16]>>> = Arc::default();
    loop {
        tokio::select! {
            () = state.shutdown.cancelled() => break,
            () = gateway.wake.notified() => {}
            () = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        if let Err(err) = dispatch(&state, &gateway, pools, &running).await {
            tracing::error!(error = %err, "gateway delivery scheduling failed");
        }
    }
}

/// One scheduling pass. Fair across accounts: the query yields at most
/// `sftp_connections_per_account` due uploads per account, every account's oldest first, so
/// a backlog of one account cannot keep another's uploads from being considered; accounts
/// whose breaker is open are skipped, and failing accounts draw from their own small pool.
async fn dispatch(
    state: &AppState,
    gateway: &Arc<Gateway>,
    pools: &Pools,
    running: &Arc<Mutex<HashSet<[u8; 16]>>>,
) -> Result<(), sqlx::Error> {
    let now = state.now();
    let per_account = i64::try_from(gateway.config.sftp_connections_per_account).unwrap_or(2);
    let due: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT id, account_id FROM ( \
           SELECT id, account_id, completed_at, \
                  ROW_NUMBER() OVER (PARTITION BY account_id ORDER BY completed_at, id) AS rn \
           FROM gateway_uploads \
           WHERE state = 'received' AND (next_attempt_at IS NULL OR next_attempt_at <= ?) \
         ) WHERE rn <= ? ORDER BY rn, completed_at LIMIT ?",
    )
    .bind(now)
    .bind(per_account)
    .bind(DISPATCH_ROWS)
    .fetch_all(&state.db)
    .await?;
    for (id, account) in due {
        let (Ok(id), Ok(account)) =
            (<[u8; 16]>::try_from(id.as_slice()), <[u8; 16]>::try_from(account.as_slice()))
        else {
            continue;
        };
        if running.lock().unwrap_or_else(PoisonError::into_inner).contains(&id)
            || gateway.breakers.is_open(&account, now)
        {
            continue;
        }
        let per_account =
            gateway.conns.account_permits(&account, gateway.config.sftp_connections_per_account);
        let Ok(account_permit) = per_account.try_acquire_owned() else { continue };
        let failing = if gateway.breakers.failures(&account) > 0 {
            let Ok(p) = pools.failing.clone().try_acquire_owned() else { continue };
            Some(p)
        } else {
            None
        };
        let Ok(global_permit) = pools.global.clone().try_acquire_owned() else { break };
        running.lock().unwrap_or_else(PoisonError::into_inner).insert(id);
        let state = state.clone();
        let gw = gateway.clone();
        let running = running.clone();
        let tasks = state.tasks.clone();
        let permits =
            Permits { _account: account_permit, _global: global_permit, _failing: failing };
        tasks.spawn(async move {
            job(&state, &gw, id, account, permits).await;
            running.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
            gw.wake.notify_one();
        });
    }
    Ok(())
}

type CredRow = (String, i64, String, String, String, Vec<u8>);

async fn target(
    state: &AppState,
    gateway: &Gateway,
    account: &[u8; 16],
) -> Result<sftp::Target, Error> {
    let row: Option<CredRow> = sqlx::query_as(
        "SELECT host, port, username, inbox_path, host_key_fingerprint, ssh_private_key_ct FROM gateway_credentials WHERE account_id = ?",
    )
    .bind(&account[..])
    .fetch_optional(&state.db)
    .await
    .map_err(|_| Error::Transient("database"))?;
    let (host, port, user, inbox, host_key, sealed) = row.ok_or(Error::Auth)?;
    // The operator may have restricted the hosts since the account enabled the gateway
    // (`gateway.storage_host_suffixes`): the key is then no longer used, like a revoked one.
    if !super::host_allowed(&host, &gateway.config.storage_host_suffixes) {
        return Err(Error::Auth);
    }
    let seed = gateway.kek.open(account, &sealed).map_err(|_| Error::Auth)?;
    Ok(sftp::Target {
        host,
        port: u16::try_from(port).map_err(|_| Error::Remote("bad port"))?,
        user,
        inbox,
        host_key,
        key: super::keys::shared(&seed),
        hash_command: gateway.config.sftp_hash_command.clone(),
        timeout: Duration::from_secs(gateway.config.sftp_timeout_secs.max(1)),
        policy: sftp::DestinationPolicy::from_config(&gateway.config),
    })
}

/// Connects (or reuses a cached connection) for `account`. Resolving, TCP, SSH handshake,
/// authentication and the SFTP channel together take at most `sftp_connect_timeout_secs`.
pub(crate) async fn connection(
    state: &AppState,
    gateway: &Gateway,
    account: &[u8; 16],
) -> Result<sftp::Conn, Error> {
    if let Some(conn) = gateway.conns.take(account).await {
        return Ok(conn);
    }
    let target = target(state, gateway, account).await?;
    let connect = async {
        let conn = sftp::connect(&target).await?;
        conn.ensure_inbox().await?;
        Ok(conn)
    };
    tokio::time::timeout(Duration::from_secs(gateway.config.sftp_connect_timeout_secs), connect)
        .await
        .unwrap_or(Err(Error::Transient("connect timeout")))
}

type BlobRow = (i64, String, i64, Vec<u8>, Option<i64>);

async fn job(
    state: &AppState,
    gateway: &Arc<Gateway>,
    id: [u8; 16],
    account: [u8; 16],
    permits: Permits,
) {
    let _permits = permits;
    let claimed = sqlx::query("UPDATE gateway_uploads SET state = 'transferring', updated_at = ? WHERE id = ? AND state = 'received'")
        .bind(state.now())
        .bind(&id[..])
        .execute(&state.db)
        .await
        .is_ok_and(|r| r.rows_affected() == 1);
    if !claimed {
        return;
    }
    let outcome = deliver(state, gateway, &id, &account).await;
    match outcome {
        Ok(()) => finish_stored(state, gateway, &id, &account).await,
        Err(e) => record_failure(state, gateway, &id, &account, &e).await,
    }
}

/// How long one delivery attempt of `bytes` may take in total: `sftp_attempt_base_secs` plus
/// the time at `sftp_attempt_min_bytes_per_sec` (a slow but progressing box is not cut off;
/// one that trickles cannot hold a connection slot for ever).
fn attempt_deadline(gateway: &Gateway, bytes: u64) -> Duration {
    let c = &gateway.config;
    Duration::from_secs(
        c.sftp_attempt_base_secs.saturating_add(bytes / c.sftp_attempt_min_bytes_per_sec.max(1)),
    )
}

async fn deliver(
    state: &AppState,
    gateway: &Gateway,
    id: &[u8; 16],
    account: &[u8; 16],
) -> Result<(), Error> {
    let target_name: String =
        sqlx::query_scalar("SELECT target_name FROM gateway_uploads WHERE id = ?")
            .bind(&id[..])
            .fetch_one(&state.db)
            .await
            .map_err(|_| Error::Transient("database"))?;
    let blobs: Vec<BlobRow> =
        sqlx::query_as("SELECT ord, name, size, sha256, stored_at FROM gateway_upload_blobs WHERE upload_id = ? ORDER BY ord")
            .bind(&id[..])
            .fetch_all(&state.db)
            .await
            .map_err(|_| Error::Transient("database"))?;
    let total: u64 =
        blobs.iter().filter(|b| b.4.is_none()).map(|b| u64::try_from(b.2).unwrap_or(0)).sum();
    let deadline = tokio::time::Instant::now() + attempt_deadline(gateway, total);
    let conn = tokio::time::timeout_at(deadline, connection(state, gateway, account))
        .await
        .unwrap_or(Err(Error::Transient("attempt deadline")))?;
    let dir = gateway.upload_dir(id);
    let transfer = async {
        for (ord, suffix, size, sha, stored_at) in blobs {
            if stored_at.is_some() {
                continue;
            }
            if state.shutdown.is_cancelled()
                || gateway.is_purged(account)
                || !still_transferring(state, id).await
            {
                // Park at a blob boundary; the rest resumes after the restart (or not at all).
                return Err(Error::Transient("interrupted"));
            }
            let blob = BlobInfo {
                ord: u32::try_from(ord).unwrap_or(0),
                suffix,
                size: u64::try_from(size).unwrap_or(0),
                sha256: sha.as_slice().try_into().map_err(|_| Error::Integrity)?,
            };
            put_blob(&conn, &dir, &target_name, &blob).await?;
            let _ = sqlx::query(
                "UPDATE gateway_upload_blobs SET stored_at = ? WHERE upload_id = ? AND ord = ?",
            )
            .bind(state.now())
            .bind(&id[..])
            .bind(ord)
            .execute(&state.db)
            .await;
            crate::metrics::gateway_bytes_stored(blob.size);
        }
        Ok(())
    };
    match tokio::time::timeout_at(deadline, transfer).await {
        Ok(Ok(())) => {
            gateway.conns.put(*account, conn).await;
            Ok(())
        }
        Ok(Err(Error::Transient("interrupted"))) => {
            gateway.conns.put(*account, conn).await;
            Err(Error::Transient("interrupted"))
        }
        Ok(Err(e)) => {
            conn.close().await;
            Err(e)
        }
        // A box that stalls mid-transfer: the connection is dropped, not reused.
        Err(_) => Err(Error::Transient("attempt deadline")),
    }
}

async fn still_transferring(state: &AppState, id: &[u8; 16]) -> bool {
    sqlx::query_scalar::<_, String>("SELECT state FROM gateway_uploads WHERE id = ?")
        .bind(&id[..])
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .is_some_and(|s| s == "transferring")
}

/// One blob: `.part`, fsync, size, `sha256sum`, rename. Idempotent: a blob already in place
/// with the right hash counts as stored.
async fn put_blob(
    conn: &sftp::Conn,
    dir: &std::path::Path,
    target: &str,
    blob: &BlobInfo,
) -> Result<(), Error> {
    let name = format!("{target}{}", blob.suffix);
    let part = format!("{name}.part");
    if let Some(size) = conn.stat(&name).await? {
        // A previous attempt renamed it but did not record it.
        return if size == blob.size && conn.sha256(&name).await? == blob.sha256 {
            Ok(())
        } else {
            Err(Error::Integrity)
        };
    }
    let written = conn.put_file(&part, &dir.join(blob.local_name())).await?;
    if written != blob.size || conn.stat(&part).await? != Some(blob.size) {
        let _ = conn.remove(&part).await;
        return Err(Error::Integrity);
    }
    if conn.sha256(&part).await? != blob.sha256 {
        let _ = conn.remove(&part).await;
        return Err(Error::Integrity);
    }
    if let Err(e) = conn.rename(&part, &name).await {
        // The target may exist from a lost reply: accept it only with the right content.
        match conn.stat(&name).await? {
            Some(size) if size == blob.size && conn.sha256(&name).await? == blob.sha256 => {
                let _ = conn.remove(&part).await;
            }
            _ => return Err(e),
        }
    }
    Ok(())
}

async fn finish_stored(state: &AppState, gateway: &Gateway, id: &[u8; 16], account: &[u8; 16]) {
    let now = state.now();
    let done = sqlx::query("UPDATE gateway_uploads SET state = 'stored', last_error = NULL, updated_at = ? WHERE id = ? AND state = 'transferring'")
        .bind(now)
        .bind(&id[..])
        .execute(&state.db)
        .await
        .is_ok_and(|r| r.rows_affected() == 1);
    let dir = gateway.upload_dir(id);
    let mut size = 0;
    if let Ok(mut rd) = tokio::fs::read_dir(&dir).await {
        while let Ok(Some(e)) = rd.next_entry().await {
            size += e.metadata().await.map_or(0, |m| m.len());
        }
    }
    let _ = tokio::fs::remove_dir_all(&dir).await;
    gateway.ledger.release(account, size);
    gateway.breakers.succeed(account);
    if done {
        crate::metrics::gateway_upload("stored");
        state.hub.publish_event(account, Event::GatewayUploadStored(*id));
        state.push.account_event(*account, "gateway_upload_stored");
        tracing::info!(acct = %state.acct_tag(account), upload = %state.upload_tag(id), "gateway upload stored");
    }
}

fn backoff(gateway: &Gateway, attempts: i64) -> i64 {
    let initial = i64::try_from(gateway.config.retry_initial_secs).unwrap_or(60).max(1);
    let max = i64::try_from(gateway.config.retry_max_secs).unwrap_or(21_600).max(initial);
    let exp = u32::try_from(attempts.saturating_sub(1).clamp(0, 30)).unwrap_or(30);
    let base = initial.saturating_mul(2i64.saturating_pow(exp)).min(max);
    // Up to 10 % jitter so retries of many uploads do not line up.
    let jitter =
        i64::from(rand_core::RngCore::next_u32(&mut rand_core::OsRng) % 1000) * base / 10_000;
    base + jitter
}

async fn record_failure(
    state: &AppState,
    gateway: &Gateway,
    id: &[u8; 16],
    account: &[u8; 16],
    e: &Error,
) {
    crate::metrics::gateway_sftp_failure(e.code());
    let now = state.now();
    let interrupted = matches!(e, Error::Transient("interrupted"));
    let attempts: i64 = sqlx::query_scalar("SELECT attempts FROM gateway_uploads WHERE id = ?")
        .bind(&id[..])
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or(0);
    let mut counts = e.counts_as_attempt();
    let mut next = now + if interrupted { 0 } else { backoff(gateway, attempts.max(1)) };
    if !interrupted {
        let c = &gateway.config;
        let (failures, open_until) =
            gateway.breakers.fail(account, now, c.breaker_initial_secs, c.retry_max_secs);
        // A box that keeps refusing connections is not "busy" for ever.
        counts |= matches!(e, Error::Busy) && failures >= BUSY_GRACE;
        next = next.max(open_until);
        // The whole backlog of the account waits for the breaker, so its rows stop occupying
        // the scheduler (they become due again together, and only up to the account's permits
        // are tried).
        let _ = sqlx::query(
            "UPDATE gateway_uploads SET next_attempt_at = max(coalesce(next_attempt_at, 0), ?) \
             WHERE account_id = ? AND state = 'received'",
        )
        .bind(open_until)
        .bind(&account[..])
        .execute(&state.db)
        .await;
    }
    let attempts = if counts { attempts + 1 } else { attempts };
    let failed = attempts >= gateway.config.retry_max_attempts;
    let _ = sqlx::query(
        "UPDATE gateway_uploads SET state = ?, attempts = ?, last_error = ?, next_attempt_at = ?, updated_at = ? \
         WHERE id = ? AND state = 'transferring'",
    )
    .bind(if failed { "failed" } else { "received" })
    .bind(attempts)
    .bind(e.code())
    .bind(next)
    .bind(now)
    .bind(&id[..])
    .execute(&state.db)
    .await;
    if failed {
        crate::metrics::gateway_upload("failed");
    }
    tracing::warn!(acct = %state.acct_tag(account), upload = %state.upload_tag(id), error = e.code(), attempts, "gateway delivery attempt failed");
}
