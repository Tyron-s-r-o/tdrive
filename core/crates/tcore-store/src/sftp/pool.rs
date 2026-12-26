// SPDX-License-Identifier: Apache-2.0
//! Connection pool with lanes.
//!
//! - Each [`Lane`] owns a fixed number of connection *slots* and a fair (FIFO)
//!   semaphore of *streams*: `connections × streams_per_connection`. A stream
//!   is one leased SFTP channel. Callers wait on the semaphore in arrival
//!   order — that is the back-pressure.
//! - A lease prefers an idle live connection, then connects an empty slot,
//!   then shares a live connection below its preferred stream count (extra
//!   channels), then (degraded mode) overcommits onto a live connection up to
//!   the channel cap minus one channel kept for `exec`.
//! - A refused or failed connection attempt puts its slot into backoff with
//!   jitter: the lane shrinks and the remaining connections carry the streams.
//!   If no connection can be made, network failures (`ConnectionLost`,
//!   `Timeout`) are returned at once; refusals (`Busy`) wait for a backoff to
//!   expire, up to `acquire_timeout`.
//! - Healthy channels go back to their connection for reuse. One reaper task
//!   per pool closes idle connections and exits with the pool.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use russh::client;
use russh_sftp::client::RawSftpSession;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

use super::config::{SftpConfig, SftpKey};
use super::conn::{self, Conn, ExecOutput, HostKeys, ServerInfo, SftpChannel};
use crate::error::{ErrorClass, StoreError, StoreResult};
use crate::types::Lane;

enum Slot {
    Empty { failures: u32, retry_at: Option<Instant>, last_error: Option<StoreError> },
    Up(Arc<Conn>),
}

impl Slot {
    const fn empty() -> Self {
        Self::Empty { failures: 0, retry_at: None, last_error: None }
    }
}

struct LaneState {
    streams: Arc<Semaphore>,
    /// Writes take a permit here before a stream: fewer than `streams`, so the rest stay
    /// free for reads (the interactive lane's read reserve; `None`: no reserve).
    writes: Option<Arc<Semaphore>>,
    slots: Vec<Mutex<Slot>>,
    preferred: usize,
}

/// Counters of one pool, for diagnostics and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PoolStats {
    /// Live connections of the interactive lane.
    pub interactive_connections: usize,
    /// Live connections of the bulk lane.
    pub bulk_connections: usize,
    /// Streams currently leased on the interactive lane.
    pub interactive_streams_in_use: usize,
    /// Streams currently leased on the bulk lane.
    pub bulk_streams_in_use: usize,
    /// Slots currently backing off after a failed or refused attempt.
    pub slots_backing_off: usize,
    /// Successful connects since the pool was created.
    pub connects: u64,
    /// Failed connect attempts (including refusals).
    pub connect_failures: u64,
    /// Attempts refused by the server (`Busy`).
    pub refusals: u64,
    /// Most connections that were open at the same time.
    pub peak_connections: u64,
}

pub(crate) struct Pool {
    cfg: SftpConfig,
    key: SftpKey,
    ssh_cfg: Arc<client::Config>,
    pub(crate) host_keys: Arc<HostKeys>,
    lanes: [LaneState; 2],
    shutdown: AtomicBool,
    reaper_started: AtomicBool,
    pub(crate) server_info: OnceLock<ServerInfo>,
    connects: AtomicU64,
    connect_failures: AtomicU64,
    refusals: AtomicU64,
    open_now: AtomicU64,
    peak: AtomicU64,
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool").field("stats", &self.stats()).finish_non_exhaustive()
    }
}

/// One leased stream: an SFTP channel on a pooled connection.
pub(crate) struct Lease {
    conn: Arc<Conn>,
    chan: Option<SftpChannel>,
    pool: Weak<Pool>,
    keep_idle: usize,
    poisoned: AtomicBool,
    _permit: OwnedSemaphorePermit,
    /// A write's permit of the lane's write gate (see [`LaneState::writes`]).
    _write: Option<OwnedSemaphorePermit>,
}

impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lease").field("conn", &self.conn.id).finish_non_exhaustive()
    }
}

impl Lease {
    pub(crate) fn raw(&self) -> &RawSftpSession {
        // `chan` is only taken in `drop`.
        &self.chan.as_ref().expect("lease used after drop").raw
    }

    /// Discards the channel instead of reusing it.
    pub(crate) fn poison(&self) {
        self.poisoned.store(true, Ordering::Relaxed);
    }

    /// Reacts to an error seen on this lease: network errors retire the
    /// channel and the connection.
    pub(crate) fn note(&self, e: &StoreError) {
        if e.class() == ErrorClass::Transient {
            self.poison();
            self.conn.mark_broken();
        }
    }

    pub(crate) fn server_info(&self) -> Option<ServerInfo> {
        self.pool.upgrade().and_then(|p| p.server_info.get().cloned())
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.conn.active.fetch_sub(1, Ordering::AcqRel);
        self.conn.touch();
        if let Some(chan) = self.chan.take()
            && !self.poisoned.load(Ordering::Relaxed)
        {
            self.conn.put_back(chan, self.keep_idle);
        }
    }
}

impl Pool {
    pub(crate) fn new(cfg: SftpConfig, key: SftpKey) -> Self {
        let lane = |conns: usize, per: usize, read_reserve: usize| {
            let total = conns * per;
            let reserve = read_reserve.min(total.saturating_sub(1));
            LaneState {
                streams: Arc::new(Semaphore::new(total)),
                writes: (reserve > 0).then(|| Arc::new(Semaphore::new(total - reserve))),
                slots: (0..conns).map(|_| Mutex::new(Slot::empty())).collect(),
                preferred: per,
            }
        };
        let lanes = [
            lane(
                cfg.pool.interactive_connections,
                cfg.pool.interactive_streams_per_connection,
                cfg.pool.interactive_read_reserve,
            ),
            lane(cfg.pool.bulk_connections, cfg.pool.bulk_streams_per_connection, 0),
        ];
        Self {
            ssh_cfg: conn::ssh_config(&cfg),
            host_keys: Arc::new(HostKeys::new(cfg.host_key.clone())),
            key,
            lanes,
            cfg,
            shutdown: AtomicBool::new(false),
            reaper_started: AtomicBool::new(false),
            server_info: OnceLock::new(),
            connects: AtomicU64::new(0),
            connect_failures: AtomicU64::new(0),
            refusals: AtomicU64::new(0),
            open_now: AtomicU64::new(0),
            peak: AtomicU64::new(0),
        }
    }

    /// The lane's state. A bulk lane without connections (`bulk_connections = 0`, one
    /// connection for everything: an app extension) shares the interactive lane.
    fn lane(&self, lane: Lane) -> &LaneState {
        match lane {
            Lane::Bulk if !self.lanes[1].slots.is_empty() => &self.lanes[1],
            Lane::Interactive | Lane::Bulk => &self.lanes[0],
        }
    }

    pub(crate) fn is_shut_down(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    /// Leases one stream on `lane`, waiting in FIFO order for capacity.
    pub(crate) async fn acquire(self: &Arc<Self>, lane: Lane) -> StoreResult<Lease> {
        self.acquire_holding(lane, None).await
    }

    /// [`Pool::acquire`]; the lease also holds `write` (a write-gate permit) until it drops.
    async fn acquire_holding(
        self: &Arc<Self>,
        lane: Lane,
        write: Option<OwnedSemaphorePermit>,
    ) -> StoreResult<Lease> {
        self.ensure_reaper();
        if self.is_shut_down() {
            return Err(StoreError::Cancelled);
        }
        let state = self.lane(lane);
        let permit = match tokio::time::timeout(
            self.cfg.pool.acquire_timeout,
            Arc::clone(&state.streams).acquire_owned(),
        )
        .await
        {
            Err(_) => return Err(StoreError::Busy("every stream of the lane is in use".into())),
            Ok(Err(_)) => return Err(StoreError::Cancelled),
            Ok(Ok(p)) => p,
        };
        // A refused channel (server session limit) is waited out: leases on the
        // same connection return their channels for reuse. Broken connections
        // are replaced a bounded number of times.
        let deadline = Instant::now() + self.cfg.pool.acquire_timeout;
        let mut broken = 0;
        loop {
            let conn = self.pick_conn(lane, true).await?;
            match conn.take_channel(&self.server_info).await {
                Ok(chan) => {
                    return Ok(Lease {
                        conn,
                        chan: Some(chan),
                        pool: Arc::downgrade(self),
                        keep_idle: state.preferred,
                        poisoned: AtomicBool::new(false),
                        _permit: permit,
                        _write: write,
                    });
                }
                Err(e) => {
                    conn.active.fetch_sub(1, Ordering::AcqRel);
                    match e.class() {
                        ErrorClass::Transient => {
                            conn.mark_broken();
                            broken += 1;
                            if broken > state.slots.len() {
                                return Err(e);
                            }
                        }
                        ErrorClass::Busy => {
                            self.refusals.fetch_add(1, Ordering::Relaxed);
                            if Instant::now() >= deadline || self.is_shut_down() {
                                return Err(e);
                            }
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                        _ => return Err(e),
                    }
                }
            }
        }
    }

    /// Leases one stream on `lane` for a write. On a lane with a read reserve the write first
    /// waits (in FIFO order, with the same timeout) for one of the lane's write permits, so it
    /// never queues for a stream in front of a read; elsewhere as [`Pool::acquire`].
    pub(crate) async fn acquire_write(self: &Arc<Self>, lane: Lane) -> StoreResult<Lease> {
        let Some(gate) = self.lane(lane).writes.clone() else { return self.acquire(lane).await };
        if self.is_shut_down() {
            return Err(StoreError::Cancelled);
        }
        let write = match tokio::time::timeout(self.cfg.pool.acquire_timeout, gate.acquire_owned())
            .await
        {
            Err(_) => {
                return Err(StoreError::Busy("every write stream of the lane is in use".into()));
            }
            Ok(Err(_)) => return Err(StoreError::Cancelled),
            Ok(Ok(p)) => p,
        };
        self.acquire_holding(lane, Some(write)).await
    }

    /// Runs a command on a connection of `lane` (no stream needed: `exec` uses
    /// its own channel slot).
    pub(crate) async fn exec(
        self: &Arc<Self>,
        lane: Lane,
        command: &str,
        timeout: Duration,
    ) -> StoreResult<ExecOutput> {
        self.ensure_reaper();
        // A refused channel is waited out as in `acquire`: the server frees a closed channel's
        // session slot only after our close reached it, so under many short `exec` channels
        // (one `sha256sum` per uploaded blob) an open can briefly exceed `MaxSessions`. The
        // command did not run, so asking again is safe.
        let deadline = Instant::now() + self.cfg.pool.acquire_timeout;
        loop {
            let conn = self.pick_conn(lane, false).await?;
            let out = conn.exec(command, timeout).await;
            conn.touch();
            match &out {
                Err(e) if e.class() == ErrorClass::Transient => conn.mark_broken(),
                Err(StoreError::Busy(_)) if Instant::now() < deadline && !self.is_shut_down() => {
                    self.refusals.fetch_add(1, Ordering::Relaxed);
                    // Idle SFTP channels hold sessions too; free them (they reopen on demand).
                    conn.drop_idle();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                }
                _ => {}
            }
            return out;
        }
    }

    /// Picks (and with `stream`, reserves) a connection of `lane`.
    #[allow(clippy::too_many_lines, reason = "one loop: reuse, connect, overcommit, wait")]
    async fn pick_conn(&self, lane: Lane, stream: bool) -> StoreResult<Arc<Conn>> {
        let state = self.lane(lane);
        let deadline = Instant::now() + self.cfg.pool.acquire_timeout;
        let hard_cap = self.cfg.pool.max_channels_per_connection.saturating_sub(1).max(1);
        loop {
            if self.is_shut_down() {
                return Err(StoreError::Cancelled);
            }
            // 1. An idle live connection.
            let mut any_locked = false;
            let mut live: Vec<Arc<Conn>> = Vec::new();
            for slot in &state.slots {
                match slot.try_lock() {
                    Ok(mut guard) => {
                        if let Slot::Up(c) = &*guard {
                            if c.is_alive() {
                                live.push(Arc::clone(c));
                            } else {
                                self.retire(&mut guard);
                            }
                        }
                    }
                    Err(_) => any_locked = true,
                }
            }
            live.sort_by_key(|c| c.active.load(Ordering::Acquire));
            if !stream {
                if let Some(c) = live.first() {
                    return Ok(Arc::clone(c));
                }
            } else if let Some(c) = live.iter().find(|c| try_reserve(c, 1)) {
                // An idle connection first: streams spread over connections (each brings its own
                // bandwidth) before they share one as extra channels.
                return Ok(Arc::clone(c));
            }
            // 2. Connect an empty slot whose backoff has expired.
            let mut last_error = None;
            for slot in &state.slots {
                let Ok(mut guard) = slot.try_lock() else {
                    any_locked = true;
                    continue;
                };
                let (failures, due) = match &*guard {
                    Slot::Empty { failures, retry_at, .. } => {
                        (*failures, retry_at.is_none_or(|t| t <= Instant::now()))
                    }
                    Slot::Up(_) => continue,
                };
                if !due {
                    continue;
                }
                match conn::connect(&self.cfg, &self.ssh_cfg, &self.key, &self.host_keys).await {
                    Ok(c) => {
                        let c = Arc::new(c);
                        self.connects.fetch_add(1, Ordering::Relaxed);
                        let open = self.open_now.fetch_add(1, Ordering::AcqRel) + 1;
                        self.peak.fetch_max(open, Ordering::AcqRel);
                        if stream {
                            c.active.fetch_add(1, Ordering::AcqRel);
                        }
                        *guard = Slot::Up(Arc::clone(&c));
                        return Ok(c);
                    }
                    Err(e) => {
                        self.connect_failures.fetch_add(1, Ordering::Relaxed);
                        if e.class() == ErrorClass::Fatal {
                            *guard = Slot::empty();
                            return Err(e);
                        }
                        if matches!(e, StoreError::Busy(_)) {
                            self.refusals.fetch_add(1, Ordering::Relaxed);
                        }
                        let retry_at = Instant::now() + self.cfg.pool.reconnect.delay(failures);
                        *guard = Slot::Empty {
                            failures: failures.saturating_add(1),
                            retry_at: Some(retry_at),
                            last_error: Some(e.clone()),
                        };
                        last_error = Some(e);
                    }
                }
            }
            // 3. A live connection below its preferred load (least loaded first).
            if stream && let Some(c) = live.iter().find(|c| try_reserve(c, state.preferred)) {
                return Ok(Arc::clone(c));
            }
            // 4. Degraded: overcommit a live connection up to the channel cap.
            if stream && let Some(c) = live.iter().find(|c| try_reserve(c, hard_cap)) {
                return Ok(Arc::clone(c));
            }
            // 5. Wait or give up.
            let (next_retry, recorded) = earliest_retry(state);
            let error = last_error.or(recorded);
            let network_down = live.is_empty()
                && error.as_ref().is_some_and(|e| e.class() == ErrorClass::Transient);
            if network_down && !any_locked {
                return Err(
                    error.unwrap_or_else(|| StoreError::ConnectionLost("unreachable".into()))
                );
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(error.unwrap_or_else(|| {
                    StoreError::Busy("no connection of the lane became available".into())
                }));
            }
            let wake = if any_locked || !live.is_empty() {
                now + Duration::from_millis(20)
            } else {
                next_retry.unwrap_or(now + Duration::from_millis(20))
            };
            tokio::time::sleep_until(wake.min(deadline).into()).await;
        }
    }

    fn retire(&self, guard: &mut Slot) {
        if let Slot::Up(c) = guard {
            c.mark_broken();
            c.drop_idle();
            self.open_now.fetch_sub(1, Ordering::AcqRel);
        }
        *guard = Slot::empty();
    }

    fn ensure_reaper(self: &Arc<Self>) {
        if self.reaper_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(self);
        let period = (self.cfg.pool.idle_timeout / 4)
            .clamp(Duration::from_millis(250), Duration::from_secs(30));
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(period).await;
                let Some(pool) = weak.upgrade() else { break };
                if pool.is_shut_down() {
                    break;
                }
                pool.reap().await;
            }
        });
    }

    async fn reap(&self) {
        for state in &self.lanes {
            for slot in &state.slots {
                let Ok(mut guard) = slot.try_lock() else { continue };
                let idle = match &*guard {
                    Slot::Up(c) if !c.is_alive() => {
                        self.retire(&mut guard);
                        continue;
                    }
                    Slot::Up(c) => (c.active.load(Ordering::Acquire) == 0
                        && c.idle_for() >= self.cfg.pool.idle_timeout)
                        .then(|| Arc::clone(c)),
                    Slot::Empty { .. } => None,
                };
                if let Some(c) = idle {
                    self.retire(&mut guard);
                    drop(guard);
                    c.disconnect().await;
                }
            }
        }
    }

    /// Closes every connection; later calls fail with [`StoreError::Cancelled`].
    pub(crate) async fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        for state in &self.lanes {
            state.streams.close();
            if let Some(w) = &state.writes {
                w.close();
            }
        }
        for state in &self.lanes {
            for slot in &state.slots {
                let mut guard = slot.lock().await;
                if let Slot::Up(c) = &*guard {
                    let c = Arc::clone(c);
                    self.retire(&mut guard);
                    c.disconnect().await;
                }
            }
        }
    }

    /// Drops every connection without closing the pool (tests: simulate a network change).
    pub(crate) async fn reset_connections(&self) {
        for state in &self.lanes {
            for slot in &state.slots {
                let mut guard = slot.lock().await;
                self.retire(&mut guard);
            }
        }
    }

    pub(crate) fn stats(&self) -> PoolStats {
        let mut s = PoolStats {
            connects: self.connects.load(Ordering::Relaxed),
            connect_failures: self.connect_failures.load(Ordering::Relaxed),
            refusals: self.refusals.load(Ordering::Relaxed),
            peak_connections: self.peak.load(Ordering::Relaxed),
            ..PoolStats::default()
        };
        for (i, state) in self.lanes.iter().enumerate() {
            let mut conns = 0;
            let mut streams = 0;
            for slot in &state.slots {
                if let Ok(guard) = slot.try_lock() {
                    match &*guard {
                        Slot::Up(c) if c.is_alive() => {
                            conns += 1;
                            streams += c.active.load(Ordering::Acquire);
                        }
                        Slot::Empty { retry_at: Some(t), .. } if *t > Instant::now() => {
                            s.slots_backing_off += 1;
                        }
                        _ => {}
                    }
                }
            }
            if i == 0 {
                s.interactive_connections = conns;
                s.interactive_streams_in_use = streams;
            } else {
                s.bulk_connections = conns;
                s.bulk_streams_in_use = streams;
            }
        }
        s
    }
}

/// Earliest backoff expiry of the lane's empty slots and the last recorded error.
fn earliest_retry(state: &LaneState) -> (Option<Instant>, Option<StoreError>) {
    let mut next = None::<Instant>;
    let mut error = None;
    for slot in &state.slots {
        if let Ok(guard) = slot.try_lock()
            && let Slot::Empty { retry_at: Some(t), last_error, .. } = &*guard
        {
            next = Some(next.map_or(*t, |n| n.min(*t)));
            if error.is_none() {
                error.clone_from(last_error);
            }
        }
    }
    (next, error)
}

/// Reserves one stream on `c` if it carries fewer than `cap`.
fn try_reserve(c: &Conn, cap: usize) -> bool {
    c.active
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < cap).then_some(n + 1))
        .is_ok()
}
