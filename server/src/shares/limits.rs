// SPDX-License-Identifier: AGPL-3.0-or-later
//! Limits of share links: request rates, concurrent ciphertext streams per
//! share, account and IP, daily egress per share, account and server, and the registry that lets
//! revoke, takedown and account deletion stop streams in progress.
//!
//! Everything here is in memory except the account's daily egress, which is also written to
//! `share_egress_daily` (the only traffic figure the server keeps; per-share and server totals
//! restart from zero after a restart). IP addresses appear only as rate-limit keys.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use crate::config::SharesConfig;
use crate::ratelimit::{RateKey, TokenBuckets};

const MINUTE: Duration = Duration::from_mins(1);
const HOUR: Duration = Duration::from_hours(1);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The token-bucket limiters of share links.
#[derive(Debug)]
#[allow(missing_docs)]
pub struct Rates {
    /// Public requests per IP (IPv4 address or IPv6 /64), before any database work.
    pub ip: TokenBuckets,
    /// Public requests per share, counted only with a valid token.
    pub share: TokenBuckets,
    pub reports_ip: TokenBuckets,
    pub reports_global: TokenBuckets,
    /// Report mails, all reports together; beyond it the hourly digest.
    pub report_mails: TokenBuckets,
    /// `POST /v1/shares` per account.
    pub creations: TokenBuckets,
    /// `POST /v1/shares/reader` per account.
    pub reader_enable: TokenBuckets,
    /// `POST /v1/shares/reader/verify` per account.
    pub reader_verify: TokenBuckets,
}

impl Rates {
    /// From `[shares]`.
    #[must_use]
    pub fn new(c: &SharesConfig) -> Self {
        Self {
            ip: TokenBuckets::per("share_ip", c.requests_per_ip_per_min, MINUTE),
            share: TokenBuckets::per("share_requests", c.requests_per_share_per_min, MINUTE),
            reports_ip: TokenBuckets::per("share_reports_ip", c.reports_per_ip_per_hour, HOUR),
            reports_global: TokenBuckets::per(
                "share_reports_global",
                c.reports_global_per_hour,
                HOUR,
            ),
            report_mails: TokenBuckets::per("share_report_mails", c.report_mails_per_hour, HOUR),
            creations: TokenBuckets::per("share_creations", c.creations_per_account_per_hour, HOUR),
            reader_enable: TokenBuckets::per("share_reader_enable", 10.0, HOUR),
            reader_verify: TokenBuckets::per("share_reader_verify", 10.0, HOUR),
        }
    }

    /// Drops full buckets.
    pub fn prune(&self) {
        for b in [
            &self.ip,
            &self.share,
            &self.reports_ip,
            &self.reports_global,
            &self.report_mails,
            &self.creations,
            &self.reader_enable,
            &self.reader_verify,
        ] {
            b.prune();
        }
    }
}

/// Concurrent ciphertext streams per share, account and IP.
#[derive(Debug)]
pub struct StreamCounts {
    caps: (usize, usize, usize),
    inner: Arc<Mutex<Counts>>,
}

#[derive(Debug, Default)]
struct Counts {
    share: HashMap<[u8; 16], usize>,
    account: HashMap<[u8; 16], usize>,
    ip: HashMap<RateKey, usize>,
}

/// Which stream limit refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamLimit {
    /// `streams_per_share`.
    Share,
    /// `streams_per_account`.
    Account,
    /// `streams_per_ip`.
    Ip,
}

/// One stream slot in each of the three counters, released on drop.
#[derive(Debug)]
pub struct StreamPermit {
    inner: Arc<Mutex<Counts>>,
    share: [u8; 16],
    account: [u8; 16],
    ip: RateKey,
}

impl StreamCounts {
    /// From `[shares]`.
    #[must_use]
    pub fn new(c: &SharesConfig) -> Self {
        Self {
            caps: (c.streams_per_share, c.streams_per_account, c.streams_per_ip),
            inner: Arc::default(),
        }
    }

    /// Takes a slot for a stream of `share` (of `account`) from `ip`.
    ///
    /// # Errors
    ///
    /// The limit that is full; nothing is taken.
    pub fn acquire(
        &self,
        share: [u8; 16],
        account: [u8; 16],
        ip: RateKey,
    ) -> Result<StreamPermit, StreamLimit> {
        let mut c = lock(&self.inner);
        if c.share.get(&share).copied().unwrap_or(0) >= self.caps.0 {
            return Err(StreamLimit::Share);
        }
        if c.account.get(&account).copied().unwrap_or(0) >= self.caps.1 {
            return Err(StreamLimit::Account);
        }
        if c.ip.get(&ip).copied().unwrap_or(0) >= self.caps.2 {
            return Err(StreamLimit::Ip);
        }
        *c.share.entry(share).or_default() += 1;
        *c.account.entry(account).or_default() += 1;
        *c.ip.entry(ip).or_default() += 1;
        Ok(StreamPermit { inner: self.inner.clone(), share, account, ip })
    }

    /// Streams of `share` right now (tests).
    #[must_use]
    pub fn of_share(&self, share: &[u8; 16]) -> usize {
        lock(&self.inner).share.get(share).copied().unwrap_or(0)
    }
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        fn dec<K: std::hash::Hash + Eq>(m: &mut HashMap<K, usize>, k: &K) {
            if let Some(v) = m.get_mut(k) {
                *v = v.saturating_sub(1);
                if *v == 0 {
                    m.remove(k);
                }
            }
        }
        let mut c = lock(&self.inner);
        dec(&mut c.share, &self.share);
        dec(&mut c.account, &self.account);
        dec(&mut c.ip, &self.ip);
    }
}

/// Which daily egress limit refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressLimit {
    /// `egress_per_share_per_day`.
    Share,
    /// `egress_per_account_per_day`.
    Account,
    /// `egress_global_per_day`.
    Global,
}

impl EgressLimit {
    /// Metrics label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Share => "share",
            Self::Account => "account",
            Self::Global => "global",
        }
    }
}

/// Ciphertext bytes served per UTC day: per share and server in memory, per account in memory and
/// in `share_egress_daily` (written by [`Egress::flush`]).
#[derive(Debug)]
pub struct Egress {
    share_cap: u64,
    account_cap: u64,
    global_cap: u64,
    share: Mutex<HashMap<[u8; 16], (i64, u64)>>,
    account: Mutex<HashMap<[u8; 16], (i64, u64)>>,
    global: Mutex<(i64, u64)>,
    pending: Mutex<HashMap<([u8; 16], i64), u64>>,
}

impl Egress {
    /// From `[shares]`.
    #[must_use]
    pub fn new(c: &SharesConfig) -> Self {
        Self {
            share_cap: c.egress_per_share_per_day,
            account_cap: c.egress_per_account_per_day,
            global_cap: c.egress_global_per_day,
            share: Mutex::default(),
            account: Mutex::default(),
            global: Mutex::default(),
            pending: Mutex::default(),
        }
    }

    /// Loads the account's stored total for `day` the first time it is needed. A database error
    /// counts as 0 (serving is not refused because of it).
    pub async fn load_account(&self, db: &sqlx::SqlitePool, account: &[u8; 16], day: i64) {
        if lock(&self.account).get(account).is_some_and(|(d, _)| *d == day) {
            return;
        }
        let stored: Option<i64> = sqlx::query_scalar(
            "SELECT bytes FROM share_egress_daily WHERE account_id = ? AND day = ?",
        )
        .bind(&account[..])
        .bind(day)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
        let stored = stored.and_then(|b| u64::try_from(b).ok()).unwrap_or(0);
        let mut map = lock(&self.account);
        if map.get(account).is_none_or(|(d, _)| *d != day) {
            map.insert(*account, (day, stored));
        }
    }

    fn used(map: &Mutex<HashMap<[u8; 16], (i64, u64)>>, key: &[u8; 16], day: i64) -> u64 {
        lock(map).get(key).filter(|(d, _)| *d == day).map_or(0, |(_, b)| *b)
    }

    /// The first limit that `share` / `account` reached today (call
    /// [`Self::load_account`] first).
    #[must_use]
    pub fn exceeded(&self, account: &[u8; 16], share: &[u8; 16], day: i64) -> Option<EgressLimit> {
        if self.account_cap > 0 && Self::used(&self.account, account, day) >= self.account_cap {
            return Some(EgressLimit::Account);
        }
        if self.share_cap > 0 && Self::used(&self.share, share, day) >= self.share_cap {
            return Some(EgressLimit::Share);
        }
        let global = *lock(&self.global);
        if self.global_cap > 0 && global.0 == day && global.1 >= self.global_cap {
            return Some(EgressLimit::Global);
        }
        None
    }

    /// Counts `n` bytes written to a client.
    pub fn add(&self, account: &[u8; 16], share: &[u8; 16], day: i64, n: u64) {
        let bump = |map: &Mutex<HashMap<[u8; 16], (i64, u64)>>, key: &[u8; 16]| {
            let mut m = lock(map);
            match m.get_mut(key) {
                Some((d, b)) if *d == day => *b = b.saturating_add(n),
                _ => {
                    m.insert(*key, (day, n));
                }
            }
        };
        bump(&self.account, account);
        bump(&self.share, share);
        {
            let mut g = lock(&self.global);
            if g.0 == day {
                g.1 = g.1.saturating_add(n);
            } else {
                *g = (day, n);
            }
        }
        *lock(&self.pending).entry((*account, day)).or_default() += n;
    }

    /// Writes the bytes counted since the last flush to `share_egress_daily`.
    pub async fn flush(&self, db: &sqlx::SqlitePool) {
        let pending = std::mem::take(&mut *lock(&self.pending));
        for ((account, day), n) in pending {
            let result = sqlx::query(
                "INSERT INTO share_egress_daily (account_id, day, bytes) VALUES (?, ?, ?) \
                 ON CONFLICT (account_id, day) DO UPDATE SET bytes = bytes + excluded.bytes",
            )
            .bind(&account[..])
            .bind(day)
            .bind(i64::try_from(n).unwrap_or(i64::MAX))
            .execute(db)
            .await;
            if let Err(err) = result {
                // Also the normal end of a stream whose account was deleted meanwhile.
                tracing::debug!(error = %err, "share egress not stored");
            }
        }
    }

    /// Forgets earlier days and a deleted account.
    pub fn prune(&self, today: i64) {
        lock(&self.share).retain(|_, (d, _)| *d >= today);
        lock(&self.account).retain(|_, (d, _)| *d >= today);
    }

    /// Forgets an account (deleted).
    pub fn forget_account(&self, account: &[u8; 16]) {
        lock(&self.account).remove(account);
        lock(&self.pending).retain(|(a, _), _| a != account);
    }
}

/// `(share, account, token)` of a stream in progress.
type LiveStream = ([u8; 16], [u8; 16], CancellationToken);

/// Streams in progress, so that revoke, takedown, a reader key removal and account deletion can
/// stop them at once (the periodic re-check covers changes made by another process, such as the
/// takedown CLI).
#[derive(Debug)]
pub struct StreamRegistry {
    root: CancellationToken,
    next: AtomicU64,
    live: Mutex<HashMap<u64, LiveStream>>,
}

/// A registered stream; deregisters on drop.
#[derive(Debug)]
pub struct StreamHandle {
    registry: Arc<StreamRegistry>,
    id: u64,
    /// Cancelled when the stream must stop.
    pub token: CancellationToken,
}

impl StreamRegistry {
    /// A registry whose streams all stop when `root` is cancelled (server shutdown).
    #[must_use]
    pub fn new(root: CancellationToken) -> Self {
        Self { root, next: AtomicU64::new(1), live: Mutex::default() }
    }

    /// Registers a stream of `share` (of `account`).
    #[must_use]
    pub fn register(self: &Arc<Self>, share: [u8; 16], account: [u8; 16]) -> StreamHandle {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let token = self.root.child_token();
        lock(&self.live).insert(id, (share, account, token.clone()));
        StreamHandle { registry: self.clone(), id, token }
    }

    /// Stops every stream of `share`.
    pub fn cancel_share(&self, share: &[u8; 16]) {
        for (s, _, t) in lock(&self.live).values() {
            if s == share {
                t.cancel();
            }
        }
    }

    /// Stops every stream of `account`.
    pub fn cancel_account(&self, account: &[u8; 16]) {
        for (_, a, t) in lock(&self.live).values() {
            if a == account {
                t.cancel();
            }
        }
    }

    /// Streams in progress.
    #[must_use]
    pub fn len(&self) -> usize {
        lock(&self.live).len()
    }

    /// Whether no stream is in progress.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Drop for StreamHandle {
    fn drop(&mut self) {
        lock(&self.registry.live).remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> SharesConfig {
        SharesConfig {
            streams_per_share: 2,
            streams_per_account: 3,
            streams_per_ip: 4,
            egress_per_share_per_day: 100,
            egress_per_account_per_day: 150,
            egress_global_per_day: 200,
            ..SharesConfig::default()
        }
    }

    #[test]
    fn stream_counts_per_share_account_and_ip() {
        let c = StreamCounts::new(&config());
        let (s1, s2, a, ip) = ([1; 16], [2; 16], [9; 16], [7; 16]);
        let p1 = c.acquire(s1, a, ip).unwrap();
        let p2 = c.acquire(s1, a, ip).unwrap();
        assert_eq!(c.acquire(s1, a, ip).unwrap_err(), StreamLimit::Share);
        let p3 = c.acquire(s2, a, ip).unwrap();
        assert_eq!(c.acquire(s2, a, ip).unwrap_err(), StreamLimit::Account, "account full");
        drop(p1);
        let p4 = c.acquire(s1, a, ip).unwrap();
        assert_eq!(c.of_share(&s1), 2);
        drop((p2, p3, p4));
        assert_eq!(c.of_share(&s1), 0);
        let held: Vec<_> =
            (0u8..4).map(|i| c.acquire([20 + i; 16], [30 + i; 16], ip).unwrap()).collect();
        assert_eq!(c.acquire([40; 16], [41; 16], ip).unwrap_err(), StreamLimit::Ip);
        drop(held);
        assert!(c.acquire([40; 16], [41; 16], ip).is_ok());
    }

    #[test]
    fn egress_limits_per_share_account_and_server() {
        let e = Egress::new(&config());
        let (s1, s2, a, b) = ([1; 16], [2; 16], [9; 16], [8; 16]);
        e.add(&a, &s1, 5, 99);
        assert_eq!(e.exceeded(&a, &s1, 5), None);
        e.add(&a, &s1, 5, 1);
        assert_eq!(e.exceeded(&a, &s1, 5), Some(EgressLimit::Share));
        assert_eq!(e.exceeded(&a, &s2, 5), None, "the account's other links keep a budget");
        e.add(&a, &s2, 5, 50);
        assert_eq!(e.exceeded(&a, &s2, 5), Some(EgressLimit::Account));
        assert_eq!(e.exceeded(&a, &s2, 6), None, "a new UTC day");
        e.add(&b, &[3; 16], 5, 50);
        assert_eq!(e.exceeded(&b, &[4; 16], 5), Some(EgressLimit::Global));
        e.prune(6);
        assert_eq!(e.exceeded(&a, &s1, 5), Some(EgressLimit::Global), "global keeps its day");
    }

    #[test]
    fn registry_cancels_by_share_and_account() {
        let root = CancellationToken::new();
        let r = Arc::new(StreamRegistry::new(root.clone()));
        let h1 = r.register([1; 16], [9; 16]);
        let h2 = r.register([2; 16], [9; 16]);
        let h3 = r.register([3; 16], [8; 16]);
        r.cancel_share(&[1; 16]);
        assert!(h1.token.is_cancelled() && !h2.token.is_cancelled());
        r.cancel_account(&[9; 16]);
        assert!(h2.token.is_cancelled() && !h3.token.is_cancelled());
        assert_eq!(r.len(), 3);
        drop((h1, h2));
        assert_eq!(r.len(), 1);
        root.cancel();
        assert!(h3.token.is_cancelled(), "shutdown stops every stream");
    }
}
