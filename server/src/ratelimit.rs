// SPDX-License-Identifier: AGPL-3.0-or-later
//! In-memory keyed rate limiting.
//!
//! Token buckets keyed by a 128-bit digest of the key material (an IP prefix, an HMAC of an
//! e-mail address, an account or session id). State resets on restart, which the spec accepts
//! (9.21). Memory is bounded: full buckets are equivalent to absent ones and are pruned, and the
//! number of keys is capped.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;

use crate::config::{IpRange, canonical_ip};
use crate::crypto::sha256;

/// Key of a rate-limit bucket.
pub type RateKey = [u8; 16];

/// Derives a bucket key from a namespace and key material.
#[must_use]
pub fn rate_key(namespace: &str, material: &[u8]) -> RateKey {
    let mut input = Vec::with_capacity(namespace.len() + 1 + material.len());
    input.extend_from_slice(namespace.as_bytes());
    input.push(0);
    input.extend_from_slice(material);
    let digest = sha256(&input);
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

/// The rate-limit key material for a client IP: the address for IPv4, the /64 prefix for IPv6
/// (one host usually controls a whole /64).
#[must_use]
pub fn ip_material(ip: IpAddr) -> Vec<u8> {
    source_material(ip, 64)
}

/// The key material of a traffic source: the IPv4 address, or the IPv6 address truncated to
/// `v6_prefix` bits (32–128). The prefix length is part of the material, so keys of different
/// aggregations never collide.
#[must_use]
pub fn source_material(ip: IpAddr, v6_prefix: u8) -> Vec<u8> {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => {
            let bits = u32::from(v6_prefix.clamp(32, 128));
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            let mut out = (u128::from(v6) & mask).to_be_bytes().to_vec();
            out.push(v6_prefix);
            out
        }
    }
}

/// Sources (account × IP prefix) from which an account recently signed in or used a session:
/// sign-ins from them are not subject to the account-wide limit for unfamiliar sources ("smart
/// lockout"). In memory, bounded, forgotten after `ttl`.
#[derive(Debug)]
pub struct FamiliarSources {
    ttl: Duration,
    max_keys: usize,
    seen: Mutex<HashMap<RateKey, Instant>>,
}

impl FamiliarSources {
    /// A set that remembers a source for `ttl`.
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self { ttl, max_keys: 1_000_000, seen: Mutex::new(HashMap::new()) }
    }

    /// Records that `key` was used successfully.
    pub fn note(&self, key: RateKey) {
        let now = Instant::now();
        let mut map = self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= self.max_keys && !map.contains_key(&key) {
            let ttl = self.ttl;
            map.retain(|_, t| now.saturating_duration_since(*t) < ttl);
            if map.len() >= self.max_keys {
                return;
            }
        }
        map.insert(key, now);
    }

    /// Whether `key` was noted within the last `ttl`.
    #[must_use]
    pub fn contains(&self, key: &RateKey) -> bool {
        let map = self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(key).is_some_and(|t| t.elapsed() < self.ttl)
    }

    /// Forgets expired entries.
    pub fn prune(&self) {
        let ttl = self.ttl;
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|_, t| t.elapsed() < ttl);
    }
}

/// The client IP: the socket peer, or the right-most untrusted `X-Forwarded-For` hop when the
/// peer is a configured trusted proxy.
#[must_use]
pub fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[IpRange]) -> IpAddr {
    let peer = canonical_ip(peer);
    if trusted.is_empty() || !trusted.iter().any(|r| r.contains(peer)) {
        return peer;
    }
    let hops: Vec<IpAddr> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|hop| hop.trim().parse::<IpAddr>().ok())
        .map(canonical_ip)
        .collect();
    hops.into_iter().rev().find(|ip| !trusted.iter().any(|r| r.contains(*ip))).unwrap_or(peer)
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

/// A family of token buckets with the same capacity and refill rate.
#[derive(Debug)]
pub struct TokenBuckets {
    name: &'static str,
    capacity: f64,
    refill_per_sec: f64,
    max_keys: usize,
    buckets: Mutex<HashMap<RateKey, Bucket>>,
}

/// How long to wait before retrying, in whole seconds (at least 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryAfter(pub u64);

impl TokenBuckets {
    /// `capacity` tokens, refilled at `per_period` tokens every `period`.
    #[must_use]
    pub fn new(name: &'static str, capacity: f64, per_period: f64, period: Duration) -> Self {
        Self {
            name,
            capacity: capacity.max(1.0),
            refill_per_sec: per_period / period.as_secs_f64(),
            max_keys: 1_000_000,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// `n` per `period`, burst `n`.
    #[must_use]
    pub fn per(name: &'static str, n: f64, period: Duration) -> Self {
        Self::new(name, n, n, period)
    }

    /// The limiter's name (for metrics).
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// Takes `cost` tokens for `key`, or reports how long until they are available. A cost
    /// above the capacity can never succeed and is reported with the time to a full bucket.
    ///
    /// # Errors
    ///
    /// [`RetryAfter`] when the bucket does not hold `cost` tokens.
    pub fn check(&self, key: &RateKey, cost: f64) -> Result<(), RetryAfter> {
        self.check_at(key, cost, Instant::now())
    }

    fn check_at(&self, key: &RateKey, cost: f64, now: Instant) -> Result<(), RetryAfter> {
        let mut map = self.buckets.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= self.max_keys {
            Self::prune_locked(&mut map, self.capacity, self.refill_per_sec, now);
            if map.len() >= self.max_keys {
                // Still full of active keys: forget the oldest half rather than grow.
                let mut entries: Vec<_> = map.iter().map(|(k, b)| (*k, b.last)).collect();
                entries.sort_by_key(|(_, last)| *last);
                for (k, _) in entries.iter().take(entries.len() / 2) {
                    map.remove(k);
                }
            }
        }
        let bucket = map.entry(*key).or_insert(Bucket { tokens: self.capacity, last: now });
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        bucket.last = now;
        if bucket.tokens >= cost {
            bucket.tokens -= cost;
            Ok(())
        } else {
            let missing = cost.min(self.capacity) - bucket.tokens;
            let secs = (missing / self.refill_per_sec).ceil();
            crate::metrics::rate_limited(self.name);
            Err(RetryAfter(secs_u64(secs)))
        }
    }

    /// Gives back `cost` tokens taken by [`Self::check`] for a request that turned out not to
    /// count (for example a rejected snapshot registration).
    pub fn refund(&self, key: &RateKey, cost: f64) {
        let mut map = self.buckets.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(bucket) = map.get_mut(key) {
            bucket.tokens = (bucket.tokens + cost).min(self.capacity);
        }
    }

    fn prune_locked(map: &mut HashMap<RateKey, Bucket>, capacity: f64, rate: f64, now: Instant) {
        map.retain(|_, b| {
            b.tokens + now.saturating_duration_since(b.last).as_secs_f64() * rate < capacity
        });
    }

    /// Drops buckets that have refilled completely (called periodically).
    pub fn prune(&self) {
        let mut map = self.buckets.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::prune_locked(&mut map, self.capacity, self.refill_per_sec, Instant::now());
    }

    /// Number of tracked keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buckets.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len()
    }

    /// Whether no keys are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn secs_u64(secs: f64) -> u64 {
    if secs.is_finite() && secs > 0.0 {
        // bounded above by the caller's periods (hours/days); truncation cannot overflow
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let s = secs.min(1e9) as u64;
        s.max(1)
    } else {
        1
    }
}

#[derive(Debug, Clone, Copy)]
struct BackoffState {
    tokens: f64,
    last: Instant,
    strikes: u32,
    blocked_until: Option<Instant>,
}

/// A token bucket that, once exhausted, blocks the key for an exponentially growing time
/// (1 min, 2 min, 4 min … capped at `max_backoff`). Never a permanent lock: the strikes reset
/// once the bucket has refilled completely (login per e-mail).
#[derive(Debug)]
pub struct BackoffBuckets {
    name: &'static str,
    capacity: f64,
    refill_per_sec: f64,
    base: Duration,
    max_backoff: Duration,
    state: Mutex<HashMap<RateKey, BackoffState>>,
}

impl BackoffBuckets {
    /// `n` per `period`, then back-off from 60 s doubling up to `max_backoff`.
    #[must_use]
    pub fn new(name: &'static str, n: f64, period: Duration, max_backoff: Duration) -> Self {
        Self {
            name,
            capacity: n.max(1.0),
            refill_per_sec: n / period.as_secs_f64(),
            base: Duration::from_secs(60),
            max_backoff,
            state: Mutex::new(HashMap::new()),
        }
    }

    /// Takes one token or reports the remaining back-off.
    ///
    /// # Errors
    ///
    /// [`RetryAfter`] while blocked or when the bucket is empty (which starts a new block).
    pub fn check(&self, key: &RateKey) -> Result<(), RetryAfter> {
        self.check_at(key, Instant::now())
    }

    fn check_at(&self, key: &RateKey, now: Instant) -> Result<(), RetryAfter> {
        let mut map = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= 1_000_000 {
            let (cap, rate) = (self.capacity, self.refill_per_sec);
            map.retain(|_, s| {
                s.blocked_until.is_some_and(|b| b > now)
                    || s.tokens + now.saturating_duration_since(s.last).as_secs_f64() * rate < cap
            });
        }
        let s = map.entry(*key).or_insert(BackoffState {
            tokens: self.capacity,
            last: now,
            strikes: 0,
            blocked_until: None,
        });
        let elapsed = now.saturating_duration_since(s.last).as_secs_f64();
        s.tokens = (s.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        s.last = now;
        if s.tokens >= self.capacity {
            s.strikes = 0;
        }
        if let Some(until) = s.blocked_until {
            if until > now {
                crate::metrics::rate_limited(self.name);
                return Err(RetryAfter(secs_u64(until.duration_since(now).as_secs_f64().ceil())));
            }
            s.blocked_until = None;
        }
        if s.tokens >= 1.0 {
            s.tokens -= 1.0;
            return Ok(());
        }
        s.strikes = s.strikes.saturating_add(1);
        let factor = 2u32.saturating_pow(s.strikes.saturating_sub(1).min(20));
        let backoff = self.base.saturating_mul(factor).min(self.max_backoff);
        s.blocked_until = Some(now + backoff);
        crate::metrics::rate_limited(self.name);
        Err(RetryAfter(backoff.as_secs().max(1)))
    }

    /// Drops idle, fully refilled keys.
    pub fn prune(&self) {
        let now = Instant::now();
        let (cap, rate) = (self.capacity, self.refill_per_sec);
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retain(|_, s| {
            s.blocked_until.is_some_and(|b| b > now)
                || s.tokens + now.saturating_duration_since(s.last).as_secs_f64() * rate < cap
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_allows_burst_then_refills() {
        let b = TokenBuckets::per("t", 3.0, Duration::from_secs(60));
        let k = rate_key("ns", b"x");
        let t0 = Instant::now();
        for _ in 0..3 {
            b.check_at(&k, 1.0, t0).unwrap();
        }
        let RetryAfter(secs) = b.check_at(&k, 1.0, t0).unwrap_err();
        assert_eq!(secs, 20, "one token per 20 s");
        b.check_at(&k, 1.0, t0 + Duration::from_secs(20)).unwrap();
        // other keys are independent
        b.check_at(&rate_key("ns", b"y"), 1.0, t0).unwrap();
    }

    #[test]
    fn full_buckets_are_pruned() {
        let b = TokenBuckets::per("t", 2.0, Duration::from_millis(10));
        b.check(&rate_key("ns", b"x"), 1.0).unwrap();
        assert_eq!(b.len(), 1);
        std::thread::sleep(Duration::from_millis(30));
        b.prune();
        assert!(b.is_empty());
    }

    #[test]
    fn backoff_doubles_and_is_capped_and_never_permanent() {
        let b = BackoffBuckets::new("t", 2.0, Duration::from_mins(15), Duration::from_hours(1));
        let k = rate_key("ns", b"mail");
        let t0 = Instant::now();
        b.check_at(&k, t0).unwrap();
        b.check_at(&k, t0).unwrap();
        assert_eq!(b.check_at(&k, t0), Err(RetryAfter(60)));
        // while blocked: remaining time, not extended
        assert_eq!(b.check_at(&k, t0 + Duration::from_secs(30)), Err(RetryAfter(30)));
        // after the block, still no token (1 per 450 s) → next strike doubles
        assert_eq!(b.check_at(&k, t0 + Duration::from_secs(61)), Err(RetryAfter(120)));
        let mut t = t0 + Duration::from_secs(61);
        let mut last = 0;
        for _ in 0..10 {
            t += Duration::from_secs(last + 1);
            match b.check_at(&k, t) {
                Err(RetryAfter(s)) => last = s,
                Ok(()) => last = 0,
            }
            assert!(last <= 3600);
        }
        // after a full refill the key is usable again
        assert!(b.check_at(&k, t + Duration::from_mins(75)).is_ok());
    }

    #[test]
    fn client_ip_uses_forwarded_for_only_behind_trusted_proxies() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.7, 10.0.0.2".parse().unwrap());
        let trusted = vec![IpRange::parse("10.0.0.0/8").unwrap()];
        let proxy: IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(client_ip(proxy, &headers, &trusted), "203.0.113.7".parse::<IpAddr>().unwrap());
        let direct: IpAddr = "198.51.100.1".parse().unwrap();
        assert_eq!(client_ip(direct, &headers, &trusted), direct, "untrusted peer: header ignored");
        assert_eq!(client_ip(proxy, &headers, &[]), proxy, "no trusted proxies configured");
    }

    #[test]
    fn ipv6_is_keyed_by_slash_64() {
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(ip_material(a), ip_material(b));
        assert_ne!(ip_material(a), ip_material(c));
    }

    #[test]
    fn source_material_aggregates_ipv6_by_the_configured_prefix() {
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        let c: IpAddr = "2001:db8:2::1".parse().unwrap();
        assert_ne!(source_material(a, 64), source_material(b, 64));
        assert_eq!(source_material(a, 48), source_material(b, 48));
        assert_ne!(source_material(a, 48), source_material(c, 48));
        assert_ne!(source_material(a, 48), source_material(a, 56), "aggregations never collide");
        let v4: IpAddr = "198.51.100.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        assert_eq!(source_material(v4, 48), source_material(mapped, 64), "IPv4 by address");
    }

    #[test]
    fn familiar_sources_expire() {
        let f = FamiliarSources::new(Duration::from_millis(20));
        let k = rate_key("ns", b"a");
        assert!(!f.contains(&k));
        f.note(k);
        assert!(f.contains(&k));
        std::thread::sleep(Duration::from_millis(30));
        assert!(!f.contains(&k));
    }
}
