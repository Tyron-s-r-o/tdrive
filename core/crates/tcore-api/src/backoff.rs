// SPDX-License-Identifier: Apache-2.0
//! Exponential backoff with full jitter ("exponential back-off with full
//! jitter, from 1 s to 60 s").

use std::time::Duration;

use tcore_crypto::{OsRandom, SecureRandom};

/// Exponential backoff: the ceiling is `base · 2^attempt`, capped at `max`; the delay is uniform
/// in `[0, ceiling]` ("full jitter") but never below `floor`, so many clients that failed
/// together do not retry together and none retries in a hot loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    /// Ceiling of the first retry (attempt 0).
    pub base: Duration,
    /// Upper bound of every ceiling.
    pub max: Duration,
    /// Lower bound of every delay.
    pub floor: Duration,
}

impl Backoff {
    /// Backoff with the given bounds.
    #[must_use]
    pub const fn new(base: Duration, max: Duration, floor: Duration) -> Self {
        Self { base, max, floor }
    }

    /// The WebSocket reconnect policy of the live-update protocol: 1 s doubling to 60 s.
    #[must_use]
    pub const fn reconnect() -> Self {
        Self::new(Duration::from_secs(1), Duration::from_secs(60), Duration::from_millis(250))
    }

    /// The un-jittered ceiling before retry number `attempt` (0-based).
    #[must_use]
    pub fn ceiling(&self, attempt: u32) -> Duration {
        let factor = 1u32.checked_shl(attempt.min(30)).unwrap_or(u32::MAX);
        self.base.checked_mul(factor).unwrap_or(self.max).min(self.max)
    }

    /// The jittered delay before retry number `attempt` (0-based).
    #[must_use]
    pub fn delay(&self, attempt: u32) -> Duration {
        self.ceiling(attempt).mul_f64(jitter_fraction()).max(self.floor)
    }
}

impl Default for Backoff {
    /// 250 ms doubling up to 4 s, at least 50 ms: retries of a single HTTP request.
    fn default() -> Self {
        Self::new(Duration::from_millis(250), Duration::from_secs(4), Duration::from_millis(50))
    }
}

/// A uniformly random fraction in `[0, 1]` (53 bits from the OS CSPRNG; 0.5 if it fails — jitter
/// is not a security property).
#[must_use]
pub(crate) fn jitter_fraction() -> f64 {
    let mut bytes = [0u8; 8];
    if OsRandom.fill(&mut bytes).is_err() {
        return 0.5;
    }
    #[allow(clippy::cast_precision_loss, reason = "53 bits are exactly representable")]
    let f = (u64::from_le_bytes(bytes) >> 11) as f64 / ((1u64 << 53) - 1) as f64;
    f
}

/// A uniformly random duration in `[0, max]`.
#[must_use]
pub(crate) fn uniform(max: Duration) -> Duration {
    max.mul_f64(jitter_fraction())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grows_exponentially_and_caps() {
        let b = Backoff::new(Duration::from_millis(100), Duration::from_secs(2), Duration::ZERO);
        assert_eq!(b.ceiling(0), Duration::from_millis(100));
        assert_eq!(b.ceiling(3), Duration::from_millis(800));
        assert_eq!(b.ceiling(10), Duration::from_secs(2));
        assert_eq!(b.ceiling(u32::MAX), Duration::from_secs(2));
        for attempt in 0..12 {
            assert!(b.delay(attempt) <= b.ceiling(attempt));
        }
    }

    #[test]
    fn floor_and_spread() {
        let b = Backoff::reconnect();
        let delays: Vec<_> = (0..64).map(|_| b.delay(6)).collect();
        assert!(delays.iter().all(|d| *d >= b.floor && *d <= Duration::from_secs(60)));
        let distinct: std::collections::BTreeSet<_> = delays.iter().collect();
        assert!(distinct.len() > 32, "jitter spreads delays");
        assert!(uniform(Duration::from_secs(10)) <= Duration::from_secs(10));
    }
}
