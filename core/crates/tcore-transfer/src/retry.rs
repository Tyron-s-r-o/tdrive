// SPDX-License-Identifier: Apache-2.0
//! Retry policy by error class.

use std::time::Duration;

use tcore_store::{Backoff, ErrorClass};

/// How often and how soon a failed job is retried, by [`ErrorClass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Delay before retry `n` of a class (jittered, capped).
    pub backoff: Backoff,
    /// Network failures. Unlimited by default: being offline for hours is
    /// normal on a phone; call `retry_now` on a connectivity change.
    pub transient: u32,
    /// Refusals by the server (connection or session limit).
    pub busy: u32,
    /// Wrong data on the storage; each retry restarts from scratch.
    pub integrity: u32,
    /// Unknown provider failures.
    pub other: u32,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            backoff: Backoff::new(Duration::from_secs(1), Duration::from_secs(300)),
            transient: u32::MAX,
            busy: 30,
            integrity: 2,
            other: 3,
        }
    }
}

/// What to do after a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Retry after this delay.
    RetryAfter(Duration),
    /// Give up.
    Fail,
}

impl RetryPolicy {
    /// Decides after the `failures`-th failure (1-based) of `class` for one job.
    #[must_use]
    pub fn decide(&self, class: ErrorClass, failures: u32) -> Decision {
        let limit = match class {
            ErrorClass::Transient => self.transient,
            ErrorClass::Busy => self.busy,
            ErrorClass::Integrity => self.integrity,
            ErrorClass::Other => self.other,
            ErrorClass::Fatal | ErrorClass::Cancelled => 0,
        };
        if failures == 0 || failures > limit {
            return Decision::Fail;
        }
        // Integrity retries restart a whole transfer; no need to wait long.
        let attempt = if class == ErrorClass::Integrity { 0 } else { failures - 1 };
        Decision::RetryAfter(self.backoff.delay(attempt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisions_by_class() {
        let p = RetryPolicy::default();
        assert!(matches!(p.decide(ErrorClass::Transient, 1_000), Decision::RetryAfter(_)));
        assert!(matches!(p.decide(ErrorClass::Busy, 30), Decision::RetryAfter(_)));
        assert_eq!(p.decide(ErrorClass::Busy, 31), Decision::Fail);
        assert!(matches!(p.decide(ErrorClass::Integrity, 2), Decision::RetryAfter(_)));
        assert_eq!(p.decide(ErrorClass::Integrity, 3), Decision::Fail);
        assert_eq!(p.decide(ErrorClass::Other, 4), Decision::Fail);
        assert_eq!(p.decide(ErrorClass::Fatal, 1), Decision::Fail);
        assert_eq!(p.decide(ErrorClass::Cancelled, 1), Decision::Fail);
        let Decision::RetryAfter(d) = p.decide(ErrorClass::Transient, 20) else { panic!() };
        assert!(d <= Duration::from_secs(300) && d >= Duration::from_secs(150));
    }
}
