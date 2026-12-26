// SPDX-License-Identifier: Apache-2.0
//! Progress reporting: listener trait, smoothed rate and ETA, throttling.

use std::time::{Duration, Instant};

use crate::job::{JobId, JobState};

/// One progress report of a job.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct JobProgress {
    /// The job.
    pub id: JobId,
    /// Bytes transferred (including a resumed prefix).
    pub bytes_done: u64,
    /// Bytes to transfer.
    pub bytes_total: u64,
    /// Smoothed transfer rate in bytes per second (0 until measurable).
    pub bytes_per_sec: f64,
    /// Smoothed time to completion, once a rate is known.
    pub eta: Option<Duration>,
}

/// Receives job events from the [`TransferManager`](crate::TransferManager).
///
/// Called on a core worker thread, in order per job, never while the manager
/// holds a lock: implementations return quickly,
/// do not block and do not call back into the manager synchronously.
pub trait TransferListener: Send + Sync {
    /// The job changed state.
    fn on_state(&self, id: JobId, state: &JobState);

    /// Throttled progress: at most every 100 ms or 1 % per job (configurable),
    /// plus the final 100 %.
    fn on_progress(&self, progress: &JobProgress);
}

/// Exponentially weighted rate and ETA with a time constant (default 3 s):
/// `alpha = 1 − e^(−Δt/τ)`, so irregular sample times are handled correctly.
/// The ETA is smoothed too, after counting down the elapsed time, so it does
/// not jump with every burst.
#[derive(Debug, Clone)]
pub struct RateEstimator {
    tau: f64,
    last: Option<(Instant, u64)>,
    rate: Option<f64>,
    eta: Option<f64>,
}

impl RateEstimator {
    /// An estimator with time constant `tau`.
    #[must_use]
    pub fn new(tau: Duration) -> Self {
        Self { tau: tau.as_secs_f64().max(0.001), last: None, rate: None, eta: None }
    }

    /// Feeds a sample and returns `(bytes per second, ETA)`.
    pub fn update(&mut self, now: Instant, done: u64, total: u64) -> (f64, Option<Duration>) {
        let Some((t0, b0)) = self.last else {
            self.last = Some((now, done));
            return self.current(done, total);
        };
        if done < b0 {
            // A restart from scratch: measure afresh.
            *self = Self::new(Duration::from_secs_f64(self.tau));
            self.last = Some((now, done));
            return (0.0, None);
        }
        let dt = now.saturating_duration_since(t0).as_secs_f64();
        if dt < 0.05 {
            return self.current(done, total);
        }
        #[allow(clippy::cast_precision_loss, reason = "a rate")]
        let inst = (done - b0) as f64 / dt;
        let alpha = 1.0 - (-dt / self.tau).exp();
        let rate = self.rate.map_or(inst, |r| r + alpha * (inst - r));
        self.rate = Some(rate);
        self.last = Some((now, done));
        if rate > 1.0 {
            #[allow(clippy::cast_precision_loss, reason = "an estimate")]
            let raw = total.saturating_sub(done) as f64 / rate;
            self.eta = Some(self.eta.map_or(raw, |e| {
                let counted_down = (e - dt).max(0.0);
                counted_down + alpha * (raw - counted_down)
            }));
        }
        self.current(done, total)
    }

    fn current(&self, done: u64, total: u64) -> (f64, Option<Duration>) {
        let eta = if done >= total {
            Some(Duration::ZERO)
        } else {
            self.eta.map(|e| Duration::from_secs_f64(e.max(0.0)))
        };
        (self.rate.unwrap_or(0.0), eta)
    }
}

/// Decides when a progress report is worth sending.
#[derive(Debug, Clone)]
pub struct Throttle {
    interval: Duration,
    fraction: f64,
    last: Option<(Instant, u64)>,
}

impl Throttle {
    /// Reports at most every `interval`, or when progress moved by `fraction` of the total.
    #[must_use]
    pub const fn new(interval: Duration, fraction: f64) -> Self {
        Self { interval, fraction, last: None }
    }

    /// Whether to report `done` of `total` now (always the first and the final one).
    pub fn should_emit(&mut self, now: Instant, done: u64, total: u64) -> bool {
        let emit = match self.last {
            None => true,
            Some((t, b)) => {
                #[allow(clippy::cast_precision_loss, reason = "a fraction")]
                let moved = done.abs_diff(b) as f64 / total.max(1) as f64;
                done >= total
                    || now.saturating_duration_since(t) >= self.interval
                    || moved >= self.fraction
            }
        };
        if emit {
            self.last = Some((now, done));
        }
        emit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_converges_and_eta_counts_down() {
        let mut r = RateEstimator::new(Duration::from_secs(1));
        let t0 = Instant::now();
        let total = 100_000_000;
        let mut last_eta = f64::MAX;
        for i in 0..=40u64 {
            // 1 MB per 100 ms = 10 MB/s.
            let (rate, eta) = r.update(t0 + Duration::from_millis(100 * i), i * 1_000_000, total);
            if i >= 30 {
                assert!((rate - 10e6).abs() < 0.5e6, "rate {rate}");
                let eta = eta.unwrap().as_secs_f64();
                assert!(eta < last_eta, "ETA must count down");
                last_eta = eta;
            }
        }
        assert!((last_eta - 6.0).abs() < 1.0, "eta {last_eta}");
        let (_, eta) = r.update(t0 + Duration::from_secs(9), total, total);
        assert_eq!(eta, Some(Duration::ZERO));
    }

    #[test]
    fn a_restart_resets_the_rate() {
        let mut r = RateEstimator::new(Duration::from_secs(1));
        let t0 = Instant::now();
        r.update(t0, 0, 100);
        r.update(t0 + Duration::from_secs(1), 50, 100);
        assert_eq!(r.update(t0 + Duration::from_secs(2), 10, 100), (0.0, None));
    }

    #[test]
    fn throttle_by_time_and_fraction() {
        let mut t = Throttle::new(Duration::from_millis(100), 0.01);
        let t0 = Instant::now();
        assert!(t.should_emit(t0, 0, 10_000));
        assert!(!t.should_emit(t0 + Duration::from_millis(10), 50, 10_000));
        assert!(t.should_emit(t0 + Duration::from_millis(20), 150, 10_000), "1 % moved");
        assert!(!t.should_emit(t0 + Duration::from_millis(30), 160, 10_000));
        assert!(t.should_emit(t0 + Duration::from_millis(200), 170, 10_000), "100 ms passed");
        assert!(t.should_emit(t0 + Duration::from_millis(201), 10_000, 10_000), "final");
    }
}
