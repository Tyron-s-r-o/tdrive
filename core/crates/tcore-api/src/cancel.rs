// SPDX-License-Identifier: Apache-2.0
//! Cancellation of long-running server calls.
//!
//! Same contract as `tcore_ffi::CancelToken` and `tcore_store::CancelToken`:
//! cancelling is idempotent, may happen before, during or
//! after the call, and a call that receives an already cancelled token stops at once with
//! [`ApiError::Cancelled`]. The FFI token can hold one of these and forward `cancel()`.
//!
//! Dropping a request future aborts the HTTP exchange (the connection is closed), so a cancelled
//! call never leaves work running in the background. A cancelled call may still have reached the
//! server; callers that need to know retry with the same idempotency key (op submits) or re-read.

use std::future::Future;
use std::sync::Arc;

use tokio::sync::watch;

use crate::ApiError;

/// Cheaply clonable cancellation flag; all clones share one state.
#[derive(Debug, Clone)]
pub struct CancelToken {
    state: Arc<watch::Sender<bool>>,
}

impl CancelToken {
    /// A token that has not been cancelled.
    #[must_use]
    pub fn new() -> Self {
        Self { state: Arc::new(watch::Sender::new(false)) }
    }

    /// Requests cancellation. Safe from any thread, any number of times.
    pub fn cancel(&self) {
        self.state.send_replace(true);
    }

    /// Whether [`cancel`](Self::cancel) has been called.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.state.borrow()
    }

    /// `Err(ApiError::Cancelled)` once cancelled, for use with `?`.
    ///
    /// # Errors
    ///
    /// [`ApiError::Cancelled`] if the token fired.
    pub fn check(&self) -> Result<(), ApiError> {
        if self.is_cancelled() { Err(ApiError::Cancelled) } else { Ok(()) }
    }

    /// Completes once the token is cancelled.
    pub async fn cancelled(&self) {
        let mut rx = self.state.subscribe();
        // Fails only when the sender is dropped; `self` keeps it alive.
        let _ = rx.wait_for(|c| *c).await;
    }

    /// Runs `future` unless the token fires first; `None` means cancelled. An already cancelled
    /// token wins over a ready future.
    pub async fn run<F: Future>(&self, future: F) -> Option<F::Output> {
        tokio::select! {
            biased;
            () = self.cancelled() => None,
            out = future => Some(out),
        }
    }

    /// Like [`run`](Self::run) for fallible futures.
    ///
    /// # Errors
    ///
    /// [`ApiError::Cancelled`] if the token fires first, otherwise the future's error.
    pub async fn guard<T, F>(&self, future: F) -> Result<T, ApiError>
    where
        F: Future<Output = Result<T, ApiError>>,
    {
        self.run(future).await.unwrap_or(Err(ApiError::Cancelled))
    }
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn cancel_stops_a_pending_future() {
        let token = CancelToken::new();
        let t2 = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            t2.cancel();
        });
        assert_eq!(token.run(tokio::time::sleep(Duration::from_secs(30))).await, None);
        assert!(token.is_cancelled());
        assert_eq!(token.check(), Err(ApiError::Cancelled));
    }

    #[tokio::test]
    async fn cancelled_token_wins_over_ready_future() {
        let token = CancelToken::new();
        token.cancel();
        token.cancel();
        assert_eq!(token.run(async { 1 }).await, None);
        assert_eq!(token.guard(async { Ok(1) }).await, Err(ApiError::Cancelled));
    }

    #[tokio::test]
    async fn untouched_token_lets_work_finish() {
        let token = CancelToken::default();
        assert_eq!(token.run(async { 7 }).await, Some(7));
        assert_eq!(token.check(), Ok(()));
    }
}
