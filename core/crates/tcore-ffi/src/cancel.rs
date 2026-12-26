// SPDX-License-Identifier: Apache-2.0
//! Cancellation of in-flight async calls.
//!
//! UniFFI does not forward cancellation of the foreign task into the Rust
//! future (the Swift bindings keep polling until the future completes), so
//! cancellation travels on its own channel: every cancellable export takes a
//! [`CancelToken`] as its last argument and stops with its error type's
//! `Cancelled` variant once the token fires. The Swift facade creates one
//! token per call and cancels it from `withTaskCancellationHandler`.

use std::future::Future;

use tokio::sync::watch;

/// Cancels the async core call it was passed to.
///
/// One token per call. Cancelling is idempotent and can happen before, during
/// or after the call; a call that receives an already cancelled token stops
/// immediately.
#[derive(Debug, uniffi::Object)]
pub struct CancelToken {
    cancelled: watch::Sender<bool>,
}

#[uniffi::export]
impl CancelToken {
    /// Creates a token that has not been cancelled.
    #[uniffi::constructor]
    #[must_use]
    pub fn new() -> Self {
        Self { cancelled: watch::Sender::new(false) }
    }

    /// Requests cancellation. Safe to call from any thread, any number of times.
    pub fn cancel(&self) {
        self.cancelled.send_replace(true);
    }

    /// Whether [`cancel`](Self::cancel) has been called.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.cancelled.borrow()
    }
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelToken {
    /// Completes once the token is cancelled.
    pub(crate) async fn cancelled(&self) {
        let mut receiver = self.cancelled.subscribe();
        // `wait_for` only fails when the sender is dropped, and the sender is
        // `self`, which outlives this borrow.
        let _ = receiver.wait_for(|cancelled| *cancelled).await;
    }

    /// Runs `future` unless the token fires first; `None` means cancelled.
    pub(crate) async fn run<F: Future>(&self, future: F) -> Option<F::Output> {
        tokio::select! {
            biased;
            () = self.cancelled() => None,
            output = future => Some(output),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::runtime::spawn;
    use crate::runtime::test_support::block_on_foreign;

    #[test]
    fn a_cancelled_token_stops_a_pending_future() {
        let token = Arc::new(CancelToken::new());
        let in_task = Arc::clone(&token);
        let canceller = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            token.cancel();
        });
        let outcome = block_on_foreign(spawn(async move {
            in_task.run(tokio::time::sleep(Duration::from_secs(30))).await
        }));
        canceller.join().unwrap();
        assert_eq!(outcome, None);
    }

    #[test]
    fn an_already_cancelled_token_wins_over_a_ready_future() {
        let token = Arc::new(CancelToken::new());
        token.cancel();
        assert!(token.is_cancelled());
        let outcome = block_on_foreign(spawn(async move { token.run(async { 42 }).await }));
        assert_eq!(outcome, None);
    }

    #[test]
    fn an_untouched_token_lets_the_future_finish() {
        let token = Arc::new(CancelToken::new());
        let outcome = block_on_foreign(spawn(async move { token.run(async { 42 }).await }));
        assert_eq!(outcome, Some(42));
    }
}
