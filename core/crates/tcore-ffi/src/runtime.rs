// SPDX-License-Identifier: Apache-2.0
//! The core's single async runtime and the bridge onto it.
//!
//! # Rule
//!
//! Every exported `async fn` wraps its body in [`spawn`]. UniFFI itself has no
//! executor: the foreign side (Swift's cooperative thread pool) polls the
//! future it gets back. Running core work inside that poll would block Swift
//! threads and would panic on the first Tokio timer or socket, because no
//! Tokio context is entered there. [`spawn`] moves the work onto the core's
//! runtime, so the future Swift polls is only a [`JoinHandle`], which is
//! runtime-agnostic and cheap to poll.
//!
//! UniFFI's `async_runtime = "tokio"` attribute is deliberately not used: it
//! still polls the work on the foreign thread (it only enters a Tokio context
//! around each poll) and its future in UniFFI is undecided
//! (mozilla/uniffi-rs#1726).
//!
//! The runtime is created on first use and lives for the rest of the process. Its worker count
//! can be set once before that ([`configure`]; app extensions use 1).
//! It is never dropped, so an object released on a worker thread can never
//! trigger Tokio's "cannot drop a runtime in an async context" panic.

use std::future::Future;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::runtime::{Builder, Runtime};
use tokio::task::JoinHandle;

/// Upper bound on worker threads. The core is I/O-bound (SFTP, HTTPS) and
/// iOS extensions have tight memory limits, so it never needs one per core.
const MAX_WORKER_THREADS: usize = 4;

/// Name of every worker thread, visible in Instruments and crash logs.
pub(crate) const WORKER_THREAD_NAME: &str = "tcore-worker";

static RUNTIME: OnceLock<Runtime> = OnceLock::new();

/// Worker threads asked for with [`configure`] (0: the default).
static REQUESTED: AtomicUsize = AtomicUsize::new(0);
/// Worker threads of the running runtime (0: not started).
static STARTED: AtomicUsize = AtomicUsize::new(0);

/// Sets the runtime's worker threads (clamped to 1…4) before its first use.
///
/// # Errors
///
/// The worker count of the runtime when it has already started with another count.
pub(crate) fn configure(max_workers: usize) -> Result<(), usize> {
    let wanted = max_workers.clamp(1, MAX_WORKER_THREADS);
    if RUNTIME.get().is_none() {
        REQUESTED.store(wanted, Ordering::SeqCst);
    }
    // The runtime may have started meanwhile: what counts is what it started with.
    match started_workers() {
        Some(n) if n != wanted => Err(n),
        _ => Ok(()),
    }
}

/// Worker threads of the running runtime, `None` before its first use.
pub(crate) fn started_workers() -> Option<usize> {
    RUNTIME.get().map(|_| STARTED.load(Ordering::SeqCst))
}

fn runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| {
        let workers = match REQUESTED.load(Ordering::SeqCst) {
            0 => std::thread::available_parallelism()
                .map_or(2, |n| n.get().clamp(2, MAX_WORKER_THREADS)),
            n => n,
        };
        STARTED.store(workers, Ordering::SeqCst);
        Builder::new_multi_thread()
            .worker_threads(workers)
            .thread_name(WORKER_THREAD_NAME)
            // Timers and I/O: SFTP, HTTPS and the WebSocket run on this runtime.
            .enable_all()
            .build()
            .expect("cannot start the tcore runtime")
    })
}

/// Runs `future` on the core runtime and waits for its output.
///
/// The returned future may be polled by any executor (UniFFI's foreign one,
/// a test executor, or Tokio itself). If it is dropped before completion the
/// spawned task is aborted. A panic inside `future` is re-raised here, where
/// UniFFI turns it into an unexpected error for the caller.
pub(crate) async fn spawn<F>(future: F) -> F::Output
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let mut task = AbortOnDrop(runtime().spawn(future));
    match (&mut task.0).await {
        Ok(output) => output,
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        Err(error) => panic!("tcore task did not complete: {error}"),
    }
}

/// Starts `future` on the core runtime without waiting for it (clean-up from a `Drop`, which
/// may run on a foreign thread without a Tokio context).
pub(crate) fn spawn_detached<F>(future: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    drop(runtime().spawn(future));
}

/// Aborts the wrapped task when dropped, so that dropping the future returned
/// by [`spawn`] also stops the work.
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    //! A minimal executor that is *not* Tokio, standing in for Swift's.

    use std::future::Future;
    use std::pin::pin;
    use std::sync::Arc;
    use std::task::{Context, Poll, Wake, Waker};
    use std::thread::{self, Thread};

    struct ThreadWaker(Thread);

    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }

    /// Polls `future` to completion on the current thread, outside any Tokio
    /// context — the way a foreign executor drives a UniFFI future.
    pub(crate) fn block_on_foreign<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
        let mut cx = Context::from_waker(&waker);
        loop {
            match future.as_mut().poll(&mut cx) {
                Poll::Ready(output) => return output,
                Poll::Pending => thread::park(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::block_on_foreign;
    use super::*;

    #[test]
    fn work_runs_on_a_core_worker_even_when_polled_elsewhere() {
        let name = block_on_foreign(spawn(async {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            std::thread::current().name().map(str::to_owned)
        }));
        assert_eq!(name.as_deref(), Some(WORKER_THREAD_NAME));
    }

    #[test]
    fn the_worker_count_is_fixed_once_the_runtime_runs() {
        block_on_foreign(spawn(async {}));
        let n = started_workers().unwrap();
        assert!((1..=MAX_WORKER_THREADS).contains(&n));
        assert_eq!(configure(n), Ok(()), "asking for what it runs with is fine");
        let other = if n == 1 { 2 } else { 1 };
        assert_eq!(configure(other), Err(n));
    }

    #[test]
    fn panics_are_re_raised_to_the_caller() {
        let result = std::panic::catch_unwind(|| {
            block_on_foreign(spawn(async { panic!("boom") }));
        });
        assert!(result.is_err());
    }
}
