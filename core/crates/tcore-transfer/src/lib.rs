// SPDX-License-Identifier: Apache-2.0
//! Transfer engines and the transfer manager of tDrive / tPhotos.
//!
//! # Responsibility
//!
//! Moves opaque ciphertext reliably through a [`tcore_store::BlobStore`]:
//!
//! - [`upload()`]: one in-order writer per blob, pipelined writes, crash-safe
//!   resume (stat → truncate to the caller's block boundary → continue), write
//!   to `<final>.part`, verify (remote SHA-256, else sampled read-back), then
//!   rename into place. Bounded memory regardless of size.
//! - [`download()`]: ranged, pipelined reads, optional parallel ranges, resume
//!   from an offset, a per-block verification hook for the crypto layer,
//!   in-order delivery to a [`DownloadSink`], bounded memory.
//! - [`put_small_batch`]: many small objects pipelined, with throughput numbers.
//! - [`TransferManager`]: a persistent-queue-ready job scheduler — job model
//!   and state machine ([`JobState`]), pause / resume / cancel, retry by error
//!   class ([`RetryPolicy`]), progress with smoothed rate and ETA
//!   ([`TransferListener`]), slots tied to the pool lanes, interactive before bulk.
//!   Persistence goes through the [`QueueStore`] trait (in memory here, SQLite later).
//!
//! This crate never looks inside the bytes: encryption, block framing and
//! authenticity are the business of `tcore-crypto` / `tcore-format`, which plug
//! in as [`UploadSource`], [`DownloadSink`] and [`BlockVerifier`].
//!
//! Cancellation follows the FFI convention: long calls take a
//! [`CancelToken`](tcore_store::CancelToken) as their last argument and fail
//! with [`StoreError::Cancelled`](tcore_store::StoreError::Cancelled).

#![forbid(unsafe_code)]

mod download;
mod io;
mod job;
mod manager;
mod observe;
mod progress;
mod queue;
mod retry;
mod small;
mod upload;

pub use download::{DownloadOutcome, DownloadRequest, MAX_PARALLEL, download};
pub use io::{
    BlockVerifier, BytesSource, DownloadSink, FileSink, FileSource, MemorySink, UploadSource,
};
pub use job::{
    Direction, DownloadSpec, FailReason, JobId, JobOutcome, JobRecord, JobSpec, JobState, LocalRef,
    Priority, UploadSpec, now_unix_ms,
};
pub use manager::{FileResolver, JobResolver, ManagerConfig, ManagerStats, TransferManager};
pub use observe::{EngineObserver, NoObserver, Phase};
pub use progress::{JobProgress, RateEstimator, Throttle, TransferListener};
pub use queue::{MemoryQueueStore, QueueStore};
pub use retry::{Decision, RetryPolicy};
pub use small::{BatchStats, put_small_batch};
pub use upload::{UploadOutcome, UploadRequest, VerifiedBy, VerifyPolicy, upload};

/// Connections one device may hold open to a storage account by default
/// (1 interactive + 2 bulk; the account's documented limit is 10).
pub const MAX_CONNECTIONS_PER_DEVICE: usize = 3;
