// SPDX-License-Identifier: Apache-2.0
//! The job model: plain data, so a queue store can persist it as is.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tcore_store::{BlobPath, ByteRange, Sha256Digest, StoreError};

use crate::upload::{VerifiedBy, VerifyPolicy};

/// Identifier of a job, stable across app restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct JobId(pub u64);

/// Scheduling class. Higher sorts later, so `max()` picks the most urgent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Priority {
    /// Background work: folder upload, photo backup, prefetch.
    Bulk,
    /// The user is waiting: opening a file, a thumbnail on screen.
    Interactive,
}

/// Direction of a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Device to storage.
    Upload,
    /// Storage to device.
    Download,
}

/// The local end of a job, resolved to a source or sink at run time by a
/// [`JobResolver`](crate::JobResolver).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LocalRef {
    /// A local file (upload: read it; download: write it, resuming from its length).
    File(PathBuf),
    /// Anything else the resolver understands (e.g. "encrypt file X with key
    /// id Y on the fly"); `kind` selects the resolver path, `data` is opaque.
    Opaque {
        /// Resolver-defined kind.
        kind: String,
        /// Resolver-defined payload.
        data: Vec<u8>,
    },
}

/// An upload job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadSpec {
    /// Where the bytes come from.
    pub source: LocalRef,
    /// Final blob path.
    pub dest: BlobPath,
    /// Resume boundary (ciphertext block stride).
    pub block_size: u64,
    /// Verification before the rename.
    pub verify: VerifyPolicy,
    /// Replace an existing blob atomically (metadata files).
    pub replace: bool,
    /// SHA-256 of the source, if known.
    pub expected_sha256: Option<Sha256Digest>,
}

impl UploadSpec {
    /// An upload of `source` to `dest` with defaults (1-byte resume, auto verify, no replace).
    #[must_use]
    pub fn new(source: LocalRef, dest: BlobPath) -> Self {
        Self {
            source,
            dest,
            block_size: 1,
            verify: VerifyPolicy::default(),
            replace: false,
            expected_sha256: None,
        }
    }
}

/// A download job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadSpec {
    /// The blob.
    pub source: BlobPath,
    /// Where the bytes go.
    pub dest: LocalRef,
    /// Part of the blob; `None` = all of it.
    pub range: Option<ByteRange>,
    /// Verification and delivery block (ciphertext block stride).
    pub block_size: u64,
    /// Parallel readers, 1–4.
    pub parallel: usize,
    /// Size the blob must have, if known.
    pub expected_size: Option<u64>,
}

impl DownloadSpec {
    /// A download of `source` to `dest` with defaults (1 MiB blocks, one reader).
    #[must_use]
    pub fn new(source: BlobPath, dest: LocalRef) -> Self {
        Self { source, dest, range: None, block_size: 1 << 20, parallel: 1, expected_size: None }
    }
}

/// What a job does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobSpec {
    /// Device to storage.
    Upload(UploadSpec),
    /// Storage to device.
    Download(DownloadSpec),
}

impl JobSpec {
    /// Direction of the job.
    #[must_use]
    pub const fn direction(&self) -> Direction {
        match self {
            Self::Upload(_) => Direction::Upload,
            Self::Download(_) => Direction::Download,
        }
    }
}

/// Why a job failed (or the last error of a retrying job).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailReason {
    /// Stable code ([`StoreError::code`]).
    pub code: String,
    /// Human-readable message.
    pub message: String,
}

impl From<&StoreError> for FailReason {
    fn from(e: &StoreError) -> Self {
        Self { code: e.code().to_owned(), message: e.to_string() }
    }
}

/// Lifecycle of a job.
///
/// ```text
/// Queued ─▶ Running ─▶ Verifying ─▶ Done
///   ▲  │       │  ▲        │
///   │  │       ▼  │        ▼
///   │  │    Retrying ◀── (retryable error)      Failed (fatal error or retries used up)
///   │  ▼       │
///   └─ Paused ◀┘ (pause)          any non-terminal ─▶ Cancelled
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobState {
    /// Waiting for a slot.
    Queued,
    /// Bytes are moving.
    Running,
    /// Paused by the user; resumable.
    Paused,
    /// Waiting to retry after a retryable error.
    Retrying {
        /// Failures so far in the current error class.
        attempt: u32,
        /// When the next attempt may start (Unix time, ms).
        next_attempt_unix_ms: u64,
    },
    /// Written; the remote copy is being verified.
    Verifying,
    /// Finished and verified.
    Done,
    /// Gave up.
    Failed(FailReason),
    /// Cancelled by the user; partial data was discarded.
    Cancelled,
}

impl JobState {
    /// Whether the job has reached a final state.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(self, Self::Done | Self::Cancelled)
    }

    /// Whether the job has stopped by itself: done, failed or cancelled
    /// (a failed job can still be resumed by the caller).
    #[must_use]
    pub const fn is_settled(&self) -> bool {
        matches!(self, Self::Done | Self::Failed(_) | Self::Cancelled)
    }

    /// Whether the job currently occupies a slot.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Running | Self::Verifying)
    }

    /// Whether the state machine allows going from `self` to `next`.
    #[must_use]
    pub const fn can_become(&self, next: &Self) -> bool {
        use JobState as S;
        match (self, next) {
            (S::Done | S::Cancelled, _) => false,
            (_, S::Cancelled) => true,
            (S::Queued, n) => matches!(n, S::Running | S::Paused),
            (S::Running, n) => matches!(
                n,
                S::Verifying | S::Done | S::Failed(_) | S::Retrying { .. } | S::Paused | S::Queued
            ),
            (S::Verifying, n) => matches!(
                n,
                S::Running | S::Done | S::Failed(_) | S::Retrying { .. } | S::Paused | S::Queued
            ),
            (S::Retrying { .. }, n) => matches!(n, S::Queued | S::Running | S::Paused),
            (S::Paused | S::Failed(_), n) => matches!(n, S::Queued),
        }
    }
}

/// Result of a finished job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobOutcome {
    /// Bytes of the blob or range.
    pub bytes: u64,
    /// SHA-256 of the transferred bytes, when known.
    pub sha256: Option<Sha256Digest>,
    /// How an upload was verified.
    pub verified: Option<VerifiedBy>,
    /// An upload found the blob already in place.
    pub already_present: bool,
}

/// Everything the queue persists about a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRecord {
    /// Identifier.
    pub id: JobId,
    /// What to do.
    pub spec: JobSpec,
    /// Scheduling class.
    pub priority: Priority,
    /// Where in its lifecycle the job is.
    pub state: JobState,
    /// Enqueue order (FIFO within a priority).
    pub seq: u64,
    /// When the job was created (Unix time, ms).
    pub created_unix_ms: u64,
    /// Last state change (Unix time, ms).
    pub updated_unix_ms: u64,
    /// Failed attempts in total.
    pub attempts: u32,
    /// Bytes transferred (informational; resume is decided from the storage / sink).
    pub bytes_done: u64,
    /// Bytes to transfer, once known.
    pub bytes_total: u64,
    /// Last error, kept after a retry succeeds for diagnostics.
    pub last_error: Option<FailReason>,
    /// Result, once done.
    pub outcome: Option<JobOutcome>,
}

/// Now as Unix milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// `now + d` as Unix milliseconds.
#[must_use]
pub fn unix_ms_after(d: Duration) -> u64 {
    now_unix_ms().saturating_add(u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interactive_outranks_bulk() {
        assert_eq!(Priority::Bulk.max(Priority::Interactive), Priority::Interactive);
    }

    #[test]
    fn state_machine() {
        let failed = JobState::Failed(FailReason { code: "x".into(), message: "y".into() });
        let retrying = JobState::Retrying { attempt: 1, next_attempt_unix_ms: 0 };
        assert!(JobState::Queued.can_become(&JobState::Running));
        assert!(JobState::Running.can_become(&JobState::Verifying));
        assert!(JobState::Verifying.can_become(&JobState::Done));
        assert!(JobState::Running.can_become(&retrying));
        assert!(retrying.can_become(&JobState::Queued));
        assert!(JobState::Running.can_become(&JobState::Paused));
        assert!(JobState::Paused.can_become(&JobState::Queued));
        assert!(failed.can_become(&JobState::Queued));
        assert!(JobState::Queued.can_become(&JobState::Cancelled));
        assert!(!JobState::Done.can_become(&JobState::Queued));
        assert!(!JobState::Cancelled.can_become(&JobState::Cancelled));
        assert!(!JobState::Queued.can_become(&JobState::Done));
        assert!(!JobState::Paused.can_become(&JobState::Running));
        assert!(JobState::Done.is_terminal() && !failed.is_terminal() && failed.is_settled());
        assert!(JobState::Verifying.is_active());
    }
}
