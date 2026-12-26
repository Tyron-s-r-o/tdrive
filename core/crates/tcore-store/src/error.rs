// SPDX-License-Identifier: Apache-2.0
//! Errors of the storage layer and their retry classes.

use std::fmt;

/// Errors of a [`BlobStore`](crate::BlobStore) and the transfer engines on top.
///
/// Every variant maps to an [`ErrorClass`]; callers decide on retries by class,
/// never by message text.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreError {
    /// The blob or directory does not exist.
    NotFound,
    /// The target already exists (exclusive create, rename without replace).
    AlreadyExists,
    /// The account may not perform the operation on this path.
    PermissionDenied,
    /// The storage is full or the account's quota is used up.
    QuotaExceeded,
    /// The connection broke or could not be established. Retryable.
    ConnectionLost(String),
    /// A request or connection attempt took too long. Retryable.
    Timeout,
    /// The server rejected the credentials. Not retryable without new credentials.
    AuthFailed,
    /// The server presented a host key other than the pinned one. Never retried.
    HostKeyMismatch {
        /// Fingerprint that was pinned or first seen (`SHA256:…`).
        expected: String,
        /// Fingerprint the server presented.
        actual: String,
    },
    /// The server refused a connection or channel (connection or session limit),
    /// or the local pool has no capacity left. Retry later with less parallelism.
    Busy(String),
    /// Data on the storage does not match what was written or expected.
    IntegrityMismatch(String),
    /// The provider or server does not support the operation.
    Unsupported(&'static str),
    /// The caller passed an invalid argument (path, range, mode).
    InvalidArgument(String),
    /// The operation conflicts with the current state (writer already open,
    /// directory not empty, file where a directory is needed).
    Conflict(String),
    /// The operation was cancelled through its [`CancelToken`](crate::CancelToken).
    Cancelled,
    /// Any other provider failure.
    Backend(String),
    /// The local file an upload reads is gone (a staged copy removed or lost). Retrying the
    /// same upload cannot help; the file has to be supplied again.
    SourceMissing,
}

/// How the caller should react to a [`StoreError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorClass {
    /// Network trouble: retry with backoff, resuming where possible.
    Transient,
    /// Server or pool limit: retry later with less parallelism.
    Busy,
    /// Stored data is wrong: restart the transfer from scratch a bounded number of times.
    Integrity,
    /// Unknown provider failure: retry a few times, then give up.
    Other,
    /// Retrying cannot help (missing blob, permissions, quota, credentials, host key).
    Fatal,
    /// The caller cancelled; not an error to report.
    Cancelled,
}

impl StoreError {
    /// The retry class of this error.
    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::ConnectionLost(_) | Self::Timeout => ErrorClass::Transient,
            Self::Busy(_) | Self::Conflict(_) => ErrorClass::Busy,
            Self::IntegrityMismatch(_) => ErrorClass::Integrity,
            Self::Backend(_) => ErrorClass::Other,
            Self::Cancelled => ErrorClass::Cancelled,
            Self::NotFound
            | Self::AlreadyExists
            | Self::PermissionDenied
            | Self::QuotaExceeded
            | Self::AuthFailed
            | Self::HostKeyMismatch { .. }
            | Self::Unsupported(_)
            | Self::InvalidArgument(_)
            | Self::SourceMissing => ErrorClass::Fatal,
        }
    }

    /// Whether a retry of the same operation can succeed.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self.class(),
            ErrorClass::Transient | ErrorClass::Busy | ErrorClass::Integrity | ErrorClass::Other
        )
    }

    /// Short stable identifier for logs, persistence and the FFI (`"not_found"`, …).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::AlreadyExists => "already_exists",
            Self::PermissionDenied => "permission_denied",
            Self::QuotaExceeded => "quota_exceeded",
            Self::ConnectionLost(_) => "connection_lost",
            Self::Timeout => "timeout",
            Self::AuthFailed => "auth_failed",
            Self::HostKeyMismatch { .. } => "host_key_mismatch",
            Self::Busy(_) => "busy",
            Self::IntegrityMismatch(_) => "integrity_mismatch",
            Self::Unsupported(_) => "unsupported",
            Self::InvalidArgument(_) => "invalid_argument",
            Self::Conflict(_) => "conflict",
            Self::Cancelled => "cancelled",
            Self::Backend(_) => "backend",
            Self::SourceMissing => "source_missing",
        }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("blob not found"),
            Self::AlreadyExists => f.write_str("blob already exists"),
            Self::PermissionDenied => f.write_str("permission denied"),
            Self::QuotaExceeded => f.write_str("storage full or quota exceeded"),
            Self::ConnectionLost(why) => write!(f, "connection lost: {why}"),
            Self::Timeout => f.write_str("storage request timed out"),
            Self::AuthFailed => f.write_str("authentication failed"),
            Self::HostKeyMismatch { expected, actual } => {
                write!(f, "host key mismatch: expected {expected}, server presented {actual}")
            }
            Self::Busy(why) => write!(f, "storage busy: {why}"),
            Self::IntegrityMismatch(why) => write!(f, "integrity check failed: {why}"),
            Self::Unsupported(what) => write!(f, "not supported by this store: {what}"),
            Self::InvalidArgument(why) => write!(f, "invalid argument: {why}"),
            Self::Conflict(why) => write!(f, "conflict: {why}"),
            Self::Cancelled => f.write_str("cancelled"),
            Self::Backend(why) => write!(f, "storage backend error: {why}"),
            Self::SourceMissing => f.write_str("upload source missing: choose the file again"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Shorthand for results of this crate.
pub type StoreResult<T> = Result<T, StoreError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_drive_retries() {
        assert_eq!(StoreError::ConnectionLost("x".into()).class(), ErrorClass::Transient);
        assert_eq!(StoreError::Timeout.class(), ErrorClass::Transient);
        assert_eq!(StoreError::Busy("x".into()).class(), ErrorClass::Busy);
        assert_eq!(StoreError::IntegrityMismatch("x".into()).class(), ErrorClass::Integrity);
        assert_eq!(StoreError::Backend("x".into()).class(), ErrorClass::Other);
        assert_eq!(StoreError::Cancelled.class(), ErrorClass::Cancelled);
        for fatal in [
            StoreError::NotFound,
            StoreError::PermissionDenied,
            StoreError::QuotaExceeded,
            StoreError::AuthFailed,
            StoreError::HostKeyMismatch { expected: "a".into(), actual: "b".into() },
            StoreError::Unsupported("x"),
            StoreError::InvalidArgument("x".into()),
            StoreError::SourceMissing,
        ] {
            assert_eq!(fatal.class(), ErrorClass::Fatal, "{fatal}");
            assert!(!fatal.is_retryable());
        }
        assert!(StoreError::Busy("x".into()).is_retryable());
        assert!(!StoreError::Cancelled.is_retryable());
        assert_eq!(StoreError::QuotaExceeded.code(), "quota_exceeded");
        assert_eq!(StoreError::SourceMissing.code(), "source_missing");
    }
}
