// SPDX-License-Identifier: Apache-2.0
//! Error types.

use std::fmt;

/// Error raised by an [`Archive`](crate::source::Archive) implementation.
///
/// Archive errors are never fatal for a scan: they are turned into
/// "needs attention" entries (unreadable entry / incomplete archive).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveError(pub String);

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ArchiveError {}

impl From<std::io::Error> for ArchiveError {
    fn from(e: std::io::Error) -> Self {
        ArchiveError(e.to_string())
    }
}

/// Fatal errors of a scan.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Filesystem error outside of an individual archive (for example the
    /// state file could not be read).
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// The caller asked for something impossible (duplicate source ids, ...).
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// A state or plan file could not be parsed or has an unknown version.
    #[error("state error: {0}")]
    State(String),
    /// The caller's hook asked to stop. Hashes computed so far were already
    /// handed to `ScanHooks::checkpoint`.
    #[error("scan interrupted")]
    Interrupted,
}

/// Result alias.
pub type Result<T> = std::result::Result<T, Error>;
