// SPDX-License-Identifier: Apache-2.0
use std::fmt;

use tcore_crypto::CryptoError;
use tcore_format::FormatError;

use crate::codec::CodecError;
use crate::verify::VerifyError;

/// Errors of this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MetaError {
    /// The local database failed (I/O, corruption, constraint). The message is diagnostic.
    Db(String),
    /// A crash-injection hook fired (tests only): the current transaction was rolled back and
    /// the caller must behave as if the process had been killed.
    InjectedCrash(&'static str),
    /// Stored or received bytes could not be decoded.
    Codec(CodecError),
    /// Sealing or opening failed for a reason other than verification.
    Format(FormatError),
    /// Key handling failed.
    Crypto(CryptoError),
    /// The op log failed verification (fail closed).
    Verify(VerifyError),
    /// The database was written by a newer build (schema version above this build's).
    SchemaTooNew {
        /// Version found in the file.
        found: u32,
        /// Highest version this build knows.
        supported: u32,
    },
    /// A request is invalid for the current state (unknown node, name taken, …).
    Invalid(String),
}

/// Result of this crate.
pub type MetaResult<T> = Result<T, MetaError>;

impl fmt::Display for MetaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Db(m) => write!(f, "local database: {m}"),
            Self::InjectedCrash(at) => write!(f, "injected crash at {at}"),
            Self::Codec(e) => e.fmt(f),
            Self::Format(e) => e.fmt(f),
            Self::Crypto(e) => e.fmt(f),
            Self::Verify(e) => write!(f, "op log verification failed: {e}"),
            Self::SchemaTooNew { found, supported } => {
                write!(f, "database schema {found} is newer than this build ({supported})")
            }
            Self::Invalid(m) => write!(f, "invalid request: {m}"),
        }
    }
}

impl std::error::Error for MetaError {}

#[cfg(feature = "db")]
impl From<rusqlite::Error> for MetaError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Db(e.to_string())
    }
}

impl From<CodecError> for MetaError {
    fn from(e: CodecError) -> Self {
        Self::Codec(e)
    }
}

impl From<FormatError> for MetaError {
    fn from(e: FormatError) -> Self {
        Self::Format(e)
    }
}

impl From<CryptoError> for MetaError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<VerifyError> for MetaError {
    fn from(e: VerifyError) -> Self {
        Self::Verify(e)
    }
}
