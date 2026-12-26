use std::fmt;

use tcore_crypto::CryptoError;
use tcore_format::FormatError;

use crate::link::LinkError;

/// Errors of this crate. Every reader maps malformed, tampered or oversized input to one of
/// these; none panics. [`ShareError::code`] is a stable number for the wasm interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShareError {
    /// The link is malformed (or needs a newer app: [`LinkError::NewerVersion`]).
    Link(LinkError),
    /// The content, pack or sealed-object layer refused the bytes (authentication failure,
    /// truncation, trailing data, wrong header, …).
    Format(FormatError),
    /// The data was written by a newer format version (`v`, record version): "this link needs
    /// a newer app".
    NewerVersion,
    /// The public key in the manifest does not hash to the share id (§3).
    ShareIdMismatch,
    /// The public key is not a canonical encoding or has small order.
    WeakPublicKey,
    /// The manifest signature does not verify strictly (RFC 8032 §5.1.7, non-canonical `S`).
    BadSignature,
    /// A hash pinned in the signed manifest does not match (segment, thumbnail entry).
    HashMismatch {
        /// What was compared.
        what: &'static str,
    },
    /// A segment header disagrees with the manifest (salt, block size, segment blocks, index).
    SegmentMismatch {
        /// What differed.
        what: &'static str,
    },
    /// The manifest JSON is not strict JSON as §6.5 requires.
    Json {
        /// What was wrong.
        what: &'static str,
    },
    /// The manifest, record or object entry breaks a rule or cross-reference of the
    /// specification.
    Invalid {
        /// The rule.
        what: &'static str,
    },
    /// A size limit was exceeded (reading stops at once).
    TooLarge {
        /// The limit.
        what: &'static str,
    },
}

impl ShareError {
    /// A stable negative number for the wasm interface (`tcore-share-wasm`).
    #[must_use]
    pub const fn code(&self) -> i32 {
        match self {
            Self::Link(LinkError::NewerVersion) | Self::NewerVersion => -2,
            Self::Link(_) => -3,
            Self::Format(_) => -4,
            Self::ShareIdMismatch => -5,
            Self::WeakPublicKey => -6,
            Self::BadSignature => -7,
            Self::HashMismatch { .. } => -8,
            Self::SegmentMismatch { .. } => -9,
            Self::Json { .. } => -10,
            Self::Invalid { .. } => -11,
            Self::TooLarge { .. } => -12,
        }
    }

    /// A short stable name of the error class (test vectors, wasm, logs).
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Link(LinkError::NewerVersion) | Self::NewerVersion => "newer_version",
            Self::Link(_) => "link",
            Self::Format(_) => "format",
            Self::ShareIdMismatch => "share_id_mismatch",
            Self::WeakPublicKey => "weak_public_key",
            Self::BadSignature => "bad_signature",
            Self::HashMismatch { .. } => "hash_mismatch",
            Self::SegmentMismatch { .. } => "segment_mismatch",
            Self::Json { .. } => "json",
            Self::Invalid { .. } => "invalid",
            Self::TooLarge { .. } => "too_large",
        }
    }
}

impl From<FormatError> for ShareError {
    fn from(e: FormatError) -> Self {
        Self::Format(e)
    }
}

impl From<CryptoError> for ShareError {
    fn from(e: CryptoError) -> Self {
        Self::Format(FormatError::Crypto(e))
    }
}

impl From<LinkError> for ShareError {
    fn from(e: LinkError) -> Self {
        Self::Link(e)
    }
}

impl fmt::Display for ShareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Link(e) => e.fmt(f),
            Self::Format(e) => e.fmt(f),
            Self::NewerVersion => f.write_str("this link needs a newer app"),
            Self::ShareIdMismatch => {
                f.write_str("the manifest's public key does not match the link")
            }
            Self::WeakPublicKey => f.write_str("the manifest's public key is not acceptable"),
            Self::BadSignature => f.write_str("the manifest signature does not verify"),
            Self::HashMismatch { what } => write!(f, "{what} does not match its signed hash"),
            Self::SegmentMismatch { what } => write!(f, "segment header: {what}"),
            Self::Json { what } => write!(f, "manifest JSON: {what}"),
            Self::Invalid { what } => write!(f, "invalid share data: {what}"),
            Self::TooLarge { what } => write!(f, "too large: {what}"),
        }
    }
}

impl std::error::Error for ShareError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Format(e) => Some(e),
            Self::Link(e) => Some(e),
            _ => None,
        }
    }
}
// SPDX-License-Identifier: Apache-2.0
