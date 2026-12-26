use std::fmt;

use tcore_crypto::CryptoError;

/// Errors of this crate. Decoders map every malformed or tampered input to one of these;
/// none panics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FormatError {
    /// An error from the key or header layer (bad magic, unsupported version or flags, wrong
    /// object kind, failed authentication of a key or metadata object, …).
    Crypto(CryptoError),
    /// Content parameters out of range (block size not a power of two in 16 B..=1 MiB,
    /// segment not 1..=4 GiB).
    InvalidParams {
        /// What was wrong.
        what: &'static str,
    },
    /// A content block failed authentication: wrong key or file id, tampered, reordered,
    /// duplicated or taken from another file.
    BlockAuthenticationFailed {
        /// Segment index.
        segment: u32,
        /// Block index within the segment.
        block: u32,
    },
    /// The stream ended before the final block (a block, segment or header is missing).
    Truncated,
    /// Data follows the final block.
    TrailingData,
    /// A segment header carries another index than its position in the stream.
    SegmentIndexMismatch {
        /// Index expected at this position.
        expected: u32,
        /// Index found in the header.
        found: u32,
    },
    /// A segment uses other block or segment sizes than the file's first segment.
    ParamsMismatch,
    /// A block argument is invalid (index outside the segment, wrong length for its
    /// position, ciphertext shorter than a tag or longer than a block).
    InvalidBlock {
        /// What was wrong.
        what: &'static str,
    },
    /// The file is larger than the format can address (2^32 segments).
    FileTooLarge,
    /// The input is structurally invalid.
    Malformed {
        /// What was wrong.
        what: &'static str,
    },
    /// The plaintext exceeds the limit of this object type.
    TooLarge {
        /// The limit in bytes.
        limit: usize,
    },
    /// A sealed metadata object was made for another purpose than the caller asked for.
    WrongPurpose {
        /// Purpose byte the caller asked for.
        expected: u8,
        /// Purpose byte found.
        found: u8,
    },
}

impl From<CryptoError> for FormatError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(e) => e.fmt(f),
            Self::InvalidParams { what } => write!(f, "invalid content parameters: {what}"),
            Self::BlockAuthenticationFailed { segment, block } => {
                write!(f, "block {block} of segment {segment} failed authentication")
            }
            Self::Truncated => f.write_str("content is truncated"),
            Self::TrailingData => f.write_str("data follows the final block"),
            Self::SegmentIndexMismatch { expected, found } => {
                write!(f, "expected segment {expected}, found segment {found}")
            }
            Self::ParamsMismatch => f.write_str("segment parameters differ within one file"),
            Self::InvalidBlock { what } => write!(f, "invalid block: {what}"),
            Self::FileTooLarge => f.write_str("file exceeds the addressable size"),
            Self::Malformed { what } => write!(f, "malformed input: {what}"),
            Self::TooLarge { limit } => write!(f, "plaintext exceeds the limit of {limit} bytes"),
            Self::WrongPurpose { expected, found } => {
                write!(f, "object purpose {found:#04x}, expected {expected:#04x}")
            }
        }
    }
}

impl std::error::Error for FormatError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}
// SPDX-License-Identifier: Apache-2.0
