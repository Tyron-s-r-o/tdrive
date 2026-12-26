use std::fmt;

use crate::wrap::{WrapPurpose, WrapScheme};

/// Errors of this crate. Every decoder maps malformed input to one of these; none panics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// Key material had the wrong length.
    InvalidKeyLength {
        /// Length that was supplied.
        actual: usize,
    },
    /// The OPAQUE `export_key` must be 32 to 64 bytes long.
    InvalidExportKey {
        /// Length that was supplied.
        len: usize,
    },
    /// Ciphertext, tag or associated data failed authentication (wrong key, wrong context or
    /// tampered bytes — deliberately indistinguishable).
    AuthenticationFailed,
    /// Input is structurally invalid (too short, too long, reserved field set).
    Malformed {
        /// What was wrong, for diagnostics.
        what: &'static str,
    },
    /// The object does not start with the format magic.
    BadMagic,
    /// The object was written by an incompatible format major version.
    UnsupportedVersion {
        /// Major version found.
        major: u8,
        /// Minor version found.
        minor: u8,
    },
    /// Flag bits this build does not know are set (they may change semantics).
    UnsupportedFlags(u8),
    /// The object kind byte is unknown to this build.
    UnknownKind(u8),
    /// The object is of a different kind than the caller expected.
    WrongKind {
        /// Kind byte the caller asked for.
        expected: u8,
        /// Kind byte found.
        found: u8,
    },
    /// The wrapped-key scheme byte is unknown.
    UnknownScheme(u8),
    /// The wrapped-key purpose byte is unknown.
    UnknownPurpose(u8),
    /// The wrapped-key blob was made for another purpose than the caller asked for.
    WrongPurpose {
        /// Purpose the caller asked for.
        expected: WrapPurpose,
        /// Purpose recorded in the blob.
        found: WrapPurpose,
    },
    /// The wrapped-key blob uses another scheme than its purpose requires.
    WrongScheme {
        /// Scheme the purpose requires.
        expected: WrapScheme,
        /// Scheme recorded in the blob.
        found: WrapScheme,
    },
    /// The X25519 exchange produced the all-zero value (low-order public key).
    WeakPublicKey,
    /// The operating system's random source failed.
    RandomSource,
    /// More HKDF output was requested than HKDF-SHA256 can produce (8160 bytes).
    KdfOutputTooLong,
    /// A public key served by someone else does not match the one derived from the master key.
    PublicKeyMismatch,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKeyLength { actual } => {
                write!(f, "invalid key length: expected 32 bytes, got {actual}")
            }
            Self::InvalidExportKey { len } => {
                write!(f, "invalid OPAQUE export key: expected 32 to 64 bytes, got {len}")
            }
            Self::AuthenticationFailed => f.write_str("authentication failed"),
            Self::Malformed { what } => write!(f, "malformed input: {what}"),
            Self::BadMagic => f.write_str("not a tDrive object (bad magic)"),
            Self::UnsupportedVersion { major, minor } => {
                write!(f, "unsupported format version {major}.{minor}")
            }
            Self::UnsupportedFlags(flags) => write!(f, "unsupported object flags {flags:#04x}"),
            Self::UnknownKind(kind) => write!(f, "unknown object kind {kind:#04x}"),
            Self::WrongKind { expected, found } => {
                write!(f, "expected object kind {expected:#04x}, found {found:#04x}")
            }
            Self::UnknownScheme(s) => write!(f, "unknown wrapped-key scheme {s:#04x}"),
            Self::UnknownPurpose(p) => write!(f, "unknown wrapped-key purpose {p:#04x}"),
            Self::WrongPurpose { expected, found } => {
                write!(f, "wrapped key is for {found:?}, expected {expected:?}")
            }
            Self::WrongScheme { expected, found } => {
                write!(f, "wrapped key uses scheme {found:?}, expected {expected:?}")
            }
            Self::WeakPublicKey => f.write_str("X25519 public key has low order"),
            Self::RandomSource => f.write_str("the operating system random source failed"),
            Self::KdfOutputTooLong => f.write_str("HKDF output length exceeds 8160 bytes"),
            Self::PublicKeyMismatch => {
                f.write_str("public key does not match the one derived from the master key")
            }
        }
    }
}

impl std::error::Error for CryptoError {}
// SPDX-License-Identifier: Apache-2.0
