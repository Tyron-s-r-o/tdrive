// SPDX-License-Identifier: Apache-2.0
use std::fmt;

/// Every failure of this crate. Security failures are distinct variants so that apps can show
/// the hard stop the format requires (a changed key) apart from ordinary errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpaceError {
    /// Malformed input.
    Invalid {
        /// What was wrong.
        what: &'static str,
    },
    /// A signature did not verify.
    BadSignature,
    /// An entry does not continue the chain (wrong sequence, previous hash or album).
    BrokenChain {
        /// Detail.
        what: &'static str,
    },
    /// The log is shorter or different than what this device already verified: the server rolled
    /// it back or forked it.
    Rollback,
    /// An entry's author may not write this kind of entry.
    NotAllowed {
        /// Detail.
        what: &'static str,
    },
    /// A key of an account differs from the one pinned earlier. Hard stop: the album is blocked
    /// until a person checks the safety code again.
    KeyChanged {
        /// The account whose key changed.
        account: [u8; 16],
    },
    /// The join request's MAC does not verify: it was not made with this invite's secret.
    BadInvite,
    /// No album key of this version on this device.
    MissingKey {
        /// The key version.
        version: u32,
    },
    /// A cryptographic primitive failed (decryption, sealing).
    Crypto(tcore_crypto::CryptoError),
}

impl fmt::Display for SpaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid { what } => write!(f, "invalid {what}"),
            Self::BadSignature => f.write_str("signature does not verify"),
            Self::BrokenChain { what } => write!(f, "broken shared log: {what}"),
            Self::Rollback => f.write_str("the shared log was rolled back"),
            Self::NotAllowed { what } => write!(f, "not allowed: {what}"),
            Self::KeyChanged { .. } => f.write_str("an account key changed"),
            Self::BadInvite => f.write_str("the join request does not match the invite"),
            Self::MissingKey { version } => write!(f, "album key version {version} missing"),
            Self::Crypto(e) => write!(f, "crypto: {e}"),
        }
    }
}

impl std::error::Error for SpaceError {}

impl From<tcore_crypto::CryptoError> for SpaceError {
    fn from(e: tcore_crypto::CryptoError) -> Self {
        Self::Crypto(e)
    }
}
