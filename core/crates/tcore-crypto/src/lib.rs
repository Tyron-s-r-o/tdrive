//! Cryptography for tDrive / tPhotos.
//!
//! # Responsibility
//!
//! Everything that touches key material, specified byte for byte in `docs/format/`:
//!
//! - the key hierarchy: OPAQUE `export_key` → HKDF →
//!   key-encryption key ([`Kek`]) → wraps the random [`MasterKey`]; the 24-word
//!   [`RecoveryPhrase`] wraps the same master key; the master key derives the X25519
//!   [`IdentityKeyPair`], the [`MetadataKey`], per-collection [`CollectionKey`]s and the
//!   [`ManifestKey`]; random [`FileKey`]s are wrapped by collection keys;
//! - versioned, self-describing wrapped-key blobs ([`wrap`]), including keys sealed to an
//!   X25519 public key ([`seal`]) for the upload gateway;
//! - the byte formats of device pairing by QR code ([`pairing`]): grant sealing with a
//!   pre-shared secret, the grant plaintext, the confirmation code, the challenge and response;
//! - the XChaCha20-Poly1305 AEAD ([`AeadKey`]) and HKDF-SHA256 key schedules ([`kdf`]) that
//!   `tcore-format` builds blocks, packs and metadata envelopes from;
//! - the Argon2id parameter policy of the OPAQUE key-stretching function ([`ksf`]).
//!
//! The OPAQUE protocol itself is out of scope: callers pass the `export_key` bytes to
//! [`Kek::derive`].
//!
//! # Rules
//!
//! - No I/O. Randomness comes from a [`SecureRandom`] passed in by the caller ([`OsRandom`]
//!   in production), so every operation is reproducible in tests and test vectors.
//! - Secret types zeroise on drop, print as `<redacted>` and have no `Display`.
//! - Every decoder returns an error on malformed input; none panics.
//! - No primitive is implemented here; see `NOTES.md` for the crates used and why.

#![forbid(unsafe_code)]

#[cfg(feature = "recovery")]
pub mod account;
pub mod aead;
pub mod hash;
pub mod header;
pub mod ids;
pub mod kdf;
pub mod keys;
pub mod ksf;
pub mod pairing;
#[cfg(feature = "recovery")]
pub mod recovery;
pub mod rng;
pub mod seal;
pub mod wrap;

mod error;

pub use aead::AeadKey;
pub use error::CryptoError;
pub use header::{FORMAT_MAJOR, FORMAT_MINOR, ObjectHeader, ObjectKind};
pub use ids::{
    AccountId, BlobId, CollectionId, DeviceId, FileId, ID_LEN, LinkId, ObjectId, OpId, StorageId,
};
pub use keys::{
    CollectionKey, CollectionKeyId, FileKey, IdentityKeyPair, IdentityPublicKey, KEY_LEN, Kek,
    ManifestKey, MasterKey, MetadataKey, RecoveryAuthKey, RecoveryWrapKey, SecretMaterial,
    SigningSeed, SpaceKey,
};
#[cfg(feature = "recovery")]
pub use recovery::{RecoveryPhrase, RecoveryPhraseError};
pub use rng::{OsRandom, SecureRandom};
// SPDX-License-Identifier: Apache-2.0
