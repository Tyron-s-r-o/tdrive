//! Typed keys of the hierarchy.
//!
//! ```text
//! OPAQUE export_key ─HKDF(kek, account_id)─▶ Kek ─wraps─▶ MasterKey (random, 256 bit)
//! recovery entropy ─HKDF(recovery-wrap)─▶ RecoveryWrapKey ─wraps─▶ the same MasterKey
//! recovery entropy ─HKDF(recovery-auth)─▶ RecoveryAuthKey (server keeps SHA-256 of it)
//! MasterKey ─HKDF(metadata)──────────────▶ MetadataKey ─HKDF(metadata-blob, id)─▶ blob keys
//!           ─HKDF(identity-x25519)───────▶ IdentityKeyPair (X25519)
//!           ─HKDF(collection, id, epoch)─▶ CollectionKey ─wraps─▶ FileKey (random per file)
//!           ─HKDF(manifest mac-key)──────▶ ManifestKey (HMAC of format.json)
//! ```
//!
//! All keys are 32 bytes, zeroised on drop, `Debug`-redacted, compared in constant time and
//! never `Display`ed. `expose_secret` exists for the one legitimate use: storing a key in the
//! platform keychain.

use std::fmt;

use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::ids::{AccountId, CollectionId, ObjectId};
use crate::kdf::{derive_32, label};
use crate::rng::SecureRandom;
use crate::{CryptoError, hash};

/// Length in bytes of every symmetric key.
pub const KEY_LEN: usize = 32;

/// Minimum and maximum accepted length of an OPAQUE `export_key` (RFC 9807: `Nh`, 64 bytes
/// for the SHA-512 suite this project uses).
pub const EXPORT_KEY_LEN: std::ops::RangeInclusive<usize> = 32..=64;

pub(crate) mod private {
    /// Seals [`super::SecretMaterial`]: only this crate's key types implement it, and only
    /// this crate can read their bytes through it.
    pub trait Sealed {
        fn material(&self) -> &[u8];
    }
}

/// A symmetric secret that may key a derivation in [`crate::kdf::derive_aead`].
pub trait SecretMaterial: private::Sealed {}

macro_rules! secret_key {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Zeroize, ZeroizeOnDrop)]
        pub struct $name([u8; KEY_LEN]);

        impl $name {
            /// Wraps raw key bytes (for example, loaded from the keychain).
            #[must_use]
            pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
                Self(bytes)
            }

            /// Copies a key out of a slice.
            ///
            /// # Errors
            ///
            /// [`CryptoError::InvalidKeyLength`] if `bytes` is not 32 bytes long.
            pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
                <[u8; KEY_LEN]>::try_from(bytes)
                    .map(Self)
                    .map_err(|_| CryptoError::InvalidKeyLength { actual: bytes.len() })
            }

            /// Raw key bytes, for storage in the platform keychain. Never log them.
            #[must_use]
            pub const fn expose_secret(&self) -> &[u8; KEY_LEN] {
                &self.0
            }

            /// Constant-time equality.
            #[must_use]
            pub fn ct_eq(&self, other: &Self) -> bool {
                self.0.ct_eq(&other.0).into()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }

        impl private::Sealed for $name {
            fn material(&self) -> &[u8] {
                &self.0
            }
        }

        impl SecretMaterial for $name {}
    };
}

secret_key!(
    /// The random root key of an account. Never leaves the device unwrapped.
    MasterKey
);
secret_key!(
    /// Key-encryption key derived from the OPAQUE `export_key`; wraps the master key.
    Kek
);
secret_key!(
    /// Key derived from the recovery phrase that wraps the master key.
    RecoveryWrapKey
);
secret_key!(
    /// Key derived from the recovery phrase that proves knowledge of it to the server, which
    /// stores only its SHA-256.
    RecoveryAuthKey
);
secret_key!(
    /// Encrypts operations, snapshots, checkpoints and other metadata objects.
    MetadataKey
);
secret_key!(
    /// The random key of one content object (file version, pack entry, metadata blob).
    FileKey
);
secret_key!(
    /// Authenticates `meta/format.json`.
    ManifestKey
);
secret_key!(
    /// The random key of one shared album at one key version (`shared-albums.md` §3). Wraps
    /// the file keys of the album's items (purpose 0x05) and derives the album's metadata key.
    SpaceKey
);
secret_key!(
    /// The 32-byte Ed25519 seed of the account signing key (`shared-albums.md` §2), derived
    /// from the master key. Never stored; derived when needed.
    SigningSeed
);

impl MasterKey {
    /// A new random master key (once per account, at signup).
    ///
    /// # Errors
    ///
    /// [`CryptoError::RandomSource`] if the random source fails.
    pub fn generate(rng: &mut impl SecureRandom) -> Result<Self, CryptoError> {
        let mut key = Self([0; KEY_LEN]);
        rng.fill(&mut key.0)?;
        Ok(key)
    }

    /// The metadata key.
    #[must_use]
    pub fn metadata_key(&self) -> MetadataKey {
        MetadataKey(derive_32(&self.0, &[], &[label::METADATA]))
    }

    /// The key of one collection at one key epoch.
    #[must_use]
    pub fn collection_key(&self, id: CollectionKeyId) -> CollectionKey {
        let key = derive_32(
            &self.0,
            &[],
            &[label::COLLECTION, id.collection.as_bytes(), &id.epoch.to_be_bytes()],
        );
        CollectionKey { key, id }
    }

    /// The account's X25519 identity key pair. Its public key is published in the key bundle;
    /// the upload gateway seals file keys to it.
    #[must_use]
    pub fn identity(&self) -> IdentityKeyPair {
        IdentityKeyPair::from_secret_bytes(derive_32(&self.0, &[], &[label::IDENTITY_X25519]))
    }

    /// The seed of the account's Ed25519 signing key (shared albums). Like the identity key it
    /// never changes, because the master key never changes.
    #[must_use]
    pub fn signing_seed(&self) -> SigningSeed {
        SigningSeed(derive_32(&self.0, &[], &[label::IDENTITY_ED25519]))
    }

    /// The key that authenticates `meta/format.json`.
    #[must_use]
    pub fn manifest_key(&self) -> ManifestKey {
        ManifestKey(derive_32(&self.0, &[], &[label::MANIFEST_MAC]))
    }
}

impl Kek {
    /// `KEK = HKDF-SHA256(ikm = export_key, salt = "", info = "tdrive/v1/kek" ‖ account_id)`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidExportKey`] unless `export_key` is 32 to 64 bytes long.
    pub fn derive(export_key: &[u8], account_id: &AccountId) -> Result<Self, CryptoError> {
        if !EXPORT_KEY_LEN.contains(&export_key.len()) {
            return Err(CryptoError::InvalidExportKey { len: export_key.len() });
        }
        Ok(Self(derive_32(export_key, &[], &[label::KEK, account_id.as_bytes()])))
    }
}

impl RecoveryWrapKey {
    /// `HKDF-SHA256(ikm = phrase entropy, salt = "", info = "tdrive/v1/recovery-wrap")`.
    #[must_use]
    pub fn derive(entropy: &[u8; 32]) -> Self {
        Self(derive_32(entropy, &[], &[label::RECOVERY_WRAP]))
    }
}

impl RecoveryAuthKey {
    /// `HKDF-SHA256(ikm = phrase entropy, salt = "", info = "tdrive/v1/recovery-auth")`.
    #[must_use]
    pub fn derive(entropy: &[u8; 32]) -> Self {
        Self(derive_32(entropy, &[], &[label::RECOVERY_AUTH]))
    }

    /// `SHA-256(key)`, the value the server stores as `recovery_auth_hash`. A fast hash is
    /// enough: the key has 256 bits of entropy.
    #[must_use]
    pub fn server_hash(&self) -> [u8; 32] {
        hash::sha256(&[&self.0])
    }
}

impl MetadataKey {
    /// The key of one metadata blob (snapshot, log segment) stored in the content format.
    /// `object_id` must be fresh for every blob written.
    #[must_use]
    pub fn blob_key(&self, object_id: &ObjectId) -> FileKey {
        FileKey(derive_32(&self.0, &[], &[label::METADATA_BLOB, object_id.as_bytes()]))
    }
}

impl SpaceKey {
    /// A new random album key (once per album and key version).
    ///
    /// # Errors
    ///
    /// [`CryptoError::RandomSource`] if the random source fails.
    pub fn generate(rng: &mut impl SecureRandom) -> Result<Self, CryptoError> {
        let mut key = Self([0; KEY_LEN]);
        rng.fill(&mut key.0)?;
        Ok(key)
    }
}

impl FileKey {
    /// A new random file key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::RandomSource`] if the random source fails.
    pub fn generate(rng: &mut impl SecureRandom) -> Result<Self, CryptoError> {
        let mut key = Self([0; KEY_LEN]);
        rng.fill(&mut key.0)?;
        Ok(key)
    }
}

/// Which collection key: the collection and its key epoch. A new epoch gives an unrelated
/// key (for example after a share is revoked); files are re-wrapped, not re-encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CollectionKeyId {
    /// The collection.
    pub collection: CollectionId,
    /// Key epoch, starting at 0.
    pub epoch: u32,
}

/// The key of one collection at one epoch; wraps the keys of the files in it.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CollectionKey {
    key: [u8; KEY_LEN],
    #[zeroize(skip)]
    id: CollectionKeyId,
}

impl CollectionKey {
    /// A collection key from raw bytes (for example, received through a share).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_LEN], id: CollectionKeyId) -> Self {
        Self { key: bytes, id }
    }

    /// Which collection and epoch this key belongs to.
    #[must_use]
    pub const fn id(&self) -> CollectionKeyId {
        self.id
    }

    /// Raw key bytes. Never log them.
    #[must_use]
    pub const fn expose_secret(&self) -> &[u8; KEY_LEN] {
        &self.key
    }

    /// Constant-time equality of the key bytes and equality of the ids.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.key.ct_eq(&other.key)) && self.id == other.id
    }
}

impl fmt::Debug for CollectionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CollectionKey").field("id", &self.id).field("key", &"<redacted>").finish()
    }
}

impl private::Sealed for CollectionKey {
    fn material(&self) -> &[u8] {
        &self.key
    }
}

impl SecretMaterial for CollectionKey {}

/// The account's X25519 key pair. The secret half zeroises on drop.
#[derive(Clone)]
pub struct IdentityKeyPair {
    secret: StaticSecret,
    public: PublicKey,
}

impl ZeroizeOnDrop for IdentityKeyPair {}

impl IdentityKeyPair {
    /// A key pair from a 32-byte X25519 secret (clamped as RFC 7748 specifies).
    #[must_use]
    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        let bytes = zeroize::Zeroizing::new(secret);
        let secret = StaticSecret::from(*bytes);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    /// The public half.
    #[must_use]
    pub fn public_key(&self) -> IdentityPublicKey {
        IdentityPublicKey(self.public.to_bytes())
    }

    /// X25519 with `their_public`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::WeakPublicKey`] if the result is the all-zero value.
    pub(crate) fn diffie_hellman(
        &self,
        their_public: &IdentityPublicKey,
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, CryptoError> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(their_public.0));
        if !shared.was_contributory() {
            return Err(CryptoError::WeakPublicKey);
        }
        Ok(zeroize::Zeroizing::new(shared.to_bytes()))
    }
}

impl fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKeyPair")
            .field("public", &self.public_key())
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// An X25519 public key (not secret).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdentityPublicKey([u8; 32]);

impl IdentityPublicKey {
    /// A public key from its 32 bytes. Any value is accepted here; low-order keys are refused
    /// when used ([`CryptoError::WeakPublicKey`]).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Reads a public key from exactly 32 bytes.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKeyLength`] if `bytes` is not 32 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        <[u8; 32]>::try_from(bytes)
            .map(Self)
            .map_err(|_| CryptoError::InvalidKeyLength { actual: bytes.len() })
    }

    /// The 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// A copy of the 32 bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Whether this key has low order (X25519 with it gives the all-zero value for every
    /// secret, so every use would fail with [`CryptoError::WeakPublicKey`]). Checked with a fixed
    /// clamped scalar, a multiple of the cofactor: a point of small order, in any of its
    /// encodings (also non-canonical ones), maps to zero. For refusing a key early (a pairing QR
    /// code); using a key refuses it anyway.
    #[must_use]
    pub fn is_low_order(&self) -> bool {
        let probe = StaticSecret::from([0x42; 32]);
        !probe.diffie_hellman(&PublicKey::from(self.0)).was_contributory()
    }
}

impl fmt::Debug for IdentityPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentityPublicKey(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}
// SPDX-License-Identifier: Apache-2.0
