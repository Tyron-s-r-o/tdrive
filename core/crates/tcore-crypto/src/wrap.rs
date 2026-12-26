//! Versioned, self-describing wrapped-key blobs.
//!
//! ```text
//! Symmetric (scheme 1), 82 bytes        Sealed (scheme 2), 90 bytes
//! 0   8  object header, kind 0x03       0   8  object header, kind 0x03
//! 8   1  scheme = 0x01                  8   1  scheme = 0x02
//! 9   1  purpose                        9   1  purpose
//! 10 24  nonce (random)                 10 32  ephemeral X25519 public key
//! 34 48  XChaCha20-Poly1305(key) ‖ tag  42 48  XChaCha20-Poly1305(key) ‖ tag  (see `seal`)
//!
//! AAD = bytes[0..10] ‖ purpose label ‖ purpose context
//! ```
//!
//! | purpose | wraps | under | label | context |
//! |---|---|---|---|---|
//! | 0x01 | master key | KEK (password) | `tdrive/v1/mk` | `account_id` |
//! | 0x02 | master key | recovery wrap key | `tdrive/v1/recovery/mk` | `account_id` |
//! | 0x03 | file key | collection key | `tdrive/v1/file-key` | `collection_id ‖ epoch (u32 BE) ‖ file_id` |
//! | 0x04 | file key | identity public key (sealed) | `tdrive/v1/seal/file-key` | `file_id ‖ binding` |
//! | 0x05 | file key | shared-album key | `tdrive/v1/space/file-key` | `space_id ‖ key_version (u32 BE) ‖ item_id ‖ file_id` |
//!
//! The context is not stored: the caller supplies it from where the blob is used, so a blob
//! moved to another account, collection, epoch or file fails to open. For purpose 0x04 the
//! `binding` is caller-defined bytes that must also be authenticated (the upload envelope
//! passes its own 8-byte header). Header, scheme and
//! purpose are authenticated, so none can be changed without detection; [`inspect`] reads
//! them without a key.

use crate::aead::{AeadKey, NONCE_LEN, TAG_LEN};
use crate::header::{HEADER_LEN, ObjectHeader, ObjectKind};
use crate::ids::{AccountId, FileId};
use crate::keys::{
    CollectionKey, FileKey, IdentityKeyPair, IdentityPublicKey, KEY_LEN, Kek, MasterKey,
    RecoveryWrapKey, SpaceKey, private::Sealed as _,
};
use crate::rng::{SecureRandom, random_array};
use crate::{CryptoError, seal};

/// Length of the fixed prefix (header, scheme, purpose) that is part of the AAD.
pub const PREFIX_LEN: usize = HEADER_LEN + 2;
/// Total length of a symmetric wrapped key.
pub const SYMMETRIC_LEN: usize = PREFIX_LEN + NONCE_LEN + KEY_LEN + TAG_LEN;
/// Total length of a sealed wrapped key.
pub const SEALED_LEN: usize = PREFIX_LEN + seal::OVERHEAD + KEY_LEN;

/// AAD labels of the wrapping purposes.
pub mod label {
    /// Purpose 0x01.
    pub const MASTER_BY_PASSWORD: &[u8] = b"tdrive/v1/mk";
    /// Purpose 0x02.
    pub const MASTER_BY_RECOVERY: &[u8] = b"tdrive/v1/recovery/mk";
    /// Purpose 0x03.
    pub const FILE_BY_COLLECTION: &[u8] = b"tdrive/v1/file-key";
    /// Purpose 0x04.
    pub const FILE_TO_IDENTITY: &[u8] = b"tdrive/v1/seal/file-key";
    /// Purpose 0x05 (shared albums).
    pub const FILE_BY_SPACE: &[u8] = b"tdrive/v1/space/file-key";
}

/// How the key is wrapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WrapScheme {
    /// XChaCha20-Poly1305 under a symmetric key, random nonce.
    Symmetric = 0x01,
    /// Sealed to an X25519 public key ([`crate::seal`]).
    Sealed = 0x02,
}

/// What is wrapped under what. Determines the scheme, the AAD label and the context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WrapPurpose {
    /// The master key under the password KEK.
    MasterKeyByPassword = 0x01,
    /// The master key under the recovery wrap key.
    MasterKeyByRecovery = 0x02,
    /// A file key under a collection key.
    FileKeyByCollection = 0x03,
    /// A file key sealed to the account identity (upload gateway).
    FileKeyToIdentity = 0x04,
    /// A file key under a shared-album key, bound to the album, key version, item and file.
    FileKeyBySpace = 0x05,
}

impl WrapScheme {
    fn from_byte(byte: u8) -> Result<Self, CryptoError> {
        match byte {
            0x01 => Ok(Self::Symmetric),
            0x02 => Ok(Self::Sealed),
            other => Err(CryptoError::UnknownScheme(other)),
        }
    }

    const fn len(self) -> usize {
        match self {
            Self::Symmetric => SYMMETRIC_LEN,
            Self::Sealed => SEALED_LEN,
        }
    }
}

impl WrapPurpose {
    fn from_byte(byte: u8) -> Result<Self, CryptoError> {
        match byte {
            0x01 => Ok(Self::MasterKeyByPassword),
            0x02 => Ok(Self::MasterKeyByRecovery),
            0x03 => Ok(Self::FileKeyByCollection),
            0x04 => Ok(Self::FileKeyToIdentity),
            0x05 => Ok(Self::FileKeyBySpace),
            other => Err(CryptoError::UnknownPurpose(other)),
        }
    }

    /// The scheme this purpose uses.
    #[must_use]
    pub const fn scheme(self) -> WrapScheme {
        match self {
            Self::FileKeyToIdentity => WrapScheme::Sealed,
            _ => WrapScheme::Symmetric,
        }
    }

    /// The AAD label of this purpose.
    #[must_use]
    pub const fn label(self) -> &'static [u8] {
        match self {
            Self::MasterKeyByPassword => label::MASTER_BY_PASSWORD,
            Self::MasterKeyByRecovery => label::MASTER_BY_RECOVERY,
            Self::FileKeyByCollection => label::FILE_BY_COLLECTION,
            Self::FileKeyToIdentity => label::FILE_TO_IDENTITY,
            Self::FileKeyBySpace => label::FILE_BY_SPACE,
        }
    }
}

/// What [`inspect`] reads from a wrapped-key blob without a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrappedKeyInfo {
    /// Format major version of the writer.
    pub major: u8,
    /// Format minor version of the writer.
    pub minor: u8,
    /// Wrapping scheme.
    pub scheme: WrapScheme,
    /// Wrapping purpose.
    pub purpose: WrapPurpose,
}

/// Reads and validates the self-describing part of a wrapped-key blob.
///
/// # Errors
///
/// Header errors ([`ObjectHeader::decode_kind`]), [`CryptoError::UnknownScheme`],
/// [`CryptoError::UnknownPurpose`], [`CryptoError::WrongScheme`] when the purpose requires
/// the other scheme, and [`CryptoError::Malformed`] for a wrong length.
pub fn inspect(blob: &[u8]) -> Result<WrappedKeyInfo, CryptoError> {
    let header = ObjectHeader::decode_kind(blob, ObjectKind::WrappedKey)?;
    let (Some(&scheme), Some(&purpose)) = (blob.get(HEADER_LEN), blob.get(HEADER_LEN + 1)) else {
        return Err(CryptoError::Malformed { what: "wrapped key shorter than its prefix" });
    };
    let scheme = WrapScheme::from_byte(scheme)?;
    let purpose = WrapPurpose::from_byte(purpose)?;
    if purpose.scheme() != scheme {
        return Err(CryptoError::WrongScheme { expected: purpose.scheme(), found: scheme });
    }
    if blob.len() != scheme.len() {
        return Err(CryptoError::Malformed { what: "wrapped key has the wrong length" });
    }
    Ok(WrappedKeyInfo { major: header.major, minor: header.minor, scheme, purpose })
}

fn prefix(purpose: WrapPurpose) -> [u8; PREFIX_LEN] {
    let mut out = [0u8; PREFIX_LEN];
    out[..HEADER_LEN].copy_from_slice(&ObjectHeader::current(ObjectKind::WrappedKey).encode());
    out[HEADER_LEN] = purpose.scheme() as u8;
    out[HEADER_LEN + 1] = purpose as u8;
    out
}

fn aad(prefix: &[u8], purpose: WrapPurpose, context: &[&[u8]]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PREFIX_LEN + 32 + 48);
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(purpose.label());
    for part in context {
        aad.extend_from_slice(part);
    }
    aad
}

fn wrap_symmetric(
    wrapping_key: &[u8],
    purpose: WrapPurpose,
    context: &[&[u8]],
    key: &[u8; KEY_LEN],
    rng: &mut impl SecureRandom,
) -> Result<Vec<u8>, CryptoError> {
    let prefix = prefix(purpose);
    let nonce: [u8; NONCE_LEN] = random_array(rng)?;
    let cipher = AeadKey::from_bytes(
        wrapping_key
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength { actual: wrapping_key.len() })?,
    );
    let mut body = key.to_vec();
    cipher.seal_in_place(&nonce, &aad(&prefix, purpose, context), &mut body)?;
    let mut out = Vec::with_capacity(SYMMETRIC_LEN);
    out.extend_from_slice(&prefix);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    Ok(out)
}

fn check(blob: &[u8], expected: WrapPurpose) -> Result<(), CryptoError> {
    let info = inspect(blob)?;
    if info.purpose != expected {
        return Err(CryptoError::WrongPurpose { expected, found: info.purpose });
    }
    Ok(())
}

fn unwrap_symmetric(
    wrapping_key: &[u8],
    purpose: WrapPurpose,
    context: &[&[u8]],
    blob: &[u8],
) -> Result<zeroize::Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    check(blob, purpose)?;
    let (prefix, rest) = blob.split_at(PREFIX_LEN);
    let (nonce, body) = rest.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] =
        nonce.try_into().map_err(|_| CryptoError::Malformed { what: "nonce" })?;
    let cipher = AeadKey::from_bytes(
        wrapping_key
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength { actual: wrapping_key.len() })?,
    );
    let mut buffer = zeroize::Zeroizing::new(body.to_vec());
    cipher.open_in_place(&nonce, &aad(prefix, purpose, context), &mut buffer)?;
    let mut key = zeroize::Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&buffer[..KEY_LEN]);
    Ok(key)
}

/// Wraps the master key under the password KEK (purpose 0x01): the key bundle's
/// `wrapped_master_key`.
///
/// # Errors
///
/// [`CryptoError::RandomSource`] if the random source fails.
pub fn wrap_master_key(
    kek: &Kek,
    account_id: &AccountId,
    master_key: &MasterKey,
    rng: &mut impl SecureRandom,
) -> Result<Vec<u8>, CryptoError> {
    let purpose = WrapPurpose::MasterKeyByPassword;
    wrap_symmetric(
        kek.material(),
        purpose,
        &[account_id.as_bytes()],
        master_key.expose_secret(),
        rng,
    )
}

/// Unwraps the master key with the password KEK.
///
/// # Errors
///
/// Any [`inspect`] error, [`CryptoError::WrongPurpose`], or
/// [`CryptoError::AuthenticationFailed`] for a wrong password, account or tampered blob.
pub fn unwrap_master_key(
    kek: &Kek,
    account_id: &AccountId,
    blob: &[u8],
) -> Result<MasterKey, CryptoError> {
    let purpose = WrapPurpose::MasterKeyByPassword;
    let key = unwrap_symmetric(kek.material(), purpose, &[account_id.as_bytes()], blob)?;
    Ok(MasterKey::from_bytes(*key))
}

/// Wraps the master key under the recovery wrap key (purpose 0x02): the key bundle's
/// `recovery_wrapped_master_key`.
///
/// # Errors
///
/// [`CryptoError::RandomSource`] if the random source fails.
pub fn wrap_master_key_for_recovery(
    recovery: &RecoveryWrapKey,
    account_id: &AccountId,
    master_key: &MasterKey,
    rng: &mut impl SecureRandom,
) -> Result<Vec<u8>, CryptoError> {
    let purpose = WrapPurpose::MasterKeyByRecovery;
    let context: &[&[u8]] = &[account_id.as_bytes()];
    wrap_symmetric(recovery.material(), purpose, context, master_key.expose_secret(), rng)
}

/// Unwraps the master key with the recovery wrap key.
///
/// # Errors
///
/// As [`unwrap_master_key`].
pub fn unwrap_master_key_for_recovery(
    recovery: &RecoveryWrapKey,
    account_id: &AccountId,
    blob: &[u8],
) -> Result<MasterKey, CryptoError> {
    let purpose = WrapPurpose::MasterKeyByRecovery;
    let key = unwrap_symmetric(recovery.material(), purpose, &[account_id.as_bytes()], blob)?;
    Ok(MasterKey::from_bytes(*key))
}

fn file_context(collection: &CollectionKey, file_id: &FileId) -> [u8; 36] {
    let id = collection.id();
    let mut out = [0u8; 36];
    out[..16].copy_from_slice(id.collection.as_bytes());
    out[16..20].copy_from_slice(&id.epoch.to_be_bytes());
    out[20..].copy_from_slice(file_id.as_bytes());
    out
}

/// Wraps a file key under a collection key (purpose 0x03).
///
/// # Errors
///
/// [`CryptoError::RandomSource`] if the random source fails.
pub fn wrap_file_key(
    collection: &CollectionKey,
    file_id: &FileId,
    file_key: &FileKey,
    rng: &mut impl SecureRandom,
) -> Result<Vec<u8>, CryptoError> {
    let context = file_context(collection, file_id);
    let purpose = WrapPurpose::FileKeyByCollection;
    wrap_symmetric(collection.material(), purpose, &[&context], file_key.expose_secret(), rng)
}

/// Unwraps a file key with its collection key.
///
/// # Errors
///
/// As [`unwrap_master_key`]; a blob of another collection, epoch or file fails
/// authentication.
pub fn unwrap_file_key(
    collection: &CollectionKey,
    file_id: &FileId,
    blob: &[u8],
) -> Result<FileKey, CryptoError> {
    let context = file_context(collection, file_id);
    let purpose = WrapPurpose::FileKeyByCollection;
    let key = unwrap_symmetric(collection.material(), purpose, &[&context], blob)?;
    Ok(FileKey::from_bytes(*key))
}

/// Seals a file key to an account's public key (purpose 0x04): what the upload gateway does
/// when it creates a sealed upload. `binding` is authenticated with the key and must be
/// passed again to open it.
///
/// # Errors
///
/// [`CryptoError::WeakPublicKey`] for a low-order key, [`CryptoError::RandomSource`].
pub fn seal_file_key(
    recipient: &IdentityPublicKey,
    file_id: &FileId,
    binding: &[u8],
    file_key: &FileKey,
    rng: &mut impl SecureRandom,
) -> Result<Vec<u8>, CryptoError> {
    let purpose = WrapPurpose::FileKeyToIdentity;
    let prefix = prefix(purpose);
    let sealed = seal::seal(
        recipient,
        &aad(&prefix, purpose, &[file_id.as_bytes(), binding]),
        file_key.expose_secret(),
        rng,
    )?;
    let mut out = Vec::with_capacity(SEALED_LEN);
    out.extend_from_slice(&prefix);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Opens a sealed file key with the account's identity key pair.
///
/// # Errors
///
/// Any [`inspect`] error, [`CryptoError::WrongPurpose`], [`CryptoError::WeakPublicKey`], or
/// [`CryptoError::AuthenticationFailed`].
pub fn open_sealed_file_key(
    identity: &IdentityKeyPair,
    file_id: &FileId,
    binding: &[u8],
    blob: &[u8],
) -> Result<FileKey, CryptoError> {
    let purpose = WrapPurpose::FileKeyToIdentity;
    check(blob, purpose)?;
    let (prefix, sealed) = blob.split_at(PREFIX_LEN);
    let plain = zeroize::Zeroizing::new(seal::open(
        identity,
        &aad(prefix, purpose, &[file_id.as_bytes(), binding]),
        sealed,
    )?);
    FileKey::from_slice(&plain)
}

/// Where a file key wrapped under a shared-album key (purpose 0x05) belongs. Every field is
/// bound into the AAD, so a wrapped key cannot be moved to another album, key version, item or
/// file (`shared-albums.md` §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpaceWrapContext<'a> {
    /// The shared album (16 bytes).
    pub space_id: &'a [u8; 16],
    /// The album key version the key is wrapped under.
    pub key_version: u32,
    /// The album item (16 bytes).
    pub item_id: &'a [u8; 16],
    /// The content object.
    pub file_id: &'a FileId,
}

impl SpaceWrapContext<'_> {
    fn bytes(&self) -> [u8; 52] {
        let mut out = [0u8; 52];
        out[..16].copy_from_slice(self.space_id);
        out[16..20].copy_from_slice(&self.key_version.to_be_bytes());
        out[20..36].copy_from_slice(self.item_id);
        out[36..].copy_from_slice(self.file_id.as_bytes());
        out
    }
}

/// Wraps a file key under a shared-album key (purpose 0x05). The content is not touched: the
/// same file key that the owner's library wraps under its collection key is wrapped again.
///
/// # Errors
///
/// [`CryptoError::RandomSource`] if the random source fails.
pub fn wrap_file_key_for_space(
    space_key: &SpaceKey,
    context: &SpaceWrapContext<'_>,
    file_key: &FileKey,
    rng: &mut impl SecureRandom,
) -> Result<Vec<u8>, CryptoError> {
    let purpose = WrapPurpose::FileKeyBySpace;
    wrap_symmetric(
        space_key.material(),
        purpose,
        &[&context.bytes()],
        file_key.expose_secret(),
        rng,
    )
}

/// Unwraps a file key wrapped by [`wrap_file_key_for_space`].
///
/// # Errors
///
/// As [`unwrap_master_key`]; a blob of another album, key version, item or file fails
/// authentication.
pub fn unwrap_file_key_for_space(
    space_key: &SpaceKey,
    context: &SpaceWrapContext<'_>,
    blob: &[u8],
) -> Result<FileKey, CryptoError> {
    let purpose = WrapPurpose::FileKeyBySpace;
    let key = unwrap_symmetric(space_key.material(), purpose, &[&context.bytes()], blob)?;
    Ok(FileKey::from_bytes(*key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn space_wrap_is_bound_to_every_context_field() {
        let mut rng = crate::OsRandom;
        let key = SpaceKey::generate(&mut rng).unwrap();
        let file_key = FileKey::generate(&mut rng).unwrap();
        let space = [1u8; 16];
        let item = [2u8; 16];
        let file = FileId([3u8; 16]);
        let ctx =
            SpaceWrapContext { space_id: &space, key_version: 4, item_id: &item, file_id: &file };
        let blob = wrap_file_key_for_space(&key, &ctx, &file_key, &mut rng).unwrap();
        assert_eq!(blob.len(), SYMMETRIC_LEN);
        assert_eq!(inspect(&blob).unwrap().purpose, WrapPurpose::FileKeyBySpace);
        assert!(unwrap_file_key_for_space(&key, &ctx, &blob).unwrap().ct_eq(&file_key));
        let other_space = [9u8; 16];
        let other_item = [8u8; 16];
        let other_file = FileId([7u8; 16]);
        for bad in [
            SpaceWrapContext { space_id: &other_space, ..ctx },
            SpaceWrapContext { key_version: 5, ..ctx },
            SpaceWrapContext { item_id: &other_item, ..ctx },
            SpaceWrapContext { file_id: &other_file, ..ctx },
        ] {
            assert_eq!(
                unwrap_file_key_for_space(&key, &bad, &blob).err(),
                Some(CryptoError::AuthenticationFailed)
            );
        }
        let other_key = SpaceKey::generate(&mut rng).unwrap();
        assert!(unwrap_file_key_for_space(&other_key, &ctx, &blob).is_err());
    }

    #[test]
    fn aad_labels_are_distinct_and_prefix_free() {
        let all = [
            label::MASTER_BY_PASSWORD,
            label::MASTER_BY_RECOVERY,
            label::FILE_BY_COLLECTION,
            label::FILE_TO_IDENTITY,
            label::FILE_BY_SPACE,
        ];
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                assert!(i == j || !b.starts_with(a));
            }
        }
    }

    #[test]
    fn lengths() {
        assert_eq!(SYMMETRIC_LEN, 82);
        assert_eq!(SEALED_LEN, 90);
    }
}
// SPDX-License-Identifier: Apache-2.0
