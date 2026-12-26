//! Pack blobs: many small entries (files under 128 KiB, thumbnails) in one blob.
//!
//! ```text
//! pack  = object header (8 bytes, kind 0x02) ‖ entry ‖ entry ‖ …      (no index, no framing)
//! entry = salt (32, random) ‖ XChaCha20-Poly1305(key, nonce, aad, plaintext) ‖ tag (16)
//!
//! okm        = HKDF-SHA256(ikm = entry key, salt = salt,
//!                          info = "tdrive/v1/pack-entry" ‖ object_id), 56 bytes
//! key, nonce = okm[0..32], okm[32..56]
//! aad        = "tdrive/v1/pack-entry" ‖ object_id
//! ```
//!
//! Each entry has its own key (a file key, wrapped by the collection key like any other)
//! and is addressed by `(pack blob id, offset, length)` recorded in the encrypted metadata.
//! An entry depends on nothing else in the pack, so it is read with one ranged read and
//! packs can be compacted by copying entry bytes into a new pack — on the server side with
//! `copy-data` — without re-encryption. Without framing, the pack's bytes do not reveal
//! where entries start; the storage provider learns entry sizes only from ranged reads.

use std::ops::Range;

use tcore_crypto::aead::TAG_LEN;
use tcore_crypto::header::{HEADER_LEN, ObjectHeader, ObjectKind};
use tcore_crypto::kdf::{derive_aead, label};
use tcore_crypto::rng::{SecureRandom, random_array};
use tcore_crypto::{CryptoError, FileKey, ObjectId};

use crate::FormatError;

/// Files smaller than this are packed.
pub const SMALL_FILE_THRESHOLD: u64 = 128 * 1024;
/// Packs are closed once they reach this size (target 16–64 MiB).
pub const TARGET_PACK_SIZE: u64 = 32 << 20;
/// Length of the pack header.
pub const PACK_HEADER_LEN: usize = HEADER_LEN;
/// Length of an entry's salt.
pub const ENTRY_SALT_LEN: usize = 32;
/// Bytes an entry adds to its plaintext.
pub const ENTRY_OVERHEAD: usize = ENTRY_SALT_LEN + TAG_LEN;
/// Largest entry plaintext (one block): bounds the memory of a reader.
pub const MAX_ENTRY_PLAINTEXT: usize = 1 << 20;

/// The 8-byte header that starts every pack blob.
#[must_use]
pub fn pack_header() -> [u8; PACK_HEADER_LEN] {
    ObjectHeader::current(ObjectKind::Pack).encode()
}

/// Validates the header at the start of a pack blob.
///
/// # Errors
///
/// Object-header errors as [`FormatError::Crypto`].
pub fn check_pack_header(bytes: &[u8]) -> Result<ObjectHeader, FormatError> {
    Ok(ObjectHeader::decode_kind(bytes, ObjectKind::Pack)?)
}

fn entry_aad(object_id: &ObjectId) -> Vec<u8> {
    [label::PACK_ENTRY, object_id.as_bytes()].concat()
}

/// Encrypts one entry. Use a fresh key per entry (`FileKey::generate`).
///
/// # Errors
///
/// [`FormatError::TooLarge`] above [`MAX_ENTRY_PLAINTEXT`]; random-source failures.
pub fn seal_entry(
    key: &FileKey,
    object_id: &ObjectId,
    plaintext: &[u8],
    rng: &mut impl SecureRandom,
) -> Result<Vec<u8>, FormatError> {
    if plaintext.len() > MAX_ENTRY_PLAINTEXT {
        return Err(FormatError::TooLarge { limit: MAX_ENTRY_PLAINTEXT });
    }
    let salt: [u8; ENTRY_SALT_LEN] = random_array(rng)?;
    let mut nonce = [0u8; 24];
    let cipher = derive_aead(key, &salt, &[label::PACK_ENTRY, object_id.as_bytes()], &mut nonce)?;
    let mut out = Vec::with_capacity(ENTRY_OVERHEAD + plaintext.len());
    out.extend_from_slice(&salt);
    let mut body = zeroize::Zeroizing::new(plaintext.to_vec());
    cipher.seal_in_place(&nonce, &entry_aad(object_id), &mut body)?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decrypts one entry (the bytes at its offset and length).
///
/// # Errors
///
/// [`FormatError::Malformed`] if shorter than [`ENTRY_OVERHEAD`] or longer than an entry
/// can be; [`FormatError::Crypto`] with [`CryptoError::AuthenticationFailed`] for a wrong
/// key, object id, range or tampered bytes.
pub fn open_entry(
    key: &FileKey,
    object_id: &ObjectId,
    entry: &[u8],
) -> Result<Vec<u8>, FormatError> {
    if entry.len() < ENTRY_OVERHEAD || entry.len() > ENTRY_OVERHEAD + MAX_ENTRY_PLAINTEXT {
        return Err(FormatError::Malformed { what: "pack entry length" });
    }
    let (salt, body) = entry.split_at(ENTRY_SALT_LEN);
    let mut nonce = [0u8; 24];
    let cipher = derive_aead(key, salt, &[label::PACK_ENTRY, object_id.as_bytes()], &mut nonce)?;
    let mut buffer = body.to_vec();
    cipher
        .open_in_place(&nonce, &entry_aad(object_id), &mut buffer)
        .map_err(|_| FormatError::Crypto(CryptoError::AuthenticationFailed))?;
    Ok(buffer)
}

/// Where an entry lives in its pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PackEntryRef {
    /// Byte offset of the entry within the pack blob.
    pub offset: u64,
    /// Length of the entry in bytes (plaintext + [`ENTRY_OVERHEAD`]).
    pub length: u32,
}

impl PackEntryRef {
    /// The byte range to read from the pack blob.
    #[must_use]
    pub fn range(self) -> Range<u64> {
        self.offset..self.offset.saturating_add(u64::from(self.length))
    }

    /// The entry's bytes within a pack held in memory.
    ///
    /// # Errors
    ///
    /// [`FormatError::Malformed`] if the range overlaps the header or lies outside the pack.
    pub fn slice(self, pack: &[u8]) -> Result<&[u8], FormatError> {
        const OUTSIDE: FormatError = FormatError::Malformed { what: "entry outside the pack" };
        let start = usize::try_from(self.offset).map_err(|_| OUTSIDE)?;
        let end = start.checked_add(self.length as usize).ok_or(OUTSIDE)?;
        if start < PACK_HEADER_LEN {
            return Err(OUTSIDE);
        }
        pack.get(start..end).ok_or(OUTSIDE)
    }
}

/// Tracks offsets while a pack is written. Holds no data: the caller appends the returned
/// bytes to the pack blob (after [`pack_header`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackBuilder {
    len: u64,
}

impl Default for PackBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl PackBuilder {
    /// A builder for a new pack; the pack starts with [`pack_header`].
    #[must_use]
    pub const fn new() -> Self {
        Self { len: PACK_HEADER_LEN as u64 }
    }

    /// Encrypts an entry and returns where it will live and the bytes to append.
    ///
    /// # Errors
    ///
    /// As [`seal_entry`].
    pub fn append(
        &mut self,
        key: &FileKey,
        object_id: &ObjectId,
        plaintext: &[u8],
        rng: &mut impl SecureRandom,
    ) -> Result<(PackEntryRef, Vec<u8>), FormatError> {
        let bytes = seal_entry(key, object_id, plaintext, rng)?;
        let length = u32::try_from(bytes.len())
            .map_err(|_| FormatError::TooLarge { limit: MAX_ENTRY_PLAINTEXT })?;
        let entry = PackEntryRef { offset: self.len, length };
        self.len += u64::from(length);
        Ok((entry, bytes))
    }

    /// Current length of the pack blob.
    #[must_use]
    pub const fn len(self) -> u64 {
        self.len
    }

    /// Whether the pack holds no entry yet.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.len == PACK_HEADER_LEN as u64
    }

    /// Whether the pack has reached [`TARGET_PACK_SIZE`] and should be closed.
    #[must_use]
    pub const fn is_full(self) -> bool {
        self.len >= TARGET_PACK_SIZE
    }
}
// SPDX-License-Identifier: Apache-2.0
