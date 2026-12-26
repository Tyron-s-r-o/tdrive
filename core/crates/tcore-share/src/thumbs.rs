//! The thumbnail pack (`shares.md` §7).
//!
//! `t-<n>` is a pack blob (`objects.md` §1): object header kind `0x02`, then entries, no index.
//! The thumbnail of item `i` is one pack entry sealed with the thumbnail entry key of
//! `(share_id, manifest_object_id, i)` and pack-entry object id = `manifest_object_id`, with a
//! fresh random salt. Readers compare the entry's SHA-256 with the signed `thumb.sha256`
//! before opening it.

use tcore_crypto::ObjectId;
use tcore_crypto::hash::sha256;
use tcore_crypto::rng::SecureRandom;
use tcore_format::pack::{self, ENTRY_OVERHEAD, PACK_HEADER_LEN, TARGET_PACK_SIZE};
use zeroize::Zeroizing;

use crate::manifest::{MAX_PACK, THUMB_ENTRY_LEN, ThumbRef};
use crate::{ShareError, ShareKeys};

/// Largest thumbnail plaintext (256 KiB, §6.7).
pub const MAX_THUMB_PLAINTEXT: usize = 256 * 1024;

/// Bytes to append to pack `pack` (it starts with the pack header if `bytes` begins a new
/// pack) and the item's `thumb` field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThumbAppend {
    /// Pack number `n` of `t-<n>`.
    pub pack: u32,
    /// Bytes to append to `t-<n>`.
    pub bytes: Vec<u8>,
    /// The item's `thumb` field.
    pub thumb: ThumbRef,
}

/// Writes thumbnail packs for one manifest. Holds no thumbnail data: each call returns the
/// bytes to append, so a sender streams packs to files. Packs are closed at 32 MiB.
#[derive(Debug)]
pub struct ThumbPacker {
    keys: ShareKeys,
    object_id: ObjectId,
    pack: u32,
    len: u64,
}

impl ThumbPacker {
    /// A packer for manifest object `object_id` of the share `keys` opens.
    #[must_use]
    pub fn new(keys: &ShareKeys, object_id: ObjectId) -> Self {
        Self { keys: keys.clone(), object_id, pack: 0, len: 0 }
    }

    /// Seals the thumbnail of item `item_index`.
    ///
    /// # Errors
    ///
    /// [`ShareError::TooLarge`] for an empty or over-256-KiB thumbnail or past pack 9999;
    /// random-source failures.
    pub fn add(
        &mut self,
        item_index: u32,
        jpeg: &[u8],
        rng: &mut impl SecureRandom,
    ) -> Result<ThumbAppend, ShareError> {
        if jpeg.is_empty() || jpeg.len() > MAX_THUMB_PLAINTEXT {
            return Err(ShareError::TooLarge { what: "thumbnail" });
        }
        if self.len >= TARGET_PACK_SIZE {
            if self.pack == MAX_PACK {
                return Err(ShareError::TooLarge { what: "thumbnail packs" });
            }
            self.pack += 1;
            self.len = 0;
        }
        let mut bytes = Vec::new();
        if self.len == 0 {
            bytes.extend_from_slice(&pack::pack_header());
            self.len = PACK_HEADER_LEN as u64;
        }
        let key = self.keys.thumb_key(&self.object_id, item_index);
        let entry = pack::seal_entry(&key, &self.object_id, jpeg, rng)?;
        let length =
            u32::try_from(entry.len()).map_err(|_| ShareError::TooLarge { what: "thumbnail" })?;
        let thumb =
            ThumbRef { pack: self.pack, offset: self.len, length, sha256: sha256(&[&entry]) };
        self.len += u64::from(length);
        bytes.extend_from_slice(&entry);
        Ok(ThumbAppend { pack: self.pack, bytes, thumb })
    }
}

/// Opens the thumbnail of item `item_index` from its pack entry bytes (the range `thumb`
/// names), after checking the length and the signed SHA-256.
///
/// # Errors
///
/// [`ShareError::HashMismatch`] for other bytes than the manifest pins (checked before any
/// decryption); [`ShareError::Format`] if the entry does not open for this item, manifest and
/// share.
pub fn open_thumb(
    keys: &ShareKeys,
    manifest_object_id: &ObjectId,
    item_index: u32,
    thumb: &ThumbRef,
    entry: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ShareError> {
    if !THUMB_ENTRY_LEN.contains(&thumb.length) || entry.len() != thumb.length as usize {
        return Err(ShareError::HashMismatch { what: "thumbnail entry length" });
    }
    if sha256(&[entry]) != thumb.sha256 {
        return Err(ShareError::HashMismatch { what: "thumbnail entry" });
    }
    let key = keys.thumb_key(manifest_object_id, item_index);
    let plain = Zeroizing::new(pack::open_entry(&key, manifest_object_id, entry)?);
    if plain.len() + ENTRY_OVERHEAD != entry.len() || plain.len() > MAX_THUMB_PLAINTEXT {
        return Err(ShareError::Invalid { what: "thumbnail length" });
    }
    Ok(plain)
}
// SPDX-License-Identifier: Apache-2.0
