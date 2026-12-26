//! The share record (`shares.md` §8): a sealed metadata object, purpose `0x06`, under the
//! account's object key, kept opaque by the server so every device of the sender can list,
//! copy, extend, revoke and clean up its links.
//!
//! ```text
//!  0   1  record version = 1
//!  1  32  secret
//! 33  32  signing key seed (Ed25519)
//! 65   1  kind: 1 photos, 2 files
//! 66   1  flags: bit 0 = originals included; other bits 0
//! 67   8  created, unix seconds (u64 BE)
//! 75   8  requested expiry, unix seconds (u64 BE)
//! 83  16  manifest object id
//! 99   2  title length t (u16 BE, ≤ 200)
//! 101  t  title, UTF-8
//!  …   2  item reference count c (u16 BE, ≤ 1 000)
//!  …  17·c  item references in manifest order: ref type u8 ‖ id[16]
//! ```

use std::fmt;

use tcore_crypto::rng::SecureRandom;
use tcore_crypto::{AccountId, MetadataKey, ObjectId};
use tcore_format::envelope::{self, ObjectContext};
use zeroize::Zeroizing;

use crate::link::Kind;
use crate::manifest::{MAX_ITEMS, MAX_TITLE};
use crate::{ShareError, ShareId, ShareSecret, ShareSigningKey};

/// Record version written and read by this build.
pub const RECORD_VERSION: u8 = 1;
/// Ref type: a drive file or folder node id.
pub const REF_DRIVE_NODE: u8 = 1;
/// Ref type: a photo asset id (`photos.md` §2).
pub const REF_PHOTO_ASSET: u8 = 2;

const FLAG_ORIGINALS: u8 = 0x01;
const FIXED_LEN: usize = 101;

/// A reference from a manifest item to the sender's library (never in the manifest).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItemRef {
    /// [`REF_DRIVE_NODE`], [`REF_PHOTO_ASSET`] or a type this build treats as opaque.
    pub ref_type: u8,
    /// The id.
    pub id: [u8; 16],
}

/// The decoded share record.
pub struct ShareRecord {
    /// The link's secret.
    pub secret: ShareSecret,
    /// The share's signing key.
    pub signing: ShareSigningKey,
    /// The kind.
    pub kind: Kind,
    /// Whether originals are included.
    pub originals: bool,
    /// Creation time, unix seconds.
    pub created: u64,
    /// Requested expiry, unix seconds (the server's value is authoritative).
    pub requested_expiry: u64,
    /// The manifest object id.
    pub manifest_object_id: ObjectId,
    /// The title (empty for none).
    pub title: String,
    /// One reference per manifest item, in manifest order.
    pub refs: Vec<ItemRef>,
}

impl fmt::Debug for ShareRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareRecord")
            .field("share_id", &self.share_id())
            .field("kind", &self.kind)
            .field("originals", &self.originals)
            .field("created", &self.created)
            .field("requested_expiry", &self.requested_expiry)
            .field("manifest_object_id", &self.manifest_object_id)
            .field("refs", &self.refs.len())
            .finish_non_exhaustive()
    }
}

const fn invalid(what: &'static str) -> ShareError {
    ShareError::Invalid { what }
}

impl ShareRecord {
    /// The share id (hash of the signing key's public key).
    #[must_use]
    pub fn share_id(&self) -> ShareId {
        self.signing.share_id()
    }

    /// The plaintext of §8.
    ///
    /// # Errors
    ///
    /// [`ShareError::TooLarge`] for a title over 200 bytes or more than 1 000 references.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ShareError> {
        if self.title.len() > MAX_TITLE {
            return Err(ShareError::TooLarge { what: "record title" });
        }
        if self.refs.len() > MAX_ITEMS {
            return Err(ShareError::TooLarge { what: "record references" });
        }
        let mut out = Zeroizing::new(Vec::with_capacity(
            FIXED_LEN + self.title.len() + 2 + 17 * self.refs.len(),
        ));
        out.push(RECORD_VERSION);
        out.extend_from_slice(self.secret.expose_secret());
        out.extend_from_slice(self.signing.expose_seed());
        out.push(self.kind.record_byte());
        out.push(if self.originals { FLAG_ORIGINALS } else { 0 });
        out.extend_from_slice(&self.created.to_be_bytes());
        out.extend_from_slice(&self.requested_expiry.to_be_bytes());
        out.extend_from_slice(self.manifest_object_id.as_bytes());
        // Both lengths were checked above, so they fit in a u16.
        out.extend_from_slice(&u16::try_from(self.title.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(self.title.as_bytes());
        out.extend_from_slice(&u16::try_from(self.refs.len()).unwrap_or(u16::MAX).to_be_bytes());
        for r in &self.refs {
            out.push(r.ref_type);
            out.extend_from_slice(&r.id);
        }
        Ok(out)
    }

    /// Decodes the plaintext of the record of share `share_id`.
    ///
    /// # Errors
    ///
    /// [`ShareError::NewerVersion`] for another record version; [`ShareError::Invalid`] for
    /// unknown flag bits, a kind other than 1 or 2, lengths over the limits, invalid UTF-8,
    /// a signing key that does not hash to `share_id`, or any byte after the last reference.
    pub fn decode(bytes: &[u8], share_id: &ShareId) -> Result<Self, ShareError> {
        let at = |r: std::ops::Range<usize>| bytes.get(r).ok_or(invalid("record truncated"));
        let version = *bytes.first().ok_or(invalid("record truncated"))?;
        if version != RECORD_VERSION {
            return Err(ShareError::NewerVersion);
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(at(1..33)?);
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(at(33..65)?);
        let kind = match at(65..66)?[0] {
            1 => Kind::Photos,
            2 => Kind::Files,
            _ => return Err(invalid("record kind")),
        };
        let flags = at(66..67)?[0];
        if flags & !FLAG_ORIGINALS != 0 {
            return Err(invalid("record flags"));
        }
        let u64_at = |o: usize| -> Result<u64, ShareError> {
            let mut b = [0u8; 8];
            b.copy_from_slice(at(o..o + 8)?);
            Ok(u64::from_be_bytes(b))
        };
        let created = u64_at(67)?;
        let requested_expiry = u64_at(75)?;
        let manifest_object_id = ObjectId::from_slice(at(83..99)?)?;
        let t = usize::from(u16::from_be_bytes([at(99..100)?[0], at(100..101)?[0]]));
        if t > MAX_TITLE {
            return Err(invalid("record title length"));
        }
        let title = std::str::from_utf8(at(FIXED_LEN..FIXED_LEN + t)?)
            .map_err(|_| invalid("record title UTF-8"))?
            .to_owned();
        let o = FIXED_LEN + t;
        let c = usize::from(u16::from_be_bytes([at(o..o + 1)?[0], at(o + 1..o + 2)?[0]]));
        if c > MAX_ITEMS {
            return Err(invalid("record reference count"));
        }
        let refs_start = o + 2;
        if bytes.len() != refs_start + 17 * c {
            return Err(invalid("record length"));
        }
        let refs = bytes[refs_start..]
            .as_chunks::<17>()
            .0
            .iter()
            .map(|r| {
                let mut id = [0u8; 16];
                id.copy_from_slice(&r[1..]);
                ItemRef { ref_type: r[0], id }
            })
            .collect();
        let signing = ShareSigningKey::from_seed(*seed);
        if signing.share_id() != *share_id {
            return Err(ShareError::ShareIdMismatch);
        }
        Ok(Self {
            secret: ShareSecret::from_bytes(*secret),
            signing,
            kind,
            originals: flags & FLAG_ORIGINALS != 0,
            created,
            requested_expiry,
            manifest_object_id,
            title,
            refs,
        })
    }

    /// Seals the record for `account` at `record_version` (1 at creation, `expected_version +
    /// 1` on `PATCH`).
    ///
    /// # Errors
    ///
    /// As [`ShareRecord::encode`]; [`ShareError::Format`] past 32 768 bytes or for a failed
    /// random source.
    pub fn seal(
        &self,
        key: &MetadataKey,
        account: &AccountId,
        record_version: u64,
        rng: &mut impl SecureRandom,
    ) -> Result<Vec<u8>, ShareError> {
        let plaintext = self.encode()?;
        let context = context(account, &self.share_id(), record_version);
        Ok(envelope::seal(key, &context, &plaintext, rng)?)
    }

    /// Opens the record of share `share_id` served at `record_version`.
    ///
    /// # Errors
    ///
    /// [`ShareError::Format`] for a record of another share, account or version, or tampered;
    /// as [`ShareRecord::decode`].
    pub fn open(
        key: &MetadataKey,
        account: &AccountId,
        share_id: &ShareId,
        record_version: u64,
        sealed: &[u8],
    ) -> Result<Self, ShareError> {
        let context = context(account, share_id, record_version);
        let plaintext = Zeroizing::new(envelope::open(key, &context, sealed)?);
        Self::decode(&plaintext, share_id)
    }
}

fn context(account: &AccountId, share_id: &ShareId, version: u64) -> ObjectContext {
    ObjectContext::ShareRecord { account: *account, share: *share_id.as_bytes(), version }
}
// SPDX-License-Identifier: Apache-2.0
