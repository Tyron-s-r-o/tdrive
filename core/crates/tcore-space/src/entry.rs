// SPDX-License-Identifier: Apache-2.0
//! Entries of an album's shared log (`shared-albums.md` §5).
//!
//! ```text
//! 0    4  magic "TDSE"
//! 4    1  version = 1
//! 5    1  kind
//! 6   16  space_id
//! 22   8  seq (u64 BE), 0 for the genesis entry, then +1
//! 30   4  key_version (u32 BE): the album key the body (or the item keys) use
//! 34  16  author account
//! 50  16  author device
//! 66  16  subject account (membership kinds; zero otherwise)
//! 82  32  prev_hash: chain hash of entry seq-1 (zero for genesis)
//! 114  4  body_len (u32 BE)
//! 118  …  body (JSON; encrypted kinds: nonce[24] ‖ XChaCha20-Poly1305(meta key, AAD = header))
//! end 64  Ed25519 by the author over "tdrive/v1/space/entry" ‖ header ‖ body
//!
//! chain hash = SHA-256("tdrive/v1/space/chain" ‖ the whole entry)
//! ```
//!
//! The header is in clear so the server can enforce who may append what (owner-only kinds,
//! membership effects on `subject`) and compare-and-swap on `seq` / `prev_hash`; every device
//! checks all of it again.

use tcore_crypto::hash::sha256;

use crate::identity::{AccountSigningKey, SigningPublicKey, label};
use crate::{SpaceError, SpaceId};

/// Header length.
pub const HEADER_LEN: usize = 118;
/// Largest body accepted.
pub const MAX_BODY: usize = 256 * 1024;
const MAGIC: &[u8; 4] = b"TDSE";

/// What an entry does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind {
    /// Creates the album: owner card and the owner's grant of key version 0. Owner only, seq 0.
    Genesis = 0x01,
    /// Adds `subject`: its card and grants of every key version so far. Owner only.
    AddMember = 0x02,
    /// Removes `subject` and starts a new key version granted to everyone else. Owner only.
    RemoveMember = 0x03,
    /// Starts a new key version for everyone (lost device). Owner only.
    Rotate = 0x04,
    /// The author (`subject` = author) leaves. Members only.
    Leave = 0x05,
    /// Closes the album; nothing may follow. Owner only.
    Close = 0x06,
    /// Album info (title). Owner only. Encrypted.
    SetInfo = 0x07,
    /// Sets `subject`'s permission in a shared folder (`read` or `edit`). Owner only; clear body
    /// so the server can enforce it too (`shared-folders.md` §4).
    SetPermission = 0x08,
    /// Adds an item (its signed manifest). Any member. Encrypted.
    AddItem = 0x10,
    /// A new version or new metadata of an item. Any member. Encrypted.
    EditItem = 0x11,
    /// Moves an item to the album trash. Any member. Encrypted.
    TrashItem = 0x12,
    /// Restores an item from the album trash. Owner only. Encrypted.
    RestoreItem = 0x13,
    /// Removes an item for everyone (owner deleted the photo or emptied the album trash). Owner
    /// only. Encrypted.
    PurgeItem = 0x14,
}

impl Kind {
    /// Decodes a kind byte.
    ///
    /// # Errors
    ///
    /// [`SpaceError::Invalid`] for an unknown kind.
    pub fn from_byte(b: u8) -> Result<Self, SpaceError> {
        Ok(match b {
            0x01 => Self::Genesis,
            0x02 => Self::AddMember,
            0x03 => Self::RemoveMember,
            0x04 => Self::Rotate,
            0x05 => Self::Leave,
            0x06 => Self::Close,
            0x07 => Self::SetInfo,
            0x08 => Self::SetPermission,
            0x10 => Self::AddItem,
            0x11 => Self::EditItem,
            0x12 => Self::TrashItem,
            0x13 => Self::RestoreItem,
            0x14 => Self::PurgeItem,
            _ => return Err(SpaceError::Invalid { what: "entry kind" }),
        })
    }

    /// Only the owner may write it.
    #[must_use]
    pub const fn owner_only(self) -> bool {
        !matches!(self, Self::Leave | Self::AddItem | Self::EditItem | Self::TrashItem)
    }

    /// Changes membership (the server applies `subject`).
    #[must_use]
    pub const fn membership(self) -> bool {
        matches!(
            self,
            Self::Genesis
                | Self::AddMember
                | Self::RemoveMember
                | Self::Rotate
                | Self::Leave
                | Self::Close
                | Self::SetPermission
        )
    }

    /// The body is encrypted under the album metadata key.
    #[must_use]
    pub const fn encrypted(self) -> bool {
        !self.membership()
    }
}

/// The clear header of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Kind.
    pub kind: Kind,
    /// Album.
    pub space: SpaceId,
    /// Position in the log.
    pub seq: u64,
    /// Key version of the body / items.
    pub key_version: u32,
    /// Author account.
    pub author: [u8; 16],
    /// Author device.
    pub device: [u8; 16],
    /// Subject account of a membership entry (zero otherwise).
    pub subject: [u8; 16],
    /// Chain hash of the previous entry.
    pub prev_hash: [u8; 32],
}

impl Header {
    /// The 118 header bytes for a body of `body_len` bytes.
    #[must_use]
    pub fn encode(&self, body_len: u32) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[..4].copy_from_slice(MAGIC);
        h[4] = 1;
        h[5] = self.kind as u8;
        h[6..22].copy_from_slice(&self.space);
        h[22..30].copy_from_slice(&self.seq.to_be_bytes());
        h[30..34].copy_from_slice(&self.key_version.to_be_bytes());
        h[34..50].copy_from_slice(&self.author);
        h[50..66].copy_from_slice(&self.device);
        h[66..82].copy_from_slice(&self.subject);
        h[82..114].copy_from_slice(&self.prev_hash);
        h[114..118].copy_from_slice(&body_len.to_be_bytes());
        h
    }

    fn decode(h: &[u8]) -> Result<(Self, u32), SpaceError> {
        let bad = |what| SpaceError::Invalid { what };
        if h.len() < HEADER_LEN || &h[..4] != MAGIC {
            return Err(bad("entry magic"));
        }
        if h[4] != 1 {
            return Err(bad("entry version"));
        }
        let arr16 = |r: std::ops::Range<usize>| -> [u8; 16] { h[r].try_into().unwrap_or([0; 16]) };
        let header = Self {
            kind: Kind::from_byte(h[5])?,
            space: arr16(6..22),
            seq: u64::from_be_bytes(h[22..30].try_into().map_err(|_| bad("seq"))?),
            key_version: u32::from_be_bytes(h[30..34].try_into().map_err(|_| bad("version"))?),
            author: arr16(34..50),
            device: arr16(50..66),
            subject: arr16(66..82),
            prev_hash: h[82..114].try_into().map_err(|_| bad("prev hash"))?,
        };
        let len = u32::from_be_bytes(h[114..118].try_into().map_err(|_| bad("length"))?);
        Ok((header, len))
    }
}

/// One entry: header, body, signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Header.
    pub header: Header,
    /// Body bytes as stored (ciphertext for encrypted kinds).
    pub body: Vec<u8>,
    /// Author's signature.
    pub signature: [u8; 64],
}

impl Entry {
    /// Builds and signs an entry. The author fields of `header` must be `key`'s account.
    ///
    /// # Errors
    ///
    /// [`SpaceError::Invalid`] for a body over [`MAX_BODY`] or a header naming another author.
    pub fn sign(
        header: Header,
        body: Vec<u8>,
        key: &AccountSigningKey,
    ) -> Result<Self, SpaceError> {
        if body.len() > MAX_BODY {
            return Err(SpaceError::Invalid { what: "entry body too large" });
        }
        if header.author != key.account() {
            return Err(SpaceError::Invalid { what: "author is not the signer" });
        }
        let len = u32::try_from(body.len()).map_err(|_| SpaceError::Invalid { what: "length" })?;
        let h = header.encode(len);
        let signature = key.sign(&[label::ENTRY, &h, &body]);
        Ok(Self { header, body, signature })
    }

    /// The wire / storage encoding.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let len = u32::try_from(self.body.len()).unwrap_or(u32::MAX);
        let mut out = Vec::with_capacity(HEADER_LEN + self.body.len() + 64);
        out.extend_from_slice(&self.header.encode(len));
        out.extend_from_slice(&self.body);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parses an entry. Does **not** verify the signature (the verifier needs the author's key).
    ///
    /// # Errors
    ///
    /// [`SpaceError::Invalid`] for malformed bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, SpaceError> {
        let (header, len) = Header::decode(bytes)?;
        let len = len as usize;
        if len > MAX_BODY || bytes.len() != HEADER_LEN + len + 64 {
            return Err(SpaceError::Invalid { what: "entry length" });
        }
        let body = bytes[HEADER_LEN..HEADER_LEN + len].to_vec();
        let signature: [u8; 64] = bytes[HEADER_LEN + len..]
            .try_into()
            .map_err(|_| SpaceError::Invalid { what: "signature" })?;
        Ok(Self { header, body, signature })
    }

    /// The header bytes as signed (also the AEAD associated data of an encrypted body).
    #[must_use]
    pub fn header_bytes(&self) -> [u8; HEADER_LEN] {
        self.header.encode(u32::try_from(self.body.len()).unwrap_or(u32::MAX))
    }

    /// Verifies the author's signature.
    ///
    /// # Errors
    ///
    /// [`SpaceError::BadSignature`].
    pub fn verify(&self, author_key: &SigningPublicKey) -> Result<(), SpaceError> {
        author_key.verify(&[label::ENTRY, &self.header_bytes(), &self.body], &self.signature)
    }

    /// The chain hash of this entry.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        sha256(&[label::CHAIN, &self.encode()])
    }
}

/// The owner's signed statement of the log head (`shared-albums.md` §5.4): stops a server from
/// hiding new entries for long without the members noticing, and from presenting a different
/// head than the owner's. Written to the server and to `spaces/<id>/head` on the owner's box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedHead {
    /// Album.
    pub space: SpaceId,
    /// Sequence of the head entry.
    pub seq: u64,
    /// Chain hash of the head entry.
    pub hash: [u8; 32],
    /// When the owner signed it (Unix ms).
    pub issued_ms: u64,
    /// Owner's signature.
    pub signature: [u8; 64],
}

/// Length of an encoded signed head.
pub const HEAD_LEN: usize = 16 + 8 + 32 + 8 + 64;

impl SignedHead {
    /// Signs a head.
    #[must_use]
    pub fn sign(
        space: SpaceId,
        seq: u64,
        hash: [u8; 32],
        issued_ms: u64,
        owner: &AccountSigningKey,
    ) -> Self {
        let signature =
            owner.sign(&[label::HEAD, &space, &seq.to_be_bytes(), &hash, &issued_ms.to_be_bytes()]);
        Self { space, seq, hash, issued_ms, signature }
    }

    /// Verifies the signature with the owner's key.
    ///
    /// # Errors
    ///
    /// [`SpaceError::BadSignature`].
    pub fn verify(&self, owner: &SigningPublicKey) -> Result<(), SpaceError> {
        owner.verify(
            &[
                label::HEAD,
                &self.space,
                &self.seq.to_be_bytes(),
                &self.hash,
                &self.issued_ms.to_be_bytes(),
            ],
            &self.signature,
        )
    }

    /// Encoding.
    #[must_use]
    pub fn encode(&self) -> [u8; HEAD_LEN] {
        let mut out = [0u8; HEAD_LEN];
        out[..16].copy_from_slice(&self.space);
        out[16..24].copy_from_slice(&self.seq.to_be_bytes());
        out[24..56].copy_from_slice(&self.hash);
        out[56..64].copy_from_slice(&self.issued_ms.to_be_bytes());
        out[64..].copy_from_slice(&self.signature);
        out
    }

    /// Decoding (no verification).
    ///
    /// # Errors
    ///
    /// [`SpaceError::Invalid`] for a wrong length.
    pub fn decode(b: &[u8]) -> Result<Self, SpaceError> {
        let b: &[u8; HEAD_LEN] =
            b.try_into().map_err(|_| SpaceError::Invalid { what: "head length" })?;
        let mut space = [0u8; 16];
        space.copy_from_slice(&b[..16]);
        let mut seq = [0u8; 8];
        seq.copy_from_slice(&b[16..24]);
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&b[24..56]);
        let mut ms = [0u8; 8];
        ms.copy_from_slice(&b[56..64]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&b[64..]);
        Ok(Self {
            space,
            seq: u64::from_be_bytes(seq),
            hash,
            issued_ms: u64::from_be_bytes(ms),
            signature,
        })
    }
}
