//! Segment header and the per-block AEAD.
//!
//! ```text
//! segment header (52 bytes)
//! 0   8  object header: "TDRV", major 1, minor 0, kind 0x01, flags 0
//! 8   4  block_size      u32 BE
//! 12  4  segment_blocks  u32 BE
//! 16  4  segment_index   u32 BE
//! 20 32  salt            random, fresh for every segment blob written
//!
//! okm          = HKDF-SHA256(ikm = file_key, salt = salt,
//!                            info = "tdrive/v1/content" ‖ file_id ‖ segment_index (u32 BE))
//! segment_key  = okm[0..32]
//! nonce_prefix = okm[32..48]
//! nonce(b)     = nonce_prefix ‖ segment_index (u32 BE) ‖ b (u32 BE)                 24 bytes
//! aad(b)       = header (52) ‖ file_id (16) ‖ b (u32 BE) ‖ last (0x00 | 0x01)        73 bytes
//! ```
//!
//! The AAD binds the format version, parameters, segment index and salt (the header), the
//! file, the block position and whether the block ends the file. A block therefore decrypts
//! only at its own position in its own segment of its own file version, and the reader
//! learns from the AAD whether the stream may end after it.
//!
//! The random salt gives every segment blob its own key and nonces, so re-uploading a
//! segment from scratch never reuses a nonce even with the same file key. Continuing a
//! partly uploaded segment reuses its stored header and must encrypt the same plaintext.

use std::fmt;

use tcore_crypto::aead::{AeadKey, TAG_LEN};
use tcore_crypto::header::{ObjectHeader, ObjectKind};
use tcore_crypto::kdf::{derive_aead, label};
use tcore_crypto::rng::{SecureRandom, random_array};
use tcore_crypto::{FileId, FileKey};

use super::{ContentLayout, ContentParams, HEADER_LEN};
use crate::FormatError;

/// Length of the random salt in a segment header.
pub const SALT_LEN: usize = 32;
const AAD_LEN: usize = HEADER_LEN + 16 + 4 + 1;

/// A decoded segment header.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SegmentHeader {
    object: ObjectHeader,
    params: ContentParams,
    segment_index: u32,
    salt: [u8; SALT_LEN],
}

impl SegmentHeader {
    /// A header for a new segment blob, with a fresh random salt.
    ///
    /// # Errors
    ///
    /// [`FormatError::Crypto`] if the random source fails.
    pub fn new(
        params: ContentParams,
        segment_index: u32,
        rng: &mut impl SecureRandom,
    ) -> Result<Self, FormatError> {
        Ok(Self {
            object: ObjectHeader::current(ObjectKind::ContentSegment),
            params,
            segment_index,
            salt: random_array(rng)?,
        })
    }

    /// Decodes the header at the start of a segment blob.
    ///
    /// # Errors
    ///
    /// [`FormatError::Truncated`] if shorter than [`HEADER_LEN`]; object-header errors
    /// ([`FormatError::Crypto`]); [`FormatError::InvalidParams`].
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let Some(bytes) = bytes.get(..HEADER_LEN) else {
            return Err(FormatError::Truncated);
        };
        let object = ObjectHeader::decode_kind(bytes, ObjectKind::ContentSegment)?;
        let field = |at: usize| {
            u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let params = ContentParams::new(field(8), field(12))?;
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[20..HEADER_LEN]);
        Ok(Self { object, params, segment_index: field(16), salt })
    }

    /// The 52 header bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..8].copy_from_slice(&self.object.encode());
        out[8..12].copy_from_slice(&self.params.block_size().to_be_bytes());
        out[12..16].copy_from_slice(&self.params.segment_blocks().to_be_bytes());
        out[16..20].copy_from_slice(&self.segment_index.to_be_bytes());
        out[20..].copy_from_slice(&self.salt);
        out
    }

    /// Block and segment sizes.
    #[must_use]
    pub const fn params(&self) -> ContentParams {
        self.params
    }

    /// Index of this segment within the file.
    #[must_use]
    pub const fn segment_index(&self) -> u32 {
        self.segment_index
    }

    /// The random salt.
    #[must_use]
    pub const fn salt(&self) -> [u8; SALT_LEN] {
        self.salt
    }

    /// The object header (format version of the writer).
    #[must_use]
    pub const fn object_header(&self) -> ObjectHeader {
        self.object
    }
}

impl fmt::Debug for SegmentHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SegmentHeader")
            .field("version", &(self.object.major, self.object.minor))
            .field("params", &self.params)
            .field("segment_index", &self.segment_index)
            .finish_non_exhaustive()
    }
}

/// Encrypts and decrypts the blocks of one segment. Stateless per block: any block can be
/// sealed or opened in any order, which gives random access and resume.
pub struct SegmentCipher {
    key: AeadKey,
    nonce_prefix: [u8; 16],
    header: [u8; HEADER_LEN],
    file_id: FileId,
    segment_index: u32,
    params: ContentParams,
}

impl SegmentCipher {
    /// Derives the segment key from the file key and the segment header.
    ///
    /// # Errors
    ///
    /// Never in practice ([`FormatError::Crypto`] for an impossible HKDF length).
    pub fn new(
        file_key: &FileKey,
        file_id: &FileId,
        header: &SegmentHeader,
    ) -> Result<Self, FormatError> {
        let mut nonce_prefix = [0u8; 16];
        let key = derive_aead(
            file_key,
            &header.salt,
            &[label::CONTENT, file_id.as_bytes(), &header.segment_index.to_be_bytes()],
            &mut nonce_prefix,
        )?;
        Ok(Self {
            key,
            nonce_prefix,
            header: header.encode(),
            file_id: *file_id,
            segment_index: header.segment_index,
            params: header.params,
        })
    }

    /// The segment's header bytes.
    #[must_use]
    pub const fn header_bytes(&self) -> &[u8; HEADER_LEN] {
        &self.header
    }

    fn nonce(&self, block: u32) -> [u8; 24] {
        let mut nonce = [0u8; 24];
        nonce[..16].copy_from_slice(&self.nonce_prefix);
        nonce[16..20].copy_from_slice(&self.segment_index.to_be_bytes());
        nonce[20..].copy_from_slice(&block.to_be_bytes());
        nonce
    }

    fn aad(&self, block: u32, last: bool) -> [u8; AAD_LEN] {
        let mut aad = [0u8; AAD_LEN];
        aad[..HEADER_LEN].copy_from_slice(&self.header);
        aad[HEADER_LEN..HEADER_LEN + 16].copy_from_slice(self.file_id.as_bytes());
        aad[HEADER_LEN + 16..HEADER_LEN + 20].copy_from_slice(&block.to_be_bytes());
        aad[AAD_LEN - 1] = u8::from(last);
        aad
    }

    fn check_plaintext(&self, block: u32, last: bool, len: usize) -> Result<(), FormatError> {
        if block >= self.params.segment_blocks() {
            return Err(FormatError::InvalidBlock { what: "block index outside the segment" });
        }
        let full = self.params.block_size() as usize;
        if len > full {
            return Err(FormatError::InvalidBlock { what: "block longer than the block size" });
        }
        if !last && len != full {
            return Err(FormatError::InvalidBlock { what: "only the last block may be short" });
        }
        if len == 0 && (self.segment_index, block) != (0, 0) {
            return Err(FormatError::InvalidBlock {
                what: "only an empty file has an empty block",
            });
        }
        Ok(())
    }

    /// Encrypts block `block` in place: `buffer` holds the plaintext and receives
    /// ciphertext ‖ tag. `last` marks the file's final block.
    ///
    /// # Errors
    ///
    /// [`FormatError::InvalidBlock`] if the index is outside the segment, a non-final block
    /// is not full, a block is too long, or an empty block is not the only block of the file.
    pub fn seal_block_in_place(
        &self,
        block: u32,
        last: bool,
        buffer: &mut Vec<u8>,
    ) -> Result<(), FormatError> {
        self.check_plaintext(block, last, buffer.len())?;
        self.key.seal_in_place(&self.nonce(block), &self.aad(block, last), buffer)?;
        Ok(())
    }

    /// Encrypts block `block`; returns ciphertext ‖ tag.
    ///
    /// # Errors
    ///
    /// As [`SegmentCipher::seal_block_in_place`].
    pub fn seal_block(
        &self,
        block: u32,
        last: bool,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, FormatError> {
        let mut buffer = Vec::with_capacity(plaintext.len() + TAG_LEN);
        buffer.extend_from_slice(plaintext);
        self.seal_block_in_place(block, last, &mut buffer)?;
        Ok(buffer)
    }

    /// Decrypts block `block` in place: `buffer` holds ciphertext ‖ tag and receives the
    /// plaintext.
    ///
    /// # Errors
    ///
    /// [`FormatError::InvalidBlock`] for an impossible length,
    /// [`FormatError::BlockAuthenticationFailed`] if the block does not authenticate at this
    /// position with this `last` flag.
    pub fn open_block_in_place(
        &self,
        block: u32,
        last: bool,
        buffer: &mut Vec<u8>,
    ) -> Result<(), FormatError> {
        let plain_len = buffer
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(FormatError::InvalidBlock { what: "ciphertext shorter than a tag" })?;
        if plain_len > self.params.block_size() as usize {
            return Err(FormatError::InvalidBlock { what: "ciphertext longer than a block" });
        }
        if block >= self.params.segment_blocks() {
            return Err(FormatError::InvalidBlock { what: "block index outside the segment" });
        }
        self.key.open_in_place(&self.nonce(block), &self.aad(block, last), buffer).map_err(
            |_| FormatError::BlockAuthenticationFailed { segment: self.segment_index, block },
        )?;
        // An authentic block was written by a conforming encoder, but check the shape anyway.
        self.check_plaintext(block, last, buffer.len())
    }

    /// Decrypts block `block`.
    ///
    /// # Errors
    ///
    /// As [`SegmentCipher::open_block_in_place`].
    pub fn open_block(
        &self,
        block: u32,
        last: bool,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, FormatError> {
        let mut buffer = ciphertext.to_vec();
        self.open_block_in_place(block, last, &mut buffer)?;
        Ok(buffer)
    }

    /// Decrypts a block of a file of known length (random access): the layout says whether
    /// it is the last block and how long it must be.
    ///
    /// # Errors
    ///
    /// [`FormatError::ParamsMismatch`] if the layout's parameters differ from the header's,
    /// [`FormatError::InvalidBlock`] if the block does not exist in the layout or the
    /// ciphertext has the wrong length, otherwise as [`SegmentCipher::open_block`].
    pub fn open_block_in_layout(
        &self,
        layout: &ContentLayout,
        block: u32,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, FormatError> {
        if layout.params() != self.params {
            return Err(FormatError::ParamsMismatch);
        }
        let expected = layout
            .block_plaintext_len(self.segment_index, block)
            .ok_or(FormatError::InvalidBlock { what: "block outside the file" })?;
        if ciphertext.len() != expected as usize + TAG_LEN {
            return Err(FormatError::InvalidBlock {
                what: "ciphertext length does not match the layout",
            });
        }
        self.open_block(block, layout.is_last_block(self.segment_index, block), ciphertext)
    }

    /// Decrypts a block whose position in the file is unknown to the caller, trying both
    /// values of the last-block flag. Returns the plaintext and whether the block is the
    /// file's last.
    ///
    /// # Errors
    ///
    /// As [`SegmentCipher::open_block`].
    pub fn open_block_detect_last(
        &self,
        block: u32,
        ciphertext: &[u8],
    ) -> Result<(Vec<u8>, bool), FormatError> {
        match self.open_block(block, false, ciphertext) {
            Ok(plain) => Ok((plain, false)),
            Err(FormatError::BlockAuthenticationFailed { .. }) => {
                self.open_block(block, true, ciphertext).map(|plain| (plain, true))
            }
            Err(e) => Err(e),
        }
    }
}

impl fmt::Debug for SegmentCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SegmentCipher")
            .field("file_id", &self.file_id)
            .field("segment_index", &self.segment_index)
            .field("params", &self.params)
            .field("key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl SegmentCipher {
    /// [`SegmentCipher::new`] for a reader that knows which segment it asked for: refuses a
    /// header that names another segment, so a storage provider cannot swap two segment blobs
    /// of one file under random access.
    ///
    /// # Errors
    ///
    /// [`FormatError::Malformed`] for a header of another segment; as [`SegmentCipher::new`].
    pub fn for_segment(
        file_key: &FileKey,
        file_id: &FileId,
        header: &SegmentHeader,
        expected_index: u32,
    ) -> Result<Self, FormatError> {
        if header.segment_index() != expected_index {
            return Err(FormatError::Malformed { what: "segment header names another segment" });
        }
        Self::new(file_key, file_id, header)
    }
}
// SPDX-License-Identifier: Apache-2.0
