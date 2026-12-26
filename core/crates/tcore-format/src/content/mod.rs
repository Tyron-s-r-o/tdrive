//! File content: segments of AEAD blocks.
//!
//! A file version of `n` plaintext bytes is split into segments of `S` bytes (256 MiB), each
//! stored as its own blob, and every segment into blocks of `B` bytes (1 MiB):
//!
//! ```text
//! segment blob = header (52 bytes) ‖ block_0 ‖ block_1 ‖ … ‖ block_k
//! block_i      = XChaCha20-Poly1305(segment_key, nonce_i, aad_i, plaintext_i) ‖ tag (16)
//! ```
//!
//! - every segment but the last holds exactly `S / B` full blocks; the last segment holds
//!   1..=`S / B` blocks, all full except possibly its last; an empty file is one segment with
//!   one empty block;
//! - the last block of the file carries the last-block flag in its AAD;
//! - sizes: `segments = max(1, ⌈n / S⌉)`, `blocks = max(1, ⌈n / B⌉)`,
//!   `ciphertext = 52 · segments + n + 16 · blocks`.
//!
//! The header, key schedule, nonce and AAD are in [`segment`]; offsets are pure functions of
//! [`ContentParams`]; [`stream`] adds bounded-memory streaming on top of the block API.

pub mod segment;
pub mod stream;

use std::ops::Range;

pub use segment::{SALT_LEN, SegmentCipher, SegmentHeader};
pub use stream::{CiphertextChunk, StreamDecryptor, StreamEncryptor};
pub use tcore_crypto::aead::TAG_LEN;

use crate::FormatError;

/// Length of a segment header.
pub const HEADER_LEN: usize = 52;
/// Plaintext bytes per block written by this build (1 MiB).
pub const BLOCK_SIZE: u32 = 1 << 20;
/// Blocks per segment written by this build (256, i.e. 256 MiB segments).
pub const SEGMENT_BLOCKS: u32 = 256;
/// Smallest block size a reader accepts.
pub const MIN_BLOCK_SIZE: u32 = 16;
/// Largest block size a reader accepts: bounds the memory of every decoder to one block.
pub const MAX_BLOCK_SIZE: u32 = 1 << 20;
/// Largest segment a reader accepts (4 GiB), which keeps every offset within `u64`.
pub const MAX_SEGMENT_SIZE: u64 = 1 << 32;

const TAG: u64 = TAG_LEN as u64;
const HEADER: u64 = HEADER_LEN as u64;

/// Block and segment sizes of one file. Recorded in every segment header, so readers follow
/// the file, not their own defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContentParams {
    block_size: u32,
    segment_blocks: u32,
}

impl ContentParams {
    /// The parameters this build writes: 1 MiB blocks, 256 blocks (256 MiB) per segment.
    pub const V1: Self = Self { block_size: BLOCK_SIZE, segment_blocks: SEGMENT_BLOCKS };

    /// Validated parameters. Tests use small values (for example 16-byte blocks).
    ///
    /// # Errors
    ///
    /// [`FormatError::InvalidParams`] unless `block_size` is a power of two in
    /// [`MIN_BLOCK_SIZE`]..=[`MAX_BLOCK_SIZE`], `segment_blocks ≥ 1` and the segment is at most
    /// [`MAX_SEGMENT_SIZE`].
    pub const fn new(block_size: u32, segment_blocks: u32) -> Result<Self, FormatError> {
        if !block_size.is_power_of_two()
            || block_size < MIN_BLOCK_SIZE
            || block_size > MAX_BLOCK_SIZE
        {
            return Err(FormatError::InvalidParams {
                what: "block size must be a power of two from 16 B to 1 MiB",
            });
        }
        if segment_blocks == 0 {
            return Err(FormatError::InvalidParams { what: "a segment needs at least one block" });
        }
        if (block_size as u64) * (segment_blocks as u64) > MAX_SEGMENT_SIZE {
            return Err(FormatError::InvalidParams { what: "segment larger than 4 GiB" });
        }
        Ok(Self { block_size, segment_blocks })
    }

    /// Plaintext bytes per block.
    #[must_use]
    pub const fn block_size(self) -> u32 {
        self.block_size
    }

    /// Blocks per full segment.
    #[must_use]
    pub const fn segment_blocks(self) -> u32 {
        self.segment_blocks
    }

    /// Plaintext bytes per full segment.
    #[must_use]
    pub const fn segment_size(self) -> u64 {
        self.block_size as u64 * self.segment_blocks as u64
    }

    /// Ciphertext bytes per full block (block size + tag).
    #[must_use]
    pub const fn block_stride(self) -> u64 {
        self.block_size as u64 + TAG
    }

    /// Ciphertext bytes of a full segment blob.
    #[must_use]
    pub const fn full_segment_ciphertext_len(self) -> u64 {
        HEADER + self.segment_blocks as u64 * self.block_stride()
    }

    /// The layout of a file of `plaintext_len` bytes.
    ///
    /// # Errors
    ///
    /// [`FormatError::FileTooLarge`] if it needs more than 2^32 segments.
    pub fn layout(self, plaintext_len: u64) -> Result<ContentLayout, FormatError> {
        let segments = plaintext_len.div_ceil(self.segment_size()).max(1);
        let segments = u32::try_from(segments).map_err(|_| FormatError::FileTooLarge)?;
        Ok(ContentLayout { params: self, plaintext_len, segments })
    }

    /// Total ciphertext bytes (all segment blobs) of a file of `plaintext_len` bytes:
    /// `52 · max(1, ⌈n / S⌉) + n + 16 · max(1, ⌈n / B⌉)`. `None` if too large to address.
    #[must_use]
    pub fn ciphertext_len(self, plaintext_len: u64) -> Option<u64> {
        let segments = plaintext_len.div_ceil(self.segment_size()).max(1);
        if segments > u64::from(u32::MAX) {
            return None;
        }
        let blocks = plaintext_len.div_ceil(u64::from(self.block_size)).max(1);
        segments
            .checked_mul(HEADER)?
            .checked_add(plaintext_len)?
            .checked_add(blocks.checked_mul(TAG)?)
    }

    /// Where plaintext byte `offset` lives. `None` beyond the addressable range.
    #[must_use]
    pub fn locate(self, offset: u64) -> Option<BlockPosition> {
        let segment = u32::try_from(offset / self.segment_size()).ok()?;
        let in_segment = offset % self.segment_size();
        let block = u32::try_from(in_segment / u64::from(self.block_size)).ok()?;
        let offset_in_block = u32::try_from(in_segment % u64::from(self.block_size)).ok()?;
        let block_ciphertext_offset = HEADER + u64::from(block) * self.block_stride();
        Some(BlockPosition {
            segment,
            block,
            offset_in_block,
            block_ciphertext_offset,
            ciphertext_offset: block_ciphertext_offset + u64::from(offset_in_block),
        })
    }

    /// The plaintext offset of byte `ciphertext_offset` of segment blob `segment`, or `None`
    /// if that byte is part of the header or of a tag, or lies beyond a full segment.
    #[must_use]
    pub fn plaintext_offset(self, segment: u32, ciphertext_offset: u64) -> Option<u64> {
        let body = ciphertext_offset.checked_sub(HEADER)?;
        let block = body / self.block_stride();
        let within = body % self.block_stride();
        if block >= u64::from(self.segment_blocks) || within >= u64::from(self.block_size) {
            return None;
        }
        u64::from(segment)
            .checked_mul(self.segment_size())?
            .checked_add(block * u64::from(self.block_size) + within)
    }

    /// Where to continue an interrupted upload of one segment blob whose stored length is
    /// `stored_len`: cut back to the last whole block (the storage may hold more than was
    /// acknowledged) and re-encrypt from `next_block`.
    ///
    /// Only valid when the plaintext source is unchanged; otherwise start a new file version
    /// (new file id and file key). See [`StreamEncryptor::resume`].
    #[must_use]
    pub fn resume_point(self, stored_len: u64) -> ResumePoint {
        if stored_len < HEADER {
            return ResumePoint { header_complete: false, keep_len: 0, next_block: 0 };
        }
        let blocks =
            ((stored_len - HEADER) / self.block_stride()).min(u64::from(self.segment_blocks));
        // `blocks` ≤ segment_blocks, which is a u32.
        let next_block = u32::try_from(blocks).unwrap_or(self.segment_blocks);
        ResumePoint {
            header_complete: true,
            keep_len: HEADER + blocks * self.block_stride(),
            next_block,
        }
    }
}

/// Where a plaintext byte lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockPosition {
    /// Segment index (which segment blob).
    pub segment: u32,
    /// Block index within the segment.
    pub block: u32,
    /// Offset of the byte within the block's plaintext.
    pub offset_in_block: u32,
    /// Offset of the block's ciphertext within the segment blob.
    pub block_ciphertext_offset: u64,
    /// Offset of the byte's ciphertext within the segment blob (a block decrypts only as a
    /// whole, so read the block, not just this byte).
    pub ciphertext_offset: u64,
}

/// How to continue an interrupted segment upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResumePoint {
    /// Whether the stored blob contains the whole header. If not, start the segment again
    /// with a new header.
    pub header_complete: bool,
    /// Truncate the stored blob to this length. If it equals the segment's expected length
    /// (from the layout), the segment is already complete and nothing is left to encrypt.
    pub keep_len: u64,
    /// The first block to encrypt and write.
    pub next_block: u32,
}

/// Segments and blocks of a file of known length. The length must come from authenticated
/// metadata, never from blob sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentLayout {
    params: ContentParams,
    plaintext_len: u64,
    segments: u32,
}

impl ContentLayout {
    /// The parameters.
    #[must_use]
    pub const fn params(&self) -> ContentParams {
        self.params
    }

    /// The plaintext length.
    #[must_use]
    pub const fn plaintext_len(&self) -> u64 {
        self.plaintext_len
    }

    /// Number of segments (at least 1).
    #[must_use]
    pub const fn segment_count(&self) -> u32 {
        self.segments
    }

    /// Total ciphertext bytes of all segments.
    #[must_use]
    pub fn ciphertext_len(&self) -> u64 {
        // A layout exists only for addressable files.
        self.params.ciphertext_len(self.plaintext_len).unwrap_or(u64::MAX)
    }

    /// Plaintext bytes in `segment`.
    #[must_use]
    pub fn segment_plaintext_len(&self, segment: u32) -> Option<u64> {
        if segment >= self.segments {
            return None;
        }
        let start = u64::from(segment) * self.params.segment_size();
        Some((self.plaintext_len - start).min(self.params.segment_size()))
    }

    /// Number of blocks in `segment`.
    #[must_use]
    pub fn segment_block_count(&self, segment: u32) -> Option<u32> {
        let len = self.segment_plaintext_len(segment)?;
        u32::try_from(len.div_ceil(u64::from(self.params.block_size)).max(1)).ok()
    }

    /// Ciphertext bytes of segment blob `segment`.
    #[must_use]
    pub fn segment_ciphertext_len(&self, segment: u32) -> Option<u64> {
        let len = self.segment_plaintext_len(segment)?;
        let blocks = u64::from(self.segment_block_count(segment)?);
        Some(HEADER + len + blocks * TAG)
    }

    /// Plaintext bytes of block `block` of `segment`.
    #[must_use]
    pub fn block_plaintext_len(&self, segment: u32, block: u32) -> Option<u32> {
        let len = self.segment_plaintext_len(segment)?;
        if block >= self.segment_block_count(segment)? {
            return None;
        }
        let start = u64::from(block) * u64::from(self.params.block_size);
        u32::try_from((len - start).min(u64::from(self.params.block_size))).ok()
    }

    /// Whether `block` of `segment` is the file's last block (its AAD carries the flag).
    #[must_use]
    pub fn is_last_block(&self, segment: u32, block: u32) -> bool {
        segment.checked_add(1) == Some(self.segments)
            && block.checked_add(1).is_some_and(|n| self.segment_block_count(segment) == Some(n))
    }

    /// Byte range of the block's ciphertext (with tag) within its segment blob.
    #[must_use]
    pub fn block_ciphertext_range(&self, segment: u32, block: u32) -> Option<Range<u64>> {
        let len = u64::from(self.block_plaintext_len(segment, block)?);
        let start = HEADER + u64::from(block) * self.params.block_stride();
        Some(start..start + len + TAG)
    }
}
// SPDX-License-Identifier: Apache-2.0
