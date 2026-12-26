//! Content objects of a share (`c-<object id>.s<k>`, `shares.md` §5, §6.4).
//!
//! Readers compare the header of every segment they read with `B`, `N`, `k` and the pinned
//! salt, and the SHA-256 of every segment they read whole with the pinned hash before
//! releasing its plaintext as complete. Range-streamed blocks before the whole segment was
//! read are authenticated only by the file key (§11).
//!
//! Writers: [`SegmentPins`] collects the pins while a re-encrypted object is written;
//! [`pin_existing_segment`] pins a hard-linked library segment.

use std::ops::Range;

use tcore_crypto::hash::{Sha256Hasher, sha256};
use tcore_format::content::{
    CiphertextChunk, ContentLayout, HEADER_LEN, SALT_LEN, SegmentCipher, SegmentHeader,
};
use zeroize::Zeroizing;

use crate::ShareError;
use crate::manifest::{ObjectEntry, SegmentPin};

const fn mismatch(what: &'static str) -> ShareError {
    ShareError::SegmentMismatch { what }
}

/// One block a range read needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRead {
    /// Segment index (which `c-<id>.s<k>` blob).
    pub segment: u32,
    /// Block index within the segment.
    pub block: u32,
    /// Byte range of the block's ciphertext (with tag) within the segment blob.
    pub ciphertext: Range<u64>,
    /// Plaintext offset of the block's first byte in the object.
    pub plaintext_offset: u64,
    /// Bytes of the block's plaintext to skip before the requested range.
    pub skip: u32,
    /// Bytes of the block's plaintext that belong to the requested range.
    pub take: u32,
}

impl ObjectEntry {
    /// Checks the 52-byte header of segment `k` against the manifest: block size, segment
    /// blocks, index and pinned salt (§6.4).
    ///
    /// # Errors
    ///
    /// [`ShareError::Format`] for a malformed header, [`ShareError::SegmentMismatch`] for one
    /// that differs from the manifest, [`ShareError::Invalid`] for a segment the object does
    /// not have.
    pub fn check_segment_header(&self, k: u32, header: &[u8]) -> Result<SegmentHeader, ShareError> {
        let pin =
            self.segments.get(k as usize).ok_or(ShareError::Invalid { what: "segment index" })?;
        let header = SegmentHeader::decode(header)?;
        if header.params() != self.params {
            return Err(mismatch("block size or segment blocks"));
        }
        if header.segment_index() != k {
            return Err(mismatch("segment index"));
        }
        if header.salt() != pin.salt {
            return Err(mismatch("salt"));
        }
        Ok(header)
    }

    /// Checks a whole segment blob: its length (from the signed size), its header and its
    /// pinned SHA-256.
    ///
    /// # Errors
    ///
    /// [`ShareError::HashMismatch`] for a truncated, extended or replaced segment; as
    /// [`ObjectEntry::check_segment_header`].
    pub fn verify_segment(&self, k: u32, blob: &[u8]) -> Result<SegmentHeader, ShareError> {
        let layout = self.layout()?;
        let expected = layout
            .segment_ciphertext_len(k)
            .ok_or(ShareError::Invalid { what: "segment index" })?;
        if blob.len() as u64 != expected {
            return Err(ShareError::HashMismatch { what: "segment length" });
        }
        let header = self.check_segment_header(k, blob)?;
        if sha256(&[blob]) != self.segments[k as usize].sha256 {
            return Err(ShareError::HashMismatch { what: "segment" });
        }
        Ok(header)
    }

    /// Verifies a whole segment blob ([`ObjectEntry::verify_segment`]) and decrypts it.
    ///
    /// # Errors
    ///
    /// As [`ObjectEntry::verify_segment`]; [`ShareError::Format`] if a block fails.
    pub fn decrypt_segment(&self, k: u32, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, ShareError> {
        let header = self.verify_segment(k, blob)?;
        let layout = self.layout()?;
        let cipher = SegmentCipher::new(&self.key, &self.file_id, &header)?;
        let blocks =
            layout.segment_block_count(k).ok_or(ShareError::Invalid { what: "segment index" })?;
        let len = layout.segment_plaintext_len(k).unwrap_or(0);
        let mut out = Zeroizing::new(Vec::with_capacity(usize::try_from(len).unwrap_or(0)));
        for block in 0..blocks {
            let range = layout
                .block_ciphertext_range(k, block)
                .ok_or(ShareError::Invalid { what: "block index" })?;
            let ct = slice(blob, &range)?;
            out.extend_from_slice(&Zeroizing::new(
                cipher.open_block_in_layout(&layout, block, ct)?,
            ));
        }
        Ok(out)
    }

    /// Decrypts one block of segment `k` for random access. `header` is the segment's first
    /// 52 bytes (fetched separately when the range starts after it); it is checked against
    /// the pins first. The block's length and last-block flag come from the signed size.
    ///
    /// # Errors
    ///
    /// As [`ObjectEntry::check_segment_header`]; [`ShareError::Format`] for a block that does
    /// not exist, has the wrong length or fails authentication.
    pub fn decrypt_block(
        &self,
        k: u32,
        header: &[u8],
        block: u32,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ShareError> {
        let header = self.check_segment_header(k, header)?;
        let layout = self.layout()?;
        let cipher = SegmentCipher::new(&self.key, &self.file_id, &header)?;
        Ok(Zeroizing::new(cipher.open_block_in_layout(&layout, block, ciphertext)?))
    }

    /// The blocks to read for plaintext bytes `start .. end` (`end` exclusive, at most the
    /// object's size). An empty range gives an empty plan.
    ///
    /// # Errors
    ///
    /// [`ShareError::Invalid`] if `start > end` or `end` exceeds the size.
    pub fn range_plan(&self, start: u64, end: u64) -> Result<Vec<BlockRead>, ShareError> {
        if start > end || end > self.size {
            return Err(ShareError::Invalid { what: "range outside the object" });
        }
        let layout = self.layout()?;
        range_plan(&layout, start, end)
    }
}

/// [`ObjectEntry::range_plan`] over a layout.
///
/// # Errors
///
/// [`ShareError::Invalid`] if the range lies outside the layout.
pub fn range_plan(
    layout: &ContentLayout,
    start: u64,
    end: u64,
) -> Result<Vec<BlockRead>, ShareError> {
    const OUTSIDE: ShareError = ShareError::Invalid { what: "range outside the object" };
    if start > end || end > layout.plaintext_len() {
        return Err(OUTSIDE);
    }
    if start == end {
        return Ok(Vec::new());
    }
    let params = layout.params();
    let block_size = u64::from(params.block_size());
    let mut reads = Vec::new();
    let mut offset = start - start % block_size;
    while offset < end {
        let pos = params.locate(offset).ok_or(OUTSIDE)?;
        let len = u64::from(layout.block_plaintext_len(pos.segment, pos.block).ok_or(OUTSIDE)?);
        let ciphertext = layout.block_ciphertext_range(pos.segment, pos.block).ok_or(OUTSIDE)?;
        let skip = start.saturating_sub(offset);
        let take = end.min(offset + len) - (offset + skip);
        reads.push(BlockRead {
            segment: pos.segment,
            block: pos.block,
            ciphertext,
            plaintext_offset: offset,
            skip: u32::try_from(skip).map_err(|_| OUTSIDE)?,
            take: u32::try_from(take).map_err(|_| OUTSIDE)?,
        });
        offset += block_size;
    }
    Ok(reads)
}

fn slice<'a>(blob: &'a [u8], range: &Range<u64>) -> Result<&'a [u8], ShareError> {
    let start = usize::try_from(range.start).map_err(|_| ShareError::Invalid { what: "range" })?;
    let end = usize::try_from(range.end).map_err(|_| ShareError::Invalid { what: "range" })?;
    blob.get(start..end).ok_or(ShareError::HashMismatch { what: "segment length" })
}

/// Pins of a segment blob that already exists (a hard-linked library segment, §5.1): the salt
/// from its header, its SHA-256 (from the box's `sha256sum` or a read).
///
/// # Errors
///
/// [`ShareError::Format`] for a malformed header.
pub fn pin_existing_segment(header: &[u8], sha256: [u8; 32]) -> Result<SegmentPin, ShareError> {
    let header = SegmentHeader::decode(header)?;
    Ok(SegmentPin { sha256, salt: header.salt() })
}

/// Collects the pins of an object while it is encrypted with
/// [`StreamEncryptor`](tcore_format::content::StreamEncryptor): feed every chunk in order.
#[derive(Debug, Default)]
pub struct SegmentPins {
    pins: Vec<SegmentPin>,
    hasher: Option<Sha256Hasher>,
    salt: [u8; SALT_LEN],
    next_offset: u64,
}

impl SegmentPins {
    /// An empty collector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Observes the next chunk.
    ///
    /// # Errors
    ///
    /// [`ShareError::Invalid`] for chunks out of order.
    pub fn observe(&mut self, chunk: &CiphertextChunk) -> Result<(), ShareError> {
        const ORDER: ShareError = ShareError::Invalid { what: "chunks out of order" };
        if chunk.segment as usize != self.pins.len() || chunk.offset != self.next_offset {
            return Err(ORDER);
        }
        if chunk.offset == 0 {
            let header = SegmentHeader::decode(&chunk.bytes).map_err(|_| ORDER)?;
            self.salt = header.salt();
            self.hasher = Some(Sha256Hasher::new());
        }
        let hasher = self.hasher.as_mut().ok_or(ORDER)?;
        hasher.update(&chunk.bytes);
        self.next_offset += chunk.bytes.len() as u64;
        if chunk.segment_complete {
            let hasher = self.hasher.take().ok_or(ORDER)?;
            self.pins.push(SegmentPin { sha256: hasher.finalize(), salt: self.salt });
            self.next_offset = 0;
        }
        Ok(())
    }

    /// The pins, once the file is complete.
    ///
    /// # Errors
    ///
    /// [`ShareError::Invalid`] if a segment is unfinished.
    pub fn finish(self) -> Result<Vec<SegmentPin>, ShareError> {
        if self.hasher.is_some() || self.pins.is_empty() {
            return Err(ShareError::Invalid { what: "object not complete" });
        }
        Ok(self.pins)
    }
}

/// Length of the segment header a range reader fetches first.
pub const SEGMENT_HEADER_LEN: usize = HEADER_LEN;
// SPDX-License-Identifier: Apache-2.0
