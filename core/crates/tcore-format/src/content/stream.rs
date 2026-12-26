//! Streaming encryption and decryption with bounded memory.
//!
//! Both sides hold at most one block (plus the 52-byte header) besides the caller's input,
//! so memory stays at about 1 MiB + the size of the pieces the caller feeds — suitable for a
//! 20 MB iOS extension when fed in pieces of a few hundred KiB.
//!
//! The encryptor keeps a full block back until it sees one more byte or `finish`, because
//! the last block must carry the last-block flag. The decryptor mirrors that: without a
//! known length it decides whether a full block is the last one only when more data or
//! `finish` arrives.

use std::fmt;

use tcore_crypto::aead::TAG_LEN;
use tcore_crypto::rng::SecureRandom;
use tcore_crypto::{FileId, FileKey};
use zeroize::Zeroizing;

use super::{ContentLayout, ContentParams, HEADER_LEN, SegmentCipher, SegmentHeader};
use crate::FormatError;

/// A piece of ciphertext to write at `offset` of segment blob `segment`.
#[derive(Clone, PartialEq, Eq)]
pub struct CiphertextChunk {
    /// Segment index (which blob).
    pub segment: u32,
    /// Byte offset within the segment blob. Chunks of one segment arrive in offset order,
    /// without gaps; the first chunk of a segment starts at 0 and includes the header.
    pub offset: u64,
    /// The bytes.
    pub bytes: Vec<u8>,
    /// This chunk completes the segment blob (fsync, close and verify it now).
    pub segment_complete: bool,
    /// This chunk completes the file.
    pub file_complete: bool,
}

impl fmt::Debug for CiphertextChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CiphertextChunk")
            .field("segment", &self.segment)
            .field("offset", &self.offset)
            .field("len", &self.bytes.len())
            .field("segment_complete", &self.segment_complete)
            .field("file_complete", &self.file_complete)
            .finish()
    }
}

/// Encrypts a stream of plaintext into segment blobs.
pub struct StreamEncryptor {
    file_key: FileKey,
    file_id: FileId,
    params: ContentParams,
    cipher: Option<SegmentCipher>,
    segment: u32,
    block: u32,
    buffer: Zeroizing<Vec<u8>>,
    encrypted: u64,
}

impl StreamEncryptor {
    /// An encryptor for a new file version. Use a fresh `file_id` and `file_key` for every
    /// version.
    #[must_use]
    pub fn new(file_key: FileKey, file_id: FileId, params: ContentParams) -> Self {
        Self {
            file_key,
            file_id,
            params,
            cipher: None,
            segment: 0,
            block: 0,
            buffer: Zeroizing::new(Vec::with_capacity(params.block_size() as usize)),
            encrypted: 0,
        }
    }

    /// Continues an interrupted file at block `next_block` of the segment whose stored
    /// header is `header` (see [`ContentParams::resume_point`]). Feed the plaintext from
    /// [`StreamEncryptor::plaintext_accepted`] on.
    ///
    /// The plaintext must be byte-identical to what the interrupted run encrypted: the blocks
    /// are re-encrypted under the same key and nonces. If the source may have changed,
    /// start a new file version instead.
    ///
    /// # Errors
    ///
    /// [`FormatError::InvalidBlock`] if `next_block` is beyond the segment.
    pub fn resume(
        file_key: FileKey,
        file_id: FileId,
        header: &SegmentHeader,
        next_block: u32,
    ) -> Result<Self, FormatError> {
        let params = header.params();
        if next_block > params.segment_blocks() {
            return Err(FormatError::InvalidBlock { what: "resume point beyond the segment" });
        }
        let encrypted = u64::from(header.segment_index()) * params.segment_size()
            + u64::from(next_block) * u64::from(params.block_size());
        let mut enc = Self::new(file_key, file_id, params);
        enc.segment = header.segment_index();
        enc.block = next_block;
        enc.encrypted = encrypted;
        if next_block < params.segment_blocks() {
            enc.cipher = Some(SegmentCipher::new(&enc.file_key, &enc.file_id, header)?);
        } else {
            // The stored segment is complete; the next block starts a new segment.
            enc.segment = enc.segment.checked_add(1).ok_or(FormatError::FileTooLarge)?;
            enc.block = 0;
        }
        Ok(enc)
    }

    /// Plaintext bytes accepted so far (encrypted blocks plus the buffered tail): the
    /// resumable-upload offset.
    #[must_use]
    pub fn plaintext_accepted(&self) -> u64 {
        self.encrypted + self.buffer.len() as u64
    }

    /// Plaintext bytes held back in memory (at most one block).
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    /// The content parameters.
    #[must_use]
    pub const fn params(&self) -> ContentParams {
        self.params
    }

    /// Feeds plaintext; returns the ciphertext that became ready. Salts for new segments
    /// come from `rng`.
    ///
    /// # Errors
    ///
    /// [`FormatError::FileTooLarge`] past 2^32 segments; random-source failures.
    pub fn update(
        &mut self,
        mut plaintext: &[u8],
        rng: &mut impl SecureRandom,
    ) -> Result<Vec<CiphertextChunk>, FormatError> {
        let block_size = self.params.block_size() as usize;
        let mut out = Vec::new();
        while !plaintext.is_empty() {
            if self.buffer.len() == block_size {
                // More data follows, so the buffered block is not the last one.
                out.push(self.emit(false, rng)?);
            }
            let take = (block_size - self.buffer.len()).min(plaintext.len());
            self.buffer.extend_from_slice(&plaintext[..take]);
            plaintext = &plaintext[take..];
        }
        Ok(out)
    }

    /// Encrypts the buffered tail as the file's last block.
    ///
    /// # Errors
    ///
    /// As [`StreamEncryptor::update`].
    pub fn finish(
        mut self,
        rng: &mut impl SecureRandom,
    ) -> Result<Vec<CiphertextChunk>, FormatError> {
        Ok(vec![self.emit(true, rng)?])
    }

    fn emit(
        &mut self,
        last: bool,
        rng: &mut impl SecureRandom,
    ) -> Result<CiphertextChunk, FormatError> {
        let mut bytes = Vec::with_capacity(HEADER_LEN + self.buffer.len() + TAG_LEN);
        if self.cipher.is_none() {
            let header = SegmentHeader::new(self.params, self.segment, rng)?;
            self.cipher = Some(SegmentCipher::new(&self.file_key, &self.file_id, &header)?);
        }
        let cipher =
            self.cipher.as_ref().ok_or(FormatError::Malformed { what: "no segment cipher" })?;
        let offset = if self.block == 0 {
            bytes.extend_from_slice(cipher.header_bytes());
            0
        } else {
            HEADER_LEN as u64 + u64::from(self.block) * self.params.block_stride()
        };
        let mut block = Zeroizing::new(std::mem::take(&mut *self.buffer));
        let plain_len = block.len() as u64;
        cipher.seal_block_in_place(self.block, last, &mut block)?;
        bytes.extend_from_slice(&block);
        // `seal_block_in_place` turned the plaintext into ciphertext; nothing secret remains.
        self.encrypted += plain_len;
        let segment = self.segment;
        self.block += 1;
        let segment_complete = last || self.block == self.params.segment_blocks();
        if segment_complete && !last {
            self.segment = self.segment.checked_add(1).ok_or(FormatError::FileTooLarge)?;
            self.block = 0;
            self.cipher = None;
        }
        self.buffer.reserve(self.params.block_size() as usize);
        Ok(CiphertextChunk { segment, offset, bytes, segment_complete, file_complete: last })
    }
}

impl fmt::Debug for StreamEncryptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamEncryptor")
            .field("file_id", &self.file_id)
            .field("params", &self.params)
            .field("segment", &self.segment)
            .field("block", &self.block)
            .field("accepted", &self.plaintext_accepted())
            .finish_non_exhaustive()
    }
}

enum DecryptState {
    /// Collecting the header of the next segment.
    Header,
    /// Collecting the blocks of the current segment.
    Blocks,
    /// The final block was decrypted.
    Done,
}

/// Decrypts the concatenation of a file's segment blobs, in order.
pub struct StreamDecryptor {
    file_key: FileKey,
    file_id: FileId,
    plaintext_len: Option<u64>,
    layout: Option<ContentLayout>,
    params: Option<ContentParams>,
    state: DecryptState,
    header: Vec<u8>,
    cipher: Option<SegmentCipher>,
    pending: Zeroizing<Vec<u8>>,
    segment: u32,
    block: u32,
}

impl StreamDecryptor {
    /// A decryptor that learns the end of the file from the last-block flag.
    #[must_use]
    pub fn new(file_key: FileKey, file_id: FileId) -> Self {
        Self {
            file_key,
            file_id,
            plaintext_len: None,
            layout: None,
            params: None,
            state: DecryptState::Header,
            header: Vec::with_capacity(HEADER_LEN),
            cipher: None,
            pending: Zeroizing::new(Vec::new()),
            segment: 0,
            block: 0,
        }
    }

    /// A decryptor for a file whose length is known from authenticated metadata: every
    /// block's length and flag are checked against it, and any extra byte is
    /// [`FormatError::TrailingData`].
    #[must_use]
    pub fn with_plaintext_len(file_key: FileKey, file_id: FileId, plaintext_len: u64) -> Self {
        Self { plaintext_len: Some(plaintext_len), ..Self::new(file_key, file_id) }
    }

    /// Feeds ciphertext; returns the plaintext of every block completed by it.
    ///
    /// # Errors
    ///
    /// The first [`FormatError`] found; the decryptor must then be dropped.
    pub fn update(&mut self, mut input: &[u8]) -> Result<Vec<u8>, FormatError> {
        let mut out = Vec::new();
        while !input.is_empty() {
            match self.state {
                DecryptState::Done => return Err(FormatError::TrailingData),
                DecryptState::Header => {
                    let take = (HEADER_LEN - self.header.len()).min(input.len());
                    self.header.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    if self.header.len() == HEADER_LEN {
                        self.start_segment()?;
                    }
                }
                DecryptState::Blocks => {
                    let want = self.block_ciphertext_len()?;
                    if self.layout.is_none() && self.pending.len() == want {
                        // Only reached without a known length: more data follows a full
                        // block, so it is not the last one.
                        out.extend(self.open_pending(Some(false))?);
                        continue;
                    }
                    let take = (want - self.pending.len()).min(input.len());
                    self.pending.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    if self.pending.len() == want && self.layout.is_some() {
                        out.extend(self.open_pending(None)?);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Ends the stream; returns the plaintext of the final block if it was still held back.
    ///
    /// # Errors
    ///
    /// [`FormatError::Truncated`] if the final block is missing, or the error of the final
    /// block.
    pub fn finish(mut self) -> Result<Vec<u8>, FormatError> {
        match self.state {
            DecryptState::Done => Ok(Vec::new()),
            DecryptState::Header => Err(FormatError::Truncated),
            DecryptState::Blocks => {
                if self.layout.is_some() || self.pending.len() < TAG_LEN {
                    return Err(FormatError::Truncated);
                }
                let plain = self.open_pending(Some(true))?;
                Ok(plain)
            }
        }
    }

    fn start_segment(&mut self) -> Result<(), FormatError> {
        let header = SegmentHeader::decode(&self.header)?;
        if header.segment_index() != self.segment {
            return Err(FormatError::SegmentIndexMismatch {
                expected: self.segment,
                found: header.segment_index(),
            });
        }
        match self.params {
            None => {
                self.params = Some(header.params());
                if let Some(len) = self.plaintext_len {
                    self.layout = Some(header.params().layout(len)?);
                }
            }
            Some(params) if params != header.params() => return Err(FormatError::ParamsMismatch),
            Some(_) => {}
        }
        if self.layout.is_some_and(|layout| self.segment >= layout.segment_count()) {
            return Err(FormatError::TrailingData);
        }
        self.cipher = Some(SegmentCipher::new(&self.file_key, &self.file_id, &header)?);
        self.header.clear();
        self.block = 0;
        self.state = DecryptState::Blocks;
        Ok(())
    }

    fn block_ciphertext_len(&self) -> Result<usize, FormatError> {
        let params = self.params.ok_or(FormatError::Malformed { what: "no segment header" })?;
        let len = match &self.layout {
            // The layout has no such block: the stream continues past the file's end.
            Some(layout) => layout
                .block_plaintext_len(self.segment, self.block)
                .map(|n| u64::from(n) + TAG_LEN as u64)
                .ok_or(FormatError::TrailingData)?,
            None => params.block_stride(),
        };
        usize::try_from(len).map_err(|_| FormatError::InvalidParams { what: "block too large" })
    }

    /// Decrypts the pending block. `assume_last` is `None` when the layout decides, or the
    /// flag to try first when the length is unknown (`Some(false)`: more data follows;
    /// `Some(true)`: the stream ended).
    fn open_pending(&mut self, assume_last: Option<bool>) -> Result<Vec<u8>, FormatError> {
        let cipher =
            self.cipher.as_ref().ok_or(FormatError::Malformed { what: "no segment cipher" })?;
        let (segment, block) = (self.segment, self.block);
        let mut buffer = Zeroizing::new(std::mem::take(&mut *self.pending));
        let last = match (assume_last, &self.layout) {
            (None, Some(layout)) => {
                let last = layout.is_last_block(segment, block);
                cipher.open_block_in_place(block, last, &mut buffer)?;
                last
            }
            (Some(guess), _) => {
                let copy = Zeroizing::new(buffer.to_vec());
                match cipher.open_block_in_place(block, guess, &mut buffer) {
                    Ok(()) => guess,
                    Err(FormatError::BlockAuthenticationFailed { .. }) => {
                        // Does it authenticate with the other flag? Then the stream is
                        // either cut short or extended, and we can say which.
                        let mut other = copy;
                        if cipher.open_block_in_place(block, !guess, &mut other).is_ok() {
                            return Err(if guess {
                                FormatError::Truncated
                            } else {
                                FormatError::TrailingData
                            });
                        }
                        return Err(FormatError::BlockAuthenticationFailed { segment, block });
                    }
                    Err(e) => return Err(e),
                }
            }
            (None, None) => return Err(FormatError::Malformed { what: "no layout" }),
        };
        let plain = std::mem::take(&mut *buffer);
        let segment_blocks = self.params.map_or(0, ContentParams::segment_blocks);
        if last {
            self.state = DecryptState::Done;
        } else {
            self.block += 1;
            if self.block == segment_blocks {
                self.segment = self.segment.checked_add(1).ok_or(FormatError::FileTooLarge)?;
                self.state = DecryptState::Header;
                self.cipher = None;
            }
        }
        self.pending.reserve(HEADER_LEN);
        Ok(plain)
    }
}

impl fmt::Debug for StreamDecryptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamDecryptor")
            .field("file_id", &self.file_id)
            .field("plaintext_len", &self.plaintext_len)
            .field("segment", &self.segment)
            .field("block", &self.block)
            .finish_non_exhaustive()
    }
}
// SPDX-License-Identifier: Apache-2.0
