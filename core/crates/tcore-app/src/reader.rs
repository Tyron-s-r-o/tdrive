// SPDX-License-Identifier: Apache-2.0
//! Ranged reading of a file version with bounded memory (Quick Look, media players, previews).
//!
//! Each read fetches only the ciphertext blocks it covers (one request per run of consecutive
//! blocks, interactive lane), authenticates and decrypts them, and keeps at most
//! `cache_blocks` decrypted blocks (least recently used out). Segment headers are read once.
//! A packed small file (< 128 KiB) is fetched and decrypted whole on first use.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use tcore_crypto::wrap::unwrap_file_key;
use tcore_crypto::{CollectionKey, FileId, FileKey, ObjectId};
use tcore_format::content::{
    ContentLayout, ContentParams, HEADER_LEN, SegmentCipher, SegmentHeader,
};
use tcore_format::pack;
use tcore_meta::{Content, Version};
use tcore_store::{BlobPath, BlobStore, ByteRange, Lane, StoreError};
use tokio::sync::Mutex;

use crate::error::{AppError, AppResult};

/// An open file version: [`size`](Self::size) and [`read`](Self::read).
#[derive(Debug)]
pub struct FileReader {
    version: Version,
    store: Arc<dyn BlobStore>,
    key: FileKey,
    cache_blocks: usize,
    /// Interactive by default; the location backfill reads on the bulk lane.
    lane: Lane,
    state: Mutex<ReadState>,
}

#[derive(Debug, Default)]
struct ReadState {
    packed: Option<Arc<Vec<u8>>>,
    ciphers: HashMap<u32, Arc<SegmentCipher>>,
    blocks: HashMap<(u32, u32), Arc<Vec<u8>>>,
    lru: VecDeque<(u32, u32)>,
}

impl FileReader {
    pub(crate) fn new(
        version: Version,
        store: Arc<dyn BlobStore>,
        collection: &CollectionKey,
        cache_blocks: usize,
    ) -> AppResult<Self> {
        let key = unwrap_file_key(collection, &version.id, &version.key.wrapped)
            .map_err(|e| AppError::Integrity(format!("file key: {e}")))?;
        Ok(Self {
            version,
            store,
            key,
            cache_blocks: cache_blocks.max(1),
            lane: Lane::Interactive,
            state: Mutex::new(ReadState::default()),
        })
    }

    /// The same reader on another lane (background work reads on [`Lane::Bulk`]).
    #[must_use]
    pub(crate) fn on_lane(mut self, lane: Lane) -> Self {
        self.lane = lane;
        self
    }

    /// Plaintext size.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.version.size
    }

    /// The version id this reader serves.
    #[must_use]
    pub fn version(&self) -> FileId {
        self.version.id
    }

    /// Reads up to `len` bytes at `offset` (short at the end of the file, empty past it).
    ///
    /// # Errors
    ///
    /// Storage failures; [`AppError::Integrity`] if a block fails authentication.
    pub async fn read(&self, offset: u64, len: u64) -> AppResult<Vec<u8>> {
        let end = offset.saturating_add(len).min(self.version.size);
        if offset >= end {
            return Ok(Vec::new());
        }
        match &self.version.content {
            Content::Packed { pack: blob, offset: at, length } => {
                let plain = self.packed(*blob, *at, *length).await?;
                Ok(plain[usize::try_from(offset).unwrap_or(usize::MAX)
                    ..usize::try_from(end).unwrap_or(usize::MAX)]
                    .to_vec())
            }
            Content::Segments { block_size, segment_blocks, segments } => {
                let params = ContentParams::new(*block_size, *segment_blocks)
                    .map_err(|e| AppError::Integrity(e.to_string()))?;
                let layout = params
                    .layout(self.version.size)
                    .map_err(|e| AppError::Integrity(e.to_string()))?;
                let mut out = Vec::with_capacity(usize::try_from(end - offset).unwrap_or(0));
                let bs = u64::from(params.block_size());
                let seg_size = params.segment_size();
                let mut pos = offset;
                while pos < end {
                    let before = pos;
                    let seg = u32::try_from(pos / seg_size)
                        .map_err(|_| AppError::Internal("offset".into()))?;
                    let in_seg = pos % seg_size;
                    let first = u32::try_from(in_seg / bs)
                        .map_err(|_| AppError::Internal("offset".into()))?;
                    // Blocks of this segment the request still needs.
                    let seg_end = ((u64::from(seg) + 1) * seg_size).min(end);
                    let last = u32::try_from((seg_end - 1 - u64::from(seg) * seg_size) / bs)
                        .map_err(|_| AppError::Internal("offset".into()))?;
                    let blob = segments
                        .get(seg as usize)
                        .ok_or_else(|| AppError::Integrity("segment missing".into()))?
                        .blob;
                    let blocks = self.blocks(&layout, seg, blob, first, last).await?;
                    for (i, block) in blocks.iter().enumerate() {
                        let b = first + u32::try_from(i).unwrap_or(0);
                        let block_start = u64::from(seg) * seg_size + u64::from(b) * bs;
                        let from = usize::try_from(pos.saturating_sub(block_start)).unwrap_or(0);
                        let to = usize::try_from((end - block_start).min(block.len() as u64))
                            .unwrap_or(0);
                        if from < to {
                            out.extend_from_slice(&block[from..to]);
                            pos = block_start + to as u64;
                        }
                    }
                    if pos == before {
                        return Err(AppError::Internal("read made no progress".into()));
                    }
                }
                Ok(out)
            }
        }
    }

    async fn packed(
        &self,
        blob: tcore_crypto::BlobId,
        at: u64,
        length: u32,
    ) -> AppResult<Arc<Vec<u8>>> {
        let mut st = self.state.lock().await;
        if let Some(p) = &st.packed {
            return Ok(Arc::clone(p));
        }
        let path = BlobPath::new(tcore_meta::sealed::pack_blob_path(blob))?;
        let entry =
            self.store.read_range(self.lane, &path, ByteRange::new(at, u64::from(length))).await?;
        let plain = pack::open_entry(&self.key, &ObjectId(self.version.id.0), &entry)
            .map_err(|e| AppError::Integrity(e.to_string()))?;
        let p = Arc::new(plain);
        st.packed = Some(Arc::clone(&p));
        Ok(p)
    }

    async fn cipher(
        &self,
        st: &mut ReadState,
        path: &BlobPath,
        seg: u32,
    ) -> AppResult<Arc<SegmentCipher>> {
        if let Some(c) = st.ciphers.get(&seg) {
            return Ok(Arc::clone(c));
        }
        let raw =
            self.store.read_range(self.lane, path, ByteRange::new(0, HEADER_LEN as u64)).await?;
        let header = SegmentHeader::decode(&raw).map_err(|e| AppError::Integrity(e.to_string()))?;
        if header.segment_index() != seg {
            return Err(AppError::Integrity("segment header names another segment".into()));
        }
        let c = Arc::new(
            SegmentCipher::for_segment(&self.key, &FileId(self.version.id.0), &header, seg)
                .map_err(|e| AppError::Integrity(e.to_string()))?,
        );
        if st.ciphers.len() >= 16 {
            st.ciphers.clear();
        }
        st.ciphers.insert(seg, Arc::clone(&c));
        Ok(c)
    }

    /// Decrypted blocks `first..=last` of segment `seg`: cached ones from memory, the missing
    /// run in one ranged read.
    async fn blocks(
        &self,
        layout: &ContentLayout,
        seg: u32,
        blob: tcore_crypto::BlobId,
        first: u32,
        last: u32,
    ) -> AppResult<Vec<Arc<Vec<u8>>>> {
        let path = BlobPath::new(tcore_meta::sealed::segment_blob_path(blob))?;
        let mut st = self.state.lock().await;
        let cipher = self.cipher(&mut st, &path, seg).await?;
        // Fetch at most the cache size per round trip, so memory stays bounded.
        let last = last.min(first + u32::try_from(self.cache_blocks).unwrap_or(u32::MAX) - 1);
        let missing: Vec<u32> =
            (first..=last).filter(|b| !st.blocks.contains_key(&(seg, *b))).collect();
        if let (Some(&lo), Some(&hi)) = (missing.first(), missing.last()) {
            let start = layout
                .block_ciphertext_range(seg, lo)
                .ok_or_else(|| AppError::Integrity("block".into()))?
                .start;
            let stop = layout
                .block_ciphertext_range(seg, hi)
                .ok_or_else(|| AppError::Integrity("block".into()))?
                .end;
            let bytes = self
                .store
                .read_range(self.lane, &path, ByteRange::new(start, stop - start))
                .await?;
            if bytes.len() as u64 != stop - start {
                return Err(StoreError::IntegrityMismatch("short segment".into()).into());
            }
            for b in lo..=hi {
                let r = layout
                    .block_ciphertext_range(seg, b)
                    .ok_or_else(|| AppError::Integrity("block".into()))?;
                let ct = &bytes[usize::try_from(r.start - start).unwrap_or(0)
                    ..usize::try_from(r.end - start).unwrap_or(0)];
                let plain = cipher
                    .open_block_in_layout(layout, b, ct)
                    .map_err(|e| AppError::Integrity(format!("block {b}: {e}")))?;
                st.blocks.insert((seg, b), Arc::new(plain));
                st.lru.push_back((seg, b));
            }
        }
        let mut out = Vec::with_capacity((last - first + 1) as usize);
        for b in first..=last {
            let block = st
                .blocks
                .get(&(seg, b))
                .cloned()
                .ok_or_else(|| AppError::Internal("block cache".into()))?;
            st.lru.retain(|k| *k != (seg, b));
            st.lru.push_back((seg, b));
            out.push(block);
        }
        while st.blocks.len() > self.cache_blocks {
            let Some(old) = st.lru.pop_front() else { break };
            st.blocks.remove(&old);
        }
        Ok(out)
    }
}
