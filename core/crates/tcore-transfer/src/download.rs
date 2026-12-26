// SPDX-License-Identifier: Apache-2.0
//! Download engine: ranged, pipelined reads, optional parallel ranges,
//! resume from an offset, per-block verification, bounded memory.
//!
//! Blocks of the caller's stride are delivered to the sink strictly in order,
//! each checked by the caller's [`BlockVerifier`] first (the crypto layer
//! checks AEAD tags; this layer only moves bytes). With `parallel > 1`, extra
//! readers are opened opportunistically (never waiting for a stream, so two
//! downloads cannot deadlock on the lane) and fetch stripes of
//! `stripe_blocks` blocks; an ordered buffer of at most one stripe per reader
//! keeps memory bounded. The measured path from a home line to Hetzner gains
//! only modestly from parallel connections, so the
//! default is one reader.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use futures::stream::{self, StreamExt};
use sha2::{Digest, Sha256};
use tcore_store::{
    BlobPath, BlobReader, BlobStore, ByteRange, CancelToken, Lane, Sha256Digest, StoreError,
    StoreResult,
};

use crate::io::{BlockVerifier, DownloadSink};
use crate::observe::{EngineObserver, Phase};

/// Largest accepted block stride.
const MAX_BLOCK: u64 = 64 << 20;
/// Most parallel readers per download.
pub const MAX_PARALLEL: usize = 4;
/// How long an extra reader may wait (for a free stream, and for a new
/// connection: ~0.5 s on the Storage Box) before the download goes on without
/// it. Bounded, so two downloads can never deadlock waiting for each other.
const EXTRA_READER_WAIT: Duration = Duration::from_secs(2);

/// What to download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadRequest {
    /// The blob.
    pub source: BlobPath,
    /// Lane of the connection pool.
    pub lane: Lane,
    /// Part of the blob; `None` = all of it.
    pub range: Option<ByteRange>,
    /// Bytes of the range the sink already holds; rounded down to a block.
    pub resume_from: u64,
    /// Block stride for verification and delivery (ciphertext block); `1` = none.
    pub block_size: u64,
    /// Readers to use, 1–4 (extra ones only if a stream is free).
    pub parallel: usize,
    /// Blocks per stripe when reading in parallel.
    pub stripe_blocks: u64,
    /// Size the blob must have, if known; a different size is an integrity error.
    pub expected_size: Option<u64>,
}

impl DownloadRequest {
    /// Defaults: whole blob, bulk lane, 1 MiB blocks, one reader.
    #[must_use]
    pub fn new(source: BlobPath) -> Self {
        Self {
            source,
            lane: Lane::Bulk,
            range: None,
            resume_from: 0,
            block_size: 1 << 20,
            parallel: 1,
            stripe_blocks: 4,
            expected_size: None,
        }
    }
}

/// Result of a successful download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadOutcome {
    /// Bytes of the range.
    pub bytes_total: u64,
    /// Bytes received in this run.
    pub bytes_received: u64,
    /// Offset this run resumed from.
    pub resumed_from: u64,
    /// SHA-256 of the range, when the run started at 0.
    pub sha256: Option<Sha256Digest>,
    /// Readers actually used.
    pub readers: usize,
    /// Wall time of the run.
    pub elapsed: Duration,
}

struct Delivery<'a> {
    sink: &'a mut dyn DownloadSink,
    hasher: Option<Sha256>,
    delivered: u64,
    total: u64,
    observer: &'a dyn EngineObserver,
}

impl Delivery<'_> {
    async fn deliver(&mut self, data: Bytes) -> StoreResult<()> {
        if let Some(h) = &mut self.hasher {
            h.update(&data);
        }
        let len = data.len() as u64;
        self.sink.write_at(self.delivered, data).await?;
        self.delivered += len;
        self.observer.on_bytes(self.delivered, self.total);
        Ok(())
    }
}

/// Downloads `req` into `sink`. See the module docs.
///
/// # Errors
///
/// Store errors (classified for retry), [`StoreError::IntegrityMismatch`] for
/// a wrong size, a short blob or a block the verifier rejects,
/// [`StoreError::Cancelled`].
pub async fn download(
    store: &dyn BlobStore,
    req: &DownloadRequest,
    sink: &mut dyn DownloadSink,
    verifier: Option<&dyn BlockVerifier>,
    observer: &dyn EngineObserver,
    cancel: &CancelToken,
) -> StoreResult<DownloadOutcome> {
    let started = Instant::now();
    cancel.check()?;
    let block = req.block_size.max(1);
    if block > MAX_BLOCK {
        return Err(StoreError::InvalidArgument("block size too large".into()));
    }
    observer.on_phase(Phase::Transferring);
    let primary = cancel.guard(store.open_reader(req.lane, &req.source)).await?;
    let size = primary.size();
    if req.expected_size.is_some_and(|e| e != size) {
        primary.close().await;
        return Err(StoreError::IntegrityMismatch(format!(
            "blob has {size} bytes, expected {}",
            req.expected_size.unwrap_or_default()
        )));
    }
    let range = req.range.unwrap_or(ByteRange::new(0, size));
    if range.end() > size {
        primary.close().await;
        return Err(StoreError::IntegrityMismatch(format!(
            "blob has {size} bytes, range ends at {}",
            range.end()
        )));
    }
    let total = range.len;
    let start = req.resume_from.min(total) / block * block;
    let mut out = Delivery {
        sink,
        hasher: (start == 0).then(Sha256::new),
        delivered: start,
        total,
        observer,
    };
    observer.on_bytes(start, total);

    let stripe = block.saturating_mul(req.stripe_blocks.max(1));
    let mut readers = vec![primary];
    let wanted = req.parallel.clamp(1, MAX_PARALLEL);
    if wanted > 1 && total - start > 2 * stripe {
        for _ in 1..wanted {
            match tokio::time::timeout(EXTRA_READER_WAIT, store.open_reader(req.lane, &req.source))
                .await
            {
                Ok(Ok(r)) => readers.push(r),
                _ => break,
            }
        }
    }
    let used = readers.len();
    let result = if used == 1 {
        let reader = readers.first_mut().ok_or(StoreError::Cancelled)?;
        sequential(reader.as_mut(), range, start, block, verifier, &mut out, cancel).await
    } else {
        let pool = Mutex::new(std::mem::take(&mut readers));
        let r =
            parallel(&pool, range, start, block, stripe, used, verifier, &mut out, cancel).await;
        readers = pool.into_inner().unwrap_or_else(PoisonError::into_inner);
        r
    };
    for r in readers {
        r.close().await;
    }
    result?;
    if out.delivered != total {
        return Err(StoreError::IntegrityMismatch(format!(
            "blob ended after {} of {total} bytes",
            out.delivered
        )));
    }
    cancel.guard(out.sink.finish()).await?;
    Ok(DownloadOutcome {
        bytes_total: total,
        bytes_received: total - start,
        resumed_from: start,
        sha256: out.hasher.map(Sha256Digest::from_hasher),
        readers: used,
        elapsed: started.elapsed(),
    })
}

fn verify_block(
    verifier: Option<&dyn BlockVerifier>,
    block: u64,
    offset: u64,
    data: &[u8],
) -> StoreResult<()> {
    match verifier {
        Some(v) => v.verify(offset / block, offset, data),
        None => Ok(()),
    }
}

/// One reader streaming the whole remaining range; blocks cut as data arrives.
async fn sequential(
    reader: &mut dyn BlobReader,
    range: ByteRange,
    start: u64,
    block: u64,
    verifier: Option<&dyn BlockVerifier>,
    out: &mut Delivery<'_>,
    cancel: &CancelToken,
) -> StoreResult<()> {
    let total = range.len;
    let mut chunks = reader.chunks(ByteRange::new(range.offset + start, total - start));
    #[allow(clippy::cast_possible_truncation, reason = "block <= MAX_BLOCK")]
    let mut buf = BytesMut::with_capacity(block.min(total.max(1)) as usize);
    let mut block_start = start;
    loop {
        let next = cancel.run(chunks.next()).await.ok_or(StoreError::Cancelled)?;
        let Some(chunk) = next else { break };
        let mut chunk = chunk?;
        while !chunk.is_empty() {
            #[allow(clippy::cast_possible_truncation, reason = "block <= MAX_BLOCK")]
            let block_len = block.min(total - block_start) as usize;
            let take = (block_len - buf.len()).min(chunk.len());
            buf.extend_from_slice(&chunk.split_to(take));
            if buf.len() == block_len {
                let data = buf.split().freeze();
                verify_block(verifier, block, block_start, &data)?;
                out.deliver(data).await?;
                block_start += block_len as u64;
                if block_start >= total {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

/// Several readers fetching stripes; results consumed in order.
#[allow(clippy::too_many_arguments, reason = "internal helper")]
async fn parallel(
    pool: &Mutex<Vec<Box<dyn BlobReader>>>,
    range: ByteRange,
    start: u64,
    block: u64,
    stripe: u64,
    readers: usize,
    verifier: Option<&dyn BlockVerifier>,
    out: &mut Delivery<'_>,
    cancel: &CancelToken,
) -> StoreResult<()> {
    let total = range.len;
    let stripes = (start..total)
        .step_by(usize::try_from(stripe).unwrap_or(usize::MAX))
        .map(move |off| (off, stripe.min(total - off)));
    let fetch = |(off, len): (u64, u64)| async move {
        let mut reader = pool
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop()
            .ok_or_else(|| StoreError::Backend("no reader free".into()))?;
        let data = reader.read_at(ByteRange::new(range.offset + off, len)).await;
        pool.lock().unwrap_or_else(PoisonError::into_inner).push(reader);
        let data = data?;
        if (data.len() as u64) < len {
            return Err(StoreError::IntegrityMismatch(format!(
                "blob ended inside the range at {}",
                off + data.len() as u64
            )));
        }
        let mut b = 0u64;
        while b < len {
            let n = block.min(len - b);
            #[allow(clippy::cast_possible_truncation, reason = "within a stripe in memory")]
            verify_block(verifier, block, off + b, &data[b as usize..(b + n) as usize])?;
            b += n;
        }
        Ok::<_, StoreError>(data)
    };
    let mut results = stream::iter(stripes).map(fetch).buffered(readers);
    loop {
        let next = cancel.run(results.next()).await.ok_or(StoreError::Cancelled)?;
        let Some(data) = next else { return Ok(()) };
        let mut data = data?;
        while !data.is_empty() {
            #[allow(clippy::cast_possible_truncation, reason = "block <= MAX_BLOCK")]
            let n = (block as usize).min(data.len());
            out.deliver(data.split_to(n)).await?;
        }
    }
}
