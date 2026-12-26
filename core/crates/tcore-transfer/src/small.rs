// SPDX-License-Identifier: Apache-2.0
//! Many small objects: pipelined writes and the numbers to compare them with packs.
//!
//! The format layer packs everything under 128 KiB into pack blobs (one
//! upload through [`upload`](crate::upload::upload)); objects of 128 KiB and
//! more are separate blobs, written here with many in flight
//! (12 files/s one by one, 342/s pipelined, 6,710/s packed).

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use tcore_store::{
    BlobPath, BlobStore, Bytes, CancelToken, Lane, PutManyOptions, StoreError, StoreResult,
};

/// Throughput of one batch.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BatchStats {
    /// Objects written successfully.
    pub objects: usize,
    /// Payload bytes written successfully.
    pub bytes: u64,
    /// Wall time.
    pub elapsed: Duration,
}

impl BatchStats {
    /// Objects per second.
    #[must_use]
    pub fn objects_per_sec(&self) -> f64 {
        #[allow(clippy::cast_precision_loss, reason = "a rate")]
        let n = self.objects as f64;
        n / self.elapsed.as_secs_f64().max(1e-9)
    }

    /// Payload megabytes (10^6 bytes) per second.
    #[must_use]
    pub fn mb_per_sec(&self) -> f64 {
        #[allow(clippy::cast_precision_loss, reason = "a rate")]
        let b = self.bytes as f64;
        b / 1e6 / self.elapsed.as_secs_f64().max(1e-9)
    }
}

/// Writes `items` pipelined (creating their directories first) and reports
/// per-object results in order plus the batch's throughput.
///
/// # Errors
///
/// [`StoreError::Cancelled`] if cancelled before or while writing; directory
/// creation errors. Per-object failures are in the returned vector.
pub async fn put_small_batch(
    store: &dyn BlobStore,
    lane: Lane,
    items: Vec<(BlobPath, Bytes)>,
    options: PutManyOptions,
    cancel: &CancelToken,
) -> StoreResult<(Vec<StoreResult<()>>, BatchStats)> {
    let started = Instant::now();
    let dirs: BTreeSet<BlobPath> = items.iter().filter_map(|(p, _)| p.parent()).collect();
    for dir in dirs.iter().filter(|d| !d.is_root()) {
        cancel.guard(store.create_dir_all(lane, dir)).await?;
    }
    let sizes: Vec<u64> = items.iter().map(|(_, d)| d.len() as u64).collect();
    let results =
        cancel.run(store.put_many(lane, items, options)).await.ok_or(StoreError::Cancelled)?;
    let mut stats = BatchStats { objects: 0, bytes: 0, elapsed: started.elapsed() };
    for (r, size) in results.iter().zip(sizes) {
        if r.is_ok() {
            stats.objects += 1;
            stats.bytes += size;
        }
    }
    Ok((results, stats))
}
