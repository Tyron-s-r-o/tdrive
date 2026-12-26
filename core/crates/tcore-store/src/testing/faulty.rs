// SPDX-License-Identifier: Apache-2.0
//! A [`BlobStore`] wrapper that injects faults.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use futures::stream::{BoxStream, StreamExt};

use crate::error::{StoreError, StoreResult};
use crate::path::BlobPath;
use crate::store::{BlobReader, BlobStore, BlobWriter};
use crate::types::{
    BlobStat, ByteRange, Capabilities, Lane, ListCursor, ListPage, PutManyOptions, RenameMode,
    Sha256Digest, SpaceInfo, WriteMode,
};

/// Disarmed value of the byte thresholds.
const OFF: u64 = u64::MAX;

/// Fault switches; all one-shot or counted, all disarmed by default.
#[derive(Debug)]
pub struct Faults {
    /// Writers fail with `ConnectionLost` once this many bytes (counted across
    /// all writers since arming) have been written; the bytes before the
    /// threshold reach the store, like a connection cut mid-upload. One shot.
    pub fail_writes_after: AtomicU64,
    /// The next [`BlobWriter::finish`] silently drops this many tail bytes but
    /// still reports the full length (a short write). One shot.
    pub drop_tail_on_finish: AtomicU64,
    /// The next N [`BlobStore::remote_sha256`] calls return a wrong digest.
    pub corrupt_hash: AtomicU32,
    /// The next N calls fail with `Busy` (refused connection).
    pub refuse: AtomicU32,
    /// The next N calls fail with `ConnectionLost`.
    pub lose_connection: AtomicU32,
    /// Readers fail with `ConnectionLost` once this many bytes (across all
    /// readers since arming) have been read. One shot.
    pub fail_reads_after: AtomicU64,
    /// [`BlobStore::remote_sha256`] reports `Unsupported` (no `sha256sum`).
    pub hash_unsupported: AtomicBool,
    /// Writers silently flip the byte at this blob offset (storage corruption). One shot.
    pub flip_byte_at: AtomicU64,
    /// Hard links: refused as unsupported (a server without `hardlink@openssh.com`) while set.
    pub hard_link_unsupported: AtomicBool,
    written: AtomicU64,
    read: AtomicU64,
}

impl Default for Faults {
    fn default() -> Self {
        Self {
            fail_writes_after: AtomicU64::new(OFF),
            drop_tail_on_finish: AtomicU64::new(0),
            corrupt_hash: AtomicU32::new(0),
            refuse: AtomicU32::new(0),
            lose_connection: AtomicU32::new(0),
            fail_reads_after: AtomicU64::new(OFF),
            hash_unsupported: AtomicBool::new(false),
            flip_byte_at: AtomicU64::new(OFF),
            hard_link_unsupported: AtomicBool::new(false),
            written: AtomicU64::new(0),
            read: AtomicU64::new(0),
        }
    }
}

impl Faults {
    /// Arms a write failure after `bytes` more bytes.
    pub fn cut_writes_after(&self, bytes: u64) {
        self.written.store(0, Ordering::SeqCst);
        self.fail_writes_after.store(bytes, Ordering::SeqCst);
    }

    /// Arms a read failure after `bytes` more bytes.
    pub fn cut_reads_after(&self, bytes: u64) {
        self.read.store(0, Ordering::SeqCst);
        self.fail_reads_after.store(bytes, Ordering::SeqCst);
    }

    fn take(counter: &AtomicU32) -> bool {
        counter.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_ok()
    }

    fn gate(&self) -> StoreResult<()> {
        if Self::take(&self.refuse) {
            return Err(StoreError::Busy("injected: connection refused".into()));
        }
        if Self::take(&self.lose_connection) {
            return Err(StoreError::ConnectionLost("injected: connection lost".into()));
        }
        Ok(())
    }
}

/// Wraps a store and injects the faults set in [`FaultyStore::faults`].
#[derive(Debug, Clone)]
pub struct FaultyStore {
    inner: Arc<dyn BlobStore>,
    faults: Arc<Faults>,
}

impl FaultyStore {
    /// Wraps `inner` with all faults disarmed.
    #[must_use]
    pub fn new(inner: Arc<dyn BlobStore>) -> Self {
        Self { inner, faults: Arc::new(Faults::default()) }
    }

    /// The fault switches.
    #[must_use]
    pub fn faults(&self) -> &Arc<Faults> {
        &self.faults
    }

    /// The wrapped store.
    #[must_use]
    pub fn inner(&self) -> &Arc<dyn BlobStore> {
        &self.inner
    }
}

#[async_trait]
impl BlobStore for FaultyStore {
    fn capabilities(&self) -> Capabilities {
        let mut c = self.inner.capabilities();
        c.hard_link &= !self.faults.hard_link_unsupported.load(Ordering::SeqCst);
        c
    }

    async fn stat(&self, lane: Lane, path: &BlobPath) -> StoreResult<BlobStat> {
        self.faults.gate()?;
        self.inner.stat(lane, path).await
    }

    async fn list(
        &self,
        lane: Lane,
        dir: &BlobPath,
        cursor: Option<&ListCursor>,
        limit: usize,
    ) -> StoreResult<ListPage> {
        self.faults.gate()?;
        self.inner.list(lane, dir, cursor, limit).await
    }

    async fn create_dir_all(&self, lane: Lane, dir: &BlobPath) -> StoreResult<()> {
        self.faults.gate()?;
        self.inner.create_dir_all(lane, dir).await
    }

    async fn remove_dir(&self, lane: Lane, dir: &BlobPath) -> StoreResult<()> {
        self.faults.gate()?;
        self.inner.remove_dir(lane, dir).await
    }

    async fn delete(&self, lane: Lane, path: &BlobPath) -> StoreResult<()> {
        self.faults.gate()?;
        self.inner.delete(lane, path).await
    }

    async fn delete_many(&self, lane: Lane, paths: &[BlobPath]) -> Vec<StoreResult<()>> {
        if let Err(e) = self.faults.gate() {
            return paths.iter().map(|_| Err(e.clone())).collect();
        }
        self.inner.delete_many(lane, paths).await
    }

    async fn rename(
        &self,
        lane: Lane,
        from: &BlobPath,
        to: &BlobPath,
        mode: RenameMode,
    ) -> StoreResult<()> {
        self.faults.gate()?;
        self.inner.rename(lane, from, to, mode).await
    }

    async fn space(&self, lane: Lane) -> StoreResult<SpaceInfo> {
        self.faults.gate()?;
        self.inner.space(lane).await
    }

    async fn hard_link(&self, lane: Lane, from: &BlobPath, to: &BlobPath) -> StoreResult<()> {
        self.faults.gate()?;
        if self.faults.hard_link_unsupported.load(Ordering::SeqCst) {
            return Err(StoreError::Unsupported("hard links (injected)"));
        }
        self.inner.hard_link(lane, from, to).await
    }

    async fn remote_sha256(&self, lane: Lane, path: &BlobPath) -> StoreResult<Sha256Digest> {
        self.faults.gate()?;
        if self.faults.hash_unsupported.load(Ordering::SeqCst) {
            return Err(StoreError::Unsupported("remote sha256 (injected)"));
        }
        let mut digest = self.inner.remote_sha256(lane, path).await?;
        if Faults::take(&self.faults.corrupt_hash) {
            digest.0[0] ^= 0xff;
        }
        Ok(digest)
    }

    async fn open_reader(&self, lane: Lane, path: &BlobPath) -> StoreResult<Box<dyn BlobReader>> {
        self.faults.gate()?;
        let inner = self.inner.open_reader(lane, path).await?;
        Ok(Box::new(FaultyReader { inner, faults: Arc::clone(&self.faults) }))
    }

    async fn open_writer(
        &self,
        lane: Lane,
        path: &BlobPath,
        mode: WriteMode,
    ) -> StoreResult<Box<dyn BlobWriter>> {
        self.faults.gate()?;
        let inner = self.inner.open_writer(lane, path, mode).await?;
        Ok(Box::new(FaultyWriter { inner, faults: Arc::clone(&self.faults) }))
    }

    async fn put_many(
        &self,
        lane: Lane,
        items: Vec<(BlobPath, Bytes)>,
        options: PutManyOptions,
    ) -> Vec<StoreResult<()>> {
        if let Err(e) = self.faults.gate() {
            return items.iter().map(|_| Err(e.clone())).collect();
        }
        self.inner.put_many(lane, items, options).await
    }
}

#[derive(Debug)]
struct FaultyWriter {
    inner: Box<dyn BlobWriter>,
    faults: Arc<Faults>,
}

#[async_trait]
impl BlobWriter for FaultyWriter {
    fn path(&self) -> &BlobPath {
        self.inner.path()
    }

    fn initial_size(&self) -> u64 {
        self.inner.initial_size()
    }

    fn position(&self) -> u64 {
        self.inner.position()
    }

    async fn write(&mut self, mut data: Bytes) -> StoreResult<()> {
        let flip = self.faults.flip_byte_at.load(Ordering::SeqCst);
        let start = self.inner.position();
        if flip != OFF
            && (start..start + data.len() as u64).contains(&flip)
            && self
                .faults
                .flip_byte_at
                .compare_exchange(flip, OFF, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            let mut copy = data.to_vec();
            #[allow(clippy::cast_possible_truncation, reason = "inside this chunk")]
            let i = (flip - start) as usize;
            copy[i] ^= 0x5a;
            data = Bytes::from(copy);
        }
        let limit = self.faults.fail_writes_after.load(Ordering::SeqCst);
        if limit != OFF {
            let before = self.faults.written.fetch_add(data.len() as u64, Ordering::SeqCst);
            if before + data.len() as u64 > limit {
                self.faults.fail_writes_after.store(OFF, Ordering::SeqCst);
                #[allow(clippy::cast_possible_truncation, reason = "< data.len()")]
                let keep = limit.saturating_sub(before) as usize;
                if keep > 0 {
                    self.inner.write(data.slice(..keep)).await?;
                }
                let _ = self.inner.flush().await;
                return Err(StoreError::ConnectionLost("injected: cut mid-upload".into()));
            }
        }
        self.inner.write(data).await
    }

    async fn flush(&mut self) -> StoreResult<()> {
        self.inner.flush().await
    }

    async fn truncate(&mut self, len: u64) -> StoreResult<()> {
        self.inner.truncate(len).await
    }

    async fn finish(mut self: Box<Self>, sync: bool) -> StoreResult<u64> {
        let drop_tail = self.faults.drop_tail_on_finish.swap(0, Ordering::SeqCst);
        if drop_tail > 0 {
            let claimed = self.inner.position();
            self.inner.truncate(claimed.saturating_sub(drop_tail)).await?;
            self.inner.finish(sync).await?;
            return Ok(claimed);
        }
        self.inner.finish(sync).await
    }
}

#[derive(Debug)]
struct FaultyReader {
    inner: Box<dyn BlobReader>,
    faults: Arc<Faults>,
}

#[async_trait]
impl BlobReader for FaultyReader {
    fn path(&self) -> &BlobPath {
        self.inner.path()
    }

    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn chunks(&mut self, range: ByteRange) -> BoxStream<'_, StoreResult<Bytes>> {
        let faults = Arc::clone(&self.faults);
        let mut failed = false;
        self.inner
            .chunks(range)
            .map(move |r| {
                let chunk = r?;
                let limit = faults.fail_reads_after.load(Ordering::SeqCst);
                if limit != OFF {
                    let before = faults.read.fetch_add(chunk.len() as u64, Ordering::SeqCst);
                    if before + chunk.len() as u64 > limit {
                        faults.fail_reads_after.store(OFF, Ordering::SeqCst);
                        failed = true;
                    }
                }
                if failed {
                    Err(StoreError::ConnectionLost("injected: cut mid-download".into()))
                } else {
                    Ok(chunk)
                }
            })
            .boxed()
    }

    async fn close(self: Box<Self>) {
        self.inner.close().await;
    }
}
