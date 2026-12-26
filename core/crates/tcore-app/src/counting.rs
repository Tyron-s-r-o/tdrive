// SPDX-License-Identifier: Apache-2.0
//! Bytes this profile wrote to its storage (content, packs, thumbnails, metadata), counted as
//! they are handed to the connection: the import's speed line reads this counter instead of
//! inferring a rate from confirmations, which arrive in bursts and lag the line.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use tcore_store::{
    BlobPath, BlobReader, BlobStat, BlobStore, BlobWriter, ByteRange, Capabilities, Lane,
    ListCursor, ListPage, PutManyOptions, RenameMode, Sha256Digest, SpaceInfo, StoreResult,
    WriteMode,
};

/// A store that counts the bytes written through it into `sent`.
#[derive(Debug)]
pub(crate) struct CountingStore {
    pub inner: Arc<dyn BlobStore>,
    pub sent: Arc<AtomicU64>,
}

#[async_trait]
impl BlobStore for CountingStore {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    async fn stat(&self, lane: Lane, path: &BlobPath) -> StoreResult<BlobStat> {
        self.inner.stat(lane, path).await
    }
    async fn list(
        &self,
        lane: Lane,
        dir: &BlobPath,
        cursor: Option<&ListCursor>,
        limit: usize,
    ) -> StoreResult<ListPage> {
        self.inner.list(lane, dir, cursor, limit).await
    }
    async fn create_dir_all(&self, lane: Lane, dir: &BlobPath) -> StoreResult<()> {
        self.inner.create_dir_all(lane, dir).await
    }
    async fn remove_dir(&self, lane: Lane, dir: &BlobPath) -> StoreResult<()> {
        self.inner.remove_dir(lane, dir).await
    }
    async fn delete(&self, lane: Lane, path: &BlobPath) -> StoreResult<()> {
        self.inner.delete(lane, path).await
    }
    async fn delete_many(&self, lane: Lane, paths: &[BlobPath]) -> Vec<StoreResult<()>> {
        self.inner.delete_many(lane, paths).await
    }
    async fn rename(
        &self,
        lane: Lane,
        from: &BlobPath,
        to: &BlobPath,
        mode: RenameMode,
    ) -> StoreResult<()> {
        self.inner.rename(lane, from, to, mode).await
    }
    async fn space(&self, lane: Lane) -> StoreResult<SpaceInfo> {
        self.inner.space(lane).await
    }
    async fn hard_link(&self, lane: Lane, from: &BlobPath, to: &BlobPath) -> StoreResult<()> {
        self.inner.hard_link(lane, from, to).await
    }
    async fn remote_sha256(&self, lane: Lane, path: &BlobPath) -> StoreResult<Sha256Digest> {
        self.inner.remote_sha256(lane, path).await
    }
    async fn open_reader(&self, lane: Lane, path: &BlobPath) -> StoreResult<Box<dyn BlobReader>> {
        self.inner.open_reader(lane, path).await
    }
    async fn open_writer(
        &self,
        lane: Lane,
        path: &BlobPath,
        mode: WriteMode,
    ) -> StoreResult<Box<dyn BlobWriter>> {
        let inner = self.inner.open_writer(lane, path, mode).await?;
        Ok(Box::new(CountingWriter { inner, sent: Arc::clone(&self.sent) }))
    }
    async fn read_range(
        &self,
        lane: Lane,
        path: &BlobPath,
        range: ByteRange,
    ) -> StoreResult<Bytes> {
        self.inner.read_range(lane, path, range).await
    }
    async fn put_many(
        &self,
        lane: Lane,
        items: Vec<(BlobPath, Bytes)>,
        options: PutManyOptions,
    ) -> Vec<StoreResult<()>> {
        let bytes: u64 = items.iter().map(|(_, b)| b.len() as u64).sum();
        let out = self.inner.put_many(lane, items, options).await;
        self.sent.fetch_add(bytes, Ordering::Relaxed);
        out
    }
}

#[derive(Debug)]
struct CountingWriter {
    inner: Box<dyn BlobWriter>,
    sent: Arc<AtomicU64>,
}

#[async_trait]
impl BlobWriter for CountingWriter {
    fn path(&self) -> &BlobPath {
        self.inner.path()
    }
    fn initial_size(&self) -> u64 {
        self.inner.initial_size()
    }
    fn position(&self) -> u64 {
        self.inner.position()
    }
    async fn write(&mut self, data: Bytes) -> StoreResult<()> {
        let n = data.len() as u64;
        self.inner.write(data).await?;
        self.sent.fetch_add(n, Ordering::Relaxed);
        Ok(())
    }
    async fn flush(&mut self) -> StoreResult<()> {
        self.inner.flush().await
    }
    async fn truncate(&mut self, len: u64) -> StoreResult<()> {
        self.inner.truncate(len).await
    }
    async fn finish(self: Box<Self>, sync: bool) -> StoreResult<u64> {
        self.inner.finish(sync).await
    }
}
