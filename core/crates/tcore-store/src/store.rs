// SPDX-License-Identifier: Apache-2.0
//! The provider-neutral storage traits.

use std::fmt;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use futures::StreamExt;
use futures::stream::BoxStream;

use crate::error::{StoreError, StoreResult};
use crate::path::BlobPath;
use crate::types::{
    BlobStat, ByteRange, Capabilities, EntryKind, Lane, ListCursor, ListEntry, ListPage,
    PutManyOptions, RenameMode, Sha256Digest, SpaceInfo, WriteMode,
};

/// A provider of blob storage (Storage Box over SFTP today; `WebDAV` or S3 later).
///
/// Object safe: the core holds providers as `Arc<dyn BlobStore>`. All paths are
/// relative to the provider's root. Directories exist explicitly, as on SFTP:
/// writing into a missing directory fails with [`StoreError::NotFound`], so
/// callers create parents with [`create_dir_all`](Self::create_dir_all).
///
/// Every method names a [`Lane`]; pooled providers schedule by it, others ignore it.
#[async_trait]
pub trait BlobStore: Send + Sync + fmt::Debug {
    /// What this provider supports.
    fn capabilities(&self) -> Capabilities;

    /// Size and kind of a blob or directory.
    async fn stat(&self, lane: Lane, path: &BlobPath) -> StoreResult<BlobStat>;

    /// One page of the children of `dir` (not recursive), sorted by name.
    /// Pass the previous page's `next` as `cursor` to continue.
    async fn list(
        &self,
        lane: Lane,
        dir: &BlobPath,
        cursor: Option<&ListCursor>,
        limit: usize,
    ) -> StoreResult<ListPage>;

    /// Creates `dir` and all missing parents. Existing directories are fine.
    async fn create_dir_all(&self, lane: Lane, dir: &BlobPath) -> StoreResult<()>;

    /// Removes an empty directory.
    async fn remove_dir(&self, lane: Lane, dir: &BlobPath) -> StoreResult<()>;

    /// Deletes a blob. [`StoreError::NotFound`] if it does not exist.
    async fn delete(&self, lane: Lane, path: &BlobPath) -> StoreResult<()>;

    /// Deletes many blobs; one result per path, in order. Pooled providers
    /// pipeline the requests (SFTP: 400–1,000/s against 37/s one by one).
    async fn delete_many(&self, lane: Lane, paths: &[BlobPath]) -> Vec<StoreResult<()>> {
        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            out.push(self.delete(lane, p).await);
        }
        out
    }

    /// Renames `from` to `to`; see [`RenameMode`].
    async fn rename(
        &self,
        lane: Lane,
        from: &BlobPath,
        to: &BlobPath,
        mode: RenameMode,
    ) -> StoreResult<()>;

    /// Total and free capacity.
    async fn space(&self, lane: Lane) -> StoreResult<SpaceInfo>;

    /// Creates `to` as a second name of the existing blob `from` (a hard link): both names
    /// then refer to the same bytes, deleting one keeps the other, and the bytes are stored
    /// once. `to`'s directory must exist; an existing `to` is never replaced
    /// ([`StoreError::AlreadyExists`]). Share links use it to expose a finished, immutable
    /// library blob in a share folder without copying it (`docs/format/shares.md` §5.1).
    ///
    /// The default is [`StoreError::Unsupported`]; check [`Capabilities::hard_link`].
    async fn hard_link(&self, lane: Lane, from: &BlobPath, to: &BlobPath) -> StoreResult<()> {
        let _ = (lane, from, to);
        Err(StoreError::Unsupported("hard links"))
    }

    /// SHA-256 of a blob computed by the storage itself, without downloading it.
    /// [`StoreError::Unsupported`] if the provider cannot do it.
    async fn remote_sha256(&self, lane: Lane, path: &BlobPath) -> StoreResult<Sha256Digest>;

    /// Opens a blob for ranged, pipelined reads.
    async fn open_reader(&self, lane: Lane, path: &BlobPath) -> StoreResult<Box<dyn BlobReader>>;

    /// Opens the single writer of a blob. A second writer on the same path in
    /// the same store is refused with [`StoreError::Conflict`].
    async fn open_writer(
        &self,
        lane: Lane,
        path: &BlobPath,
        mode: WriteMode,
    ) -> StoreResult<Box<dyn BlobWriter>>;

    /// Reads one range (short at end of blob).
    async fn read_range(
        &self,
        lane: Lane,
        path: &BlobPath,
        range: ByteRange,
    ) -> StoreResult<Bytes> {
        let mut reader = self.open_reader(lane, path).await?;
        let out = reader.read_at(range).await;
        reader.close().await;
        out
    }

    /// Writes many small objects; one result per item, in order. Pooled
    /// providers pipeline them (SFTP: ~30× faster than one by one). With
    /// `atomic`, each object is written under `<path>.part` and renamed.
    async fn put_many(
        &self,
        lane: Lane,
        items: Vec<(BlobPath, Bytes)>,
        options: PutManyOptions,
    ) -> Vec<StoreResult<()>> {
        let mut out = Vec::with_capacity(items.len());
        for (path, data) in items {
            out.push(put_one(self, lane, &path, data, options).await);
        }
        out
    }
}

/// Writes one small object through the generic writer API (fallback of `put_many`).
pub(crate) async fn put_one<S: BlobStore + ?Sized>(
    store: &S,
    lane: Lane,
    path: &BlobPath,
    data: Bytes,
    options: PutManyOptions,
) -> StoreResult<()> {
    let (target, mode) = if options.atomic {
        (path.with_suffix(".part")?, WriteMode::Truncate)
    } else if options.no_replace {
        (path.clone(), WriteMode::CreateNew)
    } else {
        (path.clone(), WriteMode::Truncate)
    };
    let mut writer = store.open_writer(lane, &target, mode).await?;
    writer.write(data).await?;
    writer.finish(false).await?;
    if options.atomic {
        let mode = if options.no_replace { RenameMode::NoReplace } else { RenameMode::Replace };
        if let Err(e) = store.rename(lane, &target, path, mode).await {
            let _ = store.delete(lane, &target).await;
            return Err(e);
        }
    }
    Ok(())
}

/// The single, append-only writer of one blob.
///
/// Bytes go to [`position`](Self::position) and the position only grows (or is
/// reset by [`truncate`](Self::truncate)), so writes are always in offset
/// order. Providers may pipeline: [`write`](Self::write) returns once the data
/// is queued within a bounded window, [`flush`](Self::flush) waits for every
/// acknowledgement. Dropping a writer without [`finish`](Self::finish)
/// abandons it: the blob keeps whatever reached the storage (resume handles that).
#[async_trait]
pub trait BlobWriter: Send + fmt::Debug {
    /// The blob being written.
    fn path(&self) -> &BlobPath;

    /// Size of the blob when the writer was opened (non-zero only for [`WriteMode::Resume`]).
    fn initial_size(&self) -> u64;

    /// Offset of the next byte written.
    fn position(&self) -> u64;

    /// Appends `data` at [`position`](Self::position).
    async fn write(&mut self, data: Bytes) -> StoreResult<()>;

    /// Waits until everything written so far is acknowledged by the storage.
    async fn flush(&mut self) -> StoreResult<()>;

    /// Flushes, sets the blob's size to `len` and continues writing at `len`.
    async fn truncate(&mut self, len: u64) -> StoreResult<()>;

    /// Flushes, optionally makes the data durable (`fsync`), closes the blob and
    /// returns the number of bytes the writer believes it holds.
    async fn finish(self: Box<Self>, sync: bool) -> StoreResult<u64>;
}

/// Ranged, pipelined reads of one blob.
#[async_trait]
pub trait BlobReader: Send + fmt::Debug {
    /// The blob being read.
    fn path(&self) -> &BlobPath;

    /// Size of the blob when it was opened.
    fn size(&self) -> u64;

    /// Consecutive chunks covering `range`, in order; ends early at end of blob.
    /// Providers keep several requests in flight while the stream is polled.
    fn chunks(&mut self, range: ByteRange) -> BoxStream<'_, StoreResult<Bytes>>;

    /// Reads `range` into one buffer (short at end of blob).
    async fn read_at(&mut self, range: ByteRange) -> StoreResult<Bytes> {
        let len = usize::try_from(range.len)
            .map_err(|_| StoreError::InvalidArgument("range too large for memory".into()))?;
        let mut buf = BytesMut::with_capacity(len.min(64 << 20));
        let mut chunks = self.chunks(range);
        while let Some(chunk) = chunks.next().await {
            buf.extend_from_slice(&chunk?);
        }
        Ok(buf.freeze())
    }

    /// Closes the reader.
    async fn close(self: Box<Self>);
}

/// All children of `dir`, following every page.
///
/// # Errors
///
/// Whatever [`BlobStore::list`] returns.
pub async fn list_all<S: BlobStore + ?Sized>(
    store: &S,
    lane: Lane,
    dir: &BlobPath,
) -> StoreResult<Vec<ListEntry>> {
    let mut out = Vec::new();
    let mut cursor: Option<ListCursor> = None;
    loop {
        let page = store.list(lane, dir, cursor.as_ref(), 1000).await?;
        out.extend(page.entries);
        match page.next {
            Some(next) => cursor = Some(next),
            None => return Ok(out),
        }
    }
}

/// Deletes `dir` and everything below it (blobs pipelined through
/// [`BlobStore::delete_many`]). Returns `(blobs, directories)` removed. The
/// root itself cannot be removed this way.
///
/// # Errors
///
/// [`StoreError::InvalidArgument`] for the root; otherwise the first failure.
pub async fn delete_tree<S: BlobStore + ?Sized>(
    store: &S,
    lane: Lane,
    dir: &BlobPath,
) -> StoreResult<(u64, u64)> {
    if dir.is_root() {
        return Err(StoreError::InvalidArgument("refusing to delete the store root".into()));
    }
    let mut blobs = 0u64;
    let mut dirs_in_order = Vec::new();
    let mut stack = vec![dir.clone()];
    while let Some(current) = stack.pop() {
        let entries = match list_all(store, lane, &current).await {
            Ok(e) => e,
            Err(StoreError::NotFound) => continue,
            Err(e) => return Err(e),
        };
        let mut files = Vec::new();
        for entry in entries {
            let child = current.join(&entry.name)?;
            match entry.kind {
                EntryKind::Dir => stack.push(child),
                EntryKind::File | EntryKind::Other => files.push(child),
            }
        }
        for result in store.delete_many(lane, &files).await {
            match result {
                Ok(()) | Err(StoreError::NotFound) => blobs += 1,
                Err(e) => return Err(e),
            }
        }
        dirs_in_order.push(current);
    }
    let mut dirs = 0u64;
    for d in dirs_in_order.iter().rev() {
        match store.remove_dir(lane, d).await {
            Ok(()) | Err(StoreError::NotFound) => dirs += 1,
            Err(e) => return Err(e),
        }
    }
    Ok((blobs, dirs))
}
