// SPDX-License-Identifier: Apache-2.0
//! Runs an [`Engine`] against a real [`OpLogTransport`] and [`BlobStore`] on the core's Tokio
//! runtime.
//!
//! - [`SyncDriver::run`] loops until its [`CancelToken`] fires: it feeds the engine with
//!   head signals, ticks and the results of the actions it executes (each action runs as its
//!   own task; results come back through a channel, so the engine is never blocked by I/O).
//! - [`SyncDriver::submit`] records user intents; [`SyncDriver::open_content`] downloads and
//!   decrypts one file version into a local file and records it in the content cache.
//! - The observer ([`SyncObserver`]) receives the [`Status`] after every step, on a worker
//!   thread, with no lock held.
//!
//! Content is encrypted on the fly while it is uploaded ([`SegmentSource`]: random access,
//! so `tcore-transfer` can resume an interrupted segment and re-hash its prefix); metadata
//! objects (checkpoints, snapshots) replace their predecessors atomically.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use tcore_crypto::rng::SecureRandom;
use tcore_crypto::wrap::unwrap_file_key;
use tcore_crypto::{CollectionKey, FileId, FileKey, ObjectId};
use tcore_format::content::{
    ContentLayout, ContentParams, SegmentCipher, SegmentHeader, StreamDecryptor,
};
use tcore_format::{ObjectHeader, ObjectKind, pack};
use tcore_meta::db::StateRead;
use tcore_meta::sealed::{self, HEADS_DIR, META_DIR, parse_snapshot_name};
use tcore_meta::{Content, MetaError, TreeRead, Version};
use tcore_store::{
    BlobPath, BlobStore, ByteRange, CancelToken, EntryKind, Lane, StoreError, StoreResult, list_all,
};
use tcore_transfer::{
    BytesSource, NoObserver, UploadRequest, UploadSource as TransferSource, VerifyPolicy, upload,
};
use tokio::sync::{Mutex, mpsc};

use crate::engine::Engine;
use crate::spec::{
    Accepted, Action, EngineError, Input, Intent, ListedBlob, ListedPage, SegmentSpec, Status,
    StorageFailure, UploadSource,
};
use crate::transport::OpLogTransport;

/// Receives engine status changes. Called on a core worker thread; must return quickly.
pub trait SyncObserver: Send + Sync {
    /// The status after a step.
    fn on_status(&self, status: &Status);
}

/// Milliseconds since the Unix epoch.
#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Largest checkpoint object read (a checkpoint is well under 1 MiB even with many leases).
const MAX_CHECKPOINT_BYTES: u64 = 1 << 20;
/// Largest snapshot read into memory.
const MAX_SNAPSHOT_BYTES: u64 = 1 << 30;

fn sfail(e: &impl std::fmt::Display) -> StorageFailure {
    StorageFailure(e.to_string())
}

/// Ciphertext of one content segment, produced block by block from the source file.
///
/// Nonce discipline (`docs/format/content.md` §4): the header salt is read
/// from the object already on storage when there is one (the final blob after a lost answer, or
/// the `.part` being resumed) and drawn fresh otherwise, so a segment written from its
/// beginning always gets a new salt; and every plaintext block is checked against the digest
/// pinned when the change was made before it is encrypted. A (file key, salt) pair therefore
/// never encrypts two different plaintexts: a changed source fails the upload ("source
/// changed") instead of producing ciphertext.
#[derive(Debug)]
pub struct SegmentSource {
    spec: SegmentSpec,
    header: [u8; tcore_format::content::HEADER_LEN],
    cipher: SegmentCipher,
    layout: ContentLayout,
    file: Mutex<tokio::fs::File>,
}

/// The salt of a segment object already on storage under `path`, if its header is complete and
/// matches the segment.
async fn stored_salt(
    store: &dyn BlobStore,
    path: &BlobPath,
    spec: &SegmentSpec,
) -> StoreResult<Option<[u8; 32]>> {
    let hl = tcore_format::content::HEADER_LEN as u64;
    let st = match store.stat(Lane::Bulk, path).await {
        Ok(st) => st,
        Err(StoreError::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    if st.size < hl {
        return Ok(None);
    }
    let raw = store.read_range(Lane::Bulk, path, ByteRange::new(0, hl)).await?;
    let Ok(h) = SegmentHeader::decode(&raw) else { return Ok(None) };
    let params_match = h.params().block_size() == spec.block_size
        && h.params().segment_blocks() == spec.segment_blocks;
    Ok((params_match && h.segment_index() == spec.index).then(|| h.salt()))
}

impl SegmentSource {
    /// Opens the source file for writing `spec` to `dest` and derives the segment cipher: the
    /// salt comes from the final blob or its `.part` if one is on `store` (a `.part` without a
    /// complete header is deleted), otherwise it is fresh.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidArgument`] if the file cannot be opened, the key cannot be
    /// unwrapped, the parameters are invalid or the content is not pinned; storage errors.
    pub async fn open(
        spec: SegmentSpec,
        collection: &CollectionKey,
        store: &dyn BlobStore,
        dest: &BlobPath,
    ) -> StoreResult<Self> {
        let bad =
            |e: &dyn std::fmt::Display| StoreError::InvalidArgument(format!("segment source: {e}"));
        let key: FileKey =
            unwrap_file_key(collection, &spec.file_id, &spec.key.wrapped).map_err(|e| bad(&e))?;
        let params =
            ContentParams::new(spec.block_size, spec.segment_blocks).map_err(|e| bad(&e))?;
        let layout = params.layout(spec.file_size).map_err(|e| bad(&e))?;
        if Some(spec.block_digests.len())
            != layout.segment_block_count(spec.index).map(|n| n as usize)
        {
            return Err(bad(&"the segment's content is not pinned"));
        }
        let part = dest.with_suffix(".part")?;
        let stored = match stored_salt(store, dest, &spec).await? {
            Some(s) => Some(s),
            None => stored_salt(store, &part, &spec).await?,
        };
        let salt = if let Some(s) = stored {
            s
        } else {
            // Starting from the beginning: whatever is under `.part` is dropped (a header-less
            // stub would otherwise be kept as a resumed prefix).
            match store.delete(Lane::Bulk, &part).await {
                Ok(()) | Err(StoreError::NotFound) => {}
                Err(e) => return Err(e),
            }
            tcore_crypto::rng::random_array(&mut tcore_crypto::OsRandom).map_err(|e| bad(&e))?
        };
        let mut raw = Vec::with_capacity(tcore_format::content::HEADER_LEN);
        raw.extend_from_slice(&ObjectHeader::current(ObjectKind::ContentSegment).encode());
        raw.extend_from_slice(&spec.block_size.to_be_bytes());
        raw.extend_from_slice(&spec.segment_blocks.to_be_bytes());
        raw.extend_from_slice(&spec.index.to_be_bytes());
        raw.extend_from_slice(&salt);
        let header = SegmentHeader::decode(&raw).map_err(|e| bad(&e))?;
        let cipher = SegmentCipher::new(&key, &spec.file_id, &header).map_err(|e| bad(&e))?;
        // A staged copy that is gone is a state of its own: the file has to be supplied again.
        let file = match tokio::fs::File::open(&spec.path).await {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(StoreError::SourceMissing);
            }
            Err(e) => return Err(bad(&e)),
        };
        let mut h = [0u8; tcore_format::content::HEADER_LEN];
        h.copy_from_slice(&raw);
        Ok(Self { spec, header: h, cipher, layout, file: Mutex::new(file) })
    }

    /// The header salt this source encrypts under.
    #[must_use]
    pub fn salt(&self) -> [u8; 32] {
        let mut s = [0u8; 32];
        s.copy_from_slice(&self.header[20..52]);
        s
    }

    async fn block(&self, b: u32) -> StoreResult<Vec<u8>> {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        let len = self
            .layout
            .block_plaintext_len(self.spec.index, b)
            .ok_or_else(|| StoreError::InvalidArgument("block outside the segment".into()))?;
        let offset = self.spec.offset + u64::from(b) * u64::from(self.spec.block_size);
        let mut buf = zeroize::Zeroizing::new(vec![0u8; len as usize]);
        {
            let mut f = self.file.lock().await;
            f.seek(std::io::SeekFrom::Start(offset))
                .await
                .map_err(|e| StoreError::InvalidArgument(e.to_string()))?;
            f.read_exact(&mut buf)
                .await
                .map_err(|e| StoreError::InvalidArgument(format!("source changed: {e}")))?;
        }
        let pinned = self.spec.block_digests.get(b as usize).ok_or_else(|| {
            StoreError::InvalidArgument("block outside the pinned content".into())
        })?;
        if tcore_crypto::hash::sha256(&[&buf]) != *pinned {
            return Err(StoreError::InvalidArgument("source changed since it was imported".into()));
        }
        let last = self.layout.is_last_block(self.spec.index, b);
        self.cipher
            .seal_block(b, last, &buf)
            .map_err(|e| StoreError::InvalidArgument(e.to_string()))
    }
}

fn us(v: u64) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

#[async_trait]
impl TransferSource for SegmentSource {
    #[allow(clippy::misnamed_getters, reason = "the source's length is the ciphertext length")]
    fn len(&self) -> u64 {
        self.spec.ciphertext_len
    }

    async fn read_at(&self, offset: u64, len: usize) -> StoreResult<Bytes> {
        let end = (offset + len as u64).min(self.spec.ciphertext_len);
        let mut out = Vec::with_capacity(len);
        let mut pos = offset;
        let hl = self.header.len() as u64;
        let stride = u64::from(self.spec.block_size) + 16;
        while pos < end {
            if pos < hl {
                let take = us(hl.min(end) - pos);
                out.extend_from_slice(&self.header[us(pos)..us(pos) + take]);
                pos += take as u64;
                continue;
            }
            let b = u32::try_from((pos - hl) / stride)
                .map_err(|_| StoreError::InvalidArgument("offset".into()))?;
            let start = hl + u64::from(b) * stride;
            let block = self.block(b).await?;
            let from = us(pos - start);
            let to = us(end - start).min(block.len());
            if from >= to {
                break;
            }
            out.extend_from_slice(&block[from..to]);
            pos = start + to as u64;
        }
        Ok(Bytes::from(out))
    }
}

/// Runs the engine's blob uploads somewhere else than inline (the apps: as persistent,
/// pausable jobs of a `tcore_transfer::TransferManager`).
#[async_trait]
pub trait BlobUploader: Send + Sync + std::fmt::Debug {
    /// Writes `source` to `path` (via `<path>.part`, verified, renamed) and returns the SHA-256
    /// and size of the blob on storage. Must be idempotent: called again for the same blob
    /// after a failure or a restart.
    async fn upload(
        &self,
        blob: tcore_crypto::BlobId,
        path: &str,
        source: UploadSource,
        cancel: &CancelToken,
    ) -> StoreResult<([u8; 32], u64)>;
}

/// Executes [`Action`]s against storage and the server. Shared by the driver's tasks.
#[derive(Debug)]
pub struct Executor {
    transport: Arc<dyn OpLogTransport>,
    store: Arc<dyn BlobStore>,
    collection: CollectionKey,
    uploader: Option<Arc<dyn BlobUploader>>,
    /// Whether the engine's verification is settled ([`Engine::deletion_safe`]); checked
    /// before every batch of a collection's deletions. Closed until a driver opens it.
    deletions_allowed: std::sync::atomic::AtomicBool,
    /// Whether uploads of this device are running ([`Engine::uploading`], mirrored after every
    /// step): a garbage collection's listing stops then.
    uploading: std::sync::atomic::AtomicBool,
}

/// Paths deleted between two checks of [`Executor::allow_deletions`].
const DELETE_BATCH: usize = 32;
/// Directories a garbage collection lists at once (a library of 50,000 content objects spreads
/// over some 40,000 `blobs/ab/cd` directories: one round trip after the other took an hour).
const LIST_PARALLEL: usize = 4;

impl Executor {
    /// An executor for one account.
    #[must_use]
    pub const fn new(
        transport: Arc<dyn OpLogTransport>,
        store: Arc<dyn BlobStore>,
        collection: CollectionKey,
    ) -> Self {
        Self {
            transport,
            store,
            collection,
            uploader: None,
            deletions_allowed: std::sync::atomic::AtomicBool::new(false),
            uploading: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Routes blob uploads through `uploader` instead of uploading inline.
    #[must_use]
    pub fn with_uploader(mut self, uploader: Arc<dyn BlobUploader>) -> Self {
        self.uploader = Some(uploader);
        self
    }

    /// The store.
    #[must_use]
    pub fn store(&self) -> &Arc<dyn BlobStore> {
        &self.store
    }

    /// Opens or closes deletions (the driver mirrors [`Engine::deletion_safe`] after every
    /// engine step): a collection planned while verification was settled stops deleting as
    /// soon as it is not (a halt, a compaction claim, a fresh import).
    pub fn allow_deletions(&self, allowed: bool) {
        self.deletions_allowed.store(allowed, std::sync::atomic::Ordering::SeqCst);
    }

    /// Tells the executor whether uploads are running (the driver mirrors
    /// [`Engine::uploading`] after every step).
    pub fn set_uploading(&self, uploading: bool) {
        self.uploading.store(uploading, std::sync::atomic::Ordering::SeqCst);
    }

    async fn put_meta(&self, path: &str, bytes: Vec<u8>, cancel: &CancelToken) -> StoreResult<()> {
        let dest = BlobPath::new(path)?;
        if let Some(parent) = dest.parent() {
            self.store.create_dir_all(Lane::Interactive, &parent).await?;
        }
        let mut req = UploadRequest::new(dest);
        req.lane = Lane::Interactive;
        req.replace = true;
        req.verify = VerifyPolicy::Auto { samples: 4 };
        upload(self.store.as_ref(), &BytesSource(Bytes::from(bytes)), &req, &NoObserver, cancel)
            .await?;
        Ok(())
    }

    async fn get(&self, path: &BlobPath, max: u64) -> StoreResult<Vec<u8>> {
        let st = self.store.stat(Lane::Interactive, path).await?;
        // The provider chooses these sizes; never allocate beyond a bound.
        if st.size > max {
            return Err(StoreError::IntegrityMismatch(format!(
                "{path} is larger than {max} bytes"
            )));
        }
        let b = self.store.read_range(Lane::Interactive, path, ByteRange::new(0, st.size)).await?;
        Ok(b.to_vec())
    }

    async fn upload_blob(
        &self,
        blob: tcore_crypto::BlobId,
        path: &str,
        source: UploadSource,
        cancel: &CancelToken,
    ) -> StoreResult<([u8; 32], u64)> {
        if let Some(uploader) = &self.uploader {
            return uploader.upload(blob, path, source, cancel).await;
        }
        let dest = BlobPath::new(path)?;
        if let Some(parent) = dest.parent() {
            self.store.create_dir_all(Lane::Bulk, &parent).await?;
        }
        let req = UploadRequest::new(dest);
        let outcome = match source {
            UploadSource::Pack(bytes) => {
                upload(
                    self.store.as_ref(),
                    &BytesSource(Bytes::from(bytes)),
                    &req,
                    &NoObserver,
                    cancel,
                )
                .await?
            }
            UploadSource::Segment(spec) => {
                let src =
                    SegmentSource::open(spec, &self.collection, self.store.as_ref(), &req.dest)
                        .await?;
                upload(self.store.as_ref(), &src, &req, &NoObserver, cancel).await?
            }
        };
        Ok((outcome.sha256.0, outcome.bytes_total))
    }

    async fn list_files(&self, dir: &str, depth: usize) -> StoreResult<Vec<String>> {
        Ok(self.list_files_timed(dir, depth, false).await?.into_iter().map(|(p, _)| p).collect())
    }

    /// Files below `dir` (up to `depth` levels of directories) with their modification time.
    /// `background`: a garbage collection's listing — [`LIST_PARALLEL`] directories at once, and
    /// it stops with [`StoreError::Cancelled`] as soon as uploads run.
    async fn list_files_timed(
        &self,
        dir: &str,
        depth: usize,
        background: bool,
    ) -> StoreResult<Vec<(String, Option<u64>)>> {
        use futures::stream::{FuturesUnordered, StreamExt};
        let width = if background { LIST_PARALLEL } else { 1 };
        let mut out = Vec::new();
        let mut queue = vec![(BlobPath::new(dir)?, depth)];
        let mut running = FuturesUnordered::new();
        loop {
            while running.len() < width
                && let Some((d, left)) = queue.pop()
            {
                running.push(async move {
                    let r = list_all(self.store.as_ref(), Lane::Bulk, &d).await;
                    (d, left, r)
                });
            }
            let Some((d, left, r)) = running.next().await else { break };
            if background && self.uploading.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StoreError::Cancelled);
            }
            let entries = match r {
                Ok(e) => e,
                Err(StoreError::NotFound) => continue,
                Err(e) => return Err(e),
            };
            for e in entries {
                let p = d.join(&e.name)?;
                match e.kind {
                    EntryKind::Dir if left > 0 => queue.push((p, left - 1)),
                    EntryKind::File => {
                        let modified = e
                            .modified
                            .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
                            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                        out.push((p.as_str().to_owned(), modified));
                    }
                    _ => {}
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// One step of a garbage collection's listing ([`Action::ListBlobs`]): the units
    /// (`blobs/<ab>` with the directories below it, `packs/<ab>`) after `after` in byte order,
    /// at most `max_units`; the snapshots and checkpoints once the last unit is listed. Stops
    /// early as soon as this device uploads, with the units listed completely so far.
    async fn list_step(&self, after: Option<&str>, max_units: u32) -> StoreResult<ListedPage> {
        let uploading = || self.uploading.load(std::sync::atomic::Ordering::SeqCst);
        let mut units = Vec::new();
        for top in ["blobs", "packs"] {
            match list_all(self.store.as_ref(), Lane::Bulk, &BlobPath::new(top)?).await {
                Ok(entries) => {
                    units.extend(
                        entries
                            .into_iter()
                            .filter(|e| matches!(e.kind, EntryKind::Dir))
                            .map(|e| format!("{top}/{}", e.name)),
                    );
                }
                Err(StoreError::NotFound) => {}
                Err(e) => return Err(e),
            }
        }
        units.sort();
        units.retain(|u| after.is_none_or(|a| u.as_str() > a));
        let max = usize::try_from(max_units.max(1)).unwrap_or(usize::MAX);
        let mut page = ListedPage::default();
        for unit in units.iter().take(max) {
            if uploading() {
                page.yielded = true;
                return Ok(page);
            }
            let depth = usize::from(unit.starts_with("blobs/"));
            match self.list_files_timed(unit, depth, true).await {
                Ok(files) => {
                    page.blobs.extend(
                        files
                            .into_iter()
                            .map(|(path, modified_ms)| ListedBlob { path, modified_ms }),
                    );
                    page.last_unit = Some(unit.clone());
                }
                Err(StoreError::Cancelled) => {
                    page.yielded = true;
                    return Ok(page);
                }
                Err(e) => return Err(e),
            }
        }
        if units.len() <= max {
            for dir in [META_DIR, HEADS_DIR] {
                for (path, modified_ms) in self.list_files_timed(dir, 0, true).await? {
                    page.metadata.push(ListedBlob { path, modified_ms });
                }
            }
            page.done = true;
        }
        Ok(page)
    }

    /// Runs one action and returns the engine input that reports its result.
    #[allow(clippy::too_many_lines, reason = "one arm per action")]
    pub async fn execute(&self, action: Action, cancel: &CancelToken) -> Option<Input> {
        Some(match action {
            Action::Fetch { after, limit } => {
                Input::Fetched(self.transport.fetch(after, limit).await)
            }
            Action::Head => Input::HeadFetched(self.transport.head().await),
            Action::Submit { batch, ops } => {
                Input::Submitted { batch, result: self.transport.submit(&ops).await }
            }
            Action::RegisterSnapshot { seq, locator } => {
                Input::SnapshotRegistered(self.transport.register_snapshot(seq, &locator).await)
            }
            Action::Upload { blob, path, source } => Input::Uploaded {
                blob,
                result: self.upload_blob(blob, &path, source, cancel).await.map_err(|e| sfail(&e)),
            },
            Action::WriteCheckpoint { device, path, bytes, revision, leases } => {
                Input::CheckpointWritten {
                    device,
                    revision,
                    leases,
                    result: self.put_meta(&path, bytes, cancel).await.map_err(|e| sfail(&e)),
                }
            }
            Action::ReadCheckpoints => {
                let r: StoreResult<Vec<(String, Vec<u8>)>> = async {
                    // Only the newest revision of each device is read.
                    let mut newest: std::collections::BTreeMap<
                        tcore_crypto::DeviceId,
                        (u64, String),
                    > = std::collections::BTreeMap::new();
                    for p in self.list_files(HEADS_DIR, 0).await? {
                        let name = p.rsplit('/').next().unwrap_or_default();
                        if let Some((device, revision)) = sealed::parse_checkpoint_name(name)
                            && newest.get(&device).is_none_or(|(r, _)| revision > *r)
                        {
                            newest.insert(device, (revision, p.clone()));
                        }
                    }
                    let mut out = Vec::new();
                    for (_, (_, p)) in newest {
                        let name = p.rsplit('/').next().unwrap_or_default().to_owned();
                        out.push((name, self.get(&BlobPath::new(p)?, MAX_CHECKPOINT_BYTES).await?));
                    }
                    Ok(out)
                }
                .await;
                Input::CheckpointsRead(r.map_err(|e| sfail(&e)))
            }
            Action::WriteSnapshot { path, bytes, seq, locator } => Input::SnapshotWritten {
                seq,
                locator,
                result: self.put_meta(&path, bytes, cancel).await.map_err(|e| sfail(&e)),
            },
            Action::ReadSnapshot { min_seq } => {
                let r: StoreResult<Option<(u64, ObjectId, Vec<u8>)>> = async {
                    let mut best: Option<(u64, ObjectId, String)> = None;
                    for p in self.list_files(META_DIR, 0).await? {
                        let name = p.rsplit('/').next().unwrap_or_default();
                        if let Some((seq, obj)) = parse_snapshot_name(name)
                            && seq >= min_seq
                            && best.as_ref().is_none_or(|b| seq > b.0)
                        {
                            best = Some((seq, obj, p));
                        }
                    }
                    match best {
                        None => Ok(None),
                        Some((seq, obj, p)) => Ok(Some((
                            seq,
                            obj,
                            self.get(&BlobPath::new(p)?, MAX_SNAPSHOT_BYTES).await?,
                        ))),
                    }
                }
                .await;
                Input::SnapshotRead(r.map_err(|e| sfail(&e)))
            }
            Action::ListBlobs { after, max_units } => {
                let r = self.list_step(after.as_deref(), max_units).await;
                Input::BlobsListed(r.map_err(|e| match e {
                    StoreError::Cancelled => StorageFailure(crate::spec::LISTING_YIELDED.into()),
                    e => sfail(&e),
                }))
            }
            Action::DeleteBlobs { paths } => {
                let mut parsed = Vec::with_capacity(paths.len());
                for p in &paths {
                    match BlobPath::new(p.clone()) {
                        Ok(b) => parsed.push(b),
                        Err(e) => return Some(Input::BlobsDeleted(Err(sfail(&e)))),
                    }
                }
                for batch in parsed.chunks(DELETE_BATCH) {
                    if !self.deletions_allowed.load(std::sync::atomic::Ordering::SeqCst) {
                        return Some(Input::BlobsDeleted(Err(StorageFailure(
                            crate::spec::DELETION_PAUSED.into(),
                        ))));
                    }
                    let results = self.store.delete_many(Lane::Bulk, batch).await;
                    if let Some(e) = results.into_iter().find_map(|r| match r {
                        Ok(()) | Err(StoreError::NotFound) => None,
                        Err(e) => Some(e),
                    }) {
                        return Some(Input::BlobsDeleted(Err(sfail(&e))));
                    }
                }
                Input::BlobsDeleted(Ok(()))
            }
        })
    }

    /// Downloads and decrypts `version` into `dest`, streaming: memory stays at one read
    /// window and one block whatever the file size. The plaintext goes to `<dest>.part`, which is
    /// renamed to `dest` only after every block authenticated and every segment's SHA-256
    /// matched the metadata.
    ///
    /// # Errors
    ///
    /// Storage failures; [`StoreError::IntegrityMismatch`] if the content fails authentication.
    pub async fn download_version(
        &self,
        version: &Version,
        dest: &std::path::Path,
    ) -> StoreResult<()> {
        use futures::StreamExt;
        use tokio::io::AsyncWriteExt;
        let bad =
            |e: &dyn std::fmt::Display| StoreError::IntegrityMismatch(format!("content: {e}"));
        let local = |e: std::io::Error| StoreError::InvalidArgument(format!("local file: {e}"));
        let key = unwrap_file_key(&self.collection, &version.id, &version.key.wrapped)
            .map_err(|e| bad(&e))?;
        let mut temp = dest.as_os_str().to_owned();
        temp.push(".part");
        let temp = std::path::PathBuf::from(temp);
        let mut out = tokio::fs::File::create(&temp).await.map_err(local)?;
        let result: StoreResult<()> = async {
            match &version.content {
                Content::Packed { pack, offset, length } => {
                    let path = BlobPath::new(sealed::pack_blob_path(*pack))?;
                    let entry = self
                        .store
                        .read_range(
                            Lane::Interactive,
                            &path,
                            ByteRange::new(*offset, u64::from(*length)),
                        )
                        .await?;
                    let plain = pack::open_entry(&key, &ObjectId(version.id.0), &entry)
                        .map_err(|e| bad(&e))?;
                    out.write_all(&plain).await.map_err(local)?;
                }
                Content::Segments { segments, .. } => {
                    let mut dec = StreamDecryptor::with_plaintext_len(
                        key,
                        FileId(version.id.0),
                        version.size,
                    );
                    for s in segments {
                        let path = BlobPath::new(sealed::segment_blob_path(s.blob))?;
                        let mut reader = self.store.open_reader(Lane::Bulk, &path).await?;
                        let size = reader.size();
                        let mut hasher = tcore_crypto::hash::Sha256Hasher::new();
                        let mut chunks = reader.chunks(ByteRange::new(0, size));
                        let mut failure = None;
                        while let Some(chunk) = chunks.next().await {
                            let chunk = match chunk {
                                Ok(c) => c,
                                Err(e) => {
                                    failure = Some(e);
                                    break;
                                }
                            };
                            hasher.update(&chunk);
                            let plain = match dec.update(&chunk) {
                                Ok(p) => p,
                                Err(e) => {
                                    failure = Some(bad(&e));
                                    break;
                                }
                            };
                            if let Err(e) = out.write_all(&plain).await {
                                failure = Some(local(e));
                                break;
                            }
                        }
                        drop(chunks);
                        reader.close().await;
                        if let Some(e) = failure {
                            return Err(e);
                        }
                        if hasher.finalize() != s.sha256 {
                            return Err(StoreError::IntegrityMismatch(
                                "segment hash differs from the metadata".into(),
                            ));
                        }
                    }
                    let tail = dec.finish().map_err(|e| bad(&e))?;
                    out.write_all(&tail).await.map_err(local)?;
                }
            }
            out.flush().await.map_err(local)?;
            out.sync_all().await.map_err(local)?;
            Ok(())
        }
        .await;
        drop(out);
        match result {
            Ok(()) => tokio::fs::rename(&temp, dest).await.map_err(local),
            Err(e) => {
                let _ = tokio::fs::remove_file(&temp).await;
                Err(e)
            }
        }
    }
}

/// Runs one engine.
pub struct SyncDriver<R: crate::spec::EngineRng> {
    engine: Arc<Mutex<Engine<R>>>,
    exec: Arc<Executor>,
    observer: Option<Arc<dyn SyncObserver>>,
    tx: mpsc::UnboundedSender<Input>,
    rx: Mutex<mpsc::UnboundedReceiver<Input>>,
    tick: Duration,
    online: std::sync::atomic::AtomicBool,
}

impl<R: crate::spec::EngineRng> std::fmt::Debug for SyncDriver<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncDriver").finish_non_exhaustive()
    }
}

impl<R: crate::spec::EngineRng + 'static> SyncDriver<R> {
    /// A driver for `engine`.
    #[must_use]
    pub fn new(
        engine: Engine<R>,
        exec: Executor,
        observer: Option<Arc<dyn SyncObserver>>,
        tick: Duration,
    ) -> Arc<Self> {
        let (tx, rx) = mpsc::unbounded_channel();
        Arc::new(Self {
            engine: Arc::new(Mutex::new(engine)),
            exec: Arc::new(exec),
            observer,
            tx,
            rx: Mutex::new(rx),
            tick,
            online: std::sync::atomic::AtomicBool::new(true),
        })
    }

    fn dispatch(&self, actions: Vec<Action>, cancel: &CancelToken) {
        for a in actions {
            let exec = Arc::clone(&self.exec);
            let tx = self.tx.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                if let Some(input) = exec.execute(a, &cancel).await {
                    let _ = tx.send(input);
                }
            });
        }
    }

    async fn feed(&self, input: Input, cancel: &CancelToken) -> Result<(), EngineError> {
        let (actions, status) = {
            let mut e = self.engine.lock().await;
            let actions = e.step(input, now_ms())?;
            self.exec.allow_deletions(e.deletion_safe()?);
            self.exec.set_uploading(e.uploading());
            (actions, e.status(now_ms())?)
        };
        self.dispatch(actions, cancel);
        if let Some(o) = &self.observer {
            o.on_status(&status);
        }
        Ok(())
    }

    /// Records user intents; returns per intent the accepted node or the rejection reason.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub async fn submit(
        &self,
        intents: Vec<Intent>,
        cancel: &CancelToken,
    ) -> Result<Vec<Result<Accepted, String>>, EngineError> {
        let (results, actions) = self.engine.lock().await.submit_intents(intents, now_ms())?;
        self.dispatch(actions, cancel);
        Ok(results)
    }

    /// Records intents all or nothing ([`Engine::submit_intents_atomic`]): every one accepted,
    /// or the reason of the first rejection and nothing recorded.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub async fn submit_atomic(
        &self,
        intents: Vec<Intent>,
        cancel: &CancelToken,
    ) -> Result<Result<Vec<Accepted>, String>, EngineError> {
        let (outcome, actions) =
            self.engine.lock().await.submit_intents_atomic(intents, now_ms())?;
        self.dispatch(actions, cancel);
        Ok(outcome)
    }

    /// Replaces a file all or nothing ([`Engine::replace_file`]).
    ///
    /// # Errors
    ///
    /// Database failures.
    pub async fn replace_file(
        &self,
        replace: crate::spec::ReplaceFile,
        cancel: &CancelToken,
    ) -> Result<Result<Accepted, String>, EngineError> {
        let (outcome, actions) = self.engine.lock().await.replace_file(replace, now_ms())?;
        self.dispatch(actions, cancel);
        Ok(outcome)
    }

    /// Retires a device's checkpoint (this device at sign-out, or another device the user
    /// removed): its leases stop protecting blobs and it no longer holds back garbage
    /// collection; its last commitment stays on the box for fork detection.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub async fn retire_device(
        &self,
        device: tcore_crypto::DeviceId,
        cancel: &CancelToken,
    ) -> Result<(), EngineError> {
        let action = self.engine.lock().await.retire_checkpoint(device, now_ms())?;
        self.dispatch(vec![action], cancel);
        Ok(())
    }

    /// Tells the engine whether the network is usable (the app's path monitor). Going online
    /// resets every retry backoff, so waiting work starts at once.
    pub fn set_online(&self, online: bool) {
        self.online.store(online, std::sync::atomic::Ordering::SeqCst);
        let _ = self.tx.send(Input::Online(online));
    }

    /// Makes the running loop plan again now (after a change outside the engine, such as a
    /// resumed transfer).
    pub fn nudge(&self) {
        let _ = self.tx.send(Input::Tick);
    }

    /// Abandons the pending, unsealed changes of `node` (see [`Engine::abandon`]).
    ///
    /// # Errors
    ///
    /// Database failures.
    pub async fn abandon(
        &self,
        node: tcore_meta::NodeId,
        cancel: &CancelToken,
    ) -> Result<usize, EngineError> {
        let (n, actions) = self.engine.lock().await.abandon(node, now_ms())?;
        self.dispatch(actions, cancel);
        Ok(n)
    }

    /// Abandons the unsealed changes of many nodes at once ([`Engine::abandon_many`]).
    ///
    /// # Errors
    ///
    /// Database failures.
    pub async fn abandon_many(
        &self,
        nodes: &std::collections::BTreeSet<tcore_meta::NodeId>,
        cancel: &CancelToken,
    ) -> Result<usize, EngineError> {
        let (n, actions) = self.engine.lock().await.abandon_many(nodes, now_ms())?;
        self.dispatch(actions, cancel);
        Ok(n)
    }

    /// Restores the remote tree from the newest snapshot on the box.
    pub async fn restore_from_box(&self, cancel: &CancelToken) {
        let actions = self.engine.lock().await.restore_from_box();
        self.dispatch(actions, cancel);
    }

    /// Runs the engine until `cancel` fires. Returns `Err` on a database failure (the caller
    /// reopens the engine).
    ///
    /// # Errors
    ///
    /// [`EngineError::Meta`] for database failures.
    pub async fn run(
        &self,
        transport: &dyn OpLogTransport,
        cancel: &CancelToken,
    ) -> Result<(), EngineError> {
        let mut heads = transport.subscribe();
        // Starts in the state the app last reported ([`set_online`](Self::set_online)).
        self.feed(Input::Online(self.online.load(std::sync::atomic::Ordering::SeqCst)), cancel)
            .await?;
        // A head the feed reported before this loop subscribed is not a "change" for the new
        // receiver: hand it over explicitly.
        let known = *heads.borrow_and_update();
        if known > 0 {
            self.feed(Input::HeadHint(known), cancel).await?;
        }
        let mut rx = self.rx.lock().await;
        let mut ticker = tokio::time::interval(self.tick);
        loop {
            let input = tokio::select! {
                () = cancel.cancelled() => return Ok(()),
                Some(input) = rx.recv() => input,
                changed = heads.changed() => {
                    if changed.is_err() { continue; }
                    let h = *heads.borrow_and_update();
                    Input::HeadHint(h)
                }
                _ = ticker.tick() => Input::Tick,
            };
            self.feed(input, cancel).await?;
        }
    }

    /// Runs until the engine is idle (nothing in flight, outbox empty, caught up), or until
    /// `timeout`. For tests and "sync now" buttons.
    ///
    /// # Errors
    ///
    /// Database failures; [`EngineError::Rejected`] on timeout.
    pub async fn run_until_idle(
        &self,
        transport: &dyn OpLogTransport,
        timeout: Duration,
        cancel: &CancelToken,
    ) -> Result<Status, EngineError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut heads = transport.subscribe();
        self.feed(Input::Online(true), cancel).await?;
        // "Sync now": learn the current head first, so idle means caught up with it.
        if let Ok(h) = transport.head().await {
            self.feed(Input::HeadHint(h.head), cancel).await?;
        }
        let mut rx = self.rx.lock().await;
        loop {
            {
                let e = self.engine.lock().await;
                let st = e.status(now_ms())?;
                if !e.in_flight()
                    && e.session_ready()
                    && st.pending_ops == 0
                    && st.applied_seq >= st.server_head
                {
                    return Ok(st);
                }
                if st.halt.is_some() && !e.in_flight() {
                    return Ok(st);
                }
            }
            let input = tokio::select! {
                () = cancel.cancelled() => return Err(EngineError::Rejected("cancelled".into())),
                () = tokio::time::sleep_until(deadline) => return Err(EngineError::Rejected("timeout".into())),
                Some(input) = rx.recv() => input,
                changed = heads.changed() => {
                    if changed.is_err() { continue; }
                    let h = *heads.borrow_and_update();
                    Input::HeadHint(h)
                }
                () = tokio::time::sleep(self.tick) => Input::Tick,
            };
            self.feed(input, cancel).await?;
        }
    }

    /// Downloads one version into `dest` (download on demand) and records it in the cache.
    ///
    /// # Errors
    ///
    /// Storage and database failures.
    pub async fn open_content(
        &self,
        version: &Version,
        dest: &std::path::Path,
    ) -> Result<(), EngineError> {
        self.exec
            .download_version(version, dest)
            .await
            .map_err(|e| EngineError::Meta(MetaError::Invalid(e.to_string())))?;
        let mut e = self.engine.lock().await;
        e.note_cached(version.id, version.size, dest.to_str(), now_ms())?;
        Ok(())
    }

    /// Runs `f` with the engine locked (reads for the apps and tests).
    pub async fn with_engine<T>(&self, f: impl FnOnce(&mut Engine<R>) -> T) -> T {
        let mut e = self.engine.lock().await;
        f(&mut e)
    }
}

/// The versions a node has in the remote tree (oldest first), for opening content.
///
/// # Errors
///
/// Database failures.
pub fn versions_of(
    engine: &Engine<impl crate::spec::EngineRng>,
    node: tcore_meta::NodeId,
) -> Result<Vec<Version>, EngineError> {
    let tree = tcore_meta::db::SqlTree::new(engine.db().conn(), None);
    Ok(tree.versions(node)?.into_iter().map(|v| v.version).collect())
}

/// Unused-import guard for the random trait in generic bounds.
#[allow(dead_code)]
fn _assert_rng<R: SecureRandom>() {}

/// Checks the local view's listing of a folder (apps).
///
/// # Errors
///
/// Database failures.
pub fn list_folder(
    engine: &Engine<impl crate::spec::EngineRng>,
    folder: tcore_meta::NodeId,
) -> Result<Vec<tcore_meta::db::LocalEntry>, EngineError> {
    Ok(engine.db().conn().local_children(folder)?)
}
