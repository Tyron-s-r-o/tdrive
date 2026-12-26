// SPDX-License-Identifier: Apache-2.0
//! Writing a share folder: content objects (fresh keys, streamed, hash-gated resume), hard links
//! of library segments (or a byte copy without the extension), thumbnail packs and the manifest.
//!
//! Everything but hard links is written under `<final name>.part` and renamed without replace
//! (`shares.md` §5). Memory: one 1 MiB read buffer and the encryptor's one block.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tcore_crypto::hash::Sha256Hasher;
use tcore_crypto::{FileId, FileKey, OsRandom};
use tcore_format::content::{ContentParams, HEADER_LEN, SegmentHeader, StreamEncryptor};
use tcore_meta::{Content, Version};
use tcore_share::manifest::{ObjectEntry, ObjectRef, Role, SegmentPin};
use tcore_share::object::pin_existing_segment;
use tcore_share::thumbs::ThumbAppend;
use tcore_store::{
    BlobPath, BlobStore, BlobWriter, ByteRange, ErrorClass, Lane, RenameMode, StoreError, WriteMode,
};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use super::{ShareProgress, ShareProgressFn, ShareProgressPhase};
use crate::error::{AppError, AppResult};

/// Read size from local files.
const READ_CHUNK: usize = 1 << 20;
/// Attempts per object on transient storage errors.
const MAX_ATTEMPTS: u32 = 4;
/// Progress is reported at most every this many bytes.
const PROGRESS_STEP: u64 = 256 << 10;

/// Upload progress: bytes done of the total, never going backwards, reported in steps.
pub(crate) struct Progress {
    done: AtomicU64,
    reported: AtomicU64,
    total: u64,
    sink: Option<ShareProgressFn>,
}

impl Progress {
    pub(crate) fn new(total: u64, sink: Option<ShareProgressFn>) -> Self {
        Self { done: AtomicU64::new(0), reported: AtomicU64::new(0), total, sink }
    }

    pub(crate) fn phase(&self, phase: ShareProgressPhase) {
        if let Some(s) = &self.sink {
            s(ShareProgress {
                phase,
                completed_bytes: self.done.load(Ordering::SeqCst).min(self.total),
                total_bytes: self.total,
            });
        }
    }

    /// Raises the done count to `value` (never lowers it).
    fn raise_to(&self, value: u64) {
        let now = self.done.fetch_max(value, Ordering::SeqCst).max(value);
        let last = self.reported.load(Ordering::SeqCst);
        if now >= last + PROGRESS_STEP || now >= self.total {
            self.reported.store(now, Ordering::SeqCst);
            self.phase(ShareProgressPhase::Uploading);
        }
    }

    fn done(&self) -> u64 {
        self.done.load(Ordering::SeqCst)
    }
}

/// Where the plaintext of a new object comes from.
pub(crate) enum Source<'a> {
    /// A complete local file.
    File(&'a Path),
    /// Bytes in memory (a small library file decrypted from its pack, at most 128 KiB).
    Memory(&'a [u8]),
}

/// Hash and size of a source; with `split`, also the hasher state after the first `split` bytes.
async fn hash_source(source: &Source<'_>, split: u64) -> AppResult<([u8; 32], u64, Sha256Hasher)> {
    match source {
        Source::Memory(bytes) => {
            let mut prefix = Sha256Hasher::new();
            let cut = usize::try_from(split).unwrap_or(usize::MAX).min(bytes.len());
            prefix.update(&bytes[..cut]);
            let mut full = prefix.clone();
            full.update(&bytes[cut..]);
            Ok((full.finalize(), bytes.len() as u64, prefix))
        }
        Source::File(path) => {
            let path = path.to_path_buf();
            tokio::task::spawn_blocking(move || -> AppResult<([u8; 32], u64, Sha256Hasher)> {
                use std::io::Read as _;
                let mut f = std::fs::File::open(&path)?;
                let mut h = Sha256Hasher::new();
                let mut prefix = None;
                let mut buf = vec![0u8; READ_CHUNK];
                let mut seen = 0u64;
                loop {
                    let want = if prefix.is_none() && split > seen {
                        usize::try_from(split - seen).unwrap_or(usize::MAX).min(buf.len())
                    } else {
                        buf.len()
                    };
                    if prefix.is_none() && seen == split {
                        prefix = Some(h.clone());
                    }
                    let n = f.read(&mut buf[..want])?;
                    if n == 0 {
                        let prefix = prefix.unwrap_or_else(|| h.clone());
                        return Ok((h.finalize(), seen, prefix));
                    }
                    h.update(&buf[..n]);
                    seen += n as u64;
                }
            })
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?
        }
    }
}

/// SHA-256 and size of a local file (the plaintext a writer records before encrypting it).
pub(crate) async fn file_digest(path: &Path) -> AppResult<([u8; 32], u64)> {
    let (d, n, _) = hash_source(&Source::File(path), 0).await?;
    Ok((d, n))
}

enum Step {
    Store(StoreError),
    App(AppError),
}

impl From<StoreError> for Step {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<AppError> for Step {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

impl Step {
    fn into_app(self) -> AppError {
        match self {
            Self::Store(e) => AppError::from(e),
            Self::App(e) => e,
        }
    }

    fn transient(&self) -> bool {
        matches!(self, Self::Store(e) if matches!(e.class(), ErrorClass::Transient | ErrorClass::Busy))
    }
}

fn internal(e: impl std::fmt::Display) -> AppError {
    AppError::Internal(e.to_string())
}

/// Writes one share folder.
pub(crate) struct FolderWriter<'a> {
    pub store: &'a Arc<dyn BlobStore>,
    pub folder: BlobPath,
    pub progress: &'a Progress,
    pub cancel: &'a tcore_api::CancelToken,
    /// Content parameters of new objects ([`ContentParams::V1`]; tests use small segments).
    pub params: ContentParams,
}

/// The state of one object being encrypted.
struct ObjectState {
    oid: ObjectRef,
    file_id: FileId,
    key: FileKey,
    pins: Vec<SegmentPin>,
}

impl ObjectState {
    fn fresh() -> AppResult<Self> {
        let mut rng = OsRandom;
        Ok(Self {
            oid: ObjectRef(tcore_crypto::rng::random_array(&mut rng).map_err(internal)?),
            file_id: FileId::random(&mut rng).map_err(internal)?,
            key: FileKey::generate(&mut rng).map_err(internal)?,
            pins: Vec::new(),
        })
    }
}

impl FolderWriter<'_> {
    fn path(&self, name: &str) -> AppResult<BlobPath> {
        self.folder.join(name).map_err(internal)
    }

    fn check_cancel(&self) -> AppResult<()> {
        if self.cancel.is_cancelled() { Err(AppError::Cancelled) } else { Ok(()) }
    }

    /// Writes `bytes` as `name` through `<name>.part` and a rename without replace, repeated
    /// on transient storage failures (the bytes are the same every time).
    pub(crate) async fn put(&self, name: &str, bytes: Vec<u8>) -> AppResult<()> {
        let path = self.path(name)?;
        let part = path.with_suffix(".part").map_err(internal)?;
        let bytes = Bytes::from(bytes);
        let mut attempt = 0u32;
        loop {
            self.check_cancel()?;
            let r: Result<(), Step> = async {
                let mut w = self.store.open_writer(Lane::Bulk, &part, WriteMode::Truncate).await?;
                w.write(bytes.clone()).await?;
                if w.finish(true).await? != bytes.len() as u64 {
                    return Err(StoreError::IntegrityMismatch("short write".into()).into());
                }
                match self.store.rename(Lane::Bulk, &part, &path, RenameMode::NoReplace).await {
                    Ok(()) => Ok(()),
                    // An earlier attempt's rename reached the storage: same bytes, same size.
                    Err(StoreError::AlreadyExists) if attempt > 0 => {
                        if self.store.stat(Lane::Bulk, &path).await?.size != bytes.len() as u64 {
                            return Err(
                                StoreError::IntegrityMismatch("object exists".into()).into()
                            );
                        }
                        let _ = self.store.delete(Lane::Bulk, &part).await;
                        Ok(())
                    }
                    Err(e) => Err(e.into()),
                }
            }
            .await;
            match r {
                Ok(()) => return Ok(()),
                Err(step) if step.transient() && attempt + 1 < MAX_ATTEMPTS => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(200 * u64::from(attempt))).await;
                }
                Err(step) => return Err(step.into_app()),
            }
        }
    }

    /// Encrypts `source` (whose plaintext must hash to `recorded`) into a new object under a
    /// fresh file key and id. Transient storage failures resume at the first unfinished segment
    /// — only after the source still hashes to `recorded`; otherwise the object starts over
    /// with a new id and key (`shares.md` §5). `base` is the progress offset of this object.
    pub(crate) async fn encrypt_object(
        &self,
        source: Source<'_>,
        recorded: [u8; 32],
        size: u64,
        mime: &str,
        role: Role,
        base: u64,
    ) -> AppResult<(ObjectRef, ObjectEntry)> {
        let params = self.params;
        let mut obj = ObjectState::fresh()?;
        let mut attempt = 0u32;
        let mut resume_hasher = Sha256Hasher::new();
        loop {
            self.check_cancel()?;
            let start_segment = u32::try_from(obj.pins.len()).map_err(internal)?;
            let r = self
                .encrypt_from(&source, &mut obj, start_segment, resume_hasher.clone(), params, base)
                .await;
            match r {
                Ok(digest) if digest == recorded => {
                    let entry = ObjectEntry {
                        role,
                        file_id: obj.file_id,
                        key: obj.key.clone(),
                        size,
                        mime: mime.to_owned(),
                        params,
                        segments: std::mem::take(&mut obj.pins),
                    };
                    return Ok((obj.oid, entry));
                }
                Ok(_) => {
                    self.discard(&obj).await;
                    return Err(AppError::LocalFile("the file changed while it was shared".into()));
                }
                Err(step) if step.transient() && attempt + 1 < MAX_ATTEMPTS => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(200 * u64::from(attempt))).await;
                    self.check_cancel()?;
                    // The hash gate: resume only with byte-identical plaintext.
                    let done = u64::try_from(obj.pins.len()).unwrap_or(0) * params.segment_size();
                    let (digest, now_size, prefix) = hash_source(&source, done).await?;
                    if digest == recorded && now_size == size {
                        resume_hasher = prefix;
                        // The unfinished segment goes, also under its final name (a rename that
                        // reached the storage before the connection broke): it is written again
                        // under a fresh salt.
                        let k = u32::try_from(obj.pins.len()).map_err(internal)?;
                        let name = obj.oid.segment_name(k);
                        for n in [format!("{name}.part"), name] {
                            match self.store.delete(Lane::Bulk, &self.path(&n)?).await {
                                Ok(()) | Err(StoreError::NotFound) => {}
                                Err(e) => return Err(e.into()),
                            }
                        }
                    } else {
                        self.discard(&obj).await;
                        return Err(AppError::LocalFile(
                            "the file changed while it was shared".into(),
                        ));
                    }
                }
                Err(step) => {
                    self.discard(&obj).await;
                    return Err(step.into_app());
                }
            }
        }
    }

    /// Deletes every segment (final or `.part`) of an object.
    async fn discard(&self, obj: &ObjectState) {
        let n = u32::try_from(obj.pins.len()).unwrap_or(u32::MAX).saturating_add(1);
        for k in 0..n {
            let name = obj.oid.segment_name(k);
            if let Ok(p) = self.path(&name) {
                let _ = self.store.delete(Lane::Bulk, &p).await;
            }
            if let Ok(p) = self.path(&format!("{name}.part")) {
                let _ = self.store.delete(Lane::Bulk, &p).await;
            }
        }
    }

    /// Encrypts from segment `k` on (finished segments `0..k` stay); returns the plaintext
    /// digest of the whole object (`hasher` holds the state after segments `0..k`).
    async fn encrypt_from(
        &self,
        source: &Source<'_>,
        obj: &mut ObjectState,
        k: u32,
        mut hasher: Sha256Hasher,
        params: ContentParams,
        base: u64,
    ) -> Result<[u8; 32], Step> {
        let mut rng = OsRandom;
        let start = u64::from(k) * params.segment_size();
        let mut enc = if k == 0 {
            StreamEncryptor::new(obj.key.clone(), obj.file_id, params)
        } else {
            // A fresh salt for the restarted segment: its blocks are encrypted under a new
            // segment key, so no (key, nonce) pair repeats even for identical plaintext.
            let header = SegmentHeader::new(params, k, &mut rng).map_err(internal)?;
            StreamEncryptor::resume(obj.key.clone(), obj.file_id, &header, 0).map_err(internal)?
        };
        let mut seg: Option<SegmentOut> = None;
        let mut fed = start;
        match source {
            Source::Memory(bytes) => {
                let from = usize::try_from(start).unwrap_or(usize::MAX).min(bytes.len());
                for piece in bytes[from..].chunks(READ_CHUNK) {
                    hasher.update(piece);
                    for chunk in enc.update(piece, &mut rng).map_err(internal)? {
                        self.chunk(obj, &mut seg, chunk).await?;
                    }
                    fed += piece.len() as u64;
                    self.progress.raise_to(base + fed);
                }
            }
            Source::File(path) => {
                let mut f = tokio::fs::File::open(path).await.map_err(AppError::from)?;
                f.seek(std::io::SeekFrom::Start(start)).await.map_err(AppError::from)?;
                let mut buf = vec![0u8; READ_CHUNK];
                loop {
                    self.check_cancel()?;
                    let n = f.read(&mut buf).await.map_err(AppError::from)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    for chunk in enc.update(&buf[..n], &mut rng).map_err(internal)? {
                        self.chunk(obj, &mut seg, chunk).await?;
                    }
                    fed += n as u64;
                    self.progress.raise_to(base + fed);
                }
            }
        }
        for chunk in enc.finish(&mut rng).map_err(internal)? {
            self.chunk(obj, &mut seg, chunk).await?;
        }
        if seg.is_some() {
            return Err(Step::App(AppError::Internal("segment not finished".into())));
        }
        Ok(hasher.finalize())
    }

    async fn chunk(
        &self,
        obj: &mut ObjectState,
        seg: &mut Option<SegmentOut>,
        chunk: tcore_format::content::CiphertextChunk,
    ) -> Result<(), Step> {
        if chunk.offset == 0 {
            if chunk.segment as usize != obj.pins.len() {
                return Err(Step::App(AppError::Internal("segment order".into())));
            }
            let header = SegmentHeader::decode(&chunk.bytes[..HEADER_LEN.min(chunk.bytes.len())])
                .map_err(internal)?;
            let name = obj.oid.segment_name(chunk.segment);
            let final_path = self.path(&name)?;
            let part = final_path.with_suffix(".part").map_err(internal)?;
            let writer = self.store.open_writer(Lane::Bulk, &part, WriteMode::Truncate).await?;
            *seg = Some(SegmentOut {
                writer,
                part,
                final_path,
                hasher: Sha256Hasher::new(),
                salt: header.salt(),
                written: 0,
            });
        }
        let out = seg.as_mut().ok_or_else(|| AppError::Internal("chunk without segment".into()))?;
        out.hasher.update(&chunk.bytes);
        out.written += chunk.bytes.len() as u64;
        out.writer.write(Bytes::from(chunk.bytes)).await?;
        if chunk.segment_complete {
            let SegmentOut { writer, part, final_path, hasher, salt, written } =
                seg.take().ok_or_else(|| AppError::Internal("segment".into()))?;
            let n = writer.finish(true).await?;
            if n != written {
                return Err(StoreError::IntegrityMismatch("short segment write".into()).into());
            }
            self.store.rename(Lane::Bulk, &part, &final_path, RenameMode::NoReplace).await?;
            obj.pins.push(SegmentPin { sha256: hasher.finalize(), salt });
        }
        Ok(())
    }

    /// Shares a library version's segments: each verified `blobs/` segment is hard-linked as
    /// `c-<new object id>.s<k>` (a byte copy when the storage has no hard links), its header
    /// checked and its pins taken (salt from the header, SHA-256 as verified on storage). The
    /// version keeps its file key and id (§5.1). The caller checks that the version is in the
    /// verified tree.
    pub(crate) async fn link_version(
        &self,
        version: &Version,
        key: FileKey,
        mime: &str,
        role: Role,
        base: u64,
    ) -> AppResult<(ObjectRef, ObjectEntry)> {
        let Content::Segments { block_size, segment_blocks, segments } = &version.content else {
            return Err(AppError::Internal("not a segmented version".into()));
        };
        let params = ContentParams::new(*block_size, *segment_blocks)
            .map_err(|e| AppError::Integrity(e.to_string()))?;
        let layout = params.layout(version.size).map_err(|e| AppError::Integrity(e.to_string()))?;
        let oid = ObjectRef(tcore_crypto::rng::random_array(&mut OsRandom).map_err(internal)?);
        let mut pins = Vec::with_capacity(segments.len());
        let mut done = 0u64;
        let can_link = self.store.capabilities().hard_link;
        let mut link = can_link;
        for (k, seg) in segments.iter().enumerate() {
            self.check_cancel()?;
            let k = u32::try_from(k).map_err(internal)?;
            if seg.sha256 == [0; 32] {
                return Err(AppError::Rejected("the file is still uploading".into()));
            }
            let expected = layout
                .segment_ciphertext_len(k)
                .ok_or_else(|| AppError::Integrity("segment count".into()))?;
            let src =
                BlobPath::new(tcore_meta::sealed::segment_blob_path(seg.blob)).map_err(internal)?;
            let st = self.store.stat(Lane::Bulk, &src).await?;
            if st.size != expected {
                return Err(AppError::Integrity("library segment size".into()));
            }
            let header = self
                .store
                .read_range(Lane::Bulk, &src, ByteRange::new(0, HEADER_LEN as u64))
                .await?;
            let parsed =
                SegmentHeader::decode(&header).map_err(|e| AppError::Integrity(e.to_string()))?;
            if parsed.segment_index() != k || parsed.params() != params {
                return Err(AppError::Integrity("library segment header".into()));
            }
            let dst = self.path(&oid.segment_name(k))?;
            if link {
                match self.store.hard_link(Lane::Bulk, &src, &dst).await {
                    Ok(()) => {
                        // A storage that hashes checks that the shared bytes are the verified ones.
                        if self.store.capabilities().remote_sha256 {
                            match self.store.remote_sha256(Lane::Bulk, &dst).await {
                                Ok(d) if d.0 == seg.sha256 => {}
                                Ok(_) => {
                                    return Err(AppError::Integrity("library segment hash".into()));
                                }
                                Err(StoreError::Unsupported(_)) => {}
                                Err(e) => return Err(e.into()),
                            }
                        }
                    }
                    Err(StoreError::Unsupported(_)) => {
                        link = false;
                        self.copy_segment(&src, &dst, expected, seg.sha256).await?;
                    }
                    Err(e) => return Err(e.into()),
                }
            } else {
                self.copy_segment(&src, &dst, expected, seg.sha256).await?;
            }
            pins.push(
                pin_existing_segment(&header, seg.sha256)
                    .map_err(|e| AppError::Integrity(e.to_string()))?,
            );
            done += layout.segment_plaintext_len(k).unwrap_or(0);
            self.progress.raise_to(base + done);
        }
        let entry = ObjectEntry {
            role,
            file_id: version.id,
            key,
            size: version.size,
            mime: mime.to_owned(),
            params,
            segments: pins,
        };
        Ok((oid, entry))
    }

    /// Copies a segment byte for byte (no hard links): ranged reads into `<dst>.part`, the
    /// SHA-256 checked against the verified one, then the rename. Same file key: nothing is
    /// re-encrypted (§5.1).
    async fn copy_segment(
        &self,
        src: &BlobPath,
        dst: &BlobPath,
        len: u64,
        sha256: [u8; 32],
    ) -> AppResult<()> {
        use futures::StreamExt as _;
        let part = dst.with_suffix(".part").map_err(internal)?;
        let mut reader = self.store.open_reader(Lane::Bulk, src).await?;
        let mut writer = self.store.open_writer(Lane::Bulk, &part, WriteMode::Truncate).await?;
        let mut hasher = Sha256Hasher::new();
        let mut copied = 0u64;
        let result: AppResult<()> = async {
            let mut chunks = reader.chunks(ByteRange::new(0, len));
            while let Some(chunk) = chunks.next().await {
                self.check_cancel()?;
                let chunk = chunk?;
                hasher.update(&chunk);
                copied += chunk.len() as u64;
                writer.write(chunk).await?;
            }
            Ok(())
        }
        .await;
        reader.close().await;
        result?;
        if copied != len || hasher.finalize() != sha256 {
            let _ = self.store.delete(Lane::Bulk, &part).await;
            return Err(AppError::Integrity("library segment hash".into()));
        }
        writer.finish(true).await?;
        self.store.rename(Lane::Bulk, &part, dst, RenameMode::NoReplace).await?;
        Ok(())
    }

    /// The progress done so far (offset for the next object).
    pub(crate) fn done(&self) -> u64 {
        self.progress.done()
    }
}

struct SegmentOut {
    writer: Box<dyn BlobWriter>,
    part: BlobPath,
    final_path: BlobPath,
    hasher: Sha256Hasher,
    salt: [u8; 32],
    written: u64,
}

/// Streams thumbnail packs `t-<n>` (one writer at a time, through `.part`).
pub(crate) struct PackWriter {
    current: Option<(u32, Box<dyn BlobWriter>, u64)>,
}

impl PackWriter {
    pub(crate) fn new() -> Self {
        Self { current: None }
    }

    pub(crate) async fn add(&mut self, w: &FolderWriter<'_>, append: ThumbAppend) -> AppResult<()> {
        if self.current.as_ref().is_some_and(|(n, _, _)| *n != append.pack) {
            self.close(w).await?;
        }
        if self.current.is_none() {
            let path = w.path(&tcore_share::names::pack_name(append.pack))?;
            let part = path.with_suffix(".part").map_err(internal)?;
            let writer = w.store.open_writer(Lane::Bulk, &part, WriteMode::Truncate).await?;
            self.current = Some((append.pack, writer, 0));
        }
        let (_, writer, len) =
            self.current.as_mut().ok_or_else(|| AppError::Internal("pack".into()))?;
        *len += append.bytes.len() as u64;
        writer.write(Bytes::from(append.bytes)).await?;
        Ok(())
    }

    pub(crate) async fn close(&mut self, w: &FolderWriter<'_>) -> AppResult<()> {
        let Some((n, writer, len)) = self.current.take() else { return Ok(()) };
        let written = writer.finish(true).await?;
        if written != len {
            return Err(StoreError::IntegrityMismatch("short pack write".into()).into());
        }
        let path = w.path(&tcore_share::names::pack_name(n))?;
        let part = path.with_suffix(".part").map_err(internal)?;
        w.store.rename(Lane::Bulk, &part, &path, RenameMode::NoReplace).await?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(
    clippy::similar_names,
    clippy::case_sensitive_file_extension_comparisons,
    reason = "test names and box names"
)]
mod tests {
    use std::sync::atomic::Ordering as O;

    use tcore_crypto::rng::OsRandom;
    use tcore_meta::{SegmentRef, WrappedFileKey};
    use tcore_store::testing::FaultyStore;
    use tcore_store::{MemoryStore, list_all};

    use super::*;

    fn params() -> ContentParams {
        ContentParams::new(1024, 4).unwrap()
    }

    fn data(n: usize, seed: u8) -> Vec<u8> {
        (0..n).map(|i| u8::try_from(i % 256).unwrap().wrapping_mul(31).wrapping_add(seed)).collect()
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "tcore-share-upload-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    async fn read_object(
        store: &Arc<dyn BlobStore>,
        folder: &BlobPath,
        oid: ObjectRef,
        e: &ObjectEntry,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        for k in 0..u32::try_from(e.segments.len()).unwrap() {
            let p = folder.join(&oid.segment_name(k)).unwrap();
            let size = store.stat(Lane::Bulk, &p).await.unwrap().size;
            let blob = store.read_range(Lane::Bulk, &p, ByteRange::new(0, size)).await.unwrap();
            out.extend_from_slice(&e.decrypt_segment(k, &blob).unwrap());
        }
        out
    }

    async fn names(store: &Arc<dyn BlobStore>, folder: &BlobPath) -> Vec<String> {
        list_all(store.as_ref(), Lane::Bulk, folder)
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect()
    }

    #[tokio::test]
    async fn objects_round_trip_and_resume_after_a_broken_connection() {
        let memory: Arc<dyn BlobStore> = Arc::new(MemoryStore::new());
        let faulty = FaultyStore::new(Arc::clone(&memory));
        let faults = Arc::clone(faulty.faults());
        let store: Arc<dyn BlobStore> = Arc::new(faulty);
        let folder = BlobPath::new("shares/aa").unwrap();
        store.create_dir_all(Lane::Bulk, &folder).await.unwrap();
        let dir = scratch("resume");
        // 2.5 segments of 4 KiB.
        let plain = data(10 * 1024 + 300, 3);
        let path = dir.join("video.mp4");
        std::fs::write(&path, &plain).unwrap();
        let (digest, size) = file_digest(&path).await.unwrap();
        let progress = Progress::new(size, None);
        let cancel = tcore_api::CancelToken::new();
        let w = FolderWriter {
            store: &store,
            folder: folder.clone(),
            progress: &progress,
            cancel: &cancel,
            params: params(),
        };
        // The connection breaks inside the second segment: the first is kept, the second is
        // restarted with a fresh salt after the hash gate.
        faults.cut_writes_after(6000);
        let (oid, entry) = w
            .encrypt_object(Source::File(&path), digest, size, "video/mp4", Role::Rendition, 0)
            .await
            .unwrap();
        assert_eq!(entry.segments.len(), 3);
        assert_eq!(entry.size, size);
        assert_eq!(read_object(&store, &folder, oid, &entry).await, plain);
        assert!(names(&store, &folder).await.iter().all(|n| !n.ends_with(".part")), "no part left");
        assert_eq!(progress.done(), size);
        // Whole segments verify against the pins; another salt is refused.
        let mut wrong = entry.clone();
        wrong.segments[1].salt[0] ^= 1;
        let p = folder.join(&oid.segment_name(1)).unwrap();
        let blob = store.read_range(Lane::Bulk, &p, ByteRange::new(0, 1 << 20)).await.unwrap();
        assert!(wrong.decrypt_segment(1, &blob).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_source_that_changed_is_never_resumed() {
        let memory: Arc<dyn BlobStore> = Arc::new(MemoryStore::new());
        let faulty = FaultyStore::new(Arc::clone(&memory));
        let faults = Arc::clone(faulty.faults());
        let store: Arc<dyn BlobStore> = Arc::new(faulty);
        let folder = BlobPath::new("shares/bb").unwrap();
        store.create_dir_all(Lane::Bulk, &folder).await.unwrap();
        let dir = scratch("changed");
        let path = dir.join("a.jpg");
        std::fs::write(&path, data(9000, 1)).unwrap();
        let (digest, size) = file_digest(&path).await.unwrap();
        // Recorded hash of other content (the rendition was regenerated): refused at the end.
        let progress = Progress::new(size, None);
        let cancel = tcore_api::CancelToken::new();
        let w = FolderWriter {
            store: &store,
            folder: folder.clone(),
            progress: &progress,
            cancel: &cancel,
            params: params(),
        };
        let e = w
            .encrypt_object(Source::File(&path), [7; 32], size, "image/jpeg", Role::Rendition, 0)
            .await
            .unwrap_err();
        assert!(matches!(e, AppError::LocalFile(_)), "{e:?}");
        assert!(names(&store, &folder).await.is_empty(), "the object is discarded");
        // A break, and the file changes before the retry: discarded, not resumed.
        faults.cut_writes_after(5000);
        let p2 = path.clone();
        let changer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            std::fs::write(&p2, data(9000, 2)).unwrap();
        });
        let r = w
            .encrypt_object(Source::File(&path), digest, size, "image/jpeg", Role::Rendition, 0)
            .await;
        changer.await.unwrap();
        assert!(matches!(r, Err(AppError::LocalFile(_))), "{r:?}");
        assert!(names(&store, &folder).await.is_empty(), "nothing of the object is left");
        // Cancelled: stops.
        let cancel = tcore_api::CancelToken::new();
        cancel.cancel();
        let w = FolderWriter {
            store: &store,
            folder: folder.clone(),
            progress: &progress,
            cancel: &cancel,
            params: params(),
        };
        let (digest, size) = file_digest(&path).await.unwrap();
        let r = w
            .encrypt_object(Source::File(&path), digest, size, "image/jpeg", Role::Rendition, 0)
            .await;
        assert_eq!(r.unwrap_err(), AppError::Cancelled);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A library version as the engine stores it: segments under `blobs/`, SHA-256 recorded.
    async fn library_version(store: &Arc<dyn BlobStore>, plain: &[u8]) -> (Version, FileKey) {
        let mut rng = OsRandom;
        let key = FileKey::generate(&mut rng).unwrap();
        let id = FileId::random(&mut rng).unwrap();
        let mut enc = StreamEncryptor::new(key.clone(), id, params());
        let mut chunks = enc.update(plain, &mut rng).unwrap();
        chunks.extend(enc.finish(&mut rng).unwrap());
        let mut blobs: Vec<Vec<u8>> = Vec::new();
        for c in chunks {
            if c.offset == 0 {
                blobs.push(Vec::new());
            }
            blobs.last_mut().unwrap().extend_from_slice(&c.bytes);
        }
        let mut segments = Vec::new();
        for b in blobs {
            let blob = tcore_crypto::BlobId::random(&mut rng).unwrap();
            let path = BlobPath::new(tcore_meta::sealed::segment_blob_path(blob)).unwrap();
            store.create_dir_all(Lane::Bulk, &path.parent().unwrap()).await.unwrap();
            let mut w = store.open_writer(Lane::Bulk, &path, WriteMode::CreateNew).await.unwrap();
            w.write(Bytes::from(b.clone())).await.unwrap();
            w.finish(true).await.unwrap();
            segments.push(SegmentRef { blob, sha256: tcore_crypto::hash::sha256(&[&b]) });
        }
        let version = Version {
            id,
            size: plain.len() as u64,
            modified_ms: 0,
            key: WrappedFileKey {
                collection: tcore_crypto::CollectionId([0; 16]),
                epoch: 0,
                wrapped: Vec::new(),
            },
            content: Content::Segments { block_size: 1024, segment_blocks: 4, segments },
        };
        (version, key)
    }

    #[tokio::test]
    async fn library_segments_are_hard_linked_or_copied_and_outlive_the_original() {
        for unsupported in [false, true] {
            let memory: Arc<dyn BlobStore> = Arc::new(MemoryStore::new());
            let faulty = FaultyStore::new(Arc::clone(&memory));
            faulty.faults().hard_link_unsupported.store(unsupported, O::SeqCst);
            let store: Arc<dyn BlobStore> = Arc::new(faulty);
            let plain = data(9 * 1024 + 7, 9);
            let (version, key) = library_version(&store, &plain).await;
            let folder = BlobPath::new("shares/cc").unwrap();
            store.create_dir_all(Lane::Bulk, &folder).await.unwrap();
            let progress = Progress::new(version.size, None);
            let cancel = tcore_api::CancelToken::new();
            let w = FolderWriter {
                store: &store,
                folder: folder.clone(),
                progress: &progress,
                cancel: &cancel,
                params: params(),
            };
            let (oid, entry) =
                w.link_version(&version, key, "image/heic", Role::Original, 0).await.unwrap();
            assert_eq!(entry.file_id, version.id, "the library's file id is kept");
            assert_eq!(entry.segments.len(), 3);
            // The library deletes its blobs (GC): the share still reads, verified by the pins.
            if let Content::Segments { segments, .. } = &version.content {
                for s in segments {
                    let p = BlobPath::new(tcore_meta::sealed::segment_blob_path(s.blob)).unwrap();
                    store.delete(Lane::Bulk, &p).await.unwrap();
                }
            }
            assert_eq!(
                read_object(&store, &folder, oid, &entry).await,
                plain,
                "unsupported={unsupported}"
            );
            assert!(names(&store, &folder).await.iter().all(|n| !n.ends_with(".part")));
        }
    }

    #[tokio::test]
    async fn a_version_still_uploading_is_not_linked() {
        let store: Arc<dyn BlobStore> = Arc::new(MemoryStore::new());
        let (mut version, key) = library_version(&store, &data(2000, 1)).await;
        if let Content::Segments { segments, .. } = &mut version.content {
            segments[0].sha256 = [0; 32];
        }
        let folder = BlobPath::new("shares/dd").unwrap();
        store.create_dir_all(Lane::Bulk, &folder).await.unwrap();
        let progress = Progress::new(0, None);
        let cancel = tcore_api::CancelToken::new();
        let w = FolderWriter {
            store: &store,
            folder,
            progress: &progress,
            cancel: &cancel,
            params: params(),
        };
        assert!(matches!(
            w.link_version(&version, key, "image/jpeg", Role::Original, 0).await,
            Err(AppError::Rejected(_))
        ));
    }

    #[tokio::test]
    async fn packs_are_written_through_part_files() {
        let store: Arc<dyn BlobStore> = Arc::new(MemoryStore::new());
        let folder = BlobPath::new("shares/ee").unwrap();
        store.create_dir_all(Lane::Bulk, &folder).await.unwrap();
        let progress = Progress::new(0, None);
        let cancel = tcore_api::CancelToken::new();
        let w = FolderWriter {
            store: &store,
            folder: folder.clone(),
            progress: &progress,
            cancel: &cancel,
            params: params(),
        };
        let secret = tcore_share::ShareSecret::from_bytes([1; 32]);
        let keys = tcore_share::ShareKeys::new(&secret, tcore_share::ShareId([2; 16]));
        let oid = tcore_crypto::ObjectId([3; 16]);
        let mut packer = tcore_share::thumbs::ThumbPacker::new(&keys, oid);
        let mut packs = PackWriter::new();
        let mut refs = Vec::new();
        for i in 0..3u32 {
            let a = packer.add(i, &data(500 + i as usize, 4), &mut OsRandom).unwrap();
            refs.push(a.thumb);
            packs.add(&w, a).await.unwrap();
        }
        packs.close(&w).await.unwrap();
        assert_eq!(names(&store, &folder).await, vec!["t-0".to_owned()]);
        let p = folder.join("t-0").unwrap();
        for (i, t) in refs.iter().enumerate() {
            let entry = store
                .read_range(Lane::Bulk, &p, ByteRange::new(t.offset, u64::from(t.length)))
                .await
                .unwrap();
            let jpeg =
                tcore_share::thumbs::open_thumb(&keys, &oid, u32::try_from(i).unwrap(), t, &entry)
                    .unwrap();
            assert_eq!(&*jpeg, &data(500 + i, 4)[..]);
        }
    }

    #[tokio::test]
    async fn the_root_classifier_and_drive_readers_ignore_shares() {
        // A storage root that holds only a share folder classifies as empty (shares.md §5).
        let store = MemoryStore::new();
        let folder = BlobPath::new("shares/0123456789abcdef0123456789abcdef").unwrap();
        store.create_dir_all(Lane::Bulk, &folder).await.unwrap();
        let mut w = store
            .open_writer(Lane::Bulk, &folder.join("c-00.s0").unwrap(), WriteMode::CreateNew)
            .await
            .unwrap();
        w.write(Bytes::from(vec![1u8; 100])).await.unwrap();
        w.finish(true).await.unwrap();
        let mk = tcore_crypto::MasterKey::generate(&mut OsRandom).unwrap();
        let contents =
            crate::storage::inspect(&store, &mk, tcore_crypto::AccountId([1; 16])).await.unwrap();
        assert_eq!(contents, crate::StorageContents::Empty);
    }
}
