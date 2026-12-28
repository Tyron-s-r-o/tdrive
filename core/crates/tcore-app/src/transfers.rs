// SPDX-License-Identifier: Apache-2.0
//! Transfers: the engine's uploads and the user's exports as persistent jobs of a
//! `tcore_transfer::TransferManager` (queue in the profile database), so they survive a restart,
//! can be paused, resumed, cancelled and retried, and report progress with rate and ETA.
//!
//! - **Uploads**: the engine asks for a blob ([`ManagedUploader`]); a job with an opaque source
//!   (`tdrive.segment`: the segment spec, encrypted block by block from the staged file;
//!   `tdrive.pack`: the pack assembled from the database) runs it. Asking again for the same
//!   blob — after a failure or a restart — finds the existing job instead of starting another.
//! - **Exports**: one download job per content segment, each decrypting into its place of
//!   `<dest>.tdpart` with its progress (blocks done) in the profile's staging directory; when all
//!   are done the file is renamed to `<dest>`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tcore_crypto::wrap::unwrap_file_key;
use tcore_crypto::{BlobId, CollectionKey, FileId};
use tcore_format::content::{
    ContentLayout, ContentParams, HEADER_LEN, SegmentCipher, SegmentHeader,
};
use tcore_meta::db::{Db, StateRead};
use tcore_meta::{Content, NodeId, Version};
use tcore_store::{BlobPath, BlobStore, ByteRange, CancelToken, Lane, StoreError, StoreResult};
use tcore_sync::driver::{BlobUploader, SegmentSource};
use tcore_sync::{SegmentSpec, UploadSource};
use tcore_transfer::{
    BlockVerifier, BytesSource, DownloadSink, DownloadSpec, JobId, JobProgress, JobRecord,
    JobResolver, JobSpec, JobState, LocalRef, Priority, TransferListener, TransferManager,
    UploadSource as TransferSource, UploadSpec, VerifyPolicy,
};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::sync::watch;

const KIND_SEGMENT: &str = "tdrive.segment";
const KIND_PACK: &str = "tdrive.pack";
const KIND_EXPORT: &str = "tdrive.export";

/// Direction of a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransferKind {
    /// Device to storage (a new file or version, or part of one).
    Upload,
    /// Storage to device (an export).
    Download,
}

/// Where a transfer is in its life.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferState {
    /// Waiting for a connection slot.
    Queued,
    /// Bytes are moving.
    Running,
    /// Written; the storage verifies it.
    Verifying,
    /// Paused by the user.
    Paused,
    /// Waiting to retry after an error (offline, busy server).
    Retrying {
        /// Failures so far.
        attempt: u32,
    },
    /// Finished.
    Done,
    /// Gave up; [`retry`](crate::Profile::retry_transfer) starts it again.
    Failed {
        /// Stable error code.
        code: String,
        /// Description.
        message: String,
    },
    /// Cancelled.
    Cancelled,
}

impl From<&JobState> for TransferState {
    fn from(s: &JobState) -> Self {
        match s {
            JobState::Queued => Self::Queued,
            JobState::Running => Self::Running,
            JobState::Verifying => Self::Verifying,
            JobState::Paused => Self::Paused,
            JobState::Retrying { attempt, .. } => Self::Retrying { attempt: *attempt },
            JobState::Done => Self::Done,
            JobState::Failed(r) => {
                Self::Failed { code: r.code.clone(), message: r.message.clone() }
            }
            JobState::Cancelled => Self::Cancelled,
        }
    }
}

/// One transfer as the UI lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct TransferInfo {
    /// Identifier (stable across restarts).
    pub id: u64,
    /// Upload or download.
    pub kind: TransferKind,
    /// The file it belongs to, if known (a pack of small files belongs to several).
    pub node: Option<NodeId>,
    /// Display name (file name; "N small files" for a pack).
    pub name: String,
    /// Part `index` of `count` for files stored in several segments.
    pub part: Option<(u32, u32)>,
    /// State.
    pub state: TransferState,
    /// Bytes moved (including a resumed prefix).
    pub bytes_done: u64,
    /// Bytes to move (0 until known).
    pub bytes_total: u64,
    /// Smoothed rate in bytes per second.
    pub bytes_per_sec: f64,
    /// Smoothed time left.
    pub eta: Option<Duration>,
}

/// Progress kept for the UI, fed by the manager's listener.
#[derive(Debug, Default)]
pub(crate) struct ProgressBoard {
    progress: Mutex<HashMap<JobId, JobProgress>>,
    pub changes: watch::Sender<u64>,
}

impl ProgressBoard {
    pub fn get(&self, id: JobId) -> Option<JobProgress> {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner).get(&id).copied()
    }

    fn bump(&self) {
        self.changes.send_modify(|v| *v = v.wrapping_add(1));
    }
}

/// The manager's listener: progress into the board, plus a wake-up for waiting exports.
#[derive(Debug)]
pub(crate) struct Listener(pub Arc<ProgressBoard>);

impl TransferListener for Listener {
    fn on_state(&self, id: JobId, state: &JobState) {
        if matches!(state, JobState::Done | JobState::Failed(_) | JobState::Cancelled) {
            // A settled job reports no more progress: its entry would only grow the board (one
            // per transfer of a long import).
            self.0.progress.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
        }
        self.0.bump();
    }

    fn on_progress(&self, progress: &JobProgress) {
        self.0
            .progress
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(progress.id, *progress);
        self.0.bump();
    }
}

/// Turns job specs into encrypting sources and decrypting sinks.
#[derive(Debug)]
pub(crate) struct DriveResolver {
    pub collection: CollectionKey,
    pub db_path: PathBuf,
    pub exports_dir: PathBuf,
    /// The profile's staging directory now: copies recorded under an earlier path of the
    /// profile are read from here ([`crate::staging::resolve_staged`]).
    pub staging_dir: PathBuf,
    pub store: Arc<dyn BlobStore>,
}

#[async_trait]
impl JobResolver for DriveResolver {
    async fn upload_source(&self, spec: &UploadSpec) -> StoreResult<Arc<dyn TransferSource>> {
        let LocalRef::Opaque { kind, data } = &spec.source else {
            return Err(StoreError::Unsupported("plain file uploads"));
        };
        match kind.as_str() {
            KIND_SEGMENT => {
                let mut seg = SegmentSpec::decode(data)
                    .map_err(|e| StoreError::InvalidArgument(e.to_string()))?;
                seg.path = crate::staging::resolve_staged(&seg.path, &self.staging_dir)
                    .to_string_lossy()
                    .into_owned();
                Ok(Arc::new(
                    SegmentSource::open(seg, &self.collection, self.store.as_ref(), &spec.dest)
                        .await?,
                ))
            }
            KIND_PACK => {
                let blob = BlobId(
                    data.as_slice()
                        .try_into()
                        .map_err(|_| StoreError::InvalidArgument("pack id".into()))?,
                );
                let path = self.db_path.clone();
                let bytes = tokio::task::spawn_blocking(move || pack_bytes(&path, blob))
                    .await
                    .map_err(|e| StoreError::Backend(e.to_string()))??;
                Ok(Arc::new(BytesSource(Bytes::from(bytes))))
            }
            _ => Err(StoreError::Unsupported("unknown upload kind")),
        }
    }

    async fn download_sink(&self, spec: &DownloadSpec) -> StoreResult<Box<dyn DownloadSink>> {
        let LocalRef::Opaque { kind, data } = &spec.dest else {
            return Err(StoreError::Unsupported("plain file downloads"));
        };
        if kind != KIND_EXPORT || data.len() != 20 {
            return Err(StoreError::Unsupported("unknown download kind"));
        }
        let export: [u8; 16] =
            data[..16].try_into().map_err(|_| StoreError::InvalidArgument("export id".into()))?;
        let segment = u32::from_be_bytes(
            data[16..20].try_into().map_err(|_| StoreError::InvalidArgument("segment".into()))?,
        );
        let dir = self.exports_dir.join(tcore_meta::sealed::id_hex(&export));
        let meta = ExportMeta::load(&dir)
            .map_err(|e| StoreError::InvalidArgument(format!("export: {e}")))?;
        Ok(Box::new(
            ExportSink::open(&meta, &dir, segment, &self.collection, self.store.as_ref()).await?,
        ))
    }

    fn block_verifier(&self, _spec: &DownloadSpec) -> StoreResult<Option<Arc<dyn BlockVerifier>>> {
        // The sink decrypts every block; a block that does not authenticate fails the job.
        Ok(None)
    }
}

fn pack_bytes(db_path: &Path, blob: BlobId) -> StoreResult<Vec<u8>> {
    let db = Db::open(db_path).map_err(|e| StoreError::Backend(e.to_string()))?;
    let mut bytes = tcore_format::pack::pack_header().to_vec();
    for (offset, entry) in
        db.conn().pack_entries(blob).map_err(|e| StoreError::Backend(e.to_string()))?
    {
        if offset != bytes.len() as u64 {
            return Err(StoreError::Backend("pack entries are not contiguous".into()));
        }
        bytes.extend_from_slice(&entry);
    }
    if bytes.len() == tcore_format::pack::PACK_HEADER_LEN {
        return Err(StoreError::NotFound);
    }
    Ok(bytes)
}

/// Where an upload's content belongs: the drive's files or the photo library.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum UploadOrigin {
    /// Files of the drive (outside the photo library).
    Drive,
    /// The photo library (imports, edits).
    Photos,
}

/// Which origins' uploads are paused ([`Profile::set_uploads_paused`](crate::Profile::set_uploads_paused)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UploadPause {
    /// The drive's uploads are paused.
    pub drive: bool,
    /// The photo library's uploads are paused.
    pub photos: bool,
}

/// The upload pause of a profile: kept by the profile (it outlives a restart of the engine) and
/// in a small file of the profile directory (it outlives a relaunch), applied by
/// [`ManagedUploader`] to the manager jobs of the paused origins.
#[derive(Debug)]
pub(crate) struct UploadHold {
    drive: std::sync::atomic::AtomicBool,
    photos: std::sync::atomic::AtomicBool,
    /// The storage is full: nothing uploads until it has room again (`Profile::set_storage_full`).
    /// Not a pause of the person's: not saved, not in [`Self::state`].
    full: std::sync::atomic::AtomicBool,
    /// Told when an upload failed in a way a full storage explains.
    pub(crate) refused: tokio::sync::Notify,
    /// The last such failure said the storage itself is full (not only "refused").
    pub(crate) refused_full: std::sync::atomic::AtomicBool,
    /// Manager jobs held back because their origin is paused (released on resume).
    held: Mutex<BTreeMap<JobId, UploadOrigin>>,
    /// Bumped on every change: an upload waiting for its job stops when its origin pauses.
    changes: watch::Sender<u64>,
    file: Option<PathBuf>,
}

impl Default for UploadHold {
    fn default() -> Self {
        Self::new(None)
    }
}

/// Uploads stopped because their origin is paused ([`tcore_sync::UPLOAD_HELD`]).
fn held_error() -> StoreError {
    StoreError::Backend(tcore_sync::UPLOAD_HELD.into())
}

impl UploadHold {
    /// The pause saved in `file` (none when absent or unreadable).
    pub fn new(file: Option<PathBuf>) -> Self {
        let saved = file.as_ref().and_then(|f| std::fs::read_to_string(f).ok()).unwrap_or_default();
        let has = |w: &str| saved.split_whitespace().any(|x| x == w);
        Self {
            drive: std::sync::atomic::AtomicBool::new(has("drive")),
            photos: std::sync::atomic::AtomicBool::new(has("photos")),
            full: std::sync::atomic::AtomicBool::new(false),
            refused: tokio::sync::Notify::new(),
            refused_full: std::sync::atomic::AtomicBool::new(false),
            held: Mutex::new(BTreeMap::new()),
            changes: watch::Sender::new(0),
            file,
        }
    }

    fn flag(&self, origin: UploadOrigin) -> &std::sync::atomic::AtomicBool {
        match origin {
            UploadOrigin::Drive => &self.drive,
            UploadOrigin::Photos => &self.photos,
        }
    }

    pub fn paused(&self, origin: UploadOrigin) -> bool {
        self.flag(origin).load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether `origin` may not upload now: paused, or the storage is full.
    fn held_back(&self, origin: UploadOrigin) -> bool {
        self.is_full() || self.paused(origin)
    }

    /// Whether uploads wait for a full storage.
    pub fn is_full(&self) -> bool {
        self.full.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Starts or ends the wait for a full storage; `false` when nothing changed. On its end the
    /// jobs of the origins that are not paused are released (the engine is told by the caller).
    pub fn set_full(&self, full: bool, manager: Option<&TransferManager>) -> bool {
        if self.full.swap(full, std::sync::atomic::Ordering::SeqCst) == full {
            return false;
        }
        if !full {
            self.release_held(&[UploadOrigin::Drive, UploadOrigin::Photos], manager);
        }
        self.changes.send_modify(|g| *g = g.wrapping_add(1));
        true
    }

    /// Releases the held jobs of those `origins` that may upload now.
    fn release_held(&self, origins: &[UploadOrigin], manager: Option<&TransferManager>) {
        let released: Vec<JobId> = {
            let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
            let ids: Vec<JobId> = held
                .iter()
                .filter(|(_, o)| origins.contains(o) && !self.held_back(**o))
                .map(|(id, _)| *id)
                .collect();
            for id in &ids {
                held.remove(id);
            }
            ids
        };
        if let Some(manager) = manager {
            for id in released {
                manager.release(id);
            }
        }
    }

    pub fn state(&self) -> UploadPause {
        UploadPause {
            drive: self.paused(UploadOrigin::Drive),
            photos: self.paused(UploadOrigin::Photos),
        }
    }

    /// Pauses or resumes `origin` (`None`: both). Running uploads of a paused origin stop at
    /// once (their job goes back to the queue, held, with what it wrote kept); on resume the
    /// held jobs are released. Returns whether anything was resumed (the engine is told then).
    pub fn set(
        &self,
        origin: Option<UploadOrigin>,
        paused: bool,
        manager: Option<&TransferManager>,
    ) -> std::io::Result<bool> {
        let origins: &[UploadOrigin] = match origin {
            Some(UploadOrigin::Drive) => &[UploadOrigin::Drive],
            Some(UploadOrigin::Photos) => &[UploadOrigin::Photos],
            None => &[UploadOrigin::Drive, UploadOrigin::Photos],
        };
        for o in origins {
            self.flag(*o).store(paused, std::sync::atomic::Ordering::SeqCst);
        }
        if let Some(file) = &self.file {
            let s = self.state();
            let text = [(s.drive, "drive"), (s.photos, "photos")]
                .iter()
                .filter(|(on, _)| *on)
                .map(|(_, w)| *w)
                .collect::<Vec<_>>()
                .join(" ");
            if text.is_empty() {
                match std::fs::remove_file(file) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            } else {
                std::fs::write(file, text)?;
            }
        }
        let mut resumed = false;
        if !paused {
            self.release_held(origins, manager);
            resumed = true;
        }
        self.changes.send_modify(|g| *g = g.wrapping_add(1));
        Ok(resumed)
    }

    /// An upload failed with `code`: when a full storage explains it, whoever watches for that
    /// is told to look (a read-only sub-account refuses writes with "permission denied" or a
    /// generic failure).
    fn note_failure(&self, code: &str) {
        if matches!(code, "quota_exceeded" | "permission_denied" | "backend") {
            if code == "quota_exceeded" {
                self.refused_full.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            self.refused.notify_one();
        }
    }

    /// Holds a job of `origin` back (its origin is paused).
    pub fn hold(&self, id: JobId, origin: UploadOrigin, manager: &TransferManager) {
        self.held.lock().unwrap_or_else(PoisonError::into_inner).insert(id, origin);
        manager.hold(id);
    }

    /// After a relaunch: the queued upload jobs of paused origins are held before the manager
    /// starts them.
    pub fn hold_restored(&self, manager: &TransferManager, db: &Db) {
        let state = self.state();
        if !state.drive && !state.photos && !self.is_full() {
            return;
        }
        for job in manager.jobs() {
            if job.state.is_settled() || !matches!(job.spec, JobSpec::Upload(_)) {
                continue;
            }
            let Some(blob) = upload_blob(&job) else { continue };
            let origin = upload_origin(db, blob);
            if self.held_back(origin) {
                self.hold(job.id, origin, manager);
            }
        }
    }
}

/// Where `blob`'s content belongs: the photo library when a pending own change that waits for
/// it is a file inside an asset (or a node directly below the library root); else the drive.
pub(crate) fn upload_origin(db: &Db, blob: BlobId) -> UploadOrigin {
    let c = db.conn();
    for target in c.outbox_targets_of_blob(blob).unwrap_or_default() {
        let mut node = target;
        for _ in 0..3 {
            match c.local_node(node) {
                Ok(Some(e)) if e.parent == tcore_meta::photo::LIBRARY_ROOT => {
                    return UploadOrigin::Photos;
                }
                Ok(Some(e)) if !e.parent.is_root() && e.parent != node => node = e.parent,
                _ => break,
            }
        }
    }
    UploadOrigin::Drive
}

/// Runs the engine's uploads as manager jobs.
#[derive(Debug)]
pub(crate) struct ManagedUploader {
    pub manager: TransferManager,
    /// The upload pause, and a connection to tell the uploads' origins apart.
    pub hold: Arc<UploadHold>,
    pub reader: Mutex<Db>,
}

fn upload_spec(path: &BlobPath, source: &UploadSource) -> UploadSpec {
    let (kind, data) = match source {
        UploadSource::Segment(spec) => (KIND_SEGMENT, spec.encode()),
        UploadSource::Pack(_) => (KIND_PACK, Vec::new()),
    };
    let mut spec = UploadSpec::new(LocalRef::Opaque { kind: kind.to_owned(), data }, path.clone());
    spec.verify = VerifyPolicy::Auto { samples: 8 };
    spec
}

fn job_upload_dest(r: &JobRecord) -> Option<&BlobPath> {
    match &r.spec {
        JobSpec::Upload(u) => Some(&u.dest),
        JobSpec::Download(_) => None,
    }
}

#[async_trait]
impl BlobUploader for ManagedUploader {
    async fn upload(
        &self,
        blob: BlobId,
        path: &str,
        source: UploadSource,
        cancel: &CancelToken,
    ) -> StoreResult<([u8; 32], u64)> {
        let dest = BlobPath::new(path)?;
        let existing =
            self.manager.jobs().into_iter().rev().find(|r| job_upload_dest(r) == Some(&dest));
        // A job held for an earlier pause whose origin is not paused any more.
        if let Some(r) = &existing
            && self.manager.is_held(r.id)
        {
            self.hold.held.lock().unwrap_or_else(PoisonError::into_inner).remove(&r.id);
            self.manager.release(r.id);
        }
        let id = match existing {
            Some(r) => match &r.state {
                JobState::Paused => return Err(StoreError::Cancelled),
                JobState::Failed(_) => {
                    // A transfer that gave up after its own retries (the storage refused it, a
                    // dropped connection too often, full storage). The engine asks again only
                    // after its back-off: a fresh transfer then, instead of this failure forever
                    // (the change waiting for the blob would never be sent; an import waiting
                    // for it would never be confirmed).
                    let _ = self.manager.forget(r.id);
                    None
                }
                JobState::Cancelled => None,
                _ => Some(r.id),
            },
            None => None,
        };
        let id = if let Some(id) = id {
            id
        } else {
            let mut spec = upload_spec(&dest, &source);
            if let LocalRef::Opaque { kind, data } = &mut spec.source
                && kind == KIND_PACK
            {
                *data = blob.as_bytes().to_vec();
            }
            self.manager.enqueue(JobSpec::Upload(spec), Priority::Bulk)?
        };
        // While its origin is paused the job is held back and the engine told (it asks again
        // after the resume, and the job continues from what it wrote); a pause that comes while
        // it runs stops it the same way.
        let origin =
            upload_origin(&self.reader.lock().unwrap_or_else(PoisonError::into_inner), blob);
        let mut changes = self.hold.changes.subscribe();
        let record = loop {
            if self.hold.held_back(origin) {
                self.hold.hold(id, origin, &self.manager);
                return Err(held_error());
            }
            tokio::select! {
                r = self.manager.wait(id, cancel) => break r?,
                c = changes.changed() => if c.is_err() { return Err(StoreError::Cancelled) },
            }
        };
        match &record.state {
            JobState::Done => {
                let outcome = record.outcome.ok_or_else(|| {
                    StoreError::Backend("upload finished without a result".into())
                })?;
                let sha = outcome
                    .sha256
                    .ok_or_else(|| StoreError::Backend("upload finished without a hash".into()))?;
                let _ = self.manager.forget(id);
                Ok((sha.0, outcome.bytes))
            }
            JobState::Failed(reason) => {
                self.log_failure(blob, &reason.code, &reason.message);
                self.hold.note_failure(&reason.code);
                Err(StoreError::Backend(format!(
                    "upload failed ({}): {}",
                    reason.code, reason.message
                )))
            }
            _ => Err(StoreError::Cancelled),
        }
    }
}

impl ManagedUploader {
    /// Records a failed upload job in the profile's diagnostics log: the blob, the nodes whose
    /// changes wait for it (ids only) and the failure's code and message (store errors carry no
    /// file names or paths).
    fn log_failure(&self, blob: BlobId, code: &str, message: &str) {
        let db = self.reader.lock().unwrap_or_else(PoisonError::into_inner);
        let nodes: Vec<String> = db
            .conn()
            .outbox_targets_of_blob(blob)
            .unwrap_or_default()
            .iter()
            .map(|n| tcore_meta::sealed::id_hex(n.as_bytes()))
            .collect();
        let mut message: String = message.chars().take(300).collect();
        message.retain(|c| !c.is_control());
        let _ = tcore_meta::db::diag_add(
            db.conn(),
            tcore_sync::driver::now_ms(),
            "upload_failed",
            &format!(
                "blob {} nodes [{}] code {code}: {message}",
                tcore_meta::sealed::id_hex(blob.as_bytes()),
                nodes.join(",")
            ),
        );
    }
}

// ------------------------------------------------------------------------------------------
// Exports

/// What an export writes (persisted in its staging directory).
#[derive(Debug, Clone)]
pub(crate) struct ExportMeta {
    pub node: NodeId,
    pub version: Version,
    pub dest: PathBuf,
}

impl ExportMeta {
    pub fn temp_path(&self) -> PathBuf {
        let mut p = self.dest.as_os_str().to_owned();
        p.push(".tdpart");
        PathBuf::from(p)
    }

    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        let mut w = tcore_meta::codec::Writer::new();
        w.u8(1);
        w.raw(self.node.as_bytes());
        w.bytes(&tcore_meta::op::encode_version_bytes(&self.version));
        w.bytes(self.dest.to_string_lossy().as_bytes());
        std::fs::create_dir_all(dir)?;
        let tmp = dir.join("meta.tmp");
        std::fs::write(&tmp, w.finish())?;
        std::fs::rename(tmp, dir.join("meta"))
    }

    pub fn load(dir: &Path) -> Result<Self, String> {
        let raw = std::fs::read(dir.join("meta")).map_err(|e| e.to_string())?;
        let mut r = tcore_meta::codec::Reader::new(&raw);
        if r.u8().map_err(|e| e.to_string())? != 1 {
            return Err("unknown export record".into());
        }
        let node = NodeId(r.array().map_err(|e| e.to_string())?);
        let version =
            tcore_meta::op::decode_version_bytes(&r.bytes(1 << 20).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        let dest = PathBuf::from(
            String::from_utf8(r.bytes(1 << 16).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?,
        );
        Ok(Self { node, version, dest })
    }

    /// `(params, layout, segments)` of a segmented version.
    pub fn layout(&self) -> Option<(ContentParams, ContentLayout, Vec<tcore_meta::SegmentRef>)> {
        let Content::Segments { block_size, segment_blocks, segments } = &self.version.content
        else {
            return None;
        };
        let params = ContentParams::new(*block_size, *segment_blocks).ok()?;
        let layout = params.layout(self.version.size).ok()?;
        Some((params, layout, segments.clone()))
    }
}

/// The download job spec of segment `index` of an export.
pub(crate) fn export_job(export: [u8; 16], meta: &ExportMeta, index: u32) -> Option<JobSpec> {
    let (params, layout, segments) = meta.layout()?;
    let seg = segments.get(index as usize)?;
    let ct_len = layout.segment_ciphertext_len(index)?;
    let mut data = export.to_vec();
    data.extend_from_slice(&index.to_be_bytes());
    let source = BlobPath::new(tcore_meta::sealed::segment_blob_path(seg.blob)).ok()?;
    let mut spec =
        DownloadSpec::new(source, LocalRef::Opaque { kind: KIND_EXPORT.to_owned(), data });
    let header = HEADER_LEN as u64;
    spec.range = Some(ByteRange::new(header, ct_len - header));
    spec.block_size = u64::from(params.block_size()) + 16;
    spec.expected_size = Some(ct_len);
    Some(JobSpec::Download(spec))
}

/// Decrypts one segment of an export into its place of the temporary file.
#[derive(Debug)]
struct ExportSink {
    file: tokio::fs::File,
    progress: PathBuf,
    cipher: SegmentCipher,
    layout: ContentLayout,
    segment: u32,
    block_size: u64,
    stride: u64,
    segment_offset: u64,
    blocks_done: u32,
    pending: Vec<u8>,
    since_sync: u32,
}

impl ExportSink {
    async fn open(
        meta: &ExportMeta,
        dir: &Path,
        segment: u32,
        collection: &CollectionKey,
        store: &dyn BlobStore,
    ) -> StoreResult<Self> {
        let bad = |e: &dyn std::fmt::Display| StoreError::IntegrityMismatch(format!("export: {e}"));
        let (params, layout, segments) =
            meta.layout().ok_or_else(|| StoreError::InvalidArgument("not segmented".into()))?;
        let seg = segments
            .get(segment as usize)
            .ok_or_else(|| StoreError::InvalidArgument("segment".into()))?;
        let key = unwrap_file_key(collection, &meta.version.id, &meta.version.key.wrapped)
            .map_err(|e| bad(&e))?;
        let path = BlobPath::new(tcore_meta::sealed::segment_blob_path(seg.blob))?;
        let header =
            store.read_range(Lane::Bulk, &path, ByteRange::new(0, HEADER_LEN as u64)).await?;
        let header = SegmentHeader::decode(&header).map_err(|e| bad(&e))?;
        if header.segment_index() != segment {
            return Err(StoreError::IntegrityMismatch(
                "segment header names another segment".into(),
            ));
        }
        let cipher = SegmentCipher::for_segment(&key, &FileId(meta.version.id.0), &header, segment)
            .map_err(|e| bad(&e))?;
        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(meta.temp_path())
            .await
            .map_err(|e| StoreError::InvalidArgument(format!("local file: {e}")))?;
        let progress = dir.join(format!("seg-{segment}"));
        let blocks_done = std::fs::read(&progress)
            .ok()
            .and_then(|b| <[u8; 4]>::try_from(b.as_slice()).ok())
            .map_or(0, u32::from_be_bytes);
        let block_size = u64::from(params.block_size());
        Ok(Self {
            file,
            progress,
            cipher,
            layout,
            segment,
            block_size,
            stride: block_size + 16,
            segment_offset: u64::from(segment) * params.segment_size(),
            blocks_done,
            pending: Vec::new(),
            since_sync: 0,
        })
    }

    async fn persist(&mut self) -> StoreResult<()> {
        let local = |e: std::io::Error| StoreError::InvalidArgument(format!("local file: {e}"));
        self.file.flush().await.map_err(local)?;
        self.file.sync_data().await.map_err(local)?;
        let tmp = self.progress.with_extension("tmp");
        std::fs::write(&tmp, self.blocks_done.to_be_bytes()).map_err(local)?;
        std::fs::rename(&tmp, &self.progress).map_err(local)?;
        self.since_sync = 0;
        Ok(())
    }

    async fn drain(&mut self) -> StoreResult<()> {
        let local = |e: std::io::Error| StoreError::InvalidArgument(format!("local file: {e}"));
        loop {
            let b = self.blocks_done;
            let Some(range) = self.layout.block_ciphertext_range(self.segment, b) else {
                return Ok(());
            };
            let need = usize::try_from(range.end - range.start).unwrap_or(usize::MAX);
            if self.pending.len() < need {
                return Ok(());
            }
            let ct: Vec<u8> = self.pending.drain(..need).collect();
            let plain = self
                .cipher
                .open_block_in_layout(&self.layout, b, &ct)
                .map_err(|e| StoreError::IntegrityMismatch(format!("block {b}: {e}")))?;
            self.file
                .seek(std::io::SeekFrom::Start(
                    self.segment_offset + u64::from(b) * self.block_size,
                ))
                .await
                .map_err(local)?;
            self.file.write_all(&plain).await.map_err(local)?;
            self.blocks_done += 1;
            self.since_sync += 1;
            if self.since_sync >= 8 {
                self.persist().await?;
            }
        }
    }
}

#[async_trait]
impl DownloadSink for ExportSink {
    fn persisted_len(&self) -> u64 {
        u64::from(self.blocks_done) * self.stride
    }

    async fn write_at(&mut self, offset: u64, data: Bytes) -> StoreResult<()> {
        let expected = u64::from(self.blocks_done) * self.stride + self.pending.len() as u64;
        if offset != expected {
            // A restart from the resume point (always a block boundary).
            if !offset.is_multiple_of(self.stride) || offset > expected {
                return Err(StoreError::InvalidArgument(
                    "export resumed off a block boundary".into(),
                ));
            }
            self.pending.clear();
            self.blocks_done = u32::try_from(offset / self.stride).unwrap_or(u32::MAX);
        }
        self.pending.extend_from_slice(&data);
        self.drain().await
    }

    async fn finish(&mut self) -> StoreResult<()> {
        self.drain().await?;
        if !self.pending.is_empty()
            || Some(self.blocks_done) != self.layout.segment_block_count(self.segment)
        {
            return Err(StoreError::IntegrityMismatch("segment ended early".into()));
        }
        self.persist().await
    }
}

/// Finishes an export once all its segment jobs are done: trims, syncs and renames
/// `<dest>.tdpart` to `<dest>`, then removes its staging directory.
pub(crate) async fn finish_export(meta: &ExportMeta, dir: &Path) -> std::io::Result<()> {
    let temp = meta.temp_path();
    let f =
        tokio::fs::OpenOptions::new().write(true).create(true).truncate(false).open(&temp).await?;
    f.set_len(meta.version.size).await?;
    f.sync_all().await?;
    drop(f);
    tokio::fs::rename(&temp, &meta.dest).await?;
    let _ = tokio::fs::remove_dir_all(dir).await;
    Ok(())
}

/// Export ids of jobs, by export.
pub(crate) fn export_jobs(manager: &TransferManager) -> BTreeMap<[u8; 16], Vec<JobRecord>> {
    let mut out: BTreeMap<[u8; 16], Vec<JobRecord>> = BTreeMap::new();
    for r in manager.jobs() {
        if let JobSpec::Download(d) = &r.spec
            && let LocalRef::Opaque { kind, data } = &d.dest
            && kind == KIND_EXPORT
            && data.len() == 20
            && let Ok(id) = <[u8; 16]>::try_from(&data[..16])
        {
            out.entry(id).or_default().push(r);
        }
    }
    out
}

/// The export and segment a download job belongs to.
pub(crate) fn export_of(r: &JobRecord) -> Option<([u8; 16], u32)> {
    let JobSpec::Download(d) = &r.spec else { return None };
    let LocalRef::Opaque { kind, data } = &d.dest else { return None };
    if kind != KIND_EXPORT || data.len() != 20 {
        return None;
    }
    Some((data[..16].try_into().ok()?, u32::from_be_bytes(data[16..20].try_into().ok()?)))
}

/// The blob an upload job writes.
pub(crate) fn upload_blob(r: &JobRecord) -> Option<BlobId> {
    let dest = job_upload_dest(r)?;
    let name = dest.as_str().rsplit('/').next()?;
    tcore_meta::sealed::parse_id_hex(name).map(BlobId)
}

/// Whether an upload job is a pack.
pub(crate) fn is_pack(r: &JobRecord) -> bool {
    matches!(&r.spec, JobSpec::Upload(u) if matches!(&u.source, LocalRef::Opaque { kind, .. } if kind == KIND_PACK))
}
