// SPDX-License-Identifier: Apache-2.0
//! Google Takeout import into the photo library.
//!
//! The scanner of `tools/takeout-import` turns the export (ZIP parts or an extracted folder)
//! into a plan: items with their sidecar metadata, edits, Live Photo halves and album
//! memberships, sidecars in other parts included (every part is listed first, then read).
//! Then each item is imported in turn:
//!
//! 1. trashed in Google Photos → skipped;
//! 2. the original's SHA-256 is already in the library → "already in library";
//! 3. its files are streamed out of the ZIP into a small temporary folder (never a whole
//!    archive), the headers are probed (size, duration, EXIF time), and a photo of the same
//!    moment and shape already in the library (a phone backup of the same photo; Google's
//!    "Storage saver" re-encodes, HEIC may arrive as JPEG) → "already in library"
//!    ([`dedup`]); Takeout-only facts (albums, caption, favourite, location) are added to it;
//! 4. otherwise imported (`import_photo_resource`, source key `takeout:<item id>`), then
//!    caption, location and albums are set; the temporary files go right away.
//!
//! Before each item the import waits while the uploads already queued exceed the staging
//! budget, so the staged copies never pile up ("waiting for space").
//!
//! Everything a run learns is kept in `<profile>/takeout/<job>/`: `job.json` (phase, scan
//! figures, source names), `hashes.journal` (the scan's hash cache, appended as it goes),
//! `plan.json` (written when the scan ends) and `done` (one line per finished item). A run
//! stopped by Pause, a crash or an app update continues from there; the apps keep their own
//! access to the sources (bookmarks, persisted URIs) and hand the paths in again.

pub(crate) mod dedup;
pub(crate) mod probe;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use takeout_import::plan::{
    AttentionCategory, AttentionCode, Confidence, FileRef, Item, MediaKind, Plan, Role,
    TimeSource as TTime,
};
use takeout_import::source::{Archive, ZipSource};
use takeout_import::state::{HashRecord, State};
use takeout_import::{Progress, ScanHooks, Scanner};
use tcore_meta::NodeId;
use tcore_meta::photo::{self, CaptureTime, GeoPoint, ResourceRole, TimeSource, kind};

use super::Profile;
use super::photos::AssetDraft;
use crate::error::{AppError, AppResult};

/// A source the app hands in: a ZIP part or an extracted folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakeoutSource {
    /// Stable display name ("takeout-20261202T140200Z-001.zip"); the plan refers to entries
    /// by it, so a resumed run must use the same names.
    pub name: String,
    /// A readable path: the file or folder itself, or on Android `/proc/self/fd/<n>` of an
    /// open document (seekable).
    pub path: PathBuf,
}

/// Where a job is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TakeoutPhase {
    /// Created, not started.
    #[default]
    Ready,
    /// Reading the archives (listing, hashing, sidecars).
    Scanning,
    /// Importing items.
    Importing,
    /// Waiting for queued uploads to drain below the staging budget.
    WaitingForSpace,
    /// Stopped (Pause, app closed); `run` continues it.
    Paused,
    /// Every item handled.
    Done,
    /// Stopped by an error (`error`); `run` tries again.
    Failed,
}

/// One "needs attention" line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoutAttention {
    /// `no_metadata`, `failed`, `unreadable`, `missing_part`, `orphan_sidecar`, `unsupported`,
    /// `ambiguous_sidecar`, `unmatched_live_half`.
    pub category: String,
    /// File or item name.
    pub name: String,
    /// Short English detail (diagnostics).
    pub detail: String,
}

/// The figures of a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TakeoutProgress {
    /// Job id.
    pub job: String,
    /// Phase.
    pub phase: TakeoutPhase,
    /// Source names, as handed in.
    pub sources: Vec<String>,
    /// Scan: files read so far / in total.
    pub files_read: u64,
    /// Scan: files to read.
    pub files_total: u64,
    /// Items in the export (after merging edits, Live Photo halves and identical copies).
    pub items_found: u64,
    /// Imported as new photos.
    pub imported: u64,
    /// The same photo was in the library already (same bytes, or the same moment and shape).
    pub already_in_library: u64,
    /// In Google Photos' trash: not imported.
    pub skipped_trashed: u64,
    /// Could not be imported (see `attention`).
    pub failed: u64,
    /// Imported, but no sidecar or embedded date: the date is a fallback.
    pub no_metadata: u64,
    /// Imported hidden: archived in Google Photos.
    #[serde(default)]
    pub hidden_archived: u64,
    /// Live Photo / motion pairs merged.
    pub live_pairs: u64,
    /// Albums in the export.
    pub albums: u64,
    /// Bytes of all items.
    pub bytes_total: u64,
    /// Bytes of the items handled.
    pub bytes_done: u64,
    /// Why the job failed.
    pub error: Option<String>,
    /// Needs attention (at most `MAX_ATTENTION`).
    pub attention: Vec<TakeoutAttention>,
    /// Created (unix ms).
    pub created_ms: u64,
}

impl TakeoutProgress {
    /// Items handled (any outcome).
    #[must_use]
    pub fn handled(&self) -> u64 {
        self.imported + self.already_in_library + self.skipped_trashed + self.failed
    }
}

/// Most attention lines kept.
pub const MAX_ATTENTION: usize = 500;

/// Options of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TakeoutRunOptions {
    /// The next item waits while queued uploads hold more than this many bytes (the app sets
    /// it from free space; 0 = 2 GiB).
    pub staging_budget_bytes: u64,
    /// Stop when the plan is made (the figures for review); the job stays `Ready`.
    pub scan_only: bool,
}

const DEFAULT_BUDGET: u64 = 2 << 30;
const JOB: &str = "job.json";
const PLAN: &str = "plan.json";
const DONE: &str = "done";
const JOURNAL: &str = "hashes.journal";
const ALBUMS: &str = "albums.json";

/// The live part of a running job.
#[derive(Debug, Default)]
struct Live {
    stop: AtomicBool,
    progress: Mutex<TakeoutProgress>,
}

fn runs() -> &'static Mutex<HashMap<PathBuf, Arc<Live>>> {
    static RUNS: OnceLock<Mutex<HashMap<PathBuf, Arc<Live>>>> = OnceLock::new();
    RUNS.get_or_init(Mutex::default)
}

fn live(dir: &Path) -> Option<Arc<Live>> {
    runs().lock().ok()?.get(dir).cloned()
}

/// Removes the run's registration and stops it when the run's future ends or is dropped.
struct RunGuard {
    dir: PathBuf,
    live: Arc<Live>,
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        self.live.stop.store(true, Ordering::SeqCst);
        if let Ok(mut m) = runs().lock() {
            m.remove(&self.dir);
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0))
}

fn io(e: impl std::fmt::Display) -> AppError {
    AppError::LocalFile(e.to_string())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> AppResult<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(io)?;
    std::fs::rename(&tmp, path).map_err(io)
}

/// Outcome of one item (a line of `done`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Imported,
    ImportedNoDate,
    Already,
    Trashed,
    Failed,
}

impl Outcome {
    const fn code(self) -> &'static str {
        match self {
            Self::Imported => "i",
            Self::ImportedNoDate => "n",
            Self::Already => "a",
            Self::Trashed => "t",
            Self::Failed => "f",
        }
    }

    fn from_code(c: &str) -> Option<Self> {
        Some(match c {
            "i" => Self::Imported,
            "n" => Self::ImportedNoDate,
            "a" => Self::Already,
            "t" => Self::Trashed,
            "f" => Self::Failed,
            _ => return None,
        })
    }
}

fn count(p: &mut TakeoutProgress, o: Outcome) {
    match o {
        Outcome::Imported => p.imported += 1,
        Outcome::ImportedNoDate => {
            p.imported += 1;
            p.no_metadata += 1;
        }
        Outcome::Already => p.already_in_library += 1,
        Outcome::Trashed => p.skipped_trashed += 1,
        Outcome::Failed => p.failed += 1,
    }
}

fn attention(p: &mut TakeoutProgress, category: &str, name: &str, detail: impl Into<String>) {
    if p.attention.len() < MAX_ATTENTION {
        p.attention.push(TakeoutAttention {
            category: category.into(),
            name: name.into(),
            detail: detail.into(),
        });
    }
}

/// Opens the sources as archives: a ZIP by its path, a folder holding ZIP parts as those
/// parts, any other folder as an extracted export (ids: the ZIP file names inside a folder,
/// otherwise the names handed in).
fn open_sources(sources: &[TakeoutSource]) -> AppResult<Vec<Box<dyn Archive>>> {
    let mut out: Vec<Box<dyn Archive>> = Vec::new();
    let mut seen = HashSet::new();
    for s in sources {
        let meta = std::fs::metadata(&s.path).map_err(|e| io(format!("{}: {e}", s.name)))?;
        if meta.is_dir() {
            let found =
                takeout_import::source::discover(std::slice::from_ref(&s.path)).map_err(io)?;
            for a in found.archives {
                if seen.insert(a.id().to_owned()) {
                    out.push(a);
                }
            }
        } else if seen.insert(s.name.clone()) {
            out.push(Box::new(ZipSource::from_path(s.name.clone(), s.path.clone())));
        }
    }
    if out.is_empty() {
        return Err(AppError::InvalidInput("no Takeout sources".into()));
    }
    Ok(out)
}

/// Scan hooks: progress into the live figures, hashes into the journal, Pause stops.
struct Hooks {
    live: Arc<Live>,
    journal: Option<std::fs::File>,
}

impl ScanHooks for Hooks {
    fn progress(&mut self, p: Progress) {
        if let Progress::Reading { done, total } = p
            && let Ok(mut g) = self.live.progress.lock()
        {
            g.files_read = done;
            g.files_total = total;
        }
    }

    fn checkpoint(&mut self, new_hashes: &[HashRecord]) {
        if let Some(j) = &mut self.journal {
            let mut buf = Vec::new();
            for r in new_hashes {
                if serde_json::to_writer(&mut buf, r).is_ok() {
                    buf.push(b'\n');
                }
            }
            let _ = j.write_all(&buf).and_then(|()| j.flush());
        }
    }

    fn should_stop(&self) -> bool {
        self.live.stop.load(Ordering::SeqCst)
    }
}

/// A request to the reader thread: copy these entries to these files.
struct Extract {
    files: Vec<(FileRef, PathBuf)>,
    reply: tokio::sync::oneshot::Sender<Result<(), String>>,
}

/// The thread that owns the open archives (their readers are not `Send`): one central
/// directory parse per part for the whole run.
async fn spawn_reader(sources: Vec<TakeoutSource>) -> AppResult<std::sync::mpsc::Sender<Extract>> {
    let (tx, rx) = std::sync::mpsc::channel::<Extract>();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<AppResult<()>>();
    std::thread::Builder::new()
        .name("takeout-reader".into())
        .spawn(move || {
            let archives = match open_sources(&sources) {
                Ok(a) => {
                    let _ = ready_tx.send(Ok(()));
                    a
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };
            let mut by_id: HashMap<String, Box<dyn Archive>> =
                archives.into_iter().map(|a| (a.id().to_owned(), a)).collect();
            while let Ok(req) = rx.recv() {
                let mut res = Ok(());
                for (f, dest) in &req.files {
                    let mut step = || -> Result<(), String> {
                        let a = by_id
                            .get_mut(&*f.archive)
                            .ok_or_else(|| format!("{} is not among the sources", f.archive))?;
                        let mut r = a.open_by_path(&f.path).map_err(|e| e.to_string())?;
                        let mut out = std::fs::File::create(dest).map_err(|e| e.to_string())?;
                        std::io::copy(&mut r, &mut out).map_err(|e| e.to_string())?;
                        out.flush().map_err(|e| e.to_string())
                    };
                    if let Err(e) = step() {
                        res = Err(format!("{}: {e}", f.path));
                        break;
                    }
                }
                let _ = req.reply.send(res);
            }
        })
        .map_err(io)?;
    ready_rx.await.map_err(|_| AppError::Internal("takeout reader".into()))??;
    Ok(tx)
}

/// Uniform type identifier from a file name's extension.
fn uti_for(name: &str) -> Option<String> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    Some(
        match ext.as_str() {
            "jpg" | "jpeg" | "jpe" => "public.jpeg",
            "heic" => "public.heic",
            "heif" => "public.heif",
            "avif" => "public.avif",
            "png" => "public.png",
            "gif" => "com.compuserve.gif",
            "webp" => "org.webmproject.webp",
            "tif" | "tiff" => "public.tiff",
            "bmp" => "com.microsoft.bmp",
            "dng" => "com.adobe.raw-image",
            "mp4" | "m4v" => "public.mpeg-4",
            "mov" | "qt" => "com.apple.quicktime-movie",
            "3gp" => "public.3gpp",
            "avi" => "public.avi",
            "mkv" => "org.matroska.mkv",
            "mts" | "m2ts" => "public.avchd-mpeg-2-transport-stream",
            _ => return None,
        }
        .to_owned(),
    )
}

fn ext_of(name: &str) -> String {
    name.rsplit_once('.')
        .map(|(_, e)| e)
        .filter(|e| e.len() <= 8 && e.chars().all(|c| c.is_ascii_alphanumeric()))
        .map_or_else(String::new, |e| format!(".{}", e.to_ascii_lowercase()))
}

/// The capture time to record, whether it is a real date (not a fallback), and whether it is
/// an absolute instant the same-moment rule may use.
fn capture_for(item: &Item, p: &probe::MediaProbe) -> (CaptureTime, bool, bool) {
    if let Some(c) = &item.capture
        && (c.source == TTime::SidecarTaken || (c.source == TTime::Embedded && !c.floating))
        && c.confidence == Confidence::High
    {
        let tz = p.exif_offset_min.or_else(|| {
            let d = p.exif_local_secs? - c.utc;
            let off = (d + d.signum() * 450) / 900 * 15;
            ((d.abs() <= 14 * 3600) && (d - off * 60).abs() <= 120)
                .then(|| i16::try_from(off).ok())
                .flatten()
        });
        let t =
            CaptureTime { utc_ms: c.utc * 1000, tz_offset_min: tz, source: TimeSource::Library };
        return (t, true, true);
    }
    if let Some(local) = p.exif_local_secs {
        return match p.exif_offset_min {
            Some(off) => (
                CaptureTime {
                    utc_ms: (local - i64::from(off) * 60) * 1000,
                    tz_offset_min: Some(off),
                    source: TimeSource::Embedded,
                },
                true,
                true,
            ),
            // Wall clock of an unknown zone: a date, but not an instant to compare.
            None => (
                CaptureTime {
                    utc_ms: local * 1000,
                    tz_offset_min: None,
                    source: TimeSource::Embedded,
                },
                true,
                false,
            ),
        };
    }
    if item.kind == MediaKind::Video
        && let Some(v) = p.video_created_utc_secs
    {
        let t = CaptureTime { utc_ms: v * 1000, tz_offset_min: None, source: TimeSource::Embedded };
        return (t, true, true);
    }
    match &item.capture {
        Some(c) => (
            CaptureTime { utc_ms: c.utc * 1000, tz_offset_min: None, source: TimeSource::File },
            false,
            false,
        ),
        None => (
            CaptureTime {
                utc_ms: i64::try_from(now_ms()).unwrap_or(0),
                tz_offset_min: None,
                source: TimeSource::Upload,
            },
            false,
            false,
        ),
    }
}

/// Export items that share a capture window with another (bursts, series).
fn crowded_items(plan: &Plan) -> HashSet<String> {
    let mut times: Vec<(i64, &str)> = plan
        .items
        .iter()
        .filter(|i| !i.trashed)
        .filter_map(|i| {
            i.capture.as_ref().filter(|c| !c.floating).map(|c| (c.utc * 1000, i.id.as_str()))
        })
        .collect();
    times.sort_unstable();
    let flags = dedup::crowded(&times.iter().map(|t| t.0).collect::<Vec<_>>());
    times.iter().zip(flags).filter(|(_, f)| *f).map(|(t, _)| t.1.to_owned()).collect()
}

fn category_name(c: AttentionCategory) -> &'static str {
    match c {
        AttentionCategory::OrphanSidecar => "orphan_sidecar",
        AttentionCategory::MediaWithoutMetadata => "no_metadata",
        AttentionCategory::UnmatchedLivePhotoHalf => "unmatched_live_half",
        AttentionCategory::ConflictingDates => "conflicting_dates",
        AttentionCategory::ConflictingMetadata => "conflicting_metadata",
        AttentionCategory::UnsupportedFileType => "unsupported",
        AttentionCategory::UnreadableEntry => "unreadable",
        AttentionCategory::MissingArchivePart => "missing_part",
        AttentionCategory::AmbiguousSidecar => "ambiguous_sidecar",
    }
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn node_hex(n: NodeId) -> String {
    hex_of(n.as_bytes())
}

fn hex_of(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn node_from_hex(s: &str) -> Option<NodeId> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(NodeId(out))
}

fn update(live: &Live, f: impl FnOnce(&mut TakeoutProgress)) {
    if let Ok(mut g) = live.progress.lock() {
        f(&mut g);
    }
}

fn snapshot(live: &Live) -> TakeoutProgress {
    live.progress.lock().map(|g| g.clone()).unwrap_or_default()
}

fn load_job(dir: &Path) -> AppResult<TakeoutProgress> {
    let text = std::fs::read(dir.join(JOB)).map_err(|_| AppError::NotFound)?;
    let mut p: TakeoutProgress = serde_json::from_slice(&text).map_err(io)?;
    if matches!(
        p.phase,
        TakeoutPhase::Scanning | TakeoutPhase::Importing | TakeoutPhase::WaitingForSpace
    ) {
        p.phase = TakeoutPhase::Paused;
    }
    Ok(p)
}

fn save_job(dir: &Path, p: &TakeoutProgress) -> AppResult<()> {
    write_atomic(&dir.join(JOB), &serde_json::to_vec(p).map_err(io)?)
}

/// Albums made by earlier imports (Takeout album id → album node), shared by all jobs so a
/// second export of the same library fills the same albums.
type AlbumMap = BTreeMap<String, String>;

/// Fatal for the run (not just this item): stop and report.
fn fatal(e: &AppError) -> bool {
    matches!(
        e,
        AppError::NotSignedIn
            | AppError::StorageNotConnected
            | AppError::SessionExpired
            | AppError::ReadOnlyProfile
            | AppError::Cancelled
            | AppError::Halted(_)
            | AppError::StorageFull
    )
}

/// What one run needs per item.
struct Ctx {
    live: Arc<Live>,
    budget: u64,
    tmp: PathBuf,
    reader: std::sync::mpsc::Sender<Extract>,
    crowded: HashSet<String>,
    titles: HashMap<String, String>,
    albums: AlbumMap,
    albums_path: PathBuf,
}

impl Profile {
    fn takeout_root(&self) -> PathBuf {
        self.directory().join("takeout")
    }

    fn takeout_dir(&self, job: &str) -> AppResult<PathBuf> {
        if job.is_empty() || job.len() > 64 || !job.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(AppError::InvalidInput("job".into()));
        }
        let d = self.takeout_root().join(job);
        if d.join(JOB).is_file() { Ok(d) } else { Err(AppError::NotFound) }
    }

    /// Creates an import job for these sources (nothing is read yet): its id and figures.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] (no sources), [`AppError::LocalFile`].
    pub fn takeout_create(&self, sources: &[TakeoutSource]) -> AppResult<TakeoutProgress> {
        if sources.is_empty() {
            return Err(AppError::InvalidInput("no Takeout sources".into()));
        }
        let id: [u8; 8] = tcore_crypto::rng::random_array(&mut tcore_crypto::rng::OsRandom)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let job = hex_of(&id);
        let dir = self.takeout_root().join(&job);
        std::fs::create_dir_all(&dir).map_err(io)?;
        let mut names: Vec<String> = Vec::new();
        for s in sources {
            if !names.contains(&s.name) {
                names.push(s.name.clone());
            }
        }
        let p = TakeoutProgress { job, sources: names, created_ms: now_ms(), ..Default::default() };
        save_job(&dir, &p)?;
        Ok(p)
    }

    /// Every import job on this device (oldest first), running or not; finished ones stay
    /// until [`Self::takeout_discard`].
    #[must_use]
    pub fn takeout_jobs(&self) -> Vec<TakeoutProgress> {
        let Ok(rd) = std::fs::read_dir(self.takeout_root()) else { return Vec::new() };
        let mut out: Vec<TakeoutProgress> = rd
            .filter_map(Result::ok)
            .filter(|e| e.path().join(JOB).is_file())
            .filter_map(|e| {
                let dir = e.path();
                live(&dir).map(|l| snapshot(&l)).or_else(|| load_job(&dir).ok())
            })
            .collect();
        out.sort_by(|a, b| a.created_ms.cmp(&b.created_ms).then_with(|| a.job.cmp(&b.job)));
        out
    }

    /// The figures of a job (live while it runs).
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`].
    pub fn takeout_progress(&self, job: &str) -> AppResult<TakeoutProgress> {
        let dir = self.takeout_dir(job)?;
        match live(&dir) {
            Some(l) => Ok(snapshot(&l)),
            None => load_job(&dir),
        }
    }

    /// Asks a running job to stop after the current item (its `run` returns `Paused`).
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`].
    pub fn takeout_pause(&self, job: &str) -> AppResult<()> {
        let dir = self.takeout_dir(job)?;
        if let Some(l) = live(&dir) {
            l.stop.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    /// Stops a job and forgets it (Cancel, or Done dismissed). What it imported stays in the
    /// library.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], [`AppError::LocalFile`].
    pub async fn takeout_discard(&self, job: &str) -> AppResult<()> {
        let dir = self.takeout_dir(job)?;
        if let Some(l) = live(&dir) {
            l.stop.store(true, Ordering::SeqCst);
            for _ in 0..600 {
                if live(&dir).is_none() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        tokio::fs::remove_dir_all(&dir).await.map_err(io)
    }

    /// Runs (or continues) a job until every item is handled, Pause, or an error that stops
    /// the whole run. `sources` must carry the names the job was created with. Dropping the
    /// future stops the run like Pause.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], [`AppError::InvalidInput`] (already running), not signed in or
    /// read-only. Failures while running are in the returned figures (`Failed` and `error`).
    pub async fn takeout_run(
        &self,
        job: &str,
        sources: Vec<TakeoutSource>,
        options: TakeoutRunOptions,
    ) -> AppResult<TakeoutProgress> {
        self.ensure_writable()?;
        let dir = self.takeout_dir(job)?;
        let mut start = load_job(&dir)?;
        start.error = None;
        let live = Arc::new(Live { stop: AtomicBool::new(false), progress: Mutex::new(start) });
        {
            let mut m = runs().lock().map_err(|_| AppError::Internal("takeout lock".into()))?;
            if m.contains_key(&dir) {
                return Err(AppError::InvalidInput("the import is already running".into()));
            }
            m.insert(dir.clone(), Arc::clone(&live));
        }
        let guard = RunGuard { dir: dir.clone(), live: Arc::clone(&live) };
        let result = self.takeout_run_inner(&dir, &live, sources, options).await;
        let stopped = live.stop.load(Ordering::SeqCst);
        update(&live, |p| match &result {
            Ok(Some(true)) => p.phase = TakeoutPhase::Done,
            Ok(Some(false)) => p.phase = TakeoutPhase::Paused,
            Ok(None) => {
                if p.handled() == 0 {
                    p.phase = TakeoutPhase::Ready;
                } else {
                    p.phase = TakeoutPhase::Paused;
                }
            }
            Err(_) if stopped => p.phase = TakeoutPhase::Paused,
            Err(e) => {
                p.phase = TakeoutPhase::Failed;
                p.error = Some(e.to_string());
            }
        });
        let out = snapshot(&live);
        save_job(&dir, &out)?;
        drop(guard);
        Ok(out)
    }

    /// Reads the export and makes the plan without importing (the review step): the figures
    /// (items, Live Photo pairs, albums, bytes, attention) with phase `Ready`. A later
    /// [`Self::takeout_run`] uses the plan. Pause stops it like a run.
    ///
    /// # Errors
    ///
    /// As [`Self::takeout_run`].
    pub async fn takeout_scan(
        &self,
        job: &str,
        sources: Vec<TakeoutSource>,
    ) -> AppResult<TakeoutProgress> {
        let options = TakeoutRunOptions { scan_only: true, ..TakeoutRunOptions::default() };
        self.takeout_run(job, sources, options).await
    }

    /// `Some(true)`: every item handled; `Some(false)`: stopped; `None`: planned only.
    async fn takeout_run_inner(
        &self,
        dir: &Path,
        live: &Arc<Live>,
        sources: Vec<TakeoutSource>,
        options: TakeoutRunOptions,
    ) -> AppResult<Option<bool>> {
        let plan_path = dir.join(PLAN);
        let plan: Plan = if plan_path.is_file() {
            let p = plan_path.clone();
            tokio::task::spawn_blocking(move || -> AppResult<Plan> {
                let f = std::fs::File::open(&p).map_err(io)?;
                serde_json::from_reader(std::io::BufReader::new(f)).map_err(io)
            })
            .await
            .map_err(|e| AppError::Internal(e.to_string()))??
        } else {
            match self.takeout_plan(dir, live, sources.clone()).await? {
                Some(p) => p,
                None => return Ok(Some(false)),
            }
        };
        if options.scan_only {
            return Ok(None);
        }
        self.takeout_import(dir, live, &plan, sources, options).await.map(Some)
    }

    /// Lists every part, then reads every file once (hash, sidecars); `None` when stopped.
    async fn takeout_plan(
        &self,
        dir: &Path,
        live: &Arc<Live>,
        sources: Vec<TakeoutSource>,
    ) -> AppResult<Option<Plan>> {
        update(live, |p| p.phase = TakeoutPhase::Scanning);
        save_job(dir, &snapshot(live))?;
        let journal = dir.join(JOURNAL);
        let l = Arc::clone(live);
        let out = tokio::task::spawn_blocking(move || -> AppResult<Option<Plan>> {
            let hashes: Vec<HashRecord> = std::fs::read_to_string(&journal)
                .map(|t| t.lines().filter_map(|l| serde_json::from_str(l).ok()).collect())
                .unwrap_or_default();
            let previous = State { hashes, ..State::default() };
            let archives = open_sources(&sources)?;
            let file = std::fs::OpenOptions::new().create(true).append(true).open(&journal).ok();
            let mut hooks = Hooks { live: l, journal: file };
            match Scanner::default().scan(archives, Some(&previous), &mut hooks) {
                Ok(out) => Ok(Some(out.plan)),
                Err(takeout_import::Error::Interrupted) => Ok(None),
                Err(e) => Err(io(e)),
            }
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
        let Some(plan) = out else { return Ok(None) };
        let bytes = serde_json::to_vec(&plan).map_err(io)?;
        write_atomic(&dir.join(PLAN), &bytes)?;
        update(live, |p| {
            let s = &plan.stats;
            p.items_found = s.items_found;
            p.live_pairs = s.live_photo_pairs_merged;
            p.albums = s.albums;
            p.bytes_total = s.bytes;
            p.files_read = p.files_total.max(p.files_read);
            for a in &plan.attention {
                if a.category == AttentionCategory::MediaWithoutMetadata {
                    continue; // counted when imported (a date may still be embedded)
                }
                let name = a.files.first().map_or_else(String::new, |f| f.path.clone());
                attention(p, category_name(a.category), &name, a.detail.clone());
            }
        });
        Ok(Some(plan))
    }

    async fn takeout_import(
        &self,
        dir: &Path,
        live: &Arc<Live>,
        plan: &Plan,
        sources: Vec<TakeoutSource>,
        options: TakeoutRunOptions,
    ) -> AppResult<bool> {
        let done_path = dir.join(DONE);
        let done: HashMap<String, Outcome> = std::fs::read_to_string(&done_path)
            .map(|t| {
                t.lines()
                    .filter_map(|l| {
                        let (id, c) = l.split_once(' ')?;
                        Some((id.to_owned(), Outcome::from_code(c.trim())?))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let item_bytes = |i: &Item| i.components.iter().map(|c| c.size).sum::<u64>();
        update(live, |p| {
            p.phase = TakeoutPhase::Importing;
            p.items_found = plan.stats.items_found;
            (p.imported, p.already_in_library, p.skipped_trashed, p.failed, p.no_metadata) =
                (0, 0, 0, 0, 0);
            p.bytes_done = 0;
            for i in &plan.items {
                if let Some(o) = done.get(&i.id) {
                    count(p, *o);
                    p.bytes_done += item_bytes(i);
                }
            }
        });
        save_job(dir, &snapshot(live))?;
        let albums_path = self.takeout_root().join(ALBUMS);
        let albums: AlbumMap = std::fs::read(&albums_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let tmp = dir.join("tmp");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).map_err(io)?;
        let mut ctx = Ctx {
            live: Arc::clone(live),
            budget: if options.staging_budget_bytes == 0 {
                DEFAULT_BUDGET
            } else {
                options.staging_budget_bytes
            },
            tmp,
            reader: spawn_reader(sources).await?,
            crowded: crowded_items(plan),
            titles: plan.albums.iter().map(|a| (a.id.clone(), a.title.clone())).collect(),
            albums,
            albums_path,
        };
        let mut log =
            std::fs::OpenOptions::new().create(true).append(true).open(&done_path).map_err(io)?;
        let mut saved = std::time::Instant::now();
        for item in &plan.items {
            if live.stop.load(Ordering::SeqCst) {
                return Ok(false);
            }
            if done.contains_key(&item.id) {
                continue;
            }
            let outcome = match self.takeout_item(&mut ctx, item).await {
                Ok(Some(o)) => o,
                Ok(None) => return Ok(false),
                Err(e) if fatal(&e) => return Err(e),
                Err(e) => {
                    update(live, |p| attention(p, "failed", &item.original_name, e.to_string()));
                    Outcome::Failed
                }
            };
            writeln!(log, "{} {}", item.id, outcome.code())
                .and_then(|()| log.flush())
                .map_err(io)?;
            update(live, |p| {
                count(p, outcome);
                p.bytes_done += item_bytes(item);
                if outcome == Outcome::ImportedNoDate {
                    attention(p, "no_metadata", &item.original_name, "no date in the export");
                }
            });
            if saved.elapsed() > Duration::from_secs(2) {
                save_job(dir, &snapshot(live))?;
                saved = std::time::Instant::now();
            }
        }
        let _ = std::fs::remove_dir_all(&ctx.tmp);
        Ok(true)
    }

    /// One item; `None` when the run was stopped while it waited.
    async fn takeout_item(&self, ctx: &mut Ctx, item: &Item) -> AppResult<Option<Outcome>> {
        if item.trashed {
            return Ok(Some(Outcome::Trashed));
        }
        let Some(original) = item.components.first() else {
            return Err(AppError::InvalidInput("item without files".into()));
        };
        let digest =
            hex32(&original.sha256).ok_or_else(|| AppError::InvalidInput("digest".into()))?;
        if let Some(&existing) = self.photo_duplicates(&digest)?.first() {
            self.takeout_merge(ctx, existing, item).await?;
            return Ok(Some(Outcome::Already));
        }
        if !self.takeout_wait_budget(ctx).await {
            return Ok(None);
        }
        let files: Vec<(FileRef, PathBuf)> = item
            .components
            .iter()
            .enumerate()
            .map(|(k, c)| (c.file.clone(), ctx.tmp.join(format!("{k}{}", ext_of(&c.name)))))
            .collect();
        let paths: Vec<PathBuf> = files.iter().map(|f| f.1.clone()).collect();
        let result = self.takeout_item_files(ctx, item, files).await;
        for p in &paths {
            let _ = tokio::fs::remove_file(p).await;
        }
        result.map(Some)
    }

    async fn takeout_item_files(
        &self,
        ctx: &mut Ctx,
        item: &Item,
        files: Vec<(FileRef, PathBuf)>,
    ) -> AppResult<Outcome> {
        let paths: Vec<PathBuf> = files.iter().map(|f| f.1.clone()).collect();
        let (reply, answer) = tokio::sync::oneshot::channel();
        ctx.reader
            .send(Extract { files, reply })
            .map_err(|_| AppError::Internal("takeout reader stopped".into()))?;
        answer
            .await
            .map_err(|_| AppError::Internal("takeout reader stopped".into()))?
            .map_err(AppError::LocalFile)?;
        let first = paths[0].clone();
        let probe = tokio::task::spawn_blocking(move || probe::probe_path(&first))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let (capture, dated, instant) = capture_for(item, &probe);
        let video = item.kind == MediaKind::Video;
        // The library's rule (`same_photo.rs`), shared with backups and Finder drops.
        let shape = super::same_photo::PhotoShape {
            instant_ms: instant.then_some(capture.utc_ms),
            video,
            width: probe.width,
            height: probe.height,
            duration_ms: probe.duration_ms,
        };
        if let super::same_photo::SamePhoto::SameMoment(existing)
        | super::same_photo::SamePhoto::SameContent(existing) =
            self.photo_same_photo(None, &shape, ctx.crowded.contains(&item.id), None)?
        {
            self.takeout_merge(ctx, existing, item).await?;
            return Ok(Outcome::Already);
        }
        let mut flags = if video { kind::VIDEO } else { kind::PHOTO };
        if item.components.iter().any(|c| c.role == Role::MotionVideo) && !video {
            flags |= kind::LIVE;
        }
        if item.original_name.to_ascii_lowercase().starts_with("screenshot") {
            flags |= kind::SCREENSHOT;
        }
        let key = format!("takeout:{}", item.id);
        let mut asset = None;
        for (c, path) in item.components.iter().zip(&paths) {
            let role = match c.role {
                Role::Original => ResourceRole::Original,
                Role::Edited => ResourceRole::Edited,
                Role::MotionVideo => ResourceRole::LiveVideo,
            };
            let draft = AssetDraft {
                source_key: Some(key.clone()),
                role: Some(role),
                capture: Some(capture),
                kind: flags,
                width: probe.width,
                height: probe.height,
                duration_ms: probe.duration_ms,
                favorite: item.favorite,
                uti: uti_for(&c.name),
                // Archived in Google Photos: out of the timeline here too.
                hidden: item.archived,
            };
            let (a, _) = self.import_photo_resource(path, draft).await?;
            asset = Some(a);
        }
        let asset = asset.ok_or_else(|| AppError::Internal("no files imported".into()))?;
        if item.archived {
            update(&ctx.live, |p| p.hidden_archived += 1);
        }
        if let Some(d) = item.description.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
            self.set_photo_caption(asset, Some(clip(d, photo::MAX_CAPTION))).await?;
        }
        if let Some(l) = &item.location {
            self.set_photo_location(asset, Some(geo(&l.geo))).await?;
        }
        self.takeout_albums(ctx, asset, item).await?;
        Ok(if dated { Outcome::Imported } else { Outcome::ImportedNoDate })
    }

    /// Adds what the export knows and the library's asset lacks: favourite, caption, location,
    /// albums. Never changes what the asset has (the phone's original wins).
    async fn takeout_merge(&self, ctx: &mut Ctx, asset: NodeId, item: &Item) -> AppResult<()> {
        let Ok(detail) = self.photo_asset(asset) else { return Ok(()) };
        if detail.trashed {
            return Ok(());
        }
        if item.favorite && !detail.favorite {
            self.set_photo_favorite(asset, true).await?;
        }
        if detail.caption.is_none()
            && let Some(d) = item.description.as_deref().map(str::trim).filter(|d| !d.is_empty())
        {
            self.set_photo_caption(asset, Some(clip(d, photo::MAX_CAPTION))).await?;
        }
        if let Some(l) = &item.location
            && self.photo_asset_attr(asset, photo::K_LOCATION)?.is_none()
        {
            self.set_photo_location(asset, Some(geo(&l.geo))).await?;
        }
        self.takeout_albums(ctx, asset, item).await
    }

    async fn takeout_albums(&self, ctx: &mut Ctx, asset: NodeId, item: &Item) -> AppResult<()> {
        for m in &item.albums {
            let mut tries = 0;
            loop {
                let known = ctx.albums.get(&m.album).and_then(|h| node_from_hex(h));
                let album = if let Some(a) = known {
                    a
                } else {
                    {
                        let title = ctx.titles.get(&m.album).cloned().unwrap_or_else(|| {
                            m.album.rsplit('/').next().unwrap_or(&m.album).to_owned()
                        });
                        let a =
                            self.create_photo_album(None, clip(&title, 200), false, None).await?;
                        ctx.albums.insert(m.album.clone(), node_hex(a));
                        let bytes = serde_json::to_vec(&ctx.albums).map_err(io)?;
                        write_atomic(&ctx.albums_path, &bytes)?;
                        a
                    }
                };
                match self.add_to_photo_album(album, &[asset], None).await {
                    Ok(()) => break,
                    // The album was deleted since: make it again, once.
                    Err(AppError::NotFound | AppError::Rejected(_))
                        if tries == 0 && known.is_some() =>
                    {
                        ctx.albums.remove(&m.album);
                        tries += 1;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }

    /// Waits while the uploads still to send exceed the budget (their staged copies are what
    /// fills the disk); false when stopped meanwhile.
    async fn takeout_wait_budget(&self, ctx: &Ctx) -> bool {
        loop {
            if ctx.live.stop.load(Ordering::SeqCst) {
                return false;
            }
            let queued: u64 = self
                .transfers()
                .unwrap_or_default()
                .iter()
                .filter(|t| t.kind == crate::transfers::TransferKind::Upload)
                .filter(|t| {
                    !matches!(
                        t.state,
                        crate::transfers::TransferState::Done
                            | crate::transfers::TransferState::Failed { .. }
                    )
                })
                .map(|t| t.bytes_total.saturating_sub(t.bytes_done))
                .sum();
            if queued <= ctx.budget {
                update(&ctx.live, |p| p.phase = TakeoutPhase::Importing);
                return true;
            }
            update(&ctx.live, |p| p.phase = TakeoutPhase::WaitingForSpace);
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}

fn clip(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn geo(g: &takeout_import::sidecar::Geo) -> GeoPoint {
    GeoPoint { lat: g.latitude, lon: g.longitude, alt: g.altitude }
}

// Silence "unused" for codes only read through serde.
const _: Option<AttentionCode> = None;
