// SPDX-License-Identifier: Apache-2.0
//! [`Profile`]: one account profile — the facade's single object.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::Duration;

use tcore_api::{
    AccountId, ApiClient, ClientConfig, ClientIdentity, DeviceId, DeviceInfo, DeviceRole, Floors,
    MasterKey, Password, RecoveryPhrase, ServerUrl,
};
use tcore_crypto::{CollectionKey, OsRandom};
use tcore_meta::db::{Db, SqliteQueueStore, StateRead};
use tcore_meta::{Content, NodeId, TreeOp, TreeRead, Version};
use tcore_store::sftp::{KeyInstallAuth, SftpStore};
use tcore_store::{BlobStore, CancelToken, Lane};
use tcore_sync::driver::{Executor, SyncDriver, SyncObserver};
use tcore_sync::{Engine, EngineKeys, FileContent, Intent};
use tcore_transfer::{JobId, JobSpec, JobState, ManagerConfig, Priority, TransferManager};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::adapter::{ApiOpLog, Notice};
use crate::config::ProfileRole;
use crate::config::{Layout, ProfileConfig};
use crate::error::{AppError, AppResult};
use crate::reader::FileReader;
use crate::secrets::{
    self, FLOORS, MASTER_KEY, PENDING_KEY, SERVER_CONTACT, STORAGE, SecretSessionStore,
    SecretStore, get_secret,
};
use crate::source::SourceRule;
use crate::status::{AccountState, Problem, Status, StorageSpace, SyncState};
use crate::storage::{self, ConnectionRecord, ConnectionReport, HostKeyInfo, StorageLocation};
use crate::thumbs::{self, THUMB_ATTR, ThumbCache, Thumbnail};
use crate::viewer::{ServerContact, ViewerStore};

pub(crate) mod managed;
pub(crate) mod pairing;
pub(crate) mod photos;
pub(crate) mod same_photo;
pub(crate) mod takeout;
use self::managed::ConnectOptions;
// Share links (`src/shares/`): a child of this module so it can use the running state.
#[path = "shares/mod.rs"]
pub(crate) mod shares;
// The server's keys on the storage (`src/server_keys.rs`): a child of this module, as `shares`.
#[path = "server_keys.rs"]
pub(crate) mod server_keys;
// Web access (`src/web_reader.rs`): a child of this module, as `shares`.
#[path = "web_reader.rs"]
pub(crate) mod web_reader;
// Shared albums (`src/spaces/`): a child of this module, as `shares`.
#[path = "spaces/mod.rs"]
pub(crate) mod spaces;

/// Largest account export accepted (the op log is at most 512 MiB on the server).
const EXPORT_MAX_BYTES: u64 = 2 << 30;

/// Where the photo gateway delivers: an account on the box and a directory in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotoInbox {
    /// The account (host, port, user; `root` is not used).
    pub location: StorageLocation,
    /// The directory the server writes into (for example `tdrive/v1/inbox`).
    pub inbox_path: String,
    /// Pinned SHA-256 host-key fingerprint (from `probe_storage`).
    pub host_key: String,
}

/// How long a device leaves a gateway upload it has no record of to the device that uploaded
/// it (ms): 7 days. Only the uploader knows the photo's facts (capture time, source key, which
/// still and video are one Live Photo), so every other device of the account — the Mac, tDrive —
/// waits this long before adopting it without them. The uploading iPhone sets a shorter time
/// for its own lost records ([`Profile::set_photo_auto_adopt`]).
/// Sealed upload metadata would let any device adopt at once.
pub const UNRECORDED_ADOPTION_GRACE: Duration = Duration::from_hours(7 * 24);

/// How long an open profile has seen an upload without a record in the gateway's list before it
/// adopts it as unknown (capped by the grace period). The grace counts from the upload's
/// arrival, so an iPhone that opens the app hours after its uploads arrived (Automatic backup
/// uploads while the app is closed) would otherwise adopt them at once, before the app passed
/// it the photos' facts (`Profile::note_photo_adoptions`): one asset per upload, dated by the
/// upload, without size, kind or source key.
pub const UNRECORDED_SIGHTING_GRACE: Duration = Duration::from_mins(10);

/// The inbox directory of a drive whose storage root is `root`: `<root>/inbox`.
pub(crate) fn inbox_path_for_root(root: &str) -> String {
    let root = root.trim_end_matches('/');
    if root.is_empty() { "inbox".to_owned() } else { format!("{root}/inbox") }
}

/// Age below which an unreferenced thumbnail is not reported as garbage (another device's
/// thumbnail is written before its op reaches the log).
const THUMB_GARBAGE_AGE: Duration = Duration::from_hours(7 * 24);
/// The upload pause, in the profile directory (`drive`, `photos`; absent: none).
const UPLOAD_PAUSE_FILE: &str = "upload-pause";
/// How often a running profile prunes its change journal (besides on open).
const CHANGE_JOURNAL_PRUNE_INTERVAL: Duration = Duration::from_hours(24);
/// The profile's role in its database (`full` / `viewer`; absent in a database made before
/// roles existed, which is a full one).
const K_ROLE: &str = "profile_role";
/// A viewer saves its last server contact to the secret store at most this often.
const CONTACT_SAVE_INTERVAL_MS: u64 = 10 * 60_000;
use crate::transfers::{
    self, DriveResolver, ExportMeta, Listener, ManagedUploader, ProgressBoard, TransferInfo,
    TransferKind, TransferState, UploadOrigin, UploadPause,
};
use crate::tree::{Entry, FolderWatch, ListOptions, Page, TreeUsage, page};

/// An item that holds one of the names [`Profile::match_names`] was asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameMatch {
    /// Index of the name in the request.
    pub index: usize,
    /// The item (with [`Entry::content_sha256`] and [`Entry::uploading`]).
    pub entry: Entry,
}

/// Code of the verification problem reported when the sync engine's loop ended on a local
/// error (this device's database or engine, not the server's history).
pub const ENGINE_STOPPED: &str = "engine_stopped";

/// A registered device of the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSummary {
    /// Device id.
    pub id: DeviceId,
    /// Display name, if set and readable.
    pub name: Option<String>,
    /// Platform as reported.
    pub platform: String,
    /// When it signed in (unix seconds).
    pub created_at: i64,
    /// Day number of the last use.
    pub last_seen_day: i64,
    /// This device.
    pub current: bool,
    /// Its role: `Viewer` for a paired TV or a viewer profile's sign-in.
    pub role: DeviceRole,
}

/// A started export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportTicket {
    /// Export id (32 hex digits).
    pub id: String,
    /// Transfer ids of its parts (empty for a small file, which is written at once).
    pub transfers: Vec<u64>,
}

struct Running {
    device: DeviceId,
    driver: Arc<SyncDriver<OsRandom>>,
    transport: Arc<ApiOpLog>,
    sftp: SftpStore,
    store: Arc<dyn BlobStore>,
    manager: TransferManager,
    reader: Mutex<Db>,
    collection: CollectionKey,
    cancel: CancelToken,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl std::fmt::Debug for Running {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Running").field("device", &self.device).finish_non_exhaustive()
    }
}

impl Running {
    fn read<T>(&self, f: impl FnOnce(&rusqlite_shim::Conn) -> T) -> T {
        let db = self.reader.lock().unwrap_or_else(PoisonError::into_inner);
        snapshot(db.conn(), f)
    }

    /// [`Self::read`] for calls that first bring the photo index up to date (or write another
    /// record of this connection): these open their own write transactions, so `f` does not run
    /// on one snapshot.
    fn read_index<T>(&self, f: impl FnOnce(&rusqlite_shim::Conn) -> T) -> T {
        let db = self.reader.lock().unwrap_or_else(PoisonError::into_inner);
        f(db.conn())
    }
}

/// Runs `f` on one snapshot of the database. The engine writes on another connection: without
/// this, two statements of one read could see the state before and after a change. A pending
/// change that was confirmed between them was in neither (a new album was "not an album").
fn snapshot<T>(conn: &rusqlite_shim::Conn, f: impl FnOnce(&rusqlite_shim::Conn) -> T) -> T {
    let tx = conn.unchecked_transaction().ok();
    let out = f(conn);
    if let Some(tx) = tx {
        let _ = tx.commit();
    }
    out
}

#[cfg(test)]
mod snapshot_tests {
    use super::{Db, snapshot};

    #[test]
    fn one_read_sees_one_state_of_the_database() {
        let dir = std::env::temp_dir().join(format!("tcore-app-snapshot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.sqlite3");
        let (writer, reader) = (Db::open(&path).unwrap(), Db::open(&path).unwrap());
        writer.conn().execute_batch("CREATE TABLE t (x); INSERT INTO t VALUES (1);").unwrap();
        let count = |c: &tcore_meta::db::Connection| -> i64 {
            c.query_row("SELECT count(*) FROM t", [], |r| r.get(0)).unwrap()
        };
        let seen = snapshot(reader.conn(), |c| {
            let before = count(c);
            writer.conn().execute_batch("INSERT INTO t VALUES (2);").unwrap();
            (before, count(c))
        });
        assert_eq!(seen, (1, 1));
        assert_eq!(snapshot(reader.conn(), count), 2, "the next read sees the change");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

mod rusqlite_shim {
    pub(super) type Conn = tcore_meta::db::Connection;
}

#[derive(Debug)]
struct Inner {
    layout: Layout,
    config: ProfileConfig,
    secrets: Arc<dyn SecretStore>,
    api: ApiClient,
    lifecycle: tokio::sync::Mutex<()>,
    running: RwLock<Option<Arc<Running>>>,
    generations: watch::Sender<u64>,
    status: watch::Sender<Status>,
    online: AtomicBool,
    problems: Mutex<Vec<Problem>>,
    board: Arc<ProgressBoard>,
    /// The upload pause (`Profile::set_uploads_paused`).
    upload_hold: Arc<crate::transfers::UploadHold>,
    thumbs: Arc<ThumbCache>,
    /// Thumbnails being stored here, readable before their attribute is in the outbox.
    pending_thumbs: Arc<thumbs::PendingThumbs>,
    /// The photo understanding index (`profile/photos/understanding.rs`).
    understanding: photos::understanding::State,
    /// Staged copies imports are still preparing (the staging clean-up keeps them).
    staging_claims: crate::staging::StagingClaims,
    /// Shared-folder revision (`spaces/folders_link.rs`): moves on a pushed space change and
    /// after this profile's own space writes.
    spaces_rev: watch::Sender<u64>,
    /// Shut down: a wait for a revision ends instead of keeping the profile (and its lock) alive.
    closed: AtomicBool,
    /// Drive folders linked or unlinked here whose change is still pending (`folders_link.rs`).
    space_links: Mutex<std::collections::BTreeMap<NodeId, Option<[u8; 16]>>>,
    last_engine: Mutex<Option<tcore_sync::Status>>,
    /// The last answer about managed storage (`profile/managed.rs`).
    managed: Mutex<Option<managed::ManagedCache>>,
    /// What a look at the storage said about the current halt, if it is one an unreadable
    /// checkpoint or snapshot caused: (the halt it is about, whether the folder holds another
    /// account's data). Only changes how the halt is presented, never the halt itself.
    foreign_halt: Mutex<(Option<String>, bool)>,
    /// Stored-upload announcements of the photo gateway seen since the profile opened.
    gateway_stored: std::sync::atomic::AtomicU64,
    /// Bytes written to the storage since the profile opened (`Profile::bytes_uploaded`).
    sent: Arc<std::sync::atomic::AtomicU64>,
    /// Photo adoption: how long to leave an upload this device has no record of to its
    /// uploader (ms; `u64::MAX` = never adopt those).
    photo_grace_ms: std::sync::atomic::AtomicU64,
    /// Photo adoption: when this open profile first saw each upload it has no record of in the
    /// gateway's list (adoption clock, ms), see [`UNRECORDED_SIGHTING_GRACE`].
    photo_seen: Mutex<std::collections::HashMap<[u8; 16], u64>>,
    /// Adoptions in progress, by upload name (see `Profile::adopt_upload`): one at a time each.
    photo_adopting: Mutex<std::collections::HashMap<[u8; 16], Arc<tokio::sync::Mutex<()>>>>,
    /// Tests: how far ahead of the system clock the adoption pass reads the time (ms).
    #[cfg(feature = "test-util")]
    photo_clock_ahead_ms: std::sync::atomic::AtomicU64,
    /// Tests: the adoption step that fails as if the process died.
    #[cfg(feature = "test-util")]
    photo_fault: Mutex<Option<String>>,
    /// Tests: run a staging clean-up pass (with the copy aged) between an import's copy and
    /// its change.
    #[cfg(feature = "test-util")]
    staging_race: AtomicBool,
    /// The last successful authenticated server request (a viewer's 24-hour storage lock).
    contact: Arc<ServerContact>,
    /// A viewer: the floors and the server contact last written to the secret store.
    mirrored: Mutex<(Option<Vec<u8>>, u64)>,
    /// The phone's hello nonces per pairing link (`profile/pairing.rs`).
    pairing_nonces: pairing::NonceMemory,
    /// The exclusive lock on `profile.lock`, held while the profile is open.
    _lock: std::fs::File,
}

/// One account profile: account lifecycle, storage, the tree, files, transfers, thumbnails and
/// status. Cheap to clone. Every method is safe to call from any task; long ones are `async`
/// and stop when their future is dropped. Must be used inside the core's Tokio runtime.
#[derive(Debug, Clone)]
pub struct Profile {
    inner: Arc<Inner>,
}

struct Observer(Weak<Inner>);

impl SyncObserver for Observer {
    fn on_status(&self, status: &tcore_sync::Status) {
        if let Some(inner) = self.0.upgrade() {
            inner.engine_status(status);
        }
    }
}

/// The halts an object from another account on the storage causes (a checkpoint or snapshot
/// that does not open with this account's keys), as a key for [`Inner::foreign_halt`].
fn foreign_halt_key(h: &tcore_meta::db::HaltRecord) -> Option<String> {
    matches!(h.code.as_str(), "checkpoint_invalid" | "snapshot_invalid")
        .then(|| format!("{}\n{}", h.code, h.message))
}

fn platform_ok(config: &ProfileConfig) -> AppResult<ClientIdentity> {
    ClientIdentity::new(config.platform, &config.app_version).map_err(AppError::from)
}

fn sanitize_device_name(name: &str) -> String {
    let n: String = name.chars().filter(|c| !c.is_control()).take(100).collect();
    n.trim().to_owned()
}

impl Inner {
    fn running(&self) -> AppResult<Arc<Running>> {
        let r = self.running.read().unwrap_or_else(PoisonError::into_inner).clone();
        match r {
            Some(r) => Ok(r),
            None if self.api.session().ok().flatten().is_some() => {
                Err(AppError::StorageNotConnected)
            }
            None => Err(AppError::NotSignedIn),
        }
    }

    fn bump(&self) {
        self.generations.send_modify(|g| *g = g.wrapping_add(1));
    }

    fn add_problem(&self, p: Problem) {
        {
            let mut ps = self.problems.lock().unwrap_or_else(PoisonError::into_inner);
            if !ps.contains(&p) {
                ps.push(p);
            }
        }
        self.publish_status();
    }

    fn clear_problem(&self, p: &Problem) {
        let removed = {
            let mut ps = self.problems.lock().unwrap_or_else(PoisonError::into_inner);
            let before = ps.len();
            ps.retain(|x| x != p);
            before != ps.len()
        };
        if removed {
            self.publish_status();
        }
    }

    fn engine_status(&self, st: &tcore_sync::Status) {
        let changed = {
            let mut last = self.last_engine.lock().unwrap_or_else(PoisonError::into_inner);
            let changed = last.as_ref() != Some(st);
            *last = Some(st.clone());
            changed
        };
        if changed {
            self.bump();
            self.publish_status();
        }
    }

    fn publish_status(&self) {
        let running = self.running.read().unwrap_or_else(PoisonError::into_inner).clone();
        let signed_in = self.api.session().ok().flatten().is_some();
        let mut s = Status::signed_out();
        s.online = self.online.load(Ordering::SeqCst);
        s.session_expires_at = self.api.session_expires_at().and_then(|t| u64::try_from(t).ok());
        s.gateway_uploads_stored = self.gateway_stored.load(Ordering::SeqCst);
        s.problems.clone_from(&self.problems.lock().unwrap_or_else(PoisonError::into_inner));
        match running {
            None => {
                s.account =
                    if signed_in { AccountState::NeedsStorage } else { AccountState::SignedOut };
            }
            Some(r) => {
                s.account = AccountState::Ready;
                s.server_connected = *r.transport.connected().borrow();
                let stats = r.sftp.pool_stats();
                s.storage_connections =
                    u32::try_from(stats.interactive_connections + stats.bulk_connections)
                        .unwrap_or(u32::MAX);
                if let Some(e) =
                    self.last_engine.lock().unwrap_or_else(PoisonError::into_inner).as_ref()
                {
                    s.sync = Status::sync_from(e.phase);
                    s.applied_seq = e.applied_seq;
                    s.server_head = e.server_head;
                    s.pending_changes = e.pending_ops as u64;
                    s.pending_uploads = e.pending_uploads as u64;
                    if let Some(h) = &e.halt {
                        let mut problem = Problem::from_halt(h);
                        let foreign = self
                            .foreign_halt
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .clone();
                        if let (Problem::VerificationFailed { kind, .. }, (Some(key), true)) =
                            (&mut problem, foreign)
                            && foreign_halt_key(h).is_some_and(|k| k == key)
                        {
                            *kind = crate::status::VerificationFailure::ForeignData;
                        }
                        s.problems.insert(0, problem);
                    }
                } else {
                    s.sync = SyncState::Syncing;
                }
            }
        }
        self.status.send_if_modified(|old| {
            let differ = *old != s;
            *old = s;
            differ
        });
    }

    fn master_key(&self) -> AppResult<MasterKey> {
        let raw = get_secret(self.secrets.as_ref(), MASTER_KEY)?.ok_or(AppError::NotSignedIn)?;
        let bytes: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| AppError::Internal("stored master key".into()))?;
        Ok(MasterKey::from_bytes(bytes))
    }

    fn connection(&self) -> AppResult<Option<ConnectionRecord>> {
        get_secret(self.secrets.as_ref(), STORAGE)?
            .map(|b| ConnectionRecord::decode(&b))
            .transpose()
    }

    fn viewer(&self) -> bool {
        self.config.role == ProfileRole::Viewer
    }

    /// [`AppError::ReadOnlyProfile`] for a viewer.
    fn ensure_writable(&self) -> AppResult<()> {
        if self.viewer() { Err(AppError::ReadOnlyProfile) } else { Ok(()) }
    }

    fn parse_floors(raw: &[u8]) -> Option<Floors> {
        let mut r = tcore_meta::codec::Reader::new(raw);
        if r.u8().ok()? != 1 {
            return None;
        }
        Some(Floors {
            account: Some(AccountId(r.array().ok()?)),
            op_head: r.u64().ok()?,
            compacted_through: r.u64().ok()?,
            key_bundle_version: r.u64().ok()?,
            storage_connection_version: r.u64().ok()?,
        })
    }

    /// Raises the API floors to those in `floors.bin` and, for a viewer, to those mirrored in
    /// the secret store (the higher of both counts: tvOS may purge the profile directory).
    fn load_floors(&self) {
        if let Some(f) =
            std::fs::read(self.layout.floors()).ok().and_then(|raw| Self::parse_floors(&raw))
        {
            self.api.raise_floors(f);
        }
        if self.viewer()
            && let Ok(Some(raw)) = get_secret(self.secrets.as_ref(), FLOORS)
            && let Some(f) = Self::parse_floors(&raw)
        {
            self.api.raise_floors(f);
            self.mirrored.lock().unwrap_or_else(PoisonError::into_inner).0 = Some(raw.to_vec());
        }
    }

    fn save_floors(&self) {
        self.save_contact(false);
        let f = self.api.floors();
        let Some(account) = f.account else { return };
        let mut w = tcore_meta::codec::Writer::new();
        w.u8(1);
        w.raw(account.as_bytes());
        w.u64(f.op_head);
        w.u64(f.compacted_through);
        w.u64(f.key_bundle_version);
        w.u64(f.storage_connection_version);
        let bytes = w.finish();
        if self.viewer() && self.api.session().ok().flatten().is_some() {
            let mut m = self.mirrored.lock().unwrap_or_else(PoisonError::into_inner);
            if m.0.as_deref() != Some(bytes.as_slice()) && self.secrets.set(FLOORS, &bytes).is_ok()
            {
                m.0 = Some(bytes.clone());
            }
        }
        if std::fs::read(self.layout.floors()).ok().as_deref() == Some(bytes.as_slice()) {
            return;
        }
        let tmp = self.layout.floors().with_extension("tmp");
        if std::fs::write(&tmp, &bytes).is_ok() {
            let _ = std::fs::rename(tmp, self.layout.floors());
        }
    }

    /// A viewer: writes the last server contact to the secret store when it advanced by
    /// [`CONTACT_SAVE_INTERVAL_MS`] (or at once with `now`), so the 24-hour lock survives a
    /// relaunch (at most that much later than exact).
    fn save_contact(&self, now: bool) {
        if !self.viewer() || self.api.session().ok().flatten().is_none() {
            return;
        }
        let last = self.contact.last_ok_ms();
        let mut m = self.mirrored.lock().unwrap_or_else(PoisonError::into_inner);
        if last > m.1
            && (now || last >= m.1.saturating_add(CONTACT_SAVE_INTERVAL_MS))
            && self.secrets.set(SERVER_CONTACT, &last.to_be_bytes()).is_ok()
        {
            m.1 = last;
        }
    }

    /// Every item of the secret store the profile may have written.
    fn delete_secrets(&self) -> AppResult<()> {
        for k in [MASTER_KEY, STORAGE, PENDING_KEY, secrets::SESSION, FLOORS, SERVER_CONTACT] {
            self.secrets.delete(k)?;
        }
        *self.mirrored.lock().unwrap_or_else(PoisonError::into_inner) = (None, 0);
        Ok(())
    }
}

impl Profile {
    /// Opens the profile in `dir` (created if missing). If the profile is signed in and has
    /// storage, synchronisation starts. Nothing secret is read from or written to `dir`.
    ///
    /// # Errors
    ///
    /// Invalid configuration, local file and secret-store failures.
    pub async fn open(
        dir: impl AsRef<Path>,
        config: ProfileConfig,
        secrets: Arc<dyn SecretStore>,
    ) -> AppResult<Self> {
        let layout = Layout::new(dir.as_ref());
        layout.create()?;
        // One opener at a time (this process or another, such as an app extension): two sync
        // engines on one database would seal ops with the same device counters.
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(layout.lock_file())
            .map_err(|e| AppError::LocalFile(e.to_string()))?;
        // A profile closed a moment ago may still be locked for an instant (a child process
        // spawned elsewhere in this process holds a copy of the descriptor until it execs):
        // wait briefly before calling it in use.
        let mut attempts = 0;
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if attempts < 20 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(std::fs::TryLockError::WouldBlock) => return Err(AppError::ProfileInUse),
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(AppError::LocalFile(e.to_string()));
                }
            }
        }
        let identity = platform_ok(&config)?;
        let mut client = ClientConfig::new(ServerUrl::parse(&config.server_url)?, identity);
        #[cfg(feature = "test-util")]
        if config.insecure_ksf_for_tests {
            client.ksf = tcore_api::KsfPolicy::insecure_for_tests();
        }
        client.request_timeout = Duration::from_secs(30);
        // A TV's `http` origin is accepted only from a loopback development server (the API
        // client honours it in debug builds only).
        client.allow_loopback_http = config.server_url.starts_with("http://");
        let api = ApiClient::new(client, Arc::new(SecretSessionStore(Arc::clone(&secrets))))?;
        let thumbs = ThumbCache::new(&layout.thumbs(), config.thumbnail_cache_bytes);
        let upload_hold =
            Arc::new(crate::transfers::UploadHold::new(Some(layout.root.join(UPLOAD_PAUSE_FILE))));
        let viewer = config.role == ProfileRole::Viewer;
        let last_contact = if viewer {
            get_secret(secrets.as_ref(), SERVER_CONTACT)?
                .and_then(|raw| <[u8; 8]>::try_from(raw.as_slice()).ok())
                .map_or(0, u64::from_be_bytes)
        } else {
            0
        };
        let contact = Arc::new(ServerContact::new(viewer, last_contact));
        let inner = Arc::new(Inner {
            layout,
            config,
            secrets,
            api,
            lifecycle: tokio::sync::Mutex::new(()),
            running: RwLock::new(None),
            generations: watch::Sender::new(0),
            status: watch::Sender::new(Status::signed_out()),
            online: AtomicBool::new(true),
            problems: Mutex::new(Vec::new()),
            board: Arc::new(ProgressBoard::default()),
            upload_hold,
            thumbs,
            pending_thumbs: Arc::default(),
            understanding: photos::understanding::State::default(),
            staging_claims: crate::staging::StagingClaims::default(),
            spaces_rev: watch::Sender::new(0),
            closed: AtomicBool::new(false),
            space_links: Mutex::new(std::collections::BTreeMap::new()),
            last_engine: Mutex::new(None),
            managed: Mutex::new(None),
            foreign_halt: Mutex::new((None, false)),
            gateway_stored: std::sync::atomic::AtomicU64::new(0),
            sent: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            photo_grace_ms: std::sync::atomic::AtomicU64::new(
                u64::try_from(UNRECORDED_ADOPTION_GRACE.as_millis()).unwrap_or(u64::MAX - 1),
            ),
            photo_seen: Mutex::new(std::collections::HashMap::new()),
            photo_adopting: Mutex::new(std::collections::HashMap::new()),
            #[cfg(feature = "test-util")]
            photo_clock_ahead_ms: std::sync::atomic::AtomicU64::new(0),
            #[cfg(feature = "test-util")]
            photo_fault: Mutex::new(None),
            #[cfg(feature = "test-util")]
            staging_race: AtomicBool::new(false),
            contact,
            mirrored: Mutex::new((None, last_contact)),
            pairing_nonces: pairing::NonceMemory::default(),
            _lock: lock,
        });
        inner.load_floors();
        let profile = Self { inner };
        {
            let _guard = profile.inner.lifecycle.lock().await;
            if profile.inner.api.session()?.is_some() && profile.inner.connection()?.is_some() {
                profile.start_locked()?;
            }
        }
        profile.inner.publish_status();
        Ok(profile)
    }

    // ------------------------------------------------------------------------------------
    // Account

    /// Sign-up step 1: the server mails an 8-digit code to `email`. Returns how long (seconds)
    /// before another mail can be asked for, when the server says.
    ///
    /// # Errors
    ///
    /// [`AppError::AlreadySignedIn`], network and server errors.
    pub async fn sign_up_start(&self, email: &str) -> AppResult<Option<u64>> {
        self.ensure_writable()?;
        if self.inner.api.session()?.is_some() {
            return Err(AppError::AlreadySignedIn);
        }
        Ok(self.inner.api.signup_start(email, &tcore_api::CancelToken::new()).await?)
    }

    /// Sign-up step 2: verifies the code, creates the account and signs this device in. Returns
    /// the 24-word recovery phrase: show it once, never store it.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidCode`], [`AppError::EmailTaken`], network and server errors.
    pub async fn sign_up_finish(
        &self,
        email: &str,
        code: &str,
        password: String,
        device_name: &str,
    ) -> AppResult<Zeroizing<String>> {
        self.ensure_writable()?;
        let _guard = self.inner.lifecycle.lock().await;
        if self.inner.api.session()?.is_some() {
            return Err(AppError::AlreadySignedIn);
        }
        let password = Password::new(password)?;
        let cancel = tcore_api::CancelToken::new();
        let ticket = self.inner.api.signup_verify(email, code, &cancel).await?;
        let device = self.device_info();
        let up = self.inner.api.signup_complete(ticket, &password, &device, &cancel).await?;
        self.after_sign_in(up.account_id, up.device_id, &up.master_key, None, device_name).await?;
        Ok(up.recovery_phrase.to_words())
    }

    /// Signs this device in with e-mail and password. If the account has storage, the drive
    /// starts synchronising.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidCredentials`], [`AppError::DeviceLimit`], network and server errors.
    pub async fn sign_in(
        &self,
        email: &str,
        password: String,
        device_name: &str,
    ) -> AppResult<AccountState> {
        let _guard = self.inner.lifecycle.lock().await;
        if self.inner.api.session()?.is_some() {
            return Err(AppError::AlreadySignedIn);
        }
        let password = Password::new(password)?;
        let device = self.device_info();
        let signed =
            self.inner.api.login(email, &password, &device, &tcore_api::CancelToken::new()).await?;
        let storage = match &signed.storage_connection {
            Some(blob) => {
                Some(Self::open_server_connection(&signed.master_key, signed.account_id, blob)?)
            }
            None => None,
        };
        let state = self
            .after_sign_in(
                signed.account_id,
                signed.device_id,
                &signed.master_key,
                storage,
                device_name,
            )
            .await?;
        if signed.replaced_devices > 0 && state == AccountState::Ready && !self.inner.viewer() {
            // The server replaced this install's earlier device (install secret): retire its
            // checkpoint once this device has read the checkpoints, as after a recovery.
            let p = self.clone();
            tokio::spawn(async move {
                let _ = p.retire_missing_devices(Duration::from_secs(120)).await;
            });
        }
        Ok(state)
    }

    /// The descriptor this profile signs in with.
    fn device_info(&self) -> DeviceInfo {
        // A viewer profile's device is a viewer on the server too; sign-up
        // and recovery are refused on a viewer before they get here.
        let role = if self.inner.viewer() { DeviceRole::Viewer } else { DeviceRole::Full };
        DeviceInfo::new(self.inner.config.platform, &self.inner.config.app_version)
            .with_install_secret(self.inner.config.install_secret.clone())
            .with_role(role)
    }

    /// Recovery step 1: the server mails a code to `email`. Returns the resend interval as
    /// [`sign_up_start`](Self::sign_up_start).
    ///
    /// # Errors
    ///
    /// Network and server errors.
    pub async fn recovery_start(&self, email: &str) -> AppResult<Option<u64>> {
        self.ensure_writable()?;
        Ok(self.inner.api.recovery_start(email, &tcore_api::CancelToken::new()).await?)
    }

    /// Recovery step 2: with the code and the 24 words, sets a new password and signs this
    /// device in. Every other device of the account is signed out (and retired once this one
    /// has synchronised).
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidRecovery`] (also for a malformed phrase), network and server errors.
    pub async fn recover(
        &self,
        email: &str,
        code: &str,
        phrase: &str,
        new_password: String,
        device_name: &str,
    ) -> AppResult<AccountState> {
        self.ensure_writable()?;
        let _guard = self.inner.lifecycle.lock().await;
        if self.inner.api.session()?.is_some() {
            return Err(AppError::AlreadySignedIn);
        }
        let phrase =
            RecoveryPhrase::parse(phrase).map_err(|e| AppError::InvalidRecovery(e.to_string()))?;
        let password = Password::new(new_password)?;
        let cancel = tcore_api::CancelToken::new();
        let ticket = self.inner.api.recovery_verify(email, code, &phrase, &cancel).await?;
        let device = self.device_info();
        let signed = self.inner.api.recovery_complete(ticket, &password, &device, &cancel).await?;
        let storage = match &signed.storage_connection {
            Some(blob) => {
                Some(Self::open_server_connection(&signed.master_key, signed.account_id, blob)?)
            }
            None => None,
        };
        let state = self
            .after_sign_in(
                signed.account_id,
                signed.device_id,
                &signed.master_key,
                storage,
                device_name,
            )
            .await?;
        if state == AccountState::Ready {
            let p = self.clone();
            tokio::spawn(async move {
                let _ = p.retire_missing_devices(Duration::from_secs(120)).await;
            });
        }
        Ok(state)
    }

    fn open_server_connection(
        mk: &MasterKey,
        account: AccountId,
        blob: &tcore_api::VersionedBlob,
    ) -> AppResult<ConnectionRecord> {
        let plain = tcore_format::envelope::open(
            &mk.metadata_key(),
            &tcore_format::envelope::ObjectContext::StorageConnection {
                account,
                version: blob.version,
            },
            &blob.blob,
        )
        .map_err(|_| AppError::ServerMisbehaved("the storage connection does not open".into()))?;
        ConnectionRecord::decode(&Zeroizing::new(plain))
    }

    async fn after_sign_in(
        &self,
        account: AccountId,
        device: DeviceId,
        mk: &MasterKey,
        storage: Option<ConnectionRecord>,
        device_name: &str,
    ) -> AppResult<AccountState> {
        self.inner.secrets.set(MASTER_KEY, mk.expose_secret())?;
        // Signing in reached the server.
        self.inner.contact.note_ok();
        self.inner.save_contact(true);
        let name = sanitize_device_name(device_name);
        if !name.is_empty() {
            let _ = self
                .inner
                .api
                .set_device_name(&mk.metadata_key(), device, &name, &tcore_api::CancelToken::new())
                .await;
        }
        let _ = account;
        self.inner.clear_problem(&Problem::SignedOutRemotely);
        if let Some(record) = storage {
            self.inner.secrets.set(STORAGE, &record.encode())?;
            self.start_locked()?;
            // The floors of the sign-in (a viewer also mirrors them in the secret store) at
            // once rather than at the first periodic save.
            self.inner.save_floors();
            Ok(AccountState::Ready)
        } else {
            self.inner.publish_status();
            Ok(AccountState::NeedsStorage)
        }
    }

    /// Changes the password (the master key stays; other devices keep working unless
    /// `sign_out_other_devices`).
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidCredentials`] for a wrong current password, network and server errors.
    pub async fn change_password(
        &self,
        current: String,
        new: String,
        sign_out_other_devices: bool,
    ) -> AppResult<()> {
        self.ensure_writable()?;
        let current = Password::new(current)?;
        let new = Password::new(new)?;
        self.inner
            .api
            .change_password(&current, &new, sign_out_other_devices, &tcore_api::CancelToken::new())
            .await?;
        Ok(())
    }

    /// Signs this device out: retires its checkpoint on the box (so it stops holding back
    /// garbage collection), removes the device on the server, forgets its secrets and deletes
    /// the local database and caches. Refuses while changes are unsynchronised unless
    /// `discard_unsynced`.
    ///
    /// # Errors
    ///
    /// [`AppError::UnsyncedChanges`], secret-store failures. Network failures do not stop the
    /// local sign-out.
    pub async fn sign_out(&self, discard_unsynced: bool) -> AppResult<()> {
        let _guard = self.inner.lifecycle.lock().await;
        let running = self.inner.running.read().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(r) = &running {
            let pending = r.read(|c| c.outbox().map_or(0, |o| o.len()));
            if pending > 0 && !discard_unsynced {
                return Err(AppError::UnsyncedChanges { count: pending as u64 });
            }
            // Retire this device's checkpoint and wait (bounded) until it is on the box. A
            // viewer never wrote one (and writes nothing).
            if !self.inner.viewer() && r.driver.retire_device(r.device, &r.cancel).await.is_ok() {
                let target = r.read(|c| {
                    tcore_meta::db::kv_u64(c, tcore_meta::db::K_CP_REVISION).unwrap_or(0)
                });
                for _ in 0..100 {
                    if r.read(|c| tcore_meta::db::kv_u64(c, "cp_written").unwrap_or(0)) >= target {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
        let _ = self.inner.api.logout(&tcore_api::CancelToken::new()).await;
        self.stop_locked(true).await;
        let _ = self.inner.api.forget_session();
        self.inner.delete_secrets()?;
        self.inner.layout.wipe();
        self.inner.layout.create()?;
        self.inner.problems.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.inner.publish_status();
        Ok(())
    }

    /// Removes this profile from the device for good (a companion profile being turned off,
    /// or one whose session was revoked): signs out on the server when it still can
    /// (`/auth/logout`; network failures and a revoked session do not stop it), discards
    /// unsynchronised changes, forgets the secrets and deletes the profile directory. Calling it
    /// again does nothing more. The profile cannot be used afterwards; drop it.
    ///
    /// # Errors
    ///
    /// Secret-store failures; [`AppError::LocalFile`] when the directory cannot be removed.
    pub async fn sign_out_and_wipe(&self) -> AppResult<()> {
        self.sign_out(true).await?;
        match std::fs::remove_dir_all(&self.inner.layout.root) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(AppError::LocalFile(e.to_string())),
        }
    }

    /// The account's devices.
    ///
    /// # Errors
    ///
    /// Network and server errors.
    pub async fn devices(&self) -> AppResult<Vec<DeviceSummary>> {
        let mk = self.inner.master_key()?;
        let list = self.inner.api.devices(&tcore_api::CancelToken::new()).await?;
        Ok(list
            .into_iter()
            .map(|d| DeviceSummary {
                name: self.inner.api.open_device_name(&mk.metadata_key(), &d),
                id: d.device_id,
                platform: d.platform,
                created_at: d.created_at,
                last_seen_day: d.last_seen_day,
                current: d.current,
                role: d.role,
            })
            .collect())
    }

    /// Registers (or replaces) this device's APNs token for silent background pushes: `token`
    /// in lower-case hex, `topic` the app's bundle id, `routing_hint` a random value the server
    /// echoes in the payload.
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`], [`AppError::InvalidInput`], [`AppError::Rejected`] when the
    /// server does not push to this app, network and server errors.
    pub async fn register_push_token(
        &self,
        token: &str,
        sandbox: bool,
        topic: &str,
        routing_hint: &str,
    ) -> AppResult<()> {
        self.inner.api.session()?.ok_or(AppError::NotSignedIn)?;
        let cancel = tcore_api::CancelToken::new();
        match self.inner.api.set_push_token(token, sandbox, topic, routing_hint, &cancel).await {
            Err(tcore_api::ApiError::InvalidTopic) => {
                Err(AppError::Rejected("this server does not push to this app".into()))
            }
            other => Ok(other?),
        }
    }

    /// Removes this device's push token from the server.
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`], network and server errors.
    pub async fn unregister_push_token(&self) -> AppResult<()> {
        self.inner.api.session()?.ok_or(AppError::NotSignedIn)?;
        Ok(self.inner.api.clear_push_token(&tcore_api::CancelToken::new()).await?)
    }

    /// Renames this device.
    ///
    /// # Errors
    ///
    /// Network and server errors.
    pub async fn rename_this_device(&self, name: &str) -> AppResult<()> {
        let mk = self.inner.master_key()?;
        let session = self.inner.api.session()?.ok_or(AppError::NotSignedIn)?;
        Ok(self
            .inner
            .api
            .set_device_name(
                &mk.metadata_key(),
                session.device_id,
                &sanitize_device_name(name),
                &tcore_api::CancelToken::new(),
            )
            .await?)
    }

    /// Removes another device (a lost phone): it is signed out on the server and its
    /// checkpoint is retired, so it no longer holds back garbage collection.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] for this device (use [`sign_out`](Self::sign_out)), network
    /// and server errors.
    pub async fn remove_device(&self, device: DeviceId) -> AppResult<()> {
        self.ensure_writable()?;
        let session = self.inner.api.session()?.ok_or(AppError::NotSignedIn)?;
        if session.device_id == device {
            return Err(AppError::InvalidInput("use sign_out for this device".into()));
        }
        self.inner.api.remove_device(device, &tcore_api::CancelToken::new()).await?;
        if let Ok(r) = self.inner.running() {
            r.driver.retire_device(device, &r.cancel).await?;
        }
        Ok(())
    }

    /// Signs every other device of the account out (they are removed on the server, their
    /// checkpoints retired once this device has read them). Returns how many were removed.
    ///
    /// # Errors
    ///
    /// Network and server errors.
    pub async fn sign_out_other_devices(&self) -> AppResult<u64> {
        self.ensure_writable()?;
        let removed = self.inner.api.logout_others(&tcore_api::CancelToken::new()).await?;
        if removed > 0 && self.inner.running().is_ok() {
            let p = self.clone();
            tokio::spawn(async move {
                let _ = p.retire_missing_devices(Duration::from_secs(120)).await;
            });
        }
        Ok(removed)
    }

    /// Signs every device out, this one included (as [`sign_out`](Self::sign_out) here).
    ///
    /// # Errors
    ///
    /// As [`sign_out_other_devices`](Self::sign_out_other_devices) and
    /// [`sign_out`](Self::sign_out).
    pub async fn sign_out_everywhere(&self, discard_unsynced: bool) -> AppResult<u64> {
        self.ensure_writable()?;
        if !discard_unsynced && let Ok(r) = self.inner.running() {
            let pending = r.read(|c| c.outbox().map_or(0, |o| o.len()));
            if pending > 0 {
                return Err(AppError::UnsyncedChanges { count: pending as u64 });
            }
        }
        let removed = self.inner.api.logout_others(&tcore_api::CancelToken::new()).await?;
        if removed > 0 && self.inner.running().is_ok() {
            // Retire the others' checkpoints now (bounded): this device stops after this call.
            let _ = self.retire_missing_devices(Duration::from_secs(20)).await;
        }
        self.sign_out(discard_unsynced).await?;
        Ok(removed + 1)
    }

    /// Deletes the account on the server after re-authenticating with `password`, then forgets
    /// everything local like [`sign_out`](Self::sign_out). The encrypted drive stays on the
    /// storage (Storage Box) and only the master key opens it; the folders of share links and the
    /// server's keys in the storage account's `authorized_keys` are removed (best effort).
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidCredentials`], network and server errors (nothing local is removed
    /// then).
    pub async fn delete_account(&self, password: String) -> AppResult<()> {
        self.delete_account_in(password, "").await
    }

    /// Tests: [`Self::delete_account`] against a test sshd whose `authorized_keys` is below
    /// `home`.
    ///
    /// # Errors
    ///
    /// As [`Self::delete_account`].
    #[cfg(feature = "test-util")]
    pub async fn delete_account_for_tests(&self, password: String, home: &str) -> AppResult<()> {
        self.delete_account_in(password, home).await
    }

    async fn delete_account_in(&self, password: String, home: &str) -> AppResult<()> {
        self.ensure_writable()?;
        let _guard = self.inner.lifecycle.lock().await;
        let password = Password::new(password)?;
        // Known only while the account exists; removed from the box once it is gone.
        let server_keys = self.server_keys().await;
        self.inner.api.delete_account(&password, &tcore_api::CancelToken::new()).await?;
        // The server made every link a tombstone; their folders on the storage go too.
        self.delete_share_folders().await;
        self.remove_server_keys(&server_keys, home).await;
        self.stop_locked(true).await;
        let _ = self.inner.api.forget_session();
        self.inner.delete_secrets()?;
        self.inner.layout.wipe();
        self.inner.layout.create()?;
        self.inner.problems.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.inner.publish_status();
        Ok(())
    }

    /// Writes the server's export of the account (one JSON document: account, devices,
    /// sessions, snapshots, the encrypted op log …; no verifiers) to `dest`, through
    /// `<dest>.part`. Returns its size. The server allows a few exports per hour.
    ///
    /// # Errors
    ///
    /// [`AppError::RateLimited`], [`AppError::LocalFile`], network and server errors.
    pub async fn export_account(&self, dest: &Path) -> AppResult<u64> {
        self.ensure_writable()?;
        let mut part = dest.as_os_str().to_owned();
        part.push(".part");
        let part = PathBuf::from(part);
        let mut file =
            tokio::fs::File::create(&part).await.map_err(|e| AppError::LocalFile(e.to_string()))?;
        let r = self
            .inner
            .api
            .export_account(&mut file, EXPORT_MAX_BYTES, &tcore_api::CancelToken::new())
            .await;
        let r = match r {
            Ok(n) => {
                use tokio::io::AsyncWriteExt as _;
                file.sync_all().await.map_err(|e| AppError::LocalFile(e.to_string()))?;
                file.shutdown().await.map_err(|e| AppError::LocalFile(e.to_string()))?;
                drop(file);
                tokio::fs::rename(&part, dest)
                    .await
                    .map_err(|e| AppError::LocalFile(e.to_string()))?;
                Ok(n)
            }
            Err(e) => Err(AppError::from(e)),
        };
        if r.is_err() {
            let _ = tokio::fs::remove_file(&part).await;
        }
        r
    }

    /// Creates a new recovery phrase after re-authenticating with `password`; the old phrase
    /// stops working. Returns the 24 words: show them once, never store them.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidCredentials`], network and server errors.
    pub async fn replace_recovery_phrase(&self, password: String) -> AppResult<Zeroizing<String>> {
        self.ensure_writable()?;
        let password = Password::new(password)?;
        let (phrase, _) = self
            .inner
            .api
            .replace_recovery_phrase(&password, &tcore_api::CancelToken::new())
            .await?;
        Ok(phrase.to_words())
    }

    // ------------------------------------------------------------------------------------
    // Photo upload gateway (management; the upload itself is the app's background session)

    /// The account's photo-gateway settings, if set up.
    ///
    /// # Errors
    ///
    /// Network and server errors.
    pub async fn photo_gateway(&self) -> AppResult<Option<tcore_api::GatewaySettings>> {
        Ok(self.inner.api.gateway(&tcore_api::CancelToken::new()).await?)
    }

    /// Sets the photo gateway up in one go: re-authenticates with `password`, tells the server
    /// where to deliver (`inbox`: an account on the box, preferably an inbox sub-account), adds
    /// the key the server returns to that account's `authorized_keys`, and asks the server to
    /// verify. Signing in to the inbox account for the key uses `box_password` when given (used
    /// once, dropped), else this drive's own storage key — which works only when the inbox is
    /// the drive's storage account. The host key is checked against `inbox.host_key`.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidCredentials`], [`AppError::Rejected`] (host not allowed, gateway off),
    /// storage errors while installing the key, network and server errors.
    pub async fn enable_photo_gateway(
        &self,
        password: String,
        inbox: &PhotoInbox,
        box_password: Option<String>,
    ) -> AppResult<tcore_api::GatewayVerification> {
        self.ensure_writable()?;
        self.enable_photo_gateway_in(password, inbox, box_password, "").await
    }

    /// [`Self::enable_photo_gateway`]; `home` is the directory on the inbox account that holds
    /// `.ssh/` (`""`: the login directory, as on a Storage Box; tests give their sshd's).
    async fn enable_photo_gateway_in(
        &self,
        password: String,
        inbox: &PhotoInbox,
        box_password: Option<String>,
        home: &str,
    ) -> AppResult<tcore_api::GatewayVerification> {
        let password = Password::new(password)?;
        let auth = if let Some(p) = box_password {
            KeyInstallAuth::Password(Zeroizing::new(p))
        } else {
            let record = self.inner.connection()?.ok_or(AppError::StorageNotConnected)?;
            let same = record.location.host == inbox.location.host
                && record.location.port == inbox.location.port
                && record.location.user == inbox.location.user;
            if !same {
                return Err(AppError::InvalidInput(
                    "the inbox is another account: give its password".into(),
                ));
            }
            KeyInstallAuth::Key(record.key()?)
        };
        let target = tcore_api::GatewayTarget {
            host: inbox.location.host.clone(),
            port: inbox.location.port,
            username: inbox.location.user.clone(),
            inbox_path: inbox.inbox_path.clone(),
            host_key_fingerprint: inbox.host_key.clone(),
        };
        let cancel = tcore_api::CancelToken::new();
        // A new key replaces the old one on the server; its line must not stay on the box.
        let old = self.inner.api.gateway(&cancel).await?;
        let key = self.inner.api.enable_gateway(&password, &target, &cancel).await?;
        self.remember_server_key(old.map(Into::into), &key.ssh_public_key);
        crate::storage::install_line(
            &inbox.location,
            &inbox.host_key,
            auth,
            &key.ssh_public_key,
            home,
        )
        .await?;
        // The old line goes last, and never fails the set-up: it is remembered until it is gone.
        let _ = self.retire_server_keys(None, home).await;
        Ok(self.inner.api.verify_gateway(&cancel).await?)
    }

    /// Where the photo gateway delivers for the storage this drive is connected to: the same
    /// account (host, port, user, pinned host key) and the directory `<root>/inbox`, `root`
    /// being the drive's own folder — `tdrive/<account id>/v1` for accounts connected since
    /// 0.1.1, `tdrive/v1` for older connections, whatever else the person chose (`inbox` when
    /// the root is the account's top directory).
    ///
    /// The inbox is always below the drive's root: adoption reads the uploads through the
    /// drive's own storage connection, which sees nothing outside that folder (an inbox
    /// anywhere else is answered with `inbox_not_on_drive_storage`). Apps never compose the
    /// path themselves. A dedicated inbox sub-account is not supported
    /// yet: the gateway's key is installed on the drive's storage account.
    ///
    /// # Errors
    ///
    /// [`AppError::StorageNotConnected`].
    pub fn photo_inbox_for_storage(&self) -> AppResult<PhotoInbox> {
        let record = self.inner.connection()?.ok_or(AppError::StorageNotConnected)?;
        Ok(PhotoInbox {
            inbox_path: inbox_path_for_root(&record.location.root),
            location: record.location,
            host_key: record.host_key,
        })
    }

    /// Turns the photo gateway on for the connected storage in one call, whatever its root:
    /// [`Self::enable_photo_gateway`] with [`Self::photo_inbox_for_storage`] and this drive's
    /// own storage key (no box password). The inbox is always `<root>/inbox`, below the drive's
    /// root, so that every device of the account can adopt what the gateway delivers; a
    /// dedicated inbox sub-account (E44) is not supported yet.
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`], [`AppError::StorageNotConnected`], and as
    /// [`Self::enable_photo_gateway`].
    pub async fn enable_photo_gateway_on_storage(
        &self,
        password: String,
    ) -> AppResult<tcore_api::GatewayVerification> {
        self.ensure_writable()?;
        self.enable_photo_gateway_on_storage_in(password, "").await
    }

    async fn enable_photo_gateway_on_storage_in(
        &self,
        password: String,
        home: &str,
    ) -> AppResult<tcore_api::GatewayVerification> {
        if self.inner.api.session()?.is_none() {
            return Err(AppError::NotSignedIn);
        }
        let inbox = self.photo_inbox_for_storage()?;
        self.enable_photo_gateway_in(password, &inbox, None, home).await
    }

    /// Tests: [`Self::enable_photo_gateway_on_storage`] against a test sshd, whose
    /// `authorized_keys` is below `home` instead of the login directory (which on a developer's
    /// machine is their real home). Everything else is the real path.
    ///
    /// # Errors
    ///
    /// As [`Self::enable_photo_gateway_on_storage`].
    #[cfg(feature = "test-util")]
    pub async fn enable_photo_gateway_on_storage_for_tests(
        &self,
        password: String,
        home: &str,
    ) -> AppResult<tcore_api::GatewayVerification> {
        self.ensure_writable()?;
        self.enable_photo_gateway_on_storage_in(password, home).await
    }

    /// Asks the server to check its access to the inbox again.
    ///
    /// # Errors
    ///
    /// Network and server errors ([`AppError::RateLimited`] above 10 per hour).
    pub async fn verify_photo_gateway(&self) -> AppResult<tcore_api::GatewayVerification> {
        self.ensure_writable()?;
        Ok(self.inner.api.verify_gateway(&tcore_api::CancelToken::new()).await?)
    }

    /// Turns the photo gateway off: the server destroys its key and drops undelivered uploads,
    /// then the key line is removed from this drive's storage account.
    ///
    /// # Errors
    ///
    /// Network and server errors. [`AppError::StorageUnreachable`] and other storage errors: the
    /// gateway is off, but the line is still on the storage; it is removed later by itself, or by
    /// calling this again.
    pub async fn disable_photo_gateway(&self) -> AppResult<()> {
        self.disable_photo_gateway_in("").await
    }

    /// Tests: [`Self::disable_photo_gateway`] against a test sshd whose `authorized_keys` is
    /// below `home`.
    ///
    /// # Errors
    ///
    /// As [`Self::disable_photo_gateway`].
    #[cfg(feature = "test-util")]
    pub async fn disable_photo_gateway_for_tests(&self, home: &str) -> AppResult<()> {
        self.disable_photo_gateway_in(home).await
    }

    async fn disable_photo_gateway_in(&self, home: &str) -> AppResult<()> {
        self.ensure_writable()?;
        let cancel = tcore_api::CancelToken::new();
        let old = self.inner.api.gateway(&cancel).await?;
        self.inner.api.disable_gateway(&cancel).await?;
        self.retire_server_keys(old.map(Into::into), home).await
    }

    /// Mints an upload token for the photo-upload extension (keep it in the App Group
    /// keychain; send it as `Authorization: Bearer …` to the returned upload URL).
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`] (gateway not set up or not verified), network and server errors.
    pub async fn create_upload_token(
        &self,
        request: &tcore_api::UploadTokenRequest,
    ) -> AppResult<tcore_api::UploadToken> {
        self.ensure_writable()?;
        Ok(self.inner.api.create_upload_token(request, &tcore_api::CancelToken::new()).await?)
    }

    /// The gateway's uploads (optionally only those in `state`).
    ///
    /// # Errors
    ///
    /// Network and server errors.
    pub async fn gateway_uploads(
        &self,
        state: Option<tcore_api::UploadState>,
    ) -> AppResult<Vec<tcore_api::GatewayUpload>> {
        Ok(self.inner.api.gateway_uploads(state, &tcore_api::CancelToken::new()).await?)
    }

    /// Tells the server to forget an upload (after adopting it, or to give up on it).
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], network and server errors.
    pub async fn forget_gateway_upload(&self, id: tcore_api::UploadId) -> AppResult<()> {
        self.ensure_writable()?;
        Ok(self.inner.api.forget_gateway_upload(id, &tcore_api::CancelToken::new()).await?)
    }

    /// Retires the checkpoints of devices the server no longer lists (after recovery, which
    /// removes every other device, and after a sign-in that replaced this install's earlier
    /// device). Runs once this device has read the checkpoints in this
    /// session, so a device that signed in meanwhile is in the list.
    async fn retire_missing_devices(&self, wait: Duration) -> AppResult<usize> {
        let r = self.inner.running()?;
        let deadline = tokio::time::Instant::now() + wait;
        while !r.driver.with_engine(|e| e.session_ready()).await {
            if tokio::time::Instant::now() > deadline {
                return Ok(0);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let listed: BTreeSet<DeviceId> = self
            .inner
            .api
            .devices(&tcore_api::CancelToken::new())
            .await?
            .into_iter()
            .map(|d| d.device_id)
            .collect();
        let seen = r.read(|c| c.cp_devices().unwrap_or_default());
        let mut n = 0;
        for d in seen {
            let retired = r.read(|c| c.cp_seen(d).ok().flatten().is_some_and(|s| s.retired));
            if d != r.device && !listed.contains(&d) && !retired {
                r.driver.retire_device(d, &r.cancel).await?;
                n += 1;
            }
        }
        Ok(n)
    }

    // ------------------------------------------------------------------------------------
    // Storage

    /// Connection step 1: finds the host and returns its host-key fingerprint for the user to
    /// confirm (trust on first use). Nothing is sent but the SSH handshake.
    ///
    /// # Errors
    ///
    /// [`AppError::StorageUnreachable`], SSH errors.
    pub async fn probe_storage(&self, location: &StorageLocation) -> AppResult<HostKeyInfo> {
        storage::probe(location).await
    }

    /// Connection step 2: with the fingerprint the user confirmed, installs this account's
    /// key using the box password (used once, then dropped; omit it if the key is already
    /// installed), runs the connection test, checks what the folder already holds, and on
    /// success saves the connection (keychain, and sealed on the server for the other devices)
    /// and starts the drive.
    ///
    /// An empty `location.root` means the folder of the connection this replaces when it is the
    /// same storage account (a new access key, a 0.1.0 connection keeping `tdrive/v1`), else
    /// this account's own folder, [`account_root`](crate::account_root)
    /// (`tdrive/<account id>/v1`). A folder that holds data this account cannot prove its own
    /// (see [`StorageContents`](crate::StorageContents)) is refused with
    /// [`AppError::StorageInUse`] and a fresh folder to use instead; nothing is saved and nothing
    /// on the storage is changed (the account key stays installed, so the next attempt needs no
    /// password).
    ///
    /// # Errors
    ///
    /// The first failing step's error ([`AppError::StorageAuthFailed`] for a wrong password,
    /// [`AppError::HostKeyChanged`] if the key differs from the confirmed one, …),
    /// [`AppError::StorageInUse`].
    pub async fn connect_storage(
        &self,
        location: StorageLocation,
        trusted_host_key: &str,
        password: Option<String>,
    ) -> AppResult<ConnectionReport> {
        self.ensure_writable()?;
        let options = ConnectOptions { key_home: "", pending_key_first: false };
        self.connect_storage_with(location, trusted_host_key, password.map(Zeroizing::new), options)
            .await
    }

    /// [`connect_storage`](Self::connect_storage) with the installation options managed storage
    /// needs (`profile/managed.rs`).
    pub(crate) async fn connect_storage_with(
        &self,
        mut location: StorageLocation,
        trusted_host_key: &str,
        password: Option<Zeroizing<String>>,
        options: ConnectOptions<'_>,
    ) -> AppResult<ConnectionReport> {
        let _guard = self.inner.lifecycle.lock().await;
        let session = self.inner.api.session()?.ok_or(AppError::NotSignedIn)?;
        let mk = self.inner.master_key()?;
        if location.host.is_empty() || location.user.is_empty() {
            return Err(AppError::InvalidInput("host and user are required".into()));
        }
        if location.root.trim().is_empty() {
            let existing = self.inner.connection()?;
            location.root = storage::default_root(
                existing.as_ref().map(|r| &r.location),
                &location,
                session.account_id,
            );
        }
        // Reuse a key generated for an earlier attempt (it may already be installed).
        let key = if let Some(pem) = get_secret(self.inner.secrets.as_ref(), PENDING_KEY)? {
            tcore_store::sftp::SftpKey::from_openssh(&String::from_utf8_lossy(&pem), None)?
        } else {
            let k = storage::generate_key()?;
            self.inner.secrets.set(PENDING_KEY, k.to_openssh()?.as_bytes())?;
            k
        };
        let record = ConnectionRecord {
            location,
            host_key: trusted_host_key.to_owned(),
            private_key: key.to_openssh()?,
        };
        // A retry (managed storage): the key of an earlier attempt may be installed already;
        // then the password is not needed (and the key is not added twice).
        let mut tested = None;
        if options.pending_key_first && password.is_some() {
            let report = storage::test_connection(&record).await;
            let auth_failed = report.steps.iter().any(|s| {
                matches!(
                    s.outcome,
                    crate::storage::StepOutcome::Failed(AppError::StorageAuthFailed)
                )
            });
            if !auth_failed {
                tested = Some(report);
            }
        }
        let mut report = if let Some(report) = tested {
            report
        } else {
            let installed = match password {
                Some(pw) => Some(
                    storage::install_with_password(
                        &record.location,
                        trusted_host_key,
                        pw,
                        &key,
                        options.key_home,
                    )
                    .await?,
                ),
                None => None,
            };
            let mut report = storage::test_connection(&record).await;
            report.key_installed = installed;
            report
        };
        self.refine_report(&mut report);
        let report = report.into_result()?;
        // Two accounts must never share one folder: the sync engine of each would halt on the
        // other's checkpoints, and garbage collection must only ever see its own blobs.
        if storage::inspect_record(&record, None, &mk, session.account_id).await?
            == storage::StorageContents::Foreign
        {
            let suggested_root = storage::fresh_root(&record, &mk, session.account_id).await?;
            return Err(AppError::StorageInUse { suggested_root });
        }
        // Save: keychain first, then the server (other devices), then start.
        self.inner.secrets.set(STORAGE, &record.encode())?;
        let encoded = record.encode();
        self.inner
            .api
            .update_storage_connection(
                &mk.metadata_key(),
                |_| Some(encoded.clone()),
                &tcore_api::CancelToken::new(),
            )
            .await?;
        self.inner.secrets.delete(PENDING_KEY)?;
        let _ = session;
        self.start_locked()?;
        Ok(report)
    }

    /// Tests: what a storage folder holds as this account sees it ([`StorageContents`](crate::StorageContents)),
    /// with the pending key (else the connection's), read-only (listings and small reads).
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`], [`AppError::StorageNotConnected`] without a key, storage errors.
    #[cfg(feature = "test-util")]
    pub async fn inspect_storage_for_tests(
        &self,
        location: StorageLocation,
        trusted_host_key: &str,
    ) -> AppResult<storage::StorageContents> {
        let session = self.inner.api.session()?.ok_or(AppError::NotSignedIn)?;
        let mk = self.inner.master_key()?;
        let private_key = match get_secret(self.inner.secrets.as_ref(), PENDING_KEY)? {
            Some(pem) => Zeroizing::new(String::from_utf8_lossy(&pem).into_owned()),
            None => self.inner.connection()?.ok_or(AppError::StorageNotConnected)?.private_key,
        };
        let record =
            ConnectionRecord { location, host_key: trusted_host_key.to_owned(), private_key };
        storage::inspect_record(&record, None, &mk, session.account_id).await
    }

    /// Runs the connection test against the saved connection (host found, SSH, sign in, write a
    /// test file).
    ///
    /// # Errors
    ///
    /// [`AppError::StorageNotConnected`].
    pub async fn test_connection(&self) -> AppResult<ConnectionReport> {
        self.ensure_writable()?;
        let record = self.inner.connection()?.ok_or(AppError::StorageNotConnected)?;
        let mut report = storage::test_connection(&record).await;
        self.refine_report(&mut report);
        for p in [Problem::StorageAuthFailed, Problem::StorageHostKeyChanged] {
            self.inner.clear_problem(&p);
        }
        for s in &report.steps {
            match &s.outcome {
                crate::storage::StepOutcome::Failed(AppError::StorageAuthFailed) => {
                    self.inner.add_problem(Problem::StorageAuthFailed);
                }
                crate::storage::StepOutcome::Failed(AppError::HostKeyChanged { .. }) => {
                    self.inner.add_problem(Problem::StorageHostKeyChanged);
                }
                _ => {}
            }
        }
        Ok(report)
    }

    /// Capacity of the storage (on a sub-account: the whole box). With managed storage:
    /// the account's quota, `used` as the server last measured it (else this
    /// account's own tree), `free` what is left of the quota; if the server cannot say, the
    /// storage's own numbers as before.
    ///
    /// # Errors
    ///
    /// Storage errors.
    pub async fn storage_space(&self) -> AppResult<StorageSpace> {
        let r = self.inner.running()?;
        if let Some(space) = self.managed_space().await {
            return Ok(space);
        }
        let s = r.store.space(Lane::Interactive).await?;
        Ok(StorageSpace { total: s.total, free: s.free, used: s.total.saturating_sub(s.free) })
    }

    /// "Check again" after syncing stopped. A halt caused by a checkpoint read — an unreadable
    /// checkpoint (for example another account's, see
    /// [`VerificationFailure::ForeignData`](crate::VerificationFailure::ForeignData)) or a
    /// known device's checkpoint that is missing or older — is lifted so that every checkpoint
    /// is read and verified again; if the cause is still there, syncing stops again at once.
    /// Every other halt stays (see `tcore_sync::Engine::retry_checkpoint_halt`). A sync engine
    /// that stopped on a local error (`engine_stopped`: this device's database, not the
    /// server's history) is started again. Then synchronises. Returns whether a halt was
    /// lifted or the engine restarted.
    ///
    /// # Errors
    ///
    /// [`AppError::StorageNotConnected`], database failures.
    pub async fn retry_sync(&self) -> AppResult<bool> {
        let restarted = self.restart_stopped_engine().await?;
        let r = self.inner.running()?;
        let lifted = r.driver.with_engine(tcore_sync::Engine::retry_checkpoint_halt).await?;
        *self.inner.foreign_halt.lock().unwrap_or_else(PoisonError::into_inner) = (None, false);
        r.driver.nudge();
        self.inner.publish_status();
        Ok(lifted || restarted)
    }

    /// Starts the sync engine again if its loop ended on a local error (`engine_stopped`).
    /// Opening the engine re-verifies a checkpoint halt and keeps every queued change.
    async fn restart_stopped_engine(&self) -> AppResult<bool> {
        let stopped = |p: &Problem| matches!(p, Problem::VerificationFailed { code, .. } if code == ENGINE_STOPPED);
        let is_stopped =
            self.inner.problems.lock().unwrap_or_else(PoisonError::into_inner).iter().any(stopped);
        if !is_stopped {
            return Ok(false);
        }
        let _guard = self.inner.lifecycle.lock().await;
        self.stop_locked(false).await;
        self.inner.problems.lock().unwrap_or_else(PoisonError::into_inner).retain(|p| !stopped(p));
        self.start_locked()?;
        self.inner.publish_status();
        Ok(true)
    }

    /// Looks at the storage once per halt that an unreadable checkpoint or snapshot caused, to
    /// tell "another account's data is in this folder" from tampering (presentation only).
    async fn classify_halt(&self) {
        let halt = self
            .inner
            .last_engine
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|e| e.halt.clone());
        let key = halt.as_ref().and_then(foreign_halt_key);
        {
            let mut f = self.inner.foreign_halt.lock().unwrap_or_else(PoisonError::into_inner);
            if f.0 == key {
                return;
            }
            if key.is_none() {
                *f = (None, false);
                return;
            }
        }
        let (Ok(r), Ok(Some(session)), Ok(mk)) =
            (self.inner.running(), self.inner.api.session(), self.inner.master_key())
        else {
            return;
        };
        // A failed look is retried on the next tick.
        if let Ok(contents) = storage::inspect(r.store.as_ref(), &mk, session.account_id).await {
            *self.inner.foreign_halt.lock().unwrap_or_else(PoisonError::into_inner) =
                (key, contents == storage::StorageContents::Foreign);
            self.inner.publish_status();
        }
    }

    // ------------------------------------------------------------------------------------
    // Start / stop

    /// Whether this viewer profile stopped every storage access because no authenticated
    /// request to the server succeeded for 24 hours (the app says "Can't
    /// reach the server"; the sync state is then `Offline`). It resumes by itself once a request
    /// succeeds. Always `false` for a full profile and when signed out.
    #[must_use]
    pub fn server_contact_lost(&self) -> bool {
        self.inner.api.session().ok().flatten().is_some() && self.inner.contact.lost()
    }

    /// [`AppError::ReadOnlyProfile`] on a viewer profile: the first line of every changing call.
    pub(crate) fn ensure_writable(&self) -> AppResult<()> {
        self.inner.ensure_writable()
    }

    /// The role is fixed per profile directory: recorded in a new database, compared with an
    /// existing one (a database from before roles existed is a full profile's). A mismatch
    /// changes nothing.
    fn check_role(db: &mut Db, role: ProfileRole) -> AppResult<()> {
        let want: &[u8] = match role {
            ProfileRole::Full => b"full",
            ProfileRole::Viewer => b"viewer",
        };
        let stored = tcore_meta::db::kv_get(db.conn(), K_ROLE)?;
        let legacy_full = stored.is_none() && db.conn().identity()?.is_some();
        match stored {
            Some(v) if v == want => Ok(()),
            None if !legacy_full || role == ProfileRole::Full => {
                let tx = db.transaction()?;
                tx.kv_set(K_ROLE, want)?;
                tx.commit()?;
                Ok(())
            }
            _ => Err(AppError::Rejected("profile role mismatch".into())),
        }
    }

    /// A viewer whose session ended on the server (`401`, WebSocket close `4401`/`4403`: signed
    /// out, removed by another device) wipes its profile and secrets. It
    /// has no unsynchronised changes to keep. [`Problem::SignedOutRemotely`] stays in the status.
    async fn wipe_signed_out_viewer(&self) {
        let _guard = self.inner.lifecycle.lock().await;
        self.stop_locked(false).await;
        let _ = self.inner.api.forget_session();
        let _ = self.inner.delete_secrets();
        self.inner.layout.wipe();
        let _ = self.inner.layout.create();
        self.inner.add_problem(Problem::SignedOutRemotely);
        self.inner.publish_status();
    }

    /// Tests: the API client's floors (`op_head`, `compacted_through`, key bundle version,
    /// storage connection version).
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    #[must_use]
    pub fn floors_for_tests(&self) -> (u64, u64, u64, u64) {
        let f = self.inner.api.floors();
        (f.op_head, f.compacted_through, f.key_bundle_version, f.storage_connection_version)
    }

    /// Tests: as if the last successful authenticated server request was `age` ago (a viewer's
    /// 24-hour storage lock).
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn set_server_contact_age_for_tests(&self, age: Duration) {
        self.inner.contact.set_age(age);
        self.inner.publish_status();
    }

    #[allow(clippy::too_many_lines, reason = "wiring every part reads best in one place")]
    fn start_locked(&self) -> AppResult<()> {
        if self.inner.running.read().unwrap_or_else(PoisonError::into_inner).is_some() {
            return Ok(());
        }
        self.inner.closed.store(false, Ordering::SeqCst);
        let session = self.inner.api.session()?.ok_or(AppError::NotSignedIn)?;
        let record = self.inner.connection()?.ok_or(AppError::StorageNotConnected)?;
        let mk = self.inner.master_key()?;
        let cfg = &self.inner.config;
        let db_path = self.inner.layout.database();
        let mut db = Db::open(&db_path)?;
        Self::check_role(&mut db, cfg.role)?;
        if let Some((a, d)) = db.conn().identity()?
            && (a != session.account_id || d != session.device_id)
        {
            // The database belongs to an earlier sign-in of this profile (each sign-in is a new
            // device). Its unsynchronised changes cannot be sent under the new device id.
            drop(db);
            self.inner.layout.wipe();
            self.inner.layout.create()?;
            db = Db::open(&db_path)?;
            Self::check_role(&mut db, cfg.role)?;
        }
        if let Some(kib) = cfg.sqlite_cache_kib {
            tcore_meta::db::set_cache_kib(db.conn(), kib)?;
        }
        // The change journal keeps its newest rows (on open and every 24 h).
        tcore_meta::db::changes::prune(db.conn(), tcore_meta::db::CHANGE_JOURNAL_KEEP)?;
        let keys = EngineKeys::from_master(session.account_id, session.device_id, &mk);
        let collection = keys.collection().clone();
        let (sftp, store) = storage::open_store(&record, cfg.connections, cfg.interactive_timeout)?;
        let store: Arc<dyn BlobStore> = Arc::new(crate::counting::CountingStore {
            inner: store,
            sent: Arc::clone(&self.inner.sent),
        });
        // A viewer reads only, and nothing while the server has been out of reach for a day.
        let store: Arc<dyn BlobStore> = if self.inner.viewer() {
            Arc::new(ViewerStore { inner: store, contact: Arc::clone(&self.inner.contact) })
        } else {
            store
        };
        let queue = Arc::new(SqliteQueueStore::open(&db_path)?);
        if let Some(kib) = cfg.sqlite_cache_kib {
            queue.set_cache_kib(kib)?;
        }
        let resolver = Arc::new(DriveResolver {
            collection: collection.clone(),
            db_path: db_path.clone(),
            exports_dir: self.inner.layout.exports(),
            staging_dir: self.inner.layout.uploads(),
            store: Arc::clone(&store),
        });
        let manager = TransferManager::new(
            Arc::clone(&store),
            queue,
            resolver,
            ManagerConfig::for_store(&store.capabilities()),
        )?;
        manager.set_listener(Some(Arc::new(Listener(Arc::clone(&self.inner.board)))));
        let uploader_reader = Db::open(&db_path)?;
        if let Some(kib) = cfg.sqlite_cache_kib {
            tcore_meta::db::set_cache_kib(uploader_reader.conn(), kib)?;
        }
        // Uploads of a paused kind stay where they are after a relaunch.
        self.inner.upload_hold.hold_restored(&manager, &uploader_reader);
        manager.start();
        let transport = ApiOpLog::new(
            self.inner.api.clone(),
            session.device_id,
            Arc::clone(&self.inner.contact),
            self.inner.viewer(),
        );
        let engine = Engine::open(db, keys, cfg.effective_engine(), OsRandom)?;
        let applied = engine.db().conn().applied_seq()?;
        let exec = Executor::new(
            Arc::clone(&transport) as Arc<dyn tcore_sync::OpLogTransport>,
            Arc::clone(&store),
            collection.clone(),
        )
        .with_uploader(Arc::new(ManagedUploader {
            manager: manager.clone(),
            hold: Arc::clone(&self.inner.upload_hold),
            reader: Mutex::new(uploader_reader),
        }));
        let observer: Arc<dyn SyncObserver> = Arc::new(Observer(Arc::downgrade(&self.inner)));
        let driver = SyncDriver::new(engine, exec, Some(observer), cfg.tick);
        if cfg.websocket {
            transport.start_feed(applied);
        }
        let reader = Db::open(&db_path)?;
        if let Some(kib) = cfg.sqlite_cache_kib {
            tcore_meta::db::set_cache_kib(reader.conn(), kib)?;
        }
        let running = Arc::new(Running {
            device: session.device_id,
            driver: Arc::clone(&driver),
            transport: Arc::clone(&transport),
            sftp,
            store,
            manager,
            reader: Mutex::new(reader),
            collection,
            cancel: CancelToken::new(),
            tasks: Mutex::new(Vec::new()),
        });
        if !self.inner.online.load(Ordering::SeqCst) {
            driver.set_online(false);
        }
        let mut tasks = Vec::new();
        // The engine loop.
        {
            let (d, t, c, weak) = (
                Arc::clone(&driver),
                Arc::clone(&transport),
                running.cancel.clone(),
                Arc::downgrade(&self.inner),
            );
            tasks.push(tokio::spawn(async move {
                if let Err(e) = d.run(&*t, &c).await
                    && let Some(inner) = weak.upgrade()
                {
                    inner.add_problem(Problem::VerificationFailed {
                        kind: crate::status::VerificationFailure::ProtocolViolation,
                        code: ENGINE_STOPPED.into(),
                        message: e.to_string(),
                    });
                }
            }));
        }
        // Photo adoption: after every stored-upload signal and every 5 minutes (the fallback
        // when a signal was missed), one pass over the stored uploads and own records.
        // Not on a viewer: adoption changes the library and deletes from the inbox.
        let (adopt_tx, mut adopt_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        if !self.inner.viewer() {
            let weak = Arc::downgrade(&self.inner);
            let cancel = running.cancel.clone();
            tasks.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(300));
                loop {
                    tokio::select! {
                        () = cancel.cancelled() => return,
                        m = adopt_rx.recv() => { if m.is_none() { return; } }
                        _ = tick.tick() => {}
                    }
                    while adopt_rx.try_recv().is_ok() {}
                    let Some(inner) = weak.upgrade() else { return };
                    let p = Profile { inner };
                    let _ = p.adopt_pending().await;
                }
            }));
        }
        // Shared albums (owner's upkeep): when the library changes (a photo deleted
        // or taken out of a shared library album, here or on another device), when the server
        // reports a shared-album change or join request, and every 10 minutes. At most every
        // 30 s; profiles without shared albums ask the server only every 10 minutes.
        let (spaces_tx, mut spaces_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        if !self.inner.viewer() {
            let weak = Arc::downgrade(&self.inner);
            let cancel = running.cancel.clone();
            tasks.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(15));
                let mut last_anchor: Option<u64> = None;
                let mut last_run: Option<tokio::time::Instant> = None;
                let mut kicked = true;
                loop {
                    tokio::select! {
                        () = cancel.cancelled() => return,
                        m = spaces_rx.recv() => { if m.is_none() { return; } kicked = true; }
                        _ = tick.tick() => {}
                    }
                    while spaces_rx.try_recv().is_ok() {}
                    let Some(inner) = weak.upgrade() else { return };
                    let p = Profile { inner };
                    let anchor = p
                        .inner
                        .running()
                        .ok()
                        .and_then(|r| r.read(tcore_meta::db::changes::current_anchor).ok());
                    let changed = anchor.is_some() && anchor != last_anchor;
                    let since = last_run.map_or(Duration::MAX, |t| t.elapsed());
                    let known =
                        p.space_store().and_then(|s| s.known()).is_ok_and(|k| !k.is_empty());
                    let due = if known {
                        (kicked || changed) && since >= Duration::from_secs(30)
                            || since >= Duration::from_secs(600)
                    } else {
                        since >= Duration::from_secs(600)
                            || (kicked && since >= Duration::from_secs(30))
                    };
                    if !due {
                        continue;
                    }
                    last_anchor = anchor;
                    last_run = Some(tokio::time::Instant::now());
                    kicked = false;
                    let _ = p.shared_albums_upkeep().await;
                }
            }));
        }
        if !self.inner.viewer() {
            let (weak, cancel) = (Arc::downgrade(&self.inner), running.cancel.clone());
            tasks.push(tokio::spawn(Self::watch_full_storage(weak, cancel)));
        }
        // Account events, WebSocket state, floors, staging clean-up.
        {
            let weak = Arc::downgrade(&self.inner);
            let mut notices = transport.notices();
            let mut connected = transport.connected();
            let cancel = running.cancel.clone();
            let staging = self.inner.layout.uploads();
            let db_for_clean = db_path.clone();
            let claims = self.inner.staging_claims.clone();
            tasks.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(5));
                let mut clean_every = 0u32;
                let mut was_lost = false;
                let mut pruned_at = tokio::time::Instant::now();
                loop {
                    tokio::select! {
                        () = cancel.cancelled() => return,
                        r = notices.changed() => {
                            if r.is_err() { return; }
                            let n = notices.borrow_and_update().clone();
                            let Some(inner) = weak.upgrade() else { return };
                            match n {
                                Some(Notice::SignedOut) if inner.viewer() => {
                                    // A removed or signed-out viewer
                                    // wipes its profile and secrets (outside this task: the
                                    // wipe stops it).
                                    inner.add_problem(Problem::SignedOutRemotely);
                                    let p = Profile { inner: Arc::clone(&inner) };
                                    tokio::spawn(async move { p.wipe_signed_out_viewer().await });
                                }
                                Some(Notice::SignedOut) => inner.add_problem(Problem::SignedOutRemotely),
                                Some(Notice::Violation(_)) => inner.publish_status(),
                                Some(Notice::GatewayUploadStored(_)) => {
                                    inner.gateway_stored.fetch_add(1, Ordering::SeqCst);
                                    inner.publish_status();
                                    let _ = adopt_tx.send(());
                                }
                                Some(Notice::SharedAlbumsChanged) => {
                                    let _ = spaces_tx.send(());
                                    inner.spaces_rev.send_modify(|v| *v += 1);
                                }
                                _ => {}
                            }
                        }
                        r = connected.changed() => {
                            if r.is_err() { return; }
                            if let Some(inner) = weak.upgrade() { inner.publish_status(); }
                        }
                        _ = tick.tick() => {
                            let Some(inner) = weak.upgrade() else { return };
                            inner.save_floors();
                            // A viewer's storage lock just lifted: retry what waited at once.
                            let lost = inner.contact.lost();
                            if was_lost && !lost && let Ok(r) = inner.running() {
                                r.driver.set_online(inner.online.load(Ordering::SeqCst));
                                r.manager.retry_now();
                            }
                            was_lost = lost;
                            inner.publish_status();
                            Profile { inner: Arc::clone(&inner) }.classify_halt().await;
                            if pruned_at.elapsed() >= CHANGE_JOURNAL_PRUNE_INTERVAL {
                                pruned_at = tokio::time::Instant::now();
                                if let Ok(r) = inner.running() {
                                    let _ = r.read(|c| {
                                        tcore_meta::db::changes::prune(
                                            c,
                                            tcore_meta::db::CHANGE_JOURNAL_KEEP,
                                        )
                                    });
                                }
                            }
                            clean_every += 1;
                            // Share links (profiles that used them only): pending ids a minute
                            // after the start and then hourly; ended links' folders at most daily.
                            if clean_every % 720 == 12 && !inner.viewer() {
                                let p = Profile { inner: Arc::clone(&inner) };
                                tokio::spawn(async move { p.share_maintenance().await });
                            }
                            if clean_every % 12 == 1 {
                                let (s, d, c) = (staging.clone(), db_for_clean.clone(), claims.clone());
                                let _ = tokio::task::spawn_blocking(move || {
                                    crate::staging::clean_staging(&s, &d, &c)
                                })
                                .await;
                            }
                        }
                    }
                }
            }));
        }
        running.tasks.lock().unwrap_or_else(PoisonError::into_inner).extend(tasks);
        *self.inner.running.write().unwrap_or_else(PoisonError::into_inner) =
            Some(Arc::clone(&running));
        self.resume_exports(&running);
        self.inner.bump();
        self.inner.publish_status();
        Ok(())
    }

    /// Stops synchronisation: the engine loop, the feed, the transfer queue (running jobs go
    /// back to the queue and resume next time) and the storage connections. With `checkpoint`,
    /// the engine first gets a short chance to write its checkpoint.
    async fn stop_locked(&self, checkpoint: bool) {
        let running = self.inner.running.write().unwrap_or_else(PoisonError::into_inner).take();
        let Some(r) = running else { return };
        if checkpoint {
            r.driver.with_engine(Engine::force_checkpoint_round).await;
            r.driver.nudge();
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        r.cancel.cancel();
        r.transport.shutdown().await;
        r.manager.shutdown().await;
        let tasks: Vec<JoinHandle<()>> =
            r.tasks.lock().unwrap_or_else(PoisonError::into_inner).drain(..).collect();
        for t in tasks {
            let _ = tokio::time::timeout(Duration::from_secs(5), t).await;
        }
        r.sftp.shutdown().await;
        self.inner.save_floors();
        *self.inner.last_engine.lock().unwrap_or_else(PoisonError::into_inner) = None;
        self.inner.bump();
        self.inner.publish_status();
    }

    /// Graceful shutdown (app termination, profile closed): final checkpoint attempt, queue
    /// state saved, connections closed. The profile can be reopened later.
    pub async fn shutdown(&self) {
        let _guard = self.inner.lifecycle.lock().await;
        self.stop_locked(true).await;
        // Apps loop `shared_folders_changed`; a wait holds the profile, and bindings do not end it
        // with the calling task, so the profile could not be opened again in this process.
        self.inner.closed.store(true, Ordering::SeqCst);
        self.inner.spaces_rev.send_modify(|_| {});
    }

    /// Stops everything at once without a final checkpoint, as if the process had been killed
    /// (tests of crash recovery).
    #[doc(hidden)]
    pub async fn abort_for_tests(&self) {
        let _guard = self.inner.lifecycle.lock().await;
        self.stop_locked(false).await;
    }

    // ------------------------------------------------------------------------------------
    // Connectivity

    /// The app's network monitor says the network is (un)usable. Going online retries waiting
    /// work at once and reconnects.
    pub async fn set_online(&self, online: bool) {
        let was = self.inner.online.swap(online, Ordering::SeqCst);
        if let Ok(r) = self.inner.running() {
            r.driver.set_online(online);
            if online && !was {
                r.sftp.reset_connections().await;
                r.manager.retry_now();
                r.transport.reconnect();
            }
        }
        self.inner.publish_status();
    }

    /// Pauses (`true`) or resumes uploads: of one origin (the drive's files, the photo
    /// library) or, with `None`, all of them. A running upload stops at once with what it wrote
    /// kept on the storage (a resumed upload continues from there), a queued one does not start,
    /// and the changes that wait for them wait too; nothing counts as a failure. Uploads of the
    /// other origin go on. Kept across relaunches until resumed; also applies to uploads queued
    /// later.
    ///
    /// # Errors
    ///
    /// [`AppError::LocalFile`] when the pause cannot be saved (it applies anyway until the
    /// process ends).
    pub async fn set_uploads_paused(
        &self,
        origin: Option<UploadOrigin>,
        paused: bool,
    ) -> AppResult<()> {
        let running = self.inner.running().ok();
        let saved =
            self.inner.upload_hold.set(origin, paused, running.as_ref().map(|r| &r.manager));
        if let Some(r) = running {
            if !paused {
                r.driver.with_engine(tcore_sync::Engine::release_held_uploads).await;
            }
            r.driver.nudge();
        }
        self.inner.publish_status();
        saved.map(|_| ()).map_err(|e| AppError::LocalFile(e.to_string()))
    }

    /// Which origins' uploads are paused ([`Self::set_uploads_paused`]). How many files and bytes
    /// still wait for their upload: [`Self::usage`] (`file_pending_*`, `library_pending_*`).
    #[must_use]
    pub fn upload_pause(&self) -> UploadPause {
        self.inner.upload_hold.state()
    }

    /// [`Self::set_uploads_paused`] for the photo library (an import's Pause and Resume).
    pub async fn set_photo_uploads_paused(&self, paused: bool) {
        let _ = self.set_uploads_paused(Some(UploadOrigin::Photos), paused).await;
    }

    /// Whether the photo library's uploads are paused.
    #[must_use]
    pub fn photo_uploads_paused(&self) -> bool {
        self.upload_pause().photos
    }

    /// Cancels every queued upload of `origin` (`None`: all): each file (or new version) whose
    /// content is not on the storage yet is abandoned exactly as [`Self::cancel_upload`] does for
    /// one — its unsent changes leave the tree, the uploads only it needed stop and their
    /// partial data is discarded. Files already uploaded (and changes already sent) are not
    /// touched. Returns how many files were cancelled.
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`], [`AppError::StorageNotConnected`], database failures.
    pub async fn cancel_queued_uploads(&self, origin: Option<UploadOrigin>) -> AppResult<usize> {
        let r = self.inner.running()?;
        let (waiting, entries) =
            r.read(|c| -> AppResult<_> { Ok((c.outbox_waiting_targets()?, c.local_all()?)) })?;
        if waiting.is_empty() {
            return Ok(0);
        }
        let library = crate::tree::library_nodes(&entries);
        let nodes: BTreeSet<NodeId> = waiting
            .into_iter()
            .filter(|n| match origin {
                None => true,
                Some(UploadOrigin::Photos) => library.contains(n),
                Some(UploadOrigin::Drive) => !library.contains(n),
            })
            .collect();
        if nodes.is_empty() {
            return Ok(0);
        }
        let used: BTreeSet<tcore_crypto::BlobId> = r
            .read(StateRead::outbox)?
            .into_iter()
            .filter(|row| {
                nodes.contains(&row.op.node()) && row.state != tcore_meta::db::OutboxState::Sealed
            })
            .filter_map(|row| row.op.version().map(|v| v.content.blobs()))
            .flatten()
            .collect();
        r.driver.abandon_many(&nodes, &r.cancel).await?;
        let still: BTreeSet<tcore_crypto::BlobId> = r
            .read(StateRead::outbox)?
            .into_iter()
            .filter_map(|row| row.op.version().map(|v| v.content.blobs()))
            .flatten()
            .collect();
        for j in r.manager.jobs() {
            if !j.state.is_terminal()
                && matches!(j.spec, JobSpec::Upload(_))
                && transfers::upload_blob(&j)
                    .is_some_and(|b| used.contains(&b) && !still.contains(&b))
            {
                r.manager.release(j.id);
                let _ = r.manager.cancel(j.id);
            }
        }
        self.refresh(&r).await;
        self.inner.bump();
        Ok(nodes.len())
    }

    /// The app moved to the background (`true`) or the foreground: transfers pause and resume.
    pub fn set_background(&self, background: bool) {
        if let Ok(r) = self.inner.running() {
            r.manager.set_suspended(background);
            if !background {
                r.transport.reconnect();
                r.driver.nudge();
            }
        }
    }

    /// Synchronise now ("pull to refresh").
    pub fn sync_now(&self) {
        if let Ok(r) = self.inner.running() {
            r.driver.set_online(self.inner.online.load(Ordering::SeqCst));
            r.manager.retry_now();
            if self.inner.config.websocket {
                r.transport.reconnect();
            } else {
                // Without the WebSocket nothing announces new ops: ask for the head once.
                r.transport.poll_head();
            }
        }
    }

    // ------------------------------------------------------------------------------------
    // Status

    /// The current status.
    #[must_use]
    pub fn status(&self) -> Status {
        self.inner.status.borrow().clone()
    }

    /// A stream of statuses: the current one first, then every change.
    #[must_use]
    pub fn watch_status(&self) -> StatusWatch {
        StatusWatch { rx: self.inner.status.subscribe(), first: true }
    }

    /// Waits until synchronisation is idle (nothing pending, caught up with the server) or
    /// `timeout` passes; returns the status then.
    pub async fn wait_idle(&self, timeout: Duration) -> Status {
        let mut rx = self.inner.status.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        if let Ok(r) = self.inner.running() {
            self.refresh(&r).await;
            r.driver.nudge();
        }
        loop {
            let s = rx.borrow_and_update().clone();
            let idle = s.account == AccountState::Ready
                && s.sync == SyncState::Idle
                && s.pending_changes == 0
                && s.pending_uploads == 0
                && s.applied_seq >= s.server_head;
            if idle || s.sync == SyncState::Halted {
                return s;
            }
            if tokio::time::timeout_at(deadline, rx.changed()).await.is_err() {
                return self.status();
            }
        }
    }

    // ------------------------------------------------------------------------------------
    // Tree

    fn lister(&self) -> Arc<crate::tree::Lister> {
        let weak = Arc::downgrade(&self.inner);
        Arc::new(move |folder: NodeId| -> AppResult<Option<Vec<Entry>>> {
            let inner = weak.upgrade().ok_or(AppError::NotSignedIn)?;
            let r = inner.running()?;
            r.read(|c| {
                if !visible(c, folder)? {
                    return Ok(None);
                }
                // The photo library lives in its own reserved folder of the root: not part of
                // the drive's views (docs/format/photos.md §1).
                Ok(Some(
                    c.local_children(folder)?
                        .into_iter()
                        .filter(|e| !e.trashed && e.id != tcore_meta::photo::LIBRARY_ROOT)
                        .map(Entry::from)
                        .collect(),
                ))
            })
        })
    }

    /// The root folder's id.
    #[must_use]
    pub const fn root_id() -> NodeId {
        NodeId::ROOT
    }

    /// Lists a folder (pending local changes included; trashed items are not listed).
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`] if the folder does not exist or is in the trash.
    pub fn list(&self, folder: NodeId, options: ListOptions) -> AppResult<Page> {
        let entries = (self.lister())(folder)?.ok_or(AppError::NotFound)?;
        Ok(page(entries, options))
    }

    /// One item.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`].
    pub fn item(&self, node: NodeId) -> AppResult<Entry> {
        let r = self.inner.running()?;
        r.read(|c| c.local_node(node))?.map(Entry::from).ok_or(AppError::NotFound)
    }

    /// The items in `parent` that hold each of `names`, by the rule the core enforces when it
    /// records a change: names are sanitized as they would be stored, then compared as name keys
    /// (NFC, lower case); items with their own trash mark hold no name; pending changes of this
    /// device count. Returns the matches in request order (normally at most one per name; the
    /// photo library's reserved folder in the root is reported too, as it holds its name). One
    /// indexed lookup per name, no folder listing.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`] if `parent` is not a folder outside the trash.
    pub fn match_names(&self, parent: NodeId, names: &[String]) -> AppResult<Vec<NameMatch>> {
        let r = self.inner.running()?;
        let keys: Vec<String> =
            names.iter().map(|n| tcore_meta::name::key(&tcore_meta::name::sanitize(n))).collect();
        let mut wanted = keys.clone();
        wanted.sort_unstable();
        wanted.dedup();
        let found = r
            .read(|c| -> AppResult<Option<Vec<tcore_meta::db::LocalEntry>>> {
                if !visible(c, parent)? {
                    return Ok(None);
                }
                Ok(Some(c.local_children_named(parent, &wanted)?))
            })?
            .ok_or(AppError::NotFound)?;
        let mut by_key: BTreeMap<String, Vec<Entry>> = BTreeMap::new();
        for e in found {
            by_key.entry(tcore_meta::name::key(&e.name)).or_default().push(Entry::from(e));
        }
        for held in by_key.values_mut() {
            held.sort_by_key(|e| e.id);
        }
        let mut out = Vec::new();
        for (index, key) in keys.iter().enumerate() {
            for entry in by_key.get(key).into_iter().flatten() {
                out.push(NameMatch { index, entry: entry.clone() });
            }
        }
        Ok(out)
    }

    /// The folders from the root (exclusive) down to `node` (inclusive).
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`].
    pub fn path(&self, node: NodeId) -> AppResult<Vec<Entry>> {
        let r = self.inner.running()?;
        r.read(|c| {
            let mut out = Vec::new();
            let mut at = node;
            for _ in 0..4096 {
                if at == NodeId::ROOT {
                    out.reverse();
                    return Ok(out);
                }
                let e = c.local_node(at)?.ok_or(AppError::NotFound)?;
                at = e.parent;
                out.push(Entry::from(e));
            }
            Err(AppError::Internal("path too deep".into()))
        })
    }

    /// The change journal's current anchor: remember it *before* a full enumeration, then ask
    /// [`changes_since`](Self::changes_since) from it (changes made during the enumeration are
    /// reported again, never lost). Anchor 0 means "nothing seen" and is always expired.
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`], [`AppError::StorageNotConnected`], database failures.
    pub fn change_anchor(&self) -> AppResult<u64> {
        let r = self.inner.running()?;
        Ok(r.read(tcore_meta::db::changes::current_anchor)?)
    }

    /// What changed in the drive after `anchor`, at most `limit` items (at least 1) per call:
    /// items created or changed with their current state, and items deleted, purged or moved to
    /// the trash (the trash is not shown by the File Provider or Spotlight). Pending changes of
    /// this device count. The photo library and the root are left out. See
    /// [`ChangeSet`](crate::ChangeSet).
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`], [`AppError::StorageNotConnected`], database failures.
    pub fn changes_since(&self, anchor: u64, limit: usize) -> AppResult<crate::ChangeSet> {
        let r = self.inner.running()?;
        r.read(|c| {
            let page = tcore_meta::db::changes::changes_since(c, anchor, limit)?;
            crate::changes::resolve(c, page)
        })
    }

    /// Watches a folder: the first batch is the whole folder, then deltas.
    ///
    /// # Errors
    ///
    /// [`AppError::StorageNotConnected`].
    pub fn watch_folder(&self, folder: NodeId) -> AppResult<FolderWatch> {
        self.inner.running()?;
        Ok(FolderWatch::new(folder, self.inner.generations.subscribe(), self.lister()))
    }

    /// Items whose name contains `query` (case- and normalisation-insensitive), anywhere in the
    /// drive, at most `limit`. Items in the trash only with `include_trash`.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn search(&self, query: &str, include_trash: bool, limit: usize) -> AppResult<Vec<Entry>> {
        let r = self.inner.running()?;
        r.read(|c| {
            let hits = c.local_search(query, usize::MAX)?;
            let mut out = Vec::new();
            for e in hits {
                if out.len() >= limit {
                    break;
                }
                if (include_trash || !in_trash(c, e.id)?) && !in_library(c, e.id)? {
                    out.push(Entry::from(e));
                }
            }
            Ok(out)
        })
    }

    /// The trash: items that were moved to the trash themselves (their contents go with them).
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn list_trash(&self, options: ListOptions) -> AppResult<Page> {
        let r = self.inner.running()?;
        let entries = r.read(|c| -> AppResult<Vec<Entry>> {
            let mut out = Vec::new();
            for e in c.local_trash()? {
                if !in_trash(c, e.parent)? && !in_library(c, e.id)? {
                    out.push(Entry::from(e));
                }
            }
            Ok(out)
        })?;
        Ok(page(entries, options))
    }

    /// How much this account's own tree holds: the drive, its trash (with the contents of
    /// trashed folders) and the photo library, from the local view (pending changes included),
    /// and how much of the drive's and the library's bytes are not on the storage yet (their
    /// upload is queued, running, paused or retrying; a file counts as stored once every blob of
    /// its current version is written and verified). The status (and the tree's change
    /// notification) changes whenever an upload completes.
    /// Unlike [`Self::storage_space`], which on a sub-account is the whole box, it counts only
    /// this account's files. One pass over the local database; no network.
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`], [`AppError::StorageNotConnected`]; database failures.
    pub fn usage(&self) -> AppResult<TreeUsage> {
        self.usage_inner()
    }

    /// What `node` holds, for "Get Info": for a folder the files, folders and bytes below it
    /// (pending changes included; items in the trash and the photo library left out; the
    /// folder itself not counted) and how many of those files still upload; a file counts
    /// itself. From the local database, one indexed query per folder below; no network.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], [`AppError::NotSignedIn`], [`AppError::StorageNotConnected`];
    /// database failures.
    pub fn folder_usage(&self, node: NodeId) -> AppResult<crate::tree::FolderUsage> {
        let r = self.inner.running()?;
        r.read(|c| c.local_usage(node))?.map(Into::into).ok_or(AppError::NotFound)
    }

    /// Files whose pending new content (a new file or a new version not sent yet) can never
    /// upload: the private copy it is read from is gone (removed by the staging clean-up of
    /// earlier builds while the import was still being recorded, or lost with the profile's
    /// staging folder). The app offers to
    /// choose the file again. Small files are not affected (their content is in the database).
    /// One pass over the pending uploads; no network.
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`], [`AppError::StorageNotConnected`]; database failures.
    pub fn uploads_missing_source(&self) -> AppResult<Vec<NodeId>> {
        let r = self.inner.running()?;
        let staging = self.inner.layout.uploads();
        r.read(|c| {
            let mut out = BTreeSet::new();
            for u in c.pending_uploads()? {
                let Ok(spec) = tcore_sync::SegmentSpec::decode(&u.spec) else { continue };
                if !crate::staging::resolve_staged(&spec.path, &staging).exists() {
                    out.extend(c.outbox_targets_of_blob(u.blob)?);
                }
            }
            Ok(out.into_iter().collect())
        })
    }

    /// The newest `limit` entries of the profile's local diagnostics log, newest first: failed
    /// upload jobs (blob, node ids, code) and staged copies the clean-up removed (id, age).
    /// Never names files or paths.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn diagnostic_log(&self, limit: usize) -> AppResult<Vec<tcore_meta::db::DiagEntry>> {
        let db = Db::open(self.inner.layout.database())?;
        Ok(tcore_meta::db::diag_recent(db.conn(), limit)?)
    }

    fn usage_inner(&self) -> AppResult<TreeUsage> {
        let r = self.inner.running()?;
        let (entries, pending) =
            r.read(|c| -> AppResult<_> { Ok((c.local_all()?, c.outbox_waiting_targets()?)) })?;
        Ok(crate::tree::usage_of(&entries, &pending))
    }

    /// Bytes this profile has written to its storage since it opened (file content, packs,
    /// thumbnails, metadata; counted as they are handed to the connection). Only grows; the
    /// rate of change is the upload speed.
    #[must_use]
    pub fn bytes_uploaded(&self) -> u64 {
        self.inner.sent.load(Ordering::Relaxed)
    }

    /// Takes the engine's status now (after a change made outside its loop).
    async fn refresh(&self, r: &Running) {
        let now = tcore_sync::driver::now_ms();
        if let Ok(st) = r.driver.with_engine(|e| e.status(now)).await {
            self.inner.engine_status(&st);
        }
    }

    async fn submit_one(&self, intent: Intent) -> AppResult<NodeId> {
        // A shared folder's content lives in its space (`spaces/folders_link.rs`).
        self.refuse_into_linked(&intent)?;
        let r = self.inner.running()?;
        let mut results = r.driver.submit(vec![intent], &r.cancel).await?;
        self.refresh(&r).await;
        self.inner.bump();
        match results.pop() {
            Some(Ok(a)) => Ok(a.node),
            Some(Err(reason)) => Err(AppError::rejected(reason)),
            None => Err(AppError::Internal("no result".into())),
        }
    }

    /// Creates a folder; returns its id.
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`] (parent not a folder, in the trash, …).
    pub async fn create_folder(&self, parent: NodeId, name: &str) -> AppResult<NodeId> {
        self.ensure_writable()?;
        self.submit_one(Intent::CreateFolder { parent, name: name.to_owned() }).await
    }

    /// Renames an item (a taken name gets a " (conflict)" suffix when the change applies).
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`].
    pub async fn rename(&self, node: NodeId, name: &str) -> AppResult<()> {
        self.ensure_writable()?;
        self.submit_one(Intent::Rename { node, name: name.to_owned() }).await.map(drop)
    }

    /// Moves an item into `parent`, optionally renaming it.
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`] (into itself, into a file, …).
    pub async fn move_item(
        &self,
        node: NodeId,
        parent: NodeId,
        name: Option<&str>,
    ) -> AppResult<()> {
        self.ensure_writable()?;
        self.submit_one(Intent::Move { node, parent, name: name.map(str::to_owned) })
            .await
            .map(drop)
    }

    /// Moves an item to the trash.
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`].
    pub async fn trash(&self, node: NodeId) -> AppResult<()> {
        self.ensure_writable()?;
        self.submit_one(Intent::Trash { node }).await.map(drop)
    }

    /// Takes an item out of the trash (back to its folder, or the nearest folder that exists).
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`].
    pub async fn restore(&self, node: NodeId) -> AppResult<()> {
        self.ensure_writable()?;
        self.submit_one(Intent::Restore { node }).await.map(drop)
    }

    /// Deletes an item in the trash permanently.
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`] if it is not in the trash.
    pub async fn delete_permanently(&self, node: NodeId) -> AppResult<()> {
        self.ensure_writable()?;
        self.submit_one(Intent::Delete { node }).await.map(drop)
    }

    /// Deletes everything in the trash permanently; returns how many items.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub async fn empty_trash(&self) -> AppResult<usize> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let top = self.list_trash(ListOptions::default())?.entries;
        if top.is_empty() {
            return Ok(0);
        }
        let intents: Vec<Intent> = top.iter().map(|e| Intent::Delete { node: e.id }).collect();
        let results = r.driver.submit(intents, &r.cancel).await?;
        self.refresh(&r).await;
        self.inner.bump();
        Ok(results.iter().filter(|x| x.is_ok()).count())
    }

    // ------------------------------------------------------------------------------------
    // Files

    async fn content_for(
        &self,
        source: &Path,
        rule: SourceRule,
    ) -> AppResult<(FileContent, u64, Option<crate::staging::Staged>)> {
        // One descriptor for everything when the path is not trusted to stay the same.
        let mut held = match rule {
            SourceRule::Any => None,
            SourceRule::NoSymlinks => {
                let p = source.to_path_buf();
                Some(
                    tokio::task::spawn_blocking(move || crate::source::open_no_symlinks(&p))
                        .await
                        .map_err(|e| AppError::Internal(e.to_string()))??,
                )
            }
        };
        let meta = match &held {
            Some(f) => f.metadata()?,
            None => tokio::fs::metadata(source).await?,
        };
        if !meta.is_file() {
            return Err(AppError::InvalidInput("not a file".into()));
        }
        let modified = meta
            .modified()
            .ok()
            .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0));
        if meta.len() < self.inner.config.engine.pack_threshold {
            let bytes = match held.take() {
                Some(f) => {
                    let mut bytes = Vec::new();
                    tokio::io::AsyncReadExt::read_to_end(
                        &mut tokio::fs::File::from_std(f),
                        &mut bytes,
                    )
                    .await?;
                    bytes
                }
                None => tokio::fs::read(source).await?,
            };
            return Ok((FileContent::Small(bytes), modified, None));
        }
        // The engine reads large files until their upload is done; the source may change or go
        // away (a security-scoped URL, a file the user edits), so it reads a private copy:
        // `std::fs::copy` clones on APFS (copy-on-write, no extra space) and copies elsewhere.
        // The copy is then pinned block by block; the upload refuses any block that differs.
        let id: [u8; 16] = tcore_crypto::rng::random_array(&mut OsRandom)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        // Claimed before the copy exists: the staging clean-up keeps it until the change that
        // uses it is recorded (the caller holds the claim until then).
        let staged = self
            .inner
            .staging_claims
            .claim(self.inner.layout.uploads().join(tcore_meta::sealed::id_hex(&id)));
        let copied = match held {
            Some(mut f) => {
                let to = staged.path.clone();
                tokio::task::spawn_blocking(move || crate::source::copy_open(&mut f, &to))
                    .await
                    .map_err(|e| AppError::Internal(e.to_string()))?
            }
            None => tokio::fs::copy(source, &staged.path).await,
        };
        let size = match copied {
            Ok(n) => n,
            Err(e) => {
                let _ = tokio::fs::remove_file(&staged.path).await;
                return Err(e.into());
            }
        };
        {
            let p = staged.path.clone();
            let _ = tokio::task::spawn_blocking(move || crate::staging::touch_now(&p)).await;
        }
        let pinned = self.pinned(&staged.path, size).await;
        self.staging_race(&staged.path).await;
        match pinned {
            Ok(content) => Ok((content, modified, Some(staged))),
            Err(e) => {
                let _ = tokio::fs::remove_file(&staged.path).await;
                Err(e)
            }
        }
    }

    /// Tests: a staging clean-up pass, with the copy aged as a clone of an old file would be,
    /// between an import's copy and its change ([`Profile::inject_staging_race`]).
    #[cfg(feature = "test-util")]
    async fn staging_race(&self, staged: &Path) {
        if !self.inner.staging_race.load(Ordering::SeqCst) {
            return;
        }
        let (s, d, c) = (
            self.inner.layout.uploads(),
            self.inner.layout.database(),
            self.inner.staging_claims.clone(),
        );
        let p = staged.to_path_buf();
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(f) = std::fs::File::options().write(true).open(&p) {
                let _ = f.set_modified(std::time::UNIX_EPOCH + Duration::from_hours(262_968));
            }
            crate::staging::clean_staging(&s, &d, &c)
        })
        .await;
    }

    #[cfg(not(feature = "test-util"))]
    #[allow(clippy::unused_async)]
    async fn staging_race(&self, _staged: &Path) {}

    /// Tests: runs a staging clean-up pass between every import's copy and its change, with
    /// the copy aged as a clone of an old file would be (the race the claims prevent).
    #[cfg(feature = "test-util")]
    pub fn inject_staging_race(&self, on: bool) {
        self.inner.staging_race.store(on, Ordering::SeqCst);
    }

    /// Tests: one staging clean-up pass now; returns the names of the copies it removed.
    #[cfg(feature = "test-util")]
    pub async fn clean_staging_now(&self) -> Vec<String> {
        let (s, d, c) = (
            self.inner.layout.uploads(),
            self.inner.layout.database(),
            self.inner.staging_claims.clone(),
        );
        tokio::task::spawn_blocking(move || crate::staging::clean_staging(&s, &d, &c))
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(n, _)| n)
            .collect()
    }

    /// Pins a staged private copy (SHA-256 of every block) for the engine.
    async fn pinned(&self, staged: &Path, size: u64) -> AppResult<FileContent> {
        let params = self.inner.config.engine.content_params;
        let path = staged.to_path_buf();
        let (block_digests, digest) =
            tokio::task::spawn_blocking(move || tcore_sync::pin_source(&path, size, params))
                .await
                .map_err(|e| AppError::Internal(e.to_string()))??;
        Ok(FileContent::Large {
            path: staged.to_string_lossy().into_owned(),
            size,
            block_digests,
            digest,
        })
    }

    /// Imports a local file into `parent` (named `name`, or the file's own name); returns the
    /// new item. Large files are copied into the profile first and uploaded in the background
    /// (see the transfers); the item is listed at once.
    ///
    /// # Errors
    ///
    /// [`AppError::LocalFile`], [`AppError::Rejected`].
    pub async fn import_file(
        &self,
        parent: NodeId,
        source: &Path,
        name: Option<&str>,
    ) -> AppResult<NodeId> {
        self.import_file_with(parent, source, name, SourceRule::Any).await
    }

    /// [`Self::import_file`] with a rule for opening `source`.
    ///
    /// # Errors
    ///
    /// As [`Self::import_file`]; [`AppError::LocalFile`] for a symlink the rule refuses.
    pub async fn import_file_with(
        &self,
        parent: NodeId,
        source: &Path,
        name: Option<&str>,
        rule: SourceRule,
    ) -> AppResult<NodeId> {
        self.ensure_writable()?;
        self.ensure_room()?;
        let name = match name {
            Some(n) => n.to_owned(),
            None => source
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .ok_or_else(|| AppError::InvalidInput("file name".into()))?,
        };
        let (content, modified_ms, staged) = self.content_for(source, rule).await?;
        let digest = Some(content.digest());
        let r = self
            .submit_one(Intent::CreateFile { parent, name, content, modified_ms, digest })
            .await;
        if r.is_err()
            && let Some(s) = &staged
        {
            let _ = tokio::fs::remove_file(&s.path).await;
        }
        // The claim on the copy ends here: the upload row (if any) keeps it from now on.
        drop(staged);
        r
    }

    /// Imports bytes (a stream the app collected, e.g. from a share extension) as a new file.
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`], local file failures.
    pub async fn import_bytes(
        &self,
        parent: NodeId,
        name: &str,
        data: Vec<u8>,
        modified_ms: u64,
    ) -> AppResult<NodeId> {
        self.ensure_writable()?;
        self.ensure_room()?;
        if (data.len() as u64) < self.inner.config.engine.pack_threshold {
            return self
                .submit_one(Intent::CreateFile {
                    parent,
                    name: name.to_owned(),
                    digest: Some(tcore_crypto::hash::sha256(&[&data])),
                    content: FileContent::Small(data),
                    modified_ms,
                })
                .await;
        }
        let id: [u8; 16] = tcore_crypto::rng::random_array(&mut OsRandom)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let claim = self
            .inner
            .staging_claims
            .claim(self.inner.layout.uploads().join(tcore_meta::sealed::id_hex(&id)));
        let staged = claim.path.clone();
        let size = data.len() as u64;
        tokio::fs::write(&staged, data).await?;
        let content = match self.pinned(&staged, size).await {
            Ok(c) => c,
            Err(e) => {
                let _ = tokio::fs::remove_file(&staged).await;
                return Err(e);
            }
        };
        let digest = Some(content.digest());
        let r = self
            .submit_one(Intent::CreateFile {
                parent,
                name: name.to_owned(),
                content,
                modified_ms,
                digest,
            })
            .await;
        if r.is_err() {
            let _ = tokio::fs::remove_file(staged).await;
        }
        drop(claim);
        r
    }

    /// Replaces a file's content with a local file (a new version; concurrent edits on two
    /// devices keep both: the later one becomes a "(conflict)" copy).
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`], local file failures.
    pub async fn update_file(&self, node: NodeId, source: &Path) -> AppResult<()> {
        self.ensure_writable()?;
        self.ensure_room()?;
        let (content, modified_ms, staged) = self.content_for(source, SourceRule::Any).await?;
        let digest = Some(content.digest());
        let r = self.submit_one(Intent::UpdateFile { node, content, modified_ms, digest }).await;
        if r.is_err()
            && let Some(s) = &staged
        {
            let _ = tokio::fs::remove_file(&s.path).await;
        }
        drop(staged);
        r.map(drop)
    }

    /// Replaces `existing` with a local file, all or nothing: the old file moves to the trash
    /// (restorable) and the source becomes a new file in its folder, named `name` (or the old
    /// name). Refused with [`AppError::Changed`] when `existing` is no longer a live file
    /// outside the trash or its head is not `expected_version` (`None`: any). When `existing`
    /// is this device's own upload that has not reached the storage, that upload is cancelled
    /// instead of trashed (a new file never sent leaves nothing behind). Returns the new item.
    ///
    /// # Errors
    ///
    /// [`AppError::Changed`], [`AppError::NameTaken`] (the new name is held by another item),
    /// [`AppError::Rejected`], local file failures.
    pub async fn replace_file(
        &self,
        existing: NodeId,
        source: &Path,
        expected_version: Option<tcore_crypto::FileId>,
        name: Option<&str>,
    ) -> AppResult<NodeId> {
        self.replace_file_with(existing, source, expected_version, name, SourceRule::Any).await
    }

    /// [`Self::replace_file`] with a rule for opening `source`.
    ///
    /// # Errors
    ///
    /// As [`Self::replace_file`]; [`AppError::LocalFile`] for a symlink the rule refuses.
    pub async fn replace_file_with(
        &self,
        existing: NodeId,
        source: &Path,
        expected_version: Option<tcore_crypto::FileId>,
        name: Option<&str>,
        rule: SourceRule,
    ) -> AppResult<NodeId> {
        self.ensure_writable()?;
        self.ensure_room()?;
        let r = self.inner.running()?;
        let (content, modified_ms, staged) = self.content_for(source, rule).await?;
        let digest = Some(content.digest());
        // The blobs of the file's unsent changes: if Replace drops them, their transfers stop.
        let dropped: BTreeSet<tcore_crypto::BlobId> = r
            .read(|c| c.outbox_for(existing))?
            .into_iter()
            .filter(|row| row.state == tcore_meta::db::OutboxState::WaitingForBlobs)
            .filter_map(|row| row.op.version().map(|v| v.content.blobs()))
            .flatten()
            .collect();
        let replace = tcore_sync::ReplaceFile {
            existing,
            expected: expected_version,
            name: name.map(str::to_owned),
            content,
            modified_ms,
            digest,
        };
        let outcome = r.driver.replace_file(replace, &r.cancel).await;
        self.refresh(&r).await;
        self.inner.bump();
        let result = match outcome {
            Ok(Ok(accepted)) => Ok(accepted.node),
            Ok(Err(reason)) => Err(AppError::rejected(reason)),
            Err(e) => Err(e.into()),
        };
        match &result {
            Ok(_) if !dropped.is_empty() => Self::stop_unneeded_uploads(&r, &dropped)?,
            Ok(_) => {}
            Err(_) => {
                if let Some(s) = &staged {
                    let _ = tokio::fs::remove_file(&s.path).await;
                }
            }
        }
        drop(staged);
        result
    }

    /// Cancels the upload transfers of `blobs` that no pending change needs any more.
    fn stop_unneeded_uploads(r: &Running, blobs: &BTreeSet<tcore_crypto::BlobId>) -> AppResult<()> {
        let mut unneeded = BTreeSet::new();
        for b in blobs {
            if r.read(|c| c.outbox_waiting_for(*b))?.is_empty() {
                unneeded.insert(*b);
            }
        }
        for j in r.manager.jobs() {
            if !j.state.is_terminal()
                && matches!(j.spec, JobSpec::Upload(_))
                && transfers::upload_blob(&j).is_some_and(|b| unneeded.contains(&b))
            {
                let _ = r.manager.cancel(j.id);
            }
        }
        Ok(())
    }

    fn head_version(r: &Running, node: NodeId) -> AppResult<Version> {
        let entry = r.read(|c| c.local_node(node))?.ok_or(AppError::NotFound)?;
        let head = entry.version_id().ok_or_else(|| AppError::InvalidInput("not a file".into()))?;
        // Confirmed versions are in the remote tree; a pending one is in the outbox.
        let found = r.read(|c| -> AppResult<Option<Version>> {
            let tree = tcore_meta::db::SqlTree::new(c, None);
            if let Some(v) =
                tree.versions(node)?.into_iter().map(|v| v.version).find(|v| v.id == head)
            {
                return Ok(Some(v));
            }
            // The node's own pending ops only (indexed): a large outbox (an import) costs nothing.
            Ok(c.outbox_for(node)?
                .into_iter()
                .rev()
                .filter_map(|row| row.op.version().cloned())
                .find(|v| v.id == head))
        })?;
        found.ok_or(AppError::NotFound)
    }

    /// Opens the current version of a file for ranged reading with bounded memory.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], [`AppError::Rejected`] while the version is still uploading.
    pub fn open_file(&self, node: NodeId) -> AppResult<FileReader> {
        let r = self.inner.running()?;
        let v = Self::head_version(&r, node)?;
        if !version_uploaded(&v) {
            return Err(AppError::Rejected("the file is still uploading".into()));
        }
        FileReader::new(
            v,
            Arc::clone(&r.store),
            &r.collection,
            self.inner.config.reader_cache_blocks,
        )
    }

    /// Exports the current version of a file to `dest` (resumable; survives a restart). A small
    /// file is written at once; a large one becomes one transfer per segment, finished with
    /// [`wait_export`](Self::wait_export) or by the profile in the background.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], local file and storage errors.
    pub async fn export_file(&self, node: NodeId, dest: &Path) -> AppResult<ExportTicket> {
        let r = self.inner.running()?;
        let version = Self::head_version(&r, node)?;
        if !version_uploaded(&version) {
            return Err(AppError::Rejected("the file is still uploading".into()));
        }
        let id: [u8; 16] = tcore_crypto::rng::random_array(&mut OsRandom)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let hex = tcore_meta::sealed::id_hex(&id);
        let meta = ExportMeta { node, version, dest: dest.to_path_buf() };
        let Some((_, layout, _)) = meta.layout() else {
            // Packed: one small read.
            let exec_reader =
                FileReader::new(meta.version.clone(), Arc::clone(&r.store), &r.collection, 1)?;
            let bytes = exec_reader.read(0, meta.version.size).await?;
            let temp = meta.temp_path();
            tokio::fs::write(&temp, bytes).await?;
            tokio::fs::rename(&temp, dest).await?;
            return Ok(ExportTicket { id: hex, transfers: Vec::new() });
        };
        let dir = self.inner.layout.exports().join(&hex);
        meta.save(&dir)?;
        let mut jobs = Vec::new();
        for s in 0..layout.segment_count() {
            let spec = transfers::export_job(id, &meta, s)
                .ok_or_else(|| AppError::Internal("export job".into()))?;
            jobs.push(r.manager.enqueue(spec, Priority::Bulk)?.0);
        }
        self.spawn_export_finisher(&r, id);
        Ok(ExportTicket { id: hex, transfers: jobs })
    }

    fn spawn_export_finisher(&self, r: &Arc<Running>, id: [u8; 16]) {
        let (manager, cancel) = (r.manager.clone(), r.cancel.clone());
        let dir = self.inner.layout.exports().join(tcore_meta::sealed::id_hex(&id));
        let board = Arc::clone(&self.inner.board);
        let task = tokio::spawn(async move {
            let _ = finish_export_when_done(&manager, id, &dir, &cancel).await;
            board.changes.send_modify(|v| *v = v.wrapping_add(1));
        });
        r.tasks.lock().unwrap_or_else(PoisonError::into_inner).push(task);
    }

    fn resume_exports(&self, r: &Arc<Running>) {
        let Ok(rd) = std::fs::read_dir(self.inner.layout.exports()) else { return };
        let jobs = transfers::export_jobs(&r.manager);
        for e in rd.filter_map(Result::ok) {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(id) = tcore_meta::sealed::parse_id_hex(&name) else { continue };
            let Ok(meta) = ExportMeta::load(&e.path()) else {
                let _ = std::fs::remove_dir_all(e.path());
                continue;
            };
            let have: BTreeSet<u32> = jobs.get(&id).map_or_default(|v| {
                v.iter().filter_map(|j| transfers::export_of(j).map(|x| x.1)).collect()
            });
            if let Some((_, layout, _)) = meta.layout() {
                for s in (0..layout.segment_count()).filter(|s| !have.contains(s)) {
                    if let Some(spec) = transfers::export_job(id, &meta, s) {
                        let _ = r.manager.enqueue(spec, Priority::Bulk);
                    }
                }
            }
            self.spawn_export_finisher(r, id);
        }
    }

    /// Waits until an export finished (or failed).
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`] for an unknown export, the failure of a part, [`AppError::Cancelled`].
    pub async fn wait_export(&self, export: &str, timeout: Duration) -> AppResult<()> {
        let r = self.inner.running()?;
        let id = tcore_meta::sealed::parse_id_hex(export)
            .ok_or_else(|| AppError::InvalidInput("export id".into()))?;
        let dir = self.inner.layout.exports().join(export);
        let deadline = tokio::time::Instant::now() + timeout;
        let mut changes = self.inner.board.changes.subscribe();
        loop {
            let jobs = transfers::export_jobs(&r.manager).remove(&id).unwrap_or_default();
            if !dir.exists() {
                return if jobs.iter().any(|j| matches!(j.state, JobState::Cancelled)) {
                    Err(AppError::Cancelled)
                } else {
                    Ok(())
                };
            }
            if let Some(f) = jobs.iter().find_map(|j| match &j.state {
                JobState::Failed(reason) => Some(reason.clone()),
                _ => None,
            }) {
                return Err(AppError::Storage { code: f.code, message: f.message });
            }
            if tokio::time::timeout_at(deadline, changes.changed()).await.is_err() {
                return Err(AppError::Cancelled);
            }
        }
    }

    // ------------------------------------------------------------------------------------
    // Transfers

    /// Current transfers (running, queued, paused, retrying, failed; finished ones briefly).
    ///
    /// # Errors
    ///
    /// [`AppError::StorageNotConnected`].
    pub fn transfers(&self) -> AppResult<Vec<TransferInfo>> {
        let r = self.inner.running()?;
        let jobs = r.manager.jobs();
        // Which pending versions use which blob.
        let mut by_blob: BTreeMap<tcore_crypto::BlobId, Vec<(NodeId, u32, u32)>> = BTreeMap::new();
        let outbox = r.read(StateRead::outbox)?;
        for row in &outbox {
            if let Some(v) = row.op.version() {
                let blobs = v.content.blobs();
                let n = u32::try_from(blobs.len()).unwrap_or(u32::MAX);
                for (i, b) in blobs.into_iter().enumerate() {
                    by_blob.entry(b).or_default().push((
                        row.op.node(),
                        u32::try_from(i).unwrap_or(0),
                        n,
                    ));
                }
            }
        }
        let mut exports: BTreeMap<[u8; 16], Option<ExportMeta>> = BTreeMap::new();
        let mut out = Vec::new();
        for j in jobs {
            let progress = self.inner.board.get(j.id);
            let (kind, node, name, part) = if let Some((export, seg)) = transfers::export_of(&j) {
                let meta = exports
                    .entry(export)
                    .or_insert_with(|| {
                        ExportMeta::load(
                            &self.inner.layout.exports().join(tcore_meta::sealed::id_hex(&export)),
                        )
                        .ok()
                    })
                    .clone();
                let count = meta
                    .as_ref()
                    .and_then(|m| m.layout().map(|l| l.1.segment_count()))
                    .unwrap_or(1);
                let name = meta
                    .as_ref()
                    .and_then(|m| m.dest.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .unwrap_or_default();
                (
                    TransferKind::Download,
                    meta.map(|m| m.node),
                    name,
                    (count > 1).then_some((seg, count)),
                )
            } else {
                let users = transfers::upload_blob(&j)
                    .and_then(|b| by_blob.get(&b).cloned())
                    .unwrap_or_default();
                let node = users.first().map(|u| u.0);
                let name = match (transfers::is_pack(&j), users.len()) {
                    (true, n) if n > 1 => format!("{n} small files"),
                    _ => node
                        .and_then(|n| r.read(|c| c.local_node(n).ok().flatten()).map(|e| e.name))
                        .unwrap_or_default(),
                };
                let part = users.first().filter(|u| u.2 > 1).map(|u| (u.1, u.2));
                (TransferKind::Upload, node, name, part)
            };
            out.push(TransferInfo {
                id: j.id.0,
                kind,
                node,
                name,
                part,
                state: self.refine_transfer_state(TransferState::from(&j.state)),
                bytes_done: progress.map_or(j.bytes_done, |p| p.bytes_done),
                bytes_total: progress.map_or(j.bytes_total, |p| p.bytes_total),
                bytes_per_sec: progress.map_or(0.0, |p| p.bytes_per_sec),
                eta: progress.and_then(|p| p.eta),
            });
        }
        Ok(out)
    }

    /// A stream of transfer lists: the current list first, then after every change (progress
    /// at most every 100 ms or 1 % per transfer).
    #[must_use]
    pub fn watch_transfers(&self) -> TransferWatch {
        TransferWatch {
            profile: self.clone(),
            rx: self.inner.board.changes.subscribe(),
            first: true,
        }
    }

    /// Pauses a transfer.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], or a transfer that already finished.
    pub fn pause_transfer(&self, id: u64) -> AppResult<()> {
        Ok(self.inner.running()?.manager.pause(JobId(id))?)
    }

    /// Resumes a paused transfer.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], or a transfer that is not paused.
    pub fn resume_transfer(&self, id: u64) -> AppResult<()> {
        let r = self.inner.running()?;
        r.manager.resume(JobId(id))?;
        r.driver.set_online(self.inner.online.load(Ordering::SeqCst));
        Ok(())
    }

    /// Retries a failed transfer.
    ///
    /// # Errors
    ///
    /// As [`resume_transfer`](Self::resume_transfer).
    pub fn retry_transfer(&self, id: u64) -> AppResult<()> {
        self.resume_transfer(id)
    }

    /// Cancels a transfer. Cancelling the upload of one file abandons the new file (or new
    /// version) it belongs to. A pack shared by several small files drops none of them: the
    /// pack is re-queued (a fresh transfer starts after the retry delay); cancel one of those
    /// files with [`cancel_upload`](Self::cancel_upload). Cancelling a part of an export cancels
    /// the export.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`].
    pub async fn cancel_transfer(&self, id: u64) -> AppResult<()> {
        let r = self.inner.running()?;
        let job = r.manager.job(JobId(id)).ok_or(AppError::NotFound)?;
        if let Some((export, _)) = transfers::export_of(&job) {
            for j in transfers::export_jobs(&r.manager).remove(&export).unwrap_or_default() {
                if !j.state.is_terminal() {
                    let _ = r.manager.cancel(j.id);
                }
            }
            let dir = self.inner.layout.exports().join(tcore_meta::sealed::id_hex(&export));
            if let Ok(meta) = ExportMeta::load(&dir) {
                let _ = tokio::fs::remove_file(meta.temp_path()).await;
            }
            let _ = tokio::fs::remove_dir_all(dir).await;
            return Ok(());
        }
        if matches!(job.spec, JobSpec::Upload(_))
            && let Some(blob) = transfers::upload_blob(&job)
        {
            let nodes: BTreeSet<NodeId> = r
                .read(StateRead::outbox)?
                .into_iter()
                .filter(|row| row.op.version().is_some_and(|v| v.content.blobs().contains(&blob)))
                .map(|row| row.op.node())
                .collect();
            if transfers::is_pack(&job) && nodes.len() > 1 {
                // Several files share the pack: keep them all; the engine asks for the pack
                // again and a new transfer starts.
                if !job.state.is_terminal() {
                    r.manager.cancel(JobId(id))?;
                }
                r.driver.nudge();
                return Ok(());
            }
            for n in nodes {
                r.driver.abandon(n, &r.cancel).await?;
            }
            self.refresh(&r).await;
            self.inner.bump();
        }
        if !job.state.is_terminal() {
            r.manager.cancel(JobId(id))?;
        }
        Ok(())
    }

    /// Whether this device still has changes of `node` its server has not confirmed (content not
    /// stored yet, or a change not in the op log yet). Reads the item's own changes only.
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`], [`AppError::StorageNotConnected`], database failures.
    pub fn has_pending_changes(&self, node: NodeId) -> AppResult<bool> {
        let r = self.inner.running()?;
        Ok(!r.read(|c| c.outbox_for(node))?.is_empty())
    }

    /// Cancels the pending upload of one file: its new file (or new version) is abandoned.
    /// Uploads only it needed stop; small files that share a pack with it keep uploading.
    /// Returns whether there was anything to cancel (a change already sent cannot be).
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`], [`AppError::StorageNotConnected`], database failures.
    pub async fn cancel_upload(&self, node: NodeId) -> AppResult<bool> {
        let r = self.inner.running()?;
        let used: BTreeSet<tcore_crypto::BlobId> = r
            .read(StateRead::outbox)?
            .into_iter()
            .filter(|row| row.op.node() == node && row.state != tcore_meta::db::OutboxState::Sealed)
            .filter_map(|row| row.op.version().map(|v| v.content.blobs()))
            .flatten()
            .collect();
        let n = r.driver.abandon(node, &r.cancel).await?;
        if n == 0 {
            return Ok(false);
        }
        let still: BTreeSet<tcore_crypto::BlobId> = r
            .read(StateRead::outbox)?
            .into_iter()
            .filter_map(|row| row.op.version().map(|v| v.content.blobs()))
            .flatten()
            .collect();
        for j in r.manager.jobs() {
            if !j.state.is_terminal()
                && matches!(j.spec, JobSpec::Upload(_))
                && transfers::upload_blob(&j)
                    .is_some_and(|b| used.contains(&b) && !still.contains(&b))
            {
                let _ = r.manager.cancel(j.id);
            }
        }
        self.refresh(&r).await;
        self.inner.bump();
        Ok(true)
    }

    // ------------------------------------------------------------------------------------
    // Thumbnails

    /// Stores the thumbnail the app rendered for the file's current version (encrypted, synced
    /// to the other devices). [`Profile::thumbnail`] returns it on this device from the moment
    /// this call starts (ciphertext cache and a pending reference), never from the storage: a
    /// photo this device just imported shows without a network round trip, also while the
    /// upload of its thumbnail still waits for the connection.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] (empty or over 1 MiB), storage errors.
    pub async fn put_thumbnail(&self, node: NodeId, image: &[u8]) -> AppResult<()> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let entry = r.read(|c| c.local_node(node))?.ok_or(AppError::NotFound)?;
        let version =
            entry.version_id().ok_or_else(|| AppError::InvalidInput("not a file".into()))?;
        let sealed = thumbs::seal(&r.collection, version, image)?;
        let value = sealed.r.encode();
        self.inner.thumbs.store(&sealed.r, &sealed.blob);
        // Until the attribute is in the outbox (then `thumbnail` finds it there).
        let _pending = self.inner.pending_thumbs.hold(node, value.clone());
        thumbs::upload_sealed(r.store.as_ref(), &sealed).await?;
        self.submit_one(Intent::SetMeta { node, key: THUMB_ATTR.to_owned(), value: Some(value) })
            .await
            .map(drop)
    }

    /// Thumbnails on the box that no file names any more and that are older than seven days:
    /// their file was deleted for good, or a newer thumbnail replaced theirs. Reported here;
    /// [`Profile::collect_thumbnail_garbage`] deletes them under the deletion gate (a
    /// thumbnail upload holds no lease; see the `thumbs` module).
    /// Waits for nothing: run it when the profile is idle for an accurate answer.
    ///
    /// # Errors
    ///
    /// [`AppError::Halted`] while verification is stopped (the tree may not be the account's),
    /// storage and database failures.
    pub async fn thumbnail_garbage(&self) -> AppResult<thumbs::ThumbnailGarbage> {
        let r = self.inner.running()?;
        self.thumbnail_garbage_older_than(&r, THUMB_GARBAGE_AGE).await
    }

    async fn thumbnail_garbage_older_than(
        &self,
        r: &Running,
        min_age: Duration,
    ) -> AppResult<thumbs::ThumbnailGarbage> {
        if self.status().sync == crate::status::SyncState::Halted {
            return Err(AppError::Halted("verification stopped".into()));
        }
        let referenced = r.read(|c| -> AppResult<BTreeSet<[u8; 16]>> {
            let mut ids = BTreeSet::new();
            let mut add = |v: &[u8]| {
                if let Some(t) = thumbs::ThumbRef::decode(v) {
                    ids.insert(t.id);
                }
            };
            for (_, key, value) in tcore_meta::db::SqlTree::new(c, None).all_meta()? {
                if key == THUMB_ATTR {
                    add(&value);
                }
            }
            for row in c.outbox()? {
                if let TreeOp::SetMeta { key, value: Some(v), .. } = &row.op
                    && key == THUMB_ATTR
                {
                    add(v);
                }
            }
            Ok(ids)
        })?;
        thumbs::garbage(r.store.as_ref(), &referenced, std::time::SystemTime::now(), min_age).await
    }

    /// The file's thumbnail, if one was stored (check `version` against the file's current one).
    ///
    /// # Errors
    ///
    /// Storage errors.
    pub async fn thumbnail(&self, node: NodeId) -> AppResult<Option<Thumbnail>> {
        let r = self.inner.running()?;
        let pending = self.inner.pending_thumbs.get(node);
        let value = if pending.is_some() {
            pending
        } else {
            r.read(|c| -> AppResult<Option<Vec<u8>>> {
                // A pending change wins over the confirmed attribute (the node's own ops, indexed).
                for row in c.outbox_for(node)?.into_iter().rev() {
                    if let TreeOp::SetMeta { node: n, key, value } = &row.op
                        && *n == node
                        && key == THUMB_ATTR
                    {
                        return Ok(value.clone());
                    }
                }
                Ok(tcore_meta::db::SqlTree::new(c, None).meta(node)?.remove(THUMB_ATTR))
            })?
        };
        match value {
            None => Ok(None),
            Some(v) => {
                match thumbs::get(r.store.as_ref(), &r.collection, &v, &self.inner.thumbs).await {
                    // A viewer may see a thumbnail another device collected before its own log
                    // caught up (META-MODEL §11): no thumbnail, not an error.
                    Err(AppError::NotFound) if self.inner.viewer() => Ok(None),
                    r => r.map(Some),
                }
            }
        }
    }

    /// Account and device of the signed-in profile.
    #[must_use]
    pub fn identity(&self) -> Option<(AccountId, DeviceId)> {
        self.inner.api.session().ok().flatten().map(|s| (s.account_id, s.device_id))
    }

    /// The profile directory.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.inner.layout.root
    }

    /// Restores the tree from the newest snapshot on the storage (a device that should not
    /// replay the whole log, or a server that lost its log), then continues with the log.
    ///
    /// # Errors
    ///
    /// [`AppError::StorageNotConnected`].
    pub async fn restore_from_storage(&self) -> AppResult<()> {
        let r = self.inner.running()?;
        r.driver.restore_from_box(&r.cancel).await;
        Ok(())
    }
}

/// Whether every blob of a version is on the storage (pending uploads are not).
fn version_uploaded(v: &Version) -> bool {
    match &v.content {
        Content::Packed { .. } => true,
        Content::Segments { segments, .. } => segments.iter().all(|s| s.sha256 != [0; 32]),
    }
}

trait VersionOf {
    fn version_id(&self) -> Option<tcore_crypto::FileId>;
}

impl VersionOf for tcore_meta::db::LocalEntry {
    fn version_id(&self) -> Option<tcore_crypto::FileId> {
        self.head
    }
}

fn visible(c: &rusqlite_shim::Conn, folder: NodeId) -> AppResult<bool> {
    if folder == NodeId::ROOT {
        return Ok(true);
    }
    let Some(e) = c.local_node(folder)? else { return Ok(false) };
    Ok(e.kind == tcore_meta::NodeKind::Folder && !in_trash(c, folder)?)
}

/// Whether `node` is the photo library or inside it (hidden from the drive's views).
pub(crate) fn in_library(c: &rusqlite_shim::Conn, node: NodeId) -> AppResult<bool> {
    let mut at = node;
    for _ in 0..4096 {
        if at == tcore_meta::photo::LIBRARY_ROOT {
            return Ok(true);
        }
        if at == NodeId::ROOT {
            return Ok(false);
        }
        let Some(e) = c.local_node(at)? else { return Ok(false) };
        at = e.parent;
    }
    Ok(false)
}

pub(crate) fn in_trash(c: &rusqlite_shim::Conn, node: NodeId) -> AppResult<bool> {
    let mut at = node;
    for _ in 0..4096 {
        if at == NodeId::ROOT {
            return Ok(false);
        }
        let Some(e) = c.local_node(at)? else { return Ok(true) };
        if e.trashed {
            return Ok(true);
        }
        at = e.parent;
    }
    Ok(false)
}

async fn finish_export_when_done(
    manager: &TransferManager,
    id: [u8; 16],
    dir: &Path,
    cancel: &CancelToken,
) -> AppResult<()> {
    loop {
        let jobs = transfers::export_jobs(manager).remove(&id).unwrap_or_default();
        if jobs.is_empty() {
            return Ok(());
        }
        if jobs.iter().all(|j| j.state == JobState::Done) {
            let meta = ExportMeta::load(dir).map_err(AppError::LocalFile)?;
            transfers::finish_export(&meta, dir).await?;
            for j in jobs {
                let _ = manager.forget(j.id);
            }
            return Ok(());
        }
        if jobs.iter().any(|j| j.state == JobState::Cancelled) {
            return Err(AppError::Cancelled);
        }
        let pending = jobs.iter().find(|j| !j.state.is_settled()).map(|j| j.id);
        match pending {
            Some(job) => {
                let _ = manager.wait(job, cancel).await;
                if cancel.is_cancelled() {
                    return Err(AppError::Cancelled);
                }
            }
            None => {
                // Some failed: wait for the user to retry.
                tokio::select! {
                    () = cancel.cancelled() => return Err(AppError::Cancelled),
                    () = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
            }
        }
    }
}

/// Deletes staged import copies no pending upload reads any more (and that are not being
/// written: older than ten minutes).
/// A stream of [`Status`] values.
#[derive(Debug)]
pub struct StatusWatch {
    rx: watch::Receiver<Status>,
    first: bool,
}

impl StatusWatch {
    /// The next status (the current one on the first call); `None` once the profile is gone.
    pub async fn next(&mut self) -> Option<Status> {
        if !self.first && self.rx.changed().await.is_err() {
            return None;
        }
        self.first = false;
        Some(self.rx.borrow_and_update().clone())
    }
}

/// A stream of transfer lists.
#[derive(Debug)]
pub struct TransferWatch {
    profile: Profile,
    rx: watch::Receiver<u64>,
    first: bool,
}

impl TransferWatch {
    /// The next list (the current one on the first call); `None` once the profile is gone.
    pub async fn next(&mut self) -> Option<Vec<TransferInfo>> {
        if !self.first && self.rx.changed().await.is_err() {
            return None;
        }
        self.first = false;
        self.rx.borrow_and_update();
        Some(self.profile.transfers().unwrap_or_default())
    }
}
