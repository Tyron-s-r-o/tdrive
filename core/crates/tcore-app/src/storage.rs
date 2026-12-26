// SPDX-License-Identifier: Apache-2.0
//! Connecting storage: the device key, host-key trust on first use, key installation with the
//! box password, the connection test, and the connection record kept in the keychain and (sealed
//! with the master key) on the server, so that a new device needs only e-mail and password.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tcore_crypto::OsRandom;
use tcore_crypto::rng::{SecureRandom, random_array};
use tcore_crypto::{AccountId, MasterKey};
use tcore_format::envelope::{self, ObjectContext};
use tcore_meta::codec::{Reader, Writer};
use tcore_store::sftp::{
    HostKeyPolicy, KeyInstallAuth, KeyInstallMethod, PoolConfig, ProbeStage, SftpConfig, SftpKey,
    SftpStore, install_public_key, probe_host_key,
};
use tcore_store::{BlobPath, BlobStore, ByteRange, EntryKind, Lane, StoreError, WriteMode};
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};

/// Remote directory of the drive for storage connected before per-account folders (0.1.0):
/// relative to the login directory of the box. Such connections keep it; new connections get
/// [`account_root`].
pub const DEFAULT_ROOT: &str = "tdrive/v1";

/// The drive's folder for a storage connected from now on: `tdrive/<account id, 32 hex>/v1`,
/// relative to the login directory. One folder per account, so two accounts sharing a box (a
/// reused sub-account, a family member, a re-created account) never write into one root. A
/// sibling of the legacy [`DEFAULT_ROOT`] (`tdrive/v1`), never inside it.
#[must_use]
pub fn account_root(account: AccountId) -> String {
    format!("tdrive/{}/v1", tcore_meta::sealed::id_hex(account.as_bytes()))
}

/// The folder for a connection to `location` made without one (`location.root` empty): the
/// folder of the connection the account already has to the same storage account (host, port and
/// user) — so replacing the access key or reconnecting a 0.1.0 connection keeps `tdrive/v1` and
/// its files — else this account's own folder, [`account_root`].
pub(crate) fn default_root(
    existing: Option<&StorageLocation>,
    location: &StorageLocation,
    account: AccountId,
) -> String {
    match existing {
        Some(e)
            if e.host.eq_ignore_ascii_case(&location.host)
                && e.port == location.port
                && e.user == location.user =>
        {
            e.root.clone()
        }
        _ => account_root(account),
    }
}

/// What a storage folder holds, as far as a few listings and small reads tell
/// (`inspect`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StorageContents {
    /// No drive data: no checkpoints, snapshots, manifest, blobs, packs or thumbnails.
    Empty,
    /// Drive data that authenticates under this account's keys, and nothing that does not.
    Own,
    /// Drive data this account cannot open (another account's), or data without anything that
    /// proves it is this account's.
    Foreign,
}

/// At most this many devices' checkpoints are opened by `inspect` (one small read each).
const INSPECT_CHECKPOINTS: usize = 16;
/// At most this many directory listings when looking for any file below `blobs/`, `packs/`,
/// `thumbs/` (empty directories left behind by a clean-up do not count as data).
const INSPECT_LISTINGS: usize = 12;
/// Largest checkpoint or manifest read by `inspect`.
const INSPECT_MAX_BYTES: u64 = 1 << 20;

/// Classifies the drive data in `store`'s root without a full scan (docs/format/README.md §3):
///
/// - **own** needs proof: the newest checkpoint of every device listed under `meta/heads/`
///   (up to [`INSPECT_CHECKPOINTS`]) opens with this account's metadata key — XChaCha20-Poly1305
///   under a key derived from the master key, bound to the device in the name — and names this
///   account; a `meta/format.json`, if present, carries a valid MAC under the manifest key.
///   Only a holder of the master key can make either, so an untrusted server or storage cannot
///   make foreign data look like this account's; it can only hide data, which it could anyway.
/// - **foreign** as soon as one checkpoint or the manifest does not authenticate, or when there
///   is data (snapshots, a file below `blobs/`, `packs/`, `thumbs/`) but nothing that proves
///   ownership;
/// - **empty** otherwise. `inbox/`, test files and unknown names are ignored.
///
/// Decryption happens here, nothing leaves the device but listings and reads.
///
/// # Errors
///
/// Storage errors other than a missing directory.
pub(crate) async fn inspect(
    store: &dyn BlobStore,
    mk: &MasterKey,
    account: AccountId,
) -> Result<StorageContents, StoreError> {
    use tcore_meta::sealed::{
        Checkpoint, HEADS_DIR, META_DIR, parse_checkpoint_name, parse_snapshot_name,
    };

    let metadata = mk.metadata_key();
    let mut proofs = 0usize;
    // Checkpoints: the newest revision per device.
    let mut newest: std::collections::BTreeMap<tcore_crypto::DeviceId, (u64, String)> =
        std::collections::BTreeMap::new();
    for e in list_or_empty(store, HEADS_DIR).await? {
        if e.kind != EntryKind::File {
            continue;
        }
        if let Some((device, revision)) = parse_checkpoint_name(&e.name)
            && newest.get(&device).is_none_or(|(r, _)| revision > *r)
        {
            newest.insert(device, (revision, e.name));
        }
    }
    for (device, (_, name)) in newest.into_iter().take(INSPECT_CHECKPOINTS) {
        let Some(bytes) = read_small(store, &format!("{HEADS_DIR}/{name}")).await? else {
            continue;
        };
        // Authentication is the proof; a checkpoint of a newer schema still proves it.
        let Ok(plain) = envelope::open(&metadata, &ObjectContext::Checkpoint { device }, &bytes)
        else {
            return Ok(StorageContents::Foreign);
        };
        if Checkpoint::decode(&plain).is_ok_and(|cp| cp.account != account || cp.device != device) {
            return Ok(StorageContents::Foreign);
        }
        proofs += 1;
    }
    // The manifest (no writer produces it in version 1, but a reader honours it).
    if let Some(bytes) = read_small(store, &format!("{META_DIR}/format.json")).await? {
        if tcore_format::manifest::decode(&mk.manifest_key(), &bytes).is_err() {
            return Ok(StorageContents::Foreign);
        }
        proofs += 1;
    }
    if proofs > 0 {
        return Ok(StorageContents::Own);
    }
    // Nothing proves ownership: any data at all is someone else's (or unprovable).
    let snapshots = list_or_empty(store, META_DIR).await?;
    if snapshots.iter().any(|e| e.kind == EntryKind::File && parse_snapshot_name(&e.name).is_some())
    {
        return Ok(StorageContents::Foreign);
    }
    let mut budget = INSPECT_LISTINGS;
    for dir in ["blobs", "packs", "thumbs"] {
        if any_file_below(store, dir, 2, &mut budget).await? {
            return Ok(StorageContents::Foreign);
        }
    }
    Ok(StorageContents::Empty)
}

async fn list_or_empty(
    store: &dyn BlobStore,
    dir: &str,
) -> Result<Vec<tcore_store::ListEntry>, StoreError> {
    match tcore_store::list_all(store, Lane::Interactive, &BlobPath::new(dir)?).await {
        Ok(v) => Ok(v),
        Err(StoreError::NotFound) => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// The whole object at `path` if it exists and is small; `None` if it is gone. An oversized
/// object is returned as empty bytes (it cannot authenticate, so it counts as not this
/// account's) without being read.
async fn read_small(store: &dyn BlobStore, path: &str) -> Result<Option<Vec<u8>>, StoreError> {
    let path = BlobPath::new(path)?;
    let st = match store.stat(Lane::Interactive, &path).await {
        Ok(st) => st,
        Err(StoreError::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    if st.size > INSPECT_MAX_BYTES {
        return Ok(Some(Vec::new()));
    }
    match store.read_range(Lane::Interactive, &path, ByteRange::new(0, st.size)).await {
        Ok(b) => Ok(Some(b.to_vec())),
        Err(StoreError::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether a file exists below `dir` within `depth` directory levels. When the listing budget
/// runs out before an answer, the directories that remain count as holding data (cautious).
async fn any_file_below(
    store: &dyn BlobStore,
    dir: &str,
    depth: usize,
    budget: &mut usize,
) -> Result<bool, StoreError> {
    let mut queue = vec![(dir.to_owned(), depth)];
    while let Some((d, left)) = queue.pop() {
        if *budget == 0 {
            return Ok(true);
        }
        *budget -= 1;
        let page = match store.list(Lane::Interactive, &BlobPath::new(d.as_str())?, None, 64).await
        {
            Ok(p) => p,
            Err(StoreError::NotFound) => continue,
            Err(e) => return Err(e),
        };
        for e in page.entries {
            // A file, a directory at the deepest level, a link or device: data.
            if e.kind == EntryKind::Dir && left > 0 {
                queue.push((format!("{d}/{}", e.name), left - 1));
            } else {
                return Ok(true);
            }
        }
        if page.next.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Where the drive's storage is (what the user types in), without credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageLocation {
    /// Host name of the Storage Box (or sub-account).
    pub host: String,
    /// SSH port (Storage Box: 23).
    pub port: u16,
    /// User name.
    pub user: String,
    /// Remote directory that holds the drive (`tdrive/v1` by default).
    pub root: String,
}

/// The complete storage connection of an account.
#[derive(Clone)]
pub(crate) struct ConnectionRecord {
    pub location: StorageLocation,
    /// Pinned SHA-256 host-key fingerprint.
    pub host_key: String,
    /// The account's SSH private key (OpenSSH text).
    pub private_key: Zeroizing<String>,
}

impl std::fmt::Debug for ConnectionRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConnectionRecord(<redacted>)")
    }
}

impl ConnectionRecord {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::new();
        w.u8(1);
        w.str("sftp");
        w.str(&self.location.host);
        w.u32(u32::from(self.location.port));
        w.str(&self.location.user);
        w.str(&self.location.root);
        w.str(&self.host_key);
        w.str(&self.private_key);
        Zeroizing::new(w.finish())
    }

    pub fn decode(b: &[u8]) -> AppResult<Self> {
        let bad = |_| AppError::Internal("storage connection record is malformed".into());
        let mut r = Reader::new(b);
        if r.u8().map_err(bad)? != 1 || r.str(16).map_err(bad)? != "sftp" {
            return Err(AppError::UpdateRequired);
        }
        let host = r.str(1024).map_err(bad)?;
        let port =
            u16::try_from(r.u32().map_err(bad)?).map_err(|_| AppError::Internal("port".into()))?;
        let user = r.str(1024).map_err(bad)?;
        let root = r.str(4096).map_err(bad)?;
        let host_key = r.str(256).map_err(bad)?;
        let private_key = Zeroizing::new(r.str(16 * 1024).map_err(bad)?);
        r.finish().map_err(bad)?;
        Ok(Self { location: StorageLocation { host, port, user, root }, host_key, private_key })
    }

    pub fn key(&self) -> AppResult<SftpKey> {
        SftpKey::from_openssh(&self.private_key, None).map_err(AppError::from)
    }

    pub fn sftp_config(
        &self,
        connections: (usize, usize),
        interactive_timeout: Duration,
    ) -> SftpConfig {
        let mut c = sftp_config(&self.location);
        c.host_key = HostKeyPolicy::Pinned(vec![self.host_key.clone()]);
        c.pool = PoolConfig {
            interactive_connections: connections.0.max(1),
            // 0: bulk work shares the interactive connection (an app extension).
            bulk_connections: connections.1,
            ..PoolConfig::default()
        };
        if connections.1 == 0 {
            // One connection for a process that comes and goes: do not hold it for long.
            c.pool.idle_timeout = Duration::from_secs(60);
        }
        // Interactive calls give up sooner than background work.
        c.pool.acquire_timeout = interactive_timeout.max(Duration::from_secs(1));
        c
    }
}

pub(crate) fn sftp_config(location: &StorageLocation) -> SftpConfig {
    let mut c = SftpConfig::new(location.host.clone(), location.user.clone());
    c.port = location.port;
    c.root.clone_from(&location.root);
    c
}

/// A new Ed25519 key for the account.
pub(crate) fn generate_key() -> AppResult<SftpKey> {
    let seed: Zeroizing<[u8; 32]> =
        Zeroizing::new(random_array(&mut OsRandom).map_err(|e| AppError::Internal(e.to_string()))?);
    SftpKey::ed25519_from_seed(&seed, "tdrive").map_err(AppError::from)
}

/// One step of the connection test (the design's onboarding screen).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionStep {
    /// The host name resolves and accepts TCP connections.
    HostFound,
    /// The SSH handshake succeeds and the host key is the trusted one.
    Ssh,
    /// The account accepts the key (or the password, while installing the key).
    SignIn,
    /// A test file can be written, read back and deleted in the drive directory.
    WriteTestFile,
}

/// Result of one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepOutcome {
    /// Passed.
    Passed,
    /// Failed with this error.
    Failed(AppError),
    /// Not run because an earlier step failed.
    Skipped,
}

/// One row of the connection test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepResult {
    /// Which step.
    pub step: ConnectionStep,
    /// How it went.
    pub outcome: StepOutcome,
    /// How long it took.
    pub duration: Duration,
}

/// The whole connection test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionReport {
    /// The four steps, in order.
    pub steps: Vec<StepResult>,
    /// Host-key fingerprint the server presented, if it got that far.
    pub host_key: Option<String>,
    /// The server computes SHA-256 itself (fast upload verification).
    pub remote_hash: bool,
    /// How the key was installed, if a password was given.
    pub key_installed: Option<KeyInstallMethod>,
}

impl ConnectionReport {
    /// Whether every step passed.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.steps.iter().all(|s| s.outcome == StepOutcome::Passed)
    }

    fn first_failure(&self) -> Option<AppError> {
        self.steps.iter().find_map(|s| match &s.outcome {
            StepOutcome::Failed(e) => Some(e.clone()),
            _ => None,
        })
    }

    pub(crate) fn into_result(self) -> AppResult<Self> {
        match self.first_failure() {
            None => Ok(self),
            Some(e) => Err(e),
        }
    }
}

/// What the server presents before anything is trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyInfo {
    /// SHA-256 fingerprint (`SHA256:…`) for the user to compare and confirm.
    pub fingerprint: String,
    /// Host found + SSH steps.
    pub steps: Vec<StepResult>,
}

/// Probes `location`: host found, SSH handshake, host-key fingerprint (trust on first use).
pub(crate) async fn probe(location: &StorageLocation) -> AppResult<HostKeyInfo> {
    let mut cfg = sftp_config(location);
    cfg.host_key = HostKeyPolicy::TrustOnFirstUse;
    match probe_host_key(&cfg).await {
        Ok(p) => Ok(HostKeyInfo {
            fingerprint: p.fingerprint,
            steps: vec![
                StepResult {
                    step: ConnectionStep::HostFound,
                    outcome: StepOutcome::Passed,
                    duration: p.connect_time,
                },
                StepResult {
                    step: ConnectionStep::Ssh,
                    outcome: StepOutcome::Passed,
                    duration: p.handshake_time,
                },
            ],
        }),
        Err((ProbeStage::Connect, e)) => Err(AppError::StorageUnreachable(describe(&e))),
        Err((ProbeStage::Handshake, e)) => Err(AppError::from(e)),
    }
}

fn describe(e: &StoreError) -> String {
    match e {
        StoreError::Timeout => "no answer".into(),
        StoreError::ConnectionLost(_) => "the host was not found or refused the connection".into(),
        other => other.code().to_owned(),
    }
}

/// Installs the account key with the password (used once and dropped). `home` holds `.ssh/`
/// (`""`: the login directory, a Storage Box).
pub(crate) async fn install_with_password(
    location: &StorageLocation,
    host_key: &str,
    password: Zeroizing<String>,
    key: &SftpKey,
    home: &str,
) -> AppResult<KeyInstallMethod> {
    let mut cfg = sftp_config(location);
    cfg.host_key = HostKeyPolicy::Pinned(vec![host_key.to_owned()]);
    let line = key.public_key_openssh().map_err(AppError::from)?;
    install_public_key(&cfg, KeyInstallAuth::Password(password), &line, home)
        .await
        .map_err(AppError::from)
}

/// Appends an OpenSSH public-key `line` (another key than the account key: the photo
/// gateway's) to the `authorized_keys` of `location`'s account, signing in with `auth`. `home`
/// holds `.ssh/` (`""`: the login directory).
pub(crate) async fn install_line(
    location: &StorageLocation,
    host_key: &str,
    auth: KeyInstallAuth,
    line: &str,
    home: &str,
) -> AppResult<KeyInstallMethod> {
    let mut cfg = sftp_config(location);
    cfg.host_key = HostKeyPolicy::Pinned(vec![host_key.to_owned()]);
    install_public_key(&cfg, auth, line, home).await.map_err(AppError::from)
}

/// Runs the connection test with the record's key: host found, SSH, sign in, write a test file.
pub(crate) async fn test_connection(record: &ConnectionRecord) -> ConnectionReport {
    let mut report = ConnectionReport {
        steps: Vec::new(),
        host_key: None,
        remote_hash: false,
        key_installed: None,
    };
    let push = |r: &mut ConnectionReport, step, outcome, duration| {
        r.steps.push(StepResult { step, outcome, duration });
    };
    // Host found + SSH (pinned key).
    let mut cfg = sftp_config(&record.location);
    cfg.host_key = HostKeyPolicy::Pinned(vec![record.host_key.clone()]);
    match probe_host_key(&cfg).await {
        Ok(p) => {
            report.host_key = Some(p.fingerprint);
            push(&mut report, ConnectionStep::HostFound, StepOutcome::Passed, p.connect_time);
            push(&mut report, ConnectionStep::Ssh, StepOutcome::Passed, p.handshake_time);
        }
        Err((stage, e)) => {
            let (first, rest): (StepOutcome, &[ConnectionStep]) = match stage {
                ProbeStage::Connect => (
                    StepOutcome::Failed(AppError::StorageUnreachable(describe(&e))),
                    &[ConnectionStep::Ssh, ConnectionStep::SignIn, ConnectionStep::WriteTestFile],
                ),
                ProbeStage::Handshake => {
                    push(
                        &mut report,
                        ConnectionStep::HostFound,
                        StepOutcome::Passed,
                        Duration::ZERO,
                    );
                    (
                        StepOutcome::Failed(AppError::from(e)),
                        &[ConnectionStep::SignIn, ConnectionStep::WriteTestFile],
                    )
                }
            };
            let failing = if stage == ProbeStage::Connect {
                ConnectionStep::HostFound
            } else {
                ConnectionStep::Ssh
            };
            push(&mut report, failing, first, Duration::ZERO);
            for s in rest {
                push(&mut report, *s, StepOutcome::Skipped, Duration::ZERO);
            }
            return report;
        }
    }
    // Sign in: one connection with the key; creates the drive directory if missing.
    let key = match record.key() {
        Ok(k) => k,
        Err(e) => {
            push(&mut report, ConnectionStep::SignIn, StepOutcome::Failed(e), Duration::ZERO);
            push(&mut report, ConnectionStep::WriteTestFile, StepOutcome::Skipped, Duration::ZERO);
            return report;
        }
    };
    cfg.pool =
        PoolConfig { interactive_connections: 1, bulk_connections: 1, ..PoolConfig::default() };
    let store = match SftpStore::new(cfg, key) {
        Ok(s) => s,
        Err(e) => {
            push(
                &mut report,
                ConnectionStep::SignIn,
                StepOutcome::Failed(e.into()),
                Duration::ZERO,
            );
            push(&mut report, ConnectionStep::WriteTestFile, StepOutcome::Skipped, Duration::ZERO);
            return report;
        }
    };
    let started = Instant::now();
    match store.connect().await {
        Ok(_) => push(&mut report, ConnectionStep::SignIn, StepOutcome::Passed, started.elapsed()),
        Err(e) => {
            push(
                &mut report,
                ConnectionStep::SignIn,
                StepOutcome::Failed(e.into()),
                started.elapsed(),
            );
            push(&mut report, ConnectionStep::WriteTestFile, StepOutcome::Skipped, Duration::ZERO);
            store.shutdown().await;
            return report;
        }
    }
    let started = Instant::now();
    let result = write_test_file(&store).await;
    report.remote_hash = matches!(result, Ok(true));
    push(
        &mut report,
        ConnectionStep::WriteTestFile,
        result.map_or_else(|e| StepOutcome::Failed(e.into()), |_| StepOutcome::Passed),
        started.elapsed(),
    );
    store.shutdown().await;
    report
}

/// Writes, reads back, hashes and deletes a small random file; returns whether the server
/// computes SHA-256 itself.
async fn write_test_file(store: &SftpStore) -> Result<bool, StoreError> {
    let mut rng = OsRandom;
    let mut data = vec![0u8; 4096];
    rng.fill(&mut data).map_err(|e| StoreError::Backend(e.to_string()))?;
    let name: [u8; 16] = random_array(&mut rng).map_err(|e| StoreError::Backend(e.to_string()))?;
    let path = BlobPath::new(format!(".tdrive-test-{}", tcore_meta::sealed::id_hex(&name)))?;
    let mut w = store.open_writer(Lane::Interactive, &path, WriteMode::CreateNew).await?;
    w.write(Bytes::from(data.clone())).await?;
    w.finish(true).await?;
    let back =
        store.read_range(Lane::Interactive, &path, ByteRange::new(0, data.len() as u64)).await;
    let hash = store.remote_sha256(Lane::Interactive, &path).await;
    let _ = store.delete(Lane::Interactive, &path).await;
    if back? != data.as_slice() {
        return Err(StoreError::IntegrityMismatch("the test file read back differently".into()));
    }
    Ok(matches!(hash, Ok(h) if h == tcore_store::Sha256Digest::of(&data)))
}

/// Opens the account's store with the pinned host key.
pub(crate) fn open_store(
    record: &ConnectionRecord,
    connections: (usize, usize),
    interactive_timeout: Duration,
) -> AppResult<(SftpStore, Arc<dyn BlobStore>)> {
    let cfg = record.sftp_config(connections, interactive_timeout);
    #[cfg(feature = "test-util")]
    let cfg = testing::tune(cfg);
    let store = SftpStore::new(cfg, record.key()?)?;
    let dynamic: Arc<dyn BlobStore> = Arc::new(store.clone());
    #[cfg(feature = "test-util")]
    let dynamic = testing::wrap(dynamic);
    Ok((store, dynamic))
}

/// `inspect` of `record`'s folder, or of `root` on the same storage, over one short-lived
/// connection with the pinned host key.
pub(crate) async fn inspect_record(
    record: &ConnectionRecord,
    root: Option<&str>,
    mk: &MasterKey,
    account: AccountId,
) -> AppResult<StorageContents> {
    let mut cfg = record.sftp_config((1, 1), Duration::from_secs(30));
    if let Some(root) = root {
        root.clone_into(&mut cfg.root);
    }
    let store = SftpStore::new(cfg, record.key()?)?;
    let result = inspect(&store, mk, account).await;
    store.shutdown().await;
    Ok(result?)
}

/// A folder on `record`'s storage for this account instead of one that holds foreign data:
/// the per-account folder ([`account_root`]) unless that is the one in use, else a sibling of
/// the current folder with a random suffix. Each candidate is inspected; the first that is
/// empty or this account's own is returned (the random one is in practice always empty).
pub(crate) async fn fresh_root(
    record: &ConnectionRecord,
    mk: &MasterKey,
    account: AccountId,
) -> AppResult<String> {
    let current = record.location.root.trim_end_matches('/').to_owned();
    let mut candidates = Vec::new();
    let preferred = account_root(account);
    if preferred != current {
        candidates.push(preferred);
    }
    for _ in 0..3 {
        let suffix: [u8; 4] =
            random_array(&mut OsRandom).map_err(|e| AppError::Internal(e.to_string()))?;
        let base = if current.is_empty() { DEFAULT_ROOT.to_owned() } else { current.clone() };
        let hex = suffix.iter().fold(String::new(), |mut h, b| {
            let _ = std::fmt::Write::write_fmt(&mut h, format_args!("{b:02x}"));
            h
        });
        candidates.push(format!("{base}-{hex}"));
    }
    for c in candidates {
        if inspect_record(record, Some(&c), mk, account).await? != StorageContents::Foreign {
            return Ok(c);
        }
    }
    Err(AppError::Internal("no free folder found on the storage".into()))
}

/// Test hooks (feature `test-util`, never in app builds).
#[cfg(feature = "test-util")]
pub mod testing {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, PoisonError, RwLock};

    use tcore_store::BlobStore;
    use tcore_store::sftp::SftpConfig;

    /// Wraps a profile's store when it starts.
    pub type StoreWrapper = dyn Fn(Arc<dyn BlobStore>) -> Arc<dyn BlobStore> + Send + Sync;

    static WRAPPER: RwLock<Option<Arc<StoreWrapper>>> = RwLock::new(None);
    static BULK_STREAMS: AtomicUsize = AtomicUsize::new(0);

    /// Streams per bulk connection of profiles started from now on (`None`: the default);
    /// benchmarks compare pool shapes with it.
    pub fn set_bulk_streams_per_connection(streams: Option<usize>) {
        BULK_STREAMS.store(streams.unwrap_or(0), Ordering::SeqCst);
    }

    pub(crate) fn tune(mut cfg: SftpConfig) -> SftpConfig {
        let n = BULK_STREAMS.load(Ordering::SeqCst);
        if n > 0 {
            cfg.pool.bulk_streams_per_connection = n;
        }
        cfg
    }

    /// Every profile started in this process from now on sees its store through `wrapper`
    /// (benchmarks: timing every storage call). `None` removes it.
    pub fn set_store_wrapper(wrapper: Option<Arc<StoreWrapper>>) {
        *WRAPPER.write().unwrap_or_else(PoisonError::into_inner) = wrapper;
    }

    pub(crate) fn wrap(store: Arc<dyn BlobStore>) -> Arc<dyn BlobStore> {
        match WRAPPER.read().unwrap_or_else(PoisonError::into_inner).as_ref() {
            Some(w) => w(store),
            None => store,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_round_trip_and_never_print_secrets() {
        let key = generate_key().unwrap();
        let r = ConnectionRecord {
            location: StorageLocation {
                host: "box.example".into(),
                port: 23,
                user: "u1".into(),
                root: DEFAULT_ROOT.into(),
            },
            host_key: "SHA256:abc".into(),
            private_key: key.to_openssh().unwrap(),
        };
        let back = ConnectionRecord::decode(&r.encode()).unwrap();
        assert_eq!(back.location, r.location);
        assert_eq!(back.host_key, r.host_key);
        assert_eq!(back.key().unwrap().fingerprint(), key.fingerprint());
        let dbg = format!("{back:?}");
        assert!(!dbg.contains("box.example") && !dbg.contains("PRIVATE"), "{dbg}");
        assert!(ConnectionRecord::decode(b"\x02").is_err());
    }

    #[test]
    fn a_connection_without_a_folder_keeps_the_one_it_replaces() {
        let acct = AccountId([0xab; 16]);
        let new = StorageLocation {
            host: "u1.example.org".into(),
            port: 23,
            user: "u1-sub1".into(),
            root: String::new(),
        };
        let old = StorageLocation {
            root: DEFAULT_ROOT.into(),
            host: "U1.example.org".into(),
            ..new.clone()
        };
        assert_eq!(
            default_root(Some(&old), &new, acct),
            DEFAULT_ROOT,
            "same storage account: its files stay reachable"
        );
        assert_eq!(default_root(None, &new, acct), account_root(acct));
        let other_user = StorageLocation { user: "u1-sub2".into(), ..old.clone() };
        assert_eq!(default_root(Some(&other_user), &new, acct), account_root(acct));
        let other_port = StorageLocation { port: 22, ..old };
        assert_eq!(default_root(Some(&other_port), &new, acct), account_root(acct));
    }

    #[test]
    fn account_roots_are_per_account_siblings_of_the_legacy_root() {
        let a = account_root(AccountId([0xab; 16]));
        assert_eq!(a, format!("tdrive/{}/v1", "ab".repeat(16)));
        assert_ne!(a, account_root(AccountId([0xcd; 16])));
        assert!(!a.starts_with(&format!("{DEFAULT_ROOT}/")), "never inside a 0.1.0 root");
    }

    mod inspection {
        use tcore_crypto::DeviceId;
        use tcore_meta::sealed::{Checkpoint, checkpoint_path, snapshot_path};
        use tcore_store::MemoryStore;

        use super::super::*;

        fn master(b: u8) -> MasterKey {
            MasterKey::from_bytes([b; 32])
        }

        async fn put(store: &MemoryStore, path: &str, data: Vec<u8>) {
            if let Some((dir, _)) = path.rsplit_once('/') {
                store
                    .create_dir_all(Lane::Interactive, &BlobPath::new(dir).unwrap())
                    .await
                    .unwrap();
            }
            let mut w = store
                .open_writer(Lane::Interactive, &BlobPath::new(path).unwrap(), WriteMode::CreateNew)
                .await
                .unwrap();
            w.write(Bytes::from(data)).await.unwrap();
            w.finish(true).await.unwrap();
        }

        fn checkpoint(
            mk: &MasterKey,
            account: AccountId,
            device: DeviceId,
            revision: u64,
        ) -> Vec<u8> {
            let cp = Checkpoint {
                account,
                device,
                revision,
                seq: 0,
                chain: [0; 32],
                counter: 0,
                written_ms: 1,
                leases: Vec::new(),
                retired: false,
            };
            cp.seal(&mk.metadata_key(), &mut OsRandom).unwrap()
        }

        const A: AccountId = AccountId([1; 16]);
        const B: AccountId = AccountId([2; 16]);

        #[tokio::test]
        async fn empty_own_and_foreign_folders() {
            let (mk_a, mk_b) = (master(1), master(2));
            // Nothing, or only empty directories and ignored names: empty.
            let s = MemoryStore::new();
            assert_eq!(inspect(&s, &mk_a, A).await.unwrap(), StorageContents::Empty);
            s.create_dir_all(Lane::Interactive, &BlobPath::new("blobs/ab/cd").unwrap())
                .await
                .unwrap();
            s.create_dir_all(Lane::Interactive, &BlobPath::new("meta/heads").unwrap())
                .await
                .unwrap();
            put(&s, "inbox/x.env", vec![1]).await;
            put(&s, ".tdrive-test-00", vec![1]).await;
            put(&s, "meta/heads/not-a-checkpoint", vec![1]).await;
            assert_eq!(inspect(&s, &mk_a, A).await.unwrap(), StorageContents::Empty);

            // A's checkpoints (two devices, an old revision too): A's own, B's foreign.
            let (d1, d2) = (DeviceId([7; 16]), DeviceId([8; 16]));
            put(&s, &checkpoint_path(d1, 1), checkpoint(&mk_a, A, d1, 1)).await;
            put(&s, &checkpoint_path(d1, 2), checkpoint(&mk_a, A, d1, 2)).await;
            put(&s, &checkpoint_path(d2, 5), checkpoint(&mk_a, A, d2, 5)).await;
            put(&s, "blobs/ab/cd/0123", vec![9; 64]).await;
            assert_eq!(inspect(&s, &mk_a, A).await.unwrap(), StorageContents::Own);
            assert_eq!(inspect(&s, &mk_b, B).await.unwrap(), StorageContents::Foreign);
            // B's key, but the checkpoint names account A: still not B's.
            assert_eq!(inspect(&s, &mk_a, B).await.unwrap(), StorageContents::Foreign);

            // One foreign checkpoint among A's own: foreign (the shared-folder case).
            let d3 = DeviceId([9; 16]);
            put(&s, &checkpoint_path(d3, 1), checkpoint(&mk_b, B, d3, 1)).await;
            assert_eq!(inspect(&s, &mk_a, A).await.unwrap(), StorageContents::Foreign);
        }

        #[tokio::test]
        async fn data_without_proof_is_foreign() {
            let mk = master(1);
            for path in ["blobs/ab/cd/0123", "packs/ab/0123", "thumbs/ab/0123"] {
                let s = MemoryStore::new();
                put(&s, path, vec![1]).await;
                assert_eq!(inspect(&s, &mk, A).await.unwrap(), StorageContents::Foreign, "{path}");
            }
            let s = MemoryStore::new();
            put(&s, &snapshot_path(3, tcore_crypto::ObjectId([4; 16])), vec![1]).await;
            assert_eq!(inspect(&s, &mk, A).await.unwrap(), StorageContents::Foreign);
            // A checkpoint that is not even a sealed object.
            let s = MemoryStore::new();
            put(&s, &checkpoint_path(DeviceId([7; 16]), 1), vec![0; 40]).await;
            assert_eq!(inspect(&s, &mk, A).await.unwrap(), StorageContents::Foreign);
        }

        #[tokio::test]
        async fn the_manifest_proves_or_disproves_ownership() {
            let (mk_a, mk_b) = (master(1), master(2));
            let m = tcore_format::manifest::Manifest::new(tcore_crypto::StorageId([5; 16]), 1);
            let s = MemoryStore::new();
            put(
                &s,
                "meta/format.json",
                tcore_format::manifest::encode(&mk_a.manifest_key(), &m).unwrap(),
            )
            .await;
            assert_eq!(inspect(&s, &mk_a, A).await.unwrap(), StorageContents::Own);
            assert_eq!(inspect(&s, &mk_b, B).await.unwrap(), StorageContents::Foreign);
        }
    }
}
