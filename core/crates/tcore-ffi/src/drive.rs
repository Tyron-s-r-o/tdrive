// SPDX-License-Identifier: Apache-2.0
//! The drive API for the apps: [`DriveProfile`] and its streams, generated from `tcore-app`.
//!
//! Ids cross the boundary as 32 lower-case hex digits. Every async call runs on the core
//! runtime; long ones take a [`CancelToken`] last.

// Every exported future is spawned onto the core runtime (`runtime::spawn`), which moves it to
// the heap; the size of the outer future does not matter.
#![allow(clippy::large_futures)]
// Exported signatures follow UniFFI: owned arguments, methods where Swift wants methods.
#![allow(clippy::needless_pass_by_value, clippy::unused_self)]

use std::path::PathBuf;
use std::sync::Arc;

use tcore_app::{AppError, Profile, ProfileConfig};
use tokio::sync::Mutex;

use crate::cancel::CancelToken;
use crate::runtime;

pub mod photos;
// Albums hidden from the Library.
pub mod album_hide;
/// Photo understanding and search.
pub mod understanding;
// Google Takeout import.
pub mod takeout;
// Shared albums between accounts.
pub mod spaces;
// Shared folders of tDrive.
pub mod folders;
// Share links (`src/shares.rs`): a child of this module so it can reach the profile.
#[path = "shares.rs"]
pub mod shares;
// Managed storage (`src/managed.rs`): a child of this module so it can reach the profile.
#[path = "managed.rs"]
pub mod managed;
// Pairing a TV by QR code: the TV's offer and the phone's approval.
pub mod pairing;
// Web access (`src/web.rs`): a child of this module so it can reach the profile.
#[path = "web.rs"]
pub mod web;

// ------------------------------------------------------------------------------------------
// Errors

/// Every failure of the drive API.
#[allow(missing_docs, reason = "variant fields are self-describing")]
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum DriveError {
    /// An argument was rejected before any work started.
    InvalidInput { reason: String },
    /// The profile is not signed in.
    NotSignedIn,
    /// Storage is not connected yet.
    StorageNotConnected,
    /// Already signed in.
    AlreadySignedIn,
    /// Wrong e-mail or password.
    InvalidCredentials,
    /// The e-mail code is wrong or expired.
    InvalidCode,
    /// The recovery phrase or code did not check out.
    InvalidRecovery { reason: String },
    /// The address is registered already.
    EmailTaken,
    /// Sign-up is closed.
    SignupClosed,
    /// Signed out (elsewhere, or the device was removed): sign in again.
    SessionExpired,
    /// Too many devices.
    DeviceLimit,
    /// Too many attempts.
    RateLimited { retry_after_secs: u64 },
    /// Server or network unreachable.
    Offline,
    /// The app must be updated.
    UpdateRequired,
    /// The server broke its protocol.
    ServerMisbehaved { reason: String },
    /// Not found.
    NotFound,
    /// Not possible in the current tree.
    Rejected { reason: String },
    /// The name is taken in the folder (by an item outside the trash, pending changes
    /// included); `name` as the core would store it.
    NameTaken { name: String },
    /// The item changed since it was read (gone, in the trash, not a file, another version).
    Changed,
    /// Sign-out would lose unsynchronised changes.
    UnsyncedChanges { count: u64 },
    /// The storage host is unreachable.
    StorageUnreachable { reason: String },
    /// The storage server's host key changed.
    HostKeyChanged { expected: String, actual: String },
    /// The storage refused the credentials.
    StorageAuthFailed,
    /// The storage is full.
    StorageFull,
    /// Integrity check failed.
    Integrity { reason: String },
    /// Another storage error.
    Storage { code: String, message: String },
    /// Synchronisation stopped (verification failure).
    Halted { reason: String },
    /// The storage folder already holds another account's data; nothing was saved. Connect
    /// again with `suggested_root` (a fresh folder on the same storage) as the location's root.
    StorageInUse { suggested_root: String },
    /// The profile directory is open already (in this process or another, such as an app
    /// extension): a profile can be open once at a time.
    ProfileInUse,
    /// A local file problem.
    LocalFile { reason: String },
    /// The keychain failed.
    Keychain { reason: String },
    /// Cancelled.
    Cancelled,
    /// A bug.
    Internal { reason: String },
    /// Share links: the call needs the account password (re-authentication) and none was
    /// given (the reader set-up; lengthening a link).
    PasswordRequired,
    /// Share links: this server does not serve links.
    SharesUnsupported,
    /// Share links: the server definitely refused (nothing was created). `code` is its error
    /// code: `share_reader_not_verified`, `too_many_shares`, `sharing_blocked`,
    /// `invalid_request`, `payload_too_large`, `share_exists`, `manifest_not_found`, …
    ShareRefused { code: String },
    /// Share links: the link expired.
    ShareExpired,
    /// Share links: the link was revoked.
    ShareRevoked,
    /// Share links: the operator removed the link (`reason`: `illegal_content`, `copyright`,
    /// `malware`, `abuse`, `terms`, `legal_order`, `other`, `account_blocked`).
    ShareRemoved { reason: String },
    /// Share links: no such link (unknown, or the key does not fit: indistinguishable).
    ShareNotFound,
    /// Share links: the link or its contents need a newer app.
    ShareNewerVersion,
    /// This device can only view the library: the profile was opened as
    /// [`ProfileRoleKind::Viewer`] (the Apple TV) and the call would change something.
    /// Nothing was done.
    ReadOnlyProfile,
    /// Pairing: the scanned text is not a TV's pairing code. Nothing was sent.
    PairingUnreadable,
    /// Pairing: the TV uses another server; `host` (`host[:port]` from its code) is shown as
    /// "This TV uses another server (host)". Nothing was sent.
    PairingWrongServer { host: String },
    /// Pairing: the typed code is wrong; `remaining` tries left. At `0` the TV's code was
    /// cancelled (the TV shows a new one).
    PairingCodeMismatch { remaining: u8 },
    /// Pairing: the TV's code expired, was cancelled or used, or the pairing is past this step:
    /// scan the TV's current code.
    PairingExpired,
    /// Pairing: another device is already adding this TV.
    PairingInUse,
    /// Pairing: this server cannot pair devices (it predates pairing).
    PairingUnavailable,
}

impl std::fmt::Display for DriveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for DriveError {}

impl From<uniffi::UnexpectedUniFFICallbackError> for DriveError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Keychain { reason: e.reason }
    }
}

impl From<AppError> for DriveError {
    fn from(e: AppError) -> Self {
        match e {
            AppError::InvalidInput(reason) => Self::InvalidInput { reason },
            AppError::NotSignedIn => Self::NotSignedIn,
            AppError::StorageNotConnected => Self::StorageNotConnected,
            AppError::AlreadySignedIn => Self::AlreadySignedIn,
            AppError::InvalidCredentials => Self::InvalidCredentials,
            AppError::InvalidCode => Self::InvalidCode,
            AppError::InvalidRecovery(reason) => Self::InvalidRecovery { reason },
            AppError::EmailTaken => Self::EmailTaken,
            AppError::SignupClosed => Self::SignupClosed,
            AppError::SessionExpired => Self::SessionExpired,
            AppError::DeviceLimit => Self::DeviceLimit,
            AppError::RateLimited { retry_after_secs } => Self::RateLimited { retry_after_secs },
            AppError::Offline => Self::Offline,
            AppError::UpdateRequired => Self::UpdateRequired,
            AppError::ServerMisbehaved(reason) => Self::ServerMisbehaved { reason },
            AppError::NotFound => Self::NotFound,
            AppError::Rejected(reason) => Self::Rejected { reason },
            AppError::NameTaken { name } => Self::NameTaken { name },
            AppError::Changed => Self::Changed,
            AppError::UnsyncedChanges { count } => Self::UnsyncedChanges { count },
            AppError::StorageUnreachable(reason) => Self::StorageUnreachable { reason },
            AppError::HostKeyChanged { expected, actual } => {
                Self::HostKeyChanged { expected, actual }
            }
            AppError::StorageAuthFailed => Self::StorageAuthFailed,
            AppError::StorageFull => Self::StorageFull,
            AppError::Integrity(reason) => Self::Integrity { reason },
            AppError::Storage { code, message } => Self::Storage { code, message },
            AppError::Halted(reason) => Self::Halted { reason },
            AppError::StorageInUse { suggested_root } => Self::StorageInUse { suggested_root },
            AppError::ProfileInUse => Self::ProfileInUse,
            AppError::LocalFile(reason) => Self::LocalFile { reason },
            AppError::SecretStore(reason) => Self::Keychain { reason },
            AppError::Cancelled => Self::Cancelled,
            AppError::PasswordRequired => Self::PasswordRequired,
            AppError::SharesUnsupported => Self::SharesUnsupported,
            AppError::ShareRefused { code } => Self::ShareRefused { code },
            AppError::ShareGone { state } if state == "expired" => Self::ShareExpired,
            AppError::ShareGone { state } if state == "revoked" => Self::ShareRevoked,
            AppError::ShareGone { state } => Self::ShareRefused { code: state },
            AppError::ShareRemoved { reason } => Self::ShareRemoved { reason },
            AppError::ShareNewerVersion => Self::ShareNewerVersion,
            AppError::ReadOnlyProfile => Self::ReadOnlyProfile,
            AppError::PairingUnreadable => Self::PairingUnreadable,
            AppError::PairingWrongServer { host } => Self::PairingWrongServer { host },
            AppError::PairingCodeMismatch { remaining } => Self::PairingCodeMismatch { remaining },
            AppError::PairingExpired => Self::PairingExpired,
            AppError::PairingInUse => Self::PairingInUse,
            AppError::PairingUnavailable => Self::PairingUnavailable,
            other => Self::Internal { reason: other.to_string() },
        }
    }
}

type R<T> = Result<T, DriveError>;

fn node(text: &str) -> R<tcore_app::NodeId> {
    tcore_app::tree::parse_node_id(text).map_err(DriveError::from)
}

fn hex(id: tcore_app::NodeId) -> String {
    tcore_app::tree::node_id_text(id)
}

fn hex16(b: &[u8; 16]) -> String {
    hex_bytes(b)
}

/// A version id from its text form (32 hex digits, as [`EntryRecord::version`]).
fn version_id(text: &str) -> R<tcore_crypto::FileId> {
    tcore_meta::sealed::parse_id_hex(&text.to_ascii_lowercase())
        .map(tcore_crypto::FileId)
        .ok_or_else(|| DriveError::InvalidInput { reason: "version id".into() })
}

/// Lower-case hex digits of `b`.
fn hex_bytes(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// An upload id of the photo gateway from its text form (a UUID, either case).
fn parse_upload_id(text: &str) -> R<tcore_app::UploadId> {
    text.parse().map_err(|_| DriveError::InvalidInput { reason: "upload id".into() })
}

/// How a source is opened: `no_symlinks` for a path another program named.
fn source_rule(no_symlinks: bool) -> tcore_app::SourceRule {
    if no_symlinks { tcore_app::SourceRule::NoSymlinks } else { tcore_app::SourceRule::Any }
}

async fn cancellable<T>(token: &CancelToken, f: impl Future<Output = R<T>>) -> R<T> {
    token.run(f).await.unwrap_or(Err(DriveError::Cancelled))
}

// ------------------------------------------------------------------------------------------
// Keychain

/// The app's keychain for one profile (Keychain on Apple platforms). Synchronous and quick;
/// called on core worker threads; never logs values.
#[uniffi::export(foreign)]
pub trait SecretStore: Send + Sync {
    /// The value of `key`, if any.
    ///
    /// # Errors
    ///
    /// The keychain failed.
    fn get(&self, key: String) -> Result<Option<Vec<u8>>, DriveError>;
    /// Stores `value` under `key`.
    ///
    /// # Errors
    ///
    /// The keychain failed.
    fn set(&self, key: String, value: Vec<u8>) -> Result<(), DriveError>;
    /// Removes `key` (absent is fine).
    ///
    /// # Errors
    ///
    /// The keychain failed.
    fn delete(&self, key: String) -> Result<(), DriveError>;
}

struct Keychain(Arc<dyn SecretStore>);

impl std::fmt::Debug for Keychain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keychain")
    }
}

fn secret_err(e: &DriveError) -> tcore_app::SecretError {
    tcore_app::SecretError(format!("{e:?}"))
}

impl tcore_app::SecretStore for Keychain {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, tcore_app::SecretError> {
        self.0.get(key.to_owned()).map_err(|e| secret_err(&e))
    }
    fn set(&self, key: &str, value: &[u8]) -> Result<(), tcore_app::SecretError> {
        self.0.set(key.to_owned(), value.to_vec()).map_err(|e| secret_err(&e))
    }
    fn delete(&self, key: &str) -> Result<(), tcore_app::SecretError> {
        self.0.delete(key.to_owned()).map_err(|e| secret_err(&e))
    }
}

// ------------------------------------------------------------------------------------------
// Records

/// The platform reported to the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PlatformKind {
    /// macOS.
    Macos,
    /// iOS / iPadOS.
    Ios,
    /// Android.
    Android,
    /// Windows.
    Windows,
    /// Apple TV. Reported to the server as `other` until the server knows `tvos`.
    Tvos,
}

impl From<PlatformKind> for tcore_app::Platform {
    fn from(kind: PlatformKind) -> Self {
        match kind {
            PlatformKind::Macos => Self::Macos,
            PlatformKind::Ios => Self::Ios,
            PlatformKind::Android => Self::Android,
            PlatformKind::Windows => Self::Windows,
            PlatformKind::Tvos => Self::Other,
        }
    }
}

/// What a profile may do with the account (META-MODEL §11). Fixed per profile directory: a
/// signed-in directory opened with the other role refuses to start (`Rejected`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, uniffi::Enum)]
pub enum ProfileRoleKind {
    /// An ordinary device: reads and changes the library.
    #[default]
    Full,
    /// A read-only device (the Apple TV): reads and verifies the account but never changes
    /// it; every changing call returns [`DriveError::ReadOnlyProfile`].
    Viewer,
}

impl From<ProfileRoleKind> for tcore_app::ProfileRole {
    fn from(kind: ProfileRoleKind) -> Self {
        match kind {
            ProfileRoleKind::Full => Self::Full,
            ProfileRoleKind::Viewer => Self::Viewer,
        }
    }
}

/// What a profile needs besides its directory and keychain.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProfileSettings {
    /// Server base URL.
    pub server_url: String,
    /// Platform.
    pub platform: PlatformKind,
    /// App version `MAJOR.MINOR.PATCH`.
    pub app_version: String,
    /// The app install's random 32-byte secret (kept once per app in the Keychain), sent at
    /// sign-in so the server replaces this install's earlier device. `None`: it adds one.
    #[uniffi(default = None)]
    pub install_secret: Option<Vec<u8>>,
    /// Memory and connection tuning (`None`: today's defaults; an app extension passes a small
    /// footprint).
    #[uniffi(default = None)]
    pub tuning: Option<ProfileTuning>,
    /// The profile's role (`None`: [`ProfileRoleKind::Full`]). Optional so existing Kotlin and
    /// C# callers keep compiling: UniFFI has no enum-variant record defaults.
    #[uniffi(default = None)]
    pub role: Option<ProfileRoleKind>,
}

/// Memory and connection tuning of a profile. Every field `None` keeps the default.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct ProfileTuning {
    /// Worker threads of the core's runtime (process-wide, 1…4; default 2–4 by CPU count).
    /// Takes effect only when this is the first use of the core in the process
    /// ([`configure_runtime`] sets it explicitly).
    #[uniffi(default = None)]
    pub max_worker_threads: Option<u8>,
    /// Decrypted 1 MiB blocks a file reader keeps (default 8).
    #[uniffi(default = None)]
    pub reader_cache_blocks: Option<u32>,
    /// Thumbnail cache on disk, bytes (default 64 MiB).
    #[uniffi(default = None)]
    pub thumbnail_cache_bytes: Option<u64>,
    /// Storage connections of the interactive lane (default 1, at least 1).
    #[uniffi(default = None)]
    pub interactive_connections: Option<u8>,
    /// Storage connections of the bulk lane (default 2; 0: bulk work shares the interactive
    /// connection, and idle connections close after 60 s).
    #[uniffi(default = None)]
    pub bulk_connections: Option<u8>,
    /// Keep the WebSocket open for live changes (default `true`; `false`: new changes are
    /// fetched on `sync_now` and every few minutes).
    #[uniffi(default = None)]
    pub websocket: Option<bool>,
    /// SQLite page cache per database connection, KiB (default 2048).
    #[uniffi(default = None)]
    pub sqlite_cache_kib: Option<u32>,
}

/// The core configuration for `settings`.
fn profile_config(settings: ProfileSettings) -> R<ProfileConfig> {
    let platform = tcore_app::Platform::from(settings.platform);
    let install_secret = settings
        .install_secret
        .as_deref()
        .map(tcore_app::InstallSecret::from_bytes)
        .transpose()
        .map_err(|e| DriveError::InvalidInput { reason: e.to_string() })?;
    let mut config = ProfileConfig::new(settings.server_url, platform, settings.app_version);
    config.install_secret = install_secret;
    config.role = settings.role.unwrap_or_default().into();
    if let Some(t) = settings.tuning {
        if let Some(n) = t.reader_cache_blocks {
            config.reader_cache_blocks = (n as usize).max(1);
        }
        if let Some(n) = t.thumbnail_cache_bytes {
            config.thumbnail_cache_bytes = n;
        }
        if let Some(n) = t.interactive_connections {
            config.connections.0 = usize::from(n).max(1);
        }
        if let Some(n) = t.bulk_connections {
            config.connections.1 = usize::from(n);
        }
        if let Some(on) = t.websocket {
            config.websocket = on;
        }
        config.sqlite_cache_kib = t.sqlite_cache_kib.or(config.sqlite_cache_kib);
    }
    Ok(config)
}

/// Applies `settings`' runtime worker count if the runtime has not started yet (the first use
/// of the core in the process wins).
fn configure_runtime_from(settings: &ProfileSettings) {
    if let Some(n) = settings.tuning.as_ref().and_then(|t| t.max_worker_threads) {
        let _ = runtime::configure(usize::from(n));
    }
}

/// Sets the worker threads of the core's runtime (1…4) before the core is first used in this
/// process (an app extension: 1). The default is 2–4 by CPU count.
///
/// # Errors
///
/// [`DriveError::InvalidInput`] when the runtime already runs with another count.
#[uniffi::export]
pub fn configure_runtime(max_workers: u8) -> R<()> {
    runtime::configure(usize::from(max_workers)).map_err(|running| DriveError::InvalidInput {
        reason: format!("the core runtime already runs with {running} worker threads"),
    })
}

/// Worker threads of the core's runtime, `None` before the core is first used.
#[uniffi::export]
#[must_use]
pub fn runtime_worker_threads() -> Option<u8> {
    runtime::started_workers().map(|n| u8::try_from(n).unwrap_or(u8::MAX))
}

/// Changes since an anchor ([`DriveProfile::changes_since`]).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ChangeSetRecord {
    /// Items created or changed (also restored from the trash), with their current state.
    pub updated: Vec<EntryRecord>,
    /// Ids of items deleted, purged or moved to the trash.
    pub removed: Vec<String>,
    /// The anchor to ask from next.
    pub next: u64,
    /// More changes follow: ask again from `next` at once.
    pub more: bool,
    /// The anchor expired: enumerate everything, then continue from `next`.
    pub expired: bool,
}

impl From<tcore_app::ChangeSet> for ChangeSetRecord {
    fn from(c: tcore_app::ChangeSet) -> Self {
        Self {
            updated: c.updated.into_iter().map(EntryRecord::from).collect(),
            removed: c.removed.into_iter().map(hex).collect(),
            next: c.next,
            more: c.more,
            expired: c.expired,
        }
    }
}

impl std::fmt::Debug for ProfileSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileSettings")
            .field("server_url", &self.server_url)
            .field("platform", &self.platform)
            .field("app_version", &self.app_version)
            .field("install_secret", &self.install_secret.as_ref().map(|_| "<redacted>"))
            .field("tuning", &self.tuning)
            .field("role", &self.role)
            .finish()
    }
}

/// Account state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AccountStateKind {
    /// No account.
    SignedOut,
    /// Signed in, storage not connected.
    NeedsStorage,
    /// Usable.
    Ready,
}

impl From<tcore_app::AccountState> for AccountStateKind {
    fn from(s: tcore_app::AccountState) -> Self {
        match s {
            tcore_app::AccountState::SignedOut => Self::SignedOut,
            tcore_app::AccountState::NeedsStorage => Self::NeedsStorage,
            tcore_app::AccountState::Ready => Self::Ready,
        }
    }
}

/// Sync state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncStateKind {
    /// Not running.
    Stopped,
    /// Up to date.
    Idle,
    /// Working.
    Syncing,
    /// Unreachable; changes kept.
    Offline,
    /// Stopped by a verification failure.
    Halted,
}

/// Kind of a verification failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum VerificationKind {
    /// Different histories (fork).
    Fork,
    /// Rollback or withheld changes.
    Rollback,
    /// Authentication failure (tampering).
    Tampering,
    /// This device's data is older than its own history.
    LocalStateRolledBack,
    /// The server broke its protocol.
    ProtocolViolation,
    /// Data of a newer app.
    NeedsUpdate,
    /// The storage folder holds another account's data: move it out, then `retry_sync`.
    ForeignData,
}

/// A problem to show.
#[allow(missing_docs, reason = "variant fields are self-describing")]
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ProblemRecord {
    /// Verification failed; remote changes stopped.
    VerificationFailed { kind: VerificationKind, code: String, message: String },
    /// Signed out remotely.
    SignedOutRemotely,
    /// The storage host key changed.
    StorageHostKeyChanged,
    /// The storage refused the key.
    StorageAuthFailed,
    /// The storage is full.
    StorageFull,
    /// Update required.
    UpdateRequired,
}

/// Status of a profile.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct StatusRecord {
    /// Account state.
    pub account: AccountStateKind,
    /// Sync state.
    pub sync: SyncStateKind,
    /// Problems, most important first.
    pub problems: Vec<ProblemRecord>,
    /// The app reported a usable network.
    pub online: bool,
    /// Live connection to the server.
    pub server_connected: bool,
    /// Applied position of the log.
    pub applied_seq: u64,
    /// Server head.
    pub server_head: u64,
    /// Unsynchronised local changes.
    pub pending_changes: u64,
    /// Blobs waiting for upload.
    pub pending_uploads: u64,
    /// Open storage connections.
    pub storage_connections: u32,
    /// When the server session expires unless used (unix seconds; the server slides it on use).
    pub session_expires_at: Option<u64>,
    /// Uploads the photo gateway announced as stored since the profile opened (a change means:
    /// list them with `gateway_uploads`).
    pub gateway_uploads_stored: u64,
    /// A viewer profile stopped every storage access because no authenticated request to the
    /// server succeeded for 24 hours (the app says "Can't reach the
    /// server"; `sync` is then `Offline`). Resumes by itself once a request succeeds. Always
    /// `false` for a full profile and when signed out. Read when the status is produced.
    #[uniffi(default = false)]
    pub server_contact_lost: bool,
}

impl From<tcore_app::Status> for StatusRecord {
    fn from(s: tcore_app::Status) -> Self {
        use tcore_app::{Problem, SyncState, VerificationFailure as V};
        Self {
            account: s.account.into(),
            sync: match s.sync {
                SyncState::Stopped => SyncStateKind::Stopped,
                SyncState::Idle => SyncStateKind::Idle,
                SyncState::Syncing => SyncStateKind::Syncing,
                SyncState::Offline => SyncStateKind::Offline,
                SyncState::Halted => SyncStateKind::Halted,
            },
            problems: s
                .problems
                .into_iter()
                .map(|p| match p {
                    Problem::VerificationFailed { kind, code, message } => {
                        ProblemRecord::VerificationFailed {
                            kind: match kind {
                                V::Fork => VerificationKind::Fork,
                                V::Rollback => VerificationKind::Rollback,
                                V::Tampering => VerificationKind::Tampering,
                                V::LocalStateRolledBack => VerificationKind::LocalStateRolledBack,
                                V::ProtocolViolation => VerificationKind::ProtocolViolation,
                                V::NeedsUpdate => VerificationKind::NeedsUpdate,
                                V::ForeignData => VerificationKind::ForeignData,
                            },
                            code,
                            message,
                        }
                    }
                    Problem::SignedOutRemotely => ProblemRecord::SignedOutRemotely,
                    Problem::StorageHostKeyChanged => ProblemRecord::StorageHostKeyChanged,
                    Problem::StorageAuthFailed => ProblemRecord::StorageAuthFailed,
                    Problem::StorageFull => ProblemRecord::StorageFull,
                    Problem::UpdateRequired => ProblemRecord::UpdateRequired,
                })
                .collect(),
            online: s.online,
            server_connected: s.server_connected,
            applied_seq: s.applied_seq,
            server_head: s.server_head,
            pending_changes: s.pending_changes,
            pending_uploads: s.pending_uploads,
            storage_connections: s.storage_connections,
            session_expires_at: s.session_expires_at,
            gateway_uploads_stored: s.gateway_uploads_stored,
            // Not part of `tcore_app::Status`: filled in by `status_record`.
            server_contact_lost: false,
        }
    }
}

/// `status` as a record, with the profile's `server_contact_lost` (kept by the profile, not in
/// `tcore_app::Status`).
fn status_record(profile: &Profile, status: tcore_app::Status) -> StatusRecord {
    StatusRecord { server_contact_lost: profile.server_contact_lost(), ..status.into() }
}

/// One item of the drive.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EntryRecord {
    /// Id (32 hex digits).
    pub id: String,
    /// Parent folder id.
    pub parent: String,
    /// Name.
    pub name: String,
    /// Folder or file.
    pub is_folder: bool,
    /// Size of the current version.
    pub size: Option<u64>,
    /// Modification time (unix ms): a file's current version; a folder's last change to itself
    /// or its entries. `None` if not known.
    pub modified_ms: Option<u64>,
    /// Current version id.
    pub version: Option<String>,
    /// Moved to the trash itself.
    pub trashed: bool,
    /// For a conflict copy: the original's id.
    pub conflict_of: Option<String>,
    /// Files: SHA-256 of the current version's plaintext (32 bytes), when its uploader recorded
    /// one for exactly this version (`tdrive.sha256`, format revision 5).
    pub content_sha256: Option<Vec<u8>>,
    /// Files: this device's new file or new version whose content has not reached the storage.
    pub uploading: bool,
}

impl From<tcore_app::Entry> for EntryRecord {
    fn from(e: tcore_app::Entry) -> Self {
        Self {
            id: hex(e.id),
            parent: hex(e.parent),
            name: e.name,
            is_folder: e.kind == tcore_app::EntryKind::Folder,
            size: e.size,
            modified_ms: e.modified_ms,
            version: e.version.map(|v| hex16(v.as_bytes())),
            trashed: e.trashed,
            conflict_of: e.conflict_of.map(hex),
            content_sha256: e.content_sha256.map(|d| d.to_vec()),
            uploading: e.uploading,
        }
    }
}

/// An item that holds one of the names [`DriveProfile::match_names`] was asked about.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NameMatchRecord {
    /// Index of the name in the request.
    pub index: u32,
    /// The item.
    pub entry: EntryRecord,
}

/// Sort key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SortKind {
    /// Name.
    Name,
    /// Size.
    Size,
    /// Modification time.
    Modified,
}

/// Listing options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct ListOptionsRecord {
    /// Sort key.
    pub sort: SortKind,
    /// Ascending.
    pub ascending: bool,
    /// Folders first.
    pub folders_first: bool,
    /// Entries to skip.
    pub offset: u64,
    /// Most entries (0 = all).
    pub limit: u64,
}

impl From<ListOptionsRecord> for tcore_app::ListOptions {
    fn from(o: ListOptionsRecord) -> Self {
        Self {
            sort: match o.sort {
                SortKind::Name => tcore_app::SortKey::Name,
                SortKind::Size => tcore_app::SortKey::Size,
                SortKind::Modified => tcore_app::SortKey::Modified,
            },
            ascending: o.ascending,
            folders_first: o.folders_first,
            offset: usize::try_from(o.offset).unwrap_or(usize::MAX),
            limit: usize::try_from(o.limit).unwrap_or(usize::MAX),
        }
    }
}

/// A page of a listing.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PageRecord {
    /// Entries.
    pub entries: Vec<EntryRecord>,
    /// Total in the folder.
    pub total: u64,
}

impl From<tcore_app::Page> for PageRecord {
    fn from(p: tcore_app::Page) -> Self {
        Self { entries: p.entries.into_iter().map(Into::into).collect(), total: p.total as u64 }
    }
}

/// Changes of a watched folder.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FolderChangesRecord {
    /// Whole folder in `added`.
    pub reset: bool,
    /// New entries.
    pub added: Vec<EntryRecord>,
    /// Changed entries.
    pub changed: Vec<EntryRecord>,
    /// Ids that left.
    pub removed: Vec<String>,
    /// The folder itself is gone.
    pub gone: bool,
}

/// Where the storage is.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct StorageLocationRecord {
    /// Host.
    pub host: String,
    /// Port (Storage Box: 23).
    pub port: u16,
    /// User.
    pub user: String,
    /// Directory of the drive. Empty: this account's own folder, `tdrive/<account id>/v1`
    /// (connections made before 0.1.1 keep `tdrive/v1`).
    pub root: String,
}

impl From<StorageLocationRecord> for tcore_app::StorageLocation {
    fn from(l: StorageLocationRecord) -> Self {
        Self { host: l.host, port: l.port, user: l.user, root: l.root }
    }
}

/// A step of the connection test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ConnectionStepKind {
    /// Host found.
    HostFound,
    /// SSH handshake and host key.
    Ssh,
    /// Sign in with the key.
    SignIn,
    /// Write a test file.
    WriteTestFile,
}

/// One row of the connection test.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct StepRecord {
    /// Step.
    pub step: ConnectionStepKind,
    /// Passed.
    pub passed: bool,
    /// Not run.
    pub skipped: bool,
    /// Why it failed.
    pub failure: Option<String>,
    /// Duration in milliseconds.
    pub millis: u64,
}

/// Result of the connection test.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ConnectionReportRecord {
    /// Steps in order.
    pub steps: Vec<StepRecord>,
    /// Host key presented.
    pub host_key: Option<String>,
    /// The server computes SHA-256 itself.
    pub remote_hash: bool,
}

fn step_kind(s: tcore_app::ConnectionStep) -> ConnectionStepKind {
    match s {
        tcore_app::ConnectionStep::HostFound => ConnectionStepKind::HostFound,
        tcore_app::ConnectionStep::Ssh => ConnectionStepKind::Ssh,
        tcore_app::ConnectionStep::SignIn => ConnectionStepKind::SignIn,
        tcore_app::ConnectionStep::WriteTestFile => ConnectionStepKind::WriteTestFile,
    }
}

fn step(s: tcore_app::StepResult) -> StepRecord {
    let (passed, skipped, failure) = match s.outcome {
        tcore_app::StepOutcome::Passed => (true, false, None),
        tcore_app::StepOutcome::Skipped => (false, true, None),
        tcore_app::StepOutcome::Failed(e) => (false, false, Some(e.to_string())),
    };
    StepRecord {
        step: step_kind(s.step),
        passed,
        skipped,
        failure,
        millis: u64::try_from(s.duration.as_millis()).unwrap_or(u64::MAX),
    }
}

impl From<tcore_app::ConnectionReport> for ConnectionReportRecord {
    fn from(r: tcore_app::ConnectionReport) -> Self {
        Self {
            steps: r.steps.into_iter().map(step).collect(),
            host_key: r.host_key,
            remote_hash: r.remote_hash,
        }
    }
}

/// The host key to confirm, with the first two steps.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HostKeyRecord {
    /// SHA-256 fingerprint.
    pub fingerprint: String,
    /// Host found + SSH.
    pub steps: Vec<StepRecord>,
}

/// A device of the account.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceRecord {
    /// Id.
    pub id: String,
    /// Name.
    pub name: Option<String>,
    /// Platform.
    pub platform: String,
    /// Signed in at (unix seconds).
    pub created_at: i64,
    /// Last use (day number).
    pub last_seen_day: i64,
    /// This device.
    pub current: bool,
    /// What the device may do: [`DeviceRoleKind::Viewer`] for a paired TV (it only reads).
    pub role: DeviceRoleKind,
}

/// What a device may do on the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DeviceRoleKind {
    /// Everything (phones, computers).
    Full,
    /// Read only (a paired Apple TV, or a viewer's e-mail sign-in).
    Viewer,
}

impl From<tcore_app::DeviceRole> for DeviceRoleKind {
    fn from(role: tcore_app::DeviceRole) -> Self {
        match role {
            tcore_app::DeviceRole::Full => Self::Full,
            tcore_app::DeviceRole::Viewer => Self::Viewer,
        }
    }
}

/// State of a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TransferStateKind {
    /// Waiting.
    Queued,
    /// Moving bytes.
    Running,
    /// Being verified.
    Verifying,
    /// Paused.
    Paused,
    /// Waiting to retry.
    Retrying,
    /// Done.
    Done,
    /// Gave up.
    Failed,
    /// Cancelled.
    Cancelled,
}

/// A transfer.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct TransferRecord {
    /// Id.
    pub id: u64,
    /// Upload (else download).
    pub upload: bool,
    /// The file's id.
    pub node: Option<String>,
    /// Display name.
    pub name: String,
    /// Part index of a multi-part file.
    pub part_index: Option<u32>,
    /// Part count.
    pub part_count: Option<u32>,
    /// State.
    pub state: TransferStateKind,
    /// Failure message (failed) or retry attempt (retrying).
    pub detail: Option<String>,
    /// Bytes moved.
    pub bytes_done: u64,
    /// Bytes total.
    pub bytes_total: u64,
    /// Rate (bytes/s).
    pub bytes_per_sec: f64,
    /// Time left (s).
    pub eta_secs: Option<f64>,
}

impl From<tcore_app::TransferInfo> for TransferRecord {
    fn from(t: tcore_app::TransferInfo) -> Self {
        use tcore_app::TransferState as S;
        let (state, detail) = match t.state {
            S::Queued => (TransferStateKind::Queued, None),
            S::Running => (TransferStateKind::Running, None),
            S::Verifying => (TransferStateKind::Verifying, None),
            S::Paused => (TransferStateKind::Paused, None),
            S::Retrying { attempt } => {
                (TransferStateKind::Retrying, Some(format!("attempt {attempt}")))
            }
            S::Done => (TransferStateKind::Done, None),
            S::Failed { code, message } => {
                (TransferStateKind::Failed, Some(format!("{code}: {message}")))
            }
            S::Cancelled => (TransferStateKind::Cancelled, None),
        };
        Self {
            id: t.id,
            upload: t.kind == tcore_app::TransferKind::Upload,
            node: t.node.map(hex),
            name: t.name,
            part_index: t.part.map(|p| p.0),
            part_count: t.part.map(|p| p.1),
            state,
            detail,
            bytes_done: t.bytes_done,
            bytes_total: t.bytes_total,
            bytes_per_sec: t.bytes_per_sec,
            eta_secs: t.eta.map(|d| d.as_secs_f64()),
        }
    }
}

/// A started export.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ExportRecord {
    /// Export id.
    pub id: String,
    /// Its transfers.
    pub transfers: Vec<u64>,
}

/// A thumbnail.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ThumbnailRecord {
    /// Version it was made for.
    pub version: String,
    /// Image bytes.
    pub bytes: Vec<u8>,
}

/// Thumbnails no file names any more (reported, not deleted).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ThumbnailGarbageRecord {
    /// How many.
    pub count: u64,
    /// Their size in bytes.
    pub bytes: u64,
}

/// Storage capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct SpaceRecord {
    /// Total bytes.
    pub total: u64,
    /// Free bytes.
    pub free: u64,
    /// Used bytes.
    pub used: u64,
}

/// One entry of a profile's local diagnostics log.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DiagnosticEntryRecord {
    /// When (unix ms).
    pub at_ms: u64,
    /// What happened (`upload_failed`, `staging_removed`).
    pub kind: String,
    /// Ids, codes and ages; never file names or paths.
    pub detail: String,
}

/// What the account's own tree holds (on a sub-account [`SpaceRecord`] is the whole box).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct TreeUsageRecord {
    /// Files and folders of the drive outside the trash (the photo library not included).
    pub items: u64,
    /// Bytes of the drive's files outside the trash.
    pub file_bytes: u64,
    /// Bytes of the files in the trash, inside trashed folders too.
    pub trash_bytes: u64,
    /// Bytes of the photo library's files.
    pub library_bytes: u64,
    /// Of `file_bytes`: content not on the storage yet (upload queued, running, paused or
    /// retrying).
    pub file_pending_bytes: u64,
    /// Of `library_bytes`: content not on the storage yet.
    pub library_pending_bytes: u64,
    /// Files counted in `file_pending_bytes`.
    pub file_pending_count: u64,
    /// Files counted in `library_pending_bytes`.
    pub library_pending_count: u64,
}

/// What still fits on the storage ([`DriveProfile::storage_room`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct StorageRoomRecord {
    /// Capacity (managed storage: the quota).
    pub total: u64,
    /// Stored now.
    pub used: u64,
    /// On this device only, waiting for its upload.
    pub waiting: u64,
    /// Left once everything that waits is stored.
    pub free: u64,
    /// The storage is full: uploads wait and new content is refused.
    pub full: bool,
}

/// What an item holds, for "Get Info" ([`DriveProfile::folder_usage`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FolderUsageRecord {
    /// Files (a file counts itself).
    pub files: u64,
    /// Folders below the item (the item itself not counted).
    pub folders: u64,
    /// Bytes of the files' current versions.
    pub bytes: u64,
    /// Of `files`: this device's content not on the storage yet.
    pub uploading_files: u64,
    /// Of `bytes`: the uploading files' bytes.
    pub uploading_bytes: u64,
}

impl From<tcore_app::FolderUsage> for FolderUsageRecord {
    fn from(u: tcore_app::FolderUsage) -> Self {
        Self {
            files: u.files,
            folders: u.folders,
            bytes: u.bytes,
            uploading_files: u.uploading_files,
            uploading_bytes: u.uploading_bytes,
        }
    }
}

/// Where an upload's content belongs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UploadOriginKind {
    /// Files of the drive.
    Drive,
    /// The photo library.
    Photos,
}

impl From<UploadOriginKind> for tcore_app::UploadOrigin {
    fn from(o: UploadOriginKind) -> Self {
        match o {
            UploadOriginKind::Drive => Self::Drive,
            UploadOriginKind::Photos => Self::Photos,
        }
    }
}

/// Which origins' uploads are paused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct UploadPauseRecord {
    /// The drive's uploads are paused.
    pub drive: bool,
    /// The photo library's uploads are paused.
    pub photos: bool,
}

impl From<tcore_app::TreeUsage> for TreeUsageRecord {
    fn from(u: tcore_app::TreeUsage) -> Self {
        Self {
            items: u.items,
            file_bytes: u.file_bytes,
            trash_bytes: u.trash_bytes,
            library_bytes: u.library_bytes,
            file_pending_bytes: u.file_pending_bytes,
            library_pending_bytes: u.library_pending_bytes,
            file_pending_count: u.file_pending_count,
            library_pending_count: u.library_pending_count,
        }
    }
}

// ------------------------------------------------------------------------------------------
// Photo gateway records (hashes as 64 lower-case hex digits, upload ids as UUID text, times as
// unix seconds)

/// How the gateway treats the bytes of an upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UploadModeKind {
    /// Plaintext in, sealed to the account's key on receipt ("automatic").
    SealOnReceipt,
    /// tDrive objects in, forwarded untouched ("encrypted on device").
    Ciphertext,
}

impl From<tcore_app::UploadMode> for UploadModeKind {
    fn from(m: tcore_app::UploadMode) -> Self {
        match m {
            tcore_app::UploadMode::SealOnReceipt => Self::SealOnReceipt,
            tcore_app::UploadMode::Ciphertext => Self::Ciphertext,
        }
    }
}

impl From<UploadModeKind> for tcore_app::UploadMode {
    fn from(m: UploadModeKind) -> Self {
        match m {
            UploadModeKind::SealOnReceipt => Self::SealOnReceipt,
            UploadModeKind::Ciphertext => Self::Ciphertext,
        }
    }
}

/// Where an upload is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UploadStateKind {
    /// The body is still arriving (or paused, resumable).
    Receiving,
    /// Complete on the gateway, waiting for delivery.
    Received,
    /// Being written to the box.
    Transferring,
    /// Every blob is on the box: adopt it, then forget it.
    Stored,
    /// Given up (see `last_error`).
    Failed,
    /// Cancelled.
    Cancelled,
}

impl From<tcore_app::UploadState> for UploadStateKind {
    fn from(s: tcore_app::UploadState) -> Self {
        use tcore_app::UploadState as S;
        match s {
            S::Receiving => Self::Receiving,
            S::Received => Self::Received,
            S::Transferring => Self::Transferring,
            S::Stored => Self::Stored,
            S::Failed => Self::Failed,
            S::Cancelled => Self::Cancelled,
        }
    }
}

impl From<UploadStateKind> for tcore_app::UploadState {
    fn from(s: UploadStateKind) -> Self {
        match s {
            UploadStateKind::Receiving => Self::Receiving,
            UploadStateKind::Received => Self::Received,
            UploadStateKind::Transferring => Self::Transferring,
            UploadStateKind::Stored => Self::Stored,
            UploadStateKind::Failed => Self::Failed,
            UploadStateKind::Cancelled => Self::Cancelled,
        }
    }
}

/// What the gateway's verification found.
#[allow(missing_docs, reason = "variant fields are self-describing")]
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum VerifyDetailKind {
    /// Verified.
    Ok,
    /// The box is unreachable or its host key does not match.
    Unreachable,
    /// The box refused the gateway's key.
    AuthFailed,
    /// The box has no `sha256sum`.
    HashUnavailable,
    /// The box is full.
    QuotaExceeded,
    /// The box answered an SFTP operation with an error.
    RemoteError,
    /// The probe's hash did not match.
    IntegrityMismatch,
    /// The connection broke after the host key was proven.
    ConnectionLost,
    /// A detail this build does not know (sanitised code).
    Other { code: String },
}

impl From<tcore_app::VerifyDetail> for VerifyDetailKind {
    fn from(d: tcore_app::VerifyDetail) -> Self {
        use tcore_app::VerifyDetail as D;
        match d {
            D::Ok => Self::Ok,
            D::Unreachable => Self::Unreachable,
            D::AuthFailed => Self::AuthFailed,
            D::HashUnavailable => Self::HashUnavailable,
            D::QuotaExceeded => Self::QuotaExceeded,
            D::RemoteError => Self::RemoteError,
            D::IntegrityMismatch => Self::IntegrityMismatch,
            D::ConnectionLost => Self::ConnectionLost,
            D::Other(code) => Self::Other { code: code.as_str().to_owned() },
        }
    }
}

/// The answer of the gateway's verification.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GatewayVerificationRecord {
    /// Verified; uploads are accepted.
    pub ok: bool,
    /// The probe's hash on the box matched.
    pub sha256_ok: bool,
    /// Why not, or `Ok`.
    pub detail: VerifyDetailKind,
}

impl From<tcore_app::GatewayVerification> for GatewayVerificationRecord {
    fn from(v: tcore_app::GatewayVerification) -> Self {
        Self { ok: v.ok, sha256_ok: v.sha256_ok, detail: v.detail.into() }
    }
}

/// The account's photo-gateway settings.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GatewaySettingsRecord {
    /// Host of the box.
    pub host: String,
    /// SSH port.
    pub port: u16,
    /// SSH user.
    pub username: String,
    /// Inbox directory.
    pub inbox_path: String,
    /// Pinned host key (`SHA256:…`).
    pub host_key_fingerprint: String,
    /// The gateway's public key (an `authorized_keys` line).
    pub ssh_public_key: String,
    /// When the key was generated.
    pub created_at: i64,
    /// When verification last succeeded since then; uploads are accepted only when set.
    pub verified_at: Option<i64>,
    /// The upload endpoint, if the server publishes one.
    pub upload_url: Option<String>,
}

impl From<tcore_app::GatewaySettings> for GatewaySettingsRecord {
    fn from(s: tcore_app::GatewaySettings) -> Self {
        Self {
            host: s.host,
            port: s.port,
            username: s.username,
            inbox_path: s.inbox_path,
            host_key_fingerprint: s.host_key_fingerprint,
            ssh_public_key: s.ssh_public_key,
            created_at: s.created_at,
            verified_at: s.verified_at,
            upload_url: s.upload_url,
        }
    }
}

/// Where the photo gateway delivers.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PhotoInboxRecord {
    /// The account on the box (host, port, user; `root` is not used).
    pub location: StorageLocationRecord,
    /// The directory the server writes into.
    pub inbox_path: String,
    /// Pinned SHA-256 host-key fingerprint (from `probe_storage`).
    pub host_key: String,
}

impl From<PhotoInboxRecord> for tcore_app::PhotoInbox {
    fn from(i: PhotoInboxRecord) -> Self {
        Self { location: i.location.into(), inbox_path: i.inbox_path, host_key: i.host_key }
    }
}

/// What kind of upload token to mint (`None`: the server's default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct UploadTokenRequestRecord {
    /// Upload mode.
    pub mode: Option<UploadModeKind>,
    /// Largest upload in bytes.
    pub max_bytes: Option<u64>,
    /// Valid for one upload only.
    pub single_use: bool,
    /// Lifetime in days.
    pub lifetime_days: Option<u32>,
}

impl From<UploadTokenRequestRecord> for tcore_app::UploadTokenRequest {
    fn from(r: UploadTokenRequestRecord) -> Self {
        Self {
            mode: r.mode.map(Into::into),
            max_bytes: r.max_bytes,
            single_use: r.single_use,
            lifetime_days: r.lifetime_days,
        }
    }
}

/// A minted upload token. `token` is a secret: redacted in `Debug`, never logged.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct UploadTokenRecord {
    /// The token (`tdu1_…`), for the shared keychain and the extension's
    /// `Authorization: Bearer` header.
    pub token: String,
    /// Expiry (unix seconds).
    pub expires_at: i64,
    /// Upload mode.
    pub mode: UploadModeKind,
    /// Largest upload in bytes.
    pub max_bytes: u64,
    /// Valid for one upload only.
    pub single_use: bool,
    /// The upload endpoint, if the server publishes one.
    pub upload_url: Option<String>,
}

impl std::fmt::Debug for UploadTokenRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadTokenRecord")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("mode", &self.mode)
            .field("max_bytes", &self.max_bytes)
            .field("single_use", &self.single_use)
            .field("upload_url", &self.upload_url)
            .finish()
    }
}

impl From<tcore_app::UploadToken> for UploadTokenRecord {
    fn from(t: tcore_app::UploadToken) -> Self {
        Self {
            token: t.token.expose_secret().to_owned(),
            expires_at: t.expires_at,
            mode: t.mode.into(),
            max_bytes: t.max_bytes,
            single_use: t.single_use,
            upload_url: t.upload_url,
        }
    }
}

/// One blob of an upload on the box.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GatewayBlobRecord {
    /// File name in the inbox.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256 as the gateway wrote it (check it on the box before adopting).
    pub sha256: String,
    /// Written to the box.
    pub stored: bool,
}

/// One upload of the account on the gateway.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GatewayUploadRecord {
    /// Its id (UUID).
    pub upload_id: String,
    /// Mode of its token.
    pub mode: UploadModeKind,
    /// Where it is.
    pub state: UploadStateKind,
    /// Base name of its blobs in the inbox.
    pub target_name: String,
    /// The extension's sealed metadata, if it sent any.
    pub client_meta_ct: Option<Vec<u8>>,
    /// Bytes received.
    pub received_bytes: u64,
    /// Bytes written as blobs.
    pub stored_bytes: u64,
    /// Digest of the blobs' SHA-256 values in order, once complete.
    pub sha256: Option<String>,
    /// Why the last delivery failed or was given up (sanitised code).
    pub last_error: Option<String>,
    /// Delivery attempts so far.
    pub attempts: u64,
    /// Created (unix seconds).
    pub created_at: i64,
    /// Last changed (unix seconds).
    pub updated_at: i64,
    /// When an incomplete upload expires (unix seconds).
    pub expires_at: Option<i64>,
    /// Its blobs, in order.
    pub blobs: Vec<GatewayBlobRecord>,
}

impl From<tcore_app::GatewayUpload> for GatewayUploadRecord {
    fn from(u: tcore_app::GatewayUpload) -> Self {
        Self {
            upload_id: u.upload_id.to_string(),
            mode: u.mode.into(),
            state: u.state.into(),
            target_name: u.target_name,
            client_meta_ct: u.client_meta_ct,
            received_bytes: u.received_bytes,
            stored_bytes: u.stored_bytes,
            sha256: u.sha256.map(|h| hex_bytes(&h)),
            last_error: u.last_error.map(|c| c.as_str().to_owned()),
            attempts: u.attempts,
            created_at: u.created_at,
            updated_at: u.updated_at,
            expires_at: u.expires_at,
            blobs: u
                .blobs
                .into_iter()
                .map(|b| GatewayBlobRecord {
                    name: b.name,
                    size: b.size,
                    sha256: hex_bytes(&b.sha256),
                    stored: b.stored,
                })
                .collect(),
        }
    }
}

/// One response header as the upload extension recorded it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HttpHeaderRecord {
    /// Name (any case).
    pub name: String,
    /// Value.
    pub value: String,
}

/// The result headers of a finished upload (`TDrive-Upload-*`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GatewayUploadResultRecord {
    /// `TDrive-Upload-Id` (UUID).
    pub upload_id: String,
    /// `TDrive-Upload-Mode`.
    pub mode: UploadModeKind,
    /// `TDrive-Upload-Name`: base name of the blobs in the inbox.
    pub name: String,
    /// `TDrive-Upload-Received`: bytes received.
    pub received: u64,
    /// `TDrive-Upload-Blobs`: number of blobs.
    pub blobs: u64,
    /// `TDrive-Upload-Stored-Bytes`: their total size.
    pub stored_bytes: u64,
    /// `TDrive-Upload-Sha256`: SHA-256 over the blobs' SHA-256 values in order.
    pub sha256: String,
}

impl From<tcore_app::GatewayUploadResult> for GatewayUploadResultRecord {
    fn from(r: tcore_app::GatewayUploadResult) -> Self {
        Self {
            upload_id: r.upload_id.to_string(),
            mode: r.mode.into(),
            name: r.name,
            received: r.received,
            blobs: r.blobs,
            stored_bytes: r.stored_bytes,
            sha256: hex_bytes(&r.sha256),
        }
    }
}

/// Parses the result headers of a finished gateway upload from what the photo-upload
/// extension recorded (names in any case; other headers are ignored). Pure and quick.
///
/// # Errors
///
/// [`DriveError::ServerMisbehaved`] naming the header that is missing, repeated or malformed.
#[uniffi::export]
pub fn parse_gateway_upload_result(headers: Vec<HttpHeaderRecord>) -> R<GatewayUploadResultRecord> {
    tcore_app::GatewayUploadResult::from_headers(headers.into_iter().map(|h| (h.name, h.value)))
        .map(Into::into)
        .map_err(|e| AppError::from(e).into())
}

// ------------------------------------------------------------------------------------------
// Profile

/// One account profile (see `tcore_app::Profile`).
#[derive(Debug, uniffi::Object)]
pub struct DriveProfile {
    inner: Profile,
}

#[uniffi::export]
impl DriveProfile {
    /// Opens the profile in `directory` with `secrets` as its keychain; starts syncing if it is
    /// signed in with storage.
    ///
    /// # Errors
    ///
    /// Invalid settings, local file and keychain failures.
    #[uniffi::constructor]
    pub async fn open(
        directory: String,
        settings: ProfileSettings,
        secrets: Arc<dyn SecretStore>,
    ) -> R<Arc<Self>> {
        configure_runtime_from(&settings);
        runtime::spawn(async move {
            let config = profile_config(settings)?;
            let p = Profile::open(PathBuf::from(directory), config, Arc::new(Keychain(secrets)))
                .await?;
            Ok(Arc::new(Self { inner: p }))
        })
        .await
    }

    /// Creates a companion profile (an app extension's own device of the account) in
    /// `directory`: opens it with `settings` (its own install secret, required) and `secrets`
    /// (its own keychain), signs in with `email` and `password` as a new device named
    /// `device_name`, and returns it open (synchronising when the account has storage).
    /// `forbid_install_secret` is the app's own install secret: a companion signed in with it
    /// would sign the app out, so it is refused.
    ///
    /// # Errors
    ///
    /// [`DriveError::InvalidInput`] (no install secret, or the forbidden one), `AlreadySignedIn`
    /// when the directory holds a signed-in profile, `ProfileInUse`, and the errors of
    /// [`DriveProfile::sign_in`].
    #[uniffi::constructor]
    #[allow(clippy::too_many_arguments, reason = "one call from the app's settings screen")]
    pub async fn create_companion(
        directory: String,
        settings: ProfileSettings,
        secrets: Arc<dyn SecretStore>,
        email: String,
        password: String,
        device_name: String,
        forbid_install_secret: Option<Vec<u8>>,
        token: Arc<CancelToken>,
    ) -> R<Arc<Self>> {
        configure_runtime_from(&settings);
        runtime::spawn(async move {
            cancellable(&token, async {
                let config = profile_config(settings)?;
                let forbid = forbid_install_secret
                    .as_deref()
                    .map(tcore_app::InstallSecret::from_bytes)
                    .transpose()
                    .map_err(|e| DriveError::InvalidInput { reason: e.to_string() })?;
                let p = tcore_app::create_companion_profile(
                    PathBuf::from(directory),
                    config,
                    Arc::new(Keychain(secrets)),
                    &email,
                    password,
                    &device_name,
                    forbid.as_ref(),
                )
                .await?;
                Ok(Arc::new(Self { inner: p }))
            })
            .await
        })
        .await
    }

    /// Removes this profile from the device for good (a companion being turned off, or one
    /// whose session was revoked): signs out on the server when it can, discards unsynchronised
    /// changes, forgets the secrets and deletes the directory. Idempotent; the profile cannot be
    /// used afterwards.
    ///
    /// # Errors
    ///
    /// Keychain failures; a directory that cannot be removed.
    pub async fn sign_out_and_wipe(&self) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.sign_out_and_wipe().await?) }).await
    }

    /// The change journal's current anchor: remember it before a full enumeration, then ask
    /// [`changes_since`](Self::changes_since) from it. 0 means "nothing seen" (always expired).
    ///
    /// # Errors
    ///
    /// Not signed in, storage not connected, database failures.
    pub fn change_anchor(&self) -> R<u64> {
        Ok(self.inner.change_anchor()?)
    }

    /// What changed in the drive after `anchor`, at most `limit` items per call (see
    /// `tcore_app::Profile::changes_since`).
    ///
    /// # Errors
    ///
    /// Not signed in, storage not connected, database failures.
    pub fn changes_since(&self, anchor: u64, limit: u32) -> R<ChangeSetRecord> {
        Ok(self.inner.changes_since(anchor, limit as usize)?.into())
    }

    /// Current status.
    #[must_use]
    pub fn status(&self) -> StatusRecord {
        status_record(&self.inner, self.inner.status())
    }

    /// A stream of statuses.
    #[must_use]
    pub fn watch_status(self: Arc<Self>) -> Arc<StatusStream> {
        Arc::new(StatusStream {
            inner: Mutex::new(self.inner.watch_status()),
            profile: Arc::downgrade(&self),
        })
    }

    /// Sign-up step 1. Returns the server's resend interval in seconds (`None`: the server
    /// does not say; use the app's default).
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn sign_up_start(&self, email: String, token: Arc<CancelToken>) -> R<Option<u64>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.sign_up_start(&email).await?) }).await
        })
        .await
    }

    /// Sign-up step 2; returns the 24-word recovery phrase (show once).
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn sign_up_finish(
        &self,
        email: String,
        code: String,
        password: String,
        device_name: String,
        token: Arc<CancelToken>,
    ) -> R<String> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.sign_up_finish(&email, &code, password, &device_name).await?.to_string())
            })
            .await
        })
        .await
    }

    /// Signs this device in.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn sign_in(
        &self,
        email: String,
        password: String,
        device_name: String,
        token: Arc<CancelToken>,
    ) -> R<AccountStateKind> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.sign_in(&email, password, &device_name).await?.into())
            })
            .await
        })
        .await
    }

    /// Recovery step 1. Returns the server's resend interval as
    /// [`sign_up_start`](Self::sign_up_start).
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn recovery_start(&self, email: String, token: Arc<CancelToken>) -> R<Option<u64>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.recovery_start(&email).await?) }).await
        })
        .await
    }

    /// Recovery step 2 with the 24 words.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn recover(
        &self,
        email: String,
        code: String,
        phrase: String,
        new_password: String,
        device_name: String,
        token: Arc<CancelToken>,
    ) -> R<AccountStateKind> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.recover(&email, &code, &phrase, new_password, &device_name).await?.into())
            })
            .await
        })
        .await
    }

    /// Changes the password.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn change_password(
        &self,
        current: String,
        new: String,
        sign_out_other_devices: bool,
        token: Arc<CancelToken>,
    ) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.change_password(current, new, sign_out_other_devices).await?)
            })
            .await
        })
        .await
    }

    /// Signs this device out.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn sign_out(&self, discard_unsynced: bool) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.sign_out(discard_unsynced).await?) }).await
    }

    /// The account's devices.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn devices(&self, token: Arc<CancelToken>) -> R<Vec<DeviceRecord>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.devices()
                    .await?
                    .into_iter()
                    .map(|d| DeviceRecord {
                        id: hex16(d.id.as_bytes()),
                        name: d.name,
                        platform: d.platform,
                        created_at: d.created_at,
                        last_seen_day: d.last_seen_day,
                        current: d.current,
                        role: d.role.into(),
                    })
                    .collect())
            })
            .await
        })
        .await
    }

    /// Removes another device.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn remove_device(&self, device_id: String, token: Arc<CancelToken>) -> R<()> {
        let id = tcore_app::DeviceId(node(&device_id)?.0);
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.remove_device(id).await?) }).await
        })
        .await
    }

    /// Registers (or replaces) this device's APNs token for silent background pushes: `token`
    /// in lower-case hex, `topic` the app's bundle id, `routing_hint` a random value the server
    /// echoes in the payload.
    ///
    /// # Errors
    ///
    /// [`DriveError::Rejected`] when the server does not push to this app; see [`DriveError`].
    pub async fn register_push_token(
        &self,
        push_token: String,
        sandbox: bool,
        topic: String,
        routing_hint: String,
        token: Arc<CancelToken>,
    ) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.register_push_token(&push_token, sandbox, &topic, &routing_hint).await?)
            })
            .await
        })
        .await
    }

    /// Removes this device's push token from the server.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn unregister_push_token(&self, token: Arc<CancelToken>) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.unregister_push_token().await?) }).await
        })
        .await
    }

    /// Renames this device.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn rename_this_device(&self, name: String, token: Arc<CancelToken>) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.rename_this_device(&name).await?) }).await
        })
        .await
    }

    /// Signs every other device of the account out; returns how many were removed.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn sign_out_other_devices(&self, token: Arc<CancelToken>) -> R<u64> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.sign_out_other_devices().await?) }).await
        })
        .await
    }

    /// Signs every device out, this one included (as [`sign_out`](Self::sign_out) here, and
    /// like it not cancellable: the local sign-out must not stop halfway). Returns how many
    /// devices were signed out.
    ///
    /// # Errors
    ///
    /// [`DriveError::UnsyncedChanges`] unless `discard_unsynced`, network and server errors.
    pub async fn sign_out_everywhere(&self, discard_unsynced: bool) -> R<u64> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.sign_out_everywhere(discard_unsynced).await?) }).await
    }

    /// Deletes the account on the server (re-authenticating with `password`), then forgets
    /// everything local like [`sign_out`](Self::sign_out). The storage is not touched. Not
    /// cancellable, like `sign_out`: the local clean-up must follow the server's deletion.
    ///
    /// # Errors
    ///
    /// [`DriveError::InvalidCredentials`], network and server errors (nothing local is removed
    /// then).
    pub async fn delete_account(&self, password: String) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.delete_account(password).await?) }).await
    }

    /// Writes the server's export of the account (one JSON document) to `dest` through
    /// `<dest>.part`; returns its size. A cancelled export removes `<dest>.part`.
    ///
    /// # Errors
    ///
    /// [`DriveError::RateLimited`], [`DriveError::LocalFile`], network and server errors.
    pub async fn export_account(&self, dest: String, token: Arc<CancelToken>) -> R<u64> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            let dest = PathBuf::from(dest);
            let r = cancellable(&token, async { Ok(p.export_account(&dest).await?) }).await;
            if matches!(r, Err(DriveError::Cancelled)) {
                let mut part = dest.into_os_string();
                part.push(".part");
                let _ = tokio::fs::remove_file(PathBuf::from(part)).await;
            }
            r
        })
        .await
    }

    /// Creates a new recovery phrase (re-authenticating with `password`); the old one stops
    /// working. Returns the 24 words: show them once, never store them.
    ///
    /// # Errors
    ///
    /// [`DriveError::InvalidCredentials`], network and server errors.
    pub async fn replace_recovery_phrase(
        &self,
        password: String,
        token: Arc<CancelToken>,
    ) -> R<String> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.replace_recovery_phrase(password).await?.to_string())
            })
            .await
        })
        .await
    }

    /// The account's photo-gateway settings, if set up.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn photo_gateway(&self, token: Arc<CancelToken>) -> R<Option<GatewaySettingsRecord>> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.photo_gateway().await?.map(Into::into)) }).await
        })
        .await
    }

    /// Sets the photo gateway up: re-authenticates with `password`, tells the server where to
    /// deliver, installs the server's key on the inbox account (with `box_password`, used once;
    /// without it, this drive's storage key, which works only when the inbox is the drive's
    /// storage account) and asks the server to verify.
    ///
    /// # Errors
    ///
    /// [`DriveError::InvalidCredentials`], [`DriveError::Rejected`],
    /// [`DriveError::StorageNotConnected`] (no `box_password` and no storage), storage, network
    /// and server errors.
    pub async fn enable_photo_gateway(
        &self,
        password: String,
        inbox: PhotoInboxRecord,
        box_password: Option<String>,
        token: Arc<CancelToken>,
    ) -> R<GatewayVerificationRecord> {
        let (p, inbox) = (self.inner.clone(), tcore_app::PhotoInbox::from(inbox));
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.enable_photo_gateway(password, &inbox, box_password).await?.into())
            })
            .await
        })
        .await
    }

    /// Turns the photo gateway on for the storage this drive is connected to, in one call and
    /// whatever its root: re-authenticates with `password`, tells the server to deliver into
    /// `<root>/inbox` on the drive's own storage account (same host, port, user and pinned host
    /// key), installs the server's key there with this drive's storage key and asks the server
    /// to verify. The core derives the inbox; apps never compose its path. The inbox is always
    /// below the drive's root, which adoption needs; a dedicated inbox sub-account is not
    /// supported yet (use [`Self::enable_photo_gateway`] with a box password for one).
    ///
    /// # Errors
    ///
    /// [`DriveError::NotSignedIn`], [`DriveError::StorageNotConnected`],
    /// [`DriveError::InvalidCredentials`], [`DriveError::Rejected`], storage, network and
    /// server errors.
    pub async fn enable_photo_gateway_on_storage(
        &self,
        password: String,
        token: Arc<CancelToken>,
    ) -> R<GatewayVerificationRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.enable_photo_gateway_on_storage(password).await?.into())
            })
            .await
        })
        .await
    }

    /// Asks the server to check its access to the inbox again.
    ///
    /// # Errors
    ///
    /// See [`DriveError`] ([`DriveError::RateLimited`] above 10 per hour).
    pub async fn verify_photo_gateway(
        &self,
        token: Arc<CancelToken>,
    ) -> R<GatewayVerificationRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.verify_photo_gateway().await?.into()) }).await
        })
        .await
    }

    /// Turns the photo gateway off (its key stops working; undelivered uploads are dropped).
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn disable_photo_gateway(&self, token: Arc<CancelToken>) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.disable_photo_gateway().await?) }).await
        })
        .await
    }

    /// Mints an upload token for the photo-upload extension.
    ///
    /// # Errors
    ///
    /// [`DriveError::Rejected`] (gateway not set up or not verified), network and server errors.
    pub async fn create_upload_token(
        &self,
        request: UploadTokenRequestRecord,
        token: Arc<CancelToken>,
    ) -> R<UploadTokenRecord> {
        let (p, request) = (self.inner.clone(), tcore_app::UploadTokenRequest::from(request));
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.create_upload_token(&request).await?.into()) }).await
        })
        .await
    }

    /// The gateway's uploads (only those in `state`, if given).
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn gateway_uploads(
        &self,
        state: Option<UploadStateKind>,
        token: Arc<CancelToken>,
    ) -> R<Vec<GatewayUploadRecord>> {
        let (p, state) = (self.inner.clone(), state.map(Into::into));
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.gateway_uploads(state).await?.into_iter().map(Into::into).collect())
            })
            .await
        })
        .await
    }

    /// Tells the server to forget an upload (after adopting it, or to give up on it).
    ///
    /// # Errors
    ///
    /// [`DriveError::InvalidInput`] for an id that is not a UUID, [`DriveError::NotFound`],
    /// network and server errors.
    pub async fn forget_gateway_upload(&self, upload_id: String, token: Arc<CancelToken>) -> R<()> {
        let (p, id) = (self.inner.clone(), parse_upload_id(&upload_id)?);
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.forget_gateway_upload(id).await?) }).await
        })
        .await
    }

    /// Connection step 1: the host key to confirm.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn probe_storage(
        &self,
        location: StorageLocationRecord,
        token: Arc<CancelToken>,
    ) -> R<HostKeyRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                let info = p.probe_storage(&location.into()).await?;
                Ok(HostKeyRecord {
                    fingerprint: info.fingerprint,
                    steps: info.steps.into_iter().map(step).collect(),
                })
            })
            .await
        })
        .await
    }

    /// Connection step 2: installs the key with the box password (once), tests the connection,
    /// checks that the folder holds no other account's data, saves it and starts the drive. An
    /// empty `location.root` is this account's own folder.
    ///
    /// # Errors
    ///
    /// The first failing step's error; [`DriveError::StorageInUse`] with a folder to use
    /// instead.
    pub async fn connect_storage(
        &self,
        location: StorageLocationRecord,
        trusted_host_key: String,
        password: Option<String>,
        token: Arc<CancelToken>,
    ) -> R<ConnectionReportRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.connect_storage(location.into(), &trusted_host_key, password).await?.into())
            })
            .await
        })
        .await
    }

    /// "Check again" after syncing stopped: lifts a halt an unreadable checkpoint caused (for
    /// example another account's, now moved away) so everything is verified again, then syncs.
    /// Every other halt stays. Returns whether a halt was lifted.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn retry_sync(&self, token: Arc<CancelToken>) -> R<bool> {
        let p = self.inner.clone();
        runtime::spawn(
            async move { cancellable(&token, async { Ok(p.retry_sync().await?) }).await },
        )
        .await
    }

    /// Runs the connection test on the saved connection.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn test_connection(&self, token: Arc<CancelToken>) -> R<ConnectionReportRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.test_connection().await?.into()) }).await
        })
        .await
    }

    /// Storage capacity.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn storage_space(&self, token: Arc<CancelToken>) -> R<SpaceRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                let s = p.storage_space().await?;
                Ok(SpaceRecord { total: s.total, free: s.free, used: s.used })
            })
            .await
        })
        .await
    }

    /// What still fits: capacity, stored, waiting on this device, and what is left after that.
    /// Compare an import with `free` before it starts.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn storage_room(&self, token: Arc<CancelToken>) -> R<StorageRoomRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                let s = p.storage_room().await?;
                Ok(StorageRoomRecord {
                    total: s.total,
                    used: s.used,
                    waiting: s.waiting,
                    free: s.free,
                    full: s.full,
                })
            })
            .await
        })
        .await
    }

    /// The root folder's id.
    #[must_use]
    pub fn root(&self) -> String {
        hex(Profile::root_id())
    }

    /// Lists a folder.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn list(&self, folder: String, options: ListOptionsRecord) -> R<PageRecord> {
        Ok(self.inner.list(node(&folder)?, options.into())?.into())
    }

    /// One item.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn item(&self, id: String) -> R<EntryRecord> {
        Ok(self.inner.item(node(&id)?)?.into())
    }

    /// The items in `parent` that hold each of `names`, by the rule the core enforces (names
    /// sanitized, compared as NFC lower case, trashed items hold no name, pending changes
    /// count), in request order, with the digest and `uploading`.
    ///
    /// # Errors
    ///
    /// [`DriveError::NotFound`] if `parent` is not a folder outside the trash.
    pub fn match_names(&self, parent: String, names: Vec<String>) -> R<Vec<NameMatchRecord>> {
        Ok(self
            .inner
            .match_names(node(&parent)?, &names)?
            .into_iter()
            .map(|m| NameMatchRecord {
                index: u32::try_from(m.index).unwrap_or(u32::MAX),
                entry: m.entry.into(),
            })
            .collect())
    }

    /// Folders from the root down to the item.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn path(&self, id: String) -> R<Vec<EntryRecord>> {
        Ok(self.inner.path(node(&id)?)?.into_iter().map(Into::into).collect())
    }

    /// Search by name.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn search(&self, query: String, include_trash: bool, limit: u32) -> R<Vec<EntryRecord>> {
        Ok(self
            .inner
            .search(&query, include_trash, limit as usize)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// The trash.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn list_trash(&self, options: ListOptionsRecord) -> R<PageRecord> {
        Ok(self.inner.list_trash(options.into())?.into())
    }

    /// What this account's own files take: the drive, its trash and the photo library (local
    /// view; no network). On a sub-account [`Self::storage_space`] is the whole box instead.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn tree_usage(&self) -> R<TreeUsageRecord> {
        Ok(self.inner.usage()?.into())
    }

    /// What an item holds, for "Get Info": for a folder the files, folders and bytes below it,
    /// recursively (pending changes included, the trash and the photo library left out, the
    /// folder itself not counted) and how many of those files still upload; a file counts
    /// itself. Local database only; no network.
    ///
    /// # Errors
    ///
    /// See [`DriveError`] ([`DriveError::NotFound`] if the item does not exist).
    pub fn folder_usage(&self, id: String) -> R<FolderUsageRecord> {
        Ok(self.inner.folder_usage(node(&id)?)?.into())
    }

    /// Files whose pending new content can never upload because the private copy it is read
    /// from is gone; the app offers to choose them again.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn uploads_missing_source(&self) -> R<Vec<String>> {
        Ok(self.inner.uploads_missing_source()?.into_iter().map(hex).collect())
    }

    /// The newest `limit` entries of the local diagnostics log, newest first.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn diagnostic_log(&self, limit: u32) -> R<Vec<DiagnosticEntryRecord>> {
        Ok(self
            .inner
            .diagnostic_log(limit as usize)?
            .into_iter()
            .map(|e| DiagnosticEntryRecord { at_ms: e.at_ms, kind: e.kind, detail: e.detail })
            .collect())
    }

    /// Watches a folder.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn watch_folder(&self, folder: String) -> R<Arc<FolderStream>> {
        Ok(Arc::new(FolderStream { inner: Mutex::new(self.inner.watch_folder(node(&folder)?)?) }))
    }

    /// Creates a folder.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn create_folder(&self, parent: String, name: String) -> R<String> {
        let (p, parent) = (self.inner.clone(), node(&parent)?);
        runtime::spawn(async move { Ok(hex(p.create_folder(parent, &name).await?)) }).await
    }

    /// Renames an item.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn rename(&self, id: String, name: String) -> R<()> {
        let (p, id) = (self.inner.clone(), node(&id)?);
        runtime::spawn(async move { Ok(p.rename(id, &name).await?) }).await
    }

    /// Moves an item.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn move_item(&self, id: String, parent: String, name: Option<String>) -> R<()> {
        let (p, id, parent) = (self.inner.clone(), node(&id)?, node(&parent)?);
        runtime::spawn(async move { Ok(p.move_item(id, parent, name.as_deref()).await?) }).await
    }

    /// Moves an item to the trash.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn trash(&self, id: String) -> R<()> {
        let (p, id) = (self.inner.clone(), node(&id)?);
        runtime::spawn(async move { Ok(p.trash(id).await?) }).await
    }

    /// Restores an item from the trash.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn restore(&self, id: String) -> R<()> {
        let (p, id) = (self.inner.clone(), node(&id)?);
        runtime::spawn(async move { Ok(p.restore(id).await?) }).await
    }

    /// Deletes an item in the trash permanently.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn delete_permanently(&self, id: String) -> R<()> {
        let (p, id) = (self.inner.clone(), node(&id)?);
        runtime::spawn(async move { Ok(p.delete_permanently(id).await?) }).await
    }

    /// Empties the trash; returns how many items.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn empty_trash(&self) -> R<u64> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.empty_trash().await? as u64) }).await
    }

    /// Imports a local file.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn import_file(
        &self,
        parent: String,
        path: String,
        name: Option<String>,
        token: Arc<CancelToken>,
    ) -> R<String> {
        let (p, parent) = (self.inner.clone(), node(&parent)?);
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(hex(p.import_file(parent, std::path::Path::new(&path), name.as_deref()).await?))
            })
            .await
        })
        .await
    }

    /// [`Self::import_file`] of a path another program named (Apple platforms): `path` is a real
    /// path, a symlink in any part of it is refused, and only that opened file is read.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn import_file_no_symlinks(
        &self,
        parent: String,
        path: String,
        name: Option<String>,
        token: Arc<CancelToken>,
    ) -> R<String> {
        let (p, parent) = (self.inner.clone(), node(&parent)?);
        runtime::spawn(async move {
            cancellable(&token, async {
                let path = std::path::Path::new(&path);
                Ok(hex(p
                    .import_file_with(parent, path, name.as_deref(), source_rule(true))
                    .await?))
            })
            .await
        })
        .await
    }

    /// [`Self::replace_file`] with a path as in [`Self::import_file_no_symlinks`].
    ///
    /// # Errors
    ///
    /// See [`Self::replace_file`].
    pub async fn replace_file_no_symlinks(
        &self,
        existing: String,
        path: String,
        expected_version: Option<String>,
        name: Option<String>,
        token: Arc<CancelToken>,
    ) -> R<String> {
        let (p, existing) = (self.inner.clone(), node(&existing)?);
        let expected = expected_version.as_deref().map(version_id).transpose()?;
        runtime::spawn(async move {
            cancellable(&token, async {
                let path = std::path::Path::new(&path);
                let rule = source_rule(true);
                Ok(hex(p
                    .replace_file_with(existing, path, expected, name.as_deref(), rule)
                    .await?))
            })
            .await
        })
        .await
    }

    /// Imports bytes as a new file.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn import_bytes(
        &self,
        parent: String,
        name: String,
        data: Vec<u8>,
        modified_ms: u64,
    ) -> R<String> {
        let (p, parent) = (self.inner.clone(), node(&parent)?);
        runtime::spawn(
            async move { Ok(hex(p.import_bytes(parent, &name, data, modified_ms).await?)) },
        )
        .await
    }

    /// Replaces a file's content.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn update_file(&self, id: String, path: String, token: Arc<CancelToken>) -> R<()> {
        let (p, id) = (self.inner.clone(), node(&id)?);
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.update_file(id, std::path::Path::new(&path)).await?) })
                .await
        })
        .await
    }

    /// Replaces a file with a local file, all or nothing: the old one moves to the trash (or,
    /// when it is this device's upload that has not reached the storage, that upload is
    /// cancelled), the new one is created in its folder under `name` (or the old name). Refused
    /// with [`DriveError::Changed`] when `existing` is no longer a live file outside the trash
    /// or its version is not `expected_version` (`None`: any). Returns the new item's id.
    ///
    /// # Errors
    ///
    /// [`DriveError::Changed`], [`DriveError::NameTaken`], see [`DriveError`].
    pub async fn replace_file(
        &self,
        existing: String,
        path: String,
        expected_version: Option<String>,
        name: Option<String>,
        token: Arc<CancelToken>,
    ) -> R<String> {
        let (p, existing) = (self.inner.clone(), node(&existing)?);
        let expected = expected_version.as_deref().map(version_id).transpose()?;
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(hex(p
                    .replace_file(existing, std::path::Path::new(&path), expected, name.as_deref())
                    .await?))
            })
            .await
        })
        .await
    }

    /// Exports a file to `dest`.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn export_file(&self, id: String, dest: String) -> R<ExportRecord> {
        let (p, id) = (self.inner.clone(), node(&id)?);
        runtime::spawn(async move {
            let t = p.export_file(id, std::path::Path::new(&dest)).await?;
            Ok(ExportRecord { id: t.id, transfers: t.transfers })
        })
        .await
    }

    /// Waits until an export finished.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn wait_export(&self, export_id: String, token: Arc<CancelToken>) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.wait_export(&export_id, std::time::Duration::from_hours(24 * 7)).await?)
            })
            .await
        })
        .await
    }

    /// Opens a file for ranged reading.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn open_file(&self, id: String) -> R<Arc<FileReaderHandle>> {
        Ok(Arc::new(FileReaderHandle { inner: Arc::new(self.inner.open_file(node(&id)?)?) }))
    }

    /// Current transfers.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn transfers(&self) -> R<Vec<TransferRecord>> {
        Ok(self.inner.transfers()?.into_iter().map(Into::into).collect())
    }

    /// A stream of transfer lists.
    #[must_use]
    pub fn watch_transfers(&self) -> Arc<TransferStream> {
        Arc::new(TransferStream { inner: Mutex::new(self.inner.watch_transfers()) })
    }

    /// Pauses a transfer.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn pause_transfer(&self, id: u64) -> R<()> {
        Ok(self.inner.pause_transfer(id)?)
    }

    /// Resumes a transfer.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn resume_transfer(&self, id: u64) -> R<()> {
        Ok(self.inner.resume_transfer(id)?)
    }

    /// Retries a failed transfer.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub fn retry_transfer(&self, id: u64) -> R<()> {
        Ok(self.inner.retry_transfer(id)?)
    }

    /// Cancels a transfer (an upload abandons its file; a pack shared by several small files
    /// is re-queued instead, see [`cancel_upload`](Self::cancel_upload)).
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn cancel_transfer(&self, id: u64) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.cancel_transfer(id).await?) }).await
    }

    /// Cancels the pending upload of one file (its new file or version is abandoned; small
    /// files sharing its pack keep uploading). Returns whether there was anything to cancel.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn cancel_upload(&self, id: String) -> R<bool> {
        let (p, id) = (self.inner.clone(), node(&id)?);
        runtime::spawn(async move { Ok(p.cancel_upload(id).await?) }).await
    }

    /// Thumbnails on the storage that no file names any more and that are over a week old
    /// (mark only: they are not deleted).
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn thumbnail_garbage(&self, token: Arc<CancelToken>) -> R<ThumbnailGarbageRecord> {
        let p = self.inner.clone();
        runtime::spawn(async move {
            cancellable(&token, async {
                let g = p.thumbnail_garbage().await?;
                Ok(ThumbnailGarbageRecord { count: g.count, bytes: g.bytes })
            })
            .await
        })
        .await
    }

    /// Stores a thumbnail for a file's current version.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn put_thumbnail(
        &self,
        id: String,
        image: Vec<u8>,
        token: Arc<CancelToken>,
    ) -> R<()> {
        let (p, id) = (self.inner.clone(), node(&id)?);
        runtime::spawn(async move {
            cancellable(&token, async { Ok(p.put_thumbnail(id, &image).await?) }).await
        })
        .await
    }

    /// A file's thumbnail.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn thumbnail(
        &self,
        id: String,
        token: Arc<CancelToken>,
    ) -> R<Option<ThumbnailRecord>> {
        let (p, id) = (self.inner.clone(), node(&id)?);
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(p.thumbnail(id).await?.map(|t| ThumbnailRecord {
                    version: hex16(t.version.as_bytes()),
                    bytes: t.bytes,
                }))
            })
            .await
        })
        .await
    }

    /// The app's network monitor.
    pub async fn set_online(&self, online: bool) {
        let p = self.inner.clone();
        runtime::spawn(async move { p.set_online(online).await }).await;
    }

    /// Pauses (`true`) or resumes uploads of one origin, or of all with `origin` `None`:
    /// running uploads stop at once keeping what they wrote, queued ones do not start; Resume
    /// continues them. Kept across relaunches. Status: [`Self::upload_pause`]; files and bytes
    /// still waiting: [`Self::tree_usage`].
    ///
    /// # Errors
    ///
    /// The pause could not be saved (it applies anyway until the process ends).
    pub async fn set_uploads_paused(
        &self,
        origin: Option<UploadOriginKind>,
        paused: bool,
    ) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(
            async move { Ok(p.set_uploads_paused(origin.map(Into::into), paused).await?) },
        )
        .await
    }

    /// Which origins' uploads are paused.
    #[must_use]
    pub fn upload_pause(&self) -> UploadPauseRecord {
        let s = self.inner.upload_pause();
        UploadPauseRecord { drive: s.drive, photos: s.photos }
    }

    /// Cancels every queued upload of `origin` (`None`: all), each as cancelling that file's
    /// upload does: files not on the storage yet leave the tree; uploaded files stay. Returns
    /// how many files were cancelled.
    ///
    /// # Errors
    ///
    /// [`DriveError::NotSignedIn`], storage not connected, database failures.
    pub async fn cancel_queued_uploads(&self, origin: Option<UploadOriginKind>) -> R<u64> {
        let p = self.inner.clone();
        runtime::spawn(
            async move { Ok(p.cancel_queued_uploads(origin.map(Into::into)).await? as u64) },
        )
        .await
    }

    /// The app went to the background (or came back).
    pub async fn set_background(&self, background: bool) {
        let p = self.inner.clone();
        runtime::spawn(async move { p.set_background(background) }).await;
    }

    /// Synchronise now.
    pub async fn sync_now(&self) {
        let p = self.inner.clone();
        runtime::spawn(async move { p.sync_now() }).await;
    }

    /// Restores the tree from the newest snapshot on the storage.
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn restore_from_storage(&self) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.restore_from_storage().await?) }).await
    }

    /// Graceful shutdown (the profile can be opened again later).
    pub async fn shutdown(&self) {
        let p = self.inner.clone();
        runtime::spawn(async move { p.shutdown().await }).await;
    }
}

// ------------------------------------------------------------------------------------------
// Streams and readers

/// Changes of a watched folder.
#[derive(Debug, uniffi::Object)]
pub struct FolderStream {
    inner: Mutex<tcore_app::FolderWatch>,
}

#[uniffi::export]
impl FolderStream {
    /// The next batch; `None` when the folder is gone or the profile closed.
    ///
    /// # Errors
    ///
    /// [`DriveError::Cancelled`] and database failures.
    pub async fn next(self: Arc<Self>, token: Arc<CancelToken>) -> R<Option<FolderChangesRecord>> {
        runtime::spawn(async move {
            cancellable(&token, async {
                let mut w = self.inner.lock().await;
                Ok(w.next().await?.map(|c| FolderChangesRecord {
                    reset: c.reset,
                    added: c.added.into_iter().map(Into::into).collect(),
                    changed: c.changed.into_iter().map(Into::into).collect(),
                    removed: c.removed.into_iter().map(hex).collect(),
                    gone: c.gone,
                }))
            })
            .await
        })
        .await
    }
}

/// Statuses.
#[derive(Debug, uniffi::Object)]
pub struct StatusStream {
    inner: Mutex<tcore_app::StatusWatch>,
    /// Weak: the stream must not keep a closed profile (and its directory lock) alive.
    profile: std::sync::Weak<DriveProfile>,
}

#[uniffi::export]
impl StatusStream {
    /// The next status; `None` when the profile closed.
    ///
    /// # Errors
    ///
    /// [`DriveError::Cancelled`].
    pub async fn next(self: Arc<Self>, token: Arc<CancelToken>) -> R<Option<StatusRecord>> {
        runtime::spawn(async move {
            cancellable(&token, async {
                let next = self.inner.lock().await.next().await;
                Ok(next.map(|s| match self.profile.upgrade() {
                    Some(p) => status_record(&p.inner, s),
                    None => s.into(),
                }))
            })
            .await
        })
        .await
    }
}

/// Transfer lists.
#[derive(Debug, uniffi::Object)]
pub struct TransferStream {
    inner: Mutex<tcore_app::TransferWatch>,
}

#[uniffi::export]
impl TransferStream {
    /// The next list; `None` when the profile closed.
    ///
    /// # Errors
    ///
    /// [`DriveError::Cancelled`].
    pub async fn next(self: Arc<Self>, token: Arc<CancelToken>) -> R<Option<Vec<TransferRecord>>> {
        runtime::spawn(async move {
            cancellable(&token, async {
                Ok(self
                    .inner
                    .lock()
                    .await
                    .next()
                    .await
                    .map(|v| v.into_iter().map(Into::into).collect()))
            })
            .await
        })
        .await
    }
}

/// An open file version.
#[derive(Debug, uniffi::Object)]
pub struct FileReaderHandle {
    inner: Arc<tcore_app::FileReader>,
}

#[uniffi::export]
impl FileReaderHandle {
    /// Plaintext size.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.inner.size()
    }

    /// Reads up to `len` bytes at `offset` (bounded memory; at most 16 MiB per call).
    ///
    /// # Errors
    ///
    /// See [`DriveError`].
    pub async fn read(&self, offset: u64, len: u64, token: Arc<CancelToken>) -> R<Vec<u8>> {
        let r = Arc::clone(&self.inner);
        let len = len.min(16 << 20);
        runtime::spawn(async move {
            cancellable(&token, async { Ok(r.read(offset, len).await?) }).await
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;

    use super::*;
    use crate::runtime::test_support::block_on_foreign;

    #[derive(Default)]
    pub(super) struct MemoryKeychain(StdMutex<HashMap<String, Vec<u8>>>);

    impl SecretStore for MemoryKeychain {
        fn get(&self, key: String) -> Result<Option<Vec<u8>>, DriveError> {
            Ok(self.0.lock().unwrap().get(&key).cloned())
        }
        fn set(&self, key: String, value: Vec<u8>) -> Result<(), DriveError> {
            self.0.lock().unwrap().insert(key, value);
            Ok(())
        }
        fn delete(&self, key: String) -> Result<(), DriveError> {
            self.0.lock().unwrap().remove(&key);
            Ok(())
        }
    }

    pub(super) fn settings() -> ProfileSettings {
        ProfileSettings {
            server_url: "http://127.0.0.1:9".into(),
            platform: PlatformKind::Macos,
            app_version: "1.0.0".into(),
            install_secret: None,
            tuning: None,
            role: None,
        }
    }

    pub(super) fn dir(tag: &str) -> String {
        let d = std::env::temp_dir().join(format!("tcore-ffi-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d.to_string_lossy().into_owned()
    }

    #[test]
    fn a_profile_opens_from_a_foreign_executor_and_reports_its_state() {
        let keychain = Arc::new(MemoryKeychain::default());
        let p = block_on_foreign(DriveProfile::open(dir("open"), settings(), keychain)).unwrap();
        let st = p.status();
        assert_eq!(st.account, AccountStateKind::SignedOut);
        assert_eq!(st.sync, SyncStateKind::Stopped);
        assert_eq!(p.root(), "0".repeat(32));
        assert_eq!(
            p.list(
                p.root(),
                ListOptionsRecord {
                    sort: SortKind::Name,
                    ascending: true,
                    folders_first: true,
                    offset: 0,
                    limit: 0
                }
            ),
            Err(DriveError::NotSignedIn)
        );
        assert!(matches!(p.item("not-an-id".into()), Err(DriveError::InvalidInput { .. })));
    }

    #[test]
    fn a_cancelled_token_stops_a_network_call() {
        let p = block_on_foreign(DriveProfile::open(
            dir("cancel"),
            settings(),
            Arc::new(MemoryKeychain::default()),
        ))
        .unwrap();
        let token = Arc::new(CancelToken::new());
        token.cancel();
        assert_eq!(
            block_on_foreign(p.sign_up_start("a@example.org".into(), token)),
            Err(DriveError::Cancelled)
        );
    }

    #[test]
    fn invalid_settings_are_rejected() {
        let mut s = settings();
        s.server_url = "http://example.com".into();
        let r = block_on_foreign(DriveProfile::open(
            dir("bad"),
            s,
            Arc::new(MemoryKeychain::default()),
        ));
        assert!(r.is_err());
    }

    #[test]
    fn tuning_reaches_the_profile_configuration() {
        let defaults = profile_config(settings()).unwrap();
        assert_eq!(defaults.connections, (1, 2));
        assert!(defaults.websocket);
        assert_eq!(defaults.sqlite_cache_kib, None);
        let mut s = settings();
        s.tuning = Some(ProfileTuning {
            max_worker_threads: Some(1),
            reader_cache_blocks: Some(1),
            thumbnail_cache_bytes: Some(8 << 20),
            interactive_connections: Some(1),
            bulk_connections: Some(0),
            websocket: Some(false),
            sqlite_cache_kib: Some(256),
        });
        let c = profile_config(s).unwrap();
        assert_eq!(c.reader_cache_blocks, 1);
        assert_eq!(c.thumbnail_cache_bytes, 8 << 20);
        assert_eq!(c.connections, (1, 0));
        assert!(!c.websocket);
        assert_eq!(c.sqlite_cache_kib, Some(256));
        // An empty tuning keeps every default.
        let mut s = settings();
        s.tuning = Some(ProfileTuning::default());
        let c = profile_config(s).unwrap();
        assert_eq!(
            (c.connections, c.websocket, c.reader_cache_blocks),
            (defaults.connections, true, 8)
        );
    }

    #[test]
    fn the_runtime_worker_count_is_reported_and_fixed() {
        block_on_foreign(runtime::spawn(async {}));
        let n = runtime_worker_threads().unwrap();
        assert_eq!(configure_runtime(n), Ok(()));
        assert!(matches!(
            configure_runtime(if n == 1 { 2 } else { 1 }),
            Err(DriveError::InvalidInput { .. })
        ));
    }

    #[test]
    fn a_companion_never_uses_the_apps_install_secret() {
        let mut s = settings();
        s.install_secret = Some(vec![7; 32]);
        let r = block_on_foreign(DriveProfile::create_companion(
            dir("companion-same"),
            s.clone(),
            Arc::new(MemoryKeychain::default()),
            "a@example.org".into(),
            "password".into(),
            "tDrive · Files".into(),
            Some(vec![7; 32]),
            Arc::new(CancelToken::new()),
        ));
        assert!(matches!(r, Err(DriveError::InvalidInput { .. })), "{r:?}");
        s.install_secret = None;
        let r = block_on_foreign(DriveProfile::create_companion(
            dir("companion-none"),
            s.clone(),
            Arc::new(MemoryKeychain::default()),
            "a@example.org".into(),
            "password".into(),
            "tDrive · Files".into(),
            Some(vec![7; 32]),
            Arc::new(CancelToken::new()),
        ));
        assert!(matches!(r, Err(DriveError::InvalidInput { .. })), "{r:?}");
        // Its own secret goes on to the server (unreachable here).
        s.install_secret = Some(vec![8; 32]);
        let r = block_on_foreign(DriveProfile::create_companion(
            dir("companion-offline"),
            s,
            Arc::new(MemoryKeychain::default()),
            "a@example.org".into(),
            "password".into(),
            "tDrive · Files".into(),
            Some(vec![7; 32]),
            Arc::new(CancelToken::new()),
        ));
        assert!(matches!(r, Err(DriveError::Offline)), "{r:?}");
    }

    #[test]
    fn the_change_journal_needs_a_running_profile() {
        let p = block_on_foreign(DriveProfile::open(
            dir("journal"),
            settings(),
            Arc::new(MemoryKeychain::default()),
        ))
        .unwrap();
        assert_eq!(p.change_anchor(), Err(DriveError::NotSignedIn));
        assert_eq!(p.changes_since(0, 10).map(|c| c.expired), Err(DriveError::NotSignedIn));
        // Wiping a signed-out profile removes its directory, twice without error.
        block_on_foreign(p.sign_out_and_wipe()).unwrap();
        block_on_foreign(p.sign_out_and_wipe()).unwrap();
    }

    #[test]
    fn install_secret_must_be_32_bytes_and_is_never_printed() {
        let mut s = settings();
        s.install_secret = Some(vec![7; 31]);
        let r = block_on_foreign(DriveProfile::open(
            dir("secret-short"),
            s.clone(),
            Arc::new(MemoryKeychain::default()),
        ));
        assert!(matches!(r, Err(DriveError::InvalidInput { .. })));
        s.install_secret = Some(vec![7; 32]);
        assert!(!format!("{s:?}").contains("7, 7"));
        let p = block_on_foreign(DriveProfile::open(
            dir("secret-ok"),
            s,
            Arc::new(MemoryKeychain::default()),
        ))
        .unwrap();
        block_on_foreign(p.shutdown());
    }

    #[test]
    fn records_convert_without_losing_ids() {
        let id = tcore_app::NodeId([0xab; 16]);
        let e = EntryRecord::from(tcore_app::Entry {
            id,
            parent: tcore_app::NodeId::ROOT,
            name: "a".into(),
            kind: tcore_app::EntryKind::File,
            size: Some(3),
            modified_ms: Some(4),
            version: None,
            trashed: false,
            conflict_of: Some(id),
            content_sha256: Some([5; 32]),
            uploading: true,
        });
        assert_eq!(e.content_sha256.as_deref(), Some(&[5u8; 32][..]));
        assert!(e.uploading);
        assert_eq!(e.id, "ab".repeat(16));
        assert_eq!(node(&e.id).unwrap(), id);
        assert_eq!(e.conflict_of.as_deref(), Some(e.id.as_str()));
        assert_eq!(DriveError::from(AppError::StorageFull), DriveError::StorageFull);
        assert_eq!(DriveError::from(AppError::Cancelled), DriveError::Cancelled);
        assert_eq!(DriveError::from(AppError::ProfileInUse), DriveError::ProfileInUse);
        assert_eq!(
            DriveError::from(AppError::NameTaken { name: "a.txt".into() }),
            DriveError::NameTaken { name: "a.txt".into() }
        );
        assert_eq!(DriveError::from(AppError::Changed), DriveError::Changed);
        assert_eq!(
            DriveError::from(AppError::rejected(tcore_sync::name_taken_reason("b"))),
            DriveError::NameTaken { name: "b".into() }
        );
        assert_eq!(
            DriveError::from(AppError::rejected(tcore_sync::CHANGED.into())),
            DriveError::Changed
        );
        assert_eq!(
            DriveError::from(AppError::rejected("not a folder".into())),
            DriveError::Rejected { reason: "not a folder".into() }
        );
        let v = [0x1f; 16];
        assert_eq!(version_id(&hex16(&v)).unwrap(), tcore_crypto::FileId(v));
        assert!(version_id("zz").is_err());
    }

    #[test]
    fn a_second_opener_of_a_profile_directory_is_refused() {
        let d = dir("in-use");
        let first = block_on_foreign(DriveProfile::open(
            d.clone(),
            settings(),
            Arc::new(MemoryKeychain::default()),
        ))
        .unwrap();
        let second = block_on_foreign(DriveProfile::open(
            d,
            settings(),
            Arc::new(MemoryKeychain::default()),
        ));
        assert_eq!(second.err(), Some(DriveError::ProfileInUse));
        block_on_foreign(first.shutdown());
    }

    #[test]
    fn account_and_gateway_calls_need_a_session() {
        let d = dir("signed-out");
        let p = block_on_foreign(DriveProfile::open(
            d.clone(),
            settings(),
            Arc::new(MemoryKeychain::default()),
        ))
        .unwrap();
        let t = || Arc::new(CancelToken::new());
        let st = p.status();
        assert_eq!((st.session_expires_at, st.gateway_uploads_stored), (None, 0));
        assert_eq!(block_on_foreign(p.sign_out_other_devices(t())), Err(DriveError::NotSignedIn));
        assert_eq!(
            block_on_foreign(p.register_push_token(
                "ab".repeat(32),
                true,
                "dev.tdrive.photos".into(),
                "hint".into(),
                t()
            )),
            Err(DriveError::NotSignedIn)
        );
        assert_eq!(block_on_foreign(p.unregister_push_token(t())), Err(DriveError::NotSignedIn));
        assert_eq!(block_on_foreign(p.sign_out_everywhere(false)), Err(DriveError::NotSignedIn));
        assert_eq!(
            block_on_foreign(p.delete_account("password".into())),
            Err(DriveError::NotSignedIn)
        );
        let dest = format!("{d}-export.json");
        assert_eq!(
            block_on_foreign(p.export_account(dest.clone(), t())),
            Err(DriveError::NotSignedIn)
        );
        assert!(!std::path::Path::new(&format!("{dest}.part")).exists());
        assert_eq!(
            block_on_foreign(p.replace_recovery_phrase("password".into(), t())),
            Err(DriveError::NotSignedIn)
        );
        assert_eq!(block_on_foreign(p.photo_gateway(t())), Err(DriveError::NotSignedIn));
        let inbox = PhotoInboxRecord {
            location: StorageLocationRecord {
                host: "u1.example.org".into(),
                port: 23,
                user: "u1-sub1".into(),
                root: String::new(),
            },
            inbox_path: "tdrive/v1/inbox".into(),
            host_key: "SHA256:abc".into(),
        };
        assert_eq!(
            block_on_foreign(p.enable_photo_gateway(
                "password".into(),
                inbox.clone(),
                Some("box".into()),
                t()
            )),
            Err(DriveError::NotSignedIn)
        );
        assert_eq!(
            block_on_foreign(p.enable_photo_gateway("password".into(), inbox, None, t())),
            Err(DriveError::StorageNotConnected)
        );
        assert_eq!(
            block_on_foreign(p.enable_photo_gateway_on_storage("password".into(), t())),
            Err(DriveError::NotSignedIn)
        );
        assert_eq!(block_on_foreign(p.verify_photo_gateway(t())), Err(DriveError::NotSignedIn));
        assert_eq!(block_on_foreign(p.disable_photo_gateway(t())), Err(DriveError::NotSignedIn));
        let request = UploadTokenRequestRecord {
            mode: None,
            max_bytes: None,
            single_use: false,
            lifetime_days: None,
        };
        assert_eq!(
            block_on_foreign(p.create_upload_token(request, t())),
            Err(DriveError::NotSignedIn)
        );
        assert_eq!(
            block_on_foreign(p.gateway_uploads(Some(UploadStateKind::Stored), t())),
            Err(DriveError::NotSignedIn)
        );
        let id = "0123abcd-89ab-4def-9032-547698badcfe".to_owned();
        assert_eq!(
            block_on_foreign(p.forget_gateway_upload(id, t())),
            Err(DriveError::NotSignedIn)
        );
        assert_eq!(
            block_on_foreign(p.forget_gateway_upload("not-an-id".into(), t())),
            Err(DriveError::InvalidInput { reason: "upload id".into() })
        );
        block_on_foreign(p.shutdown());
    }

    const UPLOAD_ID: &str = "0123abcd-89ab-4def-9032-547698badcfe";
    const HASH: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    fn result_headers() -> Vec<HttpHeaderRecord> {
        [
            ("tdrive-upload-id", UPLOAD_ID.to_ascii_uppercase()),
            ("TDrive-Upload-Mode", "ciphertext".to_owned()),
            ("TDRIVE-UPLOAD-NAME", "00112233445566778899aabbccddeeff".to_owned()),
            ("TDrive-Upload-Received", "3145728".to_owned()),
            ("TDrive-Upload-Blobs", "2".to_owned()),
            ("TDrive-Upload-Stored-Bytes", "3146000".to_owned()),
            ("TDrive-Upload-Sha256", HASH.to_ascii_uppercase()),
            ("Content-Type", "application/json".to_owned()),
        ]
        .into_iter()
        .map(|(n, v)| HttpHeaderRecord { name: n.to_owned(), value: v })
        .collect()
    }

    #[test]
    fn gateway_result_headers_parse_into_a_record() {
        let r = parse_gateway_upload_result(result_headers()).unwrap();
        assert_eq!(r.upload_id, UPLOAD_ID);
        assert_eq!(parse_upload_id(&r.upload_id).unwrap().to_string(), UPLOAD_ID);
        assert_eq!(r.mode, UploadModeKind::Ciphertext);
        assert_eq!(r.name, "00112233445566778899aabbccddeeff");
        assert_eq!((r.received, r.blobs, r.stored_bytes), (3_145_728, 2, 3_146_000));
        assert_eq!(r.sha256, HASH);

        let missing: Vec<_> =
            result_headers().into_iter().filter(|h| h.name != "TDrive-Upload-Blobs").collect();
        match parse_gateway_upload_result(missing) {
            Err(DriveError::ServerMisbehaved { reason }) => {
                assert!(reason.contains("tdrive-upload-blobs"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            parse_gateway_upload_result(Vec::new()),
            Err(DriveError::ServerMisbehaved { .. })
        ));
    }

    #[test]
    fn gateway_records_convert() {
        for m in [UploadModeKind::SealOnReceipt, UploadModeKind::Ciphertext] {
            assert_eq!(UploadModeKind::from(tcore_app::UploadMode::from(m)), m);
        }
        for s in [
            UploadStateKind::Receiving,
            UploadStateKind::Received,
            UploadStateKind::Transferring,
            UploadStateKind::Stored,
            UploadStateKind::Failed,
            UploadStateKind::Cancelled,
        ] {
            assert_eq!(UploadStateKind::from(tcore_app::UploadState::from(s)), s);
        }
        let v = GatewayVerificationRecord::from(tcore_app::GatewayVerification {
            ok: false,
            sha256_ok: false,
            detail: tcore_app::VerifyDetail::AuthFailed,
        });
        assert_eq!(v.detail, VerifyDetailKind::AuthFailed);
        assert_eq!(VerifyDetailKind::from(tcore_app::VerifyDetail::Ok), VerifyDetailKind::Ok);

        let id: tcore_app::UploadId = UPLOAD_ID.parse().unwrap();
        let u = GatewayUploadRecord::from(tcore_app::GatewayUpload {
            upload_id: id,
            mode: tcore_app::UploadMode::SealOnReceipt,
            state: tcore_app::UploadState::Stored,
            target_name: "abc".into(),
            client_meta_ct: Some(vec![1, 2]),
            received_bytes: 10,
            stored_bytes: 20,
            sha256: Some([0xab; 32]),
            last_error: None,
            attempts: 1,
            created_at: 5,
            updated_at: 6,
            expires_at: None,
            blobs: vec![tcore_app::GatewayBlob {
                name: "abc.blob".into(),
                size: 20,
                sha256: [0x0f; 32],
                stored: true,
            }],
        });
        assert_eq!(u.upload_id, UPLOAD_ID);
        assert_eq!(u.state, UploadStateKind::Stored);
        assert_eq!(u.sha256.as_deref(), Some("ab".repeat(32).as_str()));
        assert_eq!(u.blobs[0].sha256, "0f".repeat(32));

        let request = tcore_app::UploadTokenRequest::from(UploadTokenRequestRecord {
            mode: Some(UploadModeKind::Ciphertext),
            max_bytes: Some(7),
            single_use: true,
            lifetime_days: Some(2),
        });
        assert_eq!(request.mode, Some(tcore_app::UploadMode::Ciphertext));
        assert_eq!(
            (request.max_bytes, request.single_use, request.lifetime_days),
            (Some(7), true, Some(2))
        );
    }

    #[test]
    fn an_upload_token_is_redacted_in_debug() {
        let t = UploadTokenRecord {
            token: "tdu1_secretsecretsecret".into(),
            expires_at: 1,
            mode: UploadModeKind::SealOnReceipt,
            max_bytes: 2,
            single_use: false,
            upload_url: None,
        };
        let text = format!("{t:?}");
        assert!(!text.contains("secret"), "{text}");
        assert!(text.contains("<redacted>"));
    }

    #[test]
    fn status_records_carry_the_session_expiry_and_gateway_count() {
        let s = StatusRecord::from(tcore_app::Status {
            account: tcore_app::AccountState::Ready,
            sync: tcore_app::SyncState::Idle,
            problems: Vec::new(),
            online: true,
            server_connected: true,
            applied_seq: 1,
            server_head: 1,
            pending_changes: 0,
            pending_uploads: 0,
            storage_connections: 1,
            session_expires_at: Some(1_800_000_000),
            gateway_uploads_stored: 3,
        });
        assert_eq!((s.session_expires_at, s.gateway_uploads_stored), (Some(1_800_000_000), 3));
        assert!(!s.server_contact_lost);
    }

    // ---- tvOS platform, viewer role, read-only refusals

    #[test]
    fn tvos_is_reported_to_the_server_as_other() {
        assert_eq!(tcore_app::Platform::from(PlatformKind::Tvos), tcore_app::Platform::Other);
        let config =
            profile_config(ProfileSettings { platform: PlatformKind::Tvos, ..settings() }).unwrap();
        assert_eq!(config.platform, tcore_app::Platform::Other);
        // The other kinds keep their own names.
        for (kind, platform) in [
            (PlatformKind::Macos, tcore_app::Platform::Macos),
            (PlatformKind::Ios, tcore_app::Platform::Ios),
            (PlatformKind::Android, tcore_app::Platform::Android),
            (PlatformKind::Windows, tcore_app::Platform::Windows),
        ] {
            assert_eq!(tcore_app::Platform::from(kind), platform);
        }
    }

    #[test]
    fn the_role_reaches_the_profile_config_and_defaults_to_full() {
        use tcore_app::ProfileRole;
        assert_eq!(profile_config(settings()).unwrap().role, ProfileRole::Full);
        for (kind, role) in [
            (ProfileRoleKind::Full, ProfileRole::Full),
            (ProfileRoleKind::Viewer, ProfileRole::Viewer),
        ] {
            assert_eq!(ProfileRole::from(kind), role);
            let config =
                profile_config(ProfileSettings { role: Some(kind), ..settings() }).unwrap();
            assert_eq!(config.role, role);
        }
        assert_eq!(ProfileRoleKind::default(), ProfileRoleKind::Full);
        let text =
            format!("{:?}", ProfileSettings { role: Some(ProfileRoleKind::Viewer), ..settings() });
        assert!(text.contains("Viewer"), "{text}");
    }

    #[test]
    fn read_only_and_vanished_content_have_their_own_errors() {
        assert_eq!(DriveError::from(AppError::ReadOnlyProfile), DriveError::ReadOnlyProfile);
        // A viewer reading content another device removed: "not found", not a failure.
        assert_eq!(DriveError::from(AppError::NotFound), DriveError::NotFound);
        // The engine's refusal reaches the FFI as the same error.
        assert_eq!(
            DriveError::from(AppError::from(tcore_sync::EngineError::ReadOnly)),
            DriveError::ReadOnlyProfile
        );
    }

    #[test]
    fn a_viewer_profile_refuses_changes_through_the_ffi() {
        let keychain = Arc::new(MemoryKeychain::default());
        let viewer = ProfileSettings {
            platform: PlatformKind::Tvos,
            role: Some(ProfileRoleKind::Viewer),
            ..settings()
        };
        let p = block_on_foreign(DriveProfile::open(dir("viewer"), viewer, keychain)).unwrap();
        // Refused before the "not signed in" check: nothing is attempted.
        assert_eq!(
            block_on_foreign(p.set_photo_favorite("1".repeat(32), true)),
            Err(DriveError::ReadOnlyProfile)
        );
        assert_eq!(
            block_on_foreign(p.create_folder(p.root(), "a".into())),
            Err(DriveError::ReadOnlyProfile)
        );
        // Reads behave as on any signed-out profile; no contact loss while signed out.
        let st = p.status();
        assert_eq!(st.account, AccountStateKind::SignedOut);
        assert!(!st.server_contact_lost);
        // The status stream carries the field too and does not keep the profile alive.
        let stream = Arc::clone(&p).watch_status();
        let first =
            block_on_foreign(Arc::clone(&stream).next(Arc::new(CancelToken::new()))).unwrap();
        assert!(first.is_some_and(|s| !s.server_contact_lost));
        drop(p);
        assert!(stream.profile.upgrade().is_none());
    }

    #[test]
    fn a_full_profile_is_not_read_only() {
        let keychain = Arc::new(MemoryKeychain::default());
        let full = ProfileSettings { role: Some(ProfileRoleKind::Full), ..settings() };
        let p = block_on_foreign(DriveProfile::open(dir("full-role"), full, keychain)).unwrap();
        assert_eq!(
            block_on_foreign(p.set_photo_favorite("1".repeat(32), true)),
            Err(DriveError::NotSignedIn)
        );
    }

    #[test]
    fn folder_usage_needs_a_signed_in_profile() {
        let keychain = Arc::new(MemoryKeychain::default());
        let p = block_on_foreign(DriveProfile::open(dir("folder-usage"), settings(), keychain))
            .unwrap();
        assert_eq!(p.folder_usage(p.root()), Err(DriveError::NotSignedIn));
        assert!(p.folder_usage("xyz".into()).is_err());
        let u = FolderUsageRecord::from(tcore_app::FolderUsage {
            files: 3,
            folders: 1,
            bytes: 30,
            uploading_files: 1,
            uploading_bytes: 10,
        });
        assert_eq!(
            (u.files, u.folders, u.bytes, u.uploading_files, u.uploading_bytes),
            (3, 1, 30, 1, 10)
        );
    }
}
