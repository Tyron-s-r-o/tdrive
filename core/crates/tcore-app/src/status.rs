// SPDX-License-Identifier: Apache-2.0
//! What the status bar shows: account state, sync state, typed problems the user can act on.

use tcore_meta::db::HaltRecord;
use tcore_sync::Phase;

/// Where the profile is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountState {
    /// No account on this profile (or signed out).
    SignedOut,
    /// Signed in; storage is not connected yet.
    NeedsStorage,
    /// Signed in with storage: the drive is usable.
    Ready,
}

/// What synchronisation is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyncState {
    /// Not running (signed out, no storage).
    Stopped,
    /// Up to date.
    Idle,
    /// Working.
    Syncing,
    /// Server or storage unreachable; changes are kept and sent later.
    Offline,
    /// Remote changes are not applied: verification failed (see the problem).
    Halted,
}

/// Kind of a verification failure, for the message and the offered actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerificationFailure {
    /// The server showed different histories to different devices (fork).
    Fork,
    /// The server (or the storage) went back to an older state, or withholds changes.
    Rollback,
    /// An operation, checkpoint or snapshot failed authentication (tampering).
    Tampering,
    /// This device's own data is older than what the server or the storage shows (restored
    /// from a backup?); continuing could corrupt history.
    LocalStateRolledBack,
    /// The server broke its protocol.
    ProtocolViolation,
    /// The data was written by a newer app: update.
    NeedsUpdate,
    /// The storage folder holds another account's data: a checkpoint or snapshot did not open
    /// with this account's keys, and a look at the folder found drive data that is not this
    /// account's. Move that data out of the folder, then check again
    /// ([`Profile::retry_sync`](crate::Profile::retry_sync)).
    ForeignData,
}

impl VerificationFailure {
    /// Classifies a halt code (`tcore_meta::VerifyError::code`).
    #[must_use]
    pub fn from_code(code: &str) -> Self {
        match code {
            "device_fork" | "base_chain_mismatch" | "checkpoint_fork" => Self::Fork,
            "gap"
            | "unexpected_seq"
            | "device_gap"
            | "head_rollback"
            | "withheld"
            | "checkpoint_rollback"
            | "replay" => Self::Rollback,
            "local_state_rolled_back" => Self::LocalStateRolledBack,
            "server_violation" | "ack_invalid" | "own_op_mismatch" => Self::ProtocolViolation,
            "unsupported_schema" => Self::NeedsUpdate,
            _ => Self::Tampering,
        }
    }
}

/// A problem the user should know about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// Remote changes stopped (security state; never cleared automatically). Local changes are
    /// kept in the outbox.
    VerificationFailed {
        /// Kind.
        kind: VerificationFailure,
        /// Stable code.
        code: String,
        /// Description.
        message: String,
    },
    /// The session ended (signed out elsewhere, password changed with "sign out other
    /// devices", device removed): sign in again.
    SignedOutRemotely,
    /// The storage server presented a different host key. Never accepted automatically.
    StorageHostKeyChanged,
    /// The storage refused the key.
    StorageAuthFailed,
    /// The storage is full.
    StorageFull,
    /// The app is too old.
    UpdateRequired,
}

impl Problem {
    pub(crate) fn from_halt(h: &HaltRecord) -> Self {
        Self::VerificationFailed {
            kind: VerificationFailure::from_code(&h.code),
            code: h.code.clone(),
            message: h.message.clone(),
        }
    }
}

/// The status of a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Account state.
    pub account: AccountState,
    /// Sync state.
    pub sync: SyncState,
    /// Problems, most important first.
    pub problems: Vec<Problem>,
    /// The app reported the network as usable.
    pub online: bool,
    /// The WebSocket to the server is connected (live changes).
    pub server_connected: bool,
    /// Verified and applied position of the log.
    pub applied_seq: u64,
    /// Highest head the server reported.
    pub server_head: u64,
    /// Local changes not confirmed by the server yet.
    pub pending_changes: u64,
    /// Blobs not uploaded yet.
    pub pending_uploads: u64,
    /// Open storage connections of this device.
    pub storage_connections: u32,
    /// When the server session expires unless used (unix seconds; the server slides it on use).
    pub session_expires_at: Option<u64>,
    /// How many uploads the photo gateway announced as stored on the box since the profile
    /// opened (a change means: list them with `gateway_uploads`).
    pub gateway_uploads_stored: u64,
}

impl Status {
    pub(crate) fn signed_out() -> Self {
        Self {
            account: AccountState::SignedOut,
            sync: SyncState::Stopped,
            problems: Vec::new(),
            online: true,
            server_connected: false,
            applied_seq: 0,
            server_head: 0,
            pending_changes: 0,
            pending_uploads: 0,
            storage_connections: 0,
            session_expires_at: None,
            gateway_uploads_stored: 0,
        }
    }

    pub(crate) fn sync_from(phase: Phase) -> SyncState {
        match phase {
            Phase::Idle => SyncState::Idle,
            Phase::Syncing => SyncState::Syncing,
            Phase::Offline => SyncState::Offline,
            Phase::Halted => SyncState::Halted,
        }
    }
}

/// Storage capacity (statvfs on the box; on a sub-account the whole box).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageSpace {
    /// Total bytes.
    pub total: u64,
    /// Free bytes.
    pub free: u64,
    /// Used bytes (`total - free`).
    pub used: u64,
}

/// What still fits on the storage ([`Profile::storage_room`](crate::Profile::storage_room)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageRoom {
    /// Capacity (managed storage: the quota).
    pub total: u64,
    /// Stored now.
    pub used: u64,
    /// On this device only, waiting for its upload.
    pub waiting: u64,
    /// Left once everything that waits is stored (0 when it does not fit).
    pub free: u64,
    /// The storage is full: uploads wait and new content is refused.
    pub full: bool,
}
