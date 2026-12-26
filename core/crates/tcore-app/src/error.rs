// SPDX-License-Identifier: Apache-2.0
//! The one error type of the facade, shaped for the UI: every variant is something a screen can
//! say or act on. No variant carries a secret, a password, a key, a host name or server text.

use std::fmt;

use tcore_api::ApiError;
use tcore_store::StoreError;
use tcore_sync::EngineError;

/// What went wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppError {
    /// An argument was rejected before any work started.
    InvalidInput(String),
    /// The action needs a signed-in profile.
    NotSignedIn,
    /// The action needs connected storage.
    StorageNotConnected,
    /// The profile is already signed in.
    AlreadySignedIn,
    /// Wrong password or unknown account (deliberately indistinguishable).
    InvalidCredentials,
    /// The e-mail code is wrong, expired or used up.
    InvalidCode,
    /// The recovery phrase or code did not check out (or the phrase is malformed).
    InvalidRecovery(String),
    /// The address is already registered.
    EmailTaken,
    /// Sign-up is closed on this server.
    SignupClosed,
    /// The session was revoked or expired, or this device was removed: sign in again.
    SessionExpired,
    /// Too many devices; remove one first.
    DeviceLimit,
    /// Too many attempts; try again after the given seconds.
    RateLimited {
        /// Seconds to wait.
        retry_after_secs: u64,
    },
    /// The server or the network is unreachable; the action can be retried.
    Offline,
    /// The app is too old for the server or the data: update it.
    UpdateRequired,
    /// The server broke its protocol (possible tampering). Not retried.
    ServerMisbehaved(String),
    /// The item does not exist (any more).
    NotFound,
    /// The change is not possible in the current tree (in the trash, not a folder, …).
    Rejected(String),
    /// The name is taken in the folder (by an item outside the trash, pending changes
    /// included).
    NameTaken {
        /// The name, as the core would store it (sanitized).
        name: String,
    },
    /// The item changed since the caller read it (gone, in the trash, not a file, or another
    /// version): the decision it was read for no longer holds.
    Changed,
    /// Signing out would lose changes that are not synchronised yet.
    UnsyncedChanges {
        /// How many changes.
        count: u64,
    },
    /// Storage: the host is not reachable.
    StorageUnreachable(String),
    /// Storage: the server's host key differs from the one trusted for this account. Never
    /// accepted automatically.
    HostKeyChanged {
        /// The trusted fingerprint.
        expected: String,
        /// The one the server presented.
        actual: String,
    },
    /// Storage: the password or key was refused.
    StorageAuthFailed,
    /// Storage: full (on a sub-account: the whole box is full).
    StorageFull,
    /// Storage: a blob failed authentication or integrity checks.
    Integrity(String),
    /// Storage: another failure, with its stable code.
    Storage {
        /// `StoreError::code()`.
        code: String,
        /// Description without account details.
        message: String,
    },
    /// Remote changes are not applied because verification failed (see the status).
    Halted(String),
    /// Storage: the folder already holds another account's data (or data this account cannot
    /// prove to be its own). Nothing was saved; connecting again with `suggested_root` (a fresh
    /// folder on the same storage, already checked to hold nothing foreign) avoids it.
    StorageInUse {
        /// The folder to use instead, relative to the login directory (or absolute).
        suggested_root: String,
    },
    /// The profile directory is open in another process (one opener at a time).
    ProfileInUse,
    /// A local file could not be read or written.
    LocalFile(String),
    /// The secret store (Keychain) failed.
    SecretStore(String),
    /// The call was cancelled.
    Cancelled,
    /// Share links: the link expired or was revoked (`state` is `expired` or `revoked`).
    ShareGone {
        /// `expired` or `revoked`.
        state: String,
    },
    /// Share links: the operator removed the link (or blocked the account); `reason` is the
    /// takedown code (`illegal_content`, `copyright`, …, `account_blocked`).
    ShareRemoved {
        /// The reason code.
        reason: String,
    },
    /// Share links: the server definitely refused the request (`code` is its error code, such
    /// as `too_many_shares`, `sharing_blocked`, `share_reader_not_verified`); nothing was
    /// created and the folder on the storage was deleted.
    ShareRefused {
        /// The server's code (sanitised).
        code: String,
    },
    /// Share links: this server does not serve links (`/v1/meta` has no `shares`).
    SharesUnsupported,
    /// Share links: the link or its manifest needs a newer app.
    ShareNewerVersion,
    /// The call needs the account password (re-authentication) and none was given.
    PasswordRequired,
    /// Managed storage: the server refused the invite code.
    ManagedStorage(ManagedRefusal),
    /// This profile is a viewer (read-only device, `ProfileRole::Viewer`): it never changes
    /// the library, the storage or the account. Nothing was done.
    ReadOnlyProfile,
    /// Pairing: the scanned text is not a TV's pairing code. Nothing was sent.
    PairingUnreadable,
    /// Pairing: the TV uses another server (`host[:port]` from its code, shown as "This TV uses
    /// another server (host)."). Nothing was sent. The one variant that names a host: it is
    /// the TV's, read from the screen, not this account's.
    PairingWrongServer {
        /// The TV's server.
        host: String,
    },
    /// Pairing: the typed code is wrong; `remaining` tries left (at `0` the TV's code was
    /// cancelled and it shows a new one).
    PairingCodeMismatch {
        /// Tries left.
        remaining: u8,
    },
    /// Pairing: the TV's code expired, was cancelled or used, or the pairing is past this
    /// step: scan the TV's current code.
    PairingExpired,
    /// Pairing: another device is already adding this TV.
    PairingInUse,
    /// Pairing: this server cannot pair devices (it predates pairing).
    PairingUnavailable,
    /// A bug or an unexpected state.
    Internal(String),
}

/// Why the server refused to hand out managed storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ManagedRefusal {
    /// The invite code is wrong, expired or used by another account (one answer for all).
    InviteInvalid,
    /// The account already has managed storage.
    AlreadyManaged,
    /// The account claimed the storage before, but its one-time password is gone: only the
    /// administrator can help (a new invite).
    PasswordGone,
    /// The server offers no managed storage.
    Unavailable,
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::NotSignedIn => f.write_str("not signed in"),
            Self::StorageNotConnected => f.write_str("storage is not connected"),
            Self::AlreadySignedIn => f.write_str("already signed in"),
            Self::InvalidCredentials => f.write_str("wrong e-mail or password"),
            Self::InvalidCode => f.write_str("the code is wrong or expired"),
            Self::InvalidRecovery(m) => write!(f, "recovery failed: {m}"),
            Self::EmailTaken => f.write_str("this e-mail address is already registered"),
            Self::SignupClosed => f.write_str("sign-up is closed on this server"),
            Self::SessionExpired => f.write_str("signed out: sign in again"),
            Self::DeviceLimit => f.write_str("too many devices"),
            Self::RateLimited { retry_after_secs } => {
                write!(f, "too many attempts; retry in {retry_after_secs} s")
            }
            Self::Offline => f.write_str("offline"),
            Self::UpdateRequired => f.write_str("update the app"),
            Self::ServerMisbehaved(m) => write!(f, "the server broke its protocol: {m}"),
            Self::NotFound => f.write_str("not found"),
            Self::Rejected(m) => write!(f, "not possible: {m}"),
            Self::NameTaken { name } => write!(f, "an item named \"{name}\" exists"),
            Self::Changed => f.write_str("the item changed meanwhile"),
            Self::UnsyncedChanges { count } => {
                write!(f, "{count} changes are not synchronised yet")
            }
            Self::StorageUnreachable(m) => write!(f, "storage unreachable: {m}"),
            Self::HostKeyChanged { .. } => f.write_str("the storage server's identity changed"),
            Self::StorageAuthFailed => f.write_str("storage refused the credentials"),
            Self::StorageFull => f.write_str("storage is full"),
            Self::Integrity(m) => write!(f, "integrity check failed: {m}"),
            Self::Storage { code, message } => write!(f, "storage error {code}: {message}"),
            Self::Halted(m) => write!(f, "synchronisation stopped: {m}"),
            Self::StorageInUse { .. } => {
                f.write_str("the storage folder already holds another account's data")
            }
            Self::ProfileInUse => f.write_str("this profile is open in another process"),
            Self::LocalFile(m) => write!(f, "local file: {m}"),
            Self::SecretStore(m) => write!(f, "keychain: {m}"),
            Self::Cancelled => f.write_str("cancelled"),
            Self::ShareGone { state } => write!(f, "the link is {state}"),
            Self::ShareRemoved { reason } => write!(f, "the link was removed ({reason})"),
            Self::ShareRefused { code } => write!(f, "the server refused the link ({code})"),
            Self::SharesUnsupported => f.write_str("this server does not support links"),
            Self::ShareNewerVersion => f.write_str("this link needs a newer app"),
            Self::PasswordRequired => f.write_str("the account password is needed"),
            Self::ManagedStorage(r) => match r {
                ManagedRefusal::InviteInvalid => f.write_str("the invite code is not valid"),
                ManagedRefusal::AlreadyManaged => {
                    f.write_str("the account already has managed storage")
                }
                ManagedRefusal::PasswordGone => {
                    f.write_str("the invite was used already; ask for a new one")
                }
                ManagedRefusal::Unavailable => f.write_str("this server offers no managed storage"),
            },
            Self::ReadOnlyProfile => f.write_str("this device can only view the library"),
            Self::PairingUnreadable => f.write_str("not a pairing code"),
            Self::PairingWrongServer { host } => write!(f, "the TV uses another server ({host})"),
            Self::PairingCodeMismatch { remaining } => {
                write!(f, "wrong code; {remaining} tries left")
            }
            Self::PairingExpired => f.write_str("the TV's code expired; scan its current code"),
            Self::PairingInUse => f.write_str("another device is already adding this TV"),
            Self::PairingUnavailable => f.write_str("this server cannot pair devices"),
            Self::Internal(m) => write!(f, "internal error: {m}"),
        }
    }
}

impl std::error::Error for AppError {}

/// Shorthand.
pub type AppResult<T> = Result<T, AppError>;

impl From<ApiError> for AppError {
    fn from(e: ApiError) -> Self {
        match e {
            ApiError::Offline
            | ApiError::Timeout
            | ApiError::ConnectionLost
            | ApiError::ServerUnavailable { .. }
            | ApiError::ServerInternal
            | ApiError::Tls => Self::Offline,
            // `password_changed`: the password changed between the two steps; start again.
            ApiError::InvalidCredentials | ApiError::LoginExpired | ApiError::PasswordChanged => {
                Self::InvalidCredentials
            }
            ApiError::InvalidCode | ApiError::InvalidTicket => Self::InvalidCode,
            ApiError::InvalidRecovery => {
                Self::InvalidRecovery("the code or the recovery phrase is wrong".into())
            }
            ApiError::EmailTaken => Self::EmailTaken,
            ApiError::SignupClosed => Self::SignupClosed,
            ApiError::SessionExpired | ApiError::Forbidden | ApiError::AccountDisabled => {
                Self::SessionExpired
            }
            ApiError::DeviceLimit => Self::DeviceLimit,
            ApiError::RateLimited { retry_after }
            | ApiError::TooManyPendingUploads { retry_after }
            | ApiError::TempQuotaExceeded { retry_after }
            | ApiError::TooManyUploads { retry_after }
            | ApiError::ShareEgressExceeded { retry_after } => {
                Self::RateLimited { retry_after_secs: retry_after.as_secs() }
            }
            ApiError::StorageHostNotAllowed => {
                Self::Rejected("the server does not deliver to this storage host or port".into())
            }
            ApiError::GatewayNotEnabled => Self::Rejected("the photo gateway is not set up".into()),
            ApiError::GatewayDisabled => Self::Rejected("this server has no photo gateway".into()),
            ApiError::LocalIo(kind) => Self::LocalFile(format!("{kind:?}")),
            ApiError::ClientTooOld | ApiError::UnsupportedServer(_) => Self::UpdateRequired,
            ApiError::NotSignedIn => Self::NotSignedIn,
            ApiError::NotFound | ApiError::ObjectNotFound => Self::NotFound,
            ApiError::Cancelled => Self::Cancelled,
            ApiError::InvalidInput(m) => Self::InvalidInput(m.to_owned()),
            ApiError::ProtocolViolation(v) => Self::ServerMisbehaved(format!("{v:?}")),
            ApiError::SessionStore(e) => Self::SecretStore(e.to_string()),
            ApiError::ShareGone { state } => Self::ShareGone { state: state.as_str().to_owned() },
            ApiError::ShareRemoved { reason } => {
                Self::ShareRemoved { reason: reason.as_str().to_owned() }
            }
            ApiError::TooManyShares { .. } => Self::ShareRefused { code: "too_many_shares".into() },
            ApiError::ShareExists => Self::ShareRefused { code: "share_exists".into() },
            ApiError::ShareReaderNotVerified => {
                Self::ShareRefused { code: "share_reader_not_verified".into() }
            }
            ApiError::ManifestNotFound => Self::ShareRefused { code: "manifest_not_found".into() },
            ApiError::SharingBlocked => Self::ShareRefused { code: "sharing_blocked".into() },
            ApiError::ShareUnavailable => Self::ShareRefused { code: "share_unavailable".into() },
            ApiError::StorageUnavailable { .. } => {
                Self::StorageUnreachable("the server cannot reach the storage".into())
            }
            ApiError::InviteInvalid => Self::ManagedStorage(ManagedRefusal::InviteInvalid),
            ApiError::AlreadyManaged => Self::ManagedStorage(ManagedRefusal::AlreadyManaged),
            ApiError::PasswordGone => Self::ManagedStorage(ManagedRefusal::PasswordGone),
            ApiError::ManagedStorageDisabled => Self::ManagedStorage(ManagedRefusal::Unavailable),
            // Pairing.
            ApiError::ViewOnlyDevice => Self::ReadOnlyProfile,
            ApiError::PairingPayload(_) => Self::PairingUnreadable,
            ApiError::PairingWrongServer { host } => Self::PairingWrongServer { host },
            ApiError::PairingCodeMismatch { remaining } => Self::PairingCodeMismatch { remaining },
            ApiError::PairingExpired | ApiError::PairingState | ApiError::PairingProofInvalid => {
                Self::PairingExpired
            }
            ApiError::PairingInUse => Self::PairingInUse,
            ApiError::PairingBusy { retry_after } => Self::RateLimited {
                retry_after_secs: retry_after.map_or(1, |d| d.as_secs().max(1)),
            },
            ApiError::PairingProtocol(what) => Self::ServerMisbehaved(what.to_owned()),
            ApiError::PairingNoStorage => Self::StorageNotConnected,
            other => Self::Internal(other.to_string()),
        }
    }
}

impl From<StoreError> for AppError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => Self::NotFound,
            StoreError::HostKeyMismatch { expected, actual } => {
                Self::HostKeyChanged { expected, actual }
            }
            StoreError::AuthFailed => Self::StorageAuthFailed,
            StoreError::QuotaExceeded => Self::StorageFull,
            StoreError::Cancelled => Self::Cancelled,
            StoreError::IntegrityMismatch(m) => Self::Integrity(m),
            StoreError::ConnectionLost(m) => Self::StorageUnreachable(m),
            StoreError::Timeout => Self::StorageUnreachable("timeout".into()),
            other => Self::Storage { code: other.code().to_owned(), message: other.to_string() },
        }
    }
}

impl AppError {
    /// The error for an intent the engine rejected with `reason`: the typed name and change
    /// conflicts, [`AppError::Rejected`] for the rest.
    #[must_use]
    pub fn rejected(reason: String) -> Self {
        if let Some(name) = tcore_sync::name_taken_in(&reason) {
            return Self::NameTaken { name: name.to_owned() };
        }
        if reason == tcore_sync::CHANGED {
            return Self::Changed;
        }
        Self::Rejected(reason)
    }
}

impl From<EngineError> for AppError {
    fn from(e: EngineError) -> Self {
        match e {
            EngineError::Rejected(m) => Self::Rejected(m),
            EngineError::Meta(m) => Self::Internal(format!("database: {m}")),
            EngineError::ReadOnly => Self::ReadOnlyProfile,
        }
    }
}

impl From<tcore_meta::MetaError> for AppError {
    fn from(e: tcore_meta::MetaError) -> Self {
        Self::Internal(format!("database: {e}"))
    }
}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        Self::LocalFile(e.to_string())
    }
}
