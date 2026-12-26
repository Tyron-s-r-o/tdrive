// SPDX-License-Identifier: Apache-2.0
//! The one error type of this crate.
//!
//! Four classes:
//!
//! - **transport**: the request did not complete ([`ApiError::Offline`], [`ApiError::Timeout`],
//!   [`ApiError::Tls`], [`ApiError::ConnectionLost`], [`ApiError::ServerUnavailable`]);
//! - **server**: the server answered with a problem+json `code`; every code it
//!   defines has a variant, unknown codes are [`ApiError::UnknownServerError`];
//! - **protocol violation**: the server said something the protocol does not allow
//!   ([`ApiError::ProtocolViolation`]). The server is not trusted, so this is an alarm for the
//!   caller, not a retryable failure;
//! - **local**: invalid input, no session, cancellation, key-material errors.
//!
//! No variant carries a secret, an e-mail address, a token or free text from the server.

use std::fmt;
use std::time::Duration;

use tcore_crypto::CryptoError;

use crate::oplog::SnapshotInfo;
use crate::session::SessionStoreError;

/// Errors of every call in this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApiError {
    // ----- transport -----
    /// The network is unavailable or the host name does not resolve.
    Offline,
    /// The request or the connection set-up took too long.
    Timeout,
    /// The TLS handshake failed: the certificate was not trusted by the operating system, did
    /// not match the host, or the server spoke no acceptable TLS.
    Tls,
    /// The connection broke while the request or response was in flight. The request may or may
    /// not have reached the server.
    ConnectionLost,
    /// The server refused the connection or answered 502/503/504 (deploys, maintenance).
    ServerUnavailable {
        /// `Retry-After`, if the server sent one.
        retry_after: Option<Duration>,
    },

    // ----- server error codes -----
    /// `400 invalid_request`: the server could not accept the request as sent.
    InvalidRequest,
    /// `400 invalid_code`: the e-mail code is wrong, expired or used up.
    InvalidCode,
    /// `400 invalid_ticket`: a signup, re-auth or recovery ticket is invalid, expired or used.
    InvalidTicket,
    /// `400 invalid_recovery`: the e-mail code or the recovery phrase did not check out.
    InvalidRecovery,
    /// `400 opaque_error`: the server rejected an OPAQUE message.
    OpaqueRejected,
    /// `400 invalid_topic`: push topic not allowed.
    InvalidTopic,
    /// `400 client_header_required`: the request carried no `TDrive-Client` header. This crate
    /// always sends one, so this means something between the client and the server removed it.
    ClientHeaderRequired,
    /// `400 storage_host_not_allowed` (`POST /v1/gateway/enable`): the storage host does not
    /// resolve to addresses the server may connect to, or the port is not one of its storage
    /// ports.
    StorageHostNotAllowed,
    /// `401 unauthorized`: the session token is missing, revoked or expired. Sign in again with
    /// the password; this crate never does that on its own.
    SessionExpired,
    /// `401 invalid_credentials` or a login the client itself rejected: wrong password or no
    /// such account. The two are deliberately indistinguishable.
    InvalidCredentials,
    /// `401 login_expired`: the OPAQUE login took longer than the server keeps its state.
    LoginExpired,
    /// `401 password_changed` (`login/finish`, `reauth/finish`): the password was changed
    /// between the start and the finish of this sign-in. Start again with the current password.
    PasswordChanged,
    /// `403 forbidden`.
    Forbidden,
    /// `403 signup_closed`.
    SignupClosed,
    /// `403 account_disabled`.
    AccountDisabled,
    /// `403 device_limit`: too many devices; remove one first.
    DeviceLimit,
    /// `404 not_found`.
    NotFound,
    /// `409 head_mismatch`: `expected_head` was not the current head.
    HeadMismatch {
        /// The server's head.
        head: u64,
    },
    /// `409 idempotency_conflict`: a `client_op_id` was reused with a different payload.
    IdempotencyConflict,
    /// `409 version_conflict`: optimistic version check failed.
    VersionConflict {
        /// The server's current version, if it said.
        current: Option<u64>,
    },
    /// `409 snapshot_out_of_order`.
    SnapshotOutOfOrder,
    /// `409 email_taken`.
    EmailTaken,
    /// `409 gateway_not_enabled` (also `403` on the upload host): the account has no upload
    /// gateway set up (or it is not verified yet, on the upload host).
    GatewayNotEnabled,
    /// `409 no_identity_key` (upload host): the account has no identity public key to seal to.
    NoIdentityKey,
    /// `409 upload_complete` (upload host): the upload is already complete.
    UploadComplete,
    /// `410 cursor_compacted`: ops below the cursor were compacted; bootstrap from the snapshot.
    CursorCompacted {
        /// Ops up to here are gone from the server.
        compacted_through: u64,
        /// The newest registered snapshot.
        latest_snapshot: Option<SnapshotInfo>,
    },
    /// `413 payload_too_large`.
    PayloadTooLarge,
    /// `415 unsupported_media_type`.
    UnsupportedMediaType,
    /// `415 not_a_tdrive_object` (upload host, ciphertext mode): the bytes are not a tDrive
    /// object.
    NotATdriveObject,
    /// `421 misdirected`: uploads are served by the upload host (`/v1/meta` `gateway_url`), not
    /// by the main API.
    Misdirected,
    /// `426 client_too_old`: update the app.
    ClientTooOld,
    /// `429 rate_limited`. Also `login/start` for a new device in a place the account has not
    /// used while its address is under attack: wait, or use recovery.
    RateLimited {
        /// How long to wait (from `Retry-After`, clamped to one second … one day).
        retry_after: Duration,
    },
    /// `429 too_many_pending_uploads` (upload host): too many uploads of the account are not yet
    /// stored on the box.
    TooManyPendingUploads {
        /// How long to wait (from `Retry-After`, clamped to one second … one day).
        retry_after: Duration,
    },
    /// `429 temp_quota_exceeded` (upload host): the account's temporary space on the gateway is
    /// full until deliveries catch up.
    TempQuotaExceeded {
        /// How long to wait (from `Retry-After`, clamped to one second … one day).
        retry_after: Duration,
    },
    /// `429 too_many_uploads` (upload host): too many uploads started or streaming at once.
    TooManyUploads {
        /// How long to wait (from `Retry-After`, clamped to one second … one day).
        retry_after: Duration,
    },
    /// `500 internal`.
    ServerInternal,
    /// `501 not_implemented`.
    NotImplemented,
    /// `501 gateway_disabled`: this server has no upload gateway.
    GatewayDisabled,
    /// `507 quota_exceeded`.
    QuotaExceeded,
    // ----- share links -----
    /// `409 share_exists`: the share id is in use or tombstoned (and the request was not an
    /// identical repeat).
    ShareExists,
    /// `409 share_reader_not_verified`: the account has no verified share reader.
    ShareReaderNotVerified,
    /// `409 manifest_not_found`: the manifest is not a regular file of allowed size in the share
    /// folder.
    ManifestNotFound,
    /// `403 sharing_blocked`: the operator blocked this account from creating links.
    SharingBlocked,
    /// `429 too_many_shares`: the account's live-share limit.
    TooManyShares {
        /// How long to wait (from `Retry-After`, clamped to one second … one day).
        retry_after: Duration,
    },
    /// `429 share_egress_exceeded`: the daily download budget of the share, the account or the
    /// server is used up.
    ShareEgressExceeded {
        /// How long to wait (until the next UTC day at the latest).
        retry_after: Duration,
    },
    /// Owner API `410 share_gone` / public `410`: the share expired or was revoked.
    ShareGone {
        /// `expired` or `revoked` (sanitised; another value from a newer server is kept as is).
        state: ServerCode,
    },
    /// Owner API `451 share_removed` / public `451`: taken down by the operator or the account
    /// is blocked.
    ShareRemoved {
        /// The reason code (`illegal_content`, `copyright`, …, `account_blocked`), sanitised.
        reason: ServerCode,
    },
    /// `503 storage_unavailable`: the server could not reach the box (retry).
    StorageUnavailable {
        /// `Retry-After`, if the server sent one.
        retry_after: Option<Duration>,
    },
    /// `503 share_unavailable`: the account has no verified share reader, so nothing can be served.
    ShareUnavailable,
    /// `404 object_not_found`: the share exists but the object is not on the box.
    ObjectNotFound,
    // ----- managed storage -----
    /// `404 invite_invalid` (`POST /v1/managed-storage/claim`): the invite code is unknown,
    /// expired or used by another account (one answer for all three).
    InviteInvalid,
    /// `409 already_managed`: the account already has managed storage (another slot).
    AlreadyManaged,
    /// `409 password_gone`: this account claimed the slot, but its one-time password was
    /// already removed; only the administrator can help.
    PasswordGone,
    /// `503 managed_storage_disabled`: this server offers no managed storage.
    ManagedStorageDisabled,
    /// `404 not_managed`: the account has no managed storage.
    NotManaged,

    // ----- device role and pairing -----
    /// `403 view_only_device`: this device is a viewer and may not do this.
    /// It stays signed in.
    ViewOnlyDevice,
    /// `404 pairing_not_found`: the pairing link is unknown, expired, cancelled or used (one
    /// answer for all). The TV starts over with a new code; the phone scans again.
    PairingExpired,
    /// `409 pairing_in_use`: another device of the account is already approving this TV.
    PairingInUse,
    /// `409 pairing_state`: the link is not in the state this step needs (for example a hello
    /// with another nonce after one went through: reuse the nonce,
    /// [`ApiClient::pairing_inspect_with_nonce`](crate::ApiClient::pairing_inspect_with_nonce)).
    PairingState,
    /// `403 pairing_proof_invalid`: the approval's proof did not check out; the link is gone.
    PairingProofInvalid,
    /// `503 pairing_busy`: the server holds too many pairing links right now.
    PairingBusy {
        /// `Retry-After`, if the server sent one.
        retry_after: Option<Duration>,
    },

    /// A well-formed error with a code this build does not know.
    UnknownServerError {
        /// HTTP status.
        status: u16,
        /// The sanitised code.
        code: ServerCode,
    },

    // ----- the server is not trusted -----
    /// The server said something the protocol does not allow.
    ProtocolViolation(Violation),

    // ----- local -----
    /// An argument is out of range or malformed; nothing was sent.
    InvalidInput(&'static str),
    /// The call needs a session and none is stored.
    NotSignedIn,
    /// The server speaks an API version or OPAQUE suite this build does not implement.
    UnsupportedServer(&'static str),
    /// Key material could not be created or opened.
    Crypto(CryptoError),
    /// The session store failed.
    SessionStore(SessionStoreError),
    /// The [`CancelToken`](crate::CancelToken) fired.
    Cancelled,
    /// Writing to a caller-given destination failed (for example the account export's file).
    LocalIo(std::io::ErrorKind),
    /// A bug or a missing runtime in this process (never caused by the server).
    Internal(&'static str),
    /// The scanned text is not a valid pairing code; nothing was sent.
    PairingPayload(crate::pairing::PayloadError),
    /// The TV uses another server than this device (`host[:port]` of the TV's origin, from the
    /// QR, ASCII); nothing was sent.
    PairingWrongServer {
        /// The TV's server, `host[:port]`.
        host: String,
    },
    /// The typed code is not the one the TV shows. `remaining` tries are left; at `0` the
    /// link was cancelled.
    PairingCodeMismatch {
        /// Tries left.
        remaining: u8,
    },
    /// The pairing left its order (for example `approved` before this TV showed a code, or a
    /// new hello after the code was shown). The link was cancelled; start over.
    PairingProtocol(&'static str),
    /// The approving account has no storage connection yet ("Connect storage in tDrive
    /// first."); the new device was removed again.
    PairingNoStorage,
}

/// What exactly the server got wrong. Fixed strings only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Violation {
    /// The response body exceeded the limit for this endpoint.
    BodyTooLarge {
        /// The limit in bytes.
        limit: usize,
    },
    /// The response had a missing or unexpected `Content-Type`.
    ContentType,
    /// The response body was not valid JSON of the expected shape.
    MalformedBody,
    /// A field was out of range, not valid base64url, not a UUID or otherwise malformed.
    InvalidField(&'static str),
    /// An HTTP status the endpoint never returns (for example a redirect).
    UnexpectedStatus(u16),
    /// A head (or cursor) went backwards: the server serves an older history than this client
    /// has already seen (rollback, restore from backup, or a fork).
    HeadRegressed {
        /// The highest value seen before.
        known: u64,
        /// What the server served now.
        served: u64,
    },
    /// A key-bundle or storage-connection version went backwards.
    VersionRegressed {
        /// The highest version seen before.
        known: u64,
        /// What the server served now.
        served: u64,
    },
    /// Ops were not contiguous: the server withheld, duplicated or reordered ops.
    LogGap {
        /// The seq that had to come next.
        expected: u64,
        /// The seq that came.
        found: u64,
    },
    /// A page of ops contradicts its own `head` / `has_more`.
    InconsistentPage(&'static str),
    /// The answer to an op submission does not match the submitted batch.
    SubmitMismatch(&'static str),
    /// The key bundle is not the account's: the wrapped master key does not open, or the served
    /// public key is not the one derived from the master key.
    KeyBundle(&'static str),
    /// A WebSocket frame the protocol does not allow.
    Frame(&'static str),
    /// A pairing message that does not check out: the grant does not open, the challenge does
    /// not open with the account's key, the hello is not for a viewer, the account's e-mail
    /// differs from the approver's.
    Pairing(&'static str),
}

/// An unknown server error code, sanitised: at most 64 characters of `[a-z0-9_]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerCode(String);

impl ServerCode {
    /// Sanitises `raw`; anything outside the allowed shape becomes `"invalid"`.
    #[must_use]
    pub fn sanitize(raw: &str) -> Self {
        let ok = !raw.is_empty()
            && raw.len() <= 64
            && raw.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        Self(if ok { raw.to_owned() } else { "invalid".to_owned() })
    }

    /// The code.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl ApiError {
    /// Whether retrying the same request later can succeed without any change (network,
    /// timeouts, server restarts, rate limits).
    #[must_use]
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::Offline
                | Self::Timeout
                | Self::ConnectionLost
                | Self::ServerUnavailable { .. }
                | Self::RateLimited { .. }
                | Self::TooManyPendingUploads { .. }
                | Self::TempQuotaExceeded { .. }
                | Self::TooManyUploads { .. }
                | Self::ShareEgressExceeded { .. }
                | Self::StorageUnavailable { .. }
                | Self::PairingBusy { .. }
                | Self::ServerInternal
        )
    }

    /// The server's `Retry-After`, if any.
    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::RateLimited { retry_after }
            | Self::TooManyPendingUploads { retry_after }
            | Self::TempQuotaExceeded { retry_after }
            | Self::TooManyUploads { retry_after }
            | Self::TooManyShares { retry_after }
            | Self::ShareEgressExceeded { retry_after } => Some(*retry_after),
            Self::ServerUnavailable { retry_after }
            | Self::StorageUnavailable { retry_after }
            | Self::PairingBusy { retry_after } => *retry_after,
            _ => None,
        }
    }

    /// Whether the request may have been applied by the server although the call failed.
    #[must_use]
    pub(crate) fn is_ambiguous(&self) -> bool {
        matches!(self, Self::Timeout | Self::ConnectionLost | Self::Cancelled)
    }

    pub(crate) fn violation(v: Violation) -> Self {
        Self::ProtocolViolation(v)
    }

    /// Classifies an error response the app received outside this crate (for example the
    /// photo-upload extension's answer from the upload host): by the problem+json `code` when
    /// `body` is one, otherwise by `status`, exactly like responses this crate receives itself.
    /// `retry_after` is the raw `Retry-After` header. At most 64 KiB of `body` are looked at.
    #[must_use]
    pub fn from_problem_response(
        status: u16,
        content_type: Option<&str>,
        body: &[u8],
        retry_after: Option<&str>,
    ) -> Self {
        use crate::client::{is_media, map_problem};
        if status < 400 {
            return Self::violation(Violation::UnexpectedStatus(status));
        }
        let json = is_media(content_type, "application/problem+json")
            || is_media(content_type, "application/json");
        let problem = (json && body.len() <= 64 << 10)
            .then(|| serde_json::from_slice::<crate::wire::ProblemOut>(body).ok())
            .flatten();
        map_problem(status, problem.as_ref(), parse_retry_after(retry_after))
    }
}

impl From<CryptoError> for ApiError {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

impl From<SessionStoreError> for ApiError {
    fn from(err: SessionStoreError) -> Self {
        Self::SessionStore(err)
    }
}

impl fmt::Display for ApiError {
    #[allow(clippy::too_many_lines, reason = "one arm per variant")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Offline => f.write_str("the network is unavailable"),
            Self::Timeout => f.write_str("the server did not answer in time"),
            Self::Tls => f.write_str("the server's certificate or TLS set-up was not accepted"),
            Self::ConnectionLost => f.write_str("the connection to the server was lost"),
            Self::ServerUnavailable { .. } => f.write_str("the server is unavailable"),
            Self::InvalidRequest => f.write_str("the server rejected the request"),
            Self::InvalidCode => f.write_str("the code is wrong or expired"),
            Self::InvalidTicket => f.write_str("the authorisation expired; start again"),
            Self::InvalidRecovery => f.write_str("the code or the recovery phrase is not valid"),
            Self::OpaqueRejected => f.write_str("the server rejected the password protocol"),
            Self::InvalidTopic => f.write_str("push topic not allowed"),
            Self::ClientHeaderRequired => {
                f.write_str("the client identification header was removed on the way")
            }
            Self::StorageHostNotAllowed => {
                f.write_str("the server may not connect to this storage host or port")
            }
            Self::SessionExpired => f.write_str("the session expired or was revoked; sign in"),
            Self::InvalidCredentials => f.write_str("wrong e-mail address or password"),
            Self::LoginExpired => f.write_str("the sign-in took too long; try again"),
            Self::PasswordChanged => {
                f.write_str("the password was changed meanwhile; sign in with the current one")
            }
            Self::Forbidden => f.write_str("not allowed"),
            Self::SignupClosed => f.write_str("this server does not accept new accounts"),
            Self::AccountDisabled => f.write_str("the account is disabled"),
            Self::DeviceLimit => f.write_str("too many devices; remove one first"),
            Self::NotFound => f.write_str("not found"),
            Self::HeadMismatch { head } => write!(f, "the op log moved on (head {head})"),
            Self::IdempotencyConflict => f.write_str("an op id was reused with different content"),
            Self::VersionConflict { .. } => f.write_str("changed concurrently by another device"),
            Self::SnapshotOutOfOrder => f.write_str("snapshot out of order"),
            Self::EmailTaken => f.write_str("an account with this address exists"),
            Self::GatewayNotEnabled => {
                f.write_str("the upload gateway is not set up for this account")
            }
            Self::NoIdentityKey => f.write_str("the account has no identity key"),
            Self::UploadComplete => f.write_str("the upload is already complete"),
            Self::CursorCompacted { .. } => f.write_str("history was compacted; load the snapshot"),
            Self::PayloadTooLarge => f.write_str("the request is too large"),
            Self::UnsupportedMediaType => f.write_str("unsupported media type"),
            Self::NotATdriveObject => f.write_str("the uploaded bytes are not a tDrive object"),
            Self::Misdirected => f.write_str("uploads go to the upload host"),
            Self::ClientTooOld => f.write_str("this app version is too old for the server"),
            Self::RateLimited { retry_after } => {
                write!(f, "too many requests; retry in {} s", retry_after.as_secs())
            }
            Self::TooManyPendingUploads { retry_after } => {
                write!(
                    f,
                    "too many uploads waiting for the storage; retry in {} s",
                    retry_after.as_secs()
                )
            }
            Self::TempQuotaExceeded { retry_after } => {
                write!(
                    f,
                    "the gateway's space for this account is full; retry in {} s",
                    retry_after.as_secs()
                )
            }
            Self::TooManyUploads { retry_after } => {
                write!(f, "too many uploads at once; retry in {} s", retry_after.as_secs())
            }
            Self::ServerInternal => f.write_str("internal server error"),
            Self::NotImplemented => f.write_str("the server does not implement this"),
            Self::GatewayDisabled => f.write_str("this server has no upload gateway"),
            Self::QuotaExceeded => f.write_str("storage quota on the server exceeded"),
            Self::ShareExists => f.write_str("this share id is taken"),
            Self::ShareReaderNotVerified => f.write_str("links are not set up for this account"),
            Self::ManifestNotFound => f.write_str("the server did not find the link's files"),
            Self::SharingBlocked => f.write_str("this account may not create links"),
            Self::TooManyShares { .. } => f.write_str("too many active links"),
            Self::ShareEgressExceeded { retry_after } => {
                write!(f, "too many downloads today; retry in {} s", retry_after.as_secs())
            }
            Self::ShareGone { state } => write!(f, "the link is {}", state.as_str()),
            Self::ShareRemoved { reason } => {
                write!(f, "the link was removed ({})", reason.as_str())
            }
            Self::StorageUnavailable { .. } => f.write_str("the server cannot reach the storage"),
            Self::ShareUnavailable => f.write_str("the link cannot be served now"),
            Self::ObjectNotFound => f.write_str("a file of the link is missing"),
            Self::InviteInvalid => f.write_str("the invite code is not valid"),
            Self::AlreadyManaged => f.write_str("the account already has managed storage"),
            Self::PasswordGone => f.write_str(
                "the storage's one-time password was already removed; ask the administrator",
            ),
            Self::ManagedStorageDisabled => f.write_str("this server offers no managed storage"),
            Self::NotManaged => f.write_str("the account has no managed storage"),
            Self::ViewOnlyDevice => f.write_str("this device is view-only"),
            Self::PairingExpired => f.write_str("the pairing code expired or was used"),
            Self::PairingInUse => f.write_str("another device is already adding this TV"),
            Self::PairingState => f.write_str("the pairing is not at this step"),
            Self::PairingProofInvalid => f.write_str("the pairing approval was refused"),
            Self::PairingBusy { .. } => f.write_str("the server is busy with pairings"),
            Self::UnknownServerError { status, code } => {
                write!(f, "server error {status} ({})", code.as_str())
            }
            Self::ProtocolViolation(v) => write!(f, "the server violated the protocol: {v}"),
            Self::InvalidInput(what) => write!(f, "invalid input: {what}"),
            Self::NotSignedIn => f.write_str("not signed in"),
            Self::UnsupportedServer(what) => write!(f, "unsupported server: {what}"),
            Self::Crypto(e) => write!(f, "key material: {e}"),
            Self::SessionStore(e) => write!(f, "session store: {e}"),
            Self::Cancelled => f.write_str("cancelled"),
            Self::LocalIo(kind) => write!(f, "writing failed: {kind}"),
            Self::Internal(what) => write!(f, "internal error: {what}"),
            Self::PairingPayload(e) => write!(f, "{e}"),
            Self::PairingWrongServer { host } => write!(f, "the TV uses another server ({host})"),
            Self::PairingCodeMismatch { remaining } => {
                write!(f, "wrong code ({remaining} tries left)")
            }
            Self::PairingProtocol(what) => write!(f, "pairing out of order: {what}"),
            Self::PairingNoStorage => f.write_str("the account has no storage connection yet"),
        }
    }
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BodyTooLarge { limit } => write!(f, "response larger than {limit} bytes"),
            Self::ContentType => f.write_str("unexpected content type"),
            Self::MalformedBody => f.write_str("malformed response body"),
            Self::InvalidField(field) => write!(f, "invalid field {field}"),
            Self::UnexpectedStatus(s) => write!(f, "unexpected HTTP status {s}"),
            Self::HeadRegressed { known, served } => {
                write!(f, "op log went backwards ({served} after {known})")
            }
            Self::VersionRegressed { known, served } => {
                write!(f, "version went backwards ({served} after {known})")
            }
            Self::LogGap { expected, found } => {
                write!(f, "ops not contiguous (expected {expected}, got {found})")
            }
            Self::InconsistentPage(what) => write!(f, "inconsistent page: {what}"),
            Self::SubmitMismatch(what) => write!(f, "submit answer does not match: {what}"),
            Self::KeyBundle(what) => write!(f, "key bundle rejected: {what}"),
            Self::Frame(what) => write!(f, "WebSocket frame rejected: {what}"),
            Self::Pairing(what) => write!(f, "pairing message rejected: {what}"),
        }
    }
}

impl std::error::Error for ApiError {}

/// Clamps a `Retry-After` value to one second … one day. Only delta-seconds are understood
/// (what the server sends); an HTTP-date or garbage counts as absent.
#[must_use]
pub(crate) fn parse_retry_after(value: Option<&str>) -> Option<Duration> {
    let secs: u64 = value?.trim().parse().ok()?;
    Some(Duration::from_secs(secs.clamp(1, 86_400)))
}

/// Default wait for a `429` without a usable `Retry-After` (the server always sends one).
pub(crate) const DEFAULT_RATE_LIMIT_WAIT: Duration = Duration::from_secs(60);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_codes_are_sanitised() {
        assert_eq!(ServerCode::sanitize("teapot_42").as_str(), "teapot_42");
        assert_eq!(ServerCode::sanitize("Robert'); DROP").as_str(), "invalid");
        assert_eq!(ServerCode::sanitize(&"a".repeat(65)).as_str(), "invalid");
        assert_eq!(ServerCode::sanitize("").as_str(), "invalid");
    }

    #[test]
    fn retry_after_is_clamped() {
        assert_eq!(parse_retry_after(Some("7")), Some(Duration::from_secs(7)));
        assert_eq!(parse_retry_after(Some("0")), Some(Duration::from_secs(1)));
        assert_eq!(parse_retry_after(Some("99999999999")), Some(Duration::from_hours(24)));
        assert_eq!(parse_retry_after(Some("Wed, 21 Oct 2015 07:28:00 GMT")), None);
        assert_eq!(parse_retry_after(Some("-3")), None);
        assert_eq!(parse_retry_after(None), None);
    }

    #[test]
    fn classes() {
        assert!(ApiError::Timeout.is_transient());
        assert!(!ApiError::SessionExpired.is_transient());
        assert!(!ApiError::ProtocolViolation(Violation::MalformedBody).is_transient());
        let rl = ApiError::RateLimited { retry_after: Duration::from_secs(3) };
        assert_eq!(rl.retry_after(), Some(Duration::from_secs(3)));
        let full = ApiError::TempQuotaExceeded { retry_after: Duration::from_secs(60) };
        assert!(full.is_transient());
        assert_eq!(full.retry_after(), Some(Duration::from_secs(60)));
        assert!(!ApiError::PasswordChanged.is_transient());
    }

    #[test]
    fn foreign_problem_responses_are_classified() {
        let body = br#"{"type":"about:blank","title":"Too Many Requests","status":429,"code":"temp_quota_exceeded"}"#;
        assert_eq!(
            ApiError::from_problem_response(
                429,
                Some("application/problem+json"),
                body,
                Some("60")
            ),
            ApiError::TempQuotaExceeded { retry_after: Duration::from_secs(60) }
        );
        let body = br#"{"code":"not_a_tdrive_object","status":415}"#;
        assert_eq!(
            ApiError::from_problem_response(415, Some("application/problem+json"), body, None),
            ApiError::NotATdriveObject
        );
        assert_eq!(
            ApiError::from_problem_response(
                403,
                Some("application/problem+json"),
                br#"{"code":"gateway_not_enabled"}"#,
                None
            ),
            ApiError::GatewayNotEnabled
        );
        assert_eq!(
            ApiError::from_problem_response(503, Some("text/html"), b"<html>", Some("5")),
            ApiError::ServerUnavailable { retry_after: Some(Duration::from_secs(5)) }
        );
        assert_eq!(
            ApiError::from_problem_response(200, Some("application/json"), b"{}", None),
            ApiError::ProtocolViolation(Violation::UnexpectedStatus(200))
        );
    }
}
