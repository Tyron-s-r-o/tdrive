// SPDX-License-Identifier: Apache-2.0
//! Client of the `tdrive-server` protocol.
//!
//! # Responsibility
//!
//! Everything the shared core says to the coordination server:
//!
//! - accounts: signup with e-mail verification, OPAQUE login on a new device, re-authentication,
//!   password change, recovery with the 24-word phrase, a new recovery phrase, logout
//!   ([`ApiClient::signup_start`] … [`ApiClient::logout`]);
//! - sessions behind a [`SessionStore`] (the apps back it with the Keychain; [`MemorySessionStore`]
//!   for tests and tools). An expired or revoked session is [`ApiError::SessionExpired`]; there
//!   is never a silent re-login, because that would need the password;
//! - devices, the key bundle and the sealed storage-connection blob with the server's optimistic
//!   versions ([`ApiClient::update_storage_connection`] is the safe read-modify-write);
//! - the encrypted op log: submit with idempotency keys, paged fetch from a cursor, head and
//!   snapshots ([`ApiClient::submit_ops`], [`ApiClient::fetch_ops`], [`ApiClient::op_log_position`]);
//! - the WebSocket feed: ops delivered in order without gaps or duplicates across reconnects,
//!   account events, and a connection-state callback ([`ApiClient::subscribe`], [`Feed`]);
//! - the session's sliding expiry (`TDrive-Session-Expires`, [`ApiClient::session_expires_at`],
//!   [`ApiClient::server_session`]), signing out other devices or all of them, account deletion
//!   with re-authentication and the streamed account export;
//! - device pairing by QR code: the QR payload, the new device's half and the approving
//!   device's half ([`pairing`], [`ApiClient::pairing_begin`], [`ApiClient::pairing_inspect`]);
//! - the photo-upload gateway's management: set-up and verification, upload tokens, the upload
//!   list, and a parser for the upload host's result headers ([`ApiClient::enable_gateway`],
//!   [`GatewayUploadResult::from_headers`]).
//!
//! Every request, the WebSocket upgrade included, carries `TDrive-Client: <platform>/<version>`
//! ([`ClientIdentity`]).
//!
//! # Rules
//!
//! - The server is not trusted. Every response is size-bounded and validated; anything the
//!   protocol does not allow is [`ApiError::ProtocolViolation`], never a panic. Heads, compaction
//!   points and key-material versions may never go backwards ([`Floors`]).
//! - The password and all keys live only in memory, in zeroising types with redacted `Debug`.
//!   This crate does not log; no error message contains a secret, an e-mail address or server
//!   text beyond a sanitised error code.
//! - Long calls take a [`CancelToken`] (same contract as `tcore_ffi::CancelToken`) and stop with
//!   [`ApiError::Cancelled`]. Everything runs on the caller's Tokio runtime (the core-owned one
//!   in the app); the OPAQUE key-stretching runs on Tokio's blocking pool.
//! - Retries happen only for idempotent requests and for op submissions (idempotency keys).
//! - TLS: rustls with the operating system's certificate verifier; plain `http://` is accepted
//!   only for loopback hosts (development servers). There is no switch that disables
//!   certificate verification.

#![forbid(unsafe_code)]
// Without `net` the crate is only the re-exports below and the pure part of [`pairing`] (the QR
// payload codec); see the `net` feature in Cargo.toml.

#[cfg(feature = "net")]
mod account;
#[cfg(feature = "net")]
mod backoff;
#[cfg(feature = "net")]
mod cancel;
#[cfg(feature = "net")]
mod client;
#[cfg(feature = "net")]
mod codec;
#[cfg(feature = "net")]
mod config;
#[cfg(feature = "net")]
mod devices;
#[cfg(feature = "net")]
mod error;
#[cfg(feature = "net")]
pub mod feed;
#[cfg(feature = "net")]
mod gateway;
#[cfg(feature = "net")]
mod keymaterial;
#[cfg(feature = "net")]
mod managed;
#[cfg(feature = "net")]
mod opaque;
#[cfg(feature = "net")]
mod oplog;
pub mod pairing;
#[cfg(feature = "net")]
mod session;
#[cfg(feature = "net")]
pub mod shares;
/// Shared albums.
#[cfg(feature = "net")]
pub mod spaces;
#[cfg(feature = "net")]
mod tls;
#[cfg(feature = "net")]
pub mod transport;
#[cfg(feature = "net")]
mod types;
// Web access: the web box reader key.
#[cfg(feature = "net")]
mod web;
#[cfg(feature = "net")]
mod wire;
#[cfg(feature = "net")]
pub mod ws;

#[cfg(feature = "net")]
pub use backoff::Backoff;
#[cfg(feature = "net")]
pub use cancel::CancelToken;
#[cfg(feature = "net")]
pub use client::{ApiClient, Floors};
#[cfg(feature = "net")]
pub use config::{
    ClientConfig, ClientIdentity, KsfPolicy, Platform, ResponseLimits, RetryPolicy, ServerUrl,
};
#[cfg(feature = "net")]
pub use error::{ApiError, ServerCode, Violation};
#[cfg(feature = "net")]
pub use feed::{
    AccountEvent, ConnectionState, Disconnect, Feed, FeedEnd, FeedEvent, FeedMode, FeedObserver,
    FeedOptions, OpBatch,
};
#[cfg(feature = "net")]
pub use gateway::{
    GatewayBlob, GatewayKey, GatewaySettings, GatewayTarget, GatewayUpload, GatewayUploadResult,
    GatewayVerification, UploadId, UploadMode, UploadState, UploadToken, UploadTokenRequest,
    UploadTokenSecret, VerifyDetail,
};
#[cfg(feature = "net")]
pub use keymaterial::StorageConnection;
#[cfg(feature = "net")]
pub use managed::{ManagedClaim, ManagedStatus};
#[cfg(feature = "net")]
pub use oplog::{
    NewOp, OpAck, OpLogPosition, OpPage, OpPager, OpRecord, SnapshotInfo, SubmitOutcome,
};
#[cfg(feature = "net")]
pub use session::{
    MemorySessionStore, SessionInfo, SessionStore, SessionStoreError, SessionToken, StoredSession,
};
#[cfg(feature = "net")]
pub use shares::{
    NewShare, ObjectRange, ObjectStream, PublicShareClient, PublicShareStatus, RegisteredShare,
    ShareKind, ShareListing, SharePage, ShareReaderDetail, ShareReaderKey, ShareReaderSettings,
    ShareReaderTarget, ShareReaderVerification, ShareState, ShareUpdate, TakenDown, UpdatedShare,
};
#[cfg(feature = "net")]
pub use types::{
    AccountInfo, DeviceInfo, DeviceRecord, DeviceRole, InstallSecret, KeyBundleInfo, Password,
    ReauthTicket, RecoveryTicket, ServerMeta, SharesMeta, SignedIn, SignedUp, SignupTicket,
    VersionedBlob,
};
#[cfg(feature = "net")]
pub use web::{WebReaderKey, WebReaderSettings, WebReaderTarget, valid_root_dir};

/// Re-exported identifier and key types used in this crate's API.
pub use tcore_crypto::{AccountId, DeviceId, MasterKey, MetadataKey, OpId, RecoveryPhrase};
