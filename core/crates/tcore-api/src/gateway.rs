// SPDX-License-Identifier: Apache-2.0
//! The photo-upload gateway, management side.
//!
//! Set-up, in the app's foreground: [`ApiClient::enable_gateway`] (re-authenticates, stores the
//! box's address and pinned host key, returns a fresh SSH public key) → append that key to the
//! box account's `.ssh/authorized_keys` → [`ApiClient::verify_gateway`] must report `ok`. Then
//! [`ApiClient::create_upload_token`] mints `tdu1_` tokens for the photo-upload extension, which
//! uploads to the upload host itself and records the result headers
//! ([`GatewayUploadResult::from_headers`]). Stored uploads are announced by
//! [`AccountEvent::GatewayUploadStored`](crate::AccountEvent::GatewayUploadStored) and listed by
//! [`ApiClient::gateway_uploads`]; after adopting one the app calls
//! [`ApiClient::forget_gateway_upload`].
//!
//! The server is not trusted: names, sizes and hashes it reports are validated here, and the app
//! must still hash every blob on the box itself before adopting it. Tokens are zeroised and
//! redacted in `Debug`; this crate never logs them.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use tcore_crypto::{CryptoError, ObjectId};
use zeroize::Zeroizing;

use crate::client::{Auth, Call};
use crate::codec::{field_b64, field_id, field_u64};
use crate::transport::Method;
use crate::wire::{
    GatewayEnableBody, GatewayKeyOut, GatewayOut, GatewayVerifyOut, UploadBlobOut, UploadOut,
    UploadTokenBody, UploadTokenOut, UploadsOut,
};
use crate::{ApiClient, ApiError, CancelToken, Password, ReauthTicket, ServerCode, Violation};

/// Response limit of the upload list (the server lists at most 10 000 uploads with their blobs).
const UPLOAD_LIST_MAX_BYTES: usize = 32 << 20;

/// `POST /v1/gateway/verify` may take the server's SFTP connect timeout (20 s) plus a write, a
/// hash and a delete on the box.
const VERIFY_TIMEOUT: Duration = Duration::from_secs(120);

/// The id of an upload on the gateway (a UUID).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UploadId(pub [u8; 16]);

impl fmt::Display for UploadId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&ObjectId(self.0), f)
    }
}

impl fmt::Debug for UploadId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UploadId({self})")
    }
}

impl FromStr for UploadId {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse::<ObjectId>().map(|id| Self(id.0))
    }
}

/// How the gateway treats the bytes of an upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UploadMode {
    /// "Automatic": plaintext in, sealed to the account's identity key on receipt
    /// (`seal_on_receipt`).
    SealOnReceipt,
    /// "Encrypted on device": tDrive objects in, forwarded untouched (`ciphertext`).
    Ciphertext,
}

impl UploadMode {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SealOnReceipt => "seal_on_receipt",
            Self::Ciphertext => "ciphertext",
        }
    }

    /// From the wire name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "seal_on_receipt" => Some(Self::SealOnReceipt),
            "ciphertext" => Some(Self::Ciphertext),
            _ => None,
        }
    }
}

/// Where an upload is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UploadState {
    /// The body is still arriving (or paused, resumable).
    Receiving,
    /// Complete on the gateway, waiting for delivery.
    Received,
    /// Being written to the box.
    Transferring,
    /// Every blob is on the box: adopt it, then forget it.
    Stored,
    /// Given up (see [`GatewayUpload::last_error`]).
    Failed,
    /// Cancelled (forgotten while running, or the gateway was disabled).
    Cancelled,
}

impl UploadState {
    /// The wire name (also the `state` filter of the list).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Receiving => "receiving",
            Self::Received => "received",
            Self::Transferring => "transferring",
            Self::Stored => "stored",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    /// From the wire name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "receiving" => Self::Receiving,
            "received" => Self::Received,
            "transferring" => Self::Transferring,
            "stored" => Self::Stored,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            _ => return None,
        })
    }
}

/// The storage box the gateway delivers to (`POST /v1/gateway/enable`). Preferably a sub-account
/// whose base directory is the inbox (`…/tdrive/v1/inbox/`); warn the user when it is the main
/// account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayTarget {
    /// Host name or address of the box.
    pub host: String,
    /// SSH port (a Hetzner Storage Box's SFTP port is 23; the server allows only its configured
    /// storage ports, by default 22 and 23).
    pub port: u16,
    /// SSH user.
    pub username: String,
    /// Directory the gateway writes into (relative to the account's home, or absolute).
    pub inbox_path: String,
    /// The box's pinned host key, `SHA256:<base64>` as `ssh-keygen -l` prints it.
    pub host_key_fingerprint: String,
}

/// The gateway's SSH key for the box, returned by [`ApiClient::enable_gateway`]: append
/// [`ssh_public_key`](Self::ssh_public_key) to the box account's `.ssh/authorized_keys`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayKey {
    /// One `authorized_keys` line (`ssh-ed25519 … tdrive-gateway <host> day-<n>`).
    pub ssh_public_key: String,
    /// Its fingerprint (`SHA256:…`), to show the user.
    pub ssh_key_fingerprint: String,
}

/// The account's gateway settings (`GET /v1/gateway`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewaySettings {
    /// Host name or address of the box.
    pub host: String,
    /// SSH port.
    pub port: u16,
    /// SSH user.
    pub username: String,
    /// Inbox directory.
    pub inbox_path: String,
    /// Pinned host key.
    pub host_key_fingerprint: String,
    /// The gateway's public key (an `authorized_keys` line).
    pub ssh_public_key: String,
    /// When the key was generated (unix seconds).
    pub created_at: i64,
    /// When [`ApiClient::verify_gateway`] last succeeded since the key was generated; uploads
    /// are accepted only when set.
    pub verified_at: Option<i64>,
    /// The upload endpoint (`https://upload.<domain>/v1/uploads`), if the server publishes one.
    pub upload_url: Option<String>,
}

/// What [`ApiClient::verify_gateway`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyDetail {
    /// Probe written, hashed and deleted; the gateway is verified.
    Ok,
    /// Any failure before the box proved the pinned host key: no connection, wrong host or port,
    /// another host key, a refused destination ("cannot reach the box, or its host key does not
    /// match").
    Unreachable,
    /// The box refused the gateway's key (not in `authorized_keys`).
    AuthFailed,
    /// The box has no `sha256sum`.
    HashUnavailable,
    /// The box is full.
    QuotaExceeded,
    /// The box answered an SFTP operation with an error.
    RemoteError,
    /// The probe's hash on the box did not match.
    IntegrityMismatch,
    /// The connection broke after the host key was proven.
    ConnectionLost,
    /// A detail this build does not know (sanitised).
    Other(ServerCode),
}

impl VerifyDetail {
    fn parse(text: &str) -> Self {
        match text {
            "ok" => Self::Ok,
            "unreachable" => Self::Unreachable,
            "auth_failed" => Self::AuthFailed,
            "hash_unavailable" => Self::HashUnavailable,
            "quota_exceeded" => Self::QuotaExceeded,
            "remote_error" => Self::RemoteError,
            "integrity_mismatch" => Self::IntegrityMismatch,
            "connection_lost" => Self::ConnectionLost,
            other => Self::Other(ServerCode::sanitize(other)),
        }
    }
}

/// The answer of [`ApiClient::verify_gateway`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayVerification {
    /// The gateway is verified and accepts uploads.
    pub ok: bool,
    /// The probe's hash on the box matched.
    pub sha256_ok: bool,
    /// Why not, or [`VerifyDetail::Ok`].
    pub detail: VerifyDetail,
}

/// What kind of upload token to mint (`POST /v1/gateway/upload-tokens`); the default is the
/// server's default (sealed on receipt, the server's size limit, 30 days, reusable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UploadTokenRequest {
    /// Upload mode (server default: [`UploadMode::SealOnReceipt`]).
    pub mode: Option<UploadMode>,
    /// Largest upload in bytes (server default: its `max_upload_bytes`).
    pub max_bytes: Option<u64>,
    /// Valid for one upload only.
    pub single_use: bool,
    /// Lifetime in days, at least 1 and at most the server's `upload_token_lifetime_days` (30 by
    /// default, which is also the server's default lifetime).
    pub lifetime_days: Option<u32>,
}

/// An upload token `tdu1_…`. Zeroised on drop, redacted in `Debug`; keep it in the keychain
/// shared with the photo-upload extension, never in a URL or log.
#[derive(Clone, PartialEq, Eq)]
pub struct UploadTokenSecret(Zeroizing<String>);

impl UploadTokenSecret {
    /// The token, for the keychain and the extension's `Authorization: Bearer` header.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for UploadTokenSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UploadTokenSecret(<redacted>)")
    }
}

/// A minted upload token (`POST /v1/gateway/upload-tokens`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadToken {
    /// The token.
    pub token: UploadTokenSecret,
    /// Expiry (unix seconds). A queued upload may resume with an expired token; new uploads
    /// need a valid one.
    pub expires_at: i64,
    /// Upload mode.
    pub mode: UploadMode,
    /// Largest upload in bytes.
    pub max_bytes: u64,
    /// Valid for one upload only.
    pub single_use: bool,
    /// The upload endpoint, if the server publishes one.
    pub upload_url: Option<String>,
}

/// One blob of an upload on the box: `<target_name><suffix>` (`.env`, `.s0`, …, or `.blob`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayBlob {
    /// File name in the inbox (validated: `[A-Za-z0-9._-]`, no leading dot).
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256 of the blob as the gateway wrote it. Check it on the box before adopting.
    pub sha256: [u8; 32],
    /// Written to the box.
    pub stored: bool,
}

/// One upload of the account (`GET /v1/gateway/uploads`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayUpload {
    /// Its id.
    pub upload_id: UploadId,
    /// Mode of the token it was created with.
    pub mode: UploadMode,
    /// Where it is.
    pub state: UploadState,
    /// Base name of its blobs in the inbox (validated like [`GatewayBlob::name`]).
    pub target_name: String,
    /// The extension's sealed `TDrive-Upload-Meta`, if it sent one.
    pub client_meta_ct: Option<Vec<u8>>,
    /// Bytes received.
    pub received_bytes: u64,
    /// Bytes written as blobs (after sealing).
    pub stored_bytes: u64,
    /// Digest of the blobs' SHA-256 values in order (a single ciphertext blob: its own hash),
    /// once complete — the `TDrive-Upload-Sha256` the extension recorded.
    pub sha256: Option<[u8; 32]>,
    /// Why the last delivery attempt failed or why it was given up (sanitised code such as
    /// `auth_failed`, `delivery_expired`, `interrupted_by_restart`, `cancelled`).
    pub last_error: Option<ServerCode>,
    /// Delivery attempts so far.
    pub attempts: u64,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds.
    pub updated_at: i64,
    /// When an incomplete upload expires (unix seconds), if set.
    pub expires_at: Option<i64>,
    /// Its blobs, in order.
    pub blobs: Vec<GatewayBlob>,
}

/// The result headers of a finished upload on the upload host (`TDrive-Upload-*`), which the
/// photo-upload extension records before acknowledging the job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayUploadResult {
    /// `TDrive-Upload-Id`.
    pub upload_id: UploadId,
    /// `TDrive-Upload-Mode`.
    pub mode: UploadMode,
    /// `TDrive-Upload-Name`: base name of the blobs in the inbox.
    pub name: String,
    /// `TDrive-Upload-Received`: bytes received.
    pub received: u64,
    /// `TDrive-Upload-Blobs`: number of blobs.
    pub blobs: u64,
    /// `TDrive-Upload-Stored-Bytes`: their total size.
    pub stored_bytes: u64,
    /// `TDrive-Upload-Sha256`: SHA-256 over the blobs' SHA-256 values in order (a single
    /// ciphertext blob: its own hash).
    pub sha256: [u8; 32],
}

impl GatewayUploadResult {
    /// Parses the result headers from `(name, value)` pairs, names in any case (other headers
    /// are ignored). Pure; the extension hands over what it recorded.
    ///
    /// # Errors
    ///
    /// [`Violation::InvalidField`] naming the (lower-case) header that is missing, repeated or
    /// malformed.
    pub fn from_headers<I, K, V>(headers: I) -> Result<Self, ApiError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        const NAMES: [&str; 7] = [
            "tdrive-upload-id",
            "tdrive-upload-mode",
            "tdrive-upload-name",
            "tdrive-upload-received",
            "tdrive-upload-blobs",
            "tdrive-upload-stored-bytes",
            "tdrive-upload-sha256",
        ];
        let mut values: [Option<String>; 7] = Default::default();
        for (name, value) in headers {
            let name = name.as_ref().trim();
            let Some(i) = NAMES.iter().position(|n| n.eq_ignore_ascii_case(name)) else { continue };
            if values[i].is_some() {
                return Err(bad(NAMES[i]));
            }
            let value = value.as_ref().trim();
            if value.len() > 256 {
                return Err(bad(NAMES[i]));
            }
            values[i] = Some(value.to_owned());
        }
        let get = |i: usize| values[i].as_deref().ok_or_else(|| bad(NAMES[i]));
        let number = |i: usize| -> Result<u64, ApiError> {
            let v = get(i)?;
            if v.is_empty() || v.len() > 20 || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad(NAMES[i]));
            }
            v.parse().map_err(|_| bad(NAMES[i]))
        };
        let upload_id = get(0)?.parse().map_err(|_| bad(NAMES[0]))?;
        let mode = UploadMode::parse(get(1)?).ok_or_else(|| bad(NAMES[1]))?;
        let name = get(2)?;
        if !valid_inbox_name(name, 64) {
            return Err(bad(NAMES[2]));
        }
        Ok(Self {
            upload_id,
            mode,
            name: name.to_owned(),
            received: number(3)?,
            blobs: number(4)?,
            stored_bytes: number(5)?,
            sha256: parse_sha256(get(6)?).ok_or_else(|| bad(NAMES[6]))?,
        })
    }
}

fn bad(field: &'static str) -> ApiError {
    ApiError::violation(Violation::InvalidField(field))
}

/// A name the app may use as a file name in the inbox: `[A-Za-z0-9._-]`, no leading dot.
fn valid_inbox_name(name: &str, max: usize) -> bool {
    !name.is_empty()
        && name.len() <= max
        && !name.starts_with('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// 64 hex digits.
fn parse_sha256(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = char::from(pair[0]).to_digit(16)?;
        let lo = char::from(pair[1]).to_digit(16)?;
        out[i] = u8::try_from(hi * 16 + lo).ok()?;
    }
    Some(out)
}

/// Short printable text from the server (host, user, path, key line, fingerprint, URL).
fn text_field(field: &'static str, value: String, max: usize) -> Result<String, ApiError> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(bad(field));
    }
    Ok(value)
}

fn url_field(field: &'static str, value: Option<String>) -> Result<Option<String>, ApiError> {
    value
        .map(|u| {
            let u = text_field(field, u, 2048)?;
            if u.starts_with("https://") || u.starts_with("http://") {
                Ok(u)
            } else {
                Err(bad(field))
            }
        })
        .transpose()
}

fn port_field(field: &'static str, port: i64) -> Result<u16, ApiError> {
    u16::try_from(port).ok().filter(|p| *p > 0).ok_or_else(|| bad(field))
}

fn check_target(target: &GatewayTarget) -> Result<(), ApiError> {
    let ok =
        |s: &str, max: usize| !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control);
    if !ok(&target.host, 253)
        || target.port == 0
        || !ok(&target.username, 64)
        || !ok(&target.inbox_path, 512)
        || !ok(&target.host_key_fingerprint, 128)
        || !target.host_key_fingerprint.starts_with("SHA256:")
    {
        return Err(ApiError::InvalidInput(
            "gateway host, port, user, inbox or host key fingerprint",
        ));
    }
    Ok(())
}

fn upload_from_wire(u: UploadOut) -> Result<GatewayUpload, ApiError> {
    let target_name = u.target_name;
    if !valid_inbox_name(&target_name, 64) {
        return Err(bad("uploads.target_name"));
    }
    let blobs = u
        .blobs
        .into_iter()
        .map(|b: UploadBlobOut| {
            if !valid_inbox_name(&b.name, 128) || !b.name.starts_with(target_name.as_str()) {
                return Err(bad("uploads.blobs.name"));
            }
            Ok(GatewayBlob {
                size: field_u64("uploads.blobs.size", b.size)?,
                sha256: parse_sha256(&b.sha256).ok_or_else(|| bad("uploads.blobs.sha256"))?,
                stored: b.stored,
                name: b.name,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(GatewayUpload {
        upload_id: field_id("uploads.upload_id", &u.upload_id)?,
        mode: UploadMode::parse(&u.mode).ok_or_else(|| bad("uploads.mode"))?,
        state: UploadState::parse(&u.state).ok_or_else(|| bad("uploads.state"))?,
        target_name,
        client_meta_ct: u
            .client_meta_ct
            .as_deref()
            .map(|m| field_b64("uploads.client_meta_ct", m, 4096))
            .transpose()?,
        received_bytes: field_u64("uploads.length", u.length)?,
        stored_bytes: field_u64("uploads.stored_bytes", u.stored_bytes)?,
        sha256: u
            .sha256
            .as_deref()
            .map(|h| parse_sha256(h).ok_or_else(|| bad("uploads.sha256")))
            .transpose()?,
        last_error: u.last_error.as_deref().map(ServerCode::sanitize),
        attempts: field_u64("uploads.attempts", u.attempts)?,
        created_at: u.created_at,
        updated_at: u.updated_at,
        expires_at: u.expires_at,
        blobs,
    })
}

impl ApiClient {
    /// `GET /v1/gateway`: the account's gateway settings, `None` if it has none.
    ///
    /// # Errors
    ///
    /// [`ApiError::GatewayDisabled`] (this server has no gateway), session and transport errors,
    /// [`ApiError::ProtocolViolation`].
    pub async fn gateway(&self, cancel: &CancelToken) -> Result<Option<GatewaySettings>, ApiError> {
        let out: GatewayOut = match self
            .call(&Call::get("/gateway", self.inner.config.limits.json_bytes), cancel)
            .await
        {
            Ok(reply) => reply.json()?,
            Err(ApiError::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        if !out.enabled {
            return Ok(None);
        }
        Ok(Some(GatewaySettings {
            host: text_field("host", out.host, 253)?,
            port: port_field("port", out.port)?,
            username: text_field("username", out.username, 64)?,
            inbox_path: text_field("inbox_path", out.inbox_path, 512)?,
            host_key_fingerprint: text_field(
                "host_key_fingerprint",
                out.host_key_fingerprint,
                128,
            )?,
            ssh_public_key: text_field("ssh_public_key", out.ssh_public_key, 1024)?,
            created_at: out.created_at,
            verified_at: out.verified_at,
            upload_url: url_field("upload_url", out.upload_url)?,
        }))
    }

    /// Sets the gateway up (or replaces its box and key) after re-authenticating with
    /// `password`: `reauth/start|finish`, then `POST /v1/gateway/enable`. Install the returned
    /// key on the box, then call [`verify_gateway`](Self::verify_gateway); until that succeeds the
    /// gateway accepts no uploads.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidCredentials`], [`ApiError::PasswordChanged`], plus those of
    /// [`enable_gateway_with_ticket`](Self::enable_gateway_with_ticket).
    pub async fn enable_gateway(
        &self,
        password: &Password,
        target: &GatewayTarget,
        cancel: &CancelToken,
    ) -> Result<GatewayKey, ApiError> {
        check_target(target)?;
        let ticket = self.reauthenticate(password, cancel).await?;
        self.enable_gateway_with_ticket(ticket, target, cancel).await
    }

    /// `POST /v1/gateway/enable` with a ticket from [`reauthenticate`](Self::reauthenticate).
    /// Generates a new key on the server (the old one stops working) and resets verification.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] (nothing sent), [`ApiError::InvalidRequest`] (the server's
    /// rules for host, user, inbox path or fingerprint), [`ApiError::StorageHostNotAllowed`],
    /// [`ApiError::InvalidTicket`], [`ApiError::GatewayDisabled`], session and transport errors.
    pub async fn enable_gateway_with_ticket(
        &self,
        ticket: ReauthTicket,
        target: &GatewayTarget,
        cancel: &CancelToken,
    ) -> Result<GatewayKey, ApiError> {
        check_target(target)?;
        let body = GatewayEnableBody {
            reauth_ticket: &ticket.ticket.0,
            host: &target.host,
            port: target.port,
            username: &target.username,
            inbox_path: &target.inbox_path,
            host_key_fingerprint: &target.host_key_fingerprint,
        };
        let limit = self.inner.config.limits.json_bytes;
        let call = Call::send(Method::Post, "/gateway/enable", Auth::Session, &body, limit)?;
        let out: GatewayKeyOut = self.call(&call, cancel).await?.json()?;
        let ssh_public_key = text_field("ssh_public_key", out.ssh_public_key, 1024)?;
        if !ssh_public_key.starts_with("ssh-ed25519 ") {
            return Err(bad("ssh_public_key"));
        }
        Ok(GatewayKey {
            ssh_public_key,
            ssh_key_fingerprint: text_field("ssh_key_fingerprint", out.ssh_key_fingerprint, 128)?,
        })
    }

    /// `POST /v1/gateway/verify`: the server writes, hashes and deletes a probe file in the inbox
    /// with its key. A failure is an answer ([`GatewayVerification::ok`] `false`), not an error.
    /// Takes up to the server's SFTP connect timeout when the box is unreachable.
    ///
    /// # Errors
    ///
    /// [`ApiError::NotFound`] (no gateway set up), [`ApiError::RateLimited`] (10 per hour, or
    /// the account's connections are busy), [`ApiError::GatewayDisabled`], session and transport
    /// errors.
    pub async fn verify_gateway(
        &self,
        cancel: &CancelToken,
    ) -> Result<GatewayVerification, ApiError> {
        let mut call =
            Call::empty(Method::Post, "/gateway/verify", self.inner.config.limits.json_bytes);
        call.timeout = Some(VERIFY_TIMEOUT.max(self.inner.config.request_timeout));
        let out: GatewayVerifyOut = self.call(&call, cancel).await?.json()?;
        if out.detail.len() > 64 {
            return Err(bad("detail"));
        }
        let detail = VerifyDetail::parse(&out.detail);
        if out.ok != (detail == VerifyDetail::Ok) {
            return Err(bad("ok"));
        }
        Ok(GatewayVerification { ok: out.ok, sha256_ok: out.sha256_ok.unwrap_or(out.ok), detail })
    }

    /// `DELETE /v1/gateway`: destroys the gateway's key and settings, its upload tokens and every
    /// unfinished upload. Also remove the key line from the box's `authorized_keys` (only that is
    /// final: old server backups still hold the encrypted key).
    ///
    /// # Errors
    ///
    /// [`ApiError::GatewayDisabled`], session and transport errors.
    pub async fn disable_gateway(&self, cancel: &CancelToken) -> Result<(), ApiError> {
        let call = Call::empty(Method::Delete, "/gateway", self.inner.config.limits.json_bytes);
        self.call(&call, cancel).await?;
        Ok(())
    }

    /// `POST /v1/gateway/upload-tokens`: mints an upload token for this device (also callable
    /// from the photo-upload extension with the shared session, to retry a job whose token was
    /// refused).
    ///
    /// # Errors
    ///
    /// [`ApiError::GatewayNotEnabled`], [`ApiError::InvalidRequest`] (size or lifetime out of the
    /// server's range), [`ApiError::RateLimited`] (1000 live tokens),
    /// [`ApiError::GatewayDisabled`], session and transport errors.
    pub async fn create_upload_token(
        &self,
        request: &UploadTokenRequest,
        cancel: &CancelToken,
    ) -> Result<UploadToken, ApiError> {
        if request.max_bytes == Some(0) || request.lifetime_days == Some(0) {
            return Err(ApiError::InvalidInput("upload token size or lifetime"));
        }
        let body = UploadTokenBody {
            mode: request.mode.map(UploadMode::as_str),
            max_bytes: request.max_bytes,
            single_use: request.single_use,
            lifetime_days: request.lifetime_days,
        };
        let limit = self.inner.config.limits.json_bytes;
        let call = Call::send(Method::Post, "/gateway/upload-tokens", Auth::Session, &body, limit)?;
        let out: UploadTokenOut = self.call(&call, cancel).await?.json()?;
        let token = out.token.0;
        let valid = token.strip_prefix("tdu1_").is_some_and(|rest| {
            (16..=128).contains(&rest.len())
                && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
        if !valid {
            return Err(bad("token"));
        }
        let mode = UploadMode::parse(&out.mode).ok_or_else(|| bad("mode"))?;
        if request.mode.is_some_and(|m| m != mode)
            || request.max_bytes.is_some_and(|m| m != out.max_bytes)
            || out.single_use != request.single_use
            || out.max_bytes == 0
        {
            return Err(bad("upload token"));
        }
        Ok(UploadToken {
            token: UploadTokenSecret(token),
            expires_at: out.expires_at,
            mode,
            max_bytes: out.max_bytes,
            single_use: out.single_use,
            upload_url: url_field("upload_url", out.upload_url)?,
        })
    }

    /// `GET /v1/gateway/uploads` (optionally only those in `state`), oldest first, with every
    /// blob and its SHA-256.
    ///
    /// # Errors
    ///
    /// [`ApiError::GatewayDisabled`], session and transport errors, [`ApiError::ProtocolViolation`]
    /// for malformed entries (names that are not plain file names, bad hashes, unknown states).
    pub async fn gateway_uploads(
        &self,
        state: Option<UploadState>,
        cancel: &CancelToken,
    ) -> Result<Vec<GatewayUpload>, ApiError> {
        let path = match state {
            Some(s) => format!("/gateway/uploads?state={}", s.as_str()),
            None => "/gateway/uploads".to_owned(),
        };
        let out: UploadsOut =
            self.call(&Call::get(path, UPLOAD_LIST_MAX_BYTES), cancel).await?.json()?;
        let uploads =
            out.uploads.into_iter().map(upload_from_wire).collect::<Result<Vec<_>, _>>()?;
        if state.is_some_and(|s| uploads.iter().any(|u| u.state != s)) {
            return Err(bad("uploads.state"));
        }
        Ok(uploads)
    }

    /// `DELETE /v1/gateway/uploads/{id}`: the app adopted the upload's blobs (or gives up on it);
    /// the server forgets it and cancels it if it is still running.
    ///
    /// # Errors
    ///
    /// [`ApiError::NotFound`] (unknown, or already forgotten), [`ApiError::GatewayDisabled`],
    /// session and transport errors.
    pub async fn forget_gateway_upload(
        &self,
        upload_id: UploadId,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let call = Call::empty(
            Method::Delete,
            format!("/gateway/uploads/{upload_id}"),
            self.inner.config.limits.json_bytes,
        );
        self.call(&call, cancel).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123abcd-89ab-4def-9032-547698badcfe";
    const HASH: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    fn headers() -> Vec<(&'static str, String)> {
        vec![
            ("TDrive-Upload-Id", ID.to_owned()),
            ("TDrive-Upload-Mode", "seal_on_receipt".to_owned()),
            ("TDrive-Upload-Name", "00112233445566778899aabbccddeeff".to_owned()),
            ("TDrive-Upload-Received", "3145728".to_owned()),
            ("TDrive-Upload-Blobs", "2".to_owned()),
            ("TDrive-Upload-Stored-Bytes", "3146000".to_owned()),
            ("TDrive-Upload-Sha256", HASH.to_owned()),
            ("Content-Length", "0".to_owned()),
        ]
    }

    #[test]
    fn result_headers_parse_in_any_case() {
        let r = GatewayUploadResult::from_headers(headers()).unwrap();
        assert_eq!(r.upload_id.to_string(), ID);
        assert_eq!(r.mode, UploadMode::SealOnReceipt);
        assert_eq!(r.name, "00112233445566778899aabbccddeeff");
        assert_eq!((r.received, r.blobs, r.stored_bytes), (3_145_728, 2, 3_146_000));
        assert_eq!(r.sha256[0], 0x9f);
        assert_eq!(r.sha256[31], 0x08);
        // As URLSession reports them (lower case), with an upper-case digest.
        let lower: Vec<(String, String)> = headers()
            .into_iter()
            .map(|(n, v)| {
                (
                    n.to_ascii_lowercase(),
                    if n.ends_with("Sha256") { v.to_ascii_uppercase() } else { v },
                )
            })
            .collect();
        assert_eq!(GatewayUploadResult::from_headers(lower).unwrap(), r);
        let ciphertext = headers()
            .into_iter()
            .map(|(n, v)| if n.ends_with("Mode") { (n, "ciphertext".to_owned()) } else { (n, v) });
        assert_eq!(
            GatewayUploadResult::from_headers(ciphertext).unwrap().mode,
            UploadMode::Ciphertext
        );
    }

    #[test]
    fn malformed_result_headers_are_named() {
        let with = |name: &str, value: &str| {
            headers()
                .into_iter()
                .map(|(n, v)| if n == name { (n, value.to_owned()) } else { (n, v) })
                .collect::<Vec<_>>()
        };
        let cases = [
            (with("TDrive-Upload-Id", "x"), "tdrive-upload-id"),
            (with("TDrive-Upload-Mode", "plain"), "tdrive-upload-mode"),
            (with("TDrive-Upload-Name", "../etc/passwd"), "tdrive-upload-name"),
            (with("TDrive-Upload-Name", ".hidden"), "tdrive-upload-name"),
            (with("TDrive-Upload-Name", ""), "tdrive-upload-name"),
            (with("TDrive-Upload-Received", "-1"), "tdrive-upload-received"),
            (with("TDrive-Upload-Blobs", "1e3"), "tdrive-upload-blobs"),
            (
                with("TDrive-Upload-Stored-Bytes", "99999999999999999999999"),
                "tdrive-upload-stored-bytes",
            ),
            (with("TDrive-Upload-Sha256", &HASH[..63]), "tdrive-upload-sha256"),
            (with("TDrive-Upload-Sha256", &format!("{}g", &HASH[..63])), "tdrive-upload-sha256"),
        ];
        for (h, field) in cases {
            assert_eq!(GatewayUploadResult::from_headers(h).unwrap_err(), bad(field), "{field}");
        }
        let missing: Vec<_> =
            headers().into_iter().filter(|(n, _)| *n != "TDrive-Upload-Blobs").collect();
        assert_eq!(
            GatewayUploadResult::from_headers(missing).unwrap_err(),
            bad("tdrive-upload-blobs")
        );
        let mut twice = headers();
        twice.push(("tdrive-upload-id", ID.to_owned()));
        assert_eq!(GatewayUploadResult::from_headers(twice).unwrap_err(), bad("tdrive-upload-id"));
        assert_eq!(
            GatewayUploadResult::from_headers(Vec::<(&str, &str)>::new()).unwrap_err(),
            bad("tdrive-upload-id")
        );
    }

    #[test]
    fn wire_names_round_trip() {
        for m in [UploadMode::SealOnReceipt, UploadMode::Ciphertext] {
            assert_eq!(UploadMode::parse(m.as_str()), Some(m));
        }
        for s in [
            UploadState::Receiving,
            UploadState::Received,
            UploadState::Transferring,
            UploadState::Stored,
            UploadState::Failed,
            UploadState::Cancelled,
        ] {
            assert_eq!(UploadState::parse(s.as_str()), Some(s));
        }
        assert_eq!(VerifyDetail::parse("auth_failed"), VerifyDetail::AuthFailed);
        assert_eq!(VerifyDetail::parse("busy"), VerifyDetail::Other(ServerCode::sanitize("busy")));
        let id: UploadId = ID.parse().unwrap();
        assert_eq!(format!("{id:?}"), format!("UploadId({ID})"));
    }

    #[test]
    fn tokens_are_redacted() {
        let t = UploadTokenSecret(Zeroizing::new("tdu1_secretsecretsecret".to_owned()));
        assert!(!format!("{t:?}").contains("secret"));
        assert_eq!(t.expose_secret(), "tdu1_secretsecretsecret");
    }

    #[test]
    fn listed_uploads_are_validated() {
        let wire = |target: &str, blob: &str, sha: &str| UploadOut {
            upload_id: ID.to_owned(),
            mode: "ciphertext".to_owned(),
            state: "stored".to_owned(),
            target_name: target.to_owned(),
            client_meta_ct: Some("AQID".to_owned()),
            length: 10,
            stored_bytes: 10,
            sha256: Some(HASH.to_owned()),
            last_error: Some("Not A Code!".to_owned()),
            attempts: 1,
            created_at: 1,
            updated_at: 2,
            expires_at: None,
            blobs: vec![UploadBlobOut {
                name: blob.to_owned(),
                size: 10,
                sha256: sha.to_owned(),
                stored: true,
            }],
        };
        let u = upload_from_wire(wire("abcd", "abcd.blob", HASH)).unwrap();
        assert_eq!(
            (u.state, u.mode, u.blobs.len()),
            (UploadState::Stored, UploadMode::Ciphertext, 1)
        );
        assert_eq!(u.client_meta_ct.as_deref(), Some(&[1u8, 2, 3][..]));
        assert_eq!(u.last_error.unwrap().as_str(), "invalid");
        assert_eq!(
            upload_from_wire(wire("../x", "abcd.blob", HASH)).unwrap_err(),
            bad("uploads.target_name")
        );
        assert_eq!(
            upload_from_wire(wire("abcd", "other.blob", HASH)).unwrap_err(),
            bad("uploads.blobs.name")
        );
        assert_eq!(
            upload_from_wire(wire("abcd", "abcd/../../x", HASH)).unwrap_err(),
            bad("uploads.blobs.name")
        );
        assert_eq!(
            upload_from_wire(wire("abcd", "abcd.blob", "00")).unwrap_err(),
            bad("uploads.blobs.sha256")
        );
    }
}
