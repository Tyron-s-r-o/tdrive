// SPDX-License-Identifier: Apache-2.0
//! Share links on the server (byte formats in `docs/format/shares.md`).
//!
//! Two clients:
//!
//! - **owner** calls on [`ApiClient`] with the device session: the share reader key
//!   ([`ApiClient::enable_share_reader`] → install the key on the box → write a probe →
//!   [`ApiClient::verify_share_reader`]), registration ([`ApiClient::create_share`], idempotent and
//!   retried), the paged list, [`ApiClient::update_share`] and [`ApiClient::revoke_share`];
//! - the **public** share API of the share host for recipients, [`PublicShareClient`]: no
//!   session, its own small HTTP client with the same TLS set-up (platform verifier, no redirects,
//!   no proxy, no cookies), `Authorization: TDShare <access token>` in a header — never in a URL.
//!
//! The server is not trusted: every field is validated, bodies are size-bounded, unknown codes are
//! sanitised. Tokens and records are never logged; `Debug` of the public client shows only the
//! host. The link's secret never reaches this crate (callers pass the derived access token).

use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::client::{Auth, Call, is_media};
use crate::codec::{b64, field_b64, unb64};
use crate::error::{DEFAULT_RATE_LIMIT_WAIT, parse_retry_after};
use crate::transport::{CLIENT_HEADER, Method};
use crate::{
    ApiClient, ApiError, CancelToken, ClientIdentity, Password, ReauthTicket, ServerCode,
    ServerUrl, Violation,
};

/// Largest sealed share record (`shares.md` §8).
pub const MAX_SHARE_RECORD: usize = 32_768;
/// Response limit of one page of `GET /v1/shares` (200 rows with records of up to 32 KiB, as
/// base64url, plus the other fields).
const LIST_PAGE_MAX_BYTES: usize = 12 << 20;
/// `POST /v1/shares/reader/verify` waits for the server's SFTP connect timeout when the box is
/// unreachable.
const VERIFY_TIMEOUT: Duration = Duration::from_secs(120);
/// Rows the list asks for per page.
const LIST_PAGE: u32 = 100;
/// Stop following `next_cursor` after this many pages (the server keeps at most 1 000 rows per
/// account, `max_rows_per_account`; a server that never ends the list is misbehaving).
const LIST_MAX_PAGES: usize = 64;

fn bad(field: &'static str) -> ApiError {
    ApiError::violation(Violation::InvalidField(field))
}

/// Whether `url` is a share host origin this client accepts: `https://<host>[:port]`, or
/// `http://` for a loopback host (development servers), without path, query or fragment.
pub(crate) fn valid_origin(url: &str) -> bool {
    let url = url.trim_end_matches('/');
    url.len() <= 300
        && !url.chars().any(|c| c.is_control() || c.is_whitespace())
        && !url.contains(['?', '#', '@'])
        && url.split_once("://").is_some_and(|(_, rest)| !rest.contains('/') && !rest.is_empty())
        && ServerUrl::parse(url).is_ok()
}

/// 22 base64url characters → 16 bytes.
fn share_id_field(field: &'static str, text: &str) -> Result<[u8; 16], ApiError> {
    if text.len() != 22 {
        return Err(bad(field));
    }
    let bytes = unb64(text, 16, false).ok_or_else(|| bad(field))?;
    let id: [u8; 16] = bytes.try_into().map_err(|_| bad(field))?;
    // Canonical only: re-encoding gives the same text.
    if b64(&id) != text {
        return Err(bad(field));
    }
    Ok(id)
}

/// The share id as it appears in URLs and JSON (22 base64url characters).
#[must_use]
pub fn share_id_text(id: &[u8; 16]) -> String {
    b64(id)
}

/// Short printable text from the server.
fn text_field(field: &'static str, value: String, max: usize) -> Result<String, ApiError> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(bad(field));
    }
    Ok(value)
}

/// The kind of a share (`/p` photos, `/f` files).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShareKind {
    /// `photos`.
    Photos,
    /// `files`.
    Files,
}

impl ShareKind {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Photos => "photos",
            Self::Files => "files",
        }
    }

    /// From the wire name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "photos" => Some(Self::Photos),
            "files" => Some(Self::Files),
            _ => None,
        }
    }
}

/// Where the share reader reads (`POST /v1/shares/reader`): the box account and the `shares`
/// folder relative to its login directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareReaderTarget {
    /// Host name or address of the box.
    pub host: String,
    /// SSH port.
    pub port: u16,
    /// SSH user.
    pub username: String,
    /// `<storage root>/shares`, relative to the login directory (no leading `/`), or empty for
    /// a sub-account whose directory is the shares folder.
    pub shares_dir: String,
    /// The box's pinned host key, `SHA256:<base64>`.
    pub host_key_fingerprint: String,
}

/// The reader's key for the box (append [`ssh_public_key`](Self::ssh_public_key) to the
/// account's `.ssh/authorized_keys`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareReaderKey {
    /// One `authorized_keys` line (`ssh-ed25519 … tdrive-share-reader <host> day-<n>`).
    pub ssh_public_key: String,
    /// Its fingerprint (`SHA256:…`).
    pub ssh_key_fingerprint: String,
}

/// The account's share reader (`GET /v1/shares/reader`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareReaderSettings {
    /// Host of the box.
    pub host: String,
    /// SSH port.
    pub port: u16,
    /// SSH user.
    pub username: String,
    /// The shares folder relative to the login directory.
    pub shares_dir: String,
    /// The reader's public key line.
    pub ssh_public_key: String,
    /// When verification last succeeded for the current key; serving needs it.
    pub verified_at: Option<i64>,
}

/// What [`ApiClient::verify_share_reader`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareReaderDetail {
    /// The probe was read and matched: the reader is verified.
    Ok,
    /// Any failure before the box proved the pinned host key (answered after the server's full
    /// connect timeout).
    Unreachable,
    /// The box refused the reader's key (not installed).
    AuthFailed,
    /// The probe file is not there (wrong `shares_dir`).
    NotFound,
    /// The probe read back with another hash.
    IntegrityMismatch,
    /// The box answered an SFTP operation with an error.
    RemoteError,
    /// A detail this build does not know (sanitised).
    Other(ServerCode),
}

impl ShareReaderDetail {
    fn parse(text: &str) -> Self {
        match text {
            "ok" => Self::Ok,
            "unreachable" => Self::Unreachable,
            "auth_failed" => Self::AuthFailed,
            "not_found" => Self::NotFound,
            "integrity_mismatch" => Self::IntegrityMismatch,
            "remote_error" => Self::RemoteError,
            other => Self::Other(ServerCode::sanitize(other)),
        }
    }
}

/// The answer of [`ApiClient::verify_share_reader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareReaderVerification {
    /// The reader is verified.
    pub ok: bool,
    /// Why not, or [`ShareReaderDetail::Ok`].
    pub detail: ShareReaderDetail,
}

/// A share to register (`POST /v1/shares`).
#[derive(Clone, PartialEq, Eq)]
pub struct NewShare {
    /// The share id (`SHA-256("tdrive/v1/share/id" ‖ public_key)[0..16]`).
    pub share_id: [u8; 16],
    /// The share's Ed25519 public key.
    pub public_key: [u8; 32],
    /// Photos or files.
    pub kind: ShareKind,
    /// `SHA-256(access token)`.
    pub access_hash: [u8; 32],
    /// Requested expiry (unix seconds), in `(now, now + max_lifetime]`.
    pub expires_at: i64,
    /// `m-00000000000000000001-<32 hex>`.
    pub manifest_name: String,
    /// The sealed share record (≤ 32 768 bytes).
    pub record: Vec<u8>,
}

impl fmt::Debug for NewShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewShare")
            .field("kind", &self.kind)
            .field("expires_at", &self.expires_at)
            .field("record_len", &self.record.len())
            .finish_non_exhaustive()
    }
}

/// A registered share (`201`, or `200` for a repeated identical request).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisteredShare {
    /// The share id.
    pub share_id: [u8; 16],
    /// Server time of registration (unix seconds).
    pub created_at: i64,
    /// Expiry the server stored (unix seconds).
    pub expires_at: i64,
}

/// The state the server reports for a share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShareState {
    /// Served.
    Active,
    /// Past its expiry.
    Expired,
    /// Revoked by a device of the account (final).
    Revoked,
    /// Taken down by the operator, or the account is blocked.
    Removed,
}

impl ShareState {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Removed => "removed",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "active" => Self::Active,
            "expired" => Self::Expired,
            "revoked" => Self::Revoked,
            "removed" => Self::Removed,
            _ => return None,
        })
    }
}

/// A takedown (`taken_down` of a listed share).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakenDown {
    /// When (unix seconds), if the server said.
    pub at: Option<i64>,
    /// The reason code (`account_blocked` for a blocked account), sanitised.
    pub reason: ServerCode,
}

/// One row of `GET /v1/shares`.
#[derive(Clone, PartialEq, Eq)]
pub struct ShareListing {
    /// The share id.
    pub share_id: [u8; 16],
    /// Photos or files.
    pub kind: ShareKind,
    /// Registration time (unix seconds).
    pub created_at: i64,
    /// Expiry (unix seconds).
    pub expires_at: i64,
    /// State at the server's clock.
    pub state: ShareState,
    /// When it was revoked, if it was.
    pub revoked_at: Option<i64>,
    /// The takedown, if removed.
    pub taken_down: Option<TakenDown>,
    /// The registered manifest name.
    pub manifest_name: String,
    /// The sealed record (open it with the account's metadata key at `record_version`).
    pub record: Vec<u8>,
    /// The record's version (optimistic concurrency of `PATCH`).
    pub record_version: u64,
}

impl fmt::Debug for ShareListing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareListing")
            .field("kind", &self.kind)
            .field("state", &self.state)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("record_version", &self.record_version)
            .finish_non_exhaustive()
    }
}

/// One page of the share list.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SharePage {
    /// Rows, newest first.
    pub shares: Vec<ShareListing>,
    /// Cursor of the next page; `None` on the last one.
    pub next_cursor: Option<String>,
}

/// A change of a share (`PATCH /v1/shares/{id}`).
#[derive(Debug, Default)]
pub struct ShareUpdate {
    /// The record version this change is based on.
    pub expected_version: u64,
    /// New expiry (unix seconds); lengthening needs [`reauth`](Self::reauth).
    pub expires_at: Option<i64>,
    /// A record sealed for version `expected_version + 1`.
    pub record: Option<Vec<u8>>,
    /// A re-authentication ticket ([`ApiClient::reauthenticate`]).
    pub reauth: Option<ReauthTicket>,
}

/// The answer of [`ApiClient::update_share`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdatedShare {
    /// The new record version.
    pub record_version: u64,
    /// The stored expiry.
    pub expires_at: i64,
}

// ----- wire -----

#[derive(Serialize)]
struct ReaderEnableBody<'a> {
    reauth_ticket: &'a str,
    host: &'a str,
    port: u16,
    username: &'a str,
    shares_dir: &'a str,
    host_key_fingerprint: &'a str,
}

#[derive(Deserialize)]
struct ReaderKeyOut {
    ssh_public_key: String,
    ssh_key_fingerprint: String,
}

#[derive(Deserialize)]
struct ReaderOut {
    #[serde(default)]
    enabled: Option<bool>,
    host: String,
    port: i64,
    username: String,
    shares_dir: String,
    ssh_public_key: String,
    #[serde(default)]
    verified_at: Option<i64>,
}

#[derive(Serialize)]
struct VerifyBody<'a> {
    probe_name: &'a str,
    probe_sha256: String,
}

#[derive(Deserialize)]
struct VerifyOut {
    ok: bool,
    detail: String,
}

#[derive(Deserialize)]
struct DisableOut {
    #[serde(default)]
    revoked: Option<i64>,
}

#[derive(Serialize)]
struct CreateBody<'a> {
    share_id: String,
    public_key: String,
    kind: &'a str,
    access_hash: String,
    expires_at: i64,
    manifest_name: &'a str,
    record: String,
}

#[derive(Deserialize)]
struct CreatedOut {
    share_id: String,
    created_at: i64,
    expires_at: i64,
}

#[derive(Deserialize)]
struct ListOut {
    shares: Vec<ListRowOut>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct TakenDownOut {
    #[serde(default)]
    at: Option<i64>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
struct ListRowOut {
    share_id: String,
    kind: String,
    created_at: i64,
    expires_at: i64,
    state: String,
    #[serde(default)]
    revoked_at: Option<i64>,
    #[serde(default)]
    taken_down: Option<TakenDownOut>,
    manifest_name: String,
    record: String,
    record_version: i64,
}

#[derive(Serialize)]
struct PatchBody<'a> {
    expected_version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    record: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reauth_ticket: Option<&'a str>,
}

#[derive(Deserialize)]
struct PatchOut {
    record_version: i64,
    expires_at: i64,
}

fn valid_manifest_name(name: &str) -> bool {
    name.len() == 55
        && name.starts_with("m-")
        && name.as_bytes()[22] == b'-'
        && name[2..22].bytes().all(|b| b.is_ascii_digit())
        && name[23..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn check_reader_target(t: &ShareReaderTarget) -> Result<(), ApiError> {
    let ok =
        |s: &str, max: usize| !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control);
    let dir_ok = t.shares_dir.is_empty()
        || (t.shares_dir.len() <= 255
            && !t.shares_dir.starts_with('/')
            && t.shares_dir.split('/').all(|c| {
                !c.is_empty()
                    && c != "."
                    && c != ".."
                    && c.len() <= 64
                    && c.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            }));
    if !ok(&t.host, 253)
        || t.port == 0
        || !ok(&t.username, 64)
        || !dir_ok
        || !t.host_key_fingerprint.starts_with("SHA256:")
        || !ok(&t.host_key_fingerprint, 128)
    {
        return Err(ApiError::InvalidInput(
            "share reader host, port, user, shares folder or host key fingerprint",
        ));
    }
    Ok(())
}

fn listing_from_wire(r: ListRowOut) -> Result<ShareListing, ApiError> {
    if !valid_manifest_name(&r.manifest_name) {
        return Err(bad("shares.manifest_name"));
    }
    let state = ShareState::parse(&r.state).ok_or_else(|| bad("shares.state"))?;
    let taken_down = r.taken_down.map(|t| TakenDown {
        at: t.at,
        reason: ServerCode::sanitize(t.reason.as_deref().unwrap_or("other")),
    });
    Ok(ShareListing {
        share_id: share_id_field("shares.share_id", &r.share_id)?,
        kind: ShareKind::parse(&r.kind).ok_or_else(|| bad("shares.kind"))?,
        created_at: r.created_at,
        expires_at: r.expires_at,
        state,
        revoked_at: r.revoked_at,
        taken_down,
        manifest_name: r.manifest_name,
        record: field_b64("shares.record", &r.record, MAX_SHARE_RECORD)?,
        record_version: u64::try_from(r.record_version)
            .ok()
            .filter(|v| *v >= 1)
            .ok_or_else(|| bad("shares.record_version"))?,
    })
}

impl ApiClient {
    /// `GET /v1/shares/reader`: the account's share reader, `None` if it has none (or the server
    /// has no share links: every share route is `404` then).
    ///
    /// # Errors
    ///
    /// Session and transport errors, [`ApiError::ProtocolViolation`].
    pub async fn share_reader(
        &self,
        cancel: &CancelToken,
    ) -> Result<Option<ShareReaderSettings>, ApiError> {
        let out: ReaderOut = match self
            .call(&Call::get("/shares/reader", self.inner.config.limits.json_bytes), cancel)
            .await
        {
            Ok(reply) => reply.json()?,
            Err(ApiError::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        if out.enabled == Some(false) {
            return Ok(None);
        }
        let shares_dir = if out.shares_dir.is_empty() {
            String::new()
        } else {
            text_field("shares_dir", out.shares_dir, 255)?
        };
        Ok(Some(ShareReaderSettings {
            host: text_field("host", out.host, 253)?,
            port: u16::try_from(out.port).ok().filter(|p| *p > 0).ok_or_else(|| bad("port"))?,
            username: text_field("username", out.username, 64)?,
            shares_dir,
            ssh_public_key: text_field("ssh_public_key", out.ssh_public_key, 1024)?,
            verified_at: out.verified_at,
        }))
    }

    /// Sets the share reader up (or replaces its key) after re-authenticating with `password`.
    /// Install the returned key on the box, write the probe, then
    /// [`verify_share_reader`](Self::verify_share_reader).
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidCredentials`], [`ApiError::PasswordChanged`], plus those of
    /// [`enable_share_reader_with_ticket`](Self::enable_share_reader_with_ticket).
    pub async fn enable_share_reader(
        &self,
        password: &Password,
        target: &ShareReaderTarget,
        cancel: &CancelToken,
    ) -> Result<ShareReaderKey, ApiError> {
        check_reader_target(target)?;
        let ticket = self.reauthenticate(password, cancel).await?;
        self.enable_share_reader_with_ticket(ticket, target, cancel).await
    }

    /// `POST /v1/shares/reader` with a re-authentication ticket: a new Ed25519 key on the server
    /// (the previous one stops working), verification reset.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] (nothing sent), [`ApiError::InvalidRequest`],
    /// [`ApiError::StorageHostNotAllowed`], [`ApiError::InvalidTicket`],
    /// [`ApiError::RateLimited`] (10 per hour), [`ApiError::NotFound`] (no share links on this
    /// server), session and transport errors.
    pub async fn enable_share_reader_with_ticket(
        &self,
        ticket: ReauthTicket,
        target: &ShareReaderTarget,
        cancel: &CancelToken,
    ) -> Result<ShareReaderKey, ApiError> {
        check_reader_target(target)?;
        let body = ReaderEnableBody {
            reauth_ticket: &ticket.ticket.0,
            host: &target.host,
            port: target.port,
            username: &target.username,
            shares_dir: &target.shares_dir,
            host_key_fingerprint: &target.host_key_fingerprint,
        };
        let limit = self.inner.config.limits.json_bytes;
        let call = Call::send(Method::Post, "/shares/reader", Auth::Session, &body, limit)?;
        let out: ReaderKeyOut = self.call(&call, cancel).await?.json()?;
        let ssh_public_key = text_field("ssh_public_key", out.ssh_public_key, 1024)?;
        if !ssh_public_key.starts_with("ssh-ed25519 ") {
            return Err(bad("ssh_public_key"));
        }
        Ok(ShareReaderKey {
            ssh_public_key,
            ssh_key_fingerprint: text_field("ssh_key_fingerprint", out.ssh_key_fingerprint, 128)?,
        })
    }

    /// `POST /v1/shares/reader/verify`: the server reads `<shares_dir>/<probe_name>` with the
    /// reader key and compares its SHA-256. A failure is an answer (`ok` false), not an error.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] for a probe name other than `probe-<32 hex>`,
    /// [`ApiError::NotFound`] (no reader), [`ApiError::RateLimited`] (10 per hour), session and
    /// transport errors.
    pub async fn verify_share_reader(
        &self,
        probe_name: &str,
        probe_sha256: &[u8; 32],
        cancel: &CancelToken,
    ) -> Result<ShareReaderVerification, ApiError> {
        let hex_ok = probe_name.len() == 38
            && probe_name.starts_with("probe-")
            && probe_name[6..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !hex_ok {
            return Err(ApiError::InvalidInput("probe name"));
        }
        let body = VerifyBody { probe_name, probe_sha256: b64(probe_sha256) };
        let limit = self.inner.config.limits.json_bytes;
        let mut call =
            Call::send(Method::Post, "/shares/reader/verify", Auth::Session, &body, limit)?;
        call.timeout = Some(VERIFY_TIMEOUT.max(self.inner.config.request_timeout));
        let out: VerifyOut = self.call(&call, cancel).await?.json()?;
        if out.detail.len() > 64 {
            return Err(bad("detail"));
        }
        let detail = ShareReaderDetail::parse(&out.detail);
        if out.ok != (detail == ShareReaderDetail::Ok) {
            return Err(bad("ok"));
        }
        Ok(ShareReaderVerification { ok: out.ok, detail })
    }

    /// `DELETE /v1/shares/reader`: destroys the reader key and revokes every live share of the
    /// account. Returns how many were revoked. Also remove the key line from the box (only that
    /// is final).
    ///
    /// # Errors
    ///
    /// Session and transport errors.
    pub async fn disable_share_reader(&self, cancel: &CancelToken) -> Result<u64, ApiError> {
        let call =
            Call::empty(Method::Delete, "/shares/reader", self.inner.config.limits.json_bytes)
                .retrying();
        let reply = self.call(&call, cancel).await?;
        if reply.body.is_empty() {
            return Ok(0);
        }
        let out: DisableOut = reply.json()?;
        Ok(out.revoked.and_then(|n| u64::try_from(n).ok()).unwrap_or(0))
    }

    /// `POST /v1/shares`: registers a share whose folder is complete on the box. Idempotent: a
    /// request that got no answer is repeated (a lost `201` comes back as `200` with the same
    /// share). A definite refusal is an error; transport failures after all retries are
    /// ambiguous (the share may or may not be registered: check the list).
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] (nothing sent), [`ApiError::ShareExists`],
    /// [`ApiError::ShareReaderNotVerified`], [`ApiError::ManifestNotFound`],
    /// [`ApiError::PayloadTooLarge`], [`ApiError::TooManyShares`], [`ApiError::RateLimited`],
    /// [`ApiError::InvalidRequest`], [`ApiError::SharingBlocked`],
    /// [`ApiError::StorageUnavailable`], [`ApiError::NotFound`] (no share links on this server),
    /// session and transport errors.
    pub async fn create_share(
        &self,
        share: &NewShare,
        cancel: &CancelToken,
    ) -> Result<RegisteredShare, ApiError> {
        if share.record.is_empty() || share.record.len() > MAX_SHARE_RECORD {
            return Err(ApiError::InvalidInput("share record size"));
        }
        if !valid_manifest_name(&share.manifest_name) {
            return Err(ApiError::InvalidInput("manifest name"));
        }
        let body = CreateBody {
            share_id: b64(&share.share_id),
            public_key: b64(&share.public_key),
            kind: share.kind.as_str(),
            access_hash: b64(&share.access_hash),
            expires_at: share.expires_at,
            manifest_name: &share.manifest_name,
            record: b64(&share.record),
        };
        let limit = self.inner.config.limits.json_bytes;
        let call = Call::send(Method::Post, "/shares", Auth::Session, &body, limit)?.retrying();
        let out: CreatedOut = self.call(&call, cancel).await?.json()?;
        let id = share_id_field("share_id", &out.share_id)?;
        if id != share.share_id {
            return Err(bad("share_id"));
        }
        Ok(RegisteredShare { share_id: id, created_at: out.created_at, expires_at: out.expires_at })
    }

    /// `GET /v1/shares?cursor=&limit=`: one page, newest first.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] for a limit outside 1 … 200 or a malformed cursor,
    /// [`ApiError::NotFound`] (no share links on this server), session and transport errors,
    /// [`ApiError::ProtocolViolation`].
    pub async fn list_shares(
        &self,
        cursor: Option<&str>,
        limit: u32,
        cancel: &CancelToken,
    ) -> Result<SharePage, ApiError> {
        if !(1..=200).contains(&limit) {
            return Err(ApiError::InvalidInput("share list limit"));
        }
        let mut path = format!("/shares?limit={limit}");
        if let Some(c) = cursor {
            if c.is_empty()
                || c.len() > 64
                || !c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(ApiError::InvalidInput("share list cursor"));
            }
            path.push_str("&cursor=");
            path.push_str(c);
        }
        let out: ListOut =
            self.call(&Call::get(path, LIST_PAGE_MAX_BYTES), cancel).await?.json()?;
        if out.shares.len() > limit as usize {
            return Err(bad("shares"));
        }
        let next_cursor = match out.next_cursor {
            Some(c)
                if !c.is_empty()
                    && c.len() <= 64
                    && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
            {
                Some(c)
            }
            Some(_) => return Err(bad("next_cursor")),
            None => None,
        };
        let shares = out.shares.into_iter().map(listing_from_wire).collect::<Result<_, _>>()?;
        Ok(SharePage { shares, next_cursor })
    }

    /// Every share the server lists for the account (follows the cursor).
    ///
    /// # Errors
    ///
    /// As [`list_shares`](Self::list_shares); [`ApiError::ProtocolViolation`] for a list that
    /// does not end.
    pub async fn list_all_shares(
        &self,
        cancel: &CancelToken,
    ) -> Result<Vec<ShareListing>, ApiError> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..LIST_MAX_PAGES {
            let page = self.list_shares(cursor.as_deref(), LIST_PAGE, cancel).await?;
            out.extend(page.shares);
            match page.next_cursor {
                Some(c) => cursor = Some(c),
                None => return Ok(out),
            }
        }
        Err(bad("next_cursor"))
    }

    /// `PATCH /v1/shares/{id}`: changes the expiry and/or replaces the record.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] (nothing to change), [`ApiError::NotFound`],
    /// [`ApiError::InvalidTicket`] (lengthening without or with a bad ticket),
    /// [`ApiError::VersionConflict`], [`ApiError::ShareGone`], [`ApiError::ShareRemoved`],
    /// [`ApiError::InvalidRequest`], [`ApiError::PayloadTooLarge`], session and transport errors.
    pub async fn update_share(
        &self,
        share_id: &[u8; 16],
        update: &ShareUpdate,
        cancel: &CancelToken,
    ) -> Result<UpdatedShare, ApiError> {
        if update.expires_at.is_none() && update.record.is_none() {
            return Err(ApiError::InvalidInput("nothing to change"));
        }
        if update.record.as_ref().is_some_and(|r| r.is_empty() || r.len() > MAX_SHARE_RECORD) {
            return Err(ApiError::InvalidInput("share record size"));
        }
        let body = PatchBody {
            expected_version: update.expected_version,
            expires_at: update.expires_at,
            record: update.record.as_deref().map(b64),
            reauth_ticket: update.reauth.as_ref().map(|t| t.ticket.0.as_str()),
        };
        let path = format!("/shares/{}", b64(share_id));
        let call = Call::send(
            Method::Patch,
            path,
            Auth::Session,
            &body,
            self.inner.config.limits.json_bytes,
        )?;
        let out: PatchOut = self.call(&call, cancel).await?.json()?;
        Ok(UpdatedShare {
            record_version: u64::try_from(out.record_version)
                .ok()
                .filter(|v| *v > update.expected_version)
                .ok_or_else(|| bad("record_version"))?,
            expires_at: out.expires_at,
        })
    }

    /// `DELETE /v1/shares/{id}`: revokes (idempotent, final; retried).
    ///
    /// # Errors
    ///
    /// [`ApiError::NotFound`] (unknown, another account's, or no share links on this server),
    /// session and transport errors.
    pub async fn revoke_share(
        &self,
        share_id: &[u8; 16],
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let call = Call::empty(
            Method::Delete,
            format!("/shares/{}", b64(share_id)),
            self.inner.config.limits.json_bytes,
        )
        .retrying();
        self.call(&call, cancel).await?;
        Ok(())
    }
}

// ----- the public share API (recipients) -----

/// What `GET /v1/s/{id}` says about an active share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicShareStatus {
    /// Photos or files (the manifest's own `kind` is authoritative).
    pub kind: ShareKind,
    /// Expiry (unix seconds).
    pub expires_at: i64,
    /// The registered manifest name.
    pub manifest: String,
}

/// A byte range request: `Range: bytes=start-end` (`end` inclusive) or `bytes=start-`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectRange {
    /// First byte.
    pub start: u64,
    /// Last byte (inclusive); `None` to the end.
    pub end: Option<u64>,
}

/// An object response being streamed: read it with [`next_chunk`](Self::next_chunk).
pub struct ObjectStream {
    /// Offset of the first byte of the body within the object.
    pub offset: u64,
    /// Total size of the object, if the server said (`Content-Range` or `Content-Length`).
    pub total: Option<u64>,
    /// Bytes the body will carry, if known.
    pub length: Option<u64>,
    response: reqwest::Response,
    limit: u64,
    received: u64,
    idle: Duration,
}

impl fmt::Debug for ObjectStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectStream")
            .field("offset", &self.offset)
            .field("total", &self.total)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

impl ObjectStream {
    /// The next piece of the body, `None` at its end.
    ///
    /// # Errors
    ///
    /// Transport errors; [`ApiError::Timeout`] when no byte arrives for the idle timeout;
    /// [`ApiError::Cancelled`]; [`Violation::BodyTooLarge`] when the server sends more than
    /// asked for.
    pub async fn next_chunk(&mut self, cancel: &CancelToken) -> Result<Option<Bytes>, ApiError> {
        let next = tokio::time::timeout(self.idle, self.response.chunk());
        let chunk = match cancel.run(next).await {
            None => return Err(ApiError::Cancelled),
            Some(Err(_)) => return Err(ApiError::Timeout),
            Some(Ok(r)) => r.map_err(|e| classify_public(&e))?,
        };
        if let Some(c) = &chunk {
            self.received += c.len() as u64;
            if self.received > self.limit {
                return Err(ApiError::violation(Violation::BodyTooLarge {
                    limit: usize::try_from(self.limit).unwrap_or(usize::MAX),
                }));
            }
        } else if self.length.is_some_and(|l| l != self.received) {
            return Err(ApiError::ConnectionLost);
        }
        Ok(chunk)
    }
}

/// The public share API of one share host (`https://<host>`), for recipients: no session, no
/// cookies, the access token in `Authorization: TDShare …`.
#[derive(Clone)]
pub struct PublicShareClient {
    http: reqwest::Client,
    base: ServerUrl,
    client_header: String,
    request_timeout: Duration,
    idle_timeout: Duration,
}

impl fmt::Debug for PublicShareClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicShareClient").field("host", &self.base.host()).finish_non_exhaustive()
    }
}

/// The access token as sent: 43 base64url characters, zeroised.
fn token_header(token: &str) -> Result<reqwest::header::HeaderValue, ApiError> {
    if token.len() != 43
        || !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ApiError::InvalidInput("access token"));
    }
    let text = Zeroizing::new(format!("TDShare {token}"));
    let mut value = reqwest::header::HeaderValue::from_str(&text)
        .map_err(|_| ApiError::InvalidInput("access token"))?;
    value.set_sensitive(true);
    Ok(value)
}

fn check_share_id(id: &str) -> Result<(), ApiError> {
    share_id_field("share id", id).map(drop).map_err(|_| ApiError::InvalidInput("share id"))
}

/// The status-like bodies of the public API: `410 {status}`, `451 {status, reason}`.
#[derive(Deserialize, Default)]
struct PublicStatusOut {
    #[serde(default)]
    status: Option<serde_json::Value>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    manifest: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

/// Maps a non-2xx public answer.
fn public_error(status: u16, body: &[u8], retry_after: Option<Duration>) -> ApiError {
    let out: PublicStatusOut = serde_json::from_slice(body).unwrap_or_default();
    let status_text = out.status.as_ref().and_then(|s| s.as_str());
    match (status, status_text, out.code.as_deref()) {
        (410, Some(state), _) => ApiError::ShareGone { state: ServerCode::sanitize(state) },
        (451, _, _) => ApiError::ShareRemoved {
            reason: ServerCode::sanitize(out.reason.as_deref().unwrap_or("other")),
        },
        (404, _, Some("object_not_found")) => ApiError::ObjectNotFound,
        (404, _, _) => ApiError::NotFound,
        (416, _, _) => ApiError::InvalidInput("range outside the object"),
        (429, _, Some("share_egress_exceeded")) => ApiError::ShareEgressExceeded {
            retry_after: retry_after.unwrap_or(DEFAULT_RATE_LIMIT_WAIT),
        },
        (429, _, _) => {
            ApiError::RateLimited { retry_after: retry_after.unwrap_or(DEFAULT_RATE_LIMIT_WAIT) }
        }
        (503, _, Some("share_unavailable")) => ApiError::ShareUnavailable,
        (503, _, Some("storage_unavailable")) => ApiError::StorageUnavailable { retry_after },
        (502..=504, _, _) => ApiError::ServerUnavailable { retry_after },
        (500, _, _) => ApiError::ServerInternal,
        (413, _, _) => ApiError::PayloadTooLarge,
        (415, _, _) => ApiError::UnsupportedMediaType,
        (400, _, _) => ApiError::InvalidRequest,
        (other, _, _) => ApiError::violation(Violation::UnexpectedStatus(other)),
    }
}

/// Transport class of a `reqwest` error (as the main transport, without the session details).
fn classify_public(err: &reqwest::Error) -> ApiError {
    if err.is_timeout() {
        return ApiError::Timeout;
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(err);
    let mut dns = false;
    while let Some(e) = source {
        if e.downcast_ref::<rustls::Error>().is_some() {
            return ApiError::Tls;
        }
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            if crate::transport::is_tls_failure(io) {
                return ApiError::Tls;
            }
            if let Some(class) = crate::transport::classify_io(io) {
                return class;
            }
        }
        dns |= e.to_string().starts_with("dns error");
        source = e.source();
    }
    if dns {
        ApiError::Offline
    } else if err.is_connect() {
        ApiError::ServerUnavailable { retry_after: None }
    } else {
        ApiError::ConnectionLost
    }
}

/// `Content-Range: bytes a-b/total` → `(a, b, total)`.
fn parse_content_range(value: &str) -> Option<(u64, u64, u64)> {
    let rest = value.trim().strip_prefix("bytes ")?;
    let (range, total) = rest.split_once('/')?;
    let (a, b) = range.split_once('-')?;
    let (a, b, total): (u64, u64, u64) = (a.parse().ok()?, b.parse().ok()?, total.parse().ok()?);
    (a <= b && b < total).then_some((a, b, total))
}

impl PublicShareClient {
    /// A client for the share host `base` (`https://<host>[:port]`, or `http://` on a loopback
    /// host for development), identifying as `identity` (`TDrive-Client`, informational).
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] for another base, [`ApiError::Tls`] or
    /// [`ApiError::Internal`] if the HTTP client cannot be built.
    pub fn new(base: &str, identity: &ClientIdentity) -> Result<Self, ApiError> {
        if !valid_origin(base) {
            return Err(ApiError::InvalidInput("share host"));
        }
        let base = ServerUrl::parse(base.trim_end_matches('/'))?;
        let tls = crate::tls::client_config()?;
        let connect_timeout = Duration::from_secs(10);
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured((*tls).clone())
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(connect_timeout)
            .pool_idle_timeout(Duration::from_secs(60))
            .tcp_keepalive(Duration::from_secs(30))
            .user_agent(concat!("tdrive-core/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| ApiError::Internal("HTTP client configuration"))?;
        Ok(Self {
            http,
            base,
            client_header: identity.header(),
            request_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(60),
        })
    }

    fn url(&self, path: &str) -> String {
        self.base.endpoint(path)
    }

    async fn send(
        &self,
        request: reqwest::RequestBuilder,
        cancel: &CancelToken,
    ) -> Result<reqwest::Response, ApiError> {
        let request = request.header(CLIENT_HEADER, &self.client_header);
        let head = tokio::time::timeout(self.request_timeout, request.send());
        match cancel.run(head).await {
            None => Err(ApiError::Cancelled),
            Some(Err(_)) => Err(ApiError::Timeout),
            Some(Ok(r)) => r.map_err(|e| classify_public(&e)),
        }
    }

    async fn fail(response: reqwest::Response) -> ApiError {
        let status = response.status().as_u16();
        if status < 400 {
            return ApiError::violation(Violation::UnexpectedStatus(status));
        }
        let retry_after = parse_retry_after(
            response.headers().get(reqwest::header::RETRY_AFTER).and_then(|v| v.to_str().ok()),
        );
        let body = read_public_body(response, 64 << 10).await.unwrap_or_default();
        public_error(status, &body, retry_after)
    }

    /// `GET /v1/s/{id}` with the access token: the share's status and manifest name.
    ///
    /// # Errors
    ///
    /// [`ApiError::NotFound`] (unknown id or any token failure — indistinguishable),
    /// [`ApiError::ShareGone`] (`expired` / `revoked`), [`ApiError::ShareRemoved`],
    /// [`ApiError::RateLimited`], transport errors, [`ApiError::ProtocolViolation`].
    pub async fn status(
        &self,
        share_id: &str,
        access_token: &str,
        cancel: &CancelToken,
    ) -> Result<PublicShareStatus, ApiError> {
        check_share_id(share_id)?;
        let request = self
            .http
            .get(self.url(&format!("/s/{share_id}")))
            .header(reqwest::header::AUTHORIZATION, token_header(access_token)?)
            .header(reqwest::header::ACCEPT, "application/json");
        let response = self.send(request, cancel).await?;
        if !response.status().is_success() {
            return Err(Self::fail(response).await);
        }
        let json = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| is_media(Some(ct), "application/json"));
        if !json {
            return Err(ApiError::violation(Violation::ContentType));
        }
        let body = read_public_body(response, 16 << 10).await?;
        let out: PublicStatusOut = serde_json::from_slice(&body)
            .map_err(|_| ApiError::violation(Violation::MalformedBody))?;
        if out.status.as_ref().and_then(|s| s.as_str()) != Some("active") {
            return Err(bad("status"));
        }
        let manifest =
            out.manifest.filter(|m| valid_manifest_name(m)).ok_or_else(|| bad("manifest"))?;
        Ok(PublicShareStatus {
            kind: out.kind.as_deref().and_then(ShareKind::parse).ok_or_else(|| bad("kind"))?,
            expires_at: out.expires_at.ok_or_else(|| bad("expires_at"))?,
            manifest,
        })
    }

    /// `GET /v1/s/{id}/o/{name}`: the ciphertext of one object, whole or one range, streamed.
    /// `max_len` bounds what is accepted (a server sending more is a violation).
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] for a name outside `[a-z0-9.-]{1,80}` or a range that is
    /// unsatisfiable (`416`), [`ApiError::ObjectNotFound`], [`ApiError::ShareEgressExceeded`],
    /// [`ApiError::ShareUnavailable`], [`ApiError::StorageUnavailable`], as
    /// [`status`](Self::status).
    pub async fn object(
        &self,
        share_id: &str,
        access_token: &str,
        name: &str,
        range: Option<ObjectRange>,
        max_len: u64,
        cancel: &CancelToken,
    ) -> Result<ObjectStream, ApiError> {
        check_share_id(share_id)?;
        if name.is_empty()
            || name.len() > 80
            || !name.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'))
        {
            return Err(ApiError::InvalidInput("object name"));
        }
        let mut request = self
            .http
            .get(self.url(&format!("/s/{share_id}/o/{name}")))
            .header(reqwest::header::AUTHORIZATION, token_header(access_token)?);
        if let Some(r) = range {
            let value = match r.end {
                Some(end) if end < r.start => return Err(ApiError::InvalidInput("range")),
                Some(end) => format!("bytes={}-{end}", r.start),
                None => format!("bytes={}-", r.start),
            };
            request = request.header(reqwest::header::RANGE, value);
        }
        let response = self.send(request, cancel).await?;
        let status = response.status().as_u16();
        if !(status == 200 || status == 206) {
            return Err(Self::fail(response).await);
        }
        let length = response.content_length();
        let (offset, total) = if status == 206 {
            let cr = response
                .headers()
                .get(reqwest::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range)
                .ok_or_else(|| bad("content-range"))?;
            let expected_start = range.map_or(0, |r| r.start);
            if cr.0 != expected_start || range.and_then(|r| r.end).is_some_and(|e| cr.1 > e) {
                return Err(bad("content-range"));
            }
            if length.is_some_and(|l| l != cr.1 - cr.0 + 1) {
                return Err(bad("content-length"));
            }
            (cr.0, Some(cr.2))
        } else {
            if range.is_some_and(|r| r.start > 0) {
                // A whole object for a range request that did not start at 0: refuse rather
                // than misplace bytes.
                return Err(ApiError::violation(Violation::UnexpectedStatus(200)));
            }
            (0, length)
        };
        if length.is_some_and(|l| l > max_len) {
            return Err(ApiError::violation(Violation::BodyTooLarge {
                limit: usize::try_from(max_len).unwrap_or(usize::MAX),
            }));
        }
        Ok(ObjectStream {
            offset,
            total,
            length,
            response,
            limit: max_len,
            received: 0,
            idle: self.idle_timeout,
        })
    }

    /// `POST /v1/s/{id}/report`: a notice to the operator. `access_token` is optional (a notice
    /// may come from someone who saw only the URL). The server always answers `202` for a
    /// well-formed report, whether or not the share exists.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] (category, text over 2 000 bytes, contact over 254 bytes),
    /// [`ApiError::RateLimited`], transport errors.
    pub async fn report(
        &self,
        share_id: &str,
        access_token: Option<&str>,
        category: &str,
        text: Option<&str>,
        contact: Option<&str>,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        #[derive(Serialize)]
        struct ReportBody<'a> {
            category: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            text: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            contact: Option<&'a str>,
        }
        check_share_id(share_id)?;
        if !matches!(category, "illegal_content" | "copyright" | "malware" | "abuse" | "other") {
            return Err(ApiError::InvalidInput("report category"));
        }
        if text.is_some_and(|t| t.len() > 2000) || contact.is_some_and(|c| c.len() > 254) {
            return Err(ApiError::InvalidInput("report text or contact"));
        }
        let body = crate::client::json_body(&ReportBody { category, text, contact })?;
        let mut request = self
            .http
            .post(self.url(&format!("/s/{share_id}/report")))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(reqwest::header::ACCEPT, "application/json")
            .body(body.to_vec());
        if let Some(t) = access_token {
            request = request.header(reqwest::header::AUTHORIZATION, token_header(t)?);
        }
        let response = self.send(request, cancel).await?;
        if response.status().as_u16() == 202 || response.status().is_success() {
            return Ok(());
        }
        Err(Self::fail(response).await)
    }
}

/// Reads at most `limit` bytes of a public response body.
async fn read_public_body(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, ApiError> {
    if response.content_length().is_some_and(|l| l > limit as u64) {
        return Err(ApiError::violation(Violation::BodyTooLarge { limit }));
    }
    let mut out = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|e| classify_public(&e))? {
        if out.len() + chunk.len() > limit {
            return Err(ApiError::violation(Violation::BodyTooLarge { limit }));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        for ok in [
            "https://share.tydrive.eu",
            "https://share.tydrive.eu/",
            "https://share.example.org:8443",
            "http://localhost:8092",
            "http://127.0.0.1:9000",
        ] {
            assert!(valid_origin(ok), "{ok}");
        }
        for bad in [
            "http://share.tydrive.eu",
            "https://share.tydrive.eu/p",
            "https://share.tydrive.eu?x",
            "https://u@share.tydrive.eu",
            "ftp://share.tydrive.eu",
            "https://",
            "share.tydrive.eu",
            "https://share.tydrive.eu#frag",
        ] {
            assert!(!valid_origin(bad), "{bad}");
        }
    }

    #[test]
    fn share_ids_are_canonical() {
        let id = [7u8; 16];
        let text = share_id_text(&id);
        assert_eq!(share_id_field("x", &text).unwrap(), id);
        // Non-zero unused low bits of the last character.
        let mut bad = text.clone();
        bad.pop();
        bad.push('x');
        assert!(share_id_field("x", &bad).is_err());
        assert!(share_id_field("x", &text[..21]).is_err());
    }

    #[test]
    fn manifest_names() {
        assert!(valid_manifest_name(&format!("m-{:020}-{}", 1, "ab".repeat(16))));
        assert!(!valid_manifest_name(&format!("m-{:020}-{}", 1, "AB".repeat(16))));
        assert!(!valid_manifest_name(&format!("m-{:019}-{}", 1, "ab".repeat(16))));
        assert!(!valid_manifest_name("m-1-ab"));
    }

    #[test]
    fn public_errors() {
        let secs = Some(Duration::from_secs(5));
        assert_eq!(public_error(404, br#"{"code":"not_found"}"#, None), ApiError::NotFound);
        assert_eq!(public_error(404, b"", None), ApiError::NotFound);
        assert_eq!(
            public_error(404, br#"{"code":"object_not_found","status":404}"#, None),
            ApiError::ObjectNotFound
        );
        assert_eq!(
            public_error(410, br#"{"status":"revoked"}"#, None),
            ApiError::ShareGone { state: ServerCode::sanitize("revoked") }
        );
        assert_eq!(
            public_error(410, br#"{"status":"expired"}"#, None),
            ApiError::ShareGone { state: ServerCode::sanitize("expired") }
        );
        assert_eq!(
            public_error(451, br#"{"status":"removed","reason":"copyright"}"#, None),
            ApiError::ShareRemoved { reason: ServerCode::sanitize("copyright") }
        );
        assert_eq!(
            public_error(429, br#"{"code":"share_egress_exceeded"}"#, secs),
            ApiError::ShareEgressExceeded { retry_after: Duration::from_secs(5) }
        );
        assert_eq!(
            public_error(429, br#"{"code":"rate_limited"}"#, secs),
            ApiError::RateLimited { retry_after: Duration::from_secs(5) }
        );
        assert_eq!(
            public_error(503, br#"{"code":"share_unavailable"}"#, None),
            ApiError::ShareUnavailable
        );
        assert_eq!(
            public_error(503, br#"{"code":"storage_unavailable"}"#, secs),
            ApiError::StorageUnavailable { retry_after: secs }
        );
        assert_eq!(
            public_error(418, b"", None),
            ApiError::violation(Violation::UnexpectedStatus(418))
        );
    }

    #[test]
    fn content_ranges() {
        assert_eq!(parse_content_range("bytes 0-51/1000"), Some((0, 51, 1000)));
        assert_eq!(parse_content_range("bytes 10-9/1000"), None);
        assert_eq!(parse_content_range("bytes 0-1000/1000"), None);
        assert_eq!(parse_content_range("bytes */1000"), None);
    }

    #[test]
    fn tokens_go_in_a_sensitive_header() {
        let t = "A".repeat(43);
        let v = token_header(&t).unwrap();
        assert!(v.is_sensitive());
        assert!(token_header("short").is_err());
        assert!(token_header(&format!("{}=", "A".repeat(42))).is_err());
    }

    #[test]
    fn reader_targets() {
        let t = |dir: &str| ShareReaderTarget {
            host: "u1.your-storagebox.de".into(),
            port: 23,
            username: "u1".into(),
            shares_dir: dir.into(),
            host_key_fingerprint: "SHA256:abc".into(),
        };
        assert!(check_reader_target(&t("tdrive/acct/v1/shares")).is_ok());
        assert!(check_reader_target(&t("")).is_ok());
        for bad in ["/abs/shares", "a/../b", "a//b", "a b", "~/x"] {
            assert!(check_reader_target(&t(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn share_problems_map() {
        use crate::client::map_problem;
        use crate::wire::ProblemOut;
        let p = |code: &str| ProblemOut { code: Some(code.into()), ..ProblemOut::default() };
        assert_eq!(map_problem(409, Some(&p("share_exists")), None), ApiError::ShareExists);
        assert_eq!(
            map_problem(409, Some(&p("share_reader_not_verified")), None),
            ApiError::ShareReaderNotVerified
        );
        assert_eq!(
            map_problem(409, Some(&p("manifest_not_found")), None),
            ApiError::ManifestNotFound
        );
        assert_eq!(map_problem(403, Some(&p("sharing_blocked")), None), ApiError::SharingBlocked);
        assert_eq!(
            map_problem(429, Some(&p("too_many_shares")), Some(Duration::from_secs(3600))),
            ApiError::TooManyShares { retry_after: Duration::from_secs(3600) }
        );
        let mut gone = p("share_gone");
        gone.state = Some("revoked".into());
        assert_eq!(
            map_problem(410, Some(&gone), None),
            ApiError::ShareGone { state: ServerCode::sanitize("revoked") }
        );
        let mut removed = p("share_removed");
        removed.reason = Some("account_blocked".into());
        assert_eq!(
            map_problem(451, Some(&removed), None),
            ApiError::ShareRemoved { reason: ServerCode::sanitize("account_blocked") }
        );
        let mut conflict = p("version_conflict");
        conflict.record_version = Some(4);
        assert_eq!(
            map_problem(409, Some(&conflict), None),
            ApiError::VersionConflict { current: Some(4) }
        );
        assert_eq!(
            map_problem(503, Some(&p("storage_unavailable")), None),
            ApiError::StorageUnavailable { retry_after: None }
        );
    }
}
