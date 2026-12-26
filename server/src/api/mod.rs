// SPDX-License-Identifier: AGPL-3.0-or-later
//! `/v1` handlers and the request plumbing they share: JSON extraction with problem+json
//! rejections, client IP, bearer-session authentication, field codecs and validation.
//!
//! Handler errors are the problem+json responses listed per endpoint in the HTTP API.
#![allow(clippy::missing_errors_doc)]

pub mod account;
pub mod auth;
pub mod devices;
pub mod export;
pub mod gateway;
pub mod meta;
pub mod ops;
pub mod pairing;
pub mod relay;
pub mod role;

pub use role::DeviceRole;

use std::net::{IpAddr, SocketAddr};

use axum::extract::rejection::JsonRejection;
use axum::extract::{
    ConnectInfo, FromRequest, FromRequestParts, MatchedPath, RawPathParams, Request,
};
use axum::http::StatusCode;
use axum::http::request::Parts;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sqlx::{Sqlite, Transaction};
use unicode_normalization::UnicodeNormalization;

use crate::AppState;
use crate::crypto::{NewToken, TokenKind, b64, new_id, parse_uuid, token_hash, unb64, uuid_string};
use crate::error::{ApiError, ApiResult};

/// Platforms accepted in device descriptors and `TDrive-Client` (matches the `devices` CHECK).
/// `web` (migration 0009): a browser client, which registers as a viewer device.
pub const PLATFORMS: &[&str] =
    &["ios", "ipados", "macos", "android", "windows", "linux", "other", "web"];

/// Parses `MAJOR[.MINOR[.PATCH]]` with an optional `-pre`/`+build` suffix (ignored).
#[must_use]
pub fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let core = text.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().map_or(Some(0), |p| p.parse().ok())?;
    let patch = parts.next().map_or(Some(0), |p| p.parse().ok())?;
    if parts.next().is_some() || text.len() > 64 {
        return None;
    }
    Some((major, minor, patch))
}

/// JSON body extractor whose rejections are problem+json: `400 invalid_request`,
/// `413 payload_too_large` or `415 unsupported_media_type`. Unknown fields are ignored.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApiJson<T>(pub T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(req, state).await {
            Ok(axum::Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(json_rejection(&rejection)),
        }
    }
}

fn json_rejection(rejection: &JsonRejection) -> ApiError {
    match rejection.status() {
        StatusCode::PAYLOAD_TOO_LARGE => ApiError::payload_too_large("request body too large"),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => {
            ApiError::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type")
                .with_detail("expected Content-Type: application/json")
        }
        // Do not echo serde's message: it can quote request values.
        _ => ApiError::invalid_request("malformed JSON or a field of the wrong type"),
    }
}

/// The client IP (socket peer, or `X-Forwarded-For` behind a trusted proxy). Used only for rate
/// limiting; never stored or logged by default.
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub IpAddr);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = ApiError;

    #[allow(clippy::unused_async_trait_impl)] // trait signature
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map_or(IpAddr::from([0, 0, 0, 0]), |c| c.0.ip());
        if state.trusted_proxies.is_empty() && parts.headers.contains_key("x-forwarded-for") {
            warn_untrusted_forwarding(peer);
        }
        Ok(Self(crate::ratelimit::client_ip(peer, &parts.headers, &state.trusted_proxies)))
    }
}

/// A proxy is forwarding (`X-Forwarded-For` from a loopback or private peer) but
/// `server.trusted_proxies` is empty, so every client shares the proxy's per-IP limits.
/// Logged once per process; the header itself is ignored.
fn warn_untrusted_forwarding(peer: IpAddr) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static WARNED: AtomicBool = AtomicBool::new(false);
    let local = match crate::config::canonical_ip(peer) {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    };
    if local && !WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            "requests arrive through a proxy (X-Forwarded-For) but server.trusted_proxies is empty: the header is \
             ignored and all clients share the proxy's per-IP limits; set server.trusted_proxies to the proxy's address"
        );
    }
}

impl ClientIp {
    /// Rate-limit key for this IP in `namespace`.
    #[must_use]
    pub fn key(&self, namespace: &str) -> crate::ratelimit::RateKey {
        crate::ratelimit::rate_key(namespace, &crate::ratelimit::ip_material(self.0))
    }

    /// The source of an unauthenticated auth request: the IPv4 address or the IPv6 prefix of
    /// `limits.auth_ipv6_prefix` bits.
    #[must_use]
    pub fn source(&self, state: &AppState) -> Vec<u8> {
        crate::ratelimit::source_material(self.0, state.config.limits.auth_ipv6_prefix)
    }
}

/// An authenticated device session (`Authorization: Bearer tds1_…`).
#[derive(Debug, Clone, Copy)]
pub struct AuthSession {
    /// `sessions.id`.
    pub session_id: [u8; 16],
    /// The account.
    pub account_id: [u8; 16],
    /// The device the session belongs to.
    pub device_id: [u8; 16],
    /// When the session expires (after a sliding refresh, the new value).
    pub expires_at: i64,
    /// The device's role. A `viewer` session never reaches a handler
    /// outside the allow-list ([`role::viewer_may`]); the extractor refuses it first.
    pub role: DeviceRole,
}

impl AuthSession {
    /// `403 view_only_device` unless the session's device is `full`. The extractor already
    /// enforces the allow-list for every routed request; this is for code that authenticates a
    /// session itself or wants the rule spelled out (for example a route that takes either a
    /// Bearer or another credential).
    ///
    /// # Errors
    ///
    /// `403 view_only_device`.
    pub fn require_full(&self) -> ApiResult<()> {
        match self.role {
            DeviceRole::Full => Ok(()),
            DeviceRole::Viewer => Err(role::view_only_device()),
        }
    }
}

/// Response header that reports the session's current expiry (unix seconds) on every
/// authenticated `/v1` response, so clients see the sliding refresh.
pub const SESSION_EXPIRES_HEADER: &str = "tdrive-session-expires";

/// Per-request slot the [`AuthSession`] extractor fills with the session's expiry; the `/v1`
/// middleware turns it into [`SESSION_EXPIRES_HEADER`].
#[derive(Debug, Clone, Default)]
pub struct SessionExpirySlot(pub std::sync::Arc<std::sync::atomic::AtomicI64>);

type SessionRow = (Vec<u8>, Vec<u8>, Vec<u8>, i64, i64, String, String, String, i64, Option<i64>);

/// How [`AuthSession::authenticate`] finds the session: by the hash of a presented Bearer token,
/// or by its id (a redeemed WebSocket ticket, which is bound to a session).
#[derive(Debug, Clone, Copy)]
pub enum SessionLookup {
    /// `SHA-256` of the `tds1_` token.
    TokenHash([u8; 32]),
    /// `sessions.id`.
    Id([u8; 16]),
}

impl FromRequestParts<AppState> for AuthSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(ApiError::unauthorized)?;
        let token = header.strip_prefix("Bearer ").ok_or_else(ApiError::unauthorized)?.trim();
        if token.starts_with(TokenKind::Upload.prefix()) {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden")
                .with_detail("upload tokens are not accepted here"));
        }
        let hash = token_hash(TokenKind::Session, token).ok_or_else(ApiError::unauthorized)?;
        Self::authenticate(parts, state, SessionLookup::TokenHash(hash)).await
    }
}

impl AuthSession {
    /// The device-session checks of the extractor for a session found by `lookup`: expiry
    /// (for `web` devices also the idle and absolute limits of the web client's protocol), account status,
    /// rate limit, the viewer allow-list, then the sliding refresh.
    ///
    /// # Errors
    ///
    /// `401`, `403 account_disabled`, `403 view_only_device`, `429`, database errors.
    #[allow(clippy::too_many_lines)] // one check after another
    pub async fn authenticate(
        parts: &mut Parts,
        state: &AppState,
        lookup: SessionLookup,
    ) -> Result<Self, ApiError> {
        let now = state.now();
        // The device's role comes with the session in the same query.
        let (query, key) = match lookup {
            SessionLookup::TokenHash(hash) => (
                "SELECT s.id, s.account_id, s.device_id, s.last_used_day, s.expires_at, a.status, d.role, \
                 d.platform, s.created_at, s.last_used_at \
                 FROM sessions s JOIN accounts a ON a.id = s.account_id JOIN devices d ON d.id = s.device_id \
                 WHERE s.token_hash = ? AND s.kind = 'device'",
                hash.to_vec(),
            ),
            SessionLookup::Id(id) => (
                "SELECT s.id, s.account_id, s.device_id, s.last_used_day, s.expires_at, a.status, d.role, \
                 d.platform, s.created_at, s.last_used_at \
                 FROM sessions s JOIN accounts a ON a.id = s.account_id JOIN devices d ON d.id = s.device_id \
                 WHERE s.id = ? AND s.kind = 'device'",
                id.to_vec(),
            ),
        };
        let row: Option<SessionRow> =
            sqlx::query_as(query).bind(key).fetch_optional(&state.db).await?;
        let Some((
            session_id,
            account_id,
            device_id,
            last_used_day,
            mut expires_at,
            status,
            role,
            platform,
            created_at,
            last_used_at,
        )) = row
        else {
            return Err(ApiError::unauthorized());
        };
        if expires_at <= now {
            return Err(ApiError::unauthorized());
        }
        // Web sessions: 12 h absolute, 30 min idle, whatever `expires_at` says.
        let web = platform == "web";
        if web {
            expires_at = crate::web::sessions::effective_expiry(
                &state.config.web_app,
                now,
                created_at,
                last_used_at,
                expires_at,
            )
            .ok_or_else(ApiError::unauthorized)?;
        }
        let mut session = Self {
            session_id: to16(&session_id)?,
            account_id: to16(&account_id)?,
            device_id: to16(&device_id)?,
            expires_at,
            role: DeviceRole::parse(&role).ok_or_else(ApiError::internal)?,
        };
        if status != "active" {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "account_disabled"));
        }
        state
            .limiters
            .session
            .check(&crate::ratelimit::rate_key("session", &session.session_id), 1.0)
            .map_err(|r| ApiError::rate_limited(r.0))?;
        // The viewer allow-list: one rule for every route, before the
        // handler and before the session is refreshed. Full devices are not affected.
        if session.role == DeviceRole::Viewer {
            let params = RawPathParams::from_request_parts(parts, state).await.ok();
            let device_param = params
                .as_ref()
                .and_then(|p| p.iter().find(|(name, _)| *name == "device_id").map(|(_, v)| v));
            let route = parts.extensions.get::<MatchedPath>().map(MatchedPath::as_str);
            if !role::viewer_may(&parts.method, route, device_param, &session.device_id) {
                return Err(role::view_only_device());
            }
        }
        // Sliding expiry, refreshed at most once per day. A web session
        // does not slide: it records its last request instead (idle limit).
        let today = state.clock.today();
        if web {
            if last_used_at.is_none_or(|t| now - t >= crate::web::sessions::TOUCH_EVERY_SECS) {
                sqlx::query("UPDATE sessions SET last_used_at = ?, last_used_day = ? WHERE id = ?")
                    .bind(now)
                    .bind(today)
                    .bind(&session.session_id[..])
                    .execute(&state.db)
                    .await?;
            }
            if last_used_day < today {
                sqlx::query("UPDATE devices SET last_seen_day = ? WHERE id = ?")
                    .bind(today)
                    .bind(&session.device_id[..])
                    .execute(&state.db)
                    .await?;
            }
        } else if last_used_day < today {
            let lifetime = state.config.limits.session_lifetime_days * 86_400;
            sqlx::query("UPDATE sessions SET last_used_day = ?, expires_at = ? WHERE id = ?")
                .bind(today)
                .bind(now + lifetime)
                .bind(&session.session_id[..])
                .execute(&state.db)
                .await?;
            sqlx::query("UPDATE devices SET last_seen_day = ? WHERE id = ?")
                .bind(today)
                .bind(&session.device_id[..])
                .execute(&state.db)
                .await?;
            session.expires_at = now + lifetime;
        }
        if let Some(slot) = parts.extensions.get::<SessionExpirySlot>() {
            slot.0.store(session.expires_at, std::sync::atomic::Ordering::Relaxed);
        }
        // Where the account's devices are used is where its owner signs in: such sources are
        // exempt from the account-wide limit for unfamiliar sources.
        // Only full devices count: a stolen viewer token (a TV, a browser) used from many
        // addresses must not lift that limit for them.
        if session.role == DeviceRole::Full {
            let ip = ClientIp::from_request_parts(parts, state).await?;
            state
                .limiters
                .familiar
                .note(auth::familiar_key(&session.account_id, &ip.source(state)));
        }
        Ok(session)
    }
}

/// Converts a stored 16-byte id.
///
/// # Errors
///
/// `500` if the database holds a malformed id (cannot happen with the schema's CHECKs).
pub fn to16(bytes: &[u8]) -> ApiResult<[u8; 16]> {
    bytes.try_into().map_err(|_| ApiError::internal())
}

/// Decodes a required base64url field and enforces a maximum decoded size.
///
/// # Errors
///
/// `400 invalid_request` (malformed or empty) or `413 payload_too_large`.
pub fn b64_field(name: &str, value: &str, max: usize) -> ApiResult<Vec<u8>> {
    if value.len() > max.div_ceil(3) * 4 + 4 {
        return Err(ApiError::payload_too_large(format!("{name} is too large")));
    }
    let bytes = unb64(value)
        .ok_or_else(|| ApiError::invalid_request(format!("{name} is not base64url")))?;
    if bytes.is_empty() {
        return Err(ApiError::invalid_request(format!("{name} is empty")));
    }
    if bytes.len() > max {
        return Err(ApiError::payload_too_large(format!("{name} is too large")));
    }
    Ok(bytes)
}

/// Parses a required UUID field.
///
/// # Errors
///
/// `400 invalid_request`.
pub fn uuid_field(name: &str, value: &str) -> ApiResult<[u8; 16]> {
    parse_uuid(value).ok_or_else(|| ApiError::invalid_request(format!("{name} is not a UUID")))
}

/// Normalises an e-mail address: trimmed, NFC, lower-cased, at most 254 bytes, one `@` with a
/// non-empty local part and domain, no whitespace, control or address-syntax characters.
///
/// # Errors
///
/// `400 invalid_request`.
pub fn normalize_email(raw: &str) -> ApiResult<String> {
    let invalid = || ApiError::invalid_request("not a valid e-mail address");
    let nfc: String = raw.trim().nfc().collect();
    let email: String = nfc.to_lowercase().nfc().collect();
    if email.is_empty() || email.len() > 254 {
        return Err(invalid());
    }
    let (local, domain) = email.split_once('@').ok_or_else(invalid)?;
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err(invalid());
    }
    if email.chars().any(|c| c.is_whitespace() || c.is_control() || "<>,;:\"()[]\\".contains(c)) {
        return Err(invalid());
    }
    Ok(email)
}

/// Device descriptor in requests.
#[derive(Debug, Clone, Deserialize)]
pub struct DeviceIn {
    /// Platform, one of [`PLATFORMS`].
    pub platform: String,
    /// Semantic version of the app.
    pub client_version: String,
    /// Encrypted display name (base64url), optional.
    #[serde(default)]
    pub display_name_ct: Option<String>,
    /// The app install's random secret (base64url, exactly 32 bytes), optional. A sign-in with
    /// the same secret replaces the account's earlier device of that install. Never stored as
    /// is: see [`InstallTag::for_account`].
    #[serde(default)]
    pub install_tag: Option<String>,
    /// The role the client asks for (`"full"` or `"viewer"`), optional. Only
    /// `login/finish` accepts `"viewer"`; an unknown value is `400` everywhere.
    #[serde(default)]
    pub role: Option<String>,
}

/// Size of the raw install secret a client sends.
pub const INSTALL_TAG_BYTES: usize = 32;

/// Domain-separation label of the stored install tag.
const INSTALL_TAG_LABEL: &[u8] = b"tdrive.install-tag.v1\0";

/// The raw install secret of a device descriptor (never logged).
#[derive(Clone, PartialEq, Eq)]
pub struct InstallTag([u8; INSTALL_TAG_BYTES]);

impl std::fmt::Debug for InstallTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InstallTag(<redacted>)")
    }
}

impl InstallTag {
    /// Parses the base64url field: exactly [`INSTALL_TAG_BYTES`] bytes.
    ///
    /// # Errors
    ///
    /// `400 invalid_request`.
    pub fn parse(value: &str) -> ApiResult<Self> {
        let invalid = || ApiError::invalid_request("install_tag must be 32 bytes of base64url");
        // 32 bytes are 43 characters of unpadded base64url; anything else is refused unread.
        if value.len() != INSTALL_TAG_BYTES.div_ceil(3) * 4 - 1 {
            return Err(invalid());
        }
        let bytes = unb64(value).ok_or_else(invalid)?;
        <[u8; INSTALL_TAG_BYTES]>::try_from(bytes.as_slice()).map(Self).map_err(|_| invalid())
    }

    /// What the database keeps: `SHA-256(label || account_id || secret)`, so the value means
    /// nothing outside this account and the raw secret is never stored.
    #[must_use]
    pub fn for_account(&self, account: &[u8; 16]) -> [u8; 32] {
        let mut input = Vec::with_capacity(INSTALL_TAG_LABEL.len() + 16 + INSTALL_TAG_BYTES);
        input.extend_from_slice(INSTALL_TAG_LABEL);
        input.extend_from_slice(account);
        input.extend_from_slice(&self.0);
        crate::crypto::sha256(&input)
    }
}

/// A validated device descriptor.
#[derive(Debug, Clone)]
pub struct Device {
    /// Platform.
    pub platform: &'static str,
    /// App version.
    pub client_version: String,
    /// Encrypted display name.
    pub display_name_ct: Option<Vec<u8>>,
    /// The install secret, if the client sent one.
    pub install_tag: Option<InstallTag>,
    /// The role the client asked for; `None` if the descriptor had no `role`.
    pub requested_role: Option<DeviceRole>,
}

impl Device {
    /// The stored install tag of this device in `account`, if the client sent a secret.
    #[must_use]
    pub fn install_tag_for(&self, account: &[u8; 16]) -> Option<[u8; 32]> {
        self.install_tag.as_ref().map(|t| t.for_account(account))
    }

    /// The role of a device created by signup or recovery: always `full`; asking for any other
    /// role there is `400`.
    ///
    /// # Errors
    ///
    /// `400 invalid_request`.
    pub fn full_role_only(&self) -> ApiResult<DeviceRole> {
        match self.requested_role {
            None | Some(DeviceRole::Full) => Ok(DeviceRole::Full),
            Some(DeviceRole::Viewer) => {
                Err(ApiError::invalid_request("only login/finish can create a viewer device"))
            }
        }
    }
}

impl DeviceIn {
    /// Validates the descriptor.
    ///
    /// # Errors
    ///
    /// `400 invalid_request` or `413`.
    pub fn validate(&self, max_bytes: usize) -> ApiResult<Device> {
        let platform = PLATFORMS
            .iter()
            .find(|p| **p == self.platform)
            .ok_or_else(|| ApiError::invalid_request("unknown device platform"))?;
        if parse_version(&self.client_version).is_none() {
            return Err(ApiError::invalid_request("client_version is not a version"));
        }
        let display_name_ct = match &self.display_name_ct {
            Some(v) => Some(b64_field("display_name_ct", v, max_bytes)?),
            None => None,
        };
        let install_tag = self.install_tag.as_deref().map(InstallTag::parse).transpose()?;
        let requested_role = match self.role.as_deref() {
            Some(text) => Some(
                DeviceRole::parse(text)
                    .ok_or_else(|| ApiError::invalid_request("unknown device role"))?,
            ),
            None => None,
        };
        Ok(Device {
            platform,
            client_version: self.client_version.clone(),
            display_name_ct,
            install_tag,
            requested_role,
        })
    }
}

/// Session object in responses.
#[derive(Debug, Serialize)]
pub struct SessionOut {
    /// `tds1_…`, shown once.
    pub token: String,
    /// Unix seconds; slides forward with use.
    pub expires_at: i64,
}

/// A device created by [`create_device_session`].
#[derive(Debug)]
pub struct NewDevice {
    /// The new device id.
    pub device_id: [u8; 16],
    /// The new session id.
    pub session_id: [u8; 16],
    /// The session for the response.
    pub session: SessionOut,
    /// Earlier devices of the same app install that this one replaced (deleted in `tx`; call
    /// [`after_devices_removed`] once it committed).
    pub replaced: Vec<[u8; 16]>,
}

/// Creates a device with `role` and its session inside `tx`. When the descriptor carries an
/// install tag, the account's other devices with the same tag are deleted first (their sessions,
/// push tokens and upload tokens cascade), so one app install is one device.
///
/// `role` is the caller's decision, never `device.requested_role` taken unchecked: signup and
/// recovery pass [`Device::full_role_only`], `login/finish` the requested role (a client may only
/// ask for less), pairing always [`DeviceRole::Viewer`].
///
/// # Errors
///
/// Database errors.
pub async fn create_device_session(
    tx: &mut Transaction<'static, Sqlite>,
    state: &AppState,
    account: &[u8; 16],
    device: &Device,
    role: DeviceRole,
) -> Result<NewDevice, sqlx::Error> {
    let now = state.now();
    let today = state.clock.today();
    let install_tag = device.install_tag_for(account);
    let replaced = match &install_tag {
        Some(tag) => {
            let ids: Vec<Vec<u8>> = sqlx::query_scalar(
                "DELETE FROM devices WHERE account_id = ? AND install_tag = ? RETURNING id",
            )
            .bind(&account[..])
            .bind(&tag[..])
            .fetch_all(&mut **tx)
            .await?;
            ids.iter().filter_map(|d| <[u8; 16]>::try_from(d.as_slice()).ok()).collect()
        }
        None => Vec::new(),
    };
    let device_id = new_id();
    sqlx::query(
        "INSERT INTO devices (id, account_id, platform, client_version, display_name_ct, created_at, last_seen_day, install_tag, role) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&device_id[..])
    .bind(&account[..])
    .bind(device.platform)
    .bind(&device.client_version)
    .bind(device.display_name_ct.as_deref())
    .bind(now)
    .bind(today)
    .bind(install_tag.as_ref().map(|t| &t[..]))
    .bind(role.as_str())
    .execute(&mut **tx)
    .await?;
    let session_id = new_id();
    let token = NewToken::mint(TokenKind::Session);
    let expires_at = now + state.config.limits.session_lifetime_days * 86_400;
    sqlx::query(
        "INSERT INTO sessions (id, account_id, device_id, kind, token_hash, created_at, last_used_day, expires_at) \
         VALUES (?, ?, ?, 'device', ?, ?, ?, ?)",
    )
    .bind(&session_id[..])
    .bind(&account[..])
    .bind(&device_id[..])
    .bind(&token.hash[..])
    .bind(now)
    .bind(today)
    .bind(expires_at)
    .execute(&mut **tx)
    .await?;
    Ok(NewDevice {
        device_id,
        session_id,
        session: SessionOut { token: token.value.clone(), expires_at },
        replaced,
    })
}

/// Devices of `account` that count against `limits.devices_per_account` for a sign-in of
/// `device`: every device except the ones this sign-in replaces (same install tag).
///
/// # Errors
///
/// Database errors.
pub async fn devices_counted_for_limit(
    conn: &mut sqlx::SqliteConnection,
    account: &[u8; 16],
    device: &Device,
) -> Result<i64, sqlx::Error> {
    let tag = device.install_tag_for(account);
    sqlx::query_scalar(
        "SELECT count(*) FROM devices WHERE account_id = ?1 AND (?2 IS NULL OR install_tag IS NOT ?2)",
    )
    .bind(&account[..])
    .bind(tag.as_ref().map(|t| &t[..]))
    .fetch_one(conn)
    .await
}

/// Key bundle in responses (`recovery_auth_hash` is never returned).
#[derive(Debug, Serialize)]
pub struct KeyBundleOut {
    /// Optimistic-concurrency version.
    pub version: i64,
    /// Client format number.
    pub format: i64,
    /// MK under the KEK.
    pub wrapped_master_key: String,
    /// MK under the recovery key.
    pub recovery_wrapped_master_key: String,
    /// X25519 public key.
    pub public_key: String,
    /// Unused since format 1 (the identity key is derived from MK). An absent
    /// value is returned as `AA` (one zero byte), the placeholder clients sent and ignore —
    /// only for compatibility: it is not key material, see `has_wrapped_private_key`.
    pub wrapped_private_key: String,
    /// Whether `wrapped_private_key` is a stored value (`false`: it is the placeholder; never
    /// decode or use it). Additive; clients should read this instead of `wrapped_private_key`.
    pub has_wrapped_private_key: bool,
}

/// What `wrapped_private_key` is returned as when the client stored none.
pub const WRAPPED_PRIVATE_KEY_PLACEHOLDER: &str = "AA";

/// The decoded placeholder (one zero byte) and an empty value mean "no wrapped private key".
#[must_use]
pub fn normalize_wrapped_private_key(decoded: Vec<u8>) -> Vec<u8> {
    if decoded.iter().all(|b| *b == 0) && decoded.len() <= 1 { Vec::new() } else { decoded }
}

type BundleRow = (i64, i64, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// Loads the key bundle of an account.
///
/// # Errors
///
/// Database errors; `500` if the bundle is missing (every account has one).
pub async fn load_key_bundle<'e, E>(executor: E, account: &[u8; 16]) -> ApiResult<KeyBundleOut>
where
    E: sqlx::Executor<'e, Database = Sqlite>,
{
    let row: Option<BundleRow> = sqlx::query_as(
        "SELECT version, format, wrapped_master_key_ct, recovery_wrapped_master_ct, public_key, wrapped_private_key_ct \
         FROM key_bundles WHERE account_id = ?",
    )
    .bind(&account[..])
    .fetch_optional(executor)
    .await?;
    let (version, format, mk, rmk, pk, sk) = row.ok_or_else(ApiError::internal)?;
    Ok(KeyBundleOut {
        version,
        format,
        wrapped_master_key: b64(&mk),
        recovery_wrapped_master_key: b64(&rmk),
        public_key: b64(&pk),
        has_wrapped_private_key: !normalize_wrapped_private_key(sk.clone()).is_empty(),
        wrapped_private_key: if normalize_wrapped_private_key(sk.clone()).is_empty() {
            WRAPPED_PRIVATE_KEY_PLACEHOLDER.to_owned()
        } else {
            b64(&sk)
        },
    })
}

/// Storage connection in responses.
#[derive(Debug, Serialize)]
pub struct StorageConnectionOut {
    /// Optimistic-concurrency version.
    pub version: i64,
    /// Opaque ciphertext, base64url.
    pub blob: String,
}

/// Loads the storage connection of an account, if any.
///
/// # Errors
///
/// Database errors.
pub async fn load_storage_connection<'e, E>(
    executor: E,
    account: &[u8; 16],
) -> ApiResult<Option<StorageConnectionOut>>
where
    E: sqlx::Executor<'e, Database = Sqlite>,
{
    let row: Option<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT version, blob_ct FROM storage_connections WHERE account_id = ?")
            .bind(&account[..])
            .fetch_optional(executor)
            .await?;
    Ok(row.map(|(version, blob)| StorageConnectionOut { version, blob: b64(&blob) }))
}

/// Everything a device needs after signing in (login, recovery).
#[derive(Debug, Serialize)]
pub struct SignedIn {
    /// Account id.
    pub account_id: String,
    /// New device id.
    pub device_id: String,
    /// New session.
    pub session: SessionOut,
    /// Wrapped key material.
    pub key_bundle: KeyBundleOut,
    /// Storage connection, if uploaded yet.
    pub storage_connection: Option<StorageConnectionOut>,
    /// Op-log position.
    pub op_log: crate::oplog::Position,
    /// Earlier devices of the same app install this sign-in replaced (install tag); their
    /// checkpoints are for the new device to retire. Additive; `0` without a tag.
    pub replaced_devices: usize,
}

/// Assembles [`SignedIn`] inside the transaction that created the device, so the key bundle
/// the client gets is the one that matches the OPAQUE record it just authenticated against
/// (no password change can slip in between).
///
/// # Errors
///
/// Database errors.
pub async fn signed_in(
    conn: &mut sqlx::SqliteConnection,
    account: &[u8; 16],
    device_id: &[u8; 16],
    session: SessionOut,
) -> ApiResult<SignedIn> {
    let key_bundle = load_key_bundle(&mut *conn, account).await?;
    let storage_connection = load_storage_connection(&mut *conn, account).await?;
    let op_log = crate::oplog::position(conn, account).await?.ok_or_else(ApiError::internal)?;
    Ok(SignedIn {
        account_id: uuid_string(account),
        device_id: uuid_string(device_id),
        session,
        key_bundle,
        storage_connection,
        op_log,
        replaced_devices: 0,
    })
}

/// After devices were removed (cascading their sessions, push tokens and upload tokens):
/// closes their sockets with `code`, forgets their push state and emits `device_removed`.
/// Call after the transaction that deleted them committed.
pub fn after_devices_removed(
    state: &AppState,
    account: &[u8; 16],
    devices: &[[u8; 16]],
    code: u16,
) {
    if devices.is_empty() {
        return;
    }
    // Removing a pairing link's hello device removes the account's pending links.
    state.pairing.revoke_if_hello_device(account, devices);
    crate::web::forget_device_passkeys(state, devices); // passkeys die with their device
    state.hub.close_devices(account, devices, code);
    for d in devices {
        state.hub.forget_device(d);
        state.hub.publish_event(account, crate::realtime::Event::DeviceRemoved(*d));
    }
}

/// Deletes the devices of `account` inside `tx` (all, or all but `keep`) and returns their ids.
///
/// # Errors
///
/// Database errors.
pub async fn delete_devices(
    tx: &mut Transaction<'static, Sqlite>,
    account: &[u8; 16],
    keep: Option<&[u8; 16]>,
) -> Result<Vec<[u8; 16]>, sqlx::Error> {
    let keep = keep.map(|k| k.to_vec()).unwrap_or_default();
    let ids: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT id FROM devices WHERE account_id = ? AND id <> ?")
            .bind(&account[..])
            .bind(&keep)
            .fetch_all(&mut **tx)
            .await?;
    sqlx::query("DELETE FROM devices WHERE account_id = ? AND id <> ?")
        .bind(&account[..])
        .bind(&keep)
        .execute(&mut **tx)
        .await?;
    Ok(ids.iter().filter_map(|d| <[u8; 16]>::try_from(d.as_slice()).ok()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_normalisation() {
        assert_eq!(normalize_email("  Alice@Example.ORG ").unwrap(), "alice@example.org");
        // NFC: e + combining acute == é
        assert_eq!(normalize_email("Re\u{301}ne@example.org").unwrap(), "r\u{e9}ne@example.org");
        for bad in [
            "",
            "no-at",
            "@example.org",
            "a@",
            "a@b@c",
            "a b@example.org",
            "a@exa\nmple.org",
            "<a@b>",
            "a@.x",
        ] {
            assert!(normalize_email(bad).is_err(), "{bad:?}");
        }
        let long = format!("{}@example.org", "a".repeat(250));
        assert!(normalize_email(&long).is_err());
    }

    #[test]
    fn versions() {
        assert_eq!(parse_version("1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("1.2"), Some((1, 2, 0)));
        assert_eq!(parse_version("2"), Some((2, 0, 0)));
        assert_eq!(parse_version("1.2.3-beta.1+7"), Some((1, 2, 3)));
        assert_eq!(parse_version("1.x"), None);
        assert_eq!(parse_version("1.2.3.4"), None);
    }
}
