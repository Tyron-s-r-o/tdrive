// SPDX-License-Identifier: AGPL-3.0-or-later
//! Passkeys for the web client, checked with the maintained `webauthn-rs`
//! library (attestation and assertion verification are not written here).
//!
//! - `POST /v1/webauthn/register/begin|finish` (only a `web` viewer device's session, i.e. the
//!   browser right after pairing; others `403 view_only_device`): a passkey for the account plus its `wrapped_mk` (MK wrapped under the passkey's PRF
//!   output in the browser, `docs/format/keys.md` §7), opaque to the server. The PRF extension is
//!   evaluated by the browser; the server does not build the browser's options, so it cannot strip
//!   the extension (the app adds it).
//! - `POST /v1/webauthn/login/begin|finish` (no session): a discoverable credential (no account
//!   is typed). The answer is the `login/finish` answer (4.2) plus `credential_id` and
//!   `wrapped_mk`. A passkey belongs to the web device it was registered from
//!   (`web_credentials.device_id`, `ON DELETE CASCADE`, migration 0011): a sign-in gives that
//!   device a new session (its earlier sessions end) and is refused once the device is gone, so
//!   removing the device, "sign out everywhere", a password change with revocation or a recovery
//!   ends the passkey too.
//! - `GET /v1/webauthn/credentials` (viewer and full), `DELETE /v1/webauthn/credentials/{id}`
//!   (full devices only; also signs the passkey's device out).
//!
//! Ceremonies live in memory: registration per session, sign-in per challenge, both expire after
//! the browser's timeout. Relying-party id and origin come from `[web_app]` only.
#![allow(clippy::missing_errors_doc)] // handler errors are the responses listed in the web client's protocol

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use serde::Deserialize;
use serde_json::{Value, json};
use webauthn_rs::prelude::{
    DiscoverableAuthentication, Passkey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Uuid, Webauthn, WebauthnBuilder,
};

use super::{enabled, lock};
use crate::AppState;
use crate::api::{
    ApiJson, AuthSession, ClientIp, DeviceRole, SessionOut, after_devices_removed, b64_field,
    signed_in, to16,
};
use crate::config::WebAppConfig;
use crate::crypto::{NewToken, TokenKind, b64, new_id, unb64};
use crate::error::{ApiError, ApiResult};
use crate::realtime::close;

/// The browser's timeout for a ceremony.
const TIMEOUT_MS: u64 = 120_000;
/// A pending ceremony is kept this long (the timeout plus slack).
const CEREMONY_SECS: i64 = 180;
/// Pending sign-ins at most (unauthenticated: a full store answers `503`).
const MAX_LOGINS: usize = 10_000;
/// Passkeys per account at most.
const MAX_PER_ACCOUNT: i64 = 20;
/// Largest `wrapped_mk` (keys.md §7: 73 bytes today).
const WRAPPED_MK_MAX: usize = 512;

struct PendingRegistration {
    state: PasskeyRegistration,
    account: [u8; 16],
    user_handle: [u8; 16],
    expires_at: i64,
}

struct PendingLogin {
    state: DiscoverableAuthentication,
    expires_at: i64,
}

/// The relying party and the ceremonies in progress.
pub struct Passkeys {
    rp: Webauthn,
    rp_id: String,
    rp_name: String,
    registrations: Mutex<HashMap<[u8; 16], PendingRegistration>>,
    logins: Mutex<HashMap<Vec<u8>, PendingLogin>>,
}

impl std::fmt::Debug for Passkeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Passkeys").field("rp_id", &self.rp_id).finish_non_exhaustive()
    }
}

impl Passkeys {
    /// The relying party for `origin` (`[web_app] rp_id`, default the origin's host).
    ///
    /// # Errors
    ///
    /// The origin is not a URL with a domain, or the rp id is not that domain or a suffix of it.
    pub fn new(config: &WebAppConfig, origin: &str) -> anyhow::Result<Self> {
        let url = Url::parse(origin)?;
        let rp_id = config.effective_rp_id().ok_or_else(|| anyhow::anyhow!("no WebAuthn rp_id"))?;
        let rp = WebauthnBuilder::new(&rp_id, &url)
            .map_err(|e| anyhow::anyhow!("web_app rp_id / origin: {e}"))?
            .rp_name(&config.rp_name)
            .timeout(Duration::from_millis(TIMEOUT_MS))
            .build()
            .map_err(|e| anyhow::anyhow!("WebAuthn relying party: {e}"))?;
        Ok(Self {
            rp,
            rp_id,
            rp_name: config.rp_name.clone(),
            registrations: Mutex::default(),
            logins: Mutex::default(),
        })
    }

    /// The relying-party id.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Drops expired ceremonies.
    pub fn prune(&self, now: i64) {
        lock(&self.registrations).retain(|_, p| p.expires_at > now);
        lock(&self.logins).retain(|_, p| p.expires_at > now);
    }
}

/// The passkey routes (merged under `/v1` with the web client on).
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/webauthn/register/begin", post(register_begin))
        .route("/webauthn/register/finish", post(register_finish))
        .route("/webauthn/login/begin", post(login_begin))
        .route("/webauthn/login/finish", post(login_finish))
        .route("/webauthn/credentials", get(list))
        .route("/webauthn/credentials/{credential_id}", delete(remove))
}

fn failed() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "passkey_failed")
        .with_detail("the passkey could not be verified")
}

fn ceremony_expired() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "ceremony_expired")
        .with_detail("start again with register/begin")
}

/// `publicKey.<path…>` of a library response serialised to JSON.
fn pk<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut cur = v.get("publicKey")?;
    for p in path {
        cur = cur.get(p)?;
    }
    Some(cur)
}

fn text(v: Option<&Value>) -> ApiResult<String> {
    v.and_then(Value::as_str).map(str::to_owned).ok_or_else(ApiError::internal)
}

/// Passkeys are registered only from a `web` viewer device (the browser right after pairing):
/// a TV, a phone or a stolen session of another platform cannot mint a passkey for itself.
/// Otherwise `403 view_only_device`.
async fn require_web_device(state: &AppState, auth: &AuthSession) -> ApiResult<()> {
    let platform: Option<String> = sqlx::query_scalar("SELECT platform FROM devices WHERE id = ?")
        .bind(&auth.device_id[..])
        .fetch_optional(&state.db)
        .await?;
    if platform.as_deref() == Some("web") && auth.role == DeviceRole::Viewer {
        Ok(())
    } else {
        Err(crate::api::role::view_only_device()
            .with_detail("passkeys are registered from the web app's own device only"))
    }
}

/// The account's `WebAuthn` user handle (one for all its passkeys), or a new random one.
async fn user_handle(state: &AppState, account: &[u8; 16]) -> ApiResult<[u8; 16]> {
    let existing: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT user_handle FROM web_credentials WHERE account_id = ? LIMIT 1")
            .bind(&account[..])
            .fetch_optional(&state.db)
            .await?;
    match existing {
        Some(h) => to16(&h),
        None => Ok(new_id()),
    }
}

/// `POST /v1/webauthn/register/begin` (any device session).
pub async fn register_begin(
    State(state): State<AppState>,
    auth: AuthSession,
) -> ApiResult<Response> {
    let web = enabled(&state)?;
    require_web_device(&state, &auth).await?;
    web.rates
        .register_session
        .check(&crate::ratelimit::rate_key("webauthn-register", &auth.session_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    let email: String = sqlx::query_scalar("SELECT email FROM accounts WHERE id = ?")
        .bind(&auth.account_id[..])
        .fetch_one(&state.db)
        .await?;
    let handle = user_handle(&state, &auth.account_id).await?;
    let existing: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT credential_id FROM web_credentials WHERE account_id = ?")
            .bind(&auth.account_id[..])
            .fetch_all(&state.db)
            .await?;
    let exclude = existing.clone();
    let (ccr, reg) = web
        .passkeys
        .rp
        .start_passkey_registration(Uuid::from_bytes(handle), &email, &email, Some(exclude))
        .map_err(|_| ApiError::internal())?;
    let v = serde_json::to_value(&ccr).map_err(|_| ApiError::internal())?;
    let now = state.now();
    lock(&web.passkeys.registrations).insert(
        auth.session_id,
        PendingRegistration {
            state: reg,
            account: auth.account_id,
            user_handle: handle,
            expires_at: now + CEREMONY_SECS,
        },
    );
    Ok(Json(json!({
        "challenge": text(pk(&v, &["challenge"]))?,
        "rp": {"id": web.passkeys.rp_id, "name": web.passkeys.rp_name},
        "user": {"id": b64(&handle), "name": email, "display_name": email},
        "exclude_credentials": existing.iter().map(|c| b64(c)).collect::<Vec<_>>(),
        "timeout": TIMEOUT_MS,
    }))
    .into_response())
}

/// The browser's credential as the web app sends it.
#[derive(Debug, Deserialize)]
pub struct CredentialIn {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    response: ResponseIn,
    #[serde(default)]
    wrapped_mk: Option<String>,
}

/// `response` of [`CredentialIn`]: attestation (registration) or assertion (sign-in) fields.
#[derive(Debug, Deserialize)]
pub struct ResponseIn {
    client_data_json: String,
    #[serde(default)]
    attestation_object: Option<String>,
    #[serde(default)]
    authenticator_data: Option<String>,
    #[serde(default)]
    signature: Option<String>,
    #[serde(default)]
    user_handle: Option<String>,
}

fn b64_value(name: &str, value: &str) -> ApiResult<Vec<u8>> {
    if value.len() > 64 * 1024 {
        return Err(ApiError::payload_too_large(format!("{name} is too large")));
    }
    unb64(value).ok_or_else(|| ApiError::invalid_request(format!("{name} is not base64url")))
}

/// `POST /v1/webauthn/register/finish`: verifies the attestation (challenge, origin, rp id,
/// user verification, algorithm) and stores the passkey with its `wrapped_mk`.
pub async fn register_finish(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<CredentialIn>,
) -> ApiResult<Response> {
    let web = enabled(&state)?;
    require_web_device(&state, &auth).await?;
    let raw_id = b64_value("id", &body.id)?;
    let wrapped =
        b64_field("wrapped_mk", body.wrapped_mk.as_deref().unwrap_or(""), WRAPPED_MK_MAX)?;
    let client_data = b64_value("client_data_json", &body.response.client_data_json)?;
    let attestation = b64_value(
        "attestation_object",
        body.response
            .attestation_object
            .as_deref()
            .ok_or_else(|| ApiError::invalid_request("attestation_object is required"))?,
    )?;
    let pending = lock(&web.passkeys.registrations).remove(&auth.session_id);
    let Some(pending) = pending.filter(|p| p.expires_at > state.now()) else {
        return Err(ceremony_expired());
    };
    if pending.account != auth.account_id {
        return Err(ceremony_expired());
    }
    // Transports are hints only and not stored: left out, so an unknown value cannot fail it.
    let reg: RegisterPublicKeyCredential = serde_json::from_value(json!({
        "id": body.id, "rawId": b64(&raw_id), "type": body.kind,
        "response": {"attestationObject": b64(&attestation), "clientDataJSON": b64(&client_data)},
        "extensions": {},
    }))
    .map_err(|_| ApiError::invalid_request("malformed credential"))?;
    let passkey = web.passkeys.rp.finish_passkey_registration(&reg, &pending.state).map_err(|e| {
        tracing::info!(acct = %state.acct_tag(&auth.account_id), error = %e, "passkey registration refused");
        ApiError::new(StatusCode::BAD_REQUEST, "passkey_failed")
            .with_detail("the browser's answer did not verify")
    })?;
    let cred_id: &[u8] = passkey.cred_id().as_slice();
    if cred_id != raw_id.as_slice() || cred_id.is_empty() || cred_id.len() > 1023 {
        return Err(ApiError::invalid_request("credential id mismatch"));
    }
    let record = serde_json::to_string(&passkey).map_err(|_| ApiError::internal())?;
    // The passkey belongs to the calling web device: removing that device removes the passkey.
    let device = auth.device_id.to_vec();
    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM web_credentials WHERE account_id = ?")
            .bind(&auth.account_id[..])
            .fetch_one(&mut *tx)
            .await?;
    if count >= MAX_PER_ACCOUNT {
        return Err(ApiError::new(StatusCode::CONFLICT, "too_many_passkeys"));
    }
    let inserted = sqlx::query(
        "INSERT INTO web_credentials (credential_id, account_id, user_handle, passkey, wrapped_mk, device_id, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (credential_id) DO NOTHING",
    )
    .bind(cred_id)
    .bind(&auth.account_id[..])
    .bind(&pending.user_handle[..])
    .bind(&record)
    .bind(&wrapped)
    .bind(device)
    .bind(now)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if inserted == 0 {
        return Err(ApiError::new(StatusCode::CONFLICT, "passkey_exists"));
    }
    tx.commit().await?;
    tracing::info!(acct = %state.acct_tag(&auth.account_id), "passkey registered");
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /v1/webauthn/login/begin` (no session): a challenge for a discoverable credential.
pub async fn login_begin(State(state): State<AppState>, ip: ClientIp) -> ApiResult<Response> {
    let web = enabled(&state)?;
    web.rates
        .login_begin_ip
        .check(&ip.key("webauthn-login-begin"), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    let (rcr, auth_state) =
        web.passkeys.rp.start_discoverable_authentication().map_err(|_| ApiError::internal())?;
    let v = serde_json::to_value(&rcr).map_err(|_| ApiError::internal())?;
    let challenge = text(pk(&v, &["challenge"]))?;
    let key = unb64(&challenge).ok_or_else(ApiError::internal)?;
    let now = state.now();
    {
        let mut logins = lock(&web.passkeys.logins);
        if logins.len() >= MAX_LOGINS {
            logins.retain(|_, p| p.expires_at > now);
            if logins.len() >= MAX_LOGINS {
                return Err(ApiError::unavailable(10));
            }
        }
        logins.insert(key, PendingLogin { state: auth_state, expires_at: now + CEREMONY_SECS });
    }
    Ok(Json(json!({
        "challenge": challenge,
        "rp_id": web.passkeys.rp_id,
        "timeout": TIMEOUT_MS,
        "user_verification": "required",
        "allow_credentials": [],
    }))
    .into_response())
}

type CredentialRow = (Vec<u8>, Vec<u8>, String, Vec<u8>, Option<Vec<u8>>);

/// `POST /v1/webauthn/login/finish` (no session): verifies the assertion, then signs in the
/// passkey's web device (the one it was registered from; refused once that device is gone).
#[allow(clippy::too_many_lines)] // one step after another
pub async fn login_finish(
    State(state): State<AppState>,
    ip: ClientIp,
    ApiJson(body): ApiJson<CredentialIn>,
) -> ApiResult<Response> {
    let web = enabled(&state)?;
    web.rates
        .login_finish_ip
        .check(&ip.key("webauthn-login-finish"), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    let raw_id = b64_value("id", &body.id)?;
    let client_data = b64_value("client_data_json", &body.response.client_data_json)?;
    let need = |v: &Option<String>, name: &str| -> ApiResult<Vec<u8>> {
        b64_value(
            name,
            v.as_deref().ok_or_else(|| ApiError::invalid_request(format!("{name} is required")))?,
        )
    };
    let authenticator_data = need(&body.response.authenticator_data, "authenticator_data")?;
    let signature = need(&body.response.signature, "signature")?;
    let user_handle = match &body.response.user_handle {
        Some(h) => Some(b64_value("user_handle", h)?),
        None => None,
    };
    // The ceremony is found by its challenge (the client sends no ceremony id).
    let challenge = serde_json::from_slice::<Value>(&client_data)
        .ok()
        .and_then(|v| v.get("challenge").and_then(Value::as_str).and_then(unb64))
        .ok_or_else(|| ApiError::invalid_request("client_data_json has no challenge"))?;
    let pending = lock(&web.passkeys.logins).remove(&challenge);
    let Some(pending) = pending.filter(|p| p.expires_at > state.now()) else {
        return Err(failed());
    };
    let cred: PublicKeyCredential = serde_json::from_value(json!({
        "id": body.id, "rawId": b64(&raw_id), "type": body.kind,
        "response": {
            "authenticatorData": b64(&authenticator_data), "clientDataJSON": b64(&client_data),
            "signature": b64(&signature), "userHandle": user_handle.as_ref().map(|h| b64(h)),
        },
        "extensions": {},
    }))
    .map_err(|_| ApiError::invalid_request("malformed credential"))?;
    let (handle, cred_id) =
        web.passkeys.rp.identify_discoverable_authentication(&cred).map_err(|_| failed())?;
    let row: Option<CredentialRow> = sqlx::query_as(
        "SELECT account_id, user_handle, passkey, wrapped_mk, device_id FROM web_credentials WHERE credential_id = ?",
    )
    .bind(cred_id)
    .fetch_optional(&state.db)
    .await?;
    let Some((account, stored_handle, record, wrapped, device)) = row else {
        return Err(failed());
    };
    if stored_handle.as_slice() != handle.as_bytes() {
        return Err(failed());
    }
    let account = to16(&account)?;
    let mut passkey: Passkey = serde_json::from_str(&record).map_err(|_| ApiError::internal())?;
    let result = web
        .passkeys
        .rp
        .finish_discoverable_authentication_v2(&cred, pending.state, &passkey)
        .map_err(|e| {
            tracing::info!(acct = %state.acct_tag(&account), error = %e, "passkey sign-in refused");
            failed()
        })?;
    let updated = passkey.update_credential(&result) == Some(true);
    let cred_id = cred_id.to_vec();
    let now = state.now();

    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let status: Option<String> = sqlx::query_scalar("SELECT status FROM accounts WHERE id = ?")
        .bind(&account[..])
        .fetch_optional(&mut *tx)
        .await?;
    match status.as_deref() {
        Some("active") => {}
        Some(_) => return Err(ApiError::new(StatusCode::FORBIDDEN, "account_disabled")),
        None => return Err(failed()),
    }
    // The passkey belongs to its web device: it signs in only while that device exists
    // (removing the device removes the passkey; defence in depth if a row ever survived).
    let Some(device) = device else { return Err(failed()) };
    let alive: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM devices WHERE id = ? AND account_id = ? AND platform = 'web' AND role = 'viewer'",
    )
    .bind(&device)
    .bind(&account[..])
    .fetch_optional(&mut *tx)
    .await?;
    if alive.is_none() {
        tracing::info!(acct = %state.acct_tag(&account), "passkey of a removed device refused");
        return Err(failed());
    }
    let device_id = to16(&device)?;
    let lifetime = state.config.web_app.session_absolute_secs;
    let old: Vec<Vec<u8>> =
        sqlx::query_scalar("DELETE FROM sessions WHERE device_id = ? RETURNING id")
            .bind(&device_id[..])
            .fetch_all(&mut *tx)
            .await?;
    let session = insert_session(&mut tx, &state, &account, &device_id, now + lifetime).await?;
    let old_sessions: Vec<[u8; 16]> =
        old.iter().filter_map(|s| <[u8; 16]>::try_from(s.as_slice()).ok()).collect();
    if updated {
        let record = serde_json::to_string(&passkey).map_err(|_| ApiError::internal())?;
        sqlx::query("UPDATE web_credentials SET passkey = ? WHERE credential_id = ?")
            .bind(&record)
            .bind(&cred_id)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("UPDATE web_credentials SET last_used_at = ? WHERE credential_id = ?")
        .bind(now)
        .bind(&cred_id)
        .execute(&mut *tx)
        .await?;
    let out = signed_in(&mut tx, &account, &device_id, session).await?;
    tx.commit().await?;
    if !old_sessions.is_empty() {
        state.hub.close_sessions(&account, &old_sessions, close::SESSION_REVOKED);
    }
    tracing::info!(acct = %state.acct_tag(&account), "passkey sign-in");
    let mut v = serde_json::to_value(&out).map_err(|_| ApiError::internal())?;
    v["credential_id"] = json!(b64(&cred_id));
    v["wrapped_mk"] = json!(b64(&wrapped));
    Ok(Json(v).into_response())
}

/// A new session on an existing device (the passkey's web device).
async fn insert_session(
    tx: &mut sqlx::Transaction<'static, sqlx::Sqlite>,
    state: &AppState,
    account: &[u8; 16],
    device: &[u8; 16],
    expires_at: i64,
) -> Result<SessionOut, sqlx::Error> {
    let token = NewToken::mint(TokenKind::Session);
    sqlx::query(
        "INSERT INTO sessions (id, account_id, device_id, kind, token_hash, created_at, last_used_day, expires_at) \
         VALUES (?, ?, ?, 'device', ?, ?, ?, ?)",
    )
    .bind(&new_id()[..])
    .bind(&account[..])
    .bind(&device[..])
    .bind(&token.hash[..])
    .bind(state.now())
    .bind(state.clock.today())
    .bind(expires_at)
    .execute(&mut **tx)
    .await?;
    Ok(SessionOut { token: token.value.clone(), expires_at })
}

type ListRow = (Vec<u8>, i64, Option<i64>, Option<Vec<u8>>);

/// `GET /v1/webauthn/credentials` (viewer and full): the account's passkeys, never their keys.
pub async fn list(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    enabled(&state)?;
    let rows: Vec<ListRow> = sqlx::query_as(
        "SELECT credential_id, created_at, last_used_at, device_id FROM web_credentials \
         WHERE account_id = ? ORDER BY created_at, credential_id",
    )
    .bind(&auth.account_id[..])
    .fetch_all(&state.db)
    .await?;
    let items: Vec<Value> = rows
        .iter()
        .map(|(id, created, used, device)| {
            json!({
                "credential_id": b64(id),
                "created_at": created,
                "last_used_at": used,
                "device_id": device.as_deref().map(crate::crypto::uuid_string),
                "current": device.as_deref() == Some(&auth.device_id[..]),
            })
        })
        .collect();
    Ok(Json(json!({"credentials": items})).into_response())
}

/// `DELETE /v1/webauthn/credentials/{credential_id}` (full devices): removes the passkey and
/// signs its web device out. The passkey stays in the user's password manager until removed there.
pub async fn remove(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(credential_id): Path<String>,
) -> ApiResult<Response> {
    enabled(&state)?;
    auth.require_full()?;
    let id = unb64(&credential_id).filter(|b| !b.is_empty()).ok_or_else(ApiError::not_found)?;
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let device: Option<Option<Vec<u8>>> = sqlx::query_scalar(
        "DELETE FROM web_credentials WHERE credential_id = ? AND account_id = ? RETURNING device_id",
    )
    .bind(&id)
    .bind(&auth.account_id[..])
    .fetch_optional(&mut *tx)
    .await?;
    let Some(device) = device else { return Err(ApiError::not_found()) };
    let mut removed = Vec::new();
    if let Some(d) = device {
        let n =
            sqlx::query("DELETE FROM devices WHERE id = ? AND account_id = ? AND platform = 'web'")
                .bind(&d)
                .bind(&auth.account_id[..])
                .execute(&mut *tx)
                .await?
                .rows_affected();
        if n == 1 {
            removed.push(to16(&d)?);
        }
    }
    tx.commit().await?;
    after_devices_removed(&state, &auth.account_id, &removed, close::SESSION_REVOKED);
    tracing::info!(acct = %state.acct_tag(&auth.account_id), "passkey removed");
    Ok(StatusCode::NO_CONTENT.into_response())
}
