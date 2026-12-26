// SPDX-License-Identifier: AGPL-3.0-or-later
//! Gateway management on the main API: credentials, verification,
//! upload tokens, the upload list. The upload endpoints themselves are on the gateway's own
//! listener ([`crate::gateway::listener`]); the main API answers `/v1/uploads*` with `421`.

use axum::Json;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::auth::{check_reauth_binding, consume_ticket};
use super::{ApiJson, AuthSession};
use crate::AppState;
use crate::crypto::{NewToken, TokenKind, b64, hex, parse_uuid, uuid_string};
use crate::error::{ApiError, ApiResult};
use crate::gateway::{Gateway, Mode, keys, sftp};

fn gateway(state: &AppState) -> ApiResult<std::sync::Arc<Gateway>> {
    state.gateway.clone().ok_or_else(|| {
        ApiError::new(StatusCode::NOT_IMPLEMENTED, "gateway_disabled")
            .with_detail("this server has no upload gateway")
    })
}

/// The base URL of the upload listener, if known.
#[must_use]
pub fn upload_url(state: &AppState) -> Option<String> {
    state
        .gateway
        .as_ref()
        .and_then(|g| g.config.public_url.as_ref())
        .map(|u| format!("{}/v1/uploads", u.trim_end_matches('/')))
}

type CredRow = (String, i64, String, String, String, String, i64, Option<i64>);

/// `GET /v1/gateway`.
pub async fn get(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    gateway(&state)?;
    let row: Option<CredRow> = sqlx::query_as(
        "SELECT host, port, username, inbox_path, host_key_fingerprint, ssh_public_key, created_at, verified_at \
         FROM gateway_credentials WHERE account_id = ?",
    )
    .bind(&auth.account_id[..])
    .fetch_optional(&state.db)
    .await?;
    let (host, port, username, inbox_path, fingerprint, public_key, created_at, verified_at) =
        row.ok_or_else(ApiError::not_found)?;
    Ok(Json(json!({
        "enabled": true, "host": host, "port": port, "username": username, "inbox_path": inbox_path,
        "host_key_fingerprint": fingerprint, "ssh_public_key": public_key, "created_at": created_at,
        "verified_at": verified_at, "upload_url": upload_url(&state),
    }))
    .into_response())
}

/// `POST /v1/gateway/enable` body.
#[derive(Debug, Deserialize)]
pub struct EnableBody {
    reauth_ticket: String,
    host: String,
    #[serde(default = "default_port")]
    port: i64,
    username: String,
    inbox_path: String,
    host_key_fingerprint: String,
}

const fn default_port() -> i64 {
    23
}

fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
}

fn valid_user(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 64
        && u.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn valid_fingerprint(f: &str) -> bool {
    f.strip_prefix("SHA256:").is_some_and(|b| {
        (40..=48).contains(&b.len())
            && b.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

/// `POST /v1/gateway/enable` (re-auth required): stores where the box is and generates a new
/// Ed25519 key (replacing any previous one). The client installs the returned public key in the
/// box's `authorized_keys`, then calls `verify`.
pub async fn enable(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<EnableBody>,
) -> ApiResult<Response> {
    let gw = gateway(&state)?;
    if !valid_host(&body.host)
        || !(1..=65_535).contains(&body.port)
        || !valid_user(&body.username)
        || !sftp::valid_inbox(&body.inbox_path)
        || !valid_fingerprint(&body.host_key_fingerprint)
    {
        return Err(ApiError::invalid_request(
            "host, port, username, inbox_path or host_key_fingerprint is invalid",
        ));
    }
    // A hosted gateway delivers only to its storage provider (`gateway.storage_host_suffixes`),
    // checked again at every connect. The answer names neither the host nor the list.
    if !crate::gateway::host_allowed(&body.host, &gw.config.storage_host_suffixes) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "storage_host_not_allowed")
            .with_detail("this server delivers only to the storage hosts its operator allows"));
    }
    // The server connects only to public addresses on the storage ports (unless configured
    // otherwise), checked again at every connect. One answer for "does not
    // resolve" and "not allowed", so this is no probe of the gateway's DNS.
    let policy = sftp::DestinationPolicy::from_config(&gw.config);
    let port = u16::try_from(body.port).unwrap_or(0);
    if tokio::time::timeout(std::time::Duration::from_secs(10), policy.resolve(&body.host, port))
        .await
        .map_or(true, |r| r.is_err())
    {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "storage_host_not_allowed").with_detail(
            "the host must resolve to public addresses only, and the port must be one of the server's storage ports",
        ));
    }
    let date = state.now().div_euclid(86_400);
    let comment = format!("tdrive-gateway {} day-{date}", gateway_host(&state));
    let (seed, public_key, fingerprint) =
        keys::generate(&comment).map_err(|_| ApiError::internal())?;
    let sealed = gw.kek.seal(&auth.account_id, &seed).map_err(|_| ApiError::internal())?;
    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let ticket = consume_ticket(&mut tx, &state, "reauth", &body.reauth_ticket).await?;
    check_reauth_binding(&ticket, &auth)?;
    sqlx::query(
        "INSERT INTO gateway_credentials (account_id, host, port, username, inbox_path, host_key_fingerprint, ssh_public_key, \
         ssh_private_key_ct, created_at, verified_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL) \
         ON CONFLICT (account_id) DO UPDATE SET host = excluded.host, port = excluded.port, username = excluded.username, \
         inbox_path = excluded.inbox_path, host_key_fingerprint = excluded.host_key_fingerprint, \
         ssh_public_key = excluded.ssh_public_key, ssh_private_key_ct = excluded.ssh_private_key_ct, \
         created_at = excluded.created_at, verified_at = NULL",
    )
    .bind(&auth.account_id[..])
    .bind(&body.host)
    .bind(body.port)
    .bind(&body.username)
    .bind(&body.inbox_path)
    .bind(&body.host_key_fingerprint)
    .bind(&public_key)
    .bind(&sealed)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    gw.conns.drop_account(&auth.account_id).await;
    gw.breakers.forget(&auth.account_id);
    tracing::info!(acct = %state.acct_tag(&auth.account_id), "gateway key generated");
    Ok(Json(json!({"ssh_public_key": public_key, "ssh_key_fingerprint": fingerprint}))
        .into_response())
}

fn gateway_host(state: &AppState) -> String {
    state
        .gateway
        .as_ref()
        .and_then(|g| g.config.public_url.clone())
        .or_else(|| state.config.server.public_url.clone())
        .and_then(|u| u.split("://").nth(1).map(|h| h.trim_end_matches('/').to_owned()))
        .filter(|h| h.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b)))
        .unwrap_or_else(|| "server".to_owned())
}

/// What `verify` may say about a failure. Before the box proved the
/// pinned host key, every failure is `unreachable` and answered only after the full connect
/// timeout, so closed ports, other services, silent hosts and foreign SSH servers look alike.
/// After it (the caller pinned the key, so it is their box), the class is useful and safe.
fn verify_detail(e: &sftp::Error) -> &'static str {
    match e {
        sftp::Error::Transient(_)
        | sftp::Error::Busy
        | sftp::Error::HostKey
        | sftp::Error::Forbidden => "unreachable",
        other => other.code(),
    }
}

/// `POST /v1/gateway/verify`: writes, hashes and deletes a probe file in the inbox; marks the
/// gateway verified on success. Rate-limited per account and counted against the account's and
/// the global connection budget like a delivery.
pub async fn verify(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    let gw = gateway(&state)?;
    let started = tokio::time::Instant::now();
    let exists: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM gateway_credentials WHERE account_id = ?")
            .bind(&auth.account_id[..])
            .fetch_optional(&state.db)
            .await?;
    if exists.is_none() {
        return Err(ApiError::not_found());
    }
    gw.verifies
        .check(&crate::ratelimit::rate_key("gateway-verify", &auth.account_id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    let Some(permits) = crate::gateway::transfer::verify_permits(
        &gw,
        &auth.account_id,
        std::time::Duration::from_secs(5),
    )
    .await
    else {
        return Err(ApiError::rate_limited(30));
    };
    gw.conns.drop_account(&auth.account_id).await;
    let probe: [u8; 4096] = crate::crypto::random_bytes();
    let name = format!(".tdrive-gateway-probe-{}", hex(&crate::crypto::random_bytes::<8>()));
    crate::gateway::create_private_dir(&gw.config.temp_dir).map_err(|_| ApiError::internal())?;
    let local = gw.config.temp_dir.join(&name);
    tokio::fs::write(&local, probe).await.map_err(|_| ApiError::internal())?;
    let result = async {
        let conn = crate::gateway::transfer::connection(&state, &gw, &auth.account_id).await?;
        let outcome = async {
            conn.put_file(&name, &local).await?;
            let remote = conn.sha256(&name).await;
            conn.remove(&name).await?;
            remote
        }
        .await;
        conn.close().await;
        outcome
    }
    .await;
    let _ = tokio::fs::remove_file(&local).await;
    drop(permits);
    let (ok, sha_ok, detail) = match result {
        Ok(hash) => {
            let ok = hash == <[u8; 32]>::from(sha2::Sha256::digest(probe));
            (ok, ok, if ok { "ok" } else { "integrity_mismatch" })
        }
        Err(e) => (false, false, verify_detail(&e)),
    };
    if detail == "unreachable" {
        tokio::time::sleep_until(
            started + std::time::Duration::from_secs(gw.config.sftp_connect_timeout_secs),
        )
        .await;
    }
    if ok {
        gw.breakers.forget(&auth.account_id);
        sqlx::query("UPDATE gateway_credentials SET verified_at = ? WHERE account_id = ?")
            .bind(state.now())
            .bind(&auth.account_id[..])
            .execute(&state.db)
            .await?;
    }
    tracing::info!(acct = %state.acct_tag(&auth.account_id), result = detail, "gateway verification");
    Ok(Json(json!({"ok": ok, "sha256_ok": sha_ok, "detail": detail})).into_response())
}

use sha2::Digest as _;

/// `DELETE /v1/gateway`: destroys the private key and cancels every unfinished upload. The
/// client must also remove the key line from `authorized_keys` (only that is final: old
/// database backups still hold the encrypted key).
pub async fn disable(State(state): State<AppState>, auth: AuthSession) -> ApiResult<StatusCode> {
    let gw = gateway(&state)?;
    let unfinished: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT id FROM gateway_uploads WHERE account_id = ? AND state IN ('receiving', 'received', 'transferring', 'failed')",
    )
    .bind(&auth.account_id[..])
    .fetch_all(&state.db)
    .await?;
    sqlx::query("DELETE FROM gateway_credentials WHERE account_id = ?")
        .bind(&auth.account_id[..])
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM upload_tokens WHERE account_id = ?")
        .bind(&auth.account_id[..])
        .execute(&state.db)
        .await?;
    for id in unfinished {
        if let Ok(id) = <[u8; 16]>::try_from(id.as_slice()) {
            forget_upload(&state, &gw, &id, &auth.account_id, false).await?;
        }
    }
    gw.conns.drop_account(&auth.account_id).await;
    tracing::info!(acct = %state.acct_tag(&auth.account_id), "gateway disabled");
    Ok(StatusCode::NO_CONTENT)
}

/// Cancels (in memory and on disk) and optionally deletes one upload of `account`.
async fn forget_upload(
    state: &AppState,
    gw: &Gateway,
    id: &[u8; 16],
    account: &[u8; 16],
    delete_row: bool,
) -> ApiResult<()> {
    if let Some(entry) = gw.entry(id) {
        entry.bump();
        let mut inner = entry.inner.lock().await;
        inner.dead = Some("cancelled");
        inner.sink = None;
        gw.ledger.release(account, inner.charged);
        inner.charged = 0;
        drop(inner);
        gw.remove(id);
        let _ = tokio::fs::remove_dir_all(gw.upload_dir(id)).await;
        sqlx::query("UPDATE gateway_uploads SET state = 'cancelled', last_error = 'cancelled', updated_at = ? WHERE id = ?")
            .bind(state.now())
            .bind(&id[..])
            .execute(&state.db)
            .await?;
    } else {
        crate::gateway::listener::cancel_stored(state, gw, id, account).await;
    }
    if delete_row {
        sqlx::query("DELETE FROM gateway_uploads WHERE id = ? AND account_id = ?")
            .bind(&id[..])
            .bind(&account[..])
            .execute(&state.db)
            .await?;
    }
    Ok(())
}

/// `POST /v1/gateway/upload-tokens` body (every field optional).
#[derive(Debug, Default, Deserialize)]
pub struct TokenBody {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    max_bytes: Option<u64>,
    #[serde(default)]
    single_use: bool,
    #[serde(default)]
    lifetime_days: Option<i64>,
}

/// `POST /v1/gateway/upload-tokens`: mints an upload token for this device. Callable from the
/// photo-upload extension with the shared device session, so a failed job can be retried once
/// with a fresh token (`retry(destination:)`). Defaults: mode
/// `seal_on_receipt`, size limit `gateway.max_upload_bytes`, lifetime
/// `gateway.upload_token_lifetime_days` (30), reusable until it expires.
pub async fn upload_token(
    State(state): State<AppState>,
    auth: AuthSession,
    body: Option<Json<Value>>,
) -> ApiResult<Response> {
    let gw = gateway(&state)?;
    let body: TokenBody = match body {
        Some(Json(v)) => serde_json::from_value(v)
            .map_err(|_| ApiError::invalid_request("malformed token request"))?,
        None => TokenBody::default(),
    };
    let mode = match body.mode.as_deref() {
        None => Mode::Sealed,
        Some(m) => Mode::parse(m).ok_or_else(|| {
            ApiError::invalid_request("mode must be seal_on_receipt or ciphertext")
        })?,
    };
    let max_bytes = body.max_bytes.unwrap_or(gw.config.max_upload_bytes);
    if max_bytes == 0 || max_bytes > gw.config.max_upload_bytes {
        return Err(ApiError::invalid_request("max_bytes out of range"));
    }
    let lifetime = body.lifetime_days.unwrap_or(gw.config.upload_token_lifetime_days);
    if !(1..=gw.config.upload_token_lifetime_days).contains(&lifetime) {
        return Err(ApiError::invalid_request("lifetime_days out of range"));
    }
    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let enabled: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM gateway_credentials WHERE account_id = ?")
            .bind(&auth.account_id[..])
            .fetch_optional(&mut *tx)
            .await?;
    if enabled.is_none() {
        return Err(ApiError::new(StatusCode::CONFLICT, "gateway_not_enabled"));
    }
    sqlx::query("DELETE FROM upload_tokens WHERE account_id = ? AND expires_at <= ?")
        .bind(&auth.account_id[..])
        .bind(now)
        .execute(&mut *tx)
        .await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM upload_tokens WHERE account_id = ?")
        .bind(&auth.account_id[..])
        .fetch_one(&mut *tx)
        .await?;
    if count >= gw.config.upload_tokens_per_account {
        return Err(ApiError::rate_limited(3600).with_detail("too many live upload tokens"));
    }
    let token = NewToken::mint(TokenKind::Upload);
    let expires_at = now + lifetime * 86_400;
    sqlx::query(
        "INSERT INTO upload_tokens (token_hash, account_id, device_id, mode, max_bytes, single_use, uses, created_at, expires_at) \
         VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)",
    )
    .bind(&token.hash[..])
    .bind(&auth.account_id[..])
    .bind(&auth.device_id[..])
    .bind(mode.as_str())
    .bind(i64::try_from(max_bytes).unwrap_or(i64::MAX))
    .bind(i64::from(body.single_use))
    .bind(now)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(json!({
        "token": token.value, "expires_at": expires_at, "mode": mode.as_str(), "max_bytes": max_bytes,
        "single_use": body.single_use, "upload_url": upload_url(&state),
    }))
    .into_response())
}

type ListRow = (
    Vec<u8>,
    String,
    String,
    String,
    Option<Vec<u8>>,
    i64,
    i64,
    Option<Vec<u8>>,
    Option<String>,
    i64,
    i64,
    i64,
    i64,
);

/// `GET /v1/gateway/uploads?state=`: the account's uploads with every blob and its SHA-256.
pub async fn list(
    State(state): State<AppState>,
    auth: AuthSession,
    RawQuery(query): RawQuery,
) -> ApiResult<Response> {
    gateway(&state)?;
    let wanted = query
        .as_deref()
        .unwrap_or_default()
        .split('&')
        .find_map(|p| p.strip_prefix("state="))
        .map(str::to_owned);
    if let Some(w) = &wanted
        && !["receiving", "received", "transferring", "stored", "failed", "cancelled"]
            .contains(&w.as_str())
    {
        return Err(ApiError::invalid_request("unknown state"));
    }
    let rows: Vec<ListRow> = sqlx::query_as(
        "SELECT id, mode, state, target_name, client_meta_ct, durable_offset, stored_bytes, sha256, last_error, attempts, \
         created_at, updated_at, expires_at FROM gateway_uploads WHERE account_id = ? AND (?2 IS NULL OR state = ?2) \
         ORDER BY created_at LIMIT 10000",
    )
    .bind(&auth.account_id[..])
    .bind(wanted.as_deref())
    .fetch_all(&state.db)
    .await?;
    let mut uploads = Vec::with_capacity(rows.len());
    for (
        id,
        mode,
        upload_state,
        target,
        meta,
        received,
        stored,
        sha,
        last_error,
        attempts,
        created,
        updated,
        expires,
    ) in rows
    {
        let blobs: Vec<(String, i64, Vec<u8>, Option<i64>)> =
            sqlx::query_as("SELECT name, size, sha256, stored_at FROM gateway_upload_blobs WHERE upload_id = ? ORDER BY ord")
                .bind(&id)
                .fetch_all(&state.db)
                .await?;
        uploads.push(json!({
            "upload_id": uuid_string(&id), "mode": mode, "state": upload_state, "target_name": target,
            "client_meta_ct": meta.as_deref().map(b64), "length": received, "stored_bytes": stored,
            "sha256": sha.as_deref().map(hex), "last_error": last_error, "attempts": attempts,
            "created_at": created, "updated_at": updated, "expires_at": expires,
            "blobs": blobs.iter().map(|(name, size, sha, at)| json!({
                "name": format!("{target}{name}"), "size": size, "sha256": hex(sha), "stored": at.is_some(),
            })).collect::<Vec<_>>(),
        }));
    }
    Ok(Json(json!({"uploads": uploads})).into_response())
}

/// `DELETE /v1/gateway/uploads/{upload_id}`: the client adopted the blobs (or gives up on the
/// upload); the server forgets it and cancels it if it is still running.
pub async fn forget(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(upload_id): Path<String>,
) -> ApiResult<StatusCode> {
    let gw = gateway(&state)?;
    let id = parse_uuid(&upload_id).ok_or_else(ApiError::not_found)?;
    let owner: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT account_id FROM gateway_uploads WHERE id = ?")
            .bind(&id[..])
            .fetch_optional(&state.db)
            .await?;
    if owner.as_deref() != Some(&auth.account_id[..]) {
        return Err(ApiError::not_found());
    }
    forget_upload(&state, &gw, &id, &auth.account_id, true).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `/v1/uploads*` on the main API: the resumable-upload endpoints live on the gateway listener
/// (they need `104`, which this stack cannot send). `OPTIONS` answers `501` (what Apple's
/// preflight expects from a host without resumable uploads); everything else `421`.
pub async fn misdirected(State(state): State<AppState>, method: axum::http::Method) -> ApiError {
    if method == axum::http::Method::OPTIONS {
        return ApiError::new(StatusCode::NOT_IMPLEMENTED, "not_implemented")
            .with_detail("uploads are served by the upload host");
    }
    let mut e = ApiError::new(StatusCode::MISDIRECTED_REQUEST, "misdirected")
        .with_detail("uploads are served by the upload host");
    if let Some(url) = upload_url(&state) {
        e = e.with("upload_url", url);
    }
    e
}
