// SPDX-License-Identifier: AGPL-3.0-or-later
//! Owner API: `POST|GET /v1/shares`, `PATCH|DELETE /v1/shares/{id}` on the
//! main API, with a device session.
//!
//! Every state change is one conditional `UPDATE … WHERE revoked_at IS NULL AND taken_down_at IS
//! NULL AND expires_at > now` (revoke also applies to expired rows), so revoke, takedown, expiry
//! and extend cannot race into a revived share. Expiry is evaluated at request time.
#![allow(clippy::missing_errors_doc)] // handler errors are the responses listed in the share link protocol

use axum::Json;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Kind, MAX_RECORD, ShareRow, ShareState, enabled, share_id_text};
use crate::AppState;
use crate::api::auth::{check_reauth_binding, consume_ticket};
use crate::api::{ApiJson, AuthSession};
use crate::crypto::{b64, unb64};
use crate::error::{ApiError, ApiResult};

/// `POST /v1/shares` body.
#[derive(Debug, Deserialize)]
pub struct CreateBody {
    share_id: String,
    public_key: String,
    kind: String,
    access_hash: String,
    expires_at: i64,
    manifest_name: String,
    record: String,
}

fn bytes32(name: &str, value: &str) -> ApiResult<[u8; 32]> {
    unb64(value)
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| ApiError::invalid_request(format!("{name} must be 32 bytes, base64url")))
}

fn record_field(value: &str) -> ApiResult<Vec<u8>> {
    crate::api::b64_field("record", value, MAX_RECORD)
}

fn check_expiry(state: &AppState, expires_at: i64) -> ApiResult<()> {
    let now = state.now();
    let max = enabled(state)?.config.max_lifetime_days * 86_400;
    if expires_at <= now || expires_at > now + max {
        return Err(ApiError::invalid_request("expires_at must be in (now, now + max_lifetime]"));
    }
    Ok(())
}

fn exists_conflict() -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "share_exists")
}

fn created_json(row: &ShareRow) -> Value {
    json!({"share_id": share_id_text(&row.id), "created_at": row.created_at, "expires_at": row.expires_at})
}

/// `POST /v1/shares`: registers a share whose folder the device has written. Idempotent for the
/// same account, `share_id`, `access_hash` and `manifest_name` (`200` with the existing share).
#[allow(clippy::too_many_lines)] // one check after another, in the order of the spec
pub async fn create(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<CreateBody>,
) -> ApiResult<Response> {
    let shares = enabled(&state)?;
    // Lengths and grammar.
    let id = super::parse_share_id(&body.share_id)
        .ok_or_else(|| ApiError::invalid_request("share_id must be 22 base64url characters"))?;
    let public_key = bytes32("public_key", &body.public_key)?;
    let access_hash = bytes32("access_hash", &body.access_hash)?;
    let kind = Kind::parse(&body.kind)
        .ok_or_else(|| ApiError::invalid_request("kind must be photos or files"))?;
    let record = record_field(&body.record)?;
    match tcore_share::ManifestName::parse(&body.manifest_name) {
        Ok(name) if name.revision == 1 && name.to_name() == body.manifest_name => {}
        _ => {
            return Err(ApiError::invalid_request(
                "manifest_name must be m-00000000000000000001-<32 hex>",
            ));
        }
    }
    check_expiry(&state, body.expires_at)?;
    // Nobody can register (or probe) an id they did not derive.
    if tcore_share::ShareId::for_public_key(&public_key).0 != id {
        return Err(ApiError::invalid_request("share_id does not match public_key"));
    }
    let blocked: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM share_account_blocks WHERE account_id = ?")
            .bind(&auth.account_id[..])
            .fetch_optional(&state.db)
            .await?;
    if blocked.is_some() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "sharing_blocked"));
    }
    // A repeated identical request (a lost 201) gets the existing share.
    if let Some(existing) = ShareRow::load(&state.db, &id).await? {
        if existing.account_id == auth.account_id
            && crate::crypto::ct_eq(&existing.access_hash, &access_hash)
            && existing.manifest_name == body.manifest_name
        {
            return Ok((StatusCode::OK, Json(created_json(&existing))).into_response());
        }
        return Err(exists_conflict());
    }
    let tomb: Option<i64> = sqlx::query_scalar("SELECT 1 FROM share_tombstones WHERE id = ?")
        .bind(&id[..])
        .fetch_optional(&state.db)
        .await?;
    if tomb.is_some() {
        return Err(exists_conflict());
    }
    let now = state.now();
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM shares WHERE account_id = ? AND revoked_at IS NULL AND taken_down_at IS NULL AND expires_at > ?",
    )
    .bind(&auth.account_id[..])
    .bind(now)
    .fetch_one(&state.db)
    .await?;
    if live >= shares.config.max_live_per_account {
        return Err(
            ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too_many_shares").with_retry_after(3600)
        );
    }
    let rate_key = crate::ratelimit::rate_key("share-create", &auth.account_id);
    shares.rates.creations.check(&rate_key, 1.0).map_err(|r| ApiError::rate_limited(r.0))?;
    // The reader must be verified, and the manifest a regular file of allowed size.
    let reader = super::reader::load(&state, &shares, &auth.account_id).await?;
    let Some(reader) = reader.filter(|r| r.verified_at.is_some()) else {
        shares.rates.creations.refund(&rate_key, 1.0);
        return Err(ApiError::new(StatusCode::CONFLICT, "share_reader_not_verified"));
    };
    let path = super::sftp_read::object_path(&reader.target.shares_dir, &id, &body.manifest_name)
        .ok_or_else(ApiError::internal)?;
    let meta = async {
        let conn = shares.pool.get(&auth.account_id, &reader.target).await?;
        conn.lstat(&path).await
    }
    .await;
    let meta = match meta {
        Ok(m) => m,
        Err(e) => {
            shares.rates.creations.refund(&rate_key, 1.0);
            tracing::info!(acct = %state.acct_tag(&auth.account_id), class = e.code(), "share registration: storage unavailable");
            return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "storage_unavailable")
                .with_retry_after(30));
        }
    };
    match meta {
        Some(m)
            if m.kind == super::sftp_read::FileKind::Regular
                && m.size > tcore_share::manifest::MAX_CIPHERTEXT =>
        {
            return Err(ApiError::payload_too_large("the manifest object is too large"));
        }
        Some(m)
            if m.kind == super::sftp_read::FileKind::Regular
                && m.size >= tcore_share::manifest::MIN_CIPHERTEXT => {}
        _ => {
            shares.rates.creations.refund(&rate_key, 1.0);
            return Err(ApiError::new(StatusCode::CONFLICT, "manifest_not_found"));
        }
    }
    // Insert, re-checking uniqueness and the live limit under the write lock.
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    if let Some(existing) = ShareRow::load(&mut *tx, &id).await? {
        if existing.account_id == auth.account_id
            && crate::crypto::ct_eq(&existing.access_hash, &access_hash)
            && existing.manifest_name == body.manifest_name
        {
            return Ok((StatusCode::OK, Json(created_json(&existing))).into_response());
        }
        return Err(exists_conflict());
    }
    let tomb: Option<i64> = sqlx::query_scalar("SELECT 1 FROM share_tombstones WHERE id = ?")
        .bind(&id[..])
        .fetch_optional(&mut *tx)
        .await?;
    if tomb.is_some() {
        return Err(exists_conflict());
    }
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM shares WHERE account_id = ? AND revoked_at IS NULL AND taken_down_at IS NULL AND expires_at > ?",
    )
    .bind(&auth.account_id[..])
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;
    if live >= shares.config.max_live_per_account {
        return Err(
            ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too_many_shares").with_retry_after(3600)
        );
    }
    // At most max_rows_per_account rows: the oldest ended ones become tombstones first.
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM shares WHERE account_id = ?")
        .bind(&auth.account_id[..])
        .fetch_one(&mut *tx)
        .await?;
    let excess = rows + 1 - shares.config.max_rows_per_account;
    if excess > 0 {
        let oldest: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT id FROM shares WHERE account_id = ? AND (revoked_at IS NOT NULL OR taken_down_at IS NOT NULL OR expires_at <= ?) \
             ORDER BY created_at, id LIMIT ?",
        )
        .bind(&auth.account_id[..])
        .bind(now)
        .bind(excess)
        .fetch_all(&mut *tx)
        .await?;
        for old in oldest {
            sqlx::query("INSERT OR IGNORE INTO share_tombstones (id) VALUES (?)")
                .bind(&old)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM shares WHERE id = ?").bind(&old).execute(&mut *tx).await?;
        }
    }
    sqlx::query(
        "INSERT INTO shares (id, account_id, kind, access_hash, created_at, expires_at, manifest_name, record, record_version) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)",
    )
    .bind(&id[..])
    .bind(&auth.account_id[..])
    .bind(kind.to_db())
    .bind(&access_hash[..])
    .bind(now)
    .bind(body.expires_at)
    .bind(&body.manifest_name)
    .bind(&record)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    crate::metrics::share_event("created");
    tracing::info!(acct = %state.acct_tag(&auth.account_id), share = %super::share_tag(&state, &id), "share registered");
    Ok((
        StatusCode::CREATED,
        Json(json!({"share_id": body.share_id, "created_at": now, "expires_at": body.expires_at})),
    )
        .into_response())
}

type ListRow =
    (Vec<u8>, i64, i64, i64, Option<i64>, Option<i64>, Option<String>, String, Vec<u8>, i64, i64);

/// `GET /v1/shares?cursor=&limit=`: newest first; live shares and, for `retention_days` after
/// they ended, ended ones.
pub async fn list(
    State(state): State<AppState>,
    auth: AuthSession,
    RawQuery(query): RawQuery,
) -> ApiResult<Response> {
    let shares = enabled(&state)?;
    let mut limit: i64 = 100;
    let mut cursor: Option<(i64, Vec<u8>)> = None;
    for pair in query.as_deref().unwrap_or_default().split('&').filter(|p| !p.is_empty()) {
        match pair.split_once('=') {
            Some(("limit", v)) => {
                limit = v
                    .parse()
                    .ok()
                    .filter(|n| (1..=200).contains(n))
                    .ok_or_else(|| ApiError::invalid_request("limit must be 1 … 200"))?;
            }
            Some(("cursor", "")) => {}
            Some(("cursor", v)) => {
                let raw = unb64(v)
                    .filter(|b| b.len() == 24)
                    .ok_or_else(|| ApiError::invalid_request("bad cursor"))?;
                let at = i64::from_be_bytes(raw[..8].try_into().unwrap_or([0; 8]));
                cursor = Some((at, raw[8..].to_vec()));
            }
            _ => {}
        }
    }
    let now = state.now();
    let ended_cutoff = now - shares.config.retention_days * 86_400;
    let (c_at, c_id) = cursor.unwrap_or((i64::MAX, vec![0xff; 16]));
    let rows: Vec<ListRow> = sqlx::query_as(
        "SELECT s.id, s.kind, s.created_at, s.expires_at, s.revoked_at, s.taken_down_at, s.takedown_reason, \
         s.manifest_name, s.record, s.record_version, \
         EXISTS (SELECT 1 FROM share_account_blocks b WHERE b.account_id = s.account_id) \
         FROM shares s WHERE s.account_id = ?1 \
         AND (s.created_at < ?2 OR (s.created_at = ?2 AND s.id < ?3)) \
         AND NOT ((s.revoked_at IS NOT NULL AND s.revoked_at < ?4) OR (s.taken_down_at IS NOT NULL AND s.taken_down_at < ?4) \
                  OR (s.expires_at < ?4 AND s.taken_down_at IS NULL)) \
         ORDER BY s.created_at DESC, s.id DESC LIMIT ?5",
    )
    .bind(&auth.account_id[..])
    .bind(c_at)
    .bind(&c_id)
    .bind(ended_cutoff)
    .bind(limit + 1)
    .fetch_all(&state.db)
    .await?;
    let more = rows.len() > usize::try_from(limit).unwrap_or(100);
    let page = &rows[..rows.len().min(usize::try_from(limit).unwrap_or(100))];
    let mut out = Vec::with_capacity(page.len());
    for (id, kind, created, expires, revoked, taken, reason, manifest, record, version, blocked) in
        page
    {
        let row = ShareRow {
            id: id.as_slice().try_into().map_err(|_| ApiError::internal())?,
            account_id: auth.account_id,
            kind: Kind::from_db(*kind),
            access_hash: Vec::new(),
            created_at: *created,
            expires_at: *expires,
            revoked_at: *revoked,
            taken_down_at: *taken,
            takedown_reason: reason.clone(),
            manifest_name: manifest.clone(),
            record_version: *version,
            blocked: *blocked != 0,
        };
        let st = row.state(now);
        let taken_down = match (&st, row.taken_down_at) {
            (ShareState::Removed(r), at) => json!({"at": at, "reason": r}),
            _ => Value::Null,
        };
        out.push(json!({
            "share_id": share_id_text(&row.id), "kind": row.kind.as_str(), "created_at": row.created_at,
            "expires_at": row.expires_at, "state": st.as_str(), "revoked_at": row.revoked_at,
            "taken_down": taken_down, "manifest_name": row.manifest_name, "record": b64(record),
            "record_version": row.record_version,
        }));
    }
    let next = if more {
        page.last().map(|(id, _, created, ..)| {
            let mut raw = created.to_be_bytes().to_vec();
            raw.extend_from_slice(id);
            b64(&raw)
        })
    } else {
        None
    };
    Ok(Json(json!({"shares": out, "next_cursor": next})).into_response())
}

/// `PATCH /v1/shares/{id}` body.
#[derive(Debug, Deserialize)]
pub struct PatchBody {
    expected_version: i64,
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    record: Option<String>,
    #[serde(default)]
    reauth_ticket: Option<String>,
}

fn gone_or_removed(row: &ShareRow, now: i64) -> Option<ApiError> {
    match row.state(now) {
        ShareState::Active => None,
        ShareState::Removed(reason) => Some(
            ApiError::new(StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS, "share_removed")
                .with("reason", reason),
        ),
        st => Some(ApiError::new(StatusCode::GONE, "share_gone").with("state", st.as_str())),
    }
}

async fn own_share(state: &AppState, auth: &AuthSession, id: &str) -> ApiResult<ShareRow> {
    let id = super::parse_share_id(id).ok_or_else(ApiError::not_found)?;
    match ShareRow::load(&state.db, &id).await? {
        Some(row) if row.account_id == auth.account_id => Ok(row),
        // Another account's id is a plain 404 (no oracle across accounts).
        _ => Err(ApiError::not_found()),
    }
}

/// `PATCH /v1/shares/{id}`: changes the expiry and/or replaces the record. Lengthening the
/// expiry needs a re-auth ticket; a removed share cannot change at all.
pub async fn patch(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<PatchBody>,
) -> ApiResult<Response> {
    enabled(&state)?;
    let row = own_share(&state, &auth, &id).await?;
    if body.expires_at.is_none() && body.record.is_none() {
        return Err(ApiError::invalid_request("nothing to change"));
    }
    let record = body.record.as_deref().map(record_field).transpose()?;
    let now = state.now();
    if let Some(e) = gone_or_removed(&row, now) {
        return Err(e);
    }
    if let Some(expires) = body.expires_at {
        check_expiry(&state, expires)?;
    }
    let lengthens = body.expires_at.is_some_and(|e| e > row.expires_at);
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    if lengthens {
        let presented = body.reauth_ticket.as_deref().ok_or_else(|| {
            ApiError::new(StatusCode::BAD_REQUEST, "invalid_ticket")
                .with_detail("lengthening the expiry needs a re-authentication")
        })?;
        let ticket = consume_ticket(&mut tx, &state, "reauth", presented).await?;
        check_reauth_binding(&ticket, &auth)?;
    }
    let done = sqlx::query(
        "UPDATE shares SET expires_at = coalesce(?1, expires_at), record = coalesce(?2, record), \
         record_version = record_version + 1 \
         WHERE id = ?3 AND account_id = ?4 AND record_version = ?5 AND revoked_at IS NULL AND taken_down_at IS NULL \
         AND expires_at > ?6 AND NOT EXISTS (SELECT 1 FROM share_account_blocks b WHERE b.account_id = ?4)",
    )
    .bind(body.expires_at)
    .bind(record.as_deref())
    .bind(&row.id[..])
    .bind(&auth.account_id[..])
    .bind(body.expected_version)
    .bind(now)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if done != 1 {
        drop(tx);
        let current = ShareRow::load(&state.db, &row.id).await?.ok_or_else(ApiError::not_found)?;
        if let Some(e) = gone_or_removed(&current, state.now()) {
            return Err(e);
        }
        return Err(ApiError::new(StatusCode::CONFLICT, "version_conflict")
            .with("record_version", current.record_version));
    }
    let (version, expires): (i64, i64) =
        sqlx::query_as("SELECT record_version, expires_at FROM shares WHERE id = ?")
            .bind(&row.id[..])
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(Json(json!({"record_version": version, "expires_at": expires})).into_response())
}

/// `DELETE /v1/shares/{id}`: revokes (idempotent, final). Streams in progress stop at once.
pub async fn revoke(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let shares = enabled(&state)?;
    let row = own_share(&state, &auth, &id).await?;
    let done = sqlx::query(
        "UPDATE shares SET revoked_at = ? WHERE id = ? AND account_id = ? AND revoked_at IS NULL",
    )
    .bind(state.now())
    .bind(&row.id[..])
    .bind(&auth.account_id[..])
    .execute(&state.db)
    .await?
    .rows_affected();
    shares.registry.cancel_share(&row.id);
    if done == 1 {
        crate::metrics::share_event("revoked");
        tracing::info!(acct = %state.acct_tag(&auth.account_id), share = %super::share_tag(&state, &row.id), "share revoked");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Share rows of an account for the account export (no access hash, no record).
///
/// # Errors
///
/// Database errors.
pub async fn export_rows(state: &AppState, account: &[u8; 16]) -> Result<Value, sqlx::Error> {
    #[allow(clippy::type_complexity)]
    let rows: Vec<(Vec<u8>, i64, i64, i64, Option<i64>, Option<i64>, Option<String>, String, Vec<u8>, i64)> =
        sqlx::query_as(
            "SELECT id, kind, created_at, expires_at, revoked_at, taken_down_at, takedown_reason, manifest_name, record, record_version \
             FROM shares WHERE account_id = ? ORDER BY created_at",
        )
        .bind(&account[..])
        .fetch_all(&state.db)
        .await?;
    #[allow(clippy::type_complexity)]
    let reader: Option<(String, i64, String, String, String, String, i64, Option<i64>)> = sqlx::query_as(
        "SELECT host, port, username, shares_dir, host_key_fingerprint, ssh_public_key, created_at, verified_at \
         FROM share_readers WHERE account_id = ?",
    )
    .bind(&account[..])
    .fetch_optional(&state.db)
    .await?;
    Ok(json!({
        "share_reader": reader.map(|(host, port, user, dir, fp, pk, created, verified)| json!({
            "host": host, "port": port, "username": user, "shares_dir": dir, "host_key_fingerprint": fp,
            "ssh_public_key": pk, "created_at": created, "verified_at": verified,
        })),
        "shares": rows.iter().map(|(id, kind, created, expires, revoked, taken, reason, manifest, record, version)| json!({
            "share_id": crate::crypto::b64(id), "kind": Kind::from_db(*kind).as_str(), "created_at": created,
            "expires_at": expires, "revoked_at": revoked, "taken_down_at": taken, "takedown_reason": reason,
            "manifest_name": manifest, "record": b64(record), "record_version": version,
        })).collect::<Vec<_>>(),
    }))
}
