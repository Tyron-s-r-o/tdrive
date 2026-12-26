// SPDX-License-Identifier: AGPL-3.0-or-later
//! User endpoints of managed storage on `/v1`:
//! `POST /v1/managed-storage/claim`, `POST /v1/managed-storage/claim/complete`,
//! `GET /v1/managed-storage`.
#![allow(clippy::missing_errors_doc)]

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::{Managed, SlotRow, canonical_invite, invite_hash, rfc3339, slot_of_account};
use crate::AppState;
use crate::api::{AuthSession, ClientIp};
use crate::crypto::uuid_string;
use crate::error::{ApiError, ApiResult};

fn disabled() -> ApiError {
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "managed_storage_disabled")
}

fn not_managed() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "not_managed")
}

fn managed(state: &AppState) -> ApiResult<Arc<Managed>> {
    state.managed.clone().ok_or_else(disabled)
}

/// `claim` body.
#[derive(Debug, Deserialize)]
pub struct ClaimBody {
    code: String,
}

/// `POST /v1/managed-storage/claim`: binds the slot of an invite code to the account and returns
/// the sub-account's credentials (again, while the password is still kept).
pub async fn claim(
    State(state): State<AppState>,
    auth: AuthSession,
    ip: ClientIp,
    crate::api::ApiJson(body): crate::api::ApiJson<ClaimBody>,
) -> ApiResult<Response> {
    let m = managed(&state)?;
    let account = auth.account_id;
    state
        .limiters
        .managed_claim_ip
        .check(&ip.key("managed_claim_ip"), 1.0)
        .and_then(|()| {
            state
                .limiters
                .managed_claim_account
                .check(&crate::ratelimit::rate_key("managed_claim_account", &account), 1.0)
        })
        .map_err(|r| ApiError::rate_limited(r.0))?;
    let canonical = canonical_invite(&body.code)
        .ok_or_else(|| ApiError::invalid_request("not an invite code"))?;
    let hash = invite_hash(&state.secrets.managed_invite_key, &canonical);
    let invalid = || ApiError::new(StatusCode::NOT_FOUND, "invite_invalid");
    let now = state.now();

    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let slot: Option<SlotRow> = sqlx::query_as(super::slot_query!("WHERE s.invite_hash = ?"))
        .bind(&hash[..])
        .fetch_optional(&mut *tx)
        .await?;
    let mine: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT id FROM managed_slots WHERE account_id = ?")
            .bind(&account[..])
            .fetch_optional(&mut *tx)
            .await?;
    let slot = match slot {
        // The same account again: idempotent while the password is kept.
        Some(s) if s.account_id.as_deref() == Some(&account[..]) => s,
        _ if mine.is_some() => {
            return Err(ApiError::new(StatusCode::CONFLICT, "already_managed"));
        }
        Some(s)
            if s.account_id.is_none()
                && s.state == "ready"
                && s.invite_expires_at.is_some_and(|t| t > now) =>
        {
            let bound = sqlx::query(
                "UPDATE managed_slots SET account_id = ?, claimed_at = ?, state = 'claimed', \
                 updated_at = ? WHERE id = ? AND account_id IS NULL",
            )
            .bind(&account[..])
            .bind(now)
            .bind(now)
            .bind(&s.id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if bound != 1 {
                return Err(invalid());
            }
            tracing::info!(acct = %state.acct_tag(&account), slot = %uuid_string(&s.id), "managed storage: slot claimed");
            s
        }
        _ => return Err(invalid()),
    };
    tx.commit().await?;

    let password = m.open_password(&slot).map_err(|e| {
        tracing::error!(error = %format!("{e:#}"), "managed storage: password does not open");
        ApiError::internal()
    })?;
    let Some(password) = password else {
        return Err(ApiError::new(StatusCode::CONFLICT, "password_gone")
            .with_detail("the one-time password was already removed; ask the administrator"));
    };
    let (Some(host), Some(username), Some(fingerprint)) =
        (&slot.server, &slot.username, &slot.host_key_fingerprint)
    else {
        return Err(ApiError::internal());
    };
    let mut response = Json(json!({
        "slot_id": uuid_string(&slot.id),
        "host": host,
        "port": m.config.ssh_port,
        "username": username,
        "password": password.as_str(),
        "host_key_fingerprint": fingerprint,
        "home": m.login_dir(),
        "quota_bytes": slot.quota_bytes,
    }))
    .into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

/// `POST /v1/managed-storage/claim/complete`: the app has connected; the password is deleted.
pub async fn complete(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    managed(&state)?;
    let n = sqlx::query(
        "UPDATE managed_slots SET password_ct = NULL, updated_at = ? WHERE account_id = ?",
    )
    .bind(state.now())
    .bind(&auth.account_id[..])
    .execute(&state.db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(not_managed());
    }
    tracing::info!(acct = %state.acct_tag(&auth.account_id), "managed storage: claim completed, password deleted");
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `GET /v1/managed-storage`: quota, usage and limits of the account's slot.
pub async fn get(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    managed(&state)?;
    let slot = slot_of_account(&state.db, &auth.account_id).await?.ok_or_else(not_managed)?;
    Ok(Json(json!({
        "slot_id": uuid_string(&slot.id),
        "quota_bytes": slot.quota_bytes,
        "used_bytes": slot.used_bytes,
        "measured_at": slot.measured_at.map(rfc3339),
        "over_quota": slot.over_quota(),
        "readonly": slot.readonly != 0,
    }))
    .into_response())
}
