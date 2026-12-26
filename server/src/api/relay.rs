// SPDX-License-Identifier: AGPL-3.0-or-later
//! The push-relay role's HTTP endpoints ([`crate::push::relay`]).
//!
//! `POST /v1/relay/push {token}` with `Authorization: Bearer tdr1_…` (installation secret):
//! `202` sent, `410 token_dead` (the sender deletes the token), `429` + `Retry-After`,
//! `503` (APNs unavailable), `400 token_refused`, `401` unknown or disabled installation.
//! `GET /v1/relay/key`: the relay's X25519 public key (also built into the app).

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::ApiJson;
use crate::AppState;
use crate::crypto::{TokenKind, token_hash};
use crate::error::{ApiError, ApiResult};
use crate::push::relay::RelayResult;

/// `POST /v1/relay/push` body: exactly one sealed token.
#[derive(Debug, Deserialize)]
pub struct WakeBody {
    token: String,
}

/// Authenticates an installation by its secret; returns its id.
async fn installation(state: &AppState, headers: &HeaderMap) -> ApiResult<[u8; 16]> {
    let presented = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or_else(ApiError::unauthorized)?;
    let hash = token_hash(TokenKind::Relay, presented).ok_or_else(ApiError::unauthorized)?;
    let id: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT id FROM relay_installations WHERE secret_hash = ? AND disabled_at IS NULL",
    )
    .bind(&hash[..])
    .fetch_optional(&state.db)
    .await?;
    id.as_deref().and_then(|i| <[u8; 16]>::try_from(i).ok()).ok_or_else(ApiError::unauthorized)
}

/// `POST /v1/relay/push`.
pub async fn wake(
    State(state): State<AppState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<WakeBody>,
) -> ApiResult<Response> {
    let Some(relay) = state.relay.clone() else {
        return Err(ApiError::not_found());
    };
    let installation = match installation(&state, &headers).await {
        Ok(id) => id,
        Err(e) => {
            crate::metrics::relay_refused("unauthorized");
            return Err(e);
        }
    };
    match relay.wake(&installation, &body.token, state.now()).await {
        RelayResult::Sent => Ok((StatusCode::ACCEPTED, Json(json!({}))).into_response()),
        RelayResult::Dead => {
            crate::metrics::relay_refused("dead");
            Err(ApiError::new(StatusCode::GONE, "token_dead"))
        }
        RelayResult::Limited(secs) => {
            crate::metrics::relay_refused("rate_limited");
            Err(ApiError::rate_limited(secs))
        }
        RelayResult::Unavailable => Err(ApiError::unavailable(60)),
        RelayResult::Refused => {
            crate::metrics::relay_refused("refused");
            Err(ApiError::new(StatusCode::BAD_REQUEST, "token_refused"))
        }
    }
}

/// `GET /v1/relay/key`: the relay's public key (base64url, 32 bytes).
pub async fn key(State(state): State<AppState>) -> ApiResult<Response> {
    let relay = state.relay.as_ref().ok_or_else(ApiError::not_found)?;
    Ok(Json(json!({"public_key": relay.public_key(), "aad_label": "tdrive/v1/relay-token"}))
        .into_response())
}
