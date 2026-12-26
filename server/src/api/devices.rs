// SPDX-License-Identifier: AGPL-3.0-or-later
//! Devices and push tokens.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::{ApiJson, AuthSession, after_devices_removed, b64_field};
use crate::AppState;
use crate::config::PushMode;
use crate::crypto::{b64, parse_uuid, uuid_string};
use crate::error::{ApiError, ApiResult};
use crate::realtime::close;

type DeviceRow = (Vec<u8>, String, String, Option<Vec<u8>>, i64, i64, String);

/// `GET /v1/devices` (each entry with its `role`).
pub async fn list(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    let rows: Vec<DeviceRow> = sqlx::query_as(
        "SELECT id, platform, client_version, display_name_ct, created_at, last_seen_day, role FROM devices \
         WHERE account_id = ? ORDER BY created_at, id",
    )
    .bind(&auth.account_id[..])
    .fetch_all(&state.db)
    .await?;
    let devices: Vec<_> = rows
        .into_iter()
        .map(|(id, platform, client_version, name, created_at, last_seen_day, role)| {
            json!({
                "device_id": uuid_string(&id),
                "platform": platform,
                "client_version": client_version,
                "display_name_ct": name.map(|n| b64(&n)),
                "created_at": created_at,
                "last_seen_day": last_seen_day,
                "current": id.as_slice() == auth.device_id.as_slice(),
                // `full` or `viewer` (added in v0.5)
                "role": role,
            })
        })
        .collect();
    Ok(Json(json!({ "devices": devices })).into_response())
}

/// `PATCH /v1/devices/{device_id}` body.
#[derive(Debug, Deserialize)]
pub struct PatchBody {
    display_name_ct: Option<String>,
}

/// A device id from the path; `current` is the calling device.
fn device_param(auth: &AuthSession, text: &str) -> ApiResult<[u8; 16]> {
    if text == "current" {
        return Ok(auth.device_id);
    }
    parse_uuid(text).ok_or_else(ApiError::not_found)
}

/// `PATCH /v1/devices/{device_id}` (also `/v1/devices/current`): sets or clears the sealed
/// display name of a device of the same account. A new device learns its id only from the
/// sign-in answer, so it seals its name (AAD binds the device id) and sets it here afterwards.
pub async fn patch(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(device_id): Path<String>,
    ApiJson(body): ApiJson<PatchBody>,
) -> ApiResult<StatusCode> {
    let id = device_param(&auth, &device_id)?;
    let name = match &body.display_name_ct {
        Some(v) => {
            Some(b64_field("display_name_ct", v, state.config.limits.key_material_max_bytes)?)
        }
        None => None,
    };
    let updated =
        sqlx::query("UPDATE devices SET display_name_ct = ? WHERE id = ? AND account_id = ?")
            .bind(name)
            .bind(&id[..])
            .bind(&auth.account_id[..])
            .execute(&state.db)
            .await?
            .rows_affected();
    if updated == 0 {
        return Err(ApiError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/devices/{device_id}`: revokes the device's sessions and push tokens (cascade),
/// closes its sockets with `4403` and emits `device_removed`. No re-auth: revocation is a
/// safety action.
pub async fn remove(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(device_id): Path<String>,
) -> ApiResult<StatusCode> {
    let id = device_param(&auth, &device_id)?;
    let deleted = sqlx::query("DELETE FROM devices WHERE id = ? AND account_id = ?")
        .bind(&id[..])
        .bind(&auth.account_id[..])
        .execute(&state.db)
        .await?
        .rows_affected();
    if deleted == 0 {
        return Err(ApiError::not_found());
    }
    after_devices_removed(&state, &auth.account_id, &[id], close::DEVICE_REMOVED);
    tracing::info!(acct = %state.acct_tag(&auth.account_id), "device removed");
    Ok(StatusCode::NO_CONTENT)
}

const PUSH_KINDS: &[&str] = &["apns_background", "apns_fileprovider"];

/// Push-token registration body.
#[derive(Debug, Deserialize)]
pub struct PushTokenBody {
    token: String,
    environment: String,
    topic: String,
    routing_hint: String,
}

/// `PUT /v1/devices/current/push-tokens/{kind}` (upsert). Stored for the APNs sender;
/// the token is never logged.
pub async fn put_push_token(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(kind): Path<String>,
    ApiJson(body): ApiJson<PushTokenBody>,
) -> ApiResult<StatusCode> {
    let kind = PUSH_KINDS.iter().find(|k| **k == kind).ok_or_else(ApiError::not_found)?;
    if !matches!(body.environment.as_str(), "production" | "sandbox") {
        return Err(ApiError::invalid_request("environment must be production or sandbox"));
    }
    if !state.config.push.apns_topics.contains(&body.topic) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid_topic"));
    }
    if body.token.is_empty()
        || body.token.len() > 1024
        || body.routing_hint.is_empty()
        || body.routing_hint.len() > 256
    {
        return Err(ApiError::invalid_request("token or routing_hint has an invalid length"));
    }
    check_token_encoding(state.config.push.mode, &body.token)?;
    sqlx::query(
        "INSERT INTO push_tokens (device_id, kind, account_id, token, environment, topic, routing_hint, registered_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (device_id, kind) DO UPDATE SET token = excluded.token, \
         environment = excluded.environment, topic = excluded.topic, routing_hint = excluded.routing_hint, \
         registered_at = excluded.registered_at",
    )
    .bind(&auth.device_id[..])
    .bind(*kind)
    .bind(&auth.account_id[..])
    .bind(body.token.as_bytes())
    .bind(&body.environment)
    .bind(&body.topic)
    .bind(&body.routing_hint)
    .bind(state.now())
    .execute(&state.db)
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Push-token wire encoding:
/// lower-case hex for raw APNs tokens (`push.mode = "apns"`), base64url without padding for
/// tokens sealed to the push relay (`"relay"`); with push off either form is stored.
fn check_token_encoding(mode: PushMode, token: &str) -> ApiResult<()> {
    let hex = token.len().is_multiple_of(2)
        && token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let sealed = crate::crypto::unb64(token)
        .is_some_and(|b| b.len() >= crate::push::relay::SEALED_TOKEN_MIN);
    let ok = match mode {
        PushMode::Apns => hex && token.len() >= 16,
        PushMode::Relay => sealed,
        PushMode::Off => hex || sealed,
    };
    if ok {
        Ok(())
    } else {
        Err(ApiError::invalid_request(match mode {
            PushMode::Apns => "token must be the APNs device token in lower-case hex",
            PushMode::Relay => "token must be sealed to the push relay (base64url)",
            PushMode::Off => "token must be lower-case hex or base64url",
        }))
    }
}

/// `DELETE /v1/devices/current/push-tokens/{kind}`.
pub async fn delete_push_token(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(kind): Path<String>,
) -> ApiResult<StatusCode> {
    let kind = PUSH_KINDS.iter().find(|k| **k == kind).ok_or_else(ApiError::not_found)?;
    sqlx::query("DELETE FROM push_tokens WHERE device_id = ? AND kind = ?")
        .bind(&auth.device_id[..])
        .bind(*kind)
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
