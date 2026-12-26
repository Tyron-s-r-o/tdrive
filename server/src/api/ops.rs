// SPDX-License-Identifier: AGPL-3.0-or-later
//! Op log and snapshots over HTTP.

use std::collections::HashSet;

use axum::Json;
use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::{ApiJson, AuthSession, b64_field, uuid_field};
use crate::AppState;
use crate::error::{ApiError, ApiResult};
use crate::oplog::{self, NewOp, SnapshotError, SubmitError};
use crate::ratelimit::rate_key;
use crate::realtime::Event;

/// One op in a submission.
#[derive(Debug, Deserialize)]
pub struct OpIn {
    client_op_id: String,
    payload: String,
}

/// `POST /v1/ops` body.
#[derive(Debug, Deserialize)]
pub struct SubmitBody {
    ops: Vec<OpIn>,
    #[serde(default)]
    expected_head: Option<i64>,
}

/// `POST /v1/ops`: appends 1–500 ops, all or nothing.
pub async fn submit(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<SubmitBody>,
) -> ApiResult<Response> {
    let limits = &state.config.limits;
    if body.ops.is_empty() {
        return Err(ApiError::invalid_request("ops must not be empty"));
    }
    if body.ops.len() > limits.op_batch_max_ops {
        return Err(ApiError::payload_too_large(format!(
            "at most {} ops per request",
            limits.op_batch_max_ops
        )));
    }
    if body.expected_head.is_some_and(|h| h < 0) {
        return Err(ApiError::invalid_request("expected_head must not be negative"));
    }
    let mut seen = HashSet::with_capacity(body.ops.len());
    let mut ops = Vec::with_capacity(body.ops.len());
    for op in &body.ops {
        let client_op_id = uuid_field("client_op_id", &op.client_op_id)?;
        if !seen.insert(client_op_id) {
            return Err(ApiError::invalid_request("a client_op_id appears twice in the batch"));
        }
        let payload = b64_field("payload", &op.payload, limits.op_payload_max_bytes)?;
        ops.push(NewOp { client_op_id, payload });
    }
    #[allow(clippy::cast_precision_loss)] // at most op_batch_max_ops
    let cost = ops.len() as f64;
    state
        .limiters
        .ops
        .check(&rate_key("ops", &auth.account_id), cost)
        .map_err(|r| ApiError::rate_limited(r.0))?;
    match oplog::submit(&state, &auth.account_id, &auth.device_id, &ops, body.expected_head).await {
        Ok((results, head)) => Ok(Json(json!({"results": results, "head": head})).into_response()),
        Err(SubmitError::IdempotencyConflict) => {
            Err(ApiError::new(StatusCode::CONFLICT, "idempotency_conflict"))
        }
        Err(SubmitError::HeadMismatch(head)) => {
            Err(ApiError::new(StatusCode::CONFLICT, "head_mismatch").with("head", head))
        }
        Err(SubmitError::QuotaExceeded) => {
            Err(ApiError::new(StatusCode::INSUFFICIENT_STORAGE, "quota_exceeded"))
        }
        Err(SubmitError::NoAccount) => Err(ApiError::unauthorized()),
        Err(SubmitError::Db(e)) => Err(e.into()),
    }
}

/// `GET /v1/ops?after=&limit=`: ops with `seq > after`, ascending, paged.
pub async fn fetch(
    State(state): State<AppState>,
    auth: AuthSession,
    RawQuery(query): RawQuery,
) -> ApiResult<Response> {
    let limits = &state.config.limits;
    let param = |name: &str| {
        query.as_deref().unwrap_or_default().split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (k == name).then_some(v)
        })
    };
    let after: i64 = match param("after") {
        Some(v) => v
            .parse()
            .ok()
            .filter(|a| *a >= 0)
            .ok_or_else(|| ApiError::invalid_request("bad after"))?,
        None => 0,
    };
    let limit: u32 = match param("limit") {
        Some(v) => v
            .parse()
            .ok()
            .filter(|l| (1..=limits.op_page_max_ops).contains(l))
            .ok_or_else(|| ApiError::invalid_request("limit out of range"))?,
        None => limits.op_page_max_ops,
    };
    // A page is held in memory until the client has read it: reserve what it can take first
    // (twice: rows and JSON). An up-to-date client asks for an empty page and reserves nothing.
    let head = oplog::head(&state.db, &auth.account_id).await?;
    let ops = usize::try_from(head.saturating_sub(after).clamp(0, i64::from(limit))).unwrap_or(0);
    let one = limits.op_payload_max_bytes.div_ceil(3) * 4 + 160;
    let most = ops.saturating_mul(one).min(limits.op_page_max_bytes.max(one));
    let mut reserved = state
        .responses
        .reserve(auth.account_id, most * 2)
        .await
        .ok_or_else(|| ApiError::unavailable(5))?;
    // One read transaction: head, compaction point and page come from the same snapshot.
    let mut tx = state.db.begin().await?;
    let position =
        oplog::position(&mut tx, &auth.account_id).await?.ok_or_else(ApiError::unauthorized)?;
    if after < position.compacted_through {
        return Err(ApiError::new(StatusCode::GONE, "cursor_compacted")
            .with(
                "latest_snapshot",
                serde_json::to_value(&position.latest_snapshot).unwrap_or_default(),
            )
            .with("compacted_through", position.compacted_through));
    }
    let page =
        oplog::fetch_page(&mut *tx, &auth.account_id, after, limit, limits.op_page_max_bytes)
            .await?;
    tx.commit().await?;
    let has_more = page.last_seq().is_some_and(|last| last < position.head);
    // The device now holds everything up to here: the push scheduler skips it.
    state.hub.note_synced(&auth.device_id, page.last_seq().unwrap_or(after).min(position.head));
    let response = Json(json!({
        "ops": page.ops,
        "head": position.head,
        "compacted_through": position.compacted_through,
        "has_more": has_more,
    }))
    .into_response();
    let size = axum::body::HttpBody::size_hint(response.body()).lower();
    reserved.shrink(usize::try_from(size).unwrap_or(usize::MAX));
    Ok(response.map(|body| crate::sending::hold(body, reserved)))
}

/// `GET /v1/ops/head`: the `op_log` object.
pub async fn head(State(state): State<AppState>, auth: AuthSession) -> ApiResult<Response> {
    let mut tx = state.db.begin().await?;
    let position =
        oplog::position(&mut tx, &auth.account_id).await?.ok_or_else(ApiError::unauthorized)?;
    tx.commit().await?;
    Ok(Json(position).into_response())
}

/// `POST /v1/snapshots` body.
#[derive(Debug, Deserialize)]
pub struct SnapshotBody {
    seq: i64,
    locator: String,
}

/// `POST /v1/snapshots`.
pub async fn register_snapshot(
    State(state): State<AppState>,
    auth: AuthSession,
    ApiJson(body): ApiJson<SnapshotBody>,
) -> ApiResult<Response> {
    let locator =
        b64_field("locator", &body.locator, state.config.limits.snapshot_locator_max_bytes)?;
    let key = rate_key("snapshots", &auth.account_id);
    state.limiters.snapshots.check(&key, 1.0).map_err(|r| ApiError::rate_limited(r.0))?;
    match oplog::register_snapshot(&state, &auth.account_id, &auth.device_id, body.seq, &locator)
        .await
    {
        Ok(()) => {
            state.hub.publish_event(&auth.account_id, Event::SnapshotRegistered(body.seq));
            Ok((StatusCode::CREATED, Json(json!({}))).into_response())
        }
        Err(SnapshotError::OutOfOrder) => {
            // A rejected registration does not use up the allowance, so the
            // client's corrected registration is not refused with 429.
            state.limiters.snapshots.refund(&key, 1.0);
            Err(ApiError::new(StatusCode::CONFLICT, "snapshot_out_of_order"))
        }
        Err(SnapshotError::Db(e)) => {
            state.limiters.snapshots.refund(&key, 1.0);
            Err(e.into())
        }
    }
}

/// `GET /v1/snapshots/latest`.
pub async fn latest_snapshot(
    State(state): State<AppState>,
    auth: AuthSession,
) -> ApiResult<Response> {
    match oplog::latest_snapshot(&state.db, &auth.account_id).await? {
        Some(s) => Ok(Json(s).into_response()),
        None => Err(ApiError::not_found()),
    }
}
