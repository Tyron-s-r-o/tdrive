// SPDX-License-Identifier: AGPL-3.0-or-later
//! The admin API: its own listener (default `127.0.0.1:8093`, never proxied), one
//! bearer token from `admin.token_file`, problem+json errors like `/v1`. Used by the web panel
//! at `/admin` on the same host. Every mutation is logged without secrets.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Path as UrlPath, Request, State};
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceBuilder;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::sensitive_headers::SetSensitiveRequestHeadersLayer;
use tower_http::timeout::TimeoutLayer;
use zeroize::Zeroizing;

use super::{MIN_QUOTA, Managed, SlotRow, day_string, load_slot, rfc3339};
use crate::AppState;
use crate::api::ApiJson;
use crate::crypto::{b64, ct_eq, parse_uuid, random_bytes, sha256, uuid_string};
use crate::error::{ApiError, ApiResult};

/// Prefix of admin tokens.
const TOKEN_PREFIX: &str = "tdadm1_";

/// The loaded admin token (only its hash is kept in memory).
pub struct Admin {
    token_hash: [u8; 32],
}

impl std::fmt::Debug for Admin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Admin(<redacted>)")
    }
}

impl Admin {
    /// Reads the token file (`tdrive-server admin init-token`).
    ///
    /// # Errors
    ///
    /// Missing, unreadable or too short token.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        if !path.exists() {
            anyhow::bail!(
                "{} is missing; run `tdrive-server admin init-token` to create it",
                path.display()
            );
        }
        crate::secrets::warn_if_shared(path);
        let token = Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?
                .trim()
                .to_owned(),
        );
        if token.len() < 32 || token.contains(char::is_whitespace) {
            anyhow::bail!("{} does not hold an admin token (32+ characters)", path.display());
        }
        Ok(Self { token_hash: sha256(token.as_bytes()) })
    }

    fn accepts(&self, presented: &str) -> bool {
        ct_eq(&sha256(presented.as_bytes()), &self.token_hash)
    }
}

/// Writes a new admin token file (mode 0600, never overwrites) and returns the token.
///
/// # Errors
///
/// The file exists or cannot be written.
pub fn init_token(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    if path.exists() {
        anyhow::bail!(
            "{} already exists; delete it first to issue a new token (the web panel's config must \
             then get the new one)",
            path.display()
        );
    }
    let token = Zeroizing::new(format!("{TOKEN_PREFIX}{}", b64(&random_bytes::<32>())));
    crate::secrets::write_new_secret(path, format!("{}\n", token.as_str()).as_bytes())?;
    Ok(token)
}

/// The admin router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/admin/v1/overview", get(overview))
        .route("/admin/v1/accounts", get(accounts))
        .route("/admin/v1/accounts/{id}/disable", post(disable_account))
        .route("/admin/v1/accounts/{id}/enable", post(enable_account))
        .route("/admin/v1/slots", get(list_slots).post(create_slot))
        .route("/admin/v1/slots/adopt", post(adopt_slot))
        .route("/admin/v1/hetzner/subaccounts", get(list_subaccounts))
        .route("/admin/v1/slots/{id}", get(get_slot).patch(patch_slot).delete(delete_slot))
        .route("/admin/v1/slots/{id}/invite", post(regenerate_invite))
        .route("/admin/v1/slots/{id}/measure", post(measure_slot))
        .route("/admin/v1/slots/{id}/retry", post(retry_slot))
        .fallback(|| async { ApiError::not_found() })
        .layer(
            ServiceBuilder::new()
                .layer(SetSensitiveRequestHeadersLayer::new([AUTHORIZATION]))
                .layer(CatchPanicLayer::custom(|_| {
                    tracing::error!("admin handler panicked");
                    ApiError::internal().into_response()
                }))
                .layer(middleware::from_fn_with_state(state.clone(), authenticate))
                // Provisioning waits for Hetzner (≤ 90 s) and SSH.
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::SERVICE_UNAVAILABLE,
                    Duration::from_secs(300),
                ))
                .layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .with_state(state)
}

/// Serves the admin router on `listener` until shutdown.
pub fn spawn(listener: TcpListener, state: AppState) {
    let shutdown = state.shutdown.clone();
    let tasks = state.tasks.clone();
    let app = router(state);
    tasks.spawn(async move {
        if let Err(err) =
            axum::serve(listener, app).with_graceful_shutdown(shutdown.cancelled_owned()).await
        {
            tracing::error!(error = %err, "admin listener failed");
        }
    });
}

async fn authenticate(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let ok = state.admin.as_ref().is_some_and(|admin| {
        request
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|t| admin.accepts(t.trim()))
    });
    if !ok {
        return ApiError::unauthorized().into_response();
    }
    let mut response = next.run(request).await;
    response.headers_mut().insert(CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    response
}

fn disabled() -> ApiError {
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "managed_storage_disabled")
}

fn managed(state: &AppState) -> ApiResult<Arc<Managed>> {
    state.managed.clone().ok_or_else(disabled)
}

fn path_id(id: &str) -> ApiResult<[u8; 16]> {
    parse_uuid(id).ok_or_else(ApiError::not_found)
}

async fn slot_or_404(state: &AppState, id: &[u8; 16]) -> ApiResult<SlotRow> {
    load_slot(&state.db, id).await?.ok_or_else(ApiError::not_found)
}

// ---------------------------------------------------------------------------------------------
// overview and accounts

async fn overview(State(state): State<AppState>) -> ApiResult<Response> {
    let box_json = match &state.managed {
        Some(m) => {
            let info = m.box_info().await;
            json!({
                "id": m.config.storage_box_id,
                "server": info.as_ref().and_then(|i| i.server.clone()),
                "capacity_bytes": info.as_ref().and_then(|i| i.capacity_bytes),
                "used_bytes": info.as_ref().and_then(|i| i.used_bytes),
            })
        }
        None => Value::Null,
    };
    let (count, quota, used): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*), coalesce(sum(quota_bytes), 0), coalesce(sum(used_bytes), 0) FROM managed_slots",
    )
    .fetch_one(&state.db)
    .await?;
    let (accounts, disabled): (i64, i64) =
        sqlx::query_as("SELECT count(*), coalesce(sum(status = 'disabled'), 0) FROM accounts")
            .fetch_one(&state.db)
            .await?;
    Ok(Json(json!({
        "box": box_json,
        "slots": {"count": count, "quota_bytes_total": quota, "used_bytes_total": used},
        "accounts": {"count": accounts, "disabled": disabled},
        "managed_storage_enabled": state.managed.is_some(),
    }))
    .into_response())
}

type AccountRow = (Vec<u8>, String, String, i64, Option<i64>, i64, i64, Option<Vec<u8>>);

async fn accounts(State(state): State<AppState>) -> ApiResult<Response> {
    let rows: Vec<AccountRow> = sqlx::query_as(
        "SELECT a.id, a.email, a.status, a.created_at, \
         (SELECT max(d.last_seen_day) FROM devices d WHERE d.account_id = a.id), \
         (SELECT count(*) FROM devices d WHERE d.account_id = a.id), \
         EXISTS (SELECT 1 FROM storage_connections c WHERE c.account_id = a.id), \
         s.id \
         FROM accounts a LEFT JOIN managed_slots s ON s.account_id = a.id \
         ORDER BY a.created_at, a.email",
    )
    .fetch_all(&state.db)
    .await?;
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(id, email, status, created, seen, devices, own, slot)| {
            let storage = if slot.is_some() {
                "managed"
            } else if own != 0 {
                "own"
            } else {
                "none"
            };
            json!({
                "id": uuid_string(&id),
                "email": email,
                "status": status,
                "created_at": rfc3339(created),
                "last_seen_day": seen.map(day_string),
                "devices": devices,
                "storage": storage,
                "slot_id": slot.as_deref().map(uuid_string),
            })
        })
        .collect();
    Ok(Json(json!({ "accounts": list })).into_response())
}

async fn set_status(state: &AppState, id: &str, status: &str) -> ApiResult<Response> {
    let id = path_id(id)?;
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let n = sqlx::query("UPDATE accounts SET status = ? WHERE id = ?")
        .bind(status)
        .bind(&id[..])
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found());
    }
    let mut ended = 0;
    if status == "disabled" {
        // Forces sign-out on every device; the devices stay listed.
        ended = sqlx::query("DELETE FROM sessions WHERE account_id = ?")
            .bind(&id[..])
            .execute(&mut *tx)
            .await?
            .rows_affected();
    }
    tx.commit().await?;
    if status == "disabled" {
        state.hub.close_account(&id, crate::realtime::close::SESSION_REVOKED);
    }
    tracing::info!(acct = %state.acct_tag(&id), status, sessions_ended = ended, "admin: account status changed");
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn disable_account(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Response> {
    set_status(&state, &id, "disabled").await
}

async fn enable_account(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Response> {
    set_status(&state, &id, "active").await
}

// ---------------------------------------------------------------------------------------------
// slots

async fn list_slots(State(state): State<AppState>) -> ApiResult<Response> {
    let rows: Vec<SlotRow> = sqlx::query_as(super::slot_query!("ORDER BY s.created_at, s.label"))
        .fetch_all(&state.db)
        .await?;
    Ok(Json(json!({"slots": rows.iter().map(SlotRow::to_json).collect::<Vec<_>>()}))
        .into_response())
}

async fn get_slot(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Response> {
    let row = slot_or_404(&state, &path_id(&id)?).await?;
    Ok(Json(row.to_json()).into_response())
}

fn valid_label(raw: &str) -> ApiResult<String> {
    let label = raw.trim();
    let n = label.chars().count();
    if !(1..=80).contains(&n) || label.chars().any(char::is_control) {
        return Err(ApiError::invalid_request("label must be 1–80 characters"));
    }
    Ok(label.to_owned())
}

fn valid_quota(q: i64) -> ApiResult<i64> {
    if q < MIN_QUOTA {
        return Err(ApiError::invalid_request("quota_bytes must be at least 1 GiB"));
    }
    Ok(q)
}

/// `POST /admin/v1/slots` body.
#[derive(Debug, Deserialize)]
struct CreateBody {
    label: String,
    quota_bytes: i64,
}

/// A slot left in `provisioning` this long without progress counts as interrupted.
const STUCK_AFTER_SECS: i64 = 5 * 60;

/// Runs slot work (Hetzner calls, SSH) in its own task: when the panel's request is cut off
/// (PHP-FPM `request_terminate_timeout`, a closed browser), axum drops the handler, but the
/// work must still finish and leave the slot in a final state, never half-provisioned.
async fn detached<T: Send + 'static>(
    work: impl std::future::Future<Output = T> + Send + 'static,
) -> ApiResult<T> {
    tokio::spawn(work).await.map_err(|e| {
        tracing::error!(error = %e, "admin: slot work panicked");
        ApiError::internal()
    })
}

async fn create_slot(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<CreateBody>,
) -> ApiResult<Response> {
    let m = managed(&state)?;
    let label = valid_label(&body.label)?;
    let quota = valid_quota(body.quota_bytes)?;
    let id = super::insert_slot(&state, &m, &label, quota).await.map_err(|e| e.api_error())?;
    tracing::info!(slot = %uuid_string(&id), quota, "admin: slot created, provisioning");
    // The slot row stays (state `error`) when provisioning fails: name it so the panel links to
    // it and offers Retry instead of creating a second sub-account.
    let (s, mm) = (state.clone(), m.clone());
    let code = detached(async move { super::provision(&s, &mm, &id).await })
        .await?
        .map_err(|e| e.api_error().with("slot_id", uuid_string(&id)))?;
    let row = slot_or_404(&state, &id).await?;
    Ok((StatusCode::CREATED, Json(json!({"slot": row.to_json(), "invite_code": code})))
        .into_response())
}

// ---------------------------------------------------------------------------------------------
// existing sub-accounts (adoption)

/// `GET /admin/v1/hetzner/subaccounts`: every sub-account of the box at Hetzner (cached 60 s),
/// each with the slot that manages it, if any.
async fn list_subaccounts(State(state): State<AppState>) -> ApiResult<Response> {
    let m = managed(&state)?;
    let list = m.subaccounts().await.map_err(|e| super::SlotError::from(e).api_error())?;
    let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT subaccount_id, id FROM managed_slots \
         WHERE subaccount_id IS NOT NULL AND storage_box_id = ?",
    )
    .bind(i64::try_from(m.config.storage_box_id).unwrap_or(i64::MAX))
    .fetch_all(&state.db)
    .await?;
    let slot_of = |sub: u64| {
        rows.iter()
            .find(|(s, _)| u64::try_from(*s).ok() == Some(sub))
            .map(|(_, id)| uuid_string(id))
    };
    let out: Vec<Value> = list
        .iter()
        .map(|s| {
            json!({
                "subaccount_id": s.id,
                "username": s.username,
                "server": s.server,
                "home_directory": s.home_directory,
                "description": s.description,
                "readonly": s.readonly,
                "managed_slot_id": slot_of(s.id),
            })
        })
        .collect();
    Ok(Json(json!({ "subaccounts": out })).into_response())
}

/// `POST /admin/v1/slots/adopt` body.
#[derive(Debug, Deserialize)]
struct AdoptBody {
    subaccount_id: u64,
    account_id: String,
    label: String,
    quota_bytes: i64,
    #[serde(default)]
    force: bool,
}

/// `POST /admin/v1/slots/adopt`: an existing sub-account becomes the slot of the account that
/// connected it before managed storage. 201 `{"slot":Slot}`.
async fn adopt_slot(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<AdoptBody>,
) -> ApiResult<Response> {
    use super::AdoptError;
    let m = managed(&state)?;
    let label = valid_label(&body.label)?;
    let quota = valid_quota(body.quota_bytes)?;
    let account = parse_uuid(&body.account_id)
        .ok_or_else(|| ApiError::invalid_request("account_id must be an account id"))?;
    let req = super::AdoptRequest {
        subaccount_id: body.subaccount_id,
        account,
        label,
        quota,
        force: body.force,
    };
    tracing::info!(subaccount = body.subaccount_id, acct = %state.acct_tag(&account), quota, force = body.force, "admin: adopting a sub-account");
    let (s, mm) = (state.clone(), m.clone());
    let id =
        detached(async move { super::adopt(&s, &mm, &req).await }).await?.map_err(|e| match e {
            AdoptError::SubaccountManaged => {
                ApiError::new(StatusCode::CONFLICT, "already_managed_subaccount")
                    .with_detail("this sub-account already has a slot")
            }
            AdoptError::AccountManaged => ApiError::new(StatusCode::CONFLICT, "already_managed")
                .with_detail("this account already has a slot"),
            AdoptError::AccountUnknown => ApiError::new(StatusCode::NOT_FOUND, "account_not_found"),
            AdoptError::SubaccountUnknown => {
                ApiError::new(StatusCode::NOT_FOUND, "subaccount_not_found")
            }
            AdoptError::FolderMissing { account_dir, account_found, legacy_found } => {
                let says = |found: bool| if found { "found" } else { "missing" };
                ApiError::new(StatusCode::CONFLICT, "account_folder_missing")
                    .with_detail(format!(
                        "{account_dir}: {}, tdrive/v1: {}; send force to assign anyway",
                        says(account_found),
                        says(legacy_found)
                    ))
                    .with("account_dir", account_dir)
                    .with("account_dir_found", account_found)
                    .with("legacy_dir_found", legacy_found)
            }
            AdoptError::Slot(e) => e.api_error(),
        })?;
    let row = slot_or_404(&state, &id).await?;
    Ok((StatusCode::CREATED, Json(json!({ "slot": row.to_json() }))).into_response())
}

/// `PATCH /admin/v1/slots/{id}` body.
#[derive(Debug, Deserialize)]
struct PatchBody {
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    quota_bytes: Option<i64>,
}

async fn patch_slot(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<String>,
    ApiJson(body): ApiJson<PatchBody>,
) -> ApiResult<Response> {
    let id = path_id(&id)?;
    slot_or_404(&state, &id).await?;
    let label = body.label.as_deref().map(valid_label).transpose()?;
    let quota = body.quota_bytes.map(valid_quota).transpose()?;
    sqlx::query(
        "UPDATE managed_slots SET label = coalesce(?, label), quota_bytes = coalesce(?, quota_bytes), \
         updated_at = ? WHERE id = ?",
    )
    .bind(label.as_deref())
    .bind(quota)
    .bind(state.now())
    .bind(&id[..])
    .execute(&state.db)
    .await?;
    tracing::info!(slot = %uuid_string(&id), label_changed = label.is_some(), quota = ?quota, "admin: slot changed");
    if quota.is_some()
        && let Some(m) = &state.managed
    {
        super::enforce(&state, m, &id).await;
    }
    let row = slot_or_404(&state, &id).await?;
    Ok(Json(row.to_json()).into_response())
}

async fn regenerate_invite(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Response> {
    let m = managed(&state)?;
    let id = path_id(&id)?;
    let row = slot_or_404(&state, &id).await?;
    if row.account_id.is_some() || row.claimed_at.is_some() {
        return Err(ApiError::new(StatusCode::CONFLICT, "already_claimed"));
    }
    if row.state != "ready" {
        return Err(ApiError::new(StatusCode::CONFLICT, "slot_not_ready")
            .with_detail(format!("the slot is {}", row.state)));
    }
    let code = super::regenerate_invite(&state, &m, &id).await.map_err(|e| e.api_error())?;
    tracing::info!(slot = %uuid_string(&id), "admin: invite regenerated");
    let row = slot_or_404(&state, &id).await?;
    Ok(Json(json!({"invite_code": code, "slot": row.to_json()})).into_response())
}

async fn measure_slot(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Response> {
    let m = managed(&state)?;
    let id = path_id(&id)?;
    let row = slot_or_404(&state, &id).await?;
    if !matches!(row.state.as_str(), "ready" | "claimed") {
        return Err(ApiError::new(StatusCode::CONFLICT, "slot_not_ready")
            .with_detail(format!("the slot is {}", row.state)));
    }
    let (s, mm) = (state.clone(), m.clone());
    if let Err(e) = detached(async move { super::measure_slot(&s, &mm, &id).await }).await? {
        return Err(match e {
            super::SlotError::Ssh(e) => {
                ApiError::new(StatusCode::BAD_GATEWAY, "measure_failed").with_detail(e.to_string())
            }
            other => other.api_error(),
        });
    }
    let row = slot_or_404(&state, &id).await?;
    Ok(Json(row.to_json()).into_response())
}

async fn retry_slot(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<String>,
) -> ApiResult<Response> {
    let m = managed(&state)?;
    let id = path_id(&id)?;
    let row = slot_or_404(&state, &id).await?;
    // `provisioning` that has not moved for STUCK_AFTER_SECS was interrupted (a restart, or an
    // older server that cancelled the work when the panel's request was cut off): retry it too.
    let updated_at: i64 = sqlx::query_scalar("SELECT updated_at FROM managed_slots WHERE id = ?")
        .bind(&id[..])
        .fetch_one(&state.db)
        .await?;
    let stuck = row.state == "provisioning" && state.now() - updated_at >= STUCK_AFTER_SECS;
    if row.state != "error" && !stuck {
        return Err(ApiError::new(StatusCode::CONFLICT, "slot_not_in_error")
            .with_detail(format!("the slot is {}", row.state)));
    }
    sqlx::query("UPDATE managed_slots SET state = 'provisioning', updated_at = ? WHERE id = ?")
        .bind(state.now())
        .bind(&id[..])
        .execute(&state.db)
        .await?;
    tracing::info!(slot = %uuid_string(&id), "admin: retrying provisioning");
    let (s, mm) = (state.clone(), m.clone());
    let code = detached(async move { super::provision(&s, &mm, &id).await })
        .await?
        .map_err(|e| e.api_error())?;
    let row = slot_or_404(&state, &id).await?;
    Ok(Json(json!({"slot": row.to_json(), "invite_code": code})).into_response())
}

/// `DELETE /admin/v1/slots/{id}` body.
#[derive(Debug, Deserialize)]
struct DeleteBody {
    confirm_label: String,
}

/// How long the admin's Delete waits for the removal before it answers `202`.
const DELETE_WAIT: Duration = Duration::from_secs(60);

/// `DELETE /admin/v1/slots/{id}`: the same removal as an account deletion (the slot's data, its
/// sub-account, then the row) through the background job. Answers 200 `{"deleted":true}` when it
/// finished within [`DELETE_WAIT`], otherwise 202 `{"deleted":false,"slot":Slot}` (state
/// `deleting` with the next attempt, or `delete_failed`). A slot in `delete_failed` can be
/// deleted again: that starts a new round of attempts.
async fn delete_slot(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<String>,
    ApiJson(body): ApiJson<DeleteBody>,
) -> ApiResult<Response> {
    let m = managed(&state)?;
    let id = path_id(&id)?;
    let row = slot_or_404(&state, &id).await?;
    if body.confirm_label != row.label {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "confirm_mismatch")
            .with_detail("confirm_label must repeat the slot's label exactly"));
    }
    if !super::request_removal(&state, &m, &id).await? {
        return Err(ApiError::not_found());
    }
    tracing::info!(slot = %uuid_string(&id), was = %row.state, "admin: slot removal requested");
    let (s, mm) = (state.clone(), m.clone());
    // Detached: the removal finishes (or records its failure) even if the panel gives up.
    let attempt = tokio::spawn(async move { super::remove_slot(&s, &mm, &id).await });
    let _ = tokio::time::timeout(DELETE_WAIT, attempt).await;
    match super::load_slot(&state.db, &id).await? {
        None => Ok(Json(json!({"deleted": true, "directory_left": null})).into_response()),
        Some(row) => Ok((
            StatusCode::ACCEPTED,
            Json(json!({"deleted": false, "directory_left": null, "slot": row.to_json()})),
        )
            .into_response()),
    }
}
