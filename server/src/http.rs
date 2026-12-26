// SPDX-License-Identifier: AGPL-3.0-or-later
//! HTTP surface: `/healthz` plus the `/v1` API, and the separate metrics listener.
//!
//! Every `/v1` endpoint from the HTTP API is routed here so the API surface is
//! visible in one place. The resumable-upload endpoints (`/v1/uploads*`) are served by the
//! gateway's own HTTP/1.1 listener ([`crate::gateway::listener`]); here they answer `421`
//! (`OPTIONS`: `501`).

use std::any::Any;
use std::time::Instant;

use axum::Router;
use axum::extract::{DefaultBodyLimit, MatchedPath, Request, State};
use axum::http::HeaderName;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, COOKIE};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, patch, post, put};
use serde_json::json;
use tokio::net::TcpListener;
use tower::ServiceBuilder;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::sensitive_headers::SetSensitiveRequestHeadersLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::{DefaultOnFailure, DefaultOnResponse, TraceLayer};
use tracing::Level;

use crate::api::{account, auth, devices, export, gateway, meta, ops, pairing, relay};
use crate::error::ApiError;
use crate::{AppState, db, realtime, shares, telemetry};

/// Header carrying `<platform>/<semver>` on every `/v1` request.
pub const CLIENT_HEADER: &str = "tdrive-client";

/// Builds the complete application router.
pub fn router(state: AppState) -> Router {
    let max_body = state.config.server.max_body_bytes;
    let log_ip = state.config.log.log_client_ip;
    Router::new()
        .route("/healthz", get(healthz))
        .nest("/v1", v1(&state))
        .fallback(fallback)
        .layer(
            ServiceBuilder::new()
                // The pairing claim token is a credential too.
                .layer(SetSensitiveRequestHeadersLayer::new([
                    AUTHORIZATION,
                    COOKIE,
                    HeaderName::from_static(pairing::PAIRING_TOKEN_HEADER),
                ]))
                .layer(
                    TraceLayer::new_for_http()
                        .make_span_with(move |req: &Request| telemetry::request_span(req, log_ip))
                        .on_response(DefaultOnResponse::new().level(Level::INFO))
                        .on_failure(DefaultOnFailure::new().level(Level::ERROR)),
                )
                .layer(CatchPanicLayer::custom(panic_response))
                .layer(middleware::from_fn(record_metrics))
                .layer(middleware::from_fn_with_state(state.clone(), refuse_while_draining))
                .layer(middleware::from_fn_with_state(state.clone(), limit_source))
                // Handlers must answer in time (streamed bodies and WebSockets are not
                // affected: their handlers return at once).
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::SERVICE_UNAVAILABLE,
                    std::time::Duration::from_secs(state.config.server.request_timeout_secs),
                ))
                .layer(DefaultBodyLimit::max(max_body)),
        )
        .with_state(state)
}

/// The `/v1` API. Grouped as in the HTTP API.
fn v1(state: &AppState) -> Router<AppState> {
    let ops_body = DefaultBodyLimit::max(state.config.limits.op_request_max_bytes);
    Router::new()
        // 4.1 server metadata
        .route("/meta", get(meta::get))
        // 4.2 signup, login, recovery (no session)
        .route("/auth/signup/start", post(auth::signup_start))
        .route("/auth/signup/verify", post(auth::signup_verify))
        .route("/auth/signup/register", post(auth::signup_register))
        .route("/auth/signup/complete", post(auth::signup_complete))
        .route("/auth/login/start", post(auth::login_start))
        .route("/auth/login/finish", post(auth::login_finish))
        .route("/auth/recovery/start", post(auth::recovery_start))
        .route("/auth/recovery/verify", post(auth::recovery_verify))
        .route("/auth/recovery/register", post(auth::recovery_register))
        .route("/auth/recovery/complete", post(auth::recovery_complete))
        // 4.3 session-bound auth operations
        .route("/auth/reauth/start", post(auth::reauth_start))
        .route("/auth/reauth/finish", post(auth::reauth_finish))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/logout/others", post(auth::logout_others))
        .route("/auth/logout/all", post(auth::logout_all))
        .route("/session", get(account::get_session).delete(crate::web::sessions::end_current))
        // 4.4 account and key material
        .route("/account", get(account::get_account).delete(account::delete_account))
        .route("/account/export", get(export::export))
        .route("/account/key-bundle", get(account::get_key_bundle))
        .route("/account/password/register", post(account::password_register))
        .route("/account/password/complete", post(account::password_complete))
        .route("/account/recovery", put(account::put_recovery))
        .route("/storage-connection", get(account::get_storage).put(account::put_storage))
        // 4.5 devices and push tokens
        .route("/devices", get(devices::list))
        .route("/devices/{device_id}", patch(devices::patch).delete(devices::remove))
        .route(
            "/devices/current/push-tokens/{kind}",
            put(devices::put_push_token).delete(devices::delete_push_token),
        )
        // 4.6 op log and snapshots
        .route("/ops", post(ops::submit).get(ops::fetch).layer(ops_body))
        .route("/ops/head", get(ops::head))
        .route("/snapshots", post(ops::register_snapshot))
        .route("/snapshots/latest", get(ops::latest_snapshot))
        // 4.7 real-time
        .route("/ws", get(realtime::upgrade))
        // 4.8 upload gateway management; the uploads themselves are on the gateway listener.
        .route("/gateway", get(gateway::get).delete(gateway::disable))
        .route("/gateway/enable", post(gateway::enable))
        .route("/gateway/verify", post(gateway::verify))
        .route("/gateway/upload-tokens", post(gateway::upload_token))
        .route("/gateway/uploads", get(gateway::list))
        .route("/gateway/uploads/{upload_id}", axum::routing::delete(gateway::forget))
        .route("/uploads", any(gateway::misdirected))
        .route("/uploads/{upload_id}", any(gateway::misdirected))
        // 5.4 push relay role
        .route("/relay/push", post(relay::wake))
        .route("/relay/key", get(relay::key))
        // managed storage; 503 managed_storage_disabled while off
        .route("/managed-storage", get(crate::managed::api::get))
        .route("/managed-storage/claim", post(crate::managed::api::claim))
        .route("/managed-storage/claim/complete", post(crate::managed::api::complete))
        // 4.11 device pairing by QR code (the TV: claim token; the phone: full device session)
        .route("/pairing/links", post(pairing::create))
        .route("/pairing/links/{link_id}", get(pairing::poll).delete(pairing::cancel))
        .route("/pairing/links/{link_id}/hello", post(pairing::hello))
        .route("/pairing/links/{link_id}/approve", post(pairing::approve))
        .route("/pairing/links/{link_id}/claim", post(pairing::claim))
        .merge(share_routes(state))
        .merge(crate::spaces::routes(state).layer(DefaultBodyLimit::max(
            usize::try_from(crate::spaces::MAX_OBJECT).unwrap_or(usize::MAX) + 64 * 1024,
        )))
        .merge(web_routes(state))
        .layer(middleware::from_fn_with_state(state.clone(), client_gate))
}

/// The web client's routes. Routed only with `web_app.enabled`, so
/// with the feature off every one answers `404` (`/v1/ws?ticket=` then counts as unauthenticated).
fn web_routes(state: &AppState) -> Router<AppState> {
    use crate::web::{box_proxy, reader, webauthn, ws_ticket};
    if state.web.is_none() {
        return Router::new();
    }
    Router::new()
        .route("/web/reader", get(reader::get).post(reader::enable).delete(reader::disable))
        .route("/web/reader/verify", post(reader::verify))
        .route(
            "/box/o/{class}/{name}",
            get(box_proxy::object)
                .head(box_proxy::method_not_allowed)
                .options(box_proxy::method_not_allowed),
        )
        .route("/ws/ticket", post(ws_ticket::issue))
        .route("/web/config", get(crate::web::client_config))
        .merge(webauthn::routes())
}

/// 11.2 share links (owner API). Routed only with `shares.enabled`, so with the feature off every
/// share route answers `404`. The public share API is on the share listener only: `/v1/s/…` is
/// never routed here.
fn share_routes(state: &AppState) -> Router<AppState> {
    if state.shares.is_none() {
        return Router::new();
    }
    Router::new()
        .route(
            "/shares/reader",
            get(shares::reader::get).post(shares::reader::enable).delete(shares::reader::disable),
        )
        .route("/shares/reader/verify", post(shares::reader::verify))
        .route("/shares", get(shares::api::list).post(shares::api::create))
        .route("/shares/{share_id}", patch(shares::api::patch).delete(shares::api::revoke))
}

/// `TDrive-Client: <platform>/<semver>` gate: missing → `400 client_header_required` (unless
/// `accounts.require_client_header = false`), malformed → `400`, below
/// `accounts.min_client_versions` → `426 client_too_old`. Adds `Cache-Control: no-store` and,
/// on authenticated requests, the session's current expiry (`TDrive-Session-Expires`).
async fn client_gate(State(state): State<AppState>, mut request: Request, next: Next) -> Response {
    match request.headers().get(CLIENT_HEADER) {
        Some(value) => {
            let parsed = value.to_str().ok().and_then(|v| v.split_once('/')).and_then(
                |(platform, version)| {
                    crate::api::parse_version(version).map(|v| (platform.to_ascii_lowercase(), v))
                },
            );
            let Some((platform, version)) = parsed else {
                return ApiError::invalid_request(
                    "malformed TDrive-Client header (expected <platform>/<semver>)",
                )
                .into_response();
            };
            if let Some(min) = state
                .config
                .accounts
                .min_client_versions
                .get(&platform)
                .and_then(|m| crate::api::parse_version(m))
                && version < min
            {
                return ApiError::new(StatusCode::UPGRADE_REQUIRED, "client_too_old")
                    .into_response();
            }
        }
        // Browsers cannot set headers on a WebSocket: the web client's ticketed socket
        // (`/v1/ws?ticket=…`) comes without one; every other call it makes
        // carries `TDrive-Client: web/<version>`.
        None if crate::web::ws_ticket::is_ticket_upgrade(&request) => {}
        None if state.config.accounts.require_client_header => {
            return ApiError::new(StatusCode::BAD_REQUEST, "client_header_required")
                .with_detail(
                    "send TDrive-Client: <platform>/<semver>, e.g. TDrive-Client: ios/1.0.0",
                )
                .into_response();
        }
        None => {}
    }
    let slot = crate::api::SessionExpirySlot::default();
    request.extensions_mut().insert(slot.clone());
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.entry(CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    let expires = slot.0.load(std::sync::atomic::Ordering::Relaxed);
    if expires > 0 {
        headers.insert(crate::api::SESSION_EXPIRES_HEADER, HeaderValue::from(expires));
    }
    response
}

/// During shutdown, new requests on still-open connections get `503` + `Retry-After`.
async fn refuse_while_draining(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    if state.shutdown.is_cancelled() {
        return ApiError::unavailable(10).into_response();
    }
    next.run(request).await
}

/// At most `server.connections_per_ip` requests in progress (until the response body has been
/// sent) per client address, as the trusted proxy names it. Direct clients are limited by their
/// connections already.
async fn limit_source(
    State(state): State<AppState>,
    crate::api::ClientIp(ip): crate::api::ClientIp,
    request: Request,
    next: Next,
) -> Response {
    let Some(permit) = state.sources.enter(ip) else {
        crate::metrics::source_refused();
        return ApiError::rate_limited(1).into_response();
    };
    next.run(request).await.map(|body| crate::sending::hold(body, permit))
}

async fn record_metrics(request: Request, next: Next) -> Response {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "<unmatched>".to_owned(), |m| m.as_str().to_owned());
    let started = Instant::now();
    let response = next.run(request).await;
    crate::metrics::http_request(&route, response.status().as_u16(), started.elapsed());
    response
}

async fn healthz(State(state): State<AppState>) -> Response {
    let (status, body) = match db::ping(&state.db).await {
        Ok(()) => (StatusCode::OK, json!({ "status": "ok" })),
        Err(err) => {
            tracing::error!(error = %err, "health check failed: database unavailable");
            (StatusCode::SERVICE_UNAVAILABLE, json!({ "status": "unavailable" }))
        }
    };
    let mut response = (status, axum::Json(body)).into_response();
    response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn fallback() -> ApiError {
    ApiError::not_found()
}

fn panic_response(_panic: Box<dyn Any + Send + 'static>) -> Response {
    // The panic payload may contain request data; do not echo or log it verbatim.
    tracing::error!("request handler panicked");
    ApiError::internal().into_response()
}

/// Serves `GET /metrics` (Prometheus text format) on its own listener until shutdown.
pub fn spawn_metrics(listener: TcpListener, state: AppState) {
    let shutdown = state.shutdown.clone();
    let tasks = state.tasks.clone();
    let app = Router::new().route("/metrics", get(metrics_handler)).with_state(state);
    tasks.spawn(async move {
        if let Err(err) =
            axum::serve(listener, app).with_graceful_shutdown(shutdown.cancelled_owned()).await
        {
            tracing::error!(error = %err, "metrics listener failed");
        }
    });
}

async fn metrics_handler(State(state): State<AppState>) -> Response {
    (
        [(axum::http::header::CONTENT_TYPE, HeaderValue::from_static("text/plain; version=0.0.4"))],
        crate::metrics::render(&state.db),
    )
        .into_response()
}
