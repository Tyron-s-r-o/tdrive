// SPDX-License-Identifier: AGPL-3.0-or-later
//! The share listener: the public API and the static viewer, on their
//! own address behind the share host's TLS proxy. Never on the main API (which answers these
//! paths `404`).
//!
//! - `GET /v1/s/{id}`: status; `GET /v1/s/{id}/o/{name}`: ciphertext (single `Range`), streamed
//!   from the box with back-pressure; `POST /v1/s/{id}/report`: always `202` when well-formed.
//! - Auth: `Authorization: TDShare <access token>`. Unknown id, missing, malformed and wrong token
//!   all give the identical `404 not_found`; the comparison runs against a dummy hash for an
//!   unknown id, in constant time.
//! - `/p/{id}`, `/f/{id}`, `/assets/*`, `/sw.js`, `/robots.txt`, the optional AASA file.
//!
//! Log lines carry route templates, statuses and the daily `share=` / `acct=` tags, never the
//! share id, object names, tokens, `Range` values or query strings.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, OriginalUri, Request, State};
use axum::http::header::{
    ACCEPT_RANGES, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, COOKIE, RANGE,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures_util::StreamExt;
use futures_util::stream::FuturesOrdered;
use serde::Deserialize;
use serde_json::json;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tower::ServiceBuilder;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::sensitive_headers::SetSensitiveRequestHeadersLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::{DefaultOnFailure, DefaultOnResponse, TraceLayer};
use tracing::Level;

use super::limits::{StreamHandle, StreamPermit};
use super::sftp_read::{self, ConnUse, FileHandle, READ_CHUNK, READ_DEPTH};
use super::{ShareRow, ShareState, Shares, share_tag};
use crate::api::ClientIp;
use crate::error::ApiError;
use crate::{AppState, telemetry};

/// Kills the TCP connection a request came on (the min-send-rate watchdog uses it for readers
/// that stopped reading, whose body stream is no longer polled).
#[derive(Debug, Clone)]
pub struct ConnKill(pub CancellationToken);

/// A stand-in for `access_hash` when the id is unknown, so both paths do the same work.
const DUMMY_HASH: [u8; 32] = [0x5a; 32];

/// The public API's header set. No CORS headers at all.
const API_HEADERS: &[(&str, &str)] = &[
    ("cache-control", "no-store"),
    ("x-content-type-options", "nosniff"),
    ("cross-origin-resource-policy", "same-origin"),
    ("referrer-policy", "no-referrer"),
];

/// The share listener's router.
pub fn router(state: AppState) -> Router {
    let log_ip = state.config.log.log_client_ip;
    let timeout = Duration::from_secs(state.config.server.request_timeout_secs);
    Router::new()
        .route("/v1/s/{id}", get(status).head(method_not_allowed).options(method_not_allowed))
        .route(
            "/v1/s/{id}/o/{name}",
            get(object).head(method_not_allowed).options(method_not_allowed),
        )
        .route("/v1/s/{id}/report", post(report).options(method_not_allowed))
        .route("/p/{id}", get(page))
        .route("/p/{id}/", get(page))
        .route("/f/{id}", get(page))
        .route("/f/{id}/", get(page))
        .route("/assets/{*path}", get(asset))
        .route("/sw.js", get(service_worker))
        .route("/source", get(source))
        .route("/robots.txt", get(|| async { super::static_files::robots() }))
        .route("/.well-known/apple-app-site-association", get(aasa))
        .route("/.well-known/assetlinks.json", get(assetlinks))
        .route("/a/{id}", get(|| async { super::static_files::invite_page() }))
        // Shared-folder invites (`/f/` is the file share link).
        .route("/s/{id}", get(|| async { super::static_files::folder_invite_page() }))
        .fallback(fallback)
        .layer(
            ServiceBuilder::new()
                .layer(SetSensitiveRequestHeadersLayer::new([AUTHORIZATION, COOKIE, RANGE]))
                .layer(
                    TraceLayer::new_for_http()
                        .make_span_with(move |req: &Request| telemetry::request_span(req, log_ip))
                        .on_response(DefaultOnResponse::new().level(Level::INFO))
                        .on_failure(DefaultOnFailure::new().level(Level::ERROR)),
                )
                .layer(CatchPanicLayer::custom(|_| {
                    tracing::error!("share request handler panicked");
                    ApiError::internal().into_response()
                }))
                .layer(middleware::from_fn(headers_and_metrics))
                // The handler must produce the response head in time; streamed ciphertext bodies
                // are not limited by it (they have the minimum send rate instead).
                .layer(TimeoutLayer::with_status_code(StatusCode::SERVICE_UNAVAILABLE, timeout))
                .layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .with_state(state)
}

/// Public API responses get [`API_HEADERS`], everything else the viewer's header set; both get a
/// metric by route template and status.
async fn headers_and_metrics(request: Request, next: Next) -> Response {
    let route = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map_or_else(|| "<unmatched>".to_owned(), |m| m.as_str().to_owned());
    let api = request.uri().path().starts_with("/v1/");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    if api {
        for (name, value) in API_HEADERS {
            headers.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
        }
        for cors in ["access-control-allow-origin", "access-control-allow-methods", "allow"] {
            headers.remove(cors);
        }
    } else {
        super::static_files::add_viewer_headers(headers);
    }
    headers.remove("set-cookie");
    crate::metrics::share_request(&route, response.status().as_u16());
    response
}

/// `/source`: to the server's source code (`server.source_url`; AGPL-3.0, section 13). The pages
/// link here, so the static viewer needs no configuration.
async fn source(State(state): State<AppState>) -> Response {
    axum::response::Redirect::temporary(&state.config.server.source_url).into_response()
}

async fn method_not_allowed() -> Response {
    ApiError::new(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed").into_response()
}

async fn fallback(OriginalUri(uri): OriginalUri) -> Response {
    if uri.path().starts_with("/v1/") { not_found() } else { super::static_files::not_found() }
}

/// The one answer for an unknown id and every token failure.
fn not_found() -> Response {
    ApiError::not_found().into_response()
}

fn object_not_found() -> Response {
    ApiError::new(StatusCode::NOT_FOUND, "object_not_found").into_response()
}

fn status_body(status: StatusCode, body: &serde_json::Value) -> Response {
    let mut r = (status, axum::Json(body)).into_response();
    r.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

fn state_response(st: &ShareState) -> Option<Response> {
    match st {
        ShareState::Active => None,
        ShareState::Removed(reason) => Some(status_body(
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
            &json!({"status": "removed", "reason": reason}),
        )),
        other => Some(status_body(StatusCode::GONE, &json!({"status": other.as_str()}))),
    }
}

/// `Authorization: TDShare <43 base64url>` → the 32 token bytes.
fn presented_token(headers: &HeaderMap) -> Option<[u8; 32]> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let token = value.strip_prefix("TDShare ")?;
    if token.len() != 43 {
        return None;
    }
    crate::crypto::unb64(token).and_then(|b| <[u8; 32]>::try_from(b).ok())
}

/// `/v1/s/<id>` or `/v1/s/<id>/o/<name>` from the raw path (no percent-decoding: valid ids and
/// names never need it).
fn split_path(path: &str) -> (Option<&str>, Option<&str>) {
    let rest = path.strip_prefix("/v1/s/").unwrap_or_default();
    match rest.split_once('/') {
        None => (Some(rest), None),
        Some((id, tail)) => (Some(id), tail.strip_prefix("o/")),
    }
}

/// Whether a request names an object (the object route) and which.
#[derive(Debug, Clone, Copy)]
enum ObjectName<'a> {
    /// The status route.
    None,
    /// The object route: the name from the path, if any.
    Requested(Option<&'a str>),
}

/// Steps 1–5 of the share link protocol: per-IP limit, grammar, lookup and constant-time token
/// comparison, state, per-share limit.
#[allow(clippy::result_large_err)]
async fn authorize(
    state: &AppState,
    shares: &Shares,
    ip: ClientIp,
    headers: &HeaderMap,
    id: Option<&str>,
    object_name: ObjectName<'_>,
) -> Result<ShareRow, Response> {
    shares
        .rates
        .ip
        .check(&ip.key("share-ip"), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0).into_response())?;
    let id = id.and_then(super::parse_share_id).ok_or_else(not_found)?;
    if let ObjectName::Requested(name) = object_name
        && !name.is_some_and(tcore_share::names::is_servable_name)
    {
        return Err(not_found());
    }
    let token = presented_token(headers);
    let presented = crate::crypto::sha256(&token.unwrap_or([0; 32]));
    let row =
        ShareRow::load(&state.db, &id).await.map_err(|e| ApiError::from(e).into_response())?;
    let expected = row.as_ref().map_or(&DUMMY_HASH[..], |r| r.access_hash.as_slice());
    let matches = crate::crypto::ct_eq(&presented, expected);
    let row = match row {
        Some(r) if matches && token.is_some() => r,
        _ => return Err(not_found()),
    };
    if let Some(r) = state_response(&row.state(state.now())) {
        return Err(r);
    }
    shares
        .rates
        .share
        .check(&crate::ratelimit::rate_key("share-requests", &row.id), 1.0)
        .map_err(|r| ApiError::rate_limited(r.0).into_response())?;
    Ok(row)
}

/// `GET /v1/s/{id}`.
async fn status(
    State(state): State<AppState>,
    ip: ClientIp,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let Some(shares) = state.shares.clone() else { return not_found() };
    let (id, _) = split_path(uri.path());
    let row = match authorize(&state, &shares, ip, &headers, id, ObjectName::None).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    tracing::info!(share = %share_tag(&state, &row.id), acct = %state.acct_tag(&row.account_id), "share status");
    status_body(
        StatusCode::OK,
        &json!({"status": "active", "kind": row.kind.as_str(), "expires_at": row.expires_at, "manifest": row.manifest_name}),
    )
}

/// The parsed `Range` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeReq {
    /// No (usable) `Range`: the whole object, `200`.
    Full,
    /// One satisfiable range, inclusive: `206`.
    Part(u64, u64),
    /// More than one range, or an unsatisfiable one: `416`.
    Unsatisfiable,
}

/// Parses `Range` for an object of `size` bytes: a single `bytes=a-b`,
/// `bytes=a-` or `bytes=-n`. Several ranges or an unsatisfiable one are `416`; a header of
/// another unit or syntax is ignored (RFC 9110 §14.2).
#[must_use]
pub fn parse_range(values: &[&str], size: u64) -> RangeReq {
    match values {
        [] => return RangeReq::Full,
        [_] => {}
        _ => return RangeReq::Unsatisfiable,
    }
    let Some(spec) = values[0].trim().strip_prefix("bytes=") else { return RangeReq::Full };
    if spec.contains(',') {
        return RangeReq::Unsatisfiable;
    }
    let Some((a, b)) = spec.trim().split_once('-') else { return RangeReq::Full };
    let num = |s: &str| {
        (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
    };
    match (a.trim(), b.trim()) {
        ("", n) => match num(n) {
            Some(0) => RangeReq::Unsatisfiable,
            Some(n) if size > 0 => RangeReq::Part(size.saturating_sub(n), size - 1),
            Some(_) => RangeReq::Unsatisfiable,
            None => RangeReq::Full,
        },
        (a, "") => match num(a) {
            Some(a) if a < size => RangeReq::Part(a, size - 1),
            Some(_) => RangeReq::Unsatisfiable,
            None => RangeReq::Full,
        },
        (a, b) => match (num(a), num(b)) {
            (Some(a), Some(b)) if a <= b && a < size => RangeReq::Part(a, b.min(size - 1)),
            (Some(_), Some(_)) => RangeReq::Unsatisfiable,
            _ => RangeReq::Full,
        },
    }
}

/// `GET /v1/s/{id}/o/{name}`: steps 1–7 of the share link protocol, then the bytes.
#[allow(clippy::too_many_lines)]
async fn object(
    State(state): State<AppState>,
    ip: ClientIp,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    kill: Option<axum::Extension<ConnKill>>,
) -> Response {
    let Some(shares) = state.shares.clone() else { return not_found() };
    let (id, name) = split_path(uri.path());
    let row = match authorize(&state, &shares, ip, &headers, id, ObjectName::Requested(name)).await
    {
        Ok(r) => r,
        Err(r) => return r,
    };
    let name = name.unwrap_or_default();
    let tag = share_tag(&state, &row.id);
    let acct = state.acct_tag(&row.account_id);
    // Step 5: concurrent streams (valid token only).
    let permit = match shares.streams.acquire(row.id, row.account_id, ip.key("share-streams")) {
        Ok(p) => p,
        Err(limit) => {
            crate::metrics::rate_limited(match limit {
                super::limits::StreamLimit::Share => "share_streams_share",
                super::limits::StreamLimit::Account => "share_streams_account",
                super::limits::StreamLimit::Ip => "share_streams_ip",
            });
            return ApiError::rate_limited(5).into_response();
        }
    };
    // Step 6: daily egress, reader.
    let day = state.clock.today();
    shares.egress.load_account(&state.db, &row.account_id, day).await;
    if let Some(limit) = shares.egress.exceeded(&row.account_id, &row.id, day) {
        crate::metrics::share_egress_refused(limit.as_str());
        tracing::info!(share = %tag, acct = %acct, limit = limit.as_str(), "share egress limit reached");
        return ApiError::new(StatusCode::TOO_MANY_REQUESTS, "share_egress_exceeded")
            .with_retry_after(crate::gateway::secs_to_next_utc_day(state.now()))
            .into_response();
    }
    let reader = match super::reader::load(&state, &shares, &row.account_id).await {
        Ok(Some(r)) if r.verified_at.is_some() => r,
        Ok(_) => {
            return ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "share_unavailable")
                .with_retry_after(300)
                .into_response();
        }
        Err(e) => return e.into_response(),
    };
    // Step 7: only the registered m- name; a regular file only.
    if name.starts_with("m-") && name != row.manifest_name {
        return object_not_found();
    }
    let Some(path) = sftp_read::object_path(&reader.target.shares_dir, &row.id, name) else {
        return object_not_found();
    };
    let unavailable = |e: &sftp_read::Error| {
        tracing::info!(share = %tag, acct = %acct, class = e.code(), "share object: storage unavailable");
        crate::metrics::share_sftp_failure(e.code());
        ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "storage_unavailable")
            .with_retry_after(30)
            .into_response()
    };
    let conn = match shares.pool.get(&row.account_id, &reader.target).await {
        Ok(c) => c,
        Err(e) => return unavailable(&e),
    };
    let meta = match conn.lstat(&path).await {
        Ok(Some(m)) if m.kind == sftp_read::FileKind::Regular => m,
        Ok(_) => return object_not_found(),
        Err(e) => return unavailable(&e),
    };
    let ranges: Vec<&str> = headers.get_all(RANGE).iter().filter_map(|v| v.to_str().ok()).collect();
    let (status, start, end) = match parse_range(&ranges, meta.size) {
        RangeReq::Full => (StatusCode::OK, 0, meta.size),
        RangeReq::Part(a, b) => (StatusCode::PARTIAL_CONTENT, a, b + 1),
        RangeReq::Unsatisfiable => {
            let mut r = ApiError::new(StatusCode::RANGE_NOT_SATISFIABLE, "range_not_satisfiable")
                .into_response();
            if let Ok(v) = HeaderValue::from_str(&format!("bytes */{}", meta.size)) {
                r.headers_mut().insert(CONTENT_RANGE, v);
            }
            return r;
        }
    };
    let file = match conn.open_read(&path).await {
        Ok(f) => f,
        Err(sftp_read::Error::NotFound) => return object_not_found(),
        Err(e) => return unavailable(&e),
    };
    tracing::info!(share = %tag, acct = %acct, "share object stream");
    let handle = shares.registry.register(row.id, row.account_id);
    let ctx = Arc::new(StreamCtx {
        state: state.clone(),
        shares: shares.clone(),
        account: row.account_id,
        share: row.id,
        day,
        sent: AtomicU64::new(0),
        started: Instant::now(),
        tag,
        acct,
    });
    let done = CancellationToken::new();
    spawn_watchdog(ctx.clone(), handle.token.clone(), done.clone(), kill.map(|k| k.0.0));
    crate::metrics::share_streams(1);
    let streamer = Streamer {
        conn,
        file: Some(file),
        next_req: start,
        end,
        inflight: FuturesOrdered::new(),
        ctx,
        since_recheck: 0,
        stop: None,
        finished: false,
        gap: None,
        _permit: permit,
        handle,
        _done: done.drop_guard(),
    };
    let stream = futures_util::stream::unfold(streamer, |mut s| async move {
        s.next_chunk().await.map(|item| (item, s))
    });
    let mut response = Response::new(Body::from_stream(stream));
    *response.status_mut() = status;
    let h = response.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    h.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert(CONTENT_LENGTH, HeaderValue::from(end - start));
    if status == StatusCode::PARTIAL_CONTENT
        && let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{}/{}", end - 1, meta.size))
    {
        h.insert(CONTENT_RANGE, v);
    }
    response
}

/// What a stream shares with its watchdog.
struct StreamCtx {
    state: AppState,
    shares: Arc<Shares>,
    account: [u8; 16],
    share: [u8; 16],
    day: i64,
    sent: AtomicU64,
    started: Instant,
    tag: String,
    acct: String,
}

type ReadFuture =
    std::pin::Pin<Box<dyn Future<Output = (u64, u32, Result<Vec<u8>, sftp_read::Error>)> + Send>>;

/// One ciphertext response: reads only the requested range, at most [`READ_DEPTH`] ×
/// [`READ_CHUNK`] (1 MiB) in flight, and only as fast as the client takes it (the body stream is
/// polled by hyper when it can write).
struct Streamer {
    conn: ConnUse,
    file: Option<FileHandle>,
    next_req: u64,
    end: u64,
    inflight: FuturesOrdered<ReadFuture>,
    ctx: Arc<StreamCtx>,
    since_recheck: u64,
    stop: Option<&'static str>,
    finished: bool,
    /// The rest of a read the box answered short: read next, before the reads behind it.
    gap: Option<(u64, u32)>,
    _permit: StreamPermit,
    handle: StreamHandle,
    _done: tokio_util::sync::DropGuard,
}

fn abort(reason: &'static str) -> std::io::Error {
    std::io::Error::other(reason)
}

impl Streamer {
    fn fill(&mut self) {
        while self.inflight.len() < READ_DEPTH && self.next_req < self.end {
            let len = u32::try_from((self.end - self.next_req).min(u64::from(READ_CHUNK)))
                .unwrap_or(READ_CHUNK);
            let offset = self.next_req;
            let conn: Arc<sftp_read::Conn> = (*self.conn).clone();
            let Some(file) = self.file.clone() else { return };
            self.inflight.push_back(Box::pin(async move {
                let r = conn.read(&file, offset, len).await;
                (offset, len, r)
            }));
            self.next_req += u64::from(len);
        }
    }

    async fn next_chunk(&mut self) -> Option<Result<Bytes, std::io::Error>> {
        if self.finished {
            return None;
        }
        if let Some(reason) = self.stop {
            self.finish(reason);
            return Some(Err(abort(reason)));
        }
        let next = if let Some((offset, len)) = self.gap.take() {
            let conn: Arc<sftp_read::Conn> = (*self.conn).clone();
            let Some(file) = self.file.clone() else {
                self.finish("stopped");
                return Some(Err(abort("stopped")));
            };
            tokio::select! {
                biased;
                () = self.handle.token.cancelled() => None,
                r = conn.read(&file, offset, len) => Some((offset, len, r)),
            }
        } else {
            self.fill();
            if self.inflight.is_empty() {
                self.finish("complete");
                return None;
            }
            tokio::select! {
                biased;
                () = self.handle.token.cancelled() => None,
                r = self.inflight.next() => r,
            }
        };
        let Some((offset, len, result)) = next else {
            self.finish("stopped");
            return Some(Err(abort("stopped")));
        };
        let data = match result {
            Ok(d) if d.is_empty() => {
                self.finish("truncated");
                return Some(Err(abort("truncated")));
            }
            Ok(d) => d,
            Err(e) => {
                crate::metrics::share_sftp_failure(e.code());
                self.finish("storage_error");
                return Some(Err(abort("storage error")));
            }
        };
        let n = data.len() as u64;
        if n < u64::from(len) {
            // A short read: its rest is read next; the reads behind it stay in flight (dropping
            // them made every read after a short one wait a full round trip).
            let rest = u32::try_from(u64::from(len) - n).unwrap_or(0);
            self.gap = Some((offset + n, rest));
        }
        let c = &self.ctx;
        c.shares.egress.add(&c.account, &c.share, c.day, n);
        c.sent.fetch_add(n, Ordering::Relaxed);
        crate::metrics::share_bytes_sent(n);
        if c.shares.egress.exceeded(&c.account, &c.share, c.day).is_some() {
            self.stop = Some("egress_limit");
        }
        self.since_recheck += n;
        if self.since_recheck >= c.shares.config.recheck_bytes {
            self.since_recheck = 0;
            if !still_active(&c.state, &c.share).await {
                self.stop = Some("no_longer_active");
            }
        }
        Some(Ok(Bytes::from(data)))
    }

    fn finish(&mut self, outcome: &'static str) {
        if self.finished {
            return;
        }
        self.finished = true;
        self.inflight = FuturesOrdered::new();
        if let Some(file) = self.file.take() {
            let conn: Arc<sftp_read::Conn> = (*self.conn).clone();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move { conn.close(file).await });
            }
        }
        crate::metrics::share_streams(-1);
        tracing::info!(
            share = %self.ctx.tag,
            acct = %self.ctx.acct,
            bytes = self.ctx.sent.load(Ordering::Relaxed),
            outcome,
            "share object stream ended"
        );
    }
}

impl Drop for Streamer {
    fn drop(&mut self) {
        self.finish("client_gone");
    }
}

/// Whether the share is still served (re-check while streaming). A database error keeps serving.
async fn still_active(state: &AppState, share: &[u8; 16]) -> bool {
    match ShareRow::load(&state.db, share).await {
        Ok(Some(row)) => row.state(state.now()) == ShareState::Active,
        Ok(None) => false,
        Err(_) => true,
    }
}

/// Every second: after the grace period the response must average `min_send_rate`, or its
/// connection is closed (a reader that stopped reading no longer polls the body, so only closing
/// the connection frees its slot). Every `recheck_secs` the share's state is re-checked, also for
/// a stalled stream.
fn spawn_watchdog(
    ctx: Arc<StreamCtx>,
    stream: CancellationToken,
    done: CancellationToken,
    kill: Option<CancellationToken>,
) {
    let tasks = ctx.state.tasks.clone();
    tasks.spawn(async move {
        let c = &ctx.shares.config;
        let grace = Duration::from_secs(c.min_send_rate_grace_secs);
        let recheck = Duration::from_secs(c.recheck_secs);
        let mut last_check = Instant::now();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.tick().await;
        let stop = |why: &'static str| {
            tracing::info!(share = %ctx.tag, acct = %ctx.acct, reason = why, "share object stream closed");
            stream.cancel();
            if let Some(k) = &kill {
                k.cancel();
            }
        };
        loop {
            tokio::select! {
                () = done.cancelled() => break,
                () = stream.cancelled() => {
                    // Revoke, takedown or deletion: the body may not be polled, so close the
                    // connection as well.
                    if let Some(k) = &kill { k.cancel(); }
                    break;
                }
                _ = tick.tick() => {}
            }
            let elapsed = ctx.started.elapsed();
            #[allow(clippy::cast_precision_loss)]
            let rate = ctx.sent.load(Ordering::Relaxed) as f64 / elapsed.as_secs_f64().max(0.001);
            #[allow(clippy::cast_precision_loss)]
            if elapsed >= grace && rate < c.min_send_rate as f64 {
                crate::metrics::share_slow_stream();
                stop("min_send_rate");
                break;
            }
            if last_check.elapsed() >= recheck {
                last_check = Instant::now();
                if !still_active(&ctx.state, &ctx.share).await {
                    stop("no_longer_active");
                    break;
                }
            }
        }
    });
}

/// `POST /v1/s/{id}/report` body.
#[derive(Debug, Deserialize)]
struct ReportBody {
    category: String,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    contact: Option<String>,
}

/// `POST /v1/s/{id}/report`: `202 {}` for every well-formed report, whether or not the id exists,
/// the token is valid or the share's cap is reached (no oracle). Stored and mailed in the
/// background; text and contact are never logged.
async fn report(
    State(state): State<AppState>,
    ip: ClientIp,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(shares) = state.shares.clone() else { return not_found() };
    if let Err(r) = shares.rates.reports_ip.check(&ip.key("share-reports"), 1.0) {
        return ApiError::rate_limited(r.0).into_response();
    }
    let json_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
    if !json_type {
        return ApiError::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type")
            .with_detail("expected Content-Type: application/json")
            .into_response();
    }
    let Ok(r) = serde_json::from_slice::<ReportBody>(&body) else {
        return ApiError::invalid_request("malformed report").into_response();
    };
    if !super::REPORT_CATEGORIES.contains(&r.category.as_str())
        || r.text.as_ref().is_some_and(|t| t.len() > 2000)
        || r.contact.as_ref().is_some_and(|c| c.len() > 254)
    {
        return ApiError::invalid_request("category, text (≤ 2000 bytes) or contact (≤ 254 bytes)")
            .into_response();
    }
    if let Err(ra) =
        shares.rates.reports_global.check(&crate::ratelimit::rate_key("share-reports", b"all"), 1.0)
    {
        return ApiError::rate_limited(ra.0).into_response();
    }
    let id = split_path(uri.path()).0.and_then(super::parse_share_id);
    let token = presented_token(&headers);
    let s = state.clone();
    state.tasks.spawn(async move {
        if let Some(id) = id {
            store_report(&s, &shares, id, token, r).await;
        }
    });
    (StatusCode::ACCEPTED, axum::Json(json!({}))).into_response()
}

async fn store_report(
    state: &AppState,
    shares: &Shares,
    id: [u8; 16],
    token: Option<[u8; 32]>,
    r: ReportBody,
) {
    let Ok(Some(row)) = ShareRow::load(&state.db, &id).await else { return };
    let token_valid =
        token.is_some_and(|t| crate::crypto::ct_eq(&crate::crypto::sha256(&t), &row.access_hash));
    let text = r.text.as_deref().filter(|t| !t.is_empty());
    let contact = r.contact.as_deref().filter(|c| !c.is_empty());
    // One statement, so concurrent reports cannot pass the cap together. Reports with and
    // without the link's token have separate caps, so junk sent without the link cannot use up
    // the room of reports from people who hold it.
    let result = sqlx::query(
        "INSERT INTO share_reports (share_id, created_at, category, text, contact, token_valid) \
         SELECT ?1, ?2, ?3, ?4, ?5, ?6 WHERE \
         (SELECT count(*) FROM share_reports WHERE share_id = ?1 AND token_valid = ?6) < ?7",
    )
    .bind(&id[..])
    .bind(state.now())
    .bind(&r.category)
    .bind(text.map(super::redact_link_keys))
    .bind(contact)
    .bind(i64::from(token_valid))
    .bind(super::REPORTS_PER_SHARE)
    .execute(&state.db)
    .await;
    match result {
        Ok(done) if done.rows_affected() == 1 => {}
        Ok(_) => {
            // The share's cap is reached: dropped, but the operator hears of it (hourly digest).
            shares.reports_waiting.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(share = %share_tag(state, &id), "share report dropped: the share's report cap is reached");
            return;
        }
        Err(_) => {
            tracing::warn!("share report not stored (database error)");
            return;
        }
    }
    crate::metrics::share_report();
    tracing::info!(report = %r.category, share = %share_tag(state, &id), "share report received");
    let Some(to) = shares.config.report_email.clone() else { return };
    if shares
        .rates
        .report_mails
        .check(&crate::ratelimit::rate_key("share-report-mail", b"all"), 1.0)
        .is_err()
    {
        shares.reports_waiting.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let share_id = super::share_id_text(&id);
    state.mail.enqueue(crate::mail::OutgoingMail {
        to,
        subject: format!("Share link report: {} ({})", share_tag(state, &id), r.category),
        body: format!(
            "A share link was reported.\n\nShare id: {share_id}\nCategory: {}\nCame with the link's valid access token: {}\n\
             \nText (as written; may contain the full link, which opens the content):\n{}\n\nContact: {}\n\n\
             Take it down: tdrive-server shares disable {share_id} --reason <code>\n\
             All reports: tdrive-server shares reports --share {share_id}\n",
            r.category,
            if token_valid { "yes" } else { "no" },
            text.unwrap_or("(none)"),
            contact.unwrap_or("(none)"),
        ),
        kind: crate::mail::MailKind::ShareReport,
    });
}

/// The hourly digest: how many reports arrived beyond `report_mails_per_hour`.
pub fn send_report_digest(state: &AppState, shares: &Shares) {
    let waiting = shares.reports_waiting.swap(0, Ordering::Relaxed);
    let Some(to) = shares.config.report_email.clone() else { return };
    if waiting == 0 {
        return;
    }
    state.mail.enqueue(crate::mail::OutgoingMail {
        to,
        subject: format!("Share link reports: {waiting} more waiting"),
        body: format!(
            "{waiting} share link reports arrived in the last hour beyond the mail limit \
             (shares.report_mails_per_hour). List them with: tdrive-server shares reports --since 1\n"
        ),
        kind: crate::mail::MailKind::ShareReport,
    });
}

async fn page(State(state): State<AppState>) -> Response {
    match &state.shares {
        Some(s) => super::static_files::index(&s.config.viewer_dir).await,
        None => super::static_files::not_found(),
    }
}

async fn service_worker(State(state): State<AppState>) -> Response {
    match &state.shares {
        Some(s) => super::static_files::service_worker(&s.config.viewer_dir).await,
        None => super::static_files::not_found(),
    }
}

async fn asset(State(state): State<AppState>, OriginalUri(uri): OriginalUri) -> Response {
    let Some(s) = &state.shares else { return super::static_files::not_found() };
    let path = uri.path().strip_prefix("/assets/").unwrap_or_default();
    let versioned = uri.query().is_some_and(|q| q.split('&').any(|p| p.starts_with("v=")));
    super::static_files::asset(&s.config.viewer_dir, path, versioned).await
}

async fn aasa(State(state): State<AppState>) -> Response {
    match &state.shares {
        Some(s) => super::static_files::aasa(s.config.aasa_file.as_deref()).await,
        None => super::static_files::not_found(),
    }
}

async fn assetlinks(State(state): State<AppState>) -> Response {
    match &state.shares {
        Some(s) => super::static_files::assetlinks(s.config.assetlinks_file.as_deref()).await,
        None => super::static_files::not_found(),
    }
}

/// Serves the share listener until shutdown: at most `shares.connections_max` connections and
/// `connections_per_ip` per socket peer (proxies in `server.trusted_proxies` are exempt: every
/// client comes through them); header timeouts as the main API.
pub async fn serve(listener: TcpListener, state: AppState) {
    use hyper_util::rt::{TokioIo, TokioTimer};
    use tower::ServiceExt;

    let Some(shares) = state.shares.clone() else { return };
    let app = router(state.clone());
    let shutdown = state.shutdown.clone();
    let total = Arc::new(tokio::sync::Semaphore::new(shares.config.connections_max));
    let per_ip: Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>> =
        Arc::default();
    let open = TaskTracker::new();
    let header_timeout = Duration::from_secs(state.config.server.header_read_timeout_secs);
    let body_timeout = Duration::from_secs(state.config.server.body_read_timeout_secs);
    loop {
        let accepted = tokio::select! {
            () = shutdown.cancelled() => break,
            a = listener.accept() => a,
        };
        let Ok((sock, peer)) = accepted else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(permit) = total.clone().try_acquire_owned() else {
            crate::metrics::share_connection_refused();
            drop(sock);
            continue;
        };
        let ip = crate::config::canonical_ip(peer.ip());
        let exempt = state.trusted_proxies.iter().any(|r| r.contains(ip));
        if !exempt {
            let mut map = per_ip.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let n = map.entry(ip).or_default();
            if *n >= shares.config.connections_per_ip {
                drop(map);
                crate::metrics::share_connection_refused();
                drop(sock);
                continue;
            }
            *n += 1;
        }
        let _ = sock.set_nodelay(true);
        let kill = CancellationToken::new();
        let k = kill.clone();
        let service =
            app.clone().map_request(move |req: axum::http::Request<hyper::body::Incoming>| {
                let mut req = req.map(|body| {
                    Body::new(tower_http::timeout::TimeoutBody::new(body_timeout, body))
                });
                req.extensions_mut().insert(axum::extract::ConnectInfo::<SocketAddr>(peer));
                req.extensions_mut().insert(ConnKill(k.clone()));
                req
            });
        let service = hyper_util::service::TowerToHyperService::new(service);
        let shutdown = shutdown.clone();
        let per_ip = per_ip.clone();
        open.spawn(async move {
            let _permit = permit;
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder.timer(TokioTimer::new()).header_read_timeout(header_timeout).keep_alive(true);
            let conn = builder.serve_connection(TokioIo::new(sock), service);
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => {}
                () = kill.cancelled() => {}
                () = shutdown.cancelled() => {
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(Duration::from_secs(5), conn.as_mut()).await;
                }
            }
            if !exempt {
                let mut map = per_ip.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(n) = map.get_mut(&ip) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        map.remove(&ip);
                    }
                }
            }
        });
    }
    drop(listener);
    open.close();
    open.wait().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        let r = |v: &[&str], size| parse_range(v, size);
        assert_eq!(r(&[], 100), RangeReq::Full);
        assert_eq!(r(&["bytes=0-9"], 100), RangeReq::Part(0, 9));
        assert_eq!(r(&["bytes=90-"], 100), RangeReq::Part(90, 99));
        assert_eq!(r(&["bytes=-10"], 100), RangeReq::Part(90, 99));
        assert_eq!(
            r(&["bytes=-1000"], 100),
            RangeReq::Part(0, 99),
            "suffix longer than the object"
        );
        assert_eq!(r(&["bytes=50-1000"], 100), RangeReq::Part(50, 99), "end clamped");
        assert_eq!(r(&["bytes=99-99"], 100), RangeReq::Part(99, 99));
        assert_eq!(r(&["bytes=100-"], 100), RangeReq::Unsatisfiable);
        assert_eq!(r(&["bytes=100-200"], 100), RangeReq::Unsatisfiable);
        assert_eq!(r(&["bytes=10-5"], 100), RangeReq::Unsatisfiable);
        assert_eq!(r(&["bytes=-0"], 100), RangeReq::Unsatisfiable);
        assert_eq!(r(&["bytes=0-1,5-6"], 100), RangeReq::Unsatisfiable, "several ranges");
        assert_eq!(r(&["bytes=0-1", "bytes=2-3"], 100), RangeReq::Unsatisfiable);
        assert_eq!(r(&["bytes=0-"], 0), RangeReq::Unsatisfiable, "empty object");
        assert_eq!(r(&["items=0-1"], 100), RangeReq::Full, "other unit ignored");
        assert_eq!(r(&["bytes=a-b"], 100), RangeReq::Full, "syntax ignored");
        assert_eq!(r(&["bytes=+1-2"], 100), RangeReq::Full);
        assert_eq!(r(&["bytes=18446744073709551616-"], 100), RangeReq::Full, "overflow ignored");
    }

    #[test]
    fn tokens_and_paths() {
        let mut h = HeaderMap::new();
        assert_eq!(presented_token(&h), None);
        let token = crate::crypto::b64(&[7u8; 32]);
        h.insert(AUTHORIZATION, format!("TDShare {token}").parse().unwrap());
        assert_eq!(presented_token(&h), Some([7u8; 32]));
        h.insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
        assert_eq!(presented_token(&h), None);
        h.insert(AUTHORIZATION, format!("TDShare {token}=").parse().unwrap());
        assert_eq!(presented_token(&h), None);
        assert_eq!(split_path("/v1/s/abc"), (Some("abc"), None));
        assert_eq!(split_path("/v1/s/abc/o/t-0"), (Some("abc"), Some("t-0")));
        assert_eq!(split_path("/v1/s/abc/o/"), (Some("abc"), Some("")));
        assert_eq!(split_path("/v1/s/abc/x/t-0"), (Some("abc"), None));
    }
}
