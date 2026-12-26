// SPDX-License-Identifier: AGPL-3.0-or-later
//! `GET /v1/box/o/{class}/{name}`: ciphertext of the calling account's own
//! box objects for the web client, read with the account's web reader key through the read-only
//! SFTP client ([`crate::shares::sftp_read`]).
//!
//! - Session-authenticated (viewer and full devices). Only four classes with a strict name grammar
//!   from `docs/format/README.md` §3, and the server builds the path itself:
//!
//!   | class | name | path below the storage root |
//!   |---|---|---|
//!   | `blobs` | 32 lower-case hex | `blobs/<h0..2>/<h2..4>/<h>` |
//!   | `packs` | 32 lower-case hex | `packs/<h0..2>/<h>` |
//!   | `thumbs` | 32 lower-case hex | `thumbs/<h0..2>/<h>` |
//!   | `meta` | `snapshot-<seq, 20 digits>-<32 hex>` | `meta/<name>` |
//!
//!   Anything else, a symlink, a directory or a missing file is `404 object_not_found`.
//! - A single `Range` → `206` (11.3.2 rules: several or unsatisfiable ranges `416` with
//!   `Content-Range: bytes */<size>`, other units ignored), else `200`.
//! - Streamed with back-pressure: only the requested range is read, at most 1 MiB in flight per
//!   response, as fast as the client takes it. Per-account concurrent responses
//!   (`web_app.streams_per_account`, `429`), daily egress (`web_app.egress_per_account_per_day`,
//!   `429 box_egress_exceeded`), minimum send rate after a grace period (the connection is closed),
//!   the session re-checked every 30 s (a removed device stops its streams). Box trouble is
//!   `503 storage_unavailable` with `Retry-After`.
//!
//! Logs carry the `acct=` tag only, never names, ranges or sizes.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::header::{ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, RANGE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use futures_util::stream::FuturesOrdered;
use tokio_util::sync::CancellationToken;

use super::{StreamSlot, WebApp};
use crate::AppState;
use crate::api::AuthSession;
use crate::error::ApiError;
use crate::shares::limits::StreamHandle;
use crate::shares::public::{ConnKill, RangeReq, parse_range};
use crate::shares::sftp_read::{self, ConnUse, FileHandle, READ_CHUNK, READ_DEPTH};

/// Headers on every box response (as the share listener's public API, 11.3.2).
const BOX_HEADERS: &[(&str, &str)] = &[
    ("cache-control", "no-store"),
    ("x-content-type-options", "nosniff"),
    ("cross-origin-resource-policy", "same-origin"),
    ("referrer-policy", "no-referrer"),
];

/// How often a stream re-checks that its session still exists.
const SESSION_RECHECK: Duration = Duration::from_secs(30);

/// An object class of the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Content segments.
    Blobs,
    /// Pack blobs of small files.
    Packs,
    /// Pack blobs of thumbnails.
    Thumbs,
    /// Snapshots (`meta/snapshot-…`).
    Meta,
}

impl Class {
    /// From the path segment.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "blobs" => Some(Self::Blobs),
            "packs" => Some(Self::Packs),
            "thumbs" => Some(Self::Thumbs),
            "meta" => Some(Self::Meta),
            _ => None,
        }
    }
}

fn is_hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `snapshot-<20 digits>-<32 lower-case hex>`.
#[must_use]
pub fn is_snapshot_name(s: &str) -> bool {
    s.strip_prefix("snapshot-").and_then(|r| r.split_once('-')).is_some_and(|(seq, id)| {
        seq.len() == 20 && seq.bytes().all(|b| b.is_ascii_digit()) && is_hex32(id)
    })
}

/// The path of `class`/`name` below the storage root, or `None` unless `name` fits the class's
/// grammar exactly.
#[must_use]
pub fn object_rel_path(class: Class, name: &str) -> Option<String> {
    match class {
        Class::Blobs if is_hex32(name) => {
            Some(format!("blobs/{}/{}/{name}", &name[..2], &name[2..4]))
        }
        Class::Packs if is_hex32(name) => Some(format!("packs/{}/{name}", &name[..2])),
        Class::Thumbs if is_hex32(name) => Some(format!("thumbs/{}/{name}", &name[..2])),
        Class::Meta if is_snapshot_name(name) => Some(format!("meta/{name}")),
        _ => None,
    }
}

/// `<root_dir>/<object path>`, or `None` unless both parts are valid.
#[must_use]
pub fn object_path(root_dir: &str, class: Class, name: &str) -> Option<String> {
    if !sftp_read::valid_shares_dir(root_dir) {
        return None;
    }
    let rel = object_rel_path(class, name)?;
    Some(if root_dir.is_empty() { rel } else { format!("{root_dir}/{rel}") })
}

fn with_box_headers(mut r: Response) -> Response {
    let h = r.headers_mut();
    for (name, value) in BOX_HEADERS {
        h.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
    }
    r
}

fn object_not_found() -> Response {
    with_box_headers(ApiError::new(StatusCode::NOT_FOUND, "object_not_found").into_response())
}

/// `HEAD` and `OPTIONS` on the object route: `405`.
pub async fn method_not_allowed() -> Response {
    with_box_headers(
        ApiError::new(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed").into_response(),
    )
}

/// `GET /v1/box/o/{class}/{name}`.
#[allow(clippy::too_many_lines)] // one check after another, as listed in the module docs
pub async fn object(
    State(state): State<AppState>,
    auth: AuthSession,
    Path((class, name)): Path<(String, String)>,
    headers: HeaderMap,
    kill: Option<axum::Extension<ConnKill>>,
) -> Response {
    let Some(web) = state.web.clone() else {
        return with_box_headers(ApiError::not_found().into_response());
    };
    let Some(class) = Class::parse(&class) else { return object_not_found() };
    if object_rel_path(class, &name).is_none() {
        return object_not_found();
    }
    let account = auth.account_id;
    let acct = state.acct_tag(&account);
    let Some(slot) = web.streams.acquire(account) else {
        crate::metrics::rate_limited("web_box_streams_account");
        return with_box_headers(ApiError::rate_limited(2).into_response());
    };
    let day = state.clock.today();
    if web.egress.exceeded(&account, day) {
        tracing::info!(acct = %acct, "web box egress limit reached");
        return with_box_headers(
            ApiError::new(StatusCode::TOO_MANY_REQUESTS, "box_egress_exceeded")
                .with_retry_after(crate::gateway::secs_to_next_utc_day(state.now()))
                .into_response(),
        );
    }
    let reader = match super::reader::load(&state, &web, &account).await {
        Ok(Some(r)) if r.verified_at.is_some() => r,
        Ok(_) => {
            return with_box_headers(
                ApiError::new(StatusCode::CONFLICT, "web_access_not_enabled")
                    .with_detail("turn on web access in the tDrive app on a phone or Mac first")
                    .into_response(),
            );
        }
        Err(e) => return with_box_headers(e.into_response()),
    };
    let Some(path) = object_path(&reader.target.shares_dir, class, &name) else {
        return object_not_found();
    };
    let unavailable = |e: &sftp_read::Error| {
        tracing::info!(acct = %acct, class = e.code(), "web box object: storage unavailable");
        crate::metrics::share_sftp_failure(e.code());
        with_box_headers(
            ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "storage_unavailable")
                .with_retry_after(30)
                .into_response(),
        )
    };
    let conn = match web.pool.get(&account, &reader.target).await {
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
            return with_box_headers(r);
        }
    };
    let file = match conn.open_read(&path).await {
        Ok(f) => f,
        Err(sftp_read::Error::NotFound) => return object_not_found(),
        Err(e) => return unavailable(&e),
    };
    let handle = web.registry.register(account, account);
    let ctx = Arc::new(StreamCtx {
        state: state.clone(),
        web: web.clone(),
        account,
        session: auth.session_id,
        day,
        sent: AtomicU64::new(0),
        started: Instant::now(),
        acct,
    });
    let done = CancellationToken::new();
    spawn_watchdog(ctx.clone(), handle.token.clone(), done.clone(), kill.map(|k| k.0.0));
    let streamer = Streamer {
        conn,
        file: Some(file),
        next_req: start,
        end,
        inflight: FuturesOrdered::new(),
        ctx,
        stop: None,
        finished: false,
        gap: None,
        _slot: slot,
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
    with_box_headers(response)
}

/// What a stream shares with its watchdog.
struct StreamCtx {
    state: AppState,
    web: Arc<WebApp>,
    account: [u8; 16],
    session: [u8; 16],
    day: i64,
    sent: AtomicU64,
    started: Instant,
    acct: String,
}

type ReadFuture =
    std::pin::Pin<Box<dyn Future<Output = (u64, u32, Result<Vec<u8>, sftp_read::Error>)> + Send>>;

/// One ciphertext response (as the share listener's streamer): reads only the requested range,
/// at most [`READ_DEPTH`] × [`READ_CHUNK`] in flight, only as fast as the client takes it.
struct Streamer {
    conn: ConnUse,
    file: Option<FileHandle>,
    next_req: u64,
    end: u64,
    inflight: FuturesOrdered<ReadFuture>,
    ctx: Arc<StreamCtx>,
    stop: Option<&'static str>,
    finished: bool,
    /// The rest of a read the box answered short: read next.
    gap: Option<(u64, u32)>,
    _slot: StreamSlot,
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
            let rest = u32::try_from(u64::from(len) - n).unwrap_or(0);
            self.gap = Some((offset + n, rest));
        }
        let c = &self.ctx;
        c.web.egress.add(&c.account, c.day, n);
        c.sent.fetch_add(n, Ordering::Relaxed);
        let more = self.next_req < self.end || !self.inflight.is_empty() || self.gap.is_some();
        if more && c.web.egress.exceeded(&c.account, c.day) {
            self.stop = Some("egress_limit");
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
        if outcome != "complete" {
            tracing::info!(
                acct = %self.ctx.acct,
                outcome,
                "web box stream ended early"
            );
        }
    }
}

impl Drop for Streamer {
    fn drop(&mut self) {
        self.finish("client_gone");
    }
}

/// Whether the stream's session still exists.
async fn session_alive(state: &AppState, session: &[u8; 16]) -> bool {
    let found: Result<Option<i64>, _> =
        sqlx::query_scalar("SELECT expires_at FROM sessions WHERE id = ?")
            .bind(&session[..])
            .fetch_optional(&state.db)
            .await;
    match found {
        Ok(Some(expires)) => expires > state.now(),
        Ok(None) => false,
        Err(_) => true,
    }
}

/// Every second: after the grace period the response must average `web_app.min_send_rate`, or
/// its connection is closed; every 30 s the session is re-checked.
fn spawn_watchdog(
    ctx: Arc<StreamCtx>,
    stream: CancellationToken,
    done: CancellationToken,
    kill: Option<CancellationToken>,
) {
    let tasks = ctx.state.tasks.clone();
    tasks.spawn(async move {
        let c = &ctx.web.config;
        let grace = Duration::from_secs(c.min_send_rate_grace_secs);
        let mut last_check = Instant::now();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.tick().await;
        let stop = |why: &'static str| {
            tracing::info!(acct = %ctx.acct, reason = why, "web box stream closed");
            stream.cancel();
            if let Some(k) = &kill {
                k.cancel();
            }
        };
        loop {
            tokio::select! {
                () = done.cancelled() => break,
                () = stream.cancelled() => {
                    if let Some(k) = &kill { k.cancel(); }
                    break;
                }
                _ = tick.tick() => {}
            }
            let elapsed = ctx.started.elapsed();
            #[allow(clippy::cast_precision_loss)]
            let rate = ctx.sent.load(Ordering::Relaxed) as f64 / elapsed.as_secs_f64().max(0.001);
            #[allow(clippy::cast_precision_loss)]
            if c.min_send_rate > 0 && elapsed >= grace && rate < c.min_send_rate as f64 {
                crate::metrics::share_slow_stream();
                stop("min_send_rate");
                break;
            }
            if last_check.elapsed() >= SESSION_RECHECK {
                last_check = Instant::now();
                if !session_alive(&ctx.state, &ctx.session).await {
                    stop("session_ended");
                    break;
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn object_paths_per_class() {
        assert_eq!(object_rel_path(Class::Blobs, H).unwrap(), format!("blobs/01/23/{H}"));
        assert_eq!(object_rel_path(Class::Packs, H).unwrap(), format!("packs/01/{H}"));
        assert_eq!(object_rel_path(Class::Thumbs, H).unwrap(), format!("thumbs/01/{H}"));
        let snap = format!("snapshot-00000000000000000042-{H}");
        assert_eq!(object_rel_path(Class::Meta, &snap).unwrap(), format!("meta/{snap}"));
        assert_eq!(object_path("", Class::Packs, H).unwrap(), format!("packs/01/{H}"));
        assert_eq!(
            object_path("tdrive/acc/v1", Class::Blobs, H).unwrap(),
            format!("tdrive/acc/v1/blobs/01/23/{H}")
        );
        assert_eq!(object_path("../x", Class::Blobs, H), None, "bad root_dir");
        assert_eq!(object_path("/abs", Class::Blobs, H), None);
    }

    #[test]
    fn crafted_names_are_refused() {
        let upper = H.to_uppercase();
        let short = &H[..31];
        let long = format!("{H}0");
        let snap_short = format!("snapshot-0000000000000000042-{H}");
        let snap_letters = format!("snapshot-0000000000000000004a-{H}");
        let snap_sep = format!("snapshot_00000000000000000042-{H}");
        let snap_tail = format!("snapshot-00000000000000000042-{H}.part");
        let traversal = format!("../{H}");
        let nested = format!("01/23/{H}");
        let crafted: Vec<&str> = vec![
            "",
            ".",
            "..",
            upper.as_str(),
            short,
            long.as_str(),
            traversal.as_str(),
            nested.as_str(),
            "0123456789abcdef0123456789abcdeg",
            "0123456789abcdef0123456789abcde ",
            " 0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcd\0f",
            "0123456789abcdef0123456789abcd\nf",
            snap_short.as_str(),
            snap_letters.as_str(),
            snap_sep.as_str(),
            snap_tail.as_str(),
            "probe-0123456789abcdef0123456789abcdef",
            "heads",
            "inbox",
        ];
        for name in &crafted {
            for class in [Class::Blobs, Class::Packs, Class::Thumbs, Class::Meta] {
                assert_eq!(object_rel_path(class, name), None, "{class:?} {name:?}");
            }
        }
        // a snapshot name is not a blob name and the other way round
        let snap = format!("snapshot-00000000000000000042-{H}");
        assert_eq!(object_rel_path(Class::Blobs, &snap), None);
        assert_eq!(object_rel_path(Class::Meta, H), None);
        for bad in ["", "blob", "Blobs", "heads", "inbox", "shares", "meta/heads", "..", "%2e"] {
            assert_eq!(Class::parse(bad), None, "{bad}");
        }
    }
}
