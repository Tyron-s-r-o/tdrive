// SPDX-License-Identifier: AGPL-3.0-or-later
//! The app listener: the static web app from `web_app.app_dir` and the whole
//! `/v1` API on the same origin, so the browser needs no CORS and the server sets no cookies.
//!
//! - `/` → `index.html` (the only page; routes live in the URL fragment, so folder ids never
//!   reach the server), `/sw.js` (module Service Worker, `Service-Worker-Allowed: /`),
//!   `/assets/<path>` (allowed types only; `tcore.wasm` also from `wasm/`; `core-mock.js` never),
//!   `/robots.txt`. Files are read on every request, so an app update needs no restart.
//! - Static responses carry a strict set of security headers; `/v1` responses the
//!   API set (`Cache-Control: no-store`, `nosniff`, `CORP same-origin`, `no-referrer`, a sandboxing
//!   CSP). `Set-Cookie` is removed from every response.

use std::path::{Path, PathBuf};

use axum::Router;
use axum::body::Body;
use axum::extract::{OriginalUri, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::AppState;
use crate::shares::static_files::{asset_type, is_hashed_name, valid_asset_path};

/// Headers of every static response besides the CSP (HEADERS.md, "Static files").
pub const STATIC_HEADERS: &[(&str, &str)] = &[
    ("referrer-policy", "no-referrer"),
    ("x-content-type-options", "nosniff"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    (
        "permissions-policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=(), \
         publickey-credentials-create=(self), publickey-credentials-get=(self)",
    ),
    ("x-frame-options", "DENY"),
    ("x-robots-tag", "noindex, nofollow"),
];

/// Headers of every `/v1` response on the app listener (HEADERS.md, "API answers").
pub const API_HEADERS: &[(&str, &str)] = &[
    ("cache-control", "no-store"),
    ("x-content-type-options", "nosniff"),
    ("cross-origin-resource-policy", "same-origin"),
    ("referrer-policy", "no-referrer"),
    ("content-security-policy", "default-src 'none'; frame-ancestors 'none'; sandbox"),
];

/// Files of the app directory that are never served (development only).
const NEVER_SERVED: &[&str] = &["core-mock.js"];

fn plain(status: StatusCode, text: &'static str) -> Response {
    let mut r = (status, text).into_response();
    r.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    r.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn not_found() -> Response {
    plain(StatusCode::NOT_FOUND, "Not found.\n")
}

fn app_missing() -> Response {
    plain(
        StatusCode::SERVICE_UNAVAILABLE,
        "The web app is not installed on this server (web_app.app_dir).\n",
    )
}

async fn read_file(path: &Path) -> Option<Vec<u8>> {
    // Never follow a symlink out of the app directory.
    let meta = tokio::fs::symlink_metadata(path).await.ok()?;
    if !meta.is_file() || meta.len() > 32 << 20 {
        return None;
    }
    tokio::fs::read(path).await.ok()
}

fn file_response(bytes: Vec<u8>, content_type: &'static str, cache: &'static str) -> Response {
    let mut r = Response::new(Body::from(bytes));
    r.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    r.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static(cache));
    r
}

fn app_dir(state: &AppState) -> Option<PathBuf> {
    state.web.as_ref().map(|w| w.config.app_dir.clone())
}

async fn index(State(state): State<AppState>) -> Response {
    let Some(dir) = app_dir(&state) else { return not_found() };
    match read_file(&dir.join("index.html")).await {
        Some(b) => file_response(b, "text/html; charset=utf-8", "no-cache"),
        None => app_missing(),
    }
}

async fn service_worker(State(state): State<AppState>) -> Response {
    let Some(dir) = app_dir(&state) else { return not_found() };
    match read_file(&dir.join("sw.js")).await {
        Some(b) => {
            let mut r = file_response(b, "text/javascript; charset=utf-8", "no-cache");
            r.headers_mut().insert("service-worker-allowed", HeaderValue::from_static("/"));
            r
        }
        None => not_found(),
    }
}

async fn asset(State(state): State<AppState>, OriginalUri(uri): OriginalUri) -> Response {
    let Some(dir) = app_dir(&state) else { return not_found() };
    let path = uri.path().strip_prefix("/assets/").unwrap_or_default();
    let file = path.rsplit('/').next().unwrap_or_default();
    if !valid_asset_path(path) || NEVER_SERVED.contains(&file) {
        return not_found();
    }
    let content_type = asset_type(path).unwrap_or("application/octet-stream");
    let mut candidates = vec![dir.join("assets").join(path)];
    if path == "tcore.wasm" {
        candidates.push(dir.join("wasm").join("tcore.wasm"));
    }
    for c in candidates {
        if let Some(b) = read_file(&c).await {
            // Until assets carry content hashes in their names, everything is revalidated.
            let cache = if is_hashed_name(path) {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            };
            return file_response(b, content_type, cache);
        }
    }
    not_found()
}

fn robots() -> Response {
    let mut r = plain(StatusCode::OK, "User-agent: *\nDisallow: /\n");
    r.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("public, max-age=86400"));
    r
}

/// `/v1/*` gets [`API_HEADERS`], everything else the static set with the app's CSP; no response
/// sets a cookie.
async fn headers(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let api = request.uri().path().starts_with("/v1/") || request.uri().path() == "/v1";
    let mut response = next.run(request).await;
    let h = response.headers_mut();
    if api {
        for (name, value) in API_HEADERS {
            h.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
        }
    } else {
        for (name, value) in STATIC_HEADERS {
            h.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
        }
        if let Some(csp) = state.web.as_ref().and_then(|w| HeaderValue::from_str(&w.csp).ok()) {
            h.insert(HeaderName::from_static("content-security-policy"), csp);
        }
    }
    for cors in ["access-control-allow-origin", "access-control-allow-credentials"] {
        h.remove(cors);
    }
    h.remove("set-cookie");
    response
}

/// The app listener's router: static routes, then the full API router (`/healthz`, `/v1/…`,
/// its fallback), all under the header middleware.
pub fn router(state: AppState) -> Router {
    let statics = Router::new()
        .route("/", get(index))
        .route("/sw.js", get(service_worker))
        .route("/assets/{*path}", get(asset))
        .route("/robots.txt", get(|| async { robots() }))
        .with_state(state.clone());
    statics
        .merge(crate::http::router(state.clone()))
        .layer(middleware::from_fn_with_state(state, headers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_sets_follow_headers_md() {
        let names: Vec<&str> = STATIC_HEADERS.iter().map(|(n, _)| *n).collect();
        for n in [
            "referrer-policy",
            "x-content-type-options",
            "cross-origin-opener-policy",
            "cross-origin-resource-policy",
            "permissions-policy",
            "x-frame-options",
            "x-robots-tag",
        ] {
            assert!(names.contains(&n), "{n}");
        }
        let pp = STATIC_HEADERS.iter().find(|(n, _)| *n == "permissions-policy").unwrap().1;
        assert!(pp.contains("publickey-credentials-get=(self)") && !pp.contains("interest-cohort"));
        assert!(
            API_HEADERS
                .iter()
                .any(|(n, v)| *n == "content-security-policy" && v.contains("sandbox"))
        );
    }
}
