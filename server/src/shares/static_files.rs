// SPDX-License-Identifier: AGPL-3.0-or-later
//! The static web viewer on the share listener: `/p/{id}` and `/f/{id}` serve
//! the same `index.html` bytes for every id (no database lookup, no id validation), `/assets/*`
//! the viewer's files, `/sw.js` the Service Worker, plus `robots.txt` and the optional
//! `apple-app-site-association`. Files come from `shares.viewer_dir`, read on
//! every request, so a viewer update needs no restart.

use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

/// The Content-Security-Policy of every viewer response.
pub const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; \
img-src 'self' blob:; media-src 'self' blob:; style-src 'self'; worker-src 'self'; frame-src 'none'; \
manifest-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; \
require-trusted-types-for 'script'";

/// Headers on every viewer response.
pub const VIEWER_HEADERS: &[(&str, &str)] = &[
    ("content-security-policy", CSP),
    ("referrer-policy", "no-referrer"),
    ("x-content-type-options", "nosniff"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    ("permissions-policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()"),
    ("x-robots-tag", "noindex, nofollow"),
];

/// Adds [`VIEWER_HEADERS`] (replacing any of the same name).
pub fn add_viewer_headers(headers: &mut HeaderMap) {
    for (name, value) in VIEWER_HEADERS {
        headers.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
    }
}

/// File types the viewer may ship under `/assets/` and their media types.
const TYPES: &[(&str, &str)] = &[
    ("js", "text/javascript; charset=utf-8"),
    ("mjs", "text/javascript; charset=utf-8"),
    ("css", "text/css; charset=utf-8"),
    ("wasm", "application/wasm"),
    ("woff2", "font/woff2"),
    ("woff", "font/woff"),
    ("svg", "image/svg+xml"),
    ("png", "image/png"),
    ("webp", "image/webp"),
    ("ico", "image/x-icon"),
    ("json", "application/json"),
    ("txt", "text/plain; charset=utf-8"),
];

/// The media type of an asset path, `None` unless its extension is on the list.
#[must_use]
pub fn asset_type(path: &str) -> Option<&'static str> {
    let ext = path.rsplit_once('.')?.1;
    TYPES.iter().find(|(e, _)| *e == ext).map(|(_, t)| *t)
}

/// Whether `path` (below `/assets/`) is safe: 1–4 `/`-separated segments of
/// `[A-Za-z0-9._-]{1,100}`, none starting with `.`, with an allowed extension.
#[must_use]
pub fn valid_asset_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    !path.is_empty()
        && parts.len() <= 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 100
                && !p.starts_with('.')
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
        && asset_type(path).is_some()
}

/// Whether a file name carries a content hash (`name.<8+ hex>.ext`): such files never change and
/// may be cached for a year. Everything else, `index.html` and `sw.js` are `no-cache`.
#[must_use]
pub fn is_hashed_name(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    let mut parts = file.split('.').collect::<Vec<_>>();
    if parts.len() < 3 {
        return false;
    }
    parts.pop();
    parts[1..].iter().any(|p| p.len() >= 8 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn plain(status: StatusCode, text: &'static str) -> Response {
    let mut r = (status, text).into_response();
    r.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    r.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `503` with a plain page: the operator did not install the viewer.
#[must_use]
pub fn viewer_missing() -> Response {
    plain(
        StatusCode::SERVICE_UNAVAILABLE,
        "The share viewer is not installed on this server (shares.viewer_dir).\n",
    )
}

/// `404` with a plain page (unknown viewer path).
#[must_use]
pub fn not_found() -> Response {
    plain(StatusCode::NOT_FOUND, "Not found.\n")
}

async fn read_file(path: &Path) -> Option<Vec<u8>> {
    // Never follow a symlink out of the viewer directory.
    let meta = tokio::fs::symlink_metadata(path).await.ok()?;
    if !meta.is_file() || meta.len() > 16 << 20 {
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

/// `index.html` for `/p/{id}` and `/f/{id}`: the same bytes for every id.
pub async fn index(viewer_dir: &Path) -> Response {
    match read_file(&viewer_dir.join("index.html")).await {
        Some(b) => file_response(b, "text/html; charset=utf-8", "no-cache"),
        None => viewer_missing(),
    }
}

/// `/sw.js`: `viewer_dir/sw.js`, else `viewer_dir/assets/sw.js`; `no-cache` and
/// `Service-Worker-Allowed: /`.
pub async fn service_worker(viewer_dir: &Path) -> Response {
    let mut found = read_file(&viewer_dir.join("sw.js")).await;
    if found.is_none() {
        found = read_file(&viewer_dir.join("assets").join("sw.js")).await;
    }
    match found {
        Some(b) => {
            let mut r = file_response(b, "text/javascript; charset=utf-8", "no-cache");
            r.headers_mut().insert("service-worker-allowed", HeaderValue::from_static("/"));
            r
        }
        None if viewer_dir.join("index.html").exists() => not_found(),
        None => viewer_missing(),
    }
}

/// `/assets/{path}` (the query string, e.g. `?v=3`, is ignored). `tshare.wasm` is also looked up
/// in `viewer_dir/wasm/`, where the core's build writes it.
pub async fn asset(viewer_dir: &Path, path: &str, versioned: bool) -> Response {
    if !valid_asset_path(path) {
        return not_found();
    }
    let content_type = asset_type(path).unwrap_or("application/octet-stream");
    let mut candidates: Vec<PathBuf> = vec![viewer_dir.join("assets").join(path)];
    if path == "tshare.wasm" {
        candidates.push(viewer_dir.join("wasm").join("tshare.wasm"));
    }
    for c in candidates {
        if let Some(b) = read_file(&c).await {
            let cache = if versioned || is_hashed_name(path) {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            };
            return file_response(b, content_type, cache);
        }
    }
    not_found()
}

/// `/robots.txt`.
#[must_use]
pub fn robots() -> Response {
    let mut r = plain(StatusCode::OK, "User-agent: *\nDisallow: /\n");
    r.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("public, max-age=86400"));
    r
}

/// `/.well-known/apple-app-site-association` from `shares.aasa_file` (optional; universal links
/// are not part of the minimal version): served as JSON, no redirect; `404` when not configured
/// or not valid JSON.
pub async fn aasa(file: Option<&Path>) -> Response {
    let Some(file) = file else { return not_found() };
    match read_file(file).await {
        Some(b)
            if b.len() <= 128 * 1024 && serde_json::from_slice::<serde_json::Value>(&b).is_ok() =>
        {
            file_response(b, "application/json", "public, max-age=3600")
        }
        _ => not_found(),
    }
}

/// `/.well-known/assetlinks.json` from `shares.assetlinks_file` (Android App Links for `/a/`
/// invite links): as [`aasa`].
pub async fn assetlinks(file: Option<&Path>) -> Response {
    aasa(file).await
}

/// `/a/<album id>`: a shared-album invite opened in a browser. The secret after `#` never reaches
/// the server; the page only says to open the link on a phone with tPhotos (universal links /
/// App Links open the app directly).
#[must_use]
pub fn invite_page() -> Response {
    const PAGE: &str = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\">\
<title>tPhotos shared album</title></head><body style=\"font:16px -apple-system,system-ui,sans-serif;\
max-width:32rem;margin:3rem auto;padding:0 1rem;line-height:1.5\"><h1 style=\"font-size:1.3rem\">Shared album</h1>\
<p>Open this link on your iPhone, iPad or Android phone with tPhotos installed to ask to join. \
The album owner allows each request.</p><p lang=\"sk\">Otvorte tento odkaz v iPhone, iPade alebo \
telefóne s Androidom s nainštalovanou appkou tPhotos a požiadajte o pridanie. Vlastník albumu každú \
žiadosť povolí.</p><p><a href=\"/source\" rel=\"noreferrer\">Source code</a></p></body></html>";
    let mut r = Response::new(axum::body::Body::from(PAGE));
    let h = r.headers_mut();
    h.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// The static page behind a shared-folder invite link `/s/<id>#…`: the apps open the
/// link; a browser shows how to join (the secret in the fragment never reaches the server).
#[must_use]
pub fn folder_invite_page() -> Response {
    const PAGE: &str = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\">\
<title>tDrive shared folder</title></head><body style=\"font:16px -apple-system,system-ui,sans-serif;\
max-width:32rem;margin:3rem auto;padding:0 1rem;line-height:1.5\"><h1 style=\"font-size:1.3rem\">Shared folder</h1>\
<p>Open this link on your iPhone, iPad, Mac or Android phone with tDrive installed to ask to join. \
The folder owner allows each request.</p><p lang=\"sk\">Otvorte tento odkaz v iPhone, iPade, Macu alebo \
telefóne s Androidom s nainštalovanou appkou tDrive a požiadajte o pridanie. Vlastník priečinka každú \
žiadosť povolí.</p><p><a href=\"/source\" rel=\"noreferrer\">Source code</a></p></body></html>";
    let mut r = Response::new(axum::body::Body::from(PAGE));
    let h = r.headers_mut();
    h.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_paths() {
        for ok in ["viewer.js", "fonts/archivo.woff2", "tshare.wasm", "a/b/c/d.css", "i18n.json"] {
            assert!(valid_asset_path(ok), "{ok}");
        }
        for bad in [
            "",
            "../index.html",
            "a/../b.js",
            ".hidden.js",
            "a/.b/c.js",
            "/abs.js",
            "a//b.js",
            "x.html",
            "x.map",
            "x",
            "a/b/c/d/e.js",
            "x.js%00",
            "x.js ",
            "x\\y.js",
            "ä.js",
            "index.html",
        ] {
            assert!(!valid_asset_path(bad), "{bad}");
        }
    }

    #[test]
    fn hashed_names() {
        assert!(is_hashed_name("viewer.3f2a9c1b.js"));
        assert!(is_hashed_name("fonts/archivo.0123456789abcdef.woff2"));
        assert!(!is_hashed_name("viewer.js"));
        assert!(!is_hashed_name("viewer.min.js"));
        assert!(!is_hashed_name("tshare.wasm"));
    }

    #[test]
    fn csp_is_the_spec_text() {
        assert!(!CSP.contains("unsafe-inline") && !CSP.contains("'unsafe-eval'"));
        assert!(CSP.contains("'wasm-unsafe-eval'") && CSP.contains("frame-ancestors 'none'"));
        assert!(CSP.contains("require-trusted-types-for 'script'"));
    }
}
