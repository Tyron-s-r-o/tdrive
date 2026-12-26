// SPDX-License-Identifier: AGPL-3.0-or-later
//! The web client's app listener, WebSocket tickets and web sessions:
//! static files with their security headers, the API on
//! the same origin, single-use tickets bound to a session and the app's origin, the 30 min idle /
//! 12 h absolute limits of `web` sessions and their pruning.

#![allow(clippy::too_many_lines)] // test scenarios

mod common;

use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tdrive_server::Config;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

const PW: &str = "web app password";
const ORIGIN: &str = "http://localhost:8094";

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn web_config(c: &mut Config, app_dir: &std::path::Path) {
    relaxed(c);
    c.web_app.enabled = true;
    c.web_app.origin = Some(ORIGIN.into());
    c.web_app.app_dir = app_dir.to_path_buf();
    c.web_app.storage_allow_loopback = true;
}

/// A fake app directory (the web client is not part of this repository).
fn app_dir() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    std::fs::create_dir_all(p.join("assets")).unwrap();
    std::fs::create_dir_all(p.join("wasm")).unwrap();
    std::fs::write(p.join("index.html"), "<!DOCTYPE html><title>tDrive</title>").unwrap();
    std::fs::write(p.join("sw.js"), "// sw").unwrap();
    std::fs::write(p.join("assets/app.js"), "export {};").unwrap();
    std::fs::write(p.join("assets/app.css"), "body{}").unwrap();
    std::fs::write(p.join("assets/core-mock.js"), "// dev only").unwrap();
    std::fs::write(p.join("wasm/tcore.wasm"), b"\0asm\x01\0\0\0").unwrap();
    std::fs::write(p.join("secret.txt"), "not served").unwrap();
    d
}

struct Env {
    server: TestServer,
    web: String,
    _dir: tempfile::TempDir,
}

async fn env() -> Env {
    let dir = app_dir();
    let path = dir.path().to_path_buf();
    let server = TestServer::start_with(|c| web_config(c, &path)).await;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tdrive_server::start_web_app_listener(&server.state, l).unwrap();
    Env { server, web: format!("http://{addr}"), _dir: dir }
}

async fn get(url: &str) -> reqwest::Response {
    reqwest::Client::new().get(url).send().await.unwrap()
}

fn header<'a>(r: &'a reqwest::Response, name: &str) -> &'a str {
    r.headers().get(name).map_or("", |v| v.to_str().unwrap())
}

#[tokio::test]
async fn static_files_carry_the_headers_md_set() {
    let env = env().await;
    let r = get(&format!("{}/", env.web)).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(header(&r, "content-type"), "text/html; charset=utf-8");
    assert_eq!(header(&r, "cache-control"), "no-cache");
    let csp = header(&r, "content-security-policy").to_owned();
    for part in [
        "default-src 'none'",
        "script-src 'self' 'wasm-unsafe-eval'",
        "connect-src 'self' ws://localhost:8094",
        "img-src 'self' blob:",
        "media-src 'self' blob:",
        "style-src 'self'",
        "worker-src 'self'",
        "frame-src 'none'",
        "manifest-src 'none'",
        "object-src 'none'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "form-action 'none'",
        "require-trusted-types-for 'script'",
        "trusted-types tdrive-app tdrive-core",
    ] {
        assert!(csp.contains(part), "{part} missing from {csp}");
    }
    assert!(!csp.contains("unsafe-inline") && !csp.contains("'unsafe-eval'"));
    assert_eq!(header(&r, "referrer-policy"), "no-referrer");
    assert_eq!(header(&r, "x-content-type-options"), "nosniff");
    assert_eq!(header(&r, "cross-origin-opener-policy"), "same-origin");
    assert_eq!(header(&r, "cross-origin-resource-policy"), "same-origin");
    assert_eq!(header(&r, "x-frame-options"), "DENY");
    assert_eq!(header(&r, "x-robots-tag"), "noindex, nofollow");
    let pp = header(&r, "permissions-policy");
    assert!(pp.contains("camera=()") && pp.contains("publickey-credentials-get=(self)"), "{pp}");
    assert!(r.headers().get("set-cookie").is_none());
    assert!(r.headers().get("access-control-allow-origin").is_none());
    assert_eq!(r.text().await.unwrap(), "<!DOCTYPE html><title>tDrive</title>");

    let r = get(&format!("{}/sw.js", env.web)).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(header(&r, "service-worker-allowed"), "/");
    assert_eq!(header(&r, "content-type"), "text/javascript; charset=utf-8");
    assert!(header(&r, "content-security-policy").contains("default-src 'none'"));

    let r = get(&format!("{}/assets/app.js?v=1", env.web)).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(header(&r, "content-type"), "text/javascript; charset=utf-8");
    assert_eq!(header(&r, "cache-control"), "no-cache");
    let r = get(&format!("{}/assets/tcore.wasm", env.web)).await;
    assert_eq!(r.status(), StatusCode::OK, "tcore.wasm comes from wasm/");
    assert_eq!(header(&r, "content-type"), "application/wasm");
    let r = get(&format!("{}/robots.txt", env.web)).await;
    assert_eq!(r.text().await.unwrap(), "User-agent: *\nDisallow: /\n");

    for path in [
        "/assets/core-mock.js",
        "/assets/../secret.txt",
        "/assets/%2e%2e/secret.txt",
        "/assets/.hidden.js",
        "/secret.txt",
        "/index.html",
        "/wasm/tcore.wasm",
        "/dev/serve.mjs",
        "/assets/app.map",
    ] {
        let r = get(&format!("{}{path}", env.web)).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
        assert!(header(&r, "content-security-policy").contains("default-src 'none'"), "{path}");
    }
}

#[tokio::test]
async fn the_api_shares_the_origin_with_the_api_header_set() {
    let env = env().await;
    let user = User::signup(&env.server, "web-api@example.org", PW).await;
    let client = reqwest::Client::new();
    let r = client
        .get(format!("{}/v1/session", env.web))
        .header("tdrive-client", "web/0.1.0")
        .bearer_auth(&user.first.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(header(&r, "cache-control"), "no-store");
    assert_eq!(header(&r, "x-content-type-options"), "nosniff");
    assert_eq!(header(&r, "cross-origin-resource-policy"), "same-origin");
    assert_eq!(header(&r, "referrer-policy"), "no-referrer");
    assert_eq!(
        header(&r, "content-security-policy"),
        "default-src 'none'; frame-ancestors 'none'; sandbox"
    );
    assert!(r.headers().get("set-cookie").is_none());
    // an unknown API path is the API's problem+json 404, still with the API set
    let r = client
        .get(format!("{}/v1/nope", env.web))
        .header("tdrive-client", "web/0.1.0")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_eq!(header(&r, "cache-control"), "no-store");
    let r = get(&format!("{}/healthz", env.web)).await;
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
async fn web_routes_answer_404_while_the_web_client_is_off() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "web-off@example.org", PW).await;
    let api = server.api();
    for (method, path) in [
        (reqwest::Method::POST, "/v1/ws/ticket"),
        (reqwest::Method::GET, "/v1/web/reader"),
        (reqwest::Method::GET, "/v1/box/o/blobs/0123456789abcdef0123456789abcdef"),
    ] {
        let r = api.send(method.clone(), path, Some(json!({})), Some(&user.first.token)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{method} {path}");
    }
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    assert!(tdrive_server::start_web_app_listener(&server.state, ln).is_err());
}

// ---------------------------------------------------------------------------------------------
// WebSocket tickets

async fn ticket(env: &Env, token: &str) -> String {
    let r = env.server.api().post("/v1/ws/ticket", json!({}), Some(token)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let t = r.body["ticket"].as_str().unwrap().to_owned();
    assert!(t.starts_with("tdt1_") && t.len() == 48, "{t}");
    let exp = r.body["expires_at"].as_i64().unwrap();
    assert!(exp > env.server.state.now() && exp <= env.server.state.now() + 30);
    t
}

/// Opens `/v1/ws?ticket=` on the app listener; `Err(status)` when the upgrade is refused.
async fn connect_ticket(env: &Env, ticket: &str, origin: Option<&str>) -> Result<Ws, u16> {
    let ws_base = env.web.replace("http://", "ws://");
    let mut request = format!("{ws_base}/v1/ws?ticket={ticket}").into_client_request().unwrap();
    // as a browser: no TDrive-Client header on a WebSocket
    request.headers_mut().insert("sec-websocket-protocol", "tdrive.v1".parse().unwrap());
    if let Some(o) = origin {
        request.headers_mut().insert("origin", o.parse().unwrap());
    }
    match tokio_tungstenite::connect_async(request).await {
        Ok((ws, _)) => Ok(ws),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err(resp.status().as_u16()),
        Err(e) => panic!("unexpected WebSocket error {e}"),
    }
}

async fn next_json(ws: &mut Ws) -> Option<Value> {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("frame within 5 s")?;
        match msg {
            Ok(Message::Text(t)) => return Some(serde_json::from_str(&t).unwrap()),
            Ok(Message::Ping(_) | Message::Pong(_)) => {}
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(other) => panic!("unexpected frame {other:?}"),
        }
    }
}

#[tokio::test]
async fn a_ticket_opens_one_socket_from_the_app_origin_only() {
    let env = env().await;
    let user = User::signup(&env.server, "web-ticket@example.org", PW).await;
    let viewer = user.login_viewer(&env.server, "web").await;

    let t = ticket(&env, &viewer.token).await;
    let mut ws = connect_ticket(&env, &t, Some(ORIGIN)).await.expect("ticket opens the socket");
    ws.send(Message::Text(json!({"t": "hello", "cursor": 0}).to_string().into())).await.unwrap();
    let welcome = next_json(&mut ws).await.expect("welcome");
    assert_eq!(welcome["t"], "welcome", "{welcome}");
    // single use
    assert_eq!(connect_ticket(&env, &t, Some(ORIGIN)).await.err(), Some(401));

    // the origin must be the app's
    let t = ticket(&env, &viewer.token).await;
    assert_eq!(connect_ticket(&env, &t, Some("https://evil.example")).await.err(), Some(403));
    assert_eq!(connect_ticket(&env, &t, None).await.err(), Some(403));
    // refused for the origin before it was redeemed: still usable once
    assert!(connect_ticket(&env, &t, Some(ORIGIN)).await.is_ok());

    // expiry
    let t = ticket(&env, &viewer.token).await;
    env.server.clock.advance(31);
    assert_eq!(connect_ticket(&env, &t, Some(ORIGIN)).await.err(), Some(401));

    // a session revoked between ticket and use cannot connect
    let t = ticket(&env, &viewer.token).await;
    let r = env.server.api().delete("/v1/devices/current", Some(&viewer.token)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    assert_eq!(connect_ticket(&env, &t, Some(ORIGIN)).await.err(), Some(401));

    // malformed and foreign tickets, and a Bearer token in the ticket's place
    for bad in ["", "tdt1_x", &user.first.token, "tdt1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
    {
        assert_eq!(connect_ticket(&env, bad, Some(ORIGIN)).await.err(), Some(401), "{bad}");
    }
    // full devices may use tickets too; Bearer sockets (native apps) need no origin
    let t = ticket(&env, &user.first.token).await;
    assert!(connect_ticket(&env, &t, Some(ORIGIN)).await.is_ok());
    let mut request = format!("{}/v1/ws", env.server.ws_base).into_client_request().unwrap();
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {}", user.first.token).parse().unwrap());
    request.headers_mut().insert("sec-websocket-protocol", "tdrive.v1".parse().unwrap());
    request.headers_mut().insert("tdrive-client", "macos/1.0.0".parse().unwrap());
    assert!(tokio_tungstenite::connect_async(request).await.is_ok());
}

// ---------------------------------------------------------------------------------------------
// web sessions

#[tokio::test]
async fn web_sessions_end_after_30_idle_minutes_and_12_hours() {
    let env = env().await;
    let api = env.server.api();
    let user = User::signup(&env.server, "web-session@example.org", PW).await;
    let web = user.login_viewer(&env.server, "web").await;
    let tv = user.login_viewer(&env.server, "other").await;
    let r = api.get("/v1/session", Some(&web.token)).await;
    assert_eq!(r.status, StatusCode::OK);
    let now = env.server.state.now();
    let expires: i64 = r.headers["tdrive-session-expires"].to_str().unwrap().parse().unwrap();
    assert!(expires <= now + 1800 && expires > now + 1700, "idle expiry reported: {expires}");

    // idle: 29 min is fine and slides, 30 min without a request ends it
    env.server.clock.advance(29 * 60);
    assert_eq!(api.get("/v1/session", Some(&web.token)).await.status, StatusCode::OK);
    env.server.clock.advance(29 * 60);
    assert_eq!(api.get("/v1/session", Some(&web.token)).await.status, StatusCode::OK);
    env.server.clock.advance(30 * 60);
    assert_eq!(api.get("/v1/session", Some(&web.token)).await.status, StatusCode::UNAUTHORIZED);
    // other platforms keep their 180-day sessions
    assert_eq!(api.get("/v1/session", Some(&tv.token)).await.status, StatusCode::OK);
    assert_eq!(api.get("/v1/session", Some(&user.first.token)).await.status, StatusCode::OK);

    // absolute: active every 20 minutes, still ends at 12 h
    let web2 = user.login_viewer(&env.server, "web").await;
    for _ in 0..35 {
        env.server.clock.advance(20 * 60);
        assert_eq!(api.get("/v1/session", Some(&web2.token)).await.status, StatusCode::OK);
    }
    env.server.clock.advance(20 * 60 + 1);
    assert_eq!(api.get("/v1/session", Some(&web2.token)).await.status, StatusCode::UNAUTHORIZED);

    // pruning: both web devices go (they have no live session), the others stay
    let (sessions, devices) = tdrive_server::web::sessions::prune(&env.server.state).await.unwrap();
    assert_eq!((sessions, devices), (2, 2));
    let list = api.get("/v1/devices", Some(&user.first.token)).await;
    let platforms: Vec<&str> = list.body["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["platform"].as_str().unwrap())
        .collect();
    assert!(!platforms.contains(&"web"), "{platforms:?}");
    assert_eq!(platforms.len(), 2, "{platforms:?}");
    assert_eq!(tdrive_server::web::sessions::prune(&env.server.state).await.unwrap(), (0, 0));
}

#[tokio::test]
async fn pruning_closes_sockets_and_tells_the_other_devices() {
    let env = env().await;
    let user = User::signup(&env.server, "web-prune@example.org", PW).await;
    let web = user.login_viewer(&env.server, "web").await;
    let mut request = format!("{}/v1/ws", env.server.ws_base).into_client_request().unwrap();
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {}", user.first.token).parse().unwrap());
    request.headers_mut().insert("sec-websocket-protocol", "tdrive.v1".parse().unwrap());
    request.headers_mut().insert("tdrive-client", "macos/1.0.0".parse().unwrap());
    let (mut first, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    first.send(Message::Text(json!({"t": "hello", "cursor": 0}).to_string().into())).await.unwrap();
    assert_eq!(next_json(&mut first).await.unwrap()["t"], "welcome");
    env.server.clock.advance(31 * 60);
    assert_eq!(tdrive_server::web::sessions::prune(&env.server.state).await.unwrap(), (1, 1));
    let ev = next_json(&mut first).await.unwrap();
    assert_eq!(ev, json!({"t": "event", "kind": "device_removed", "device_id": web.device_id}));
}

#[tokio::test]
async fn delete_session_ends_only_the_current_session_and_keeps_the_device() {
    let env = env().await;
    let api = env.server.api();
    let user = User::signup(&env.server, "web-lock@example.org", PW).await;
    let web = user.login_viewer(&env.server, "web").await;
    let r = api.delete("/v1/session", Some(&web.token)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    assert_eq!(api.get("/v1/session", Some(&web.token)).await.status, StatusCode::UNAUTHORIZED);
    // the device stays (pruning removes it later unless a passkey reuses it)
    let list = api.get("/v1/devices", Some(&user.first.token)).await;
    assert!(
        list.body["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["device_id"] == web.device_id.as_str()),
        "{:?}",
        list.body
    );
    // other sessions are untouched; full devices may use it too
    assert_eq!(api.get("/v1/session", Some(&user.first.token)).await.status, StatusCode::OK);
    let laptop = user.login(&env.server, "macos").await;
    assert_eq!(api.delete("/v1/session", Some(&laptop.token)).await.status, StatusCode::NO_CONTENT);
    assert_eq!(api.get("/v1/session", Some(&user.first.token)).await.status, StatusCode::OK);
    assert_eq!(api.delete("/v1/session", None).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn web_config_names_the_api_origin_for_pairing() {
    let env = env().await;
    // on the app listener and the main API listener alike, without a session
    for base in [env.web.clone(), env.server.base.clone()] {
        let r = reqwest::Client::new()
            .get(format!("{base}/v1/web/config"))
            .header("tdrive-client", "web/0.1.0")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{base}");
        assert_eq!(header(&r, "cache-control"), "no-store");
        let body: Value = r.json().await.unwrap();
        // the harness's server.public_url is http://localhost:8080; the app is on ORIGIN
        assert_eq!(
            body,
            json!({"api_origin": "http://localhost:8080", "app_origin": ORIGIN, "rp_id": "localhost"})
        );
    }
    // off with the web client
    let server = TestServer::start().await;
    assert_eq!(server.api().get("/v1/web/config", None).await.status, StatusCode::NOT_FOUND);
}
