// SPDX-License-Identifier: AGPL-3.0-or-later
//! `/healthz`, the remaining `/v1` stubs, metrics and graceful-shutdown integration tests.

use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::Value;
use std::sync::Arc;

use tdrive_server::clock::SystemClock;
use tdrive_server::mail::MemoryMailer;
use tdrive_server::push::NoopPush;
use tdrive_server::secrets::ServerSecrets;
use tdrive_server::{AppState, Config, Deps, db, http};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

async fn state() -> AppState {
    let pool = db::connect_in_memory().await.expect("open in-memory database");
    db::migrate(&pool).await.expect("apply migrations");
    let deps = Deps {
        mailer: Arc::new(MemoryMailer::default()),
        push: Arc::new(NoopPush),
        clock: Arc::new(SystemClock),
        gateway: tdrive_server::gateway::GatewayOptions::default(),
        managed: tdrive_server::managed::ManagedHooks::default(),
    };
    let secrets = ServerSecrets::generate_ephemeral().unwrap();
    AppState::build(Config::default(), pool, secrets, deps, CancellationToken::new()).await.unwrap()
}

async fn send(app: Router, method: Method, uri: &str) -> (StatusCode, Option<String>, Value) {
    send_as(app, method, uri, None).await
}

async fn send_as(
    app: Router,
    method: Method,
    uri: &str,
    client: Option<&str>,
) -> (StatusCode, Option<String>, Value) {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(c) = client {
        request = request.header("tdrive-client", c);
    }
    let request = request.body(Body::empty()).unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let content_type =
        response.headers().get(header::CONTENT_TYPE).map(|v| v.to_str().unwrap().to_owned());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap() };
    (status, content_type, body)
}

#[tokio::test]
async fn healthz_reports_ok() {
    let (status, content_type, body) =
        send(http::router(state().await), Method::GET, "/healthz").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("application/json"));
    assert_eq!(body, serde_json::json!({ "status": "ok" }));
}

#[tokio::test]
async fn healthz_reports_unavailable_when_database_is_down() {
    let state = state().await;
    state.db.close().await;
    let (status, _, body) = send(http::router(state), Method::GET, "/healthz").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["status"], "unavailable");
}

/// The 501 stubs of the first half are gone: the resumable-upload endpoints live on the
/// gateway listener, so the main API answers `OPTIONS /v1/uploads` with `501` (what Apple's
/// preflight expects from a host without resumable uploads) and every other `/v1/uploads*`
/// request with `421`; gateway management needs a session.
#[tokio::test]
async fn upload_routes_on_the_main_api_point_to_the_upload_host() {
    let app = http::router(state().await);
    let c = Some("ios/1.0.0");
    let (status, content_type, body) =
        send_as(app.clone(), Method::OPTIONS, "/v1/uploads", c).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::NOT_IMPLEMENTED, Some("not_implemented"))
    );
    assert_eq!(content_type.as_deref(), Some("application/problem+json"));
    for (method, uri) in [
        (Method::POST, "/v1/uploads"),
        (Method::HEAD, "/v1/uploads/3f1c6a52-6f0e-4c8e-9a51-0b8e4f1d2c3a"),
    ] {
        let (status, _, _) = send_as(app.clone(), method.clone(), uri, c).await;
        assert_eq!(status, StatusCode::MISDIRECTED_REQUEST, "{method} {uri}");
    }
    for (method, uri) in [
        (Method::GET, "/v1/gateway"),
        (Method::POST, "/v1/gateway/enable"),
        (Method::DELETE, "/v1/gateway/uploads/3f1c6a52-6f0e-4c8e-9a51-0b8e4f1d2c3a"),
    ] {
        let (status, _, body) = send_as(app.clone(), method.clone(), uri, c).await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("unauthorized")),
            "{method} {uri}"
        );
    }
}

/// Every `/v1` request carries `TDrive-Client`.
#[tokio::test]
async fn v1_requests_without_the_client_header_are_refused_clearly() {
    let app = http::router(state().await);
    let (status, content_type, body) = send(app.clone(), Method::GET, "/v1/meta").await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("client_header_required"))
    );
    assert_eq!(content_type.as_deref(), Some("application/problem+json"));
    assert!(body["detail"].as_str().unwrap().contains("TDrive-Client"));
    let (status, _, _) = send_as(app.clone(), Method::GET, "/v1/meta", Some("ios/1.0.0")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = send_as(app.clone(), Method::GET, "/v1/meta", Some("ios")).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_request")));
    // not under /v1: no header needed
    assert_eq!(send(app, Method::GET, "/healthz").await.0, StatusCode::OK);
}

#[tokio::test]
async fn unknown_routes_answer_404_problem_json() {
    let (status, content_type, body) =
        send(http::router(state().await), Method::GET, "/v2/nope").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(content_type.as_deref(), Some("application/problem+json"));
    assert_eq!(body["code"], "not_found");
}

#[tokio::test]
async fn serves_over_tcp_and_shuts_down_gracefully() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = state().await;
    let shutdown = state.shutdown.clone();
    let server = tokio::spawn(tdrive_server::serve(listener, state, Duration::from_secs(5)));

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "unexpected response: {response}");
    assert!(response.ends_with(r#"{"status":"ok"}"#), "unexpected body: {response}");

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server stops within the grace period")
        .expect("server task does not panic")
        .expect("server exits cleanly");
}

#[tokio::test]
async fn metrics_endpoint_renders_prometheus_text() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = state().await;
    // one API request so there is something to count
    let _ = send(http::router(state.clone()), Method::GET, "/healthz").await;
    http::spawn_metrics(listener, state.clone());
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.contains("tdrive_http_requests_total{route=\"/healthz\",status=\"200\"}"),
        "{response}"
    );
    assert!(response.contains("tdrive_ws_connections"));
    assert!(!response.contains("acct"), "no per-account labels");
    state.shutdown.cancel();
}

#[tokio::test]
async fn requests_during_shutdown_get_503() {
    let state = state().await;
    state.shutdown.cancel();
    let (status, _, body) = send(http::router(state), Method::GET, "/v1/meta").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["code"], "unavailable");
}
