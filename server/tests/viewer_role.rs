// SPDX-License-Identifier: AGPL-3.0-or-later
//! Device role `viewer`: how a device gets it, where it is
//! reported, and the allow-list — every device-session route outside it answers
//! `403 view_only_device` before any state changes. Also the `web` platform.

mod common;

use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tdrive_server::Config;
use tdrive_server::mail::MailKind;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

const PW: &str = "viewer role password";

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Relaxed limits, share links on (their routes are only routed then).
fn config(c: &mut Config) {
    relaxed(c);
    c.shares.enabled = true;
    c.shares.public_url = Some("http://localhost:8723".into());
    c.shares.storage_allow_loopback = true;
    c.shares.report_email = Some("abuse@example.org".into());
}

async fn connect(server: &TestServer, token: &str) -> Ws {
    let mut request = format!("{}/v1/ws", server.ws_base).into_client_request().unwrap();
    request.headers_mut().insert("authorization", format!("Bearer {token}").parse().unwrap());
    request.headers_mut().insert("sec-websocket-protocol", "tdrive.v1".parse().unwrap());
    request.headers_mut().insert("tdrive-client", "macos/1.0.0".parse().unwrap());
    let (ws, _) = tokio_tungstenite::connect_async(request).await.expect("socket opens");
    ws
}

/// Sends `hello` and returns the `welcome` frame.
async fn hello(ws: &mut Ws, cursor: i64) -> Value {
    ws.send(Message::Text(json!({"t": "hello", "cursor": cursor}).to_string().into()))
        .await
        .unwrap();
    let welcome = next_json(ws).await.expect("welcome");
    assert_eq!(welcome["t"], "welcome", "{welcome}");
    welcome
}

/// Next JSON text frame (skipping pings), or `None` on close; panics after 5 s.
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

/// Reads until the close frame; returns its code.
async fn close_code(ws: &mut Ws) -> Option<u16> {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("close within 10 s")
        {
            Some(Ok(Message::Close(frame))) => return frame.map(|f| u16::from(f.code)),
            Some(Ok(_)) => {}
            Some(Err(_)) | None => return None,
        }
    }
}

/// An account with its first device (full), a second full device (`laptop`) and a TV signed in
/// as a viewer, a storage connection (version 1) and one op (head 1).
struct Env {
    server: TestServer,
    user: User,
    laptop: Session,
    tv: Session,
}

async fn env(name: &str) -> Env {
    let server = TestServer::start_with(config).await;
    let user = User::signup(&server, &format!("{name}@example.org"), PW).await;
    let laptop = user.login(&server, "macos").await;
    let tv = user.login_viewer(&server, "other").await;
    let api = server.api();
    let r = api
        .put(
            "/v1/storage-connection",
            json!({"expected_version": 0, "blob": b64(b"sealed storage connection")}),
            Some(&user.first.token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = submit(&api, &user.first.token, &[(uuid(), vec![0x5a; 16])], Some(0)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    Env { server, user, laptop, tv }
}

/// Everything a refused request could have changed: op log, key material, storage connection,
/// devices, sessions, tokens, gateway, shares, snapshots and outgoing mail.
async fn state_of(env: &Env) -> Value {
    let api = env.server.api();
    let token = &env.user.first.token;
    let head = api.get("/v1/ops/head", Some(token)).await.body;
    let storage = api.get("/v1/storage-connection", Some(token)).await.body;
    let bundle = api.get("/v1/account/key-bundle", Some(token)).await.body;
    let mut counts = serde_json::Map::new();
    for table in [
        "accounts",
        "devices",
        "sessions",
        "push_tokens",
        "upload_tokens",
        "op_log",
        "snapshots",
        "gateway_credentials",
        "share_readers",
        "shares",
        "auth_tickets",
    ] {
        let n: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
                .fetch_one(&env.server.state.db)
                .await
                .unwrap();
        counts.insert(table.to_owned(), json!(n));
    }
    let devices: Vec<(Vec<u8>, Option<Vec<u8>>, String)> =
        sqlx::query_as("SELECT id, display_name_ct, role FROM devices ORDER BY id")
            .fetch_all(&env.server.state.db)
            .await
            .unwrap();
    let devices: Vec<Value> =
        devices.iter().map(|(id, n, r)| json!([b64(id), n.as_deref().map(b64), r])).collect();
    json!({
        "head": head,
        "storage": storage,
        "key_bundle": bundle,
        "counts": counts,
        "devices": devices,
        "mail": env.server.mailer.messages().len(),
    })
}

type Req = (Method, String, Option<Value>);

fn req(method: Method, path: impl Into<String>, body: Option<Value>) -> Req {
    (method, path.into(), body)
}

/// Each request answers the viewer `403 view_only_device`; afterwards nothing changed, the
/// viewer is still signed in, and the other devices got no event (the next frame a full device's
/// socket sees is the event of a later write).
async fn assert_refused_without_effect(env: &Env, requests: &[Req]) {
    let api = env.server.api();
    let mut ws = connect(&env.server, &env.user.first.token).await;
    hello(&mut ws, 1).await;
    let before = state_of(env).await;
    for (method, path, body) in requests {
        let r = api.send(method.clone(), path, body.clone(), Some(&env.tv.token)).await;
        assert_eq!(
            (r.status, r.code()),
            (StatusCode::FORBIDDEN, "view_only_device"),
            "{method} {path}: {:?}",
            r.body
        );
        assert_eq!(r.body["status"], 403, "problem+json: {:?}", r.body);
    }
    assert_eq!(state_of(env).await, before, "a refused request changed nothing");
    let r = api.get("/v1/session", Some(&env.tv.token)).await;
    assert_eq!((r.status, r.body["role"].as_str()), (StatusCode::OK, Some("viewer")));
    let version = before["storage"]["version"].as_i64().unwrap() + 1;
    let r = api
        .put(
            "/v1/storage-connection",
            json!({"expected_version": version - 1, "blob": b64(b"later write")}),
            Some(&env.laptop.token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let ev = next_json(&mut ws).await.unwrap();
    assert_eq!(
        ev,
        json!({"t": "event", "kind": "storage_connection_changed", "version": version}),
        "no event between the refused requests and this write"
    );
}

/// The viewer's answer has the same status as the full device's, and is not a refusal.
async fn assert_allowed_like_full(env: &Env, method: Method, path: &str, body: Option<Value>) {
    let api = env.server.api();
    let full = api.send(method.clone(), path, body.clone(), Some(&env.user.first.token)).await;
    let viewer = api.send(method.clone(), path, body, Some(&env.tv.token)).await;
    assert_ne!(viewer.code(), "view_only_device", "{method} {path}: {:?}", viewer.body);
    assert_eq!(viewer.status, full.status, "{method} {path}: {:?} vs {:?}", viewer.body, full.body);
}

fn device_ids_with_roles(devices: &Value) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            (d["device_id"].as_str().unwrap().to_owned(), d["role"].as_str().unwrap().to_owned())
        })
        .collect();
    out.sort();
    out
}

// ---------------------------------------------------------------------------------------------
// how a device gets its role, and where it is reported

#[tokio::test]
async fn login_finish_creates_the_requested_role_and_refuses_unknown_values() {
    let server = TestServer::start_with(config).await;
    let user = User::signup(&server, "roles@example.org", PW).await;
    let api = server.api();
    let omitted = user.login(&server, "ios").await;
    let ((explicit, _), _) =
        login_with_device(&server, &user.email, PW, device_with_role("ipados", "full"))
            .await
            .expect("role full");
    let tv = user.login_viewer(&server, "other").await;

    let devices_before = api.get("/v1/devices", Some(&user.first.token)).await.body;
    for bad in [json!("admin"), json!("Viewer"), json!(""), json!(1), json!({"role": "viewer"})] {
        let mut d = device("ios");
        d["role"] = bad.clone();
        let err = login_with_device(&server, &user.email, PW, d).await.unwrap_err();
        assert_eq!(
            (err.0, err.1["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_request")),
            "role {bad}"
        );
    }
    assert_eq!(
        api.get("/v1/devices", Some(&user.first.token)).await.body,
        devices_before,
        "a refused role creates no device"
    );

    for (session, role) in
        [(&user.first, "full"), (&omitted, "full"), (&explicit, "full"), (&tv, "viewer")]
    {
        let r = api.get("/v1/session", Some(&session.token)).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        assert_eq!(r.body["role"], role);
        assert_eq!(r.body["device_id"], session.device_id.as_str());
    }
    // the list carries every device's role, for full and viewer callers alike
    let mut expected = vec![
        (user.first.device_id.clone(), "full".to_owned()),
        (omitted.device_id.clone(), "full".to_owned()),
        (explicit.device_id.clone(), "full".to_owned()),
        (tv.device_id.clone(), "viewer".to_owned()),
    ];
    expected.sort();
    for token in [&user.first.token, &tv.token] {
        let r = api.get("/v1/devices", Some(token)).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(device_ids_with_roles(&r.body), expected);
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // signup and recovery in one scenario
async fn signup_and_recovery_create_full_devices_only() {
    let server = TestServer::start_with(config).await;
    let api = server.api();
    let pending = PendingSignup::start(&server, "fresh@example.org", PW).await;
    for role in ["viewer", "admin"] {
        let r = pending.complete(&server, device_with_role("macos", role)).await;
        assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "invalid_request"), "{role}");
    }
    // the refusals consumed nothing: the same ticket still completes
    let r = pending.complete(&server, device_with_role("macos", "full")).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let token = r.body["session"]["token"].as_str().unwrap().to_owned();
    assert_eq!(api.get("/v1/session", Some(&token)).await.body["role"], "full");

    // recovery
    let r = api.post("/v1/auth/recovery/start", json!({"email": pending.email}), None).await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    let code = server.code(&pending.email, MailKind::RecoveryCode, 0).await;
    let r = api
        .post(
            "/v1/auth/recovery/verify",
            json!({"email": pending.email, "code": code, "recovery_auth_key": b64(&pending.keys.rak())}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let ticket = r.body["recovery_ticket"].as_str().unwrap().to_owned();
    let new_pw = "recovered viewer passphrase";
    let (record, export_key, _) = opaque_register(
        &api,
        "/v1/auth/recovery/register",
        json!({"recovery_ticket": ticket}),
        new_pw,
        None,
    )
    .await;
    let wrapped = seal(
        &kek(&export_key, &pending.account_id),
        &pending.keys.master_key,
        &mk_aad_pub(&pending.account_id),
    );
    let body = |device: Value| {
        json!({"recovery_ticket": ticket, "registration_record": b64(&record),
               "wrapped_master_key": b64(&wrapped), "device": device})
    };
    for role in ["viewer", "admin"] {
        let r =
            api.post("/v1/auth/recovery/complete", body(device_with_role("ios", role)), None).await;
        assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "invalid_request"), "{role}");
    }
    // nothing happened: the old device is still signed in, the ticket still works
    assert_eq!(api.get("/v1/session", Some(&token)).await.status, StatusCode::OK);
    let r = api.post("/v1/auth/recovery/complete", body(device("ios")), None).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let recovered = r.body["session"]["token"].as_str().unwrap().to_owned();
    assert_eq!(api.get("/v1/session", Some(&recovered)).await.body["role"], "full");
    assert_eq!(api.get("/v1/session", Some(&token)).await.status, StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------------------------
// refused route groups

#[tokio::test]
async fn viewer_is_refused_reauth_and_signing_out_others() {
    let env = env("refused-auth").await;
    let refused = [
        req(Method::POST, "/v1/auth/reauth/start", Some(json!({"ke1": b64(&[7u8; 96])}))),
        req(
            Method::POST,
            "/v1/auth/reauth/finish",
            Some(json!({"login_id": uuid(), "ke3": b64(&[7u8; 64])})),
        ),
        req(Method::POST, "/v1/auth/logout/others", Some(json!({}))),
        req(Method::POST, "/v1/auth/logout/all", Some(json!({}))),
    ];
    assert_refused_without_effect(&env, &refused).await;
}

#[tokio::test]
async fn viewer_is_refused_a_real_reauth_with_the_right_password() {
    // Not just a malformed body: a correct OPAQUE start is refused too (no password oracle).
    let env = env("refused-real-reauth").await;
    let api = env.server.api();
    let (r, outcome) =
        opaque_login(&api, "/v1/auth/reauth/start", None, PW, Some(&env.tv.token)).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "view_only_device"));
    assert!(outcome.is_none());
}

#[tokio::test]
async fn viewer_is_refused_account_writes_and_the_export() {
    let env = env("refused-account").await;
    let ticket = "x".repeat(43);
    let refused = [
        req(Method::DELETE, "/v1/account", Some(json!({"reauth_ticket": ticket}))),
        req(Method::GET, "/v1/account/export", None),
        req(
            Method::POST,
            "/v1/account/password/register",
            Some(json!({"reauth_ticket": ticket, "registration_request": b64(&[1u8; 32])})),
        ),
        req(
            Method::POST,
            "/v1/account/password/complete",
            Some(json!({"reauth_ticket": ticket, "registration_record": b64(&[1u8; 192]),
                        "wrapped_master_key": b64(&[1u8; 72]), "expected_key_bundle_version": 1,
                        "revoke_other_sessions": true})),
        ),
        req(
            Method::PUT,
            "/v1/account/recovery",
            Some(json!({"reauth_ticket": ticket, "recovery_wrapped_master_key": b64(&[1u8; 72]),
                        "recovery_auth_hash": b64(&[1u8; 32]), "expected_key_bundle_version": 1})),
        ),
        req(
            Method::PUT,
            "/v1/storage-connection",
            Some(json!({"expected_version": 1, "blob": b64(b"viewer's storage connection")})),
        ),
    ];
    assert_refused_without_effect(&env, &refused).await;
}

#[tokio::test]
async fn viewer_is_refused_changing_or_removing_another_device() {
    let env = env("refused-devices").await;
    let other = env.laptop.device_id.clone();
    let first = env.user.first.device_id.clone();
    let name = json!({"display_name_ct": b64(b"\x01renamed by the tv")});
    let refused = [
        req(Method::PATCH, format!("/v1/devices/{other}"), Some(name.clone())),
        req(Method::PATCH, format!("/v1/devices/{first}"), Some(json!({"display_name_ct": null}))),
        req(Method::DELETE, format!("/v1/devices/{other}"), None),
        req(Method::DELETE, format!("/v1/devices/{first}"), None),
        // ids that are not its own, existing or not: refused, not 404
        req(Method::PATCH, format!("/v1/devices/{}", uuid()), Some(name.clone())),
        req(Method::DELETE, format!("/v1/devices/{}", uuid()), None),
        req(Method::DELETE, "/v1/devices/not-a-uuid", None),
    ];
    assert_refused_without_effect(&env, &refused).await;
}

#[tokio::test]
async fn viewer_is_refused_op_log_and_snapshot_writes() {
    let env = env("refused-ops").await;
    let op =
        encrypt_op(&env.user.keys, &env.user.first.account_id, &env.tv.device_id, "x", &json!({}));
    let refused = [
        req(
            Method::POST,
            "/v1/ops",
            Some(
                json!({"ops": [{"client_op_id": uuid(), "payload": b64(&op)}], "expected_head": 1}),
            ),
        ),
        req(Method::POST, "/v1/ops", Some(json!({"ops": []}))),
        req(Method::POST, "/v1/snapshots", Some(json!({"seq": 1, "locator": b64(b"locator")}))),
    ];
    assert_refused_without_effect(&env, &refused).await;
}

#[tokio::test]
async fn viewer_is_refused_gateway_management() {
    let env = env("refused-gateway").await;
    let refused = [
        req(Method::DELETE, "/v1/gateway", None),
        req(
            Method::POST,
            "/v1/gateway/enable",
            Some(json!({"reauth_ticket": "x".repeat(43), "host": "127.0.0.1", "port": 22,
                        "username": "u1", "inbox_path": "inbox", "host_key_fingerprint": "SHA256:x"})),
        ),
        req(Method::POST, "/v1/gateway/verify", Some(json!({}))),
        req(Method::POST, "/v1/gateway/upload-tokens", Some(json!({"mode": "seal_on_receipt"}))),
        req(Method::DELETE, format!("/v1/gateway/uploads/{}", uuid()), None),
    ];
    assert_refused_without_effect(&env, &refused).await;
}

#[tokio::test]
async fn viewer_is_refused_managed_storage_claims() {
    let env = env("refused-managed").await;
    let refused = [
        req(Method::POST, "/v1/managed-storage/claim", Some(json!({"invite_code": "TD-XXXX"}))),
        req(Method::POST, "/v1/managed-storage/claim/complete", Some(json!({}))),
    ];
    assert_refused_without_effect(&env, &refused).await;
}

#[tokio::test]
async fn viewer_is_refused_share_link_writes() {
    let env = env("refused-shares").await;
    let share = uuid();
    let refused = [
        req(
            Method::POST,
            "/v1/shares/reader",
            Some(json!({"host": "127.0.0.1", "port": 22, "username": "u1", "shares_dir": "",
                        "host_key_fingerprint": "SHA256:x"})),
        ),
        req(Method::DELETE, "/v1/shares/reader", None),
        req(Method::POST, "/v1/shares/reader/verify", Some(json!({}))),
        req(Method::POST, "/v1/shares", Some(json!({}))),
        req(Method::PATCH, format!("/v1/shares/{share}"), Some(json!({"expires_at": 0}))),
        req(Method::DELETE, format!("/v1/shares/{share}"), None),
    ];
    assert_refused_without_effect(&env, &refused).await;
}

// ---------------------------------------------------------------------------------------------
// allowed route groups

#[tokio::test]
async fn viewer_may_read_like_a_full_device() {
    let env = env("allowed-reads").await;
    for path in [
        "/v1/session",
        "/v1/account",
        "/v1/account/key-bundle",
        "/v1/storage-connection",
        "/v1/devices",
        "/v1/ops",
        "/v1/ops?after=0&limit=10",
        "/v1/ops/head",
        "/v1/snapshots/latest",
        "/v1/gateway",
        "/v1/gateway/uploads",
        "/v1/managed-storage",
        "/v1/shares",
        "/v1/shares/reader",
    ] {
        assert_allowed_like_full(&env, Method::GET, path, None).await;
    }
    // the data a TV needs is the same data
    let api = env.server.api();
    for path in ["/v1/account", "/v1/account/key-bundle", "/v1/storage-connection", "/v1/ops/head"]
    {
        let full = api.get(path, Some(&env.user.first.token)).await;
        let viewer = api.get(path, Some(&env.tv.token)).await;
        assert_eq!((viewer.status, &viewer.body), (StatusCode::OK, &full.body), "{path}");
    }
    let ops = api.get("/v1/ops", Some(&env.tv.token)).await;
    assert_eq!(ops.body["ops"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn viewer_may_change_and_remove_only_its_own_device() {
    let env = env("allowed-own-device").await;
    let api = env.server.api();
    let tv = &env.tv;
    let name = |n: &[u8]| json!({"display_name_ct": b64(n)});
    let r = api
        .send(Method::PATCH, "/v1/devices/current", Some(name(b"\x01tv")), Some(&tv.token))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let own = format!("/v1/devices/{}", tv.device_id);
    let r = api.send(Method::PATCH, &own, Some(name(b"\x01living room")), Some(&tv.token)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    // the handler reads the id case-insensitively; so does the guard
    let upper = format!("/v1/devices/{}", tv.device_id.to_uppercase());
    let r = api
        .send(Method::PATCH, &upper, Some(json!({"display_name_ct": null})), Some(&tv.token))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);

    let push = "/v1/devices/current/push-tokens/apns_background";
    let r = api
        .put(
            push,
            json!({"token": "ab".repeat(32), "environment": "sandbox", "topic": "dev.tdrive.app", "routing_hint": "tv"}),
            Some(&tv.token),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    assert_eq!(api.delete(push, Some(&tv.token)).await.status, StatusCode::NO_CONTENT);

    // removing itself: by id here (by `current` in the sign-out test below)
    let mut ws = connect(&env.server, &env.user.first.token).await;
    hello(&mut ws, 1).await;
    assert_eq!(api.delete(&own, Some(&tv.token)).await.status, StatusCode::NO_CONTENT);
    let ev = next_json(&mut ws).await.unwrap();
    assert_eq!(ev, json!({"t": "event", "kind": "device_removed", "device_id": tv.device_id}));
    assert_eq!(api.get("/v1/session", Some(&tv.token)).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn viewer_may_sign_itself_out() {
    let env = env("allowed-logout").await;
    let api = env.server.api();
    let second_tv = env.user.login_viewer(&env.server, "other").await;
    let mut tv_ws = connect(&env.server, &env.tv.token).await;
    hello(&mut tv_ws, 1).await;
    let r = api.post("/v1/auth/logout", json!({}), Some(&env.tv.token)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    assert_eq!(close_code(&mut tv_ws).await, Some(4401));
    assert_eq!(api.get("/v1/session", Some(&env.tv.token)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        api.delete("/v1/devices/current", Some(&second_tv.token)).await.status,
        StatusCode::NO_CONTENT
    );
    let r = api.get("/v1/devices", Some(&env.user.first.token)).await;
    let ids = device_ids_with_roles(&r.body);
    assert!(ids.iter().all(|(_, role)| role == "full"), "both TVs are gone: {ids:?}");
}

#[tokio::test]
async fn viewer_may_use_the_websocket() {
    let env = env("allowed-ws").await;
    let api = env.server.api();
    let mut ws = connect(&env.server, &env.tv.token).await;
    let welcome = hello(&mut ws, 1).await;
    assert_eq!(welcome["head"], 1);
    // a full device's op reaches the TV live; acks are accepted
    let r = submit(&api, &env.laptop.token, &[(uuid(), vec![1; 8])], Some(1)).await;
    assert_eq!(r.status, StatusCode::OK);
    let f = next_json(&mut ws).await.unwrap();
    assert_eq!((f["t"].as_str(), f["head"].as_i64()), (Some("ops"), Some(2)), "{f}");
    ws.send(Message::Text(json!({"t": "ack", "seq": 2}).to_string().into())).await.unwrap();
    api.put(
        "/v1/storage-connection",
        json!({"expected_version": 1, "blob": b64(b"v2")}),
        Some(&env.laptop.token),
    )
    .await;
    let ev = next_json(&mut ws).await.unwrap();
    assert_eq!(ev, json!({"t": "event", "kind": "storage_connection_changed", "version": 2}));
}

// ---------------------------------------------------------------------------------------------
// full devices: unchanged

#[tokio::test]
async fn full_device_still_does_what_a_viewer_may_not() {
    let env = env("full-unchanged").await;
    let api = env.server.api();
    let token = &env.user.first.token;
    let r = submit(&api, token, &[(uuid(), vec![2; 8])], Some(1)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = api
        .put(
            "/v1/storage-connection",
            json!({"expected_version": 1, "blob": b64(b"v2")}),
            Some(token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = api.post("/v1/snapshots", json!({"seq": 1, "locator": b64(b"l")}), Some(token)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(api.get("/v1/account/export", Some(token)).await.status, StatusCode::OK);
    reauth(&env.server, token, PW).await;
    let r = api
        .send(
            Method::PATCH,
            &format!("/v1/devices/{}", env.laptop.device_id),
            Some(json!({"display_name_ct": null})),
            Some(token),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = api.post("/v1/auth/logout/others", json!({}), Some(token)).await;
    assert_eq!((r.status, &r.body), (StatusCode::OK, &json!({"devices_removed": 2})));
}

#[tokio::test]
async fn full_device_removes_a_viewer_with_4403_and_device_removed() {
    let env = env("full-removes-tv").await;
    let api = env.server.api();
    let mut tv_ws = connect(&env.server, &env.tv.token).await;
    hello(&mut tv_ws, 1).await;
    let mut first_ws = connect(&env.server, &env.user.first.token).await;
    hello(&mut first_ws, 1).await;
    let r = api.delete(&format!("/v1/devices/{}", env.tv.device_id), Some(&env.laptop.token)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    assert_eq!(close_code(&mut tv_ws).await, Some(4403));
    let ev = next_json(&mut first_ws).await.unwrap();
    assert_eq!(ev, json!({"t": "event", "kind": "device_removed", "device_id": env.tv.device_id}));
    assert_eq!(api.get("/v1/session", Some(&env.tv.token)).await.status, StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------------------------
// the `web` platform (a browser client registers as a viewer device with platform `web`)

#[tokio::test]
async fn web_platform_is_accepted_in_descriptors_and_the_client_header() {
    let server = TestServer::start_with(|c| {
        config(c);
        c.accounts.min_client_versions.insert("web".into(), "1.2.0".into());
    })
    .await;
    let user = User::signup(&server, "browser@example.org", PW).await;
    let api = server.api();
    let ((web, _), _) =
        login_with_device(&server, &user.email, PW, device_with_role("web", "viewer"))
            .await
            .expect("a web viewer signs in");
    let r = api.send_as("web/1.2.0", Method::GET, "/v1/session", None, Some(&web.token)).await;
    assert_eq!((r.status, r.body["role"].as_str()), (StatusCode::OK, Some("viewer")));
    let r = api.send_as("web/1.1.9", Method::GET, "/v1/meta", None, None).await;
    assert_eq!((r.status, r.code()), (StatusCode::UPGRADE_REQUIRED, "client_too_old"));
    let r = api.get("/v1/devices", Some(&user.first.token)).await;
    let entry = r.body["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device_id"] == web.device_id.as_str())
        .unwrap()
        .clone();
    assert_eq!((entry["platform"].as_str(), entry["role"].as_str()), (Some("web"), Some("viewer")));
    // a full web device is a plain device too, and unknown platforms stay refused
    let ((full_web, _), _) =
        login_with_device(&server, &user.email, PW, device("web")).await.unwrap();
    assert_eq!(api.get("/v1/session", Some(&full_web.token)).await.body["role"], "full");
    let err = login_with_device(&server, &user.email, PW, device("tvos")).await.unwrap_err();
    assert_eq!(err.0, StatusCode::BAD_REQUEST);
    // the config check knows the platform as well
    let mut c = Config::default();
    c.accounts.min_client_versions.insert("web".into(), "1.0.0".into());
    let checked = format!("{:?}", c.validate());
    assert!(!checked.contains("unknown platform"), "{checked}");
}

/// A viewer session does not make its source "familiar". Familiar sources
/// are exempt from the account-wide limit on password sign-ins from unfamiliar sources,
/// so a stolen TV token used from many addresses must not lift that limit for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn viewer_traffic_does_not_make_a_source_familiar() {
    let server = TestServer::start_with(|c: &mut Config| {
        c.server.trusted_proxies = vec!["127.0.0.1".into()];
    })
    .await; // default limits otherwise
    let user = User::signup(&server, "familiar-viewer@example.org", PW).await;
    let tv = user.login_viewer(&server, "other").await;
    let api = server.api();
    let mut passed = 0;
    for s in 1..=8 {
        let source = format!("203.0.113.{s}");
        // the stolen viewer token, used from this source
        let r = api
            .http
            .get(format!("{}/v1/account", api.base))
            .header("tdrive-client", "macos/1.0.0")
            .header("x-forwarded-for", &source)
            .bearer_auth(&tv.token)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        // then password guesses from the same source
        for _ in 0..5 {
            let r = api
                .post_via(
                    "/v1/auth/login/start",
                    json!({"email": user.email, "ke1": "AA"}),
                    &source,
                    None,
                )
                .await;
            if r.status != StatusCode::TOO_MANY_REQUESTS {
                passed += 1;
            }
        }
    }
    assert_eq!(passed, 30, "the 30 per hour from unfamiliar sources still apply");
}
