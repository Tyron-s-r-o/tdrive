// SPDX-License-Identifier: AGPL-3.0-or-later
//! Smoke client for a separately running server (ignored by default). Drives signup, login
//! from a second device, op submission, paging and WebSocket delivery against the real binary:
//!
//! ```sh
//! tdrive-server serve > server.out &      # email.mode = "log", public_url = http://localhost…
//! TDRIVE_SMOKE_URL=http://127.0.0.1:8080 TDRIVE_SMOKE_STDOUT=server.out \
//!   cargo test --test smoke -- --ignored --nocapture
//! ```
//!
//! The verification code is read from the development mailer's output on the server's stdout.

mod common;

use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

async fn code_from_stdout(path: &str, email: &str) -> String {
    for _ in 0..100 {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        if let Some(block) = text
            .split("----- tdrive-server development mail -----")
            .filter(|b| b.contains(&format!("To: {email}")))
            .last()
            && let Some(code) = block.split_whitespace().find(|w| {
                w.len() == 9 && w.ends_with('.') && w[..8].bytes().all(|b| b.is_ascii_digit())
            })
        {
            return code[..8].to_owned();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no code for {email} in {path}");
}

#[tokio::test]
#[ignore = "needs a running server: set TDRIVE_SMOKE_URL and TDRIVE_SMOKE_STDOUT"]
#[allow(clippy::too_many_lines)] // one scenario
async fn smoke_against_a_running_server() {
    let base = std::env::var("TDRIVE_SMOKE_URL").expect("TDRIVE_SMOKE_URL");
    let stdout = std::env::var("TDRIVE_SMOKE_STDOUT").expect("TDRIVE_SMOKE_STDOUT");
    let api = Api { http: reqwest::Client::new(), base: base.clone() };
    let email = format!("smoke-{}@example.org", &uuid()[..8]);
    let password = "smoke test passphrase";

    assert_eq!(api.get("/healthz", None).await.status, StatusCode::OK);
    let meta = api.get("/v1/meta", None).await;
    println!("meta: {}", meta.body);

    // signup
    assert_eq!(
        api.post("/v1/auth/signup/start", json!({"email": email}), None).await.status,
        StatusCode::ACCEPTED
    );
    let code = code_from_stdout(&stdout, &email).await;
    let r = api.post("/v1/auth/signup/verify", json!({"email": email, "code": code}), None).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let ticket = r.body["signup_ticket"].as_str().unwrap().to_owned();
    let account_id = r.body["account_id"].as_str().unwrap().to_owned();
    let (record, export_key, _) = opaque_register(
        &api,
        "/v1/auth/signup/register",
        json!({"signup_ticket": ticket}),
        password,
        None,
    )
    .await;
    let keys = Keys::new();
    let wrapped = seal(&kek(&export_key, &account_id), &keys.master_key, &mk_aad_pub(&account_id));
    let r = api
        .post(
            "/v1/auth/signup/complete",
            json!({"signup_ticket": ticket, "registration_record": b64(&record),
                   "key_bundle": {"format": 1, "wrapped_master_key": b64(&wrapped),
                                  "recovery_wrapped_master_key": b64(&seal(&keys.rk(), &keys.master_key, b"r")),
                                  "recovery_auth_hash": b64(&sha256(&keys.rak())), "public_key": b64(&random::<32>()),
                                  "wrapped_private_key": b64(&random::<48>())},
                   "device": device("macos")}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let mac_token = r.body["session"]["token"].as_str().unwrap().to_owned();
    let mac_device = r.body["device_id"].as_str().unwrap().to_owned();
    println!("signed up {account_id}");

    // login from a second device
    let (r, outcome) =
        opaque_login(&api, "/v1/auth/login/start", Some(&email), password, None).await;
    let Some(LoginOutcome::Ok { login_id, ke3, export_key }) = outcome else {
        panic!("login start: {:?}", r.body)
    };
    let r = api
        .post(
            "/v1/auth/login/finish",
            json!({"login_id": login_id, "ke3": b64(&ke3), "device": device("ios")}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let phone_token = r.body["session"]["token"].as_str().unwrap().to_owned();
    let mk = open(
        &kek(&export_key, &account_id),
        &unb64(r.body["key_bundle"]["wrapped_master_key"].as_str().unwrap()),
        &mk_aad_pub(&account_id),
    )
    .expect("MK unwraps on the second device");
    assert_eq!(mk, keys.master_key);
    println!("second device logged in, master key unwrapped");

    // WebSocket on the phone
    let ws_base = base.replacen("http", "ws", 1);
    let mut request = format!("{ws_base}/v1/ws").into_client_request().unwrap();
    request.headers_mut().insert("authorization", format!("Bearer {phone_token}").parse().unwrap());
    request.headers_mut().insert("sec-websocket-protocol", "tdrive.v1".parse().unwrap());
    request.headers_mut().insert("tdrive-client", "macos/1.0.0".parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    ws.send(Message::Text(json!({"t": "hello", "cursor": 0}).to_string().into())).await.unwrap();
    let welcome = next_text(&mut ws).await;
    println!("ws: {welcome}");

    // ops from the Mac
    let id = uuid();
    let payload =
        encrypt_op(&keys, &account_id, &mac_device, &id, &json!({"op": "mkdir", "name": "Photos"}));
    let r = submit(&api, &mac_token, &[(id.clone(), payload)], None).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    println!("submitted: {}", r.body);
    let frame = next_text(&mut ws).await;
    println!("ws: t={} head={}", frame["t"], frame["head"]);
    assert_eq!(frame["t"], "ops");
    assert_eq!(frame["ops"][0]["client_op_id"], id.as_str());
    assert_eq!(decrypt_op(&keys, &account_id, &frame["ops"][0]).unwrap()["name"], "Photos");
    let (ops, _) = fetch_all(&api, &phone_token, 0, 100).await;
    assert_eq!(ops.len(), 1);
    println!("fetched {} op(s); smoke OK", ops.len());

    // Optional: keep the socket open until the operator sends SIGTERM; expect close 1001.
    if std::env::var_os("TDRIVE_SMOKE_EXPECT_SHUTDOWN").is_some() {
        println!("waiting for server shutdown");
        loop {
            match tokio::time::timeout(Duration::from_secs(60), ws.next())
                .await
                .expect("shutdown within 60 s")
            {
                Some(Ok(Message::Close(frame))) => {
                    let code = frame.map(|f| u16::from(f.code));
                    println!("ws closed by server: {code:?}");
                    assert_eq!(code, Some(1001));
                    break;
                }
                Some(Ok(_)) => {}
                other => panic!("socket ended without a close frame: {other:?}"),
            }
        }
    }
}

async fn next_text(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> Value {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("frame")
            .expect("open")
            .expect("ok")
        {
            Message::Text(t) => return serde_json::from_str(&t).unwrap(),
            Message::Ping(_) | Message::Pong(_) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
}
