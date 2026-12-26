// SPDX-License-Identifier: AGPL-3.0-or-later
//! Push: the APNs sender against a fake APNs endpoint (HTTP/2, prior knowledge), and the push
//! relay in both roles. No real push is ever sent.

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::signature::{
    self, ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode as HttpStatus};
use axum::response::IntoResponse;
use axum::routing::post;
use base64::Engine;
use common::*;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tdrive_server::Config;
use tdrive_server::config::PushMode;
use tdrive_server::push::relay::{self, SealedTokenBody};

const PW: &str = "push test password";
const TEAM: &str = "TEAM123456";
const KID: &str = "KEY1234567";

#[derive(Debug, Clone)]
struct Seen {
    token: String,
    headers: HashMap<String, String>,
    body: Value,
    http2: bool,
}

#[derive(Clone, Default)]
struct Fake {
    seen: Arc<Mutex<Vec<Seen>>>,
    answers: Arc<Mutex<HashMap<String, (u16, Value)>>>,
}

impl Fake {
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn answer(&self, token: &str, status: u16, body: Value) {
        self.answers.lock().unwrap().insert(token.to_owned(), (status, body));
    }
}

async fn apns_handler(
    State(fake): State<Fake>,
    Path(token): Path<String>,
    version: axum::http::Version,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    let headers: HashMap<String, String> = headers
        .iter()
        .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
        .collect();
    fake.seen.lock().unwrap().push(Seen {
        token: token.clone(),
        headers,
        body: serde_json::from_str(&body).unwrap_or(Value::Null),
        http2: version == axum::http::Version::HTTP_2,
    });
    let answer = fake.answers.lock().unwrap().get(&token).cloned();
    match answer {
        Some((status, body)) => {
            (HttpStatus::from_u16(status).unwrap(), body.to_string()).into_response()
        }
        None => (HttpStatus::OK, String::new()).into_response(),
    }
}

/// A fake APNs on 127.0.0.1 and a fresh P-256 provider key (PEM file) for it.
async fn fake_apns(dir: &std::path::Path) -> (Fake, String, std::path::PathBuf, Vec<u8>) {
    let fake = Fake::default();
    let app = Router::new().route("/3/device/{token}", post(apns_handler)).with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let public = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
        .unwrap()
        .public_key()
        .as_ref()
        .to_vec();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref())
    );
    let path = dir.join("AuthKey.p8");
    std::fs::write(&path, pem).unwrap();
    (fake, url, path, public)
}

fn apns_config(c: &mut Config, url: &str, key: &std::path::Path) {
    relaxed(c);
    c.push.mode = PushMode::Apns;
    c.push.apns_team_id = Some(TEAM.into());
    c.push.apns_key_id = Some(KID.into());
    c.push.apns_key_file = Some(key.to_path_buf());
    url.clone_into(&mut c.push.apns_url);
    url.clone_into(&mut c.push.apns_sandbox_url);
    c.push.debounce_millis = 300;
    c.push.min_interval_secs = 3600;
}

/// Verifies the provider token: ES256 over `header.claims`, `kid`, `iss`, recent `iat`.
fn check_jwt(authorization: &str, public: &[u8]) {
    let token = authorization.strip_prefix("bearer ").expect("bearer token");
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header: Value = serde_json::from_slice(&b64.decode(parts[0]).unwrap()).unwrap();
    let claims: Value = serde_json::from_slice(&b64.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(header, json!({"alg": "ES256", "kid": KID}));
    assert_eq!(claims["iss"], TEAM);
    assert!(claims["iat"].as_i64().unwrap() > 1_700_000_000);
    let sig = b64.decode(parts[2]).unwrap();
    signature::UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public)
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
        .expect("ES256 signature verifies");
}

async fn register(server: &TestServer, token: &str, apns_token: &str, hint: &str) {
    let r = server
        .api()
        .put(
            "/v1/devices/current/push-tokens/apns_background",
            json!({"token": apns_token, "environment": "sandbox", "topic": "dev.tdrive.app", "routing_hint": hint}),
            Some(token),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
}

async fn ops(server: &TestServer, token: &str, n: usize) {
    let batch: Vec<(String, Vec<u8>)> = (0..n).map(|_| (uuid(), random::<64>().to_vec())).collect();
    assert_eq!(submit(&server.api(), token, &batch, None).await.status, StatusCode::OK);
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(1200)).await;
}

/// A burst of operations from one device produces exactly one background push to each other
/// device, with Apple's headers for background updates and nothing but the routing hint.
#[tokio::test]
async fn a_burst_of_ops_produces_one_silent_push_per_other_device() {
    let dir = tempfile::tempdir().unwrap();
    let (fake, url, key, public) = fake_apns(dir.path()).await;
    let server = TestServer::start_with(|c| apns_config(c, &url, &key)).await;
    let user = User::signup(&server, "burst@example.org", PW).await;
    let phone = user.login(&server, "ios").await;
    let tablet = user.login(&server, "ipados").await;
    let phone_token = "a1".repeat(32);
    let tablet_token = "b2".repeat(32);
    register(&server, &phone.token, &phone_token, "hint-phone").await;
    register(&server, &tablet.token, &tablet_token, "hint-tablet").await;
    register(&server, &user.first.token, &"c3".repeat(32), "hint-origin").await;
    for _ in 0..10 {
        ops(&server, &user.first.token, 5).await;
    }
    settle().await;
    let seen = fake.seen();
    let mut tokens: Vec<&str> = seen.iter().map(|s| s.token.as_str()).collect();
    tokens.sort_unstable();
    assert_eq!(
        tokens,
        vec![phone_token.as_str(), tablet_token.as_str()],
        "one push each, none to the origin"
    );
    for s in &seen {
        assert!(s.http2, "APNs is HTTP/2");
        assert_eq!(s.headers["apns-push-type"], "background");
        assert_eq!(s.headers["apns-priority"], "5");
        assert_eq!(s.headers["apns-topic"], "dev.tdrive.app");
        assert_eq!(s.headers["apns-collapse-id"], "sync");
        assert!(s.headers["apns-expiration"].parse::<i64>().unwrap() > server.state.now());
        check_jwt(&s.headers["authorization"], &public);
        let hint = if s.token == phone_token { "hint-phone" } else { "hint-tablet" };
        assert_eq!(
            s.body,
            json!({"aps": {"content-available": 1}, "r": hint}),
            "no content beyond the hint"
        );
    }
    // within the minimum interval: no second push
    ops(&server, &user.first.token, 1).await;
    settle().await;
    assert_eq!(fake.seen().len(), 2);
}

/// A device that is already current (live WebSocket with inline delivery, or HTTP catch-up)
/// is not woken; a device that stays behind gets one more push when its interval ends.
#[tokio::test]
async fn current_devices_are_skipped_and_laggards_get_a_trailing_push() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let dir = tempfile::tempdir().unwrap();
    let (fake, url, key, _) = fake_apns(dir.path()).await;
    let server = TestServer::start_with(|c| {
        apns_config(c, &url, &key);
        c.push.min_interval_secs = 2;
    })
    .await;
    let user = User::signup(&server, "current@example.org", PW).await;
    let live = user.login(&server, "macos").await;
    let behind = user.login(&server, "ios").await;
    register(&server, &live.token, &"d4".repeat(32), "live").await;
    register(&server, &behind.token, &"e5".repeat(32), "behind").await;
    let mut request = format!("{}/v1/ws", server.ws_base).into_client_request().unwrap();
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {}", live.token).parse().unwrap());
    request.headers_mut().insert("sec-websocket-protocol", "tdrive.v1".parse().unwrap());
    request.headers_mut().insert("tdrive-client", "macos/1.0.0".parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    ws.send(Message::Text(json!({"t": "hello", "cursor": 0}).to_string().into())).await.unwrap();
    let _ = ws.next().await;

    ops(&server, &user.first.token, 3).await;
    let frame =
        tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap().unwrap().unwrap();
    assert!(
        frame.to_text().unwrap().contains("\"t\":\"ops\""),
        "inline delivery to the live device"
    );
    settle().await;
    let seen: Vec<String> = fake.seen().iter().map(|s| s.token.clone()).collect();
    assert_eq!(seen, vec!["e5".repeat(32)], "only the device that is behind");
    // more ops while the laggard is still behind: one trailing push after the interval
    ops(&server, &user.first.token, 2).await;
    tokio::time::sleep(Duration::from_millis(3500)).await;
    assert_eq!(fake.seen().len(), 2, "one trailing push");
    // the laggard catches up over HTTP: new ops do not wake it again
    server.api().get("/v1/ops?after=0", Some(&behind.token)).await;
    ops(&server, &user.first.token, 1).await;
    let _ = server.api().get("/v1/ops?after=0", Some(&behind.token)).await;
    tokio::time::sleep(Duration::from_millis(3500)).await;
    assert!(fake.seen().len() <= 3, "at most one push per interval");
}

/// Dead tokens are removed on the APNs answers that say so, and only then.
#[tokio::test]
async fn dead_tokens_are_removed() {
    let dir = tempfile::tempdir().unwrap();
    let (fake, url, key, _) = fake_apns(dir.path()).await;
    let server = TestServer::start_with(|c| apns_config(c, &url, &key)).await;
    let user = User::signup(&server, "dead@example.org", PW).await;
    let now_ms = server.state.now() * 1000;
    let cases = [
        (
            "f6".repeat(32),
            410,
            json!({"reason": "Unregistered", "timestamp": now_ms + 60_000}),
            true,
        ),
        ("a7".repeat(32), 400, json!({"reason": "BadDeviceToken"}), true),
        ("b8".repeat(32), 400, json!({"reason": "DeviceTokenNotForTopic"}), true),
        // APNs noticed before the device registered this token again: keep it
        (
            "c9".repeat(32),
            410,
            json!({"reason": "Unregistered", "timestamp": now_ms - 86_400_000}),
            false,
        ),
        ("d0".repeat(32), 429, json!({"reason": "TooManyRequests"}), false),
        ("e1".repeat(32), 500, json!({"reason": "InternalServerError"}), false),
    ];
    for (token, status, body, _) in &cases {
        let device = user.login(&server, "ios").await;
        fake.answer(token, *status, body.clone());
        register(&server, &device.token, token, "h").await;
    }
    ops(&server, &user.first.token, 1).await;
    settle().await;
    for (token, _, _, dead) in &cases {
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM push_tokens WHERE token = ?")
            .bind(token.as_bytes())
            .fetch_one(&server.state.db)
            .await
            .unwrap();
        assert_eq!(left == 0, *dead, "token {} ({dead})", &token[..4]);
    }
}

/// The relay in both roles: a self-hosted server forwards one sealed token per wake-up; the
/// relay (another instance of the same binary) opens it and pushes through APNs. The
/// self-hosted server never stores the raw token; the relay learns nothing but the token (and
/// which installation asked), and its payload carries no account hint.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario across both roles
async fn relay_roles_forward_opaque_wakeups() {
    let dir = tempfile::tempdir().unwrap();
    let (fake, url, key, public) = fake_apns(dir.path()).await;
    let relay_key = dir.path().join("relay-x25519.key");
    let relay_public = relay::generate_identity(&relay_key).unwrap();
    let relay_server = TestServer::start_with(|c| {
        relaxed(c);
        c.relay.enabled = true;
        c.relay.secret_key_file = relay_key.clone();
        c.relay.topics = vec!["dev.tdrive.app".into()];
        c.relay.per_token_per_hour = 3.0;
        c.push.apns_team_id = Some(TEAM.into());
        c.push.apns_key_id = Some(KID.into());
        c.push.apns_key_file = Some(key.clone());
        c.push.apns_url = url.clone();
        c.push.apns_sandbox_url = url.clone();
    })
    .await;
    let meta = relay_server.api().get("/v1/meta", None).await;
    assert_eq!(meta.body["relay"]["public_key"], relay_public.as_str());
    let (installation, secret) = relay::RelayServer::new_installation();
    sqlx::query("INSERT INTO relay_installations (id, secret_hash, created_at) VALUES (?, ?, 0)")
        .bind(&installation[..])
        .bind(&secret.hash[..])
        .execute(&relay_server.state.db)
        .await
        .unwrap();
    let secret_file = dir.path().join("relay.secret");
    std::fs::write(&secret_file, &secret.value).unwrap();
    let installation_id = tdrive_server::crypto::uuid_string(&installation);
    let self_hosted = TestServer::start_with(|c| {
        relaxed(c);
        c.push.mode = PushMode::Relay;
        c.push.relay_url = Some(relay_server.base.clone());
        c.push.relay_installation_id = Some(installation_id.clone());
        c.push.relay_secret_file = Some(secret_file.clone());
        c.push.relay_jitter_millis = 0;
        c.push.debounce_millis = 200;
    })
    .await;
    let meta = self_hosted.api().get("/v1/meta", None).await;
    assert_eq!(meta.body["push"], "relay");
    assert_eq!(meta.body["push_relay"]["installation_id"], installation_id.as_str());

    // the app seals its APNs token to the relay's public key, bound to the installation
    let relay_pk = tcore_crypto::IdentityPublicKey::from_slice(&unb64(&relay_public)).unwrap();
    let raw = "0f".repeat(32);
    let body = SealedTokenBody {
        v: 1,
        token: raw.clone(),
        env: "sandbox".into(),
        kind: "apns_background".into(),
        topic: "dev.tdrive.app".into(),
        domain: None,
    };
    let sealed = relay::seal_token(&relay_pk, &installation, &body).unwrap();
    let user = User::signup(&self_hosted, "selfhost@example.org", PW).await;
    let phone = user.login(&self_hosted, "ios").await;
    register(&self_hosted, &phone.token, &sealed, "the-hint").await;
    let r = self_hosted
        .api()
        .put(
            "/v1/devices/current/push-tokens/apns_background",
            json!({"token": raw, "environment": "sandbox", "topic": "dev.tdrive.app", "routing_hint": "x"}),
            Some(&phone.token),
        )
        .await;
    assert_eq!(r.code(), "invalid_request", "a relay-mode server refuses raw APNs tokens");

    ops(&self_hosted, &user.first.token, 4).await;
    settle().await;
    let seen = fake.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].token, raw, "the relay pushes to the raw token");
    assert_eq!(
        seen[0].body,
        json!({"aps": {"content-available": 1}}),
        "no routing hint through the relay"
    );
    assert_eq!(seen[0].headers["apns-push-type"], "background");
    check_jwt(&seen[0].headers["authorization"], &public);
    // the self-hosted server holds only the sealed blob
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token FROM push_tokens")
        .fetch_one(&self_hosted.state.db)
        .await
        .unwrap();
    assert_eq!(stored, sealed.as_bytes());
    assert!(!String::from_utf8_lossy(&stored).contains(&raw));
    // the relay stores nothing about accounts or devices
    let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM accounts")
        .fetch_one(&relay_server.state.db)
        .await
        .unwrap();
    let tokens: i64 = sqlx::query_scalar("SELECT count(*) FROM push_tokens")
        .fetch_one(&relay_server.state.db)
        .await
        .unwrap();
    assert_eq!((accounts, tokens), (0, 0));

    // authentication, installation binding, rate limits
    let wake = |secret: String, token: String| {
        let base = relay_server.base.clone();
        async move {
            reqwest::Client::new()
                .post(format!("{base}/v1/relay/push"))
                .header("tdrive-client", "tdrive-server/0.1.0")
                .bearer_auth(secret)
                .json(&json!({"token": token}))
                .send()
                .await
                .unwrap()
        }
    };
    assert_eq!(
        wake("tdr1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(), sealed.clone())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let (other_installation, other_secret) = relay::RelayServer::new_installation();
    sqlx::query("INSERT INTO relay_installations (id, secret_hash, created_at) VALUES (?, ?, 0)")
        .bind(&other_installation[..])
        .bind(&other_secret.hash[..])
        .execute(&relay_server.state.db)
        .await
        .unwrap();
    assert_eq!(
        wake(other_secret.value.clone(), sealed.clone()).await.status(),
        StatusCode::GONE,
        "a token sealed for another installation does not open"
    );
    assert_eq!(wake(secret.value.clone(), sealed.clone()).await.status(), StatusCode::ACCEPTED);
    assert_eq!(wake(secret.value.clone(), sealed.clone()).await.status(), StatusCode::ACCEPTED);
    let limited = wake(secret.value.clone(), sealed.clone()).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS, "per-token limit at the relay");
    assert!(limited.headers().contains_key("retry-after"));
    sqlx::query("UPDATE relay_installations SET disabled_at = 1 WHERE id = ?")
        .bind(&installation[..])
        .execute(&relay_server.state.db)
        .await
        .unwrap();
    assert_eq!(
        wake(secret.value.clone(), sealed.clone()).await.status(),
        StatusCode::UNAUTHORIZED,
        "disabled installation"
    );
}

/// A token APNs declares dead travels back through the relay (`410`) and is deleted on the
/// self-hosted server.
#[tokio::test]
async fn dead_tokens_through_the_relay_are_removed_on_the_self_hosted_server() {
    let dir = tempfile::tempdir().unwrap();
    let (fake, url, key, _) = fake_apns(dir.path()).await;
    let relay_key = dir.path().join("relay.key");
    let relay_public = relay::generate_identity(&relay_key).unwrap();
    let relay_server = TestServer::start_with(|c| {
        relaxed(c);
        c.relay.enabled = true;
        c.relay.secret_key_file = relay_key.clone();
        c.relay.topics = vec!["dev.tdrive.app".into()];
        c.push.apns_team_id = Some(TEAM.into());
        c.push.apns_key_id = Some(KID.into());
        c.push.apns_key_file = Some(key.clone());
        c.push.apns_url = url.clone();
        c.push.apns_sandbox_url = url.clone();
    })
    .await;
    let (installation, secret) = relay::RelayServer::new_installation();
    sqlx::query("INSERT INTO relay_installations (id, secret_hash, created_at) VALUES (?, ?, 0)")
        .bind(&installation[..])
        .bind(&secret.hash[..])
        .execute(&relay_server.state.db)
        .await
        .unwrap();
    let secret_file = dir.path().join("relay.secret");
    std::fs::write(&secret_file, &secret.value).unwrap();
    let self_hosted = TestServer::start_with(|c| {
        relaxed(c);
        c.push.mode = PushMode::Relay;
        c.push.relay_url = Some(relay_server.base.clone());
        c.push.relay_installation_id = Some(tdrive_server::crypto::uuid_string(&installation));
        c.push.relay_secret_file = Some(secret_file.clone());
        c.push.relay_jitter_millis = 0;
        c.push.debounce_millis = 200;
    })
    .await;
    let raw = "1d".repeat(32);
    fake.answer(&raw, 410, json!({"reason": "Unregistered", "timestamp": i64::MAX / 2}));
    let pk = tcore_crypto::IdentityPublicKey::from_slice(&unb64(&relay_public)).unwrap();
    let sealed = relay::seal_token(
        &pk,
        &installation,
        &SealedTokenBody {
            v: 1,
            token: raw,
            env: "production".into(),
            kind: "apns_background".into(),
            topic: "dev.tdrive.app".into(),
            domain: None,
        },
    )
    .unwrap();
    let user = User::signup(&self_hosted, "relaydead@example.org", PW).await;
    let phone = user.login(&self_hosted, "ios").await;
    register(&self_hosted, &phone.token, &sealed, "h").await;
    ops(&self_hosted, &user.first.token, 1).await;
    settle().await;
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM push_tokens")
        .fetch_one(&self_hosted.state.db)
        .await
        .unwrap();
    assert_eq!(left, 0, "the dead token was removed");
}

/// The relay pushes only for the app's own topics. A
/// registered installation that seals a token for another topic gets nothing sent to APNs.
#[tokio::test]
async fn relay_refuses_tokens_for_foreign_topics() {
    let dir = tempfile::tempdir().unwrap();
    let (fake, url, key, _public) = fake_apns(dir.path()).await;
    let relay_key = dir.path().join("relay-x25519.key");
    let relay_public = relay::generate_identity(&relay_key).unwrap();
    let relay_server = TestServer::start_with(|c| {
        relaxed(c);
        c.relay.enabled = true;
        c.relay.secret_key_file = relay_key.clone();
        c.relay.topics = vec!["dev.tdrive.app".into()];
        c.push.apns_team_id = Some(TEAM.into());
        c.push.apns_key_id = Some(KID.into());
        c.push.apns_key_file = Some(key.clone());
        c.push.apns_url = url.clone();
        c.push.apns_sandbox_url = url.clone();
    })
    .await;
    let (installation, secret) = relay::RelayServer::new_installation();
    sqlx::query("INSERT INTO relay_installations (id, secret_hash, created_at) VALUES (?, ?, 0)")
        .bind(&installation[..])
        .bind(&secret.hash[..])
        .execute(&relay_server.state.db)
        .await
        .unwrap();
    let relay_pk = tcore_crypto::IdentityPublicKey::from_slice(&unb64(&relay_public)).unwrap();
    let wake = |topic: &str| {
        let body = SealedTokenBody {
            v: 1,
            token: "0f".repeat(32),
            env: "sandbox".into(),
            kind: "apns_background".into(),
            topic: topic.into(),
            domain: None,
        };
        relay::seal_token(&relay_pk, &installation, &body).unwrap()
    };
    let http = reqwest::Client::new();
    let post = |sealed: String| {
        http.post(format!("{}/v1/relay/push", relay_server.base))
            .header("tdrive-client", "tdrive-server/0.1.0")
            .bearer_auth(&secret.value)
            .json(&json!({"token": sealed}))
            .send()
    };
    let r = post(wake("com.example.other-app")).await.unwrap();
    assert_ne!(r.status(), StatusCode::ACCEPTED, "a foreign topic is refused");
    settle().await;
    assert!(fake.seen().is_empty(), "nothing reached APNs for a foreign topic");
    let r = post(wake("dev.tdrive.app")).await.unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED, "sanity: the app's own topic is pushed");
    settle().await;
    assert_eq!(fake.seen().len(), 1);
}

const PHOTOS_TOPIC: &str = "dev.tdrive.photos";

async fn register_topic(server: &TestServer, token: &str, apns_token: &str, topic: &str) {
    let r = server
        .api()
        .put(
            "/v1/devices/current/push-tokens/apns_background",
            json!({"token": apns_token, "environment": "production", "topic": topic, "routing_hint": "hint"}),
            Some(token),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
}

fn upload_config(c: &mut Config, url: &str, key: &std::path::Path) {
    apns_config(c, url, key);
    c.push.apns_topics.push(PHOTOS_TOPIC.into());
    c.push.upload_topics = vec![PHOTOS_TOPIC.into()];
    c.push.upload_min_interval_secs = 3;
    c.push.upload_reminder_secs = 0;
}

fn account_bytes(session: &Session) -> [u8; 16] {
    *uuid::Uuid::parse_str(&session.account_id).unwrap().as_bytes()
}

fn stored(server: &TestServer, account: [u8; 16]) {
    server.state.push.account_event(account, "gateway_upload_stored");
}

/// A burst of stored gateway uploads wakes the photo app's device once (silent background
/// push), then once more when the interval ends; the drive app's device is not woken for
/// uploads, and the photo app's device is not woken for op-log activity.
#[tokio::test]
async fn stored_uploads_wake_only_the_photo_app_and_a_burst_shares_one_push() {
    let dir = tempfile::tempdir().unwrap();
    let (fake, url, key, public) = fake_apns(dir.path()).await;
    let server = TestServer::start_with(|c| upload_config(c, &url, &key)).await;
    let user = User::signup(&server, "uploads@example.org", PW).await;
    let photos = user.login(&server, "ios").await;
    let drive = user.login(&server, "ios").await;
    let photos_token = "a7".repeat(32);
    let drive_token = "b8".repeat(32);
    register_topic(&server, &photos.token, &photos_token, PHOTOS_TOPIC).await;
    register_topic(&server, &drive.token, &drive_token, "dev.tdrive.app").await;
    let account = account_bytes(&photos);

    for _ in 0..20 {
        stored(&server, account);
    }
    settle().await;
    let seen = fake.seen();
    assert_eq!(seen.len(), 1, "one push for the burst");
    let s = &seen[0];
    assert_eq!(s.token, photos_token, "only the app that adopts uploads");
    assert!(s.http2);
    assert_eq!(s.headers["apns-push-type"], "background");
    assert_eq!(s.headers["apns-priority"], "5");
    assert_eq!(s.headers["apns-topic"], PHOTOS_TOPIC);
    check_jwt(&s.headers["authorization"], &public);
    assert_eq!(
        s.body,
        json!({"aps": {"content-available": 1}, "r": "hint"}),
        "silent: no alert, sound or badge"
    );

    // More uploads within the interval: nothing now, one trailing push when it ends.
    stored(&server, account);
    stored(&server, account);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(fake.seen().len(), 1, "within upload_min_interval_secs");
    tokio::time::sleep(Duration::from_millis(3500)).await;
    let seen = fake.seen();
    assert_eq!(seen.len(), 2, "one trailing push");
    assert_eq!(seen[1].token, photos_token);

    // Op-log activity wakes the drive app, never the photo app.
    tokio::time::sleep(Duration::from_millis(3000)).await;
    ops(&server, &user.first.token, 3).await;
    settle().await;
    let tokens: Vec<String> = fake.seen().iter().skip(2).map(|s| s.token.clone()).collect();
    assert_eq!(tokens, vec![drive_token]);
}

/// Stored uploads that nobody adopted get exactly one reminder push; adopted ones get none.
#[tokio::test]
async fn waiting_uploads_get_one_reminder() {
    let dir = tempfile::tempdir().unwrap();
    let (fake, url, key, _) = fake_apns(dir.path()).await;
    let server = TestServer::start_with(|c| {
        upload_config(c, &url, &key);
        c.push.upload_min_interval_secs = 1;
        c.push.upload_reminder_secs = 2;
    })
    .await;
    let waiting = User::signup(&server, "waiting@example.org", PW).await;
    let adopted = User::signup(&server, "adopted@example.org", PW).await;
    let waiting_token = "c9".repeat(32);
    let adopted_token = "d0".repeat(32);
    register_topic(&server, &waiting.first.token, &waiting_token, PHOTOS_TOPIC).await;
    register_topic(&server, &adopted.first.token, &adopted_token, PHOTOS_TOPIC).await;
    let now = server.state.now();
    sqlx::query(
        "INSERT INTO gateway_uploads (id, account_id, device_id, mode, state, target_name, created_at, updated_at, expires_at) \
         VALUES (?, ?, ?, 'seal_on_receipt', 'stored', 'blob', ?, ?, ?)",
    )
    .bind(&random::<16>()[..])
    .bind(&account_bytes(&waiting.first)[..])
    .bind(&random::<16>()[..])
    .bind(now)
    .bind(now)
    .bind(now + 86_400)
    .execute(&server.state.db)
    .await
    .unwrap();

    stored(&server, account_bytes(&waiting.first));
    stored(&server, account_bytes(&adopted.first));
    settle().await;
    assert_eq!(fake.seen().len(), 2, "one push each when the upload is stored");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let tokens: Vec<String> = fake.seen().iter().skip(2).map(|s| s.token.clone()).collect();
    assert_eq!(tokens, vec![waiting_token], "a reminder only where an upload still waits");
    tokio::time::sleep(Duration::from_millis(4500)).await;
    assert_eq!(fake.seen().len(), 3, "one reminder is enough");
}

/// Without `upload_topics` (the default) a stored upload wakes every token, as before.
#[tokio::test]
async fn without_upload_topics_a_stored_upload_wakes_every_device() {
    let dir = tempfile::tempdir().unwrap();
    let (fake, url, key, _) = fake_apns(dir.path()).await;
    let server = TestServer::start_with(|c| apns_config(c, &url, &key)).await;
    let user = User::signup(&server, "everyone@example.org", PW).await;
    let other = user.login(&server, "ios").await;
    register(&server, &user.first.token, &"e1".repeat(32), "one").await;
    register(&server, &other.token, &"f2".repeat(32), "two").await;
    stored(&server, account_bytes(&other));
    settle().await;
    assert_eq!(fake.seen().len(), 2);
}
