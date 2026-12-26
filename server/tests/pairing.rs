// SPDX-License-Identifier: AGPL-3.0-or-later
//! Device pairing by QR code: the six
//! `/v1/pairing/*` routes, their order of checks, lifetimes, limits and the revocation hooks.
//!
//! Actors: the "TV" is a bare HTTP client with no session; the "phone" is a full device that
//! knows MK and runs the real `tcore_crypto::pairing` code (challenge, grant, response).

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tdrive_server::Config;
use tdrive_server::mail::MailKind;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

const PW: &str = "pairing test passphrase";

/// Relaxed limits, also for link creation (every request comes from 127.0.0.1).
fn config(c: &mut Config) {
    relaxed(c);
    c.limits.pairing.create_per_minute = 10_000.0;
    c.limits.pairing.create_per_hour = 10_000.0;
}

/// The TV polls every 2 s; tests that poll back to back wait for the link's bucket (1/s, burst 2).
async fn tick() {
    tokio::time::sleep(Duration::from_millis(1100)).await;
}

/// Relaxed limits, `127.0.0.1` a trusted proxy (so `X-Forwarded-For` sets the client IP).
fn proxied(c: &mut Config) {
    relaxed(c);
    c.server.trusted_proxies = vec!["127.0.0.1".into()];
}

async fn setup(email: &str) -> (TestServer, Api, User, Session) {
    let server = TestServer::start_with(config).await;
    let api = server.api();
    let user = User::signup(&server, email, PW).await;
    let phone = user.login(&server, "ios").await;
    (server, api, user, phone)
}

fn not_found(r: &Resp) {
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{:?}", r.body);
    assert_eq!(r.code(), "pairing_not_found", "{:?}", r.body);
}

/// The fixed `404` body (one body for every reason).
async fn unknown_link_body(api: &Api) -> Value {
    let r = api
        .send_pairing(
            Method::GET,
            &format!("/v1/pairing/links/{}", uuid()),
            None,
            Some(&format!("tdp1_{}", b64(&random::<32>()))),
            None,
            None,
        )
        .await;
    not_found(&r);
    r.body
}

async fn approve(api: &Api, tv: &Tv, body: Value, token: &str) -> Resp {
    api.post(&format!("{}/approve", tv.path()), body, Some(token)).await
}

async fn device_count(server: &TestServer, account: &str) -> i64 {
    let id = tdrive_server::crypto::parse_uuid(account).unwrap();
    sqlx::query_scalar("SELECT count(*) FROM devices WHERE account_id = ?")
        .bind(&id[..])
        .fetch_one(&server.state.db)
        .await
        .unwrap()
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect(server: &TestServer, token: &str) -> Ws {
    let mut request = format!("{}/v1/ws", server.ws_base).into_client_request().unwrap();
    request.headers_mut().insert("authorization", format!("Bearer {token}").parse().unwrap());
    request.headers_mut().insert("sec-websocket-protocol", "tdrive.v1".parse().unwrap());
    request.headers_mut().insert("tdrive-client", "ios/1.0.0".parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(request).await.expect("socket opens");
    ws.send(Message::Text(json!({"t": "hello", "cursor": 0}).to_string().into())).await.unwrap();
    let welcome = next_json(&mut ws).await.expect("welcome");
    assert_eq!(welcome["t"], "welcome");
    ws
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

// ---------------------------------------------------------------------------------------------
// 1. happy path

#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn tv_pairs_with_a_phone_and_gets_a_viewer_session_and_the_grant() {
    let (server, api, user, phone) = setup("happy@example.org").await;
    let blob = seal(&user.keys.master_key, b"sftp://box", b"storage");
    let r = api
        .put(
            "/v1/storage-connection",
            json!({"expected_version": 0, "blob": b64(&blob)}),
            Some(&phone.token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let ops: Vec<(String, Vec<u8>)> = (0..3).map(|_| (uuid(), random::<40>().to_vec())).collect();
    assert_eq!(submit(&api, &phone.token, &ops, None).await.status, StatusCode::OK);
    let mut ws = connect(&server, &user.first.token).await;

    // create
    let now = server.state.now();
    let tv = Tv::create(&api).await;
    assert!(
        tv.claim_token.starts_with("tdp1_") && tv.claim_token.len() == 48,
        "{}",
        tv.claim_token
    );
    assert!((now + 600..=now + 601).contains(&tv.expires_at));
    assert_eq!(tv.created["poll_interval"], 2);
    assert_eq!(tdrive_server::crypto::parse_uuid(&tv.link_id).map(|b| b[6] >> 4), Some(4));
    let r = tv.poll(&api).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["state"], "waiting");
    assert!(r.body.get("hello_nonce").is_none(), "{:?}", r.body);
    assert_eq!(r.body["expires_at"], tv.expires_at);

    // hello
    let nonce = random::<16>();
    let r = phone_hello(&api, &tv, &phone.token, &nonce).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["role"], "viewer");
    assert_eq!(r.body["device"], json!({"platform": "other", "client_version": "1.0.0"}));
    assert_eq!(r.body["network"], "unknown", "loopback is never `same`");
    assert_eq!(r.body["expires_at"], tv.expires_at);
    assert!(r.body["created_at"].as_i64().unwrap() <= now + 1);
    let challenge = r.body["challenge"].as_str().unwrap().to_owned();
    assert_eq!(unb64(&challenge).len(), 80);

    // the TV sees the nonce and shows the code computed from it
    tick().await;
    let r = tv.poll(&api).await;
    assert_eq!(r.body["state"], "hello");
    assert_eq!(unb64(r.body["hello_nonce"].as_str().unwrap()), nonce);
    let tv_code = tcore_crypto::pairing::confirmation_code(
        &tv.secret,
        &tv.link(),
        &tcore_crypto::pairing::HelloNonce::from_bytes(nonce),
        &tv.key.public_key(),
        PAIRING_ORIGIN,
    );

    // approve with a real grant
    let approval = phone_approval(&user, &phone.device_id, &tv, &challenge);
    assert_eq!(approval.grant.len(), 560);
    let r = approve(&api, &tv, approval.body(), &phone.token).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    tick().await;
    let r = tv.poll(&api).await;
    assert_eq!(r.body["state"], "approved");
    assert_eq!(unb64(r.body["hello_nonce"].as_str().unwrap()), nonce);
    // a second poll right away and then the claim: the claim has its own bucket
    assert_eq!(tv.poll(&api).await.status, StatusCode::OK);

    // claim
    let r = tv.claim(&api, tv_claim_body()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let body = r.body;
    assert_eq!(body["account_id"], user.first.account_id.as_str());
    let tv_device = body["device_id"].as_str().unwrap().to_owned();
    assert!(tv_device != phone.device_id && tv_device != user.first.device_id);
    assert_eq!(unb64(body["grant"].as_str().unwrap()), approval.grant, "byte-identical grant");
    assert_eq!(body["replaced_devices"], 0);
    let tv_token = body["session"]["token"].as_str().unwrap().to_owned();
    let session = api.get("/v1/session", Some(&tv_token)).await;
    assert_eq!(session.status, StatusCode::OK);
    assert_eq!(session.body["role"], "viewer");
    assert_eq!(session.body["device_id"], tv_device.as_str());

    // the same account state a password sign-in returns
    let ((_, _), login_body) = login(&server, &user.email, PW, "ipados").await.unwrap();
    assert_eq!(body["key_bundle"], login_body["key_bundle"]);
    assert_eq!(body["storage_connection"], login_body["storage_connection"]);
    assert_eq!(body["op_log"], login_body["op_log"]);
    assert_eq!(body["op_log"]["head"], 3);

    // the TV opens the grant: MK, and the identity key matches the key bundle
    let opened = tcore_crypto::pairing::open_grant(
        &tv.key,
        &tv.secret,
        &tv.link(),
        &user.first.account_id.parse().unwrap(),
        PAIRING_ORIGIN,
        &unb64(body["grant"].as_str().unwrap()),
    )
    .expect("grant opens on the TV");
    assert_eq!(opened.master_key.expose_secret(), &user.keys.master_key);
    assert_eq!(
        b64(opened.master_key.identity().public_key().as_bytes()),
        body["key_bundle"]["public_key"].as_str().unwrap()
    );
    assert_eq!(*opened.email, user.email);
    // the code the phone would compute equals the TV's
    let phone_code = tcore_crypto::pairing::confirmation_code(
        &tv.secret,
        &tv.link(),
        &tcore_crypto::pairing::HelloNonce::from_bytes(nonce),
        &tv.key.public_key(),
        PAIRING_ORIGIN,
    );
    assert!(phone_code.matches(tv_code.as_str()));

    // every other device learns of it
    let ev = next_json(&mut ws).await.unwrap();
    assert_eq!(ev, json!({"t": "event", "kind": "device_added", "device_id": tv_device}));

    // the device: platform from the descriptor, role viewer, no name; refused writes
    let devices = api.get("/v1/devices", Some(&phone.token)).await;
    let entry = devices.body["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device_id"] == tv_device.as_str())
        .cloned()
        .unwrap();
    assert_eq!(entry["platform"], "other");
    assert_eq!(entry["role"], "viewer");
    assert!(entry["display_name_ct"].is_null(), "{entry}");
    let r = submit(&api, &tv_token, &[(uuid(), b"x".to_vec())], None).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "view_only_device"));

    // single use
    not_found(&tv.poll(&api).await);
    not_found(&tv.claim(&api, tv_claim_body()).await);
    assert_eq!(server.state.pairing.len(), 0);
}

// ---------------------------------------------------------------------------------------------
// 2. claim token

#[tokio::test]
async fn wrong_claim_tokens_look_like_unknown_links_and_five_remove_the_link() {
    let (server, api, _user, _phone) = setup("token@example.org").await;
    let unknown = unknown_link_body(&api).await;
    let tv = Tv::create(&api).await;
    let wrong = format!("tdp1_{}", b64(&random::<32>()));
    let path = tv.path();

    let r = api.send_pairing(Method::GET, &path, None, Some(&wrong), None, None).await;
    not_found(&r);
    assert_eq!(r.body, unknown, "same body as an unknown link");
    let r = api
        .send_pairing(
            Method::POST,
            &format!("{path}/claim"),
            Some(tv_claim_body()),
            Some(&wrong),
            None,
            None,
        )
        .await;
    assert_eq!(r.body, unknown);
    let r = api.send_pairing(Method::DELETE, &path, None, Some(&wrong), None, None).await;
    assert_eq!(r.body, unknown);
    // a malformed and a missing token count too
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let r = api.send_pairing(Method::GET, &path, None, Some("not-a-token"), None, None).await;
    assert_eq!(r.body, unknown);
    // the right token still works after four strikes
    tick().await;
    assert_eq!(tv.poll(&api).await.status, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let r = api.send_pairing(Method::GET, &path, None, None, None, None).await;
    assert_eq!(r.body, unknown);
    // the fifth removed it
    tokio::time::sleep(Duration::from_millis(1100)).await;
    not_found(&tv.poll(&api).await);
    assert_eq!(server.state.pairing.len(), 0);

    // a link id that is not a UUID
    for path in ["/v1/pairing/links/abc", "/v1/pairing/links/abc/claim"] {
        let method = if path.ends_with("claim") { Method::POST } else { Method::GET };
        let r = api
            .send_pairing(method, path, Some(tv_claim_body()), Some(&tv.claim_token), None, None)
            .await;
        assert_eq!(r.body, unknown, "{path}");
    }
}

// ---------------------------------------------------------------------------------------------
// 3. hello

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn hello_rules() {
    let (server, api, user, phone) = setup("hello@example.org").await;
    let other = user.login(&server, "ipados").await;
    let viewer = user.login_viewer(&server, "other").await;
    let tv = Tv::create(&api).await;
    let nonce = random::<16>();
    let hello_path = format!("{}/hello", tv.path());

    // session, role and body come first
    let r = api.post(&hello_path, json!({"hello_nonce": b64(&nonce)}), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = phone_hello(&api, &tv, &viewer.token, &nonce).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "view_only_device"));
    for bad in [b64(&[1; 15]), b64(&[1; 17]), "!!".to_owned()] {
        let r = api.post(&hello_path, json!({"hello_nonce": bad}), Some(&phone.token)).await;
        assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let r =
        phone_hello(&api, &Tv { link_id: uuid(), ..Tv::create(&api).await }, &phone.token, &nonce)
            .await;
    not_found(&r);

    // the first hello binds; a replay with the same session and nonce gets the same answer
    let first = phone_hello(&api, &tv, &phone.token, &nonce).await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.body);
    let replay = phone_hello(&api, &tv, &phone.token, &nonce).await;
    assert_eq!(replay.status, StatusCode::OK);
    assert_eq!(replay.body, first.body, "replayed answer");
    // same session, other nonce → state; another device → in use
    let r = phone_hello(&api, &tv, &phone.token, &random::<16>()).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "pairing_state"));
    let r = phone_hello(&api, &tv, &other.token, &nonce).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "pairing_in_use"));
    let stranger = User::signup(&server, "stranger@example.org", PW).await;
    let r = phone_hello(&api, &tv, &stranger.first.token, &nonce).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "pairing_in_use"));
    // the phone's view of the TV
    assert_eq!(tv.poll(&api).await.body["state"], "hello");

    // expiry: a hello at minute 9 extends the link to at least now + 180
    let late = Tv::create(&api).await;
    server.clock.advance(540);
    let now = server.state.now();
    let r = phone_hello(&api, &late, &phone.token, &random::<16>()).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let expires = r.body["expires_at"].as_i64().unwrap();
    assert!(expires >= now + 180, "{expires} vs {now}");
    assert_eq!(late.poll(&api).await.body["expires_at"], expires);
    // the earlier link (no hello since) is gone after 600 s; a hello then is 404
    server.clock.advance(61);
    let r = phone_hello(&api, &tv, &phone.token, &nonce).await;
    not_found(&r);
    let unseen = Tv::create(&api).await;
    server.clock.advance(601);
    not_found(&phone_hello(&api, &unseen, &phone.token, &random::<16>()).await);

    // no identity key in the key bundle → 409 no_identity_key
    let fresh = Tv::create(&api).await;
    let account = tdrive_server::crypto::parse_uuid(&user.first.account_id).unwrap();
    sqlx::query("UPDATE key_bundles SET public_key = x'00' WHERE account_id = ?")
        .bind(&account[..])
        .execute(&server.state.db)
        .await
        .unwrap();
    let r = phone_hello(&api, &fresh, &phone.token, &random::<16>()).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "no_identity_key"));
    assert_eq!(fresh.poll(&api).await.body["state"], "waiting", "nothing bound");
}

// ---------------------------------------------------------------------------------------------
// 4. approve

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn approve_rules() {
    let (server, api, user, phone) = setup("approve@example.org").await;
    let other = user.login(&server, "ipados").await;

    // before hello: the caller is not the hello session → 404
    let tv = Tv::create(&api).await;
    let dummy = json!({"grant": b64(&[0; 560]), "response": b64(&[0; 32])});
    not_found(&approve(&api, &tv, dummy.clone(), &phone.token).await);
    assert_eq!(tv.poll(&api).await.body["state"], "waiting");

    let r = phone_hello(&api, &tv, &phone.token, &random::<16>()).await;
    let approval =
        phone_approval(&user, &phone.device_id, &tv, r.body["challenge"].as_str().unwrap());
    // a viewer (403 before anything else), another device of the account, no session at all
    let viewer = user.login_viewer(&server, "other").await;
    let r = approve(&api, &tv, approval.body(), &viewer.token).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "view_only_device"));
    not_found(&approve(&api, &tv, approval.body(), &other.token).await);
    let r = api.post(&format!("{}/approve", tv.path()), approval.body(), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // lengths
    for body in [
        json!({"grant": b64(&approval.grant[..559]), "response": b64(&approval.response)}),
        json!({"grant": b64(&[approval.grant.clone(), vec![0]].concat()), "response": b64(&approval.response)}),
        json!({"grant": b64(&approval.grant), "response": b64(&approval.response[..31])}),
        json!({"grant": "!!", "response": b64(&approval.response)}),
    ] {
        let r = approve(&api, &tv, body, &phone.token).await;
        assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "invalid_request"));
    }
    // over the body limit
    let huge = json!({"grant": "A".repeat(1_100_000), "response": b64(&approval.response)});
    let r = approve(&api, &tv, huge, &phone.token).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(tv.poll(&api).await.body["state"], "hello", "nothing changed");

    // the right approval; a retry with the identical body is 204 again; a different one is 409
    let now = server.state.now();
    assert_eq!(
        approve(&api, &tv, approval.body(), &phone.token).await.status,
        StatusCode::NO_CONTENT
    );
    tick().await;
    let r = tv.poll(&api).await;
    assert_eq!(r.body["state"], "approved");
    let expires = r.body["expires_at"].as_i64().unwrap();
    assert!((now + 60..=now + 61).contains(&expires), "{expires} vs {now}");
    assert_eq!(
        approve(&api, &tv, approval.body(), &phone.token).await.status,
        StatusCode::NO_CONTENT
    );
    let changed = json!({"grant": b64(&approval.grant), "response": b64(&[7; 32])});
    let r = approve(&api, &tv, changed, &phone.token).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "pairing_state"));
    // the claim window is 60 s
    server.clock.advance(62);
    not_found(&tv.claim(&api, tv_claim_body()).await);

    // a wrong response: one attempt, the link is removed
    let tv = Tv::create(&api).await;
    let r = phone_hello(&api, &tv, &phone.token, &random::<16>()).await;
    let mut wrong =
        phone_approval(&user, &phone.device_id, &tv, r.body["challenge"].as_str().unwrap());
    wrong.response[0] ^= 1;
    let r = approve(&api, &tv, wrong.body(), &phone.token).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "pairing_proof_invalid"));
    not_found(&tv.poll(&api).await);
    wrong.response[0] ^= 1;
    not_found(&approve(&api, &tv, wrong.body(), &phone.token).await);

    // a stolen session without MK cannot answer: a grant sealed with a random challenge fails
    let tv = Tv::create(&api).await;
    let r = phone_hello(&api, &tv, &phone.token, &random::<16>()).await;
    assert_eq!(r.status, StatusCode::OK);
    let guess = tcore_crypto::pairing::challenge_response(
        &tcore_crypto::pairing::ChallengeSecret::from_bytes(random()),
        &tv.link(),
        &[0; 560],
    );
    let r =
        approve(&api, &tv, json!({"grant": b64(&[0; 560]), "response": b64(&guess)}), &phone.token)
            .await;
    assert_eq!(r.code(), "pairing_proof_invalid");
}

#[tokio::test]
async fn approve_refuses_an_account_at_the_device_limit_and_removes_the_link() {
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.limits.devices_per_account = 2;
    })
    .await;
    let api = server.api();
    let user = User::signup(&server, "full@example.org", PW).await;
    let phone = user.login(&server, "ios").await;
    let tv = Tv::create(&api).await;
    let r = phone_hello(&api, &tv, &phone.token, &random::<16>()).await;
    let approval =
        phone_approval(&user, &phone.device_id, &tv, r.body["challenge"].as_str().unwrap());
    let r = approve(&api, &tv, approval.body(), &phone.token).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "device_limit"));
    not_found(&tv.poll(&api).await);
}

// ---------------------------------------------------------------------------------------------
// 5. claim

#[tokio::test]
async fn claim_rules() {
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.limits.devices_per_account = 3;
    })
    .await;
    let api = server.api();
    let user = User::signup(&server, "claim@example.org", PW).await;
    let phone = user.login(&server, "ios").await;

    // before approve
    let tv = Tv::create(&api).await;
    let r = tv.claim(&api, tv_claim_body()).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "pairing_state"));
    pair(&api, &user, &phone, &tv).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;

    // descriptors: a role (named test), a name, other fields, another platform or
    // version than at creation, an unknown platform → 400, nothing created, link kept
    let before = device_count(&server, &user.first.account_id).await;
    for device in [
        json!({"platform": "other", "client_version": "1.0.0", "role": "full"}),
        json!({"platform": "other", "client_version": "1.0.0", "role": "viewer"}),
        json!({"platform": "other", "client_version": "1.0.0", "display_name_ct": b64(b"n")}),
        json!({"platform": "other", "client_version": "1.0.0", "extra": 1}),
        json!({"platform": "ios", "client_version": "1.0.0"}),
        json!({"platform": "other", "client_version": "1.0.1"}),
        json!({"platform": "tvos", "client_version": "1.0.0"}),
        json!({"platform": "other", "client_version": "1.0.0", "install_tag": b64(&[1; 31])}),
    ] {
        let r = tv.claim(&api, json!({"device": device})).await;
        assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "invalid_request"), "{device}");
    }
    // (the two mismatches reached the link and took claim-bucket tokens)
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(device_count(&server, &user.first.account_id).await, before);

    // the device limit was reached meanwhile → 403, nothing created, the link is gone
    let _third = user.login(&server, "macos").await;
    let r = tv.claim(&api, tv_claim_body()).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "device_limit"), "{:?}", r.body);
    assert_eq!(device_count(&server, &user.first.account_id).await, 3);
    not_found(&tv.claim(&api, tv_claim_body()).await);
}

#[tokio::test]
async fn claim_refuses_a_disabled_account_and_replaces_its_own_install() {
    let (server, api, user, phone) = setup("disabled@example.org").await;
    let install = b64(&random::<32>());
    let claim =
        json!({"device": {"platform": "other", "client_version": "1.0.0", "install_tag": install}});

    // a TV paired twice with the same install secret stays one device
    let tv = Tv::create(&api).await;
    pair(&api, &user, &phone, &tv).await;
    let first = tv.claim(&api, claim.clone()).await;
    assert_eq!(first.status, StatusCode::CREATED);
    let tv = Tv::create(&api).await;
    pair(&api, &user, &phone, &tv).await;
    let second = tv.claim(&api, claim.clone()).await;
    assert_eq!(second.status, StatusCode::CREATED);
    assert_eq!(second.body["replaced_devices"], 1);
    let old = first.body["session"]["token"].as_str().unwrap();
    assert_eq!(api.get("/v1/session", Some(old)).await.status, StatusCode::UNAUTHORIZED);

    let tv = Tv::create(&api).await;
    pair(&api, &user, &phone, &tv).await;
    let account = tdrive_server::crypto::parse_uuid(&user.first.account_id).unwrap();
    sqlx::query("UPDATE accounts SET status = 'disabled' WHERE id = ?")
        .bind(&account[..])
        .execute(&server.state.db)
        .await
        .unwrap();
    let before = device_count(&server, &user.first.account_id).await;
    let r = tv.claim(&api, tv_claim_body()).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "account_disabled"));
    assert_eq!(device_count(&server, &user.first.account_id).await, before);
    not_found(&tv.poll(&api).await);
}

// ---------------------------------------------------------------------------------------------
// 6. expiry, pruning, restart

#[tokio::test]
async fn links_expire_are_pruned_and_do_not_survive_a_restart() {
    let (server, api, user, phone) = setup("expiry@example.org").await;
    let untouched = Tv::create(&api).await;
    let pruned = Tv::create(&api).await;
    server.clock.advance(599);
    assert_eq!(untouched.poll(&api).await.status, StatusCode::OK);
    server.clock.advance(1);
    not_found(&untouched.poll(&api).await);
    assert_eq!(server.state.pairing.len(), 1, "the other one waits for the prune tick");
    server.state.pairing.prune(server.state.now());
    assert_eq!(server.state.pairing.len(), 0);
    not_found(&pruned.poll(&api).await);

    let tv = Tv::create(&api).await;
    pair(&api, &user, &phone, &tv).await;
    let server = server.restart().await;
    let api = server.api();
    not_found(&tv.poll(&api).await);
    not_found(&tv.claim(&api, tv_claim_body()).await);
    assert_eq!(server.state.pairing.len(), 0);
}

// ---------------------------------------------------------------------------------------------
// 7. limits

#[tokio::test]
async fn link_creation_is_limited_per_source_and_by_the_live_cap() {
    let server = TestServer::start_with(|c| {
        proxied(c);
        c.limits.pairing.create_per_56_per_hour = 3.0;
        c.limits.pairing.create_per_48_per_hour = 5.0;
    })
    .await;
    let api = server.api();
    let create = |fwd: &'static str| {
        let api = api.clone();
        async move {
            api.send_pairing(
                Method::POST,
                "/v1/pairing/links",
                Some(tv_link_body()),
                None,
                None,
                Some(fwd),
            )
            .await
        }
    };
    // 10 per minute per IPv4 address
    for _ in 0..10 {
        assert_eq!(create("203.0.113.7").await.status, StatusCode::CREATED);
    }
    let r = create("203.0.113.7").await;
    assert_eq!((r.status, r.code()), (StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
    assert!(r.headers.get("retry-after").is_some());
    assert_eq!(create("203.0.113.8").await.status, StatusCode::CREATED, "another address");

    // body validation comes before the limit
    let r = api
        .send_pairing(
            Method::POST,
            "/v1/pairing/links",
            Some(json!({"protocol": 1})),
            None,
            None,
            Some("203.0.113.7"),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // per /56: three /64s in one /56, the fourth is refused; per /48 likewise across /56s
    for fwd in ["2001:db8:1:100::1", "2001:db8:1:101::1", "2001:db8:1:102::1"] {
        assert_eq!(create(fwd).await.status, StatusCode::CREATED, "{fwd}");
    }
    assert_eq!(create("2001:db8:1:103::1").await.status, StatusCode::TOO_MANY_REQUESTS);
    for fwd in ["2001:db8:1:200::1", "2001:db8:1:300::1"] {
        assert_eq!(create(fwd).await.status, StatusCode::CREATED, "{fwd}");
    }
    let r = create("2001:db8:1:400::1").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "/48 budget used up");
    assert_eq!(create("2001:db8:2:100::1").await.status, StatusCode::CREATED, "another /48");

    // the live cap
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.limits.pairing.max_links = 2;
    })
    .await;
    let api = server.api();
    Tv::create(&api).await;
    Tv::create(&api).await;
    let r = api
        .send_pairing(Method::POST, "/v1/pairing/links", Some(tv_link_body()), None, None, None)
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::SERVICE_UNAVAILABLE, "pairing_busy"));
    let retry: i64 = r.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=600).contains(&retry), "{retry}");
    server.clock.advance(600);
    assert_eq!(Tv::create(&api).await.created["poll_interval"], 2, "expired links free the cap");
}

#[tokio::test]
async fn create_validates_the_body() {
    let (_server, api, _user, _phone) = setup("body@example.org").await;
    for body in [
        json!({"protocol": 2, "role": "viewer", "device": {"platform": "other", "client_version": "1.0.0"}}),
        json!({"protocol": 1, "role": "full", "device": {"platform": "other", "client_version": "1.0.0"}}),
        json!({"protocol": 1, "device": {"platform": "other", "client_version": "1.0.0"}}),
        json!({"protocol": 1, "role": "viewer", "device": {"platform": "other", "client_version": "1.0.0", "role": "viewer"}}),
        json!({"protocol": 1, "role": "viewer", "device": {"platform": "other", "client_version": "1.0.0", "install_tag": b64(&[0; 32])}}),
        json!({"protocol": 1, "role": "viewer", "device": {"platform": "tvos", "client_version": "1.0.0"}}),
        json!({"protocol": 1, "role": "viewer", "device": {"platform": "other", "client_version": "x"}}),
    ] {
        let r = api
            .send_pairing(Method::POST, "/v1/pairing/links", Some(body.clone()), None, None, None)
            .await;
        assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "invalid_request"), "{body}");
    }
    // TDrive-Client is required as on every /v1 route
    let r = api.send_bare(Method::POST, "/v1/pairing/links", Some(tv_link_body()), None).await;
    assert_eq!(r.code(), "client_header_required");
}

#[tokio::test]
async fn polls_hellos_and_active_links_are_limited() {
    let (server, api, user, phone) = setup("limits@example.org").await;
    // poll: burst 2, then 1/s
    let tv = Tv::create(&api).await;
    assert_eq!(tv.poll(&api).await.status, StatusCode::OK);
    assert_eq!(tv.poll(&api).await.status, StatusCode::OK);
    let r = tv.poll(&api).await;
    assert_eq!((r.status, r.code()), (StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
    assert!(r.headers.get("retry-after").is_some());
    // the token-DELETE shares the poll bucket
    let r = tv.cancel(&api).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(tv.poll(&api).await.status, StatusCode::OK);

    // at most 3 links of an account in hello/approved
    let mut tvs = Vec::new();
    for _ in 0..3 {
        let t = Tv::create(&api).await;
        assert_eq!(
            phone_hello(&api, &t, &phone.token, &random::<16>()).await.status,
            StatusCode::OK
        );
        tvs.push(t);
    }
    let other = user.login(&server, "ipados").await;
    let r = phone_hello(&api, &tv, &other.token, &random::<16>()).await;
    assert_eq!((r.status, r.code()), (StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
    let retry: i64 = r.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((590..=601).contains(&retry), "seconds until the earliest expires: {retry}");
    // cancelling one frees a slot
    let r = api.delete(&tvs[0].path(), Some(&phone.token)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(phone_hello(&api, &tv, &other.token, &random::<16>()).await.status, StatusCode::OK);
}

#[tokio::test]
async fn hello_limit_per_session_counts_replays() {
    let (_server, api, _user, phone) = setup("replays@example.org").await;
    let tv = Tv::create(&api).await;
    let nonce = random::<16>();
    for i in 0..20 {
        let r = phone_hello(&api, &tv, &phone.token, &nonce).await;
        assert_eq!(r.status, StatusCode::OK, "hello {i}: {:?}", r.body);
    }
    let r = phone_hello(&api, &tv, &phone.token, &nonce).await;
    assert_eq!((r.status, r.code()), (StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
}

// ---------------------------------------------------------------------------------------------
// 8. cancel

#[tokio::test]
async fn cancel_by_the_tv_or_the_hello_session() {
    let (server, api, user, phone) = setup("cancel@example.org").await;
    let tv = Tv::create(&api).await;
    assert_eq!(tv.cancel(&api).await.status, StatusCode::NO_CONTENT);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    not_found(&tv.poll(&api).await);

    let tv = Tv::create(&api).await;
    phone_hello(&api, &tv, &phone.token, &random::<16>()).await;
    // a viewer Bearer: 403; another account: 404; another device of the account: 404
    let viewer = user.login_viewer(&server, "other").await;
    let r = api.delete(&tv.path(), Some(&viewer.token)).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "view_only_device"));
    let stranger = User::signup(&server, "other-account@example.org", PW).await;
    not_found(&api.delete(&tv.path(), Some(&stranger.first.token)).await);
    let other = user.login(&server, "ipados").await;
    for _ in 0..6 {
        // never counted toward the five wrong tokens
        not_found(&api.delete(&tv.path(), Some(&other.token)).await);
    }
    assert_eq!(tv.poll(&api).await.body["state"], "hello");
    assert_eq!(api.delete(&tv.path(), Some(&phone.token)).await.status, StatusCode::NO_CONTENT);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    not_found(&tv.poll(&api).await);
    not_found(&api.delete(&tv.path(), Some(&phone.token)).await);
}

// ---------------------------------------------------------------------------------------------
// 9. network hint

#[tokio::test]
async fn network_hint_compares_creator_and_hello_addresses() {
    let server = TestServer::start_with(proxied).await;
    let api = server.api();
    let user = User::signup(&server, "network@example.org", PW).await;
    let phone = user.login(&server, "ios").await;
    let cases = [
        ("203.0.113.7", "203.0.113.7", "same"),
        ("203.0.113.7", "198.51.100.2", "different"),
        ("2001:db8:5:6::1", "2001:db8:5:6:ffff::2", "same"),
        ("2001:db8:5:6::1", "2001:db8:5:7::1", "different"),
        ("203.0.113.7", "2001:db8:5:6::1", "unknown"),
        ("::ffff:203.0.113.7", "203.0.113.7", "same"),
        ("10.0.0.5", "10.0.0.5", "unknown"),
        ("192.168.1.2", "203.0.113.7", "unknown"),
        ("fd00::1", "fd00::1", "unknown"),
        ("169.254.1.1", "169.254.1.1", "unknown"),
        ("fe80::1", "fe80::1", "unknown"),
    ];
    for (tv_ip, phone_ip, expected) in cases {
        let tv = Tv::create_via(&api, Some(tv_ip)).await;
        let r = api
            .send_pairing(
                Method::POST,
                &format!("{}/hello", tv.path()),
                Some(json!({"hello_nonce": b64(&random::<16>())})),
                None,
                Some(&phone.token),
                Some(phone_ip),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        assert_eq!(r.body["network"], expected, "{tv_ip} / {phone_ip}");
        api.delete(&tv.path(), Some(&phone.token)).await;
    }
}

// ---------------------------------------------------------------------------------------------
// Revocation removes the account's links in hello / approved

async fn approved_link(api: &Api, user: &User, phone: &Session) -> Tv {
    let tv = Tv::create(api).await;
    pair(api, user, phone, &tv).await;
    tv
}

async fn change_password(server: &TestServer, user: &User, token: &str, revoke: bool) {
    let api = server.api();
    let ticket = reauth(server, token, &user.password).await;
    let (record, export_key, _) = opaque_register(
        &api,
        "/v1/account/password/register",
        json!({"reauth_ticket": ticket}),
        &user.password,
        Some(token),
    )
    .await;
    let wrapped = seal(
        &kek(&export_key, &user.first.account_id),
        &user.keys.master_key,
        &mk_aad_pub(&user.first.account_id),
    );
    let version = api.get("/v1/account/key-bundle", Some(token)).await.body["version"].clone();
    let r = api
        .post(
            "/v1/account/password/complete",
            json!({"reauth_ticket": ticket, "registration_record": b64(&record), "wrapped_master_key": b64(&wrapped),
                   "expected_key_bundle_version": version, "revoke_other_sessions": revoke}),
            Some(token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

async fn recover(server: &TestServer, user: &User, skip: usize) {
    let api = server.api();
    let r = api.post("/v1/auth/recovery/start", json!({"email": user.email}), None).await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    let code = server.code(&user.email, MailKind::RecoveryCode, skip).await;
    let r = api
        .post(
            "/v1/auth/recovery/verify",
            json!({"email": user.email, "code": code, "recovery_auth_key": b64(&user.keys.rak())}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let ticket = r.body["recovery_ticket"].as_str().unwrap().to_owned();
    let (record, export_key, _) = opaque_register(
        &api,
        "/v1/auth/recovery/register",
        json!({"recovery_ticket": ticket}),
        &user.password,
        None,
    )
    .await;
    let wrapped = seal(
        &kek(&export_key, &user.first.account_id),
        &user.keys.master_key,
        &mk_aad_pub(&user.first.account_id),
    );
    let r = api
        .post(
            "/v1/auth/recovery/complete",
            json!({"recovery_ticket": ticket, "registration_record": b64(&record),
                   "wrapped_master_key": b64(&wrapped), "device": device("ios")}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one case per revocation event
async fn revocation_removes_the_accounts_pending_links() {
    let (server, api, user, phone) = setup("revoke@example.org").await;
    let bystander = User::signup(&server, "bystander@example.org", PW).await;
    let bystander_phone = bystander.login(&server, "ios").await;

    // removing a device that is not the hello device changes nothing
    let tv = approved_link(&api, &user, &phone).await;
    let spare = user.login(&server, "macos").await;
    let r = api.delete(&format!("/v1/devices/{}", spare.device_id), Some(&user.first.token)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(tv.poll(&api).await.body["state"], "approved");
    tv.cancel(&api).await;

    // removing the hello device (by another device)
    let tv = approved_link(&api, &user, &phone).await;
    let waiting = Tv::create(&api).await;
    let other_account = approved_link(&api, &bystander, &bystander_phone).await;
    let r = api.delete(&format!("/v1/devices/{}", phone.device_id), Some(&user.first.token)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    not_found(&tv.claim(&api, tv_claim_body()).await);
    assert_eq!(waiting.poll(&api).await.body["state"], "waiting", "unbound links stay");
    assert_eq!(other_account.poll(&api).await.body["state"], "approved", "other accounts stay");

    // logout of the hello device
    let phone = user.login(&server, "ios").await;
    let tv = approved_link(&api, &user, &phone).await;
    assert_eq!(
        api.post("/v1/auth/logout", json!({}), Some(&phone.token)).await.status,
        StatusCode::NO_CONTENT
    );
    not_found(&tv.claim(&api, tv_claim_body()).await);

    // logout/others from the hello device itself (it stays signed in)
    let phone = user.login(&server, "ios").await;
    let tv = approved_link(&api, &user, &phone).await;
    let r = api.post("/v1/auth/logout/others", json!({}), Some(&phone.token)).await;
    assert_eq!(r.status, StatusCode::OK);
    not_found(&tv.claim(&api, tv_claim_body()).await);

    // logout/all from another device
    let second = user.login(&server, "macos").await;
    let tv = approved_link(&api, &user, &phone).await;
    let r = api.post("/v1/auth/logout/all", json!({}), Some(&second.token)).await;
    assert_eq!(r.status, StatusCode::OK);
    not_found(&tv.claim(&api, tv_claim_body()).await);

    // a password change: without revocation the link stays, with it (from the hello device) it goes
    let phone = user.login(&server, "ios").await;
    let tv = approved_link(&api, &user, &phone).await;
    change_password(&server, &user, &phone.token, false).await;
    assert_eq!(tv.poll(&api).await.body["state"], "approved");
    change_password(&server, &user, &phone.token, true).await;
    not_found(&tv.claim(&api, tv_claim_body()).await);

    // recovery
    let tv = approved_link(&api, &user, &phone).await;
    recover(&server, &user, 0).await;
    not_found(&tv.claim(&api, tv_claim_body()).await);

    // account deletion
    let phone = user.login(&server, "ios").await;
    let tv = approved_link(&api, &user, &phone).await;
    let hello_only = Tv::create(&api).await;
    phone_hello(&api, &hello_only, &phone.token, &random::<16>()).await;
    let ticket = reauth(&server, &phone.token, &user.password).await;
    let r = api
        .send(
            Method::DELETE,
            "/v1/account",
            Some(json!({"reauth_ticket": ticket})),
            Some(&phone.token),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    not_found(&tv.claim(&api, tv_claim_body()).await);
    not_found(&hello_only.poll(&api).await);
    assert_eq!(other_account.poll(&api).await.body["state"], "approved");
}

// ---------------------------------------------------------------------------------------------
// metrics

#[tokio::test]
async fn metrics_count_outcomes_and_live_links() {
    let (server, api, user, phone) = setup("metrics@example.org").await;
    let tv = Tv::create(&api).await;
    pair(&api, &user, &phone, &tv).await;
    assert_eq!(tv.claim(&api, tv_claim_body()).await.status, StatusCode::CREATED);
    Tv::create(&api).await;
    let text = tdrive_server::metrics::render(&server.state.db);
    for label in ["created", "hello", "approved", "claimed"] {
        assert!(
            text.contains(&format!("tdrive_pairing_links_total{{label=\"{label}\"}}")),
            "{label}"
        );
    }
    assert!(text.contains("tdrive_pairing_links_live "), "{text}");
}

// ---------------------------------------------------------------------------------------------
// 11. hygiene: no pairing secret or id in the logs

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn logs_carry_no_token_link_id_nonce_challenge_grant_or_response() {
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        // Server-side crates only, at their most verbose (the test's own HTTP client puts link
        // ids in URLs, which are the client's business).
        .with_env_filter("tdrive_server=trace,tower_http=trace,axum=trace")
        .with_writer(move || writer.clone())
        .finish();
    // Global, so that nothing depends on which thread runs the server's tasks (no other test
    // in this binary installs a subscriber; their log lines land here too, which is harmless).
    tracing::subscriber::set_global_default(subscriber).expect("only this test sets it");

    let (server, api, user, phone) = setup("hygiene@example.org").await;
    let tv = Tv::create(&api).await;
    let nonce = random::<16>();
    let r = phone_hello(&api, &tv, &phone.token, &nonce).await;
    let challenge = r.body["challenge"].as_str().unwrap().to_owned();
    let approval = phone_approval(&user, &phone.device_id, &tv, &challenge);
    assert_eq!(
        approve(&api, &tv, approval.body(), &phone.token).await.status,
        StatusCode::NO_CONTENT
    );
    let polled = tv.poll(&api).await;
    let claimed = tv.claim(&api, tv_claim_body()).await;
    assert_eq!(claimed.status, StatusCode::CREATED);
    // error paths log too
    let wrong = format!("tdp1_{}", b64(&random::<32>()));
    api.send_pairing(Method::GET, &tv.path(), None, Some(&wrong), None, None).await;
    drop(server);

    let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    for outcome in ["created", "hello", "approved", "claimed"] {
        assert!(logs.contains(&format!("\"outcome\":\"{outcome}\"")), "captured {outcome}");
    }
    let link_bytes = tdrive_server::crypto::parse_uuid(&tv.link_id).unwrap();
    let secrets = [
        tv.claim_token.clone(),
        wrong,
        tv.link_id.clone(),
        tv.link_id.replace('-', ""),
        b64(&link_bytes),
        b64(&nonce),
        challenge,
        b64(&approval.grant),
        b64(&approval.response),
        polled.body["hello_nonce"].as_str().unwrap().to_owned(),
        claimed.body["session"]["token"].as_str().unwrap().to_owned(),
        user.email.clone(),
    ];
    for s in &secrets {
        assert!(!logs.contains(s.as_str()), "log contains a secret: {s}");
    }
}

/// A link that asks for a `web` device needs the web client on. With it off
/// no browser can be paired, so the phone must never be shown the browser sheet.
#[tokio::test]
async fn a_web_link_needs_the_web_client() {
    let (server, api, _user, _phone) = setup("web-off@example.org").await;
    assert!(server.state.web.is_none(), "the web client is off by default");
    let body = json!({"protocol": 1, "role": "viewer", "device": {"platform": "web", "client_version": "1.0.0"}});
    let r = api.send_pairing(Method::POST, "/v1/pairing/links", Some(body), None, None, None).await;
    assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "invalid_request"));
    assert_eq!(server.state.pairing.len(), 0);
}

/// A claim that lands after the approving device was removed (in the
/// moment between a device removal's database commit and its revocation of the account's links)
/// creates nothing.
#[tokio::test]
async fn a_claim_after_the_approving_device_was_removed_creates_nothing() {
    let (server, api, user, phone) = setup("gone@example.org").await;
    let tv = approved_link(&api, &user, &phone).await;
    // the device row goes, the link is still in the store (the race window)
    sqlx::query("DELETE FROM devices WHERE id = ?")
        .bind(&tdrive_server::crypto::parse_uuid(&phone.device_id).unwrap()[..])
        .execute(&server.state.db)
        .await
        .unwrap();
    let before = device_count(&server, &user.first.account_id).await;
    not_found(&tv.claim(&api, tv_claim_body()).await);
    assert_eq!(device_count(&server, &user.first.account_id).await, before);
    assert_eq!(server.state.pairing.len(), 0, "the link is gone");
}
