// SPDX-License-Identifier: AGPL-3.0-or-later
//! Regression tests for problems found while the client was written against the server.

mod common;

use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use reqwest::StatusCode;
use serde_json::json;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

const PW: &str = "fixes password";

async fn ws(
    server: &TestServer,
    token: &str,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let mut request = format!("{}/v1/ws", server.ws_base).into_client_request().unwrap();
    request.headers_mut().insert("authorization", format!("Bearer {token}").parse().unwrap());
    request.headers_mut().insert("sec-websocket-protocol", "tdrive.v1".parse().unwrap());
    request.headers_mut().insert("tdrive-client", "macos/1.0.0".parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    ws.send(Message::Text(json!({"t": "hello", "cursor": 0}).to_string().into())).await.unwrap();
    let _welcome = ws.next().await;
    ws
}

async fn close_code<
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
>(
    ws: &mut S,
) -> Option<u16> {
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

/// `wrapped_private_key` may be absent (`User::signup` sends
/// none), empty, or the `AA` placeholder; absent comes back as `AA` so old clients still parse it.
#[tokio::test]
async fn wrapped_private_key_is_optional_and_the_placeholder_still_works() {
    let server = TestServer::start().await;
    let api = server.api();
    let user = User::signup(&server, "nokey@example.org", PW).await;
    let r = api.get("/v1/account/key-bundle", Some(&user.first.token)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["wrapped_private_key"], "AA", "absent is served as the placeholder");
    let stored: Vec<u8> = sqlx::query_scalar("SELECT wrapped_private_key_ct FROM key_bundles")
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert!(stored.is_empty(), "nothing is stored for an absent value");

    assert_eq!(r.body["has_wrapped_private_key"], false);
    // The placeholder old clients send is still accepted, but stored as "no key"
    // (nothing may treat it as key material).
    for (email, value) in
        [("placeholder@example.org", json!("AA")), ("empty@example.org", json!(""))]
    {
        let skip = 0;
        api.post("/v1/auth/signup/start", json!({"email": email}), None).await;
        let code = server.code(email, tdrive_server::mail::MailKind::SignupCode, skip).await;
        let r =
            api.post("/v1/auth/signup/verify", json!({"email": email, "code": code}), None).await;
        let ticket = r.body["signup_ticket"].as_str().unwrap().to_owned();
        let account_id = r.body["account_id"].as_str().unwrap().to_owned();
        let (record, export_key, _) = opaque_register(
            &api,
            "/v1/auth/signup/register",
            json!({"signup_ticket": ticket}),
            PW,
            None,
        )
        .await;
        let keys = Keys::new();
        let r = api
            .post(
                "/v1/auth/signup/complete",
                json!({"signup_ticket": ticket, "registration_record": b64(&record),
                       "key_bundle": {"format": 1, "wrapped_master_key": b64(&seal(&kek(&export_key, &account_id), &keys.master_key, &mk_aad_pub(&account_id))),
                                      "recovery_wrapped_master_key": b64(&seal(&keys.rk(), &keys.master_key, b"r")),
                                      "recovery_auth_hash": b64(&sha256(&keys.rak())), "public_key": b64(keys.identity().public_key().as_bytes()),
                                      "wrapped_private_key": value},
                       "device": device("ios")}),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{email}: {:?}", r.body);
        let token = r.body["session"]["token"].as_str().unwrap().to_owned();
        let bundle = api.get("/v1/account/key-bundle", Some(&token)).await.body;
        assert_eq!(bundle["wrapped_private_key"], "AA");
        assert_eq!(bundle["has_wrapped_private_key"], false, "{email}");
        let stored: Vec<u8> = sqlx::query_scalar("SELECT k.wrapped_private_key_ct FROM key_bundles k JOIN accounts a ON a.id = k.account_id WHERE a.email = ?")
            .bind(email)
            .fetch_one(&server.state.db)
            .await
            .unwrap();
        assert!(stored.is_empty(), "{email}: the placeholder is not stored as key material");
    }
}

/// The sliding expiry is visible — every authenticated response carries
/// `TDrive-Session-Expires`, and `GET /v1/session` returns it.
#[tokio::test]
async fn session_expiry_is_reported_when_it_slides() {
    let server = TestServer::start().await;
    let api = server.api();
    let user = User::signup(&server, "slide@example.org", PW).await;
    let token = &user.first.token;
    let r = api.get("/v1/session", Some(token)).await;
    assert_eq!(r.status, StatusCode::OK);
    let first = r.body["expires_at"].as_i64().unwrap();
    assert_eq!(
        r.headers["tdrive-session-expires"].to_str().unwrap().parse::<i64>().unwrap(),
        first
    );
    assert_eq!(r.body["device_id"], user.first.device_id);
    server.clock.advance(3 * 86_400);
    let r = api.get("/v1/devices", Some(token)).await;
    let slid: i64 = r.headers["tdrive-session-expires"].to_str().unwrap().parse().unwrap();
    assert!(slid >= first + 3 * 86_400 - 5, "expiry moved with use: {first} -> {slid}");
    assert_eq!(
        api.get("/v1/session", Some(token)).await.body["expires_at"].as_i64().unwrap(),
        slid
    );
    // unauthenticated answers carry no expiry
    assert!(api.get("/v1/meta", None).await.headers.get("tdrive-session-expires").is_none());
}

/// `reauth/start` names the suite like `login/start`.
#[tokio::test]
async fn reauth_start_returns_the_opaque_suite() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "suite@example.org", PW).await;
    let (r, _) =
        opaque_login(&server.api(), "/v1/auth/reauth/start", None, PW, Some(&user.first.token))
            .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["opaque_suite"], 1);
}

async fn change_password(server: &TestServer, token: &str, old: &str, new: &str) {
    let api = server.api();
    let ticket = reauth(server, token, old).await;
    let (record, _export, _) = opaque_register(
        &api,
        "/v1/account/password/register",
        json!({"reauth_ticket": ticket}),
        new,
        Some(token),
    )
    .await;
    let version =
        api.get("/v1/account/key-bundle", Some(token)).await.body["version"].as_i64().unwrap();
    let r = api
        .post(
            "/v1/account/password/complete",
            json!({"reauth_ticket": ticket, "registration_record": b64(&record), "wrapped_master_key": b64(&random::<82>()),
                   "expected_key_bundle_version": version}),
            Some(token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

/// A password change between `login/start` and `login/finish` is reported as
/// `401 password_changed` — only to a client that proved the old password (no enumeration
/// oracle: wrong passwords and unknown addresses still get `invalid_credentials`).
#[tokio::test]
async fn password_change_between_start_and_finish_is_distinguishable() {
    let server = TestServer::start().await;
    let api = server.api();
    let user = User::signup(&server, "race@example.org", PW).await;
    let (_, outcome) =
        opaque_login(&api, "/v1/auth/login/start", Some(&user.email), PW, None).await;
    let Some(LoginOutcome::Ok { login_id, ke3, .. }) = outcome else { panic!("login start") };
    // A wrong password started at the same time stays a plain failure.
    let (_, wrong) =
        opaque_login(&api, "/v1/auth/login/start", Some(&user.email), "not the password", None)
            .await;
    let Some(LoginOutcome::ClientRejected { login_id: wrong_id }) = wrong else {
        panic!("client must reject")
    };

    change_password(&server, &user.first.token, PW, "the new password").await;

    let r = api
        .post(
            "/v1/auth/login/finish",
            json!({"login_id": login_id, "ke3": b64(&ke3), "device": device("ios")}),
            None,
        )
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::UNAUTHORIZED, "password_changed"));
    let r = api
        .post(
            "/v1/auth/login/finish",
            json!({"login_id": wrong_id, "ke3": b64(&random::<64>()), "device": device("ios")}),
            None,
        )
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::UNAUTHORIZED, "invalid_credentials"));
    // Unknown addresses can never reach the check.
    let (_, unknown) =
        opaque_login(&api, "/v1/auth/login/start", Some("nobody@example.org"), PW, None).await;
    let Some(LoginOutcome::ClientRejected { login_id: unknown_id }) = unknown else {
        panic!("fake login")
    };
    let r = api
        .post(
            "/v1/auth/login/finish",
            json!({"login_id": unknown_id, "ke3": b64(&random::<64>()), "device": device("ios")}),
            None,
        )
        .await;
    assert_eq!(r.code(), "invalid_credentials");
    // With the new password the login works and the key bundle is the current one.
    login(&server, &user.email, "the new password", "ios").await.expect("new password works");

    // The same for re-authentication on a session that survived the change.
    let phone = login(&server, &user.email, "the new password", "ios").await.unwrap().0.0;
    let (_, outcome) =
        opaque_login(&api, "/v1/auth/reauth/start", None, "the new password", Some(&phone.token))
            .await;
    let Some(LoginOutcome::Ok { login_id, ke3, .. }) = outcome else { panic!("reauth start") };
    change_password(&server, &user.first.token, "the new password", "third password").await;
    let r = api
        .post(
            "/v1/auth/reauth/finish",
            json!({"login_id": login_id, "ke3": b64(&ke3)}),
            Some(&phone.token),
        )
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::UNAUTHORIZED, "password_changed"));
}

/// A rejected snapshot registration does not use up
/// the per-interval allowance.
#[tokio::test]
async fn rejected_snapshot_registration_keeps_the_allowance() {
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.limits.snapshot_min_interval_secs = 60;
    })
    .await;
    let api = server.api();
    let user = User::signup(&server, "snapfix@example.org", PW).await;
    let token = &user.first.token;
    let ops: Vec<(String, Vec<u8>)> = (0..5).map(|_| (uuid(), random::<64>().to_vec())).collect();
    submit(&api, token, &ops, None).await;
    let r = api.post("/v1/snapshots", json!({"seq": 99, "locator": b64(b"l")}), Some(token)).await;
    assert_eq!(r.code(), "snapshot_out_of_order");
    let r = api.post("/v1/snapshots", json!({"seq": 3, "locator": b64(b"l")}), Some(token)).await;
    assert_eq!(
        r.status,
        StatusCode::CREATED,
        "the corrected registration is not rate limited: {:?}",
        r.body
    );
    let r = api.post("/v1/snapshots", json!({"seq": 4, "locator": b64(b"l")}), Some(token)).await;
    assert_eq!(r.code(), "rate_limited", "a successful registration still counts");
}

/// `/v1` requires `TDrive-Client`.
#[tokio::test]
async fn client_header_is_required() {
    let server = TestServer::start().await;
    let api = server.api();
    let r = api.send_bare(reqwest::Method::GET, "/v1/meta", None, None).await;
    assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "client_header_required"));
    let r = api
        .send_bare(
            reqwest::Method::POST,
            "/v1/auth/signup/start",
            Some(json!({"email": "h@example.org"})),
            None,
        )
        .await;
    assert_eq!(r.code(), "client_header_required");
    let lenient = TestServer::start_with(|c| {
        relaxed(c);
        c.accounts.require_client_header = false;
    })
    .await;
    assert_eq!(
        lenient.api().send_bare(reqwest::Method::GET, "/v1/meta", None, None).await.status,
        StatusCode::OK
    );
}

/// Sign out the other devices, or every device, without re-auth.
/// Logout keeps removing the device row. Signed-out sockets close
/// with 4401 ("session revoked"), removed devices with 4403.
#[tokio::test]
async fn sign_out_others_and_everywhere() {
    let server = TestServer::start().await;
    let api = server.api();
    let user = User::signup(&server, "everywhere@example.org", PW).await;
    let phone = user.login(&server, "ios").await;
    let tablet = user.login(&server, "ipados").await;
    let mut phone_ws = ws(&server, &phone.token).await;

    let r = api.post("/v1/auth/logout/others", json!({}), Some(&user.first.token)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["devices_removed"], 2);
    assert_eq!(close_code(&mut phone_ws).await, Some(4401));
    assert_eq!(api.get("/v1/devices", Some(&phone.token)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(api.get("/v1/devices", Some(&tablet.token)).await.status, StatusCode::UNAUTHORIZED);
    let r = api.get("/v1/devices", Some(&user.first.token)).await;
    assert_eq!(r.body["devices"].as_array().unwrap().len(), 1, "only the caller is left");

    let phone = user.login(&server, "ios").await;
    let r = api.post("/v1/auth/logout/all", json!({}), Some(&phone.token)).await;
    assert_eq!(r.body["devices_removed"], 2);
    assert_eq!(api.get("/v1/devices", Some(&phone.token)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        api.get("/v1/devices", Some(&user.first.token)).await.status,
        StatusCode::UNAUTHORIZED
    );
    let devices: i64 = sqlx::query_scalar("SELECT count(*) FROM devices")
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(devices, 0, "device rows are removed, not just sessions");

    // A single logout removes the row and closes this device's sockets with 4401.
    let phone = user.login(&server, "ios").await;
    let mut phone_ws = ws(&server, &phone.token).await;
    assert_eq!(
        api.post("/v1/auth/logout", json!({}), Some(&phone.token)).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(close_code(&mut phone_ws).await, Some(4401));
}

/// The device name is sealed with the device id in its AAD, which the device
/// learns only from the sign-in answer — so it signs in without a name and sets it afterwards,
/// on its own row (`/v1/devices/current`) or by id.
#[tokio::test]
async fn device_name_is_set_after_the_device_id_is_known() {
    let server = TestServer::start().await;
    let api = server.api();
    let user = User::signup(&server, "named@example.org", PW).await;
    let (r, outcome) =
        opaque_login(&api, "/v1/auth/login/start", Some(&user.email), PW, None).await;
    assert_eq!(r.status, StatusCode::OK);
    let Some(LoginOutcome::Ok { login_id, ke3, .. }) = outcome else { panic!() };
    let r = api
        .post("/v1/auth/login/finish", json!({"login_id": login_id, "ke3": b64(&ke3), "device": {"platform": "ios", "client_version": "1.0.0"}}), None)
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let token = r.body["session"]["token"].as_str().unwrap().to_owned();
    let device_id = r.body["device_id"].as_str().unwrap().to_owned();
    let sealed = [b"sealed-name-bound-to-".as_slice(), device_id.as_bytes()].concat();
    let r = api
        .send(
            reqwest::Method::PATCH,
            "/v1/devices/current",
            Some(json!({"display_name_ct": b64(&sealed)})),
            Some(&token),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let list = api.get("/v1/devices", Some(&user.first.token)).await;
    let mine = list.body["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device_id"] == device_id.as_str())
        .unwrap()
        .clone();
    assert_eq!(mine["display_name_ct"], b64(&sealed));
    let r = api
        .send(
            reqwest::Method::PATCH,
            &format!("/v1/devices/{device_id}"),
            Some(json!({"display_name_ct": null})),
            Some(&token),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let list = api.get("/v1/devices", Some(&token)).await;
    assert!(
        list.body["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["device_id"] == device_id.as_str() && d["display_name_ct"].is_null())
    );
}

/// Push-token wire encoding: hex for APNs tokens, base64url for
/// relay-sealed ones; with push off either form.
#[tokio::test]
async fn push_tokens_must_be_hex_or_base64url() {
    let server = TestServer::start().await;
    let api = server.api();
    let user = User::signup(&server, "tokenform@example.org", PW).await;
    let path = "/v1/devices/current/push-tokens/apns_background";
    let body = |t: &str| json!({"token": t, "environment": "sandbox", "topic": "dev.tdrive.app", "routing_hint": "r"});
    assert_eq!(
        api.put(path, body(&"0a".repeat(32)), Some(&user.first.token)).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        api.put(path, body(&b64(&[7u8; 120])), Some(&user.first.token)).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        api.put(path, body("not a token!"), Some(&user.first.token)).await.code(),
        "invalid_request"
    );
}
