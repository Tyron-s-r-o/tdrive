// SPDX-License-Identifier: AGPL-3.0-or-later
//! Accounts, OPAQUE, sessions, devices, key material over real HTTP
//! with a real `opaque-ke` client.

mod common;

use std::time::{Duration, Instant};

use common::*;
use reqwest::StatusCode;
use serde_json::json;
use tdrive_server::mail::MailKind;

const PW: &str = "correct horse battery staple";

#[tokio::test]
async fn signup_and_login_from_two_devices() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "alice@example.org", PW).await;
    let ios = user.login(&server, "ios").await;
    let ipad = user.login(&server, "ipados").await;
    assert_eq!(ios.account_id, user.first.account_id);
    assert_ne!(ios.device_id, ipad.device_id);
    assert!(ios.token.starts_with("tds1_") && ios.token.len() == 48);

    let api = server.api();
    let r = api.get("/v1/devices", Some(&ios.token)).await;
    assert_eq!(r.status, StatusCode::OK);
    let devices = r.body["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 3);
    let current: Vec<_> = devices.iter().filter(|d| d["current"] == true).collect();
    assert_eq!(current.len(), 1);
    assert_eq!(current[0]["device_id"], ios.device_id.as_str());
    assert_eq!(current[0]["platform"], "ios");
    assert_eq!(r.headers["cache-control"], "no-store");

    let r = api.get("/v1/account", Some(&ipad.token)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["email"], "alice@example.org");
    assert_eq!(r.body["key_bundle_version"], 1);
    assert_eq!(r.body["usage"]["devices"], 3);

    let r = api.get("/v1/account/key-bundle", Some(&ipad.token)).await;
    assert_eq!(r.body["version"], 1);
    assert!(r.body.get("recovery_auth_hash").is_none(), "never returned");

    // the e-mail is normalised: other case and padding log into the same account
    let ((s, _), _) = login(&server, "  ALICE@Example.org ", PW, "macos").await.unwrap();
    assert_eq!(s.account_id, user.first.account_id);
}

/// The start endpoints tell the client how long to wait before asking again: the configured
/// interval, identical for a known and an unknown address (nothing to enumerate), and also in
/// `/v1/meta`.
#[tokio::test]
async fn start_endpoints_report_the_configured_resend_interval() {
    let server = TestServer::start_with(|c| c.limits.mail_resend_interval_secs = 90).await;
    let _user = User::signup(&server, "known@example.org", PW).await;
    let api = server.api();
    for path in ["/v1/auth/signup/start", "/v1/auth/recovery/start"] {
        let known = api.post(path, json!({"email": "known@example.org"}), None).await;
        let unknown = api.post(path, json!({"email": "unknown@example.org"}), None).await;
        assert_eq!(
            (known.status, unknown.status),
            (StatusCode::ACCEPTED, StatusCode::ACCEPTED),
            "{path}"
        );
        assert_eq!(known.body, json!({"resend_after_secs": 90}), "{path}");
        assert_eq!(known.body, unknown.body, "{path}");
    }
    assert_eq!(api.get("/v1/meta", None).await.body["limits"]["mail_resend_interval_secs"], 90);
}

#[tokio::test]
async fn signup_start_is_uniform_and_existing_accounts_get_a_notice() {
    let server = TestServer::start().await;
    let _user = User::signup(&server, "taken@example.org", PW).await;
    let api = server.api();
    let a = api.post("/v1/auth/signup/start", json!({"email": "taken@example.org"}), None).await;
    let b = api.post("/v1/auth/signup/start", json!({"email": "fresh@example.org"}), None).await;
    assert_eq!((a.status, b.status), (StatusCode::ACCEPTED, StatusCode::ACCEPTED));
    assert_eq!(a.body, b.body);
    // the resend interval is a constant of the server: the same for known and unknown addresses
    assert_eq!(a.body, json!({"resend_after_secs": 300}));
    assert!(
        server
            .mailer
            .wait_for("taken@example.org", MailKind::AlreadyRegistered, 0, Duration::from_secs(5))
            .await
            .is_some()
    );
    assert!(
        server
            .mailer
            .wait_for("fresh@example.org", MailKind::SignupCode, 0, Duration::from_secs(5))
            .await
            .is_some()
    );
    // completing a second signup for a taken address is impossible: no code was ever sent
    let r = api
        .post(
            "/v1/auth/signup/verify",
            json!({"email": "taken@example.org", "code": "00000000"}),
            None,
        )
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "invalid_code"));

    let r = api.post("/v1/auth/signup/start", json!({"email": "not an address"}), None).await;
    assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "invalid_request"));
    let r = api.send(reqwest::Method::POST, "/v1/auth/signup/start", None, None).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type")
    );
}

#[tokio::test]
async fn verification_codes_have_attempt_limits_expiry_and_single_use_tickets() {
    let server = TestServer::start().await;
    let api = server.api();
    let email = "codes@example.org";
    api.post("/v1/auth/signup/start", json!({"email": email}), None).await;
    let code = server.code(email, MailKind::SignupCode, 0).await;
    let wrong = if code == "11111111" { "22222222" } else { "11111111" };
    for _ in 0..5 {
        let r =
            api.post("/v1/auth/signup/verify", json!({"email": email, "code": wrong}), None).await;
        assert_eq!(r.code(), "invalid_code");
    }
    let r = api.post("/v1/auth/signup/verify", json!({"email": email, "code": code}), None).await;
    assert_eq!(r.code(), "invalid_code", "the challenge is dead after 5 attempts");

    // a new code supersedes; expiry after 15 minutes
    api.post("/v1/auth/signup/start", json!({"email": email}), None).await;
    let code = server.code(email, MailKind::SignupCode, 1).await;
    server.clock.advance(15 * 60 + 1);
    let r = api.post("/v1/auth/signup/verify", json!({"email": email, "code": code}), None).await;
    assert_eq!(r.code(), "invalid_code", "expired");

    api.post("/v1/auth/signup/start", json!({"email": email}), None).await;
    let code = server.code(email, MailKind::SignupCode, 2).await;
    let r = api.post("/v1/auth/signup/verify", json!({"email": email, "code": code}), None).await;
    assert_eq!(r.status, StatusCode::OK);
    let ticket = r.body["signup_ticket"].as_str().unwrap().to_owned();
    assert!(ticket.starts_with("tdt1_"));
    let r = api.post("/v1/auth/signup/verify", json!({"email": email, "code": code}), None).await;
    assert_eq!(r.code(), "invalid_code", "codes are single use");

    // the ticket expires after 30 minutes
    server.clock.advance(30 * 60 + 1);
    let r = api
        .post(
            "/v1/auth/signup/register",
            json!({"signup_ticket": ticket, "registration_request": b64(&[0; 32])}),
            None,
        )
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "invalid_ticket"));
}

#[tokio::test]
async fn signup_complete_is_single_use_and_validates_opaque_messages() {
    let server = TestServer::start().await;
    let api = server.api();
    let email = "once@example.org";
    api.post("/v1/auth/signup/start", json!({"email": email}), None).await;
    let code = server.code(email, MailKind::SignupCode, 0).await;
    let r = api.post("/v1/auth/signup/verify", json!({"email": email, "code": code}), None).await;
    let ticket = r.body["signup_ticket"].as_str().unwrap().to_owned();
    let r = api
        .post(
            "/v1/auth/signup/register",
            json!({"signup_ticket": ticket, "registration_request": b64(&[7; 32])}),
            None,
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::BAD_REQUEST, "opaque_error"),
        "not a ristretto point"
    );
    let (record, _, _) = opaque_register(
        &api,
        "/v1/auth/signup/register",
        json!({"signup_ticket": ticket}),
        PW,
        None,
    )
    .await;
    let complete = json!({
        "signup_ticket": ticket,
        "registration_record": b64(&record),
        "key_bundle": {"format": 1, "wrapped_master_key": b64(&[1; 72]), "recovery_wrapped_master_key": b64(&[2; 72]),
                       "recovery_auth_hash": b64(&[3; 32]), "public_key": b64(&[4; 32]), "wrapped_private_key": b64(&[5; 72])},
        "device": device("ios"),
        "unknown_field_is_ignored": true,
    });
    let mut bad = complete.clone();
    bad["key_bundle"]["recovery_auth_hash"] = json!(b64(&[3; 31]));
    assert_eq!(api.post("/v1/auth/signup/complete", bad, None).await.code(), "invalid_request");
    let mut bad = complete.clone();
    bad["device"]["platform"] = json!("toaster");
    assert_eq!(api.post("/v1/auth/signup/complete", bad, None).await.code(), "invalid_request");
    let r = api.post("/v1/auth/signup/complete", complete.clone(), None).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let r = api.post("/v1/auth/signup/complete", complete, None).await;
    assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "invalid_ticket"));
}

/// The response to `login/start` must not reveal whether the e-mail has an account: same
/// status, same JSON shape, same KE2 length, and (approximately) the same time. The OPAQUE
/// client fails in `finish` for a wrong password and for an unknown account alike.
#[tokio::test]
async fn unknown_account_is_indistinguishable_from_wrong_password() {
    let server = TestServer::start().await;
    let _user = User::signup(&server, "known@example.org", PW).await;
    let api = server.api();

    let (known, known_outcome) = opaque_login(
        &api,
        "/v1/auth/login/start",
        Some("known@example.org"),
        "wrong password",
        None,
    )
    .await;
    let (unknown, unknown_outcome) = opaque_login(
        &api,
        "/v1/auth/login/start",
        Some("nobody@example.org"),
        "wrong password",
        None,
    )
    .await;
    assert_eq!(known.status, StatusCode::OK);
    assert_eq!(unknown.status, StatusCode::OK);
    let keys = |v: &serde_json::Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(keys(&known.body), keys(&unknown.body));
    assert_eq!(known.body["opaque_suite"], unknown.body["opaque_suite"]);
    assert_eq!(
        known.body["ke2"].as_str().unwrap().len(),
        unknown.body["ke2"].as_str().unwrap().len()
    );
    assert!(
        matches!(known_outcome, Some(LoginOutcome::ClientRejected { .. })),
        "wrong password fails in the client"
    );
    assert!(
        matches!(unknown_outcome, Some(LoginOutcome::ClientRejected { .. })),
        "unknown account fails in the client"
    );

    // A client that sends a KE3 anyway gets the same 401 for both.
    let mut bodies = Vec::new();
    for outcome in [known_outcome, unknown_outcome] {
        let Some(LoginOutcome::ClientRejected { login_id }) = outcome else { unreachable!() };
        let r = api
            .post(
                "/v1/auth/login/finish",
                json!({"login_id": login_id, "ke3": b64(&[9; 64]), "device": device("ios")}),
                None,
            )
            .await;
        assert_eq!((r.status, r.code()), (StatusCode::UNAUTHORIZED, "invalid_credentials"));
        bodies.push(r.body);
    }
    assert_eq!(bodies[0], bodies[1]);

    // Repeated probes of an unknown address get consistent fake answers (same suite; KE2
    // differs per run because of fresh nonces, exactly as for real accounts).
    let (again, _) =
        opaque_login(&api, "/v1/auth/login/start", Some("nobody@example.org"), PW, None).await;
    assert_eq!(again.status, StatusCode::OK);
}

/// Timing: interleaved samples, compared by median. Both paths do one indexed lookup and the
/// same OPAQUE work (`opaque-ke` computes the dummy record unconditionally); the remaining
/// difference is deserialising the stored record (tens of microseconds measured on a laptop,
/// medians ≈ 0.55 ms). The tolerance — 1 ms or 30 % of the larger median, whichever is larger —
/// is below what a remote observer resolves through TLS and network jitter, yet catches the
/// leaks that matter: a database write with its fsync, inline mail, a second KSF or OPAQUE
/// evaluation on one path only (each ≥ 1 ms or ≥ 30 %).
#[tokio::test]
async fn login_start_timing_does_not_depend_on_account_existence() {
    let server = TestServer::start().await;
    let _user = User::signup(&server, "timing@example.org", PW).await;
    let api = server.api();
    let mut known = Vec::new();
    let mut unknown = Vec::new();
    for i in 0..60 {
        for (email, out) in
            [("timing@example.org", &mut known), ("ghost@example.org", &mut unknown)]
        {
            let start = ClientLoginStart::new();
            let t = Instant::now();
            let r = api
                .post("/v1/auth/login/start", json!({"email": email, "ke1": start.ke1}), None)
                .await;
            let elapsed = t.elapsed();
            assert_eq!(r.status, StatusCode::OK);
            if i >= 5 {
                out.push(elapsed);
            }
        }
    }
    known.sort();
    unknown.sort();
    let (mk, mu) = (known[known.len() / 2], unknown[unknown.len() / 2]);
    let diff = mk.abs_diff(mu);
    let tolerance = Duration::from_millis(1).max(mk.max(mu).mul_f64(0.30));
    eprintln!("login/start median: known {mk:?}, unknown {mu:?}, tolerance {tolerance:?}");
    assert!(diff <= tolerance, "median known {mk:?} vs unknown {mu:?} (tolerance {tolerance:?})");
}

struct ClientLoginStart {
    ke1: String,
}

impl ClientLoginStart {
    fn new() -> Self {
        let start = opaque_ke::ClientLogin::<tdrive_server::opaque::Suite>::start(
            &mut rand_core::OsRng,
            PW.as_bytes(),
        )
        .unwrap();
        Self { ke1: b64(&start.message.serialize()) }
    }
}

#[tokio::test]
async fn login_ids_expire_and_are_single_use() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "expiry@example.org", PW).await;
    let api = server.api();
    let (_, outcome) =
        opaque_login(&api, "/v1/auth/login/start", Some(&user.email), PW, None).await;
    let Some(LoginOutcome::Ok { login_id, ke3, .. }) = outcome else { panic!() };
    server.clock.advance(121);
    let r = api
        .post(
            "/v1/auth/login/finish",
            json!({"login_id": login_id, "ke3": b64(&ke3), "device": device("ios")}),
            None,
        )
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::UNAUTHORIZED, "login_expired"));

    let (_, outcome) =
        opaque_login(&api, "/v1/auth/login/start", Some(&user.email), PW, None).await;
    let Some(LoginOutcome::Ok { login_id, ke3, .. }) = outcome else { panic!() };
    let body = json!({"login_id": login_id, "ke3": b64(&ke3), "device": device("ios")});
    assert_eq!(api.post("/v1/auth/login/finish", body.clone(), None).await.status, StatusCode::OK);
    let r = api.post("/v1/auth/login/finish", body, None).await;
    assert_eq!((r.status, r.code()), (StatusCode::UNAUTHORIZED, "login_expired"), "replay");
}

#[tokio::test]
async fn auth_rate_limits_trip_with_retry_after() {
    // default limits
    let server = TestServer::start_with(|_| {}).await;
    let api = server.api();

    // signup/start + recovery/start: 5 per source per hour, shared. There is no per-address
    // 429 any more (it let anyone lock an address's owner out):
    // an address gets one mail per resend interval, whoever asks, and the code stays valid.
    for i in 0..4 {
        let r = api.post("/v1/auth/signup/start", json!({"email": "rl@example.org"}), None).await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "attempt {i}");
    }
    let r = api.post("/v1/auth/recovery/start", json!({"email": "other@example.org"}), None).await;
    assert_eq!(r.status, StatusCode::ACCEPTED);
    let r = api.post("/v1/auth/recovery/start", json!({"email": "third@example.org"}), None).await;
    assert_eq!(
        (r.status, r.code()),
        (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
        "signup and recovery share the per-source mail budget"
    );
    assert!(r.headers["retry-after"].to_str().unwrap().parse::<u64>().unwrap() >= 1);
    assert!(
        server
            .mailer
            .wait_for("rl@example.org", MailKind::SignupCode, 0, Duration::from_secs(5))
            .await
            .is_some()
    );
    assert!(
        server
            .mailer
            .wait_for("rl@example.org", MailKind::SignupCode, 1, Duration::from_millis(300))
            .await
            .is_none(),
        "four requests for one address: one mail"
    );

    // login/start: 10 per e-mail per 15 min, then back-off (60 s first)
    let ke1 = || ClientLoginStart::new().ke1;
    for i in 0..10 {
        let r = api
            .post(
                "/v1/auth/login/start",
                json!({"email": "victim@example.org", "ke1": ke1()}),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "attempt {i}");
    }
    let r = api
        .post("/v1/auth/login/start", json!({"email": "victim@example.org", "ke1": ke1()}), None)
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.headers["retry-after"], "60");
    // 20 per IP per minute: 10 used above (+1 refused), 9 more pass, then refused
    for i in 0..9 {
        let r = api
            .post(
                "/v1/auth/login/start",
                json!({"email": format!("u{i}@example.org"), "ke1": ke1()}),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "attempt {i}");
    }
    let r = api
        .post("/v1/auth/login/start", json!({"email": "last@example.org", "ke1": ke1()}), None)
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);

    // verify: 30 per IP per hour
    for _ in 0..30 {
        api.post(
            "/v1/auth/signup/verify",
            json!({"email": "v@example.org", "code": "12345678"}),
            None,
        )
        .await;
    }
    let r = api
        .post("/v1/auth/signup/verify", json!({"email": "v@example.org", "code": "12345678"}), None)
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn per_session_rate_limit() {
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.limits.session_requests_per_min = 5.0;
    })
    .await;
    let user = User::signup(&server, "busy@example.org", PW).await;
    let api = server.api();
    for _ in 0..5 {
        assert_eq!(api.get("/v1/ops/head", Some(&user.first.token)).await.status, StatusCode::OK);
    }
    let r = api.get("/v1/ops/head", Some(&user.first.token)).await;
    assert_eq!((r.status, r.code()), (StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
}

#[tokio::test]
async fn sessions_are_revocable_per_device_and_on_logout() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "revoke@example.org", PW).await;
    let phone = user.login(&server, "ios").await;
    let laptop = user.login(&server, "macos").await;
    let api = server.api();

    // revoke another device: no re-auth needed
    let r = api.delete(&format!("/v1/devices/{}", phone.device_id), Some(&laptop.token)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = api.get("/v1/account", Some(&phone.token)).await;
    assert_eq!((r.status, r.code()), (StatusCode::UNAUTHORIZED, "unauthorized"));
    let r = api.delete(&format!("/v1/devices/{}", phone.device_id), Some(&laptop.token)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // another account's device is not found
    let other = User::signup(&server, "other@example.org", PW).await;
    let r =
        api.delete(&format!("/v1/devices/{}", other.first.device_id), Some(&laptop.token)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // logout revokes this device
    let r = api.post("/v1/auth/logout", json!({}), Some(&laptop.token)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(api.get("/v1/account", Some(&laptop.token)).await.status, StatusCode::UNAUTHORIZED);
    let r = api.get("/v1/devices", Some(&user.first.token)).await;
    assert_eq!(r.body["devices"].as_array().unwrap().len(), 1);

    // garbage, wrong-scope and missing tokens
    assert_eq!(api.get("/v1/account", Some("tds1_nope")).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(api.get("/v1/account", None).await.status, StatusCode::UNAUTHORIZED);
    let upload = format!("tdu1_{}", "A".repeat(43));
    let r = api.get("/v1/ops/head", Some(&upload)).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "forbidden"));

    // only hashes are stored
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE token_hash = ?")
        .bind(user.first.token.as_bytes())
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(stored, 0);
}

#[tokio::test]
async fn sessions_slide_and_expire_after_180_idle_days() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "slide@example.org", PW).await;
    let api = server.api();
    server.clock.advance(179 * 86_400);
    assert_eq!(
        api.get("/v1/ops/head", Some(&user.first.token)).await.status,
        StatusCode::OK,
        "refreshes"
    );
    server.clock.advance(179 * 86_400);
    assert_eq!(
        api.get("/v1/ops/head", Some(&user.first.token)).await.status,
        StatusCode::OK,
        "still sliding"
    );
    server.clock.advance(181 * 86_400);
    assert_eq!(
        api.get("/v1/ops/head", Some(&user.first.token)).await.status,
        StatusCode::UNAUTHORIZED
    );
    tdrive_server::jobs::cleanup(&server.state).await.unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(left, 0, "expired sessions are purged");
}

#[tokio::test]
async fn password_change_rewraps_and_keeps_the_session_rules() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "pw@example.org", PW).await;
    let other = user.login(&server, "ios").await;
    let api = server.api();
    let token = &user.first.token;

    // a stolen token alone cannot start a password change: re-auth needs the password
    let (_, outcome) =
        opaque_login(&api, "/v1/auth/reauth/start", None, "guess", Some(token)).await;
    assert!(matches!(outcome, Some(LoginOutcome::ClientRejected { .. })));

    let ticket = reauth(&server, token, PW).await;
    // the ticket is bound to the session that re-authenticated
    let r = api
        .post(
            "/v1/account/password/register",
            json!({"reauth_ticket": ticket, "registration_request": b64(&[0; 32])}),
            Some(&other.token),
        )
        .await;
    assert_eq!(r.code(), "invalid_ticket");

    let new_pw = "a completely different passphrase";
    let (record, export_key, _) = opaque_register(
        &api,
        "/v1/account/password/register",
        json!({"reauth_ticket": ticket}),
        new_pw,
        Some(token),
    )
    .await;
    let wrapped = seal(
        &kek(&export_key, &user.first.account_id),
        &user.keys.master_key,
        &mk_aad_pub(&user.first.account_id),
    );
    let body = json!({
        "reauth_ticket": ticket, "registration_record": b64(&record), "wrapped_master_key": b64(&wrapped),
        "expected_key_bundle_version": 7, "revoke_other_sessions": false,
    });
    let r = api.post("/v1/account/password/complete", body.clone(), Some(token)).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "version_conflict"));
    assert_eq!(r.body["version"], 1);
    let mut body = body;
    body["expected_key_bundle_version"] = json!(1);
    let r = api.post("/v1/account/password/complete", body.clone(), Some(token)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["key_bundle_version"], 2);
    let r = api.post("/v1/account/password/complete", body, Some(token)).await;
    assert_eq!(r.code(), "invalid_ticket", "single use");

    // both sessions survive without revoke_other_sessions
    assert_eq!(api.get("/v1/account", Some(token)).await.status, StatusCode::OK);
    assert_eq!(api.get("/v1/account", Some(&other.token)).await.status, StatusCode::OK);
    // old password no longer works, the new one unwraps the same MK
    assert!(matches!(
        login(&server, &user.email, PW, "ios").await,
        Err((StatusCode::UNAUTHORIZED, _))
    ));
    let changed = User { password: new_pw.to_owned(), ..user.clone() };
    let third = changed.login(&server, "macos").await;

    // with revoke_other_sessions every other device is signed out, the caller stays
    let ticket = reauth(&server, token, new_pw).await;
    let (record, export_key, _) = opaque_register(
        &api,
        "/v1/account/password/register",
        json!({"reauth_ticket": ticket}),
        PW,
        Some(token),
    )
    .await;
    let wrapped = seal(
        &kek(&export_key, &user.first.account_id),
        &user.keys.master_key,
        &mk_aad_pub(&user.first.account_id),
    );
    let r = api
        .post(
            "/v1/account/password/complete",
            json!({"reauth_ticket": ticket, "registration_record": b64(&record), "wrapped_master_key": b64(&wrapped),
                   "expected_key_bundle_version": 2, "revoke_other_sessions": true}),
            Some(token),
        )
        .await;
    assert_eq!(r.body["key_bundle_version"], 3);
    assert_eq!(api.get("/v1/account", Some(token)).await.status, StatusCode::OK);
    assert_eq!(api.get("/v1/account", Some(&other.token)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(api.get("/v1/account", Some(&third.token)).await.status, StatusCode::UNAUTHORIZED);
    user.login(&server, "ios").await;
}

#[tokio::test]
async fn reauth_tickets_expire_after_five_minutes() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "reauth@example.org", PW).await;
    let api = server.api();
    let ticket = reauth(&server, &user.first.token, PW).await;
    server.clock.advance(5 * 60 + 1);
    let r = api
        .post(
            "/v1/account/password/register",
            json!({"reauth_ticket": ticket, "registration_request": b64(&[0; 32])}),
            Some(&user.first.token),
        )
        .await;
    assert_eq!(r.code(), "invalid_ticket");
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn recovery_needs_code_and_phrase_and_signs_out_everyone() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "lost@example.org", PW).await;
    let phone = user.login(&server, "ios").await;
    let api = server.api();

    // uniform for unknown addresses
    let r = api.post("/v1/auth/recovery/start", json!({"email": "nobody@example.org"}), None).await;
    assert_eq!((r.status, &r.body), (StatusCode::ACCEPTED, &json!({"resend_after_secs": 300})));
    let r = api.post("/v1/auth/recovery/start", json!({"email": user.email}), None).await;
    assert_eq!((r.status, &r.body), (StatusCode::ACCEPTED, &json!({"resend_after_secs": 300})));
    let code = server.code(&user.email, MailKind::RecoveryCode, 0).await;
    assert!(
        server
            .mailer
            .wait_for("nobody@example.org", MailKind::RecoveryCode, 0, Duration::from_millis(200))
            .await
            .is_none()
    );

    // right code, wrong phrase: generic error, attempt counted
    let wrong_rak = b64(&random::<32>());
    let r = api
        .post(
            "/v1/auth/recovery/verify",
            json!({"email": user.email, "code": code, "recovery_auth_key": wrong_rak}),
            None,
        )
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "invalid_recovery"));
    assert!(r.body.get("recovery_wrapped_master_key").is_none());
    // right phrase, wrong code: same error
    let rak = b64(&user.keys.rak());
    let r = api
        .post(
            "/v1/auth/recovery/verify",
            json!({"email": user.email, "code": "00000000", "recovery_auth_key": rak}),
            None,
        )
        .await;
    assert_eq!(r.code(), "invalid_recovery");

    let r = api
        .post(
            "/v1/auth/recovery/verify",
            json!({"email": user.email, "code": code, "recovery_auth_key": rak}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["account_id"], user.first.account_id.as_str());
    let ticket = r.body["recovery_ticket"].as_str().unwrap().to_owned();
    let rwmk = unb64(r.body["recovery_wrapped_master_key"].as_str().unwrap());
    let mk = open(&user.keys.rk(), &rwmk, &mk_aad_pub(&user.first.account_id))
        .expect("recovery key unwraps the MK");
    assert_eq!(mk, user.keys.master_key);
    assert!(
        server
            .mailer
            .wait_for(&user.email, MailKind::RecoveryVerified, 0, Duration::from_secs(5))
            .await
            .is_some(),
        "owner notified"
    );

    let new_pw = "recovered passphrase";
    let (record, export_key, _) = opaque_register(
        &api,
        "/v1/auth/recovery/register",
        json!({"recovery_ticket": ticket}),
        new_pw,
        None,
    )
    .await;
    let wrapped =
        seal(&kek(&export_key, &user.first.account_id), &mk, &mk_aad_pub(&user.first.account_id));
    let r = api
        .post(
            "/v1/auth/recovery/complete",
            json!({"recovery_ticket": ticket, "registration_record": b64(&record), "wrapped_master_key": b64(&wrapped), "device": device("ios")}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["key_bundle"]["version"], 2);
    let new_token = r.body["session"]["token"].as_str().unwrap().to_owned();
    assert_eq!(api.get("/v1/account", Some(&new_token)).await.status, StatusCode::OK);
    for old in [&user.first.token, &phone.token] {
        assert_eq!(
            api.get("/v1/account", Some(old)).await.status,
            StatusCode::UNAUTHORIZED,
            "every other session revoked"
        );
    }
    let r = api.get("/v1/devices", Some(&new_token)).await;
    assert_eq!(r.body["devices"].as_array().unwrap().len(), 1);
    User { password: new_pw.to_owned(), ..user.clone() }.login(&server, "macos").await;

    // a new recovery phrase replaces the old one (re-auth required)
    let ticket = reauth(&server, &new_token, new_pw).await;
    let keys = Keys::new();
    let r = api
        .put(
            "/v1/account/recovery",
            json!({"reauth_ticket": ticket,
                   "recovery_wrapped_master_key": b64(&seal(&keys.rk(), &mk, &mk_aad_pub(&user.first.account_id))),
                   "recovery_auth_hash": b64(&sha256(&keys.rak())), "expected_key_bundle_version": 2}),
            Some(&new_token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["key_bundle_version"], 3);
}

#[tokio::test]
async fn storage_connection_uses_optimistic_versions() {
    let server = TestServer::start().await;
    let user = User::signup(&server, "storage@example.org", PW).await;
    let phone = user.login(&server, "ios").await;
    let api = server.api();
    let r = api.get("/v1/storage-connection", Some(&phone.token)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let blob = |n: u8| b64(&seal(&user.keys.master_key, &[n; 300], b"storage"));
    let r = api
        .put(
            "/v1/storage-connection",
            json!({"expected_version": 0, "blob": blob(1)}),
            Some(&user.first.token),
        )
        .await;
    assert_eq!((r.status, &r.body), (StatusCode::OK, &json!({"version": 1})));
    // the other device still believes nothing exists
    let r = api
        .put(
            "/v1/storage-connection",
            json!({"expected_version": 0, "blob": blob(2)}),
            Some(&phone.token),
        )
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "version_conflict"));
    assert_eq!(r.body["version"], 1);
    let r = api
        .put(
            "/v1/storage-connection",
            json!({"expected_version": 1, "blob": blob(3)}),
            Some(&phone.token),
        )
        .await;
    assert_eq!(r.body["version"], 2);
    let r = api.get("/v1/storage-connection", Some(&user.first.token)).await;
    assert_eq!(r.body["version"], 2);
    let r = api
        .put(
            "/v1/storage-connection",
            json!({"expected_version": 2, "blob": b64(&vec![0; 16 * 1024 + 1])}),
            Some(&phone.token),
        )
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large"));
    // login returns it
    let ((_, _), body) = login(&server, &user.email, PW, "macos").await.unwrap();
    assert_eq!(body["storage_connection"]["version"], 2);
    assert_eq!(body["op_log"]["head"], 0);
}

#[tokio::test]
async fn device_limit_disabled_accounts_and_client_versions() {
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.limits.devices_per_account = 2;
        c.accounts.min_client_versions.insert("ios".into(), "1.2.0".into());
    })
    .await;
    let user = User::signup(&server, "limits@example.org", PW).await;
    user.login(&server, "macos").await;
    let r = login(&server, &user.email, PW, "macos").await;
    assert!(
        matches!(r, Err((StatusCode::FORBIDDEN, ref b)) if b["code"] == "device_limit"),
        "{r:?}"
    );

    let api = server.api();
    let old = api
        .http
        .get(format!("{}/v1/meta", api.base))
        .header("tdrive-client", "ios/1.1.9")
        .send()
        .await
        .unwrap();
    assert_eq!(old.status(), StatusCode::UPGRADE_REQUIRED);
    let ok = api
        .http
        .get(format!("{}/v1/meta", api.base))
        .header("tdrive-client", "ios/1.2.0")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let bad = api
        .http
        .get(format!("{}/v1/meta", api.base))
        .header("tdrive-client", "ios")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    sqlx::query("UPDATE accounts SET status = 'disabled'").execute(&server.state.db).await.unwrap();
    let r = api.get("/v1/account", Some(&user.first.token)).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "account_disabled"));
    let r = login(&server, &user.email, PW, "macos").await;
    assert!(
        matches!(r, Err((StatusCode::FORBIDDEN, ref b)) if b["code"] == "account_disabled"),
        "only after a successful OPAQUE login"
    );
    let r = login(&server, &user.email, "wrong", "macos").await;
    assert!(matches!(r, Err((StatusCode::UNAUTHORIZED, _))));
}

#[tokio::test]
async fn meta_devices_and_push_tokens() {
    let server = TestServer::start().await;
    let api = server.api();
    let r = api.get("/v1/meta", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["api_version"], 1);
    assert_eq!(r.body["opaque_suites"], json!([1]));
    assert_eq!(r.body["signup"], "open");
    assert_eq!(r.body["push"], "off");
    assert_eq!(r.body["gateway"], false);
    assert_eq!(r.body["instance_id"].as_str().unwrap().len(), 36);
    assert_eq!(r.body["limits"]["mail_resend_interval_secs"], 300);
    assert_eq!(r.body["limits"]["code_max_attempts"], 5);

    let user = User::signup(&server, "push@example.org", PW).await;
    let token = &user.first.token;
    let path = "/v1/devices/current/push-tokens/apns_background";
    let body = json!({"token": "ab".repeat(32), "environment": "production", "topic": "dev.tdrive.app", "routing_hint": "r-1"});
    assert_eq!(api.put(path, body.clone(), Some(token)).await.status, StatusCode::NO_CONTENT);
    assert_eq!(
        api.put(path, body.clone(), Some(token)).await.status,
        StatusCode::NO_CONTENT,
        "upsert"
    );
    let mut bad = body.clone();
    bad["topic"] = json!("com.example.other");
    assert_eq!(api.put(path, bad, Some(token)).await.code(), "invalid_topic");
    assert_eq!(
        api.put("/v1/devices/current/push-tokens/fcm", body, Some(token)).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(api.delete(path, Some(token)).await.status, StatusCode::NO_CONTENT);

    let r = api
        .send(
            reqwest::Method::PATCH,
            &format!("/v1/devices/{}", user.first.device_id),
            Some(json!({"display_name_ct": b64(b"new-name-ct")})),
            Some(token),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = api.get("/v1/devices", Some(token)).await;
    assert_eq!(r.body["devices"][0]["display_name_ct"], b64(b"new-name-ct"));

    // no gateway on this server; deletion needs a re-auth ticket
    assert_eq!(api.get("/v1/gateway", Some(token)).await.code(), "gateway_disabled");
    assert_eq!(
        api.send(reqwest::Method::DELETE, "/v1/account", Some(json!({})), Some(token)).await.code(),
        "invalid_request"
    );
}

#[tokio::test]
async fn signup_can_be_closed() {
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.accounts.signup = tdrive_server::config::SignupMode::Closed;
    })
    .await;
    let r =
        server.api().post("/v1/auth/signup/start", json!({"email": "x@example.org"}), None).await;
    assert_eq!((r.status, r.code()), (StatusCode::FORBIDDEN, "signup_closed"));
}
