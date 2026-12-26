// SPDX-License-Identifier: AGPL-3.0-or-later
//! Gateway smoke client for a separately running release binary (ignored by default): signup,
//! gateway enablement against a throwaway local `sshd`, one sealed upload interrupted and
//! resumed, delivery, and decryption with the account's identity key.
//!
//! ```sh
//! TDRIVE_SERVER__PUBLIC_URL=http://localhost:8080 TDRIVE_GATEWAY__ENABLED=true \
//!   TDRIVE_GATEWAY__ALLOW_PLAIN_HTTP=true TDRIVE_GATEWAY__STORAGE_ALLOW_LOOPBACK=true \
//!   tdrive-server serve > server.out &
//! TDRIVE_SMOKE_URL=http://127.0.0.1:8080 TDRIVE_SMOKE_UPLOAD=127.0.0.1:8443 \
//!   TDRIVE_SMOKE_STDOUT=server.out cargo test --test smoke_gateway -- --ignored --nocapture
//! ```

mod common;

use std::time::Duration;

use common::upload_client::{self as uc, Target};
use common::*;
use reqwest::StatusCode;
use serde_json::json;
use tcore_format::content::StreamDecryptor;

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
#[ignore = "needs a running server: set TDRIVE_SMOKE_URL, TDRIVE_SMOKE_UPLOAD and TDRIVE_SMOKE_STDOUT"]
#[allow(clippy::too_many_lines)]
async fn gateway_smoke_against_a_running_server() {
    let base = std::env::var("TDRIVE_SMOKE_URL").expect("TDRIVE_SMOKE_URL");
    let upload: std::net::SocketAddr =
        std::env::var("TDRIVE_SMOKE_UPLOAD").expect("TDRIVE_SMOKE_UPLOAD").parse().unwrap();
    let stdout = std::env::var("TDRIVE_SMOKE_STDOUT").expect("TDRIVE_SMOKE_STDOUT");
    let sshd = common::sshd::LocalSshd::start().expect("local sshd");
    println!("local sshd on 127.0.0.1:{}", sshd.port);
    let api = Api { http: reqwest::Client::new(), base };
    let email = format!("gw-smoke-{}@example.org", &uuid()[..8]);
    let password = "gateway smoke passphrase";

    let meta = api.get("/v1/meta", None).await;
    println!("meta: gateway={} push={}", meta.body["gateway"], meta.body["push"]);
    assert_eq!(meta.body["gateway"], true);
    assert_eq!(
        api.post("/v1/auth/signup/start", json!({"email": email}), None).await.status,
        StatusCode::ACCEPTED
    );
    let code = code_from_stdout(&stdout, &email).await;
    let r = api.post("/v1/auth/signup/verify", json!({"email": email, "code": code}), None).await;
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
    let r = api
        .post(
            "/v1/auth/signup/complete",
            json!({"signup_ticket": ticket, "registration_record": b64(&record),
                   "key_bundle": {"format": 1,
                                  "wrapped_master_key": b64(&seal(&kek(&export_key, &account_id), &keys.master_key, &mk_aad_pub(&account_id))),
                                  "recovery_wrapped_master_key": b64(&seal(&keys.rk(), &keys.master_key, b"r")),
                                  "recovery_auth_hash": b64(&sha256(&keys.rak())),
                                  "public_key": b64(keys.identity().public_key().as_bytes())},
                   "device": {"platform": "ios", "client_version": "1.0.0"}}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let token = r.body["session"]["token"].as_str().unwrap().to_owned();
    println!("signed up; account {account_id}");

    let (_, outcome) =
        opaque_login(&api, "/v1/auth/reauth/start", None, password, Some(&token)).await;
    let Some(LoginOutcome::Ok { login_id, ke3, .. }) = outcome else { panic!("reauth") };
    let r = api
        .post(
            "/v1/auth/reauth/finish",
            json!({"login_id": login_id, "ke3": b64(&ke3)}),
            Some(&token),
        )
        .await;
    let reauth_ticket = r.body["reauth_ticket"].as_str().unwrap().to_owned();
    let r = api
        .post(
            "/v1/gateway/enable",
            json!({"reauth_ticket": reauth_ticket, "host": "127.0.0.1", "port": sshd.port, "username": sshd.user,
                   "inbox_path": sshd.inbox().display().to_string(), "host_key_fingerprint": sshd.host_fingerprint}),
            Some(&token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    sshd.authorize(r.body["ssh_public_key"].as_str().unwrap());
    let r = api.post("/v1/gateway/verify", json!({}), Some(&token)).await;
    println!("verify: {}", r.body);
    assert_eq!(r.body["ok"], true);
    let r = api.post("/v1/gateway/upload-tokens", json!({}), Some(&token)).await;
    let upload_token = r.body["token"].as_str().unwrap().to_owned();
    println!("upload token minted, expires_at {}", r.body["expires_at"]);

    let mut photo = vec![0u8; 3 * 1024 * 1024 + 4321];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut photo);
    let t = Target::new(upload, &upload_token);
    let opts = uc::options(&t, Some(6)).await;
    println!(
        "OPTIONS: {} Upload-Limit: {}",
        opts.status,
        opts.header("upload-limit").unwrap_or("")
    );
    let fin = uc::interrupted_then_resumed(&t, &photo, 1024 * 1024 + 17, Some(6)).await.unwrap();
    let id = fin.header("tdrive-upload-id").unwrap().to_owned();
    let target = fin.header("tdrive-upload-name").unwrap().to_owned();
    println!(
        "upload complete: status {} blobs {} stored {} bytes, digest {}",
        fin.status,
        fin.header("tdrive-upload-blobs").unwrap(),
        fin.header("tdrive-upload-stored-bytes").unwrap(),
        fin.header("tdrive-upload-sha256").unwrap()
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let r = api.get("/v1/gateway/uploads?state=stored", Some(&token)).await;
        if r.body["uploads"].as_array().unwrap().iter().any(|u| u["upload_id"] == id.as_str()) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "not stored in time");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let inbox = sshd.inbox();
    let env = std::fs::read(inbox.join(format!("{target}.env"))).unwrap();
    let (file_id, key) = tcore_format::upload::open_envelope(&keys.identity(), &env).unwrap();
    let mut dec = StreamDecryptor::new(key, file_id);
    let mut plain = Vec::new();
    let mut segments = 0;
    while let Ok(bytes) = std::fs::read(inbox.join(format!("{target}.s{segments}"))) {
        plain.extend(dec.update(&bytes).unwrap());
        segments += 1;
    }
    plain.extend(dec.finish().unwrap());
    assert_eq!(plain, photo, "decrypted delivery equals the source");
    println!(
        "delivered {segments} segment(s) + envelope; decrypted {} bytes, SHA-256 {} matches the source; gateway smoke OK",
        plain.len(),
        tdrive_server::gateway::listener::sha256_hex(&plain)
    );
}
