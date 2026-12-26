// SPDX-License-Identifier: AGPL-3.0-or-later
//! Install tag: a sign-in from the same app install replaces that install's earlier device
//! (migration 0006, `DeviceIn::install_tag`).

mod common;

use common::*;
use reqwest::StatusCode;
use serde_json::{Value, json};

const PW: &str = "correct horse battery staple";

fn tagged(platform: &str, secret: &[u8]) -> Value {
    let mut d = device(platform);
    d["install_tag"] = json!(b64(secret));
    d
}

async fn device_ids(server: &TestServer, token: &str) -> Vec<String> {
    let r = server.api().get("/v1/devices", Some(token)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    r.body["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["device_id"].as_str().unwrap().to_owned())
        .collect()
}

async fn rows_for_device(server: &TestServer, table: &str, device_id: &str) -> i64 {
    let id = uuid::Uuid::parse_str(device_id).unwrap().into_bytes();
    let sql = match table {
        "sessions" => "SELECT count(*) FROM sessions WHERE device_id = ?",
        "push_tokens" => "SELECT count(*) FROM push_tokens WHERE device_id = ?",
        _ => unreachable!("{table}"),
    };
    sqlx::query_scalar(sql).bind(&id[..]).fetch_one(&server.state.db).await.unwrap()
}

#[tokio::test]
async fn same_install_tag_replaces_the_device_and_its_sessions() {
    let server = TestServer::start_with(relaxed).await;
    let api = server.api();
    let user = User::signup(&server, "tag@example.org", PW).await;
    let secret = [7u8; 32];

    let ((first, _), body) =
        login_with_device(&server, &user.email, PW, tagged("ios", &secret)).await.unwrap();
    assert_eq!(body["replaced_devices"], 0);
    let path = "/v1/devices/current/push-tokens/apns_background";
    let push = json!({"token": "ab".repeat(32), "environment": "production", "topic": "dev.tdrive.app", "routing_hint": "r-1"});
    assert_eq!(api.put(path, push, Some(&first.token)).await.status, StatusCode::NO_CONTENT);
    assert_eq!(rows_for_device(&server, "push_tokens", &first.device_id).await, 1);
    assert_eq!(device_ids(&server, &user.first.token).await.len(), 2);

    // the same install signs in again (re-install): one row replaces the other
    let ((second, _), body) =
        login_with_device(&server, &user.email, PW, tagged("ios", &secret)).await.unwrap();
    assert_eq!(body["replaced_devices"], 1);
    assert_ne!(second.device_id, first.device_id);
    let ids = device_ids(&server, &user.first.token).await;
    assert_eq!(ids.len(), 2, "{ids:?}");
    assert!(ids.contains(&second.device_id) && !ids.contains(&first.device_id));
    let r = api.get("/v1/account", Some(&first.token)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "the old session went with its device");
    assert_eq!(rows_for_device(&server, "sessions", &first.device_id).await, 0);
    assert_eq!(rows_for_device(&server, "push_tokens", &first.device_id).await, 0);
    assert_eq!(api.get("/v1/account", Some(&second.token)).await.status, StatusCode::OK);

    // only the hash is stored, bound to the account
    let id = uuid::Uuid::parse_str(&second.device_id).unwrap().into_bytes();
    let stored: Vec<u8> = sqlx::query_scalar("SELECT install_tag FROM devices WHERE id = ?")
        .bind(&id[..])
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(stored.len(), 32);
    assert_ne!(stored, secret);

    // a sign-in without a tag still adds a device, and a tagged one leaves it alone
    let ((untagged, _), _) = login(&server, &user.email, PW, "macos").await.unwrap();
    assert_eq!(device_ids(&server, &user.first.token).await.len(), 3);
    login_with_device(&server, &user.email, PW, tagged("ios", &secret)).await.unwrap();
    let ids = device_ids(&server, &user.first.token).await;
    assert_eq!(ids.len(), 3);
    assert!(ids.contains(&untagged.device_id) && ids.contains(&user.first.device_id));

    // another account with the same raw secret is unaffected, and is not affected by it
    let other = User::signup(&server, "other@example.org", PW).await;
    login_with_device(&server, &other.email, PW, tagged("ios", &secret)).await.unwrap();
    login_with_device(&server, &other.email, PW, tagged("ios", &secret)).await.unwrap();
    assert_eq!(device_ids(&server, &other.first.token).await.len(), 2);
    assert_eq!(device_ids(&server, &user.first.token).await.len(), 3);

    // a different secret is a different install
    login_with_device(&server, &user.email, PW, tagged("ios", &[8u8; 32])).await.unwrap();
    assert_eq!(device_ids(&server, &user.first.token).await.len(), 4);
}

#[tokio::test]
async fn install_tag_length_and_encoding_are_strict() {
    let server = TestServer::start_with(relaxed).await;
    let user = User::signup(&server, "strict@example.org", PW).await;
    let mut padded = b64(&[1u8; 32]);
    padded.push('=');
    for bad in [
        json!(b64(&[1u8; 31])),
        json!(b64(&[1u8; 33])),
        json!(b64(&[1u8; 64])),
        json!(""),
        json!(padded),
        json!("+".repeat(43)),
        json!(32),
    ] {
        let mut d = device("ios");
        d["install_tag"] = bad.clone();
        let r = login_with_device(&server, &user.email, PW, d).await;
        assert!(
            matches!(r, Err((s, _)) if s == StatusCode::BAD_REQUEST || s == StatusCode::UNPROCESSABLE_ENTITY),
            "{bad}: {r:?}"
        );
    }
    let mut d = device("ios");
    d["install_tag"] = Value::Null;
    login_with_device(&server, &user.email, PW, d).await.expect("null is the same as absent");
    assert_eq!(device_ids(&server, &user.first.token).await.len(), 2);
}

#[tokio::test]
async fn a_replacing_sign_in_is_not_refused_by_the_device_limit() {
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.limits.devices_per_account = 2;
    })
    .await;
    let user = User::signup(&server, "limit@example.org", PW).await;
    let secret = [3u8; 32];
    login_with_device(&server, &user.email, PW, tagged("ios", &secret)).await.unwrap();
    // at the limit: the same install may sign in again, it replaces its own row
    let ((s, _), body) = login_with_device(&server, &user.email, PW, tagged("ios", &secret))
        .await
        .expect("replacing sign-in at the limit");
    assert_eq!(body["replaced_devices"], 1);
    assert_eq!(device_ids(&server, &s.token).await.len(), 2);
    // anything else is refused
    for d in [tagged("ios", &[4u8; 32]), device("macos")] {
        let r = login_with_device(&server, &user.email, PW, d).await;
        assert!(
            matches!(r, Err((StatusCode::FORBIDDEN, ref b)) if b["code"] == "device_limit"),
            "{r:?}"
        );
    }
}

#[tokio::test]
async fn the_signup_device_is_replaced_by_the_same_install_signing_in_again() {
    let server = TestServer::start_with(relaxed).await;
    let user = User::signup(&server, "signup@example.org", PW).await;
    // the helper signs up without a tag: tag the signup device the way a new client would
    let secret = [9u8; 32];
    let id = uuid::Uuid::parse_str(&user.first.device_id).unwrap().into_bytes();
    let account = uuid::Uuid::parse_str(&user.first.account_id).unwrap().into_bytes();
    let mut input = b"tdrive.install-tag.v1\0".to_vec();
    input.extend_from_slice(&account);
    input.extend_from_slice(&secret);
    sqlx::query("UPDATE devices SET install_tag = ? WHERE id = ?")
        .bind(&sha256(&input)[..])
        .bind(&id[..])
        .execute(&server.state.db)
        .await
        .unwrap();
    let ((s, _), body) =
        login_with_device(&server, &user.email, PW, tagged("macos", &secret)).await.unwrap();
    assert_eq!(body["replaced_devices"], 1);
    assert_eq!(device_ids(&server, &s.token).await, vec![s.device_id.clone()]);
}
