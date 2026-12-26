// SPDX-License-Identifier: AGPL-3.0-or-later
//! Account deletion and data export.

mod common;

use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::{Column, Row};
use tdrive_server::mail::MailKind;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

const PW: &str = "lifecycle password";

/// Every value in every table, as `(table, column, bytes)`; text is returned as UTF-8 bytes.
async fn all_values(pool: &sqlx::SqlitePool) -> Vec<(String, String, Vec<u8>)> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> '_sqlx_migrations'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut out = Vec::new();
    for t in tables {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT * FROM \"{t}\"")))
            .fetch_all(pool)
            .await
            .unwrap();
        for row in rows {
            for (i, col) in row.columns().iter().enumerate() {
                let bytes = row
                    .try_get::<Vec<u8>, _>(i)
                    .ok()
                    .or_else(|| row.try_get::<String, _>(i).ok().map(String::into_bytes))
                    .or_else(|| row.try_get::<i64, _>(i).ok().map(|v| v.to_string().into_bytes()))
                    .unwrap_or_default();
                out.push((t.clone(), col.name().to_owned(), bytes));
            }
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Deletion is irreversible and complete: it needs a fresh re-auth ticket bound to the calling
/// session, runs in one transaction, closes sockets, and afterwards no row anywhere references
/// the account's id, its devices or its e-mail address. Other accounts are untouched.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario
async fn account_deletion_needs_reauth_and_removes_every_row() {
    let server = TestServer::start().await;
    let api = server.api();
    let user = User::signup(&server, "leaving@example.org", PW).await;
    let other = User::signup(&server, "staying@example.org", PW).await;
    let phone = user.login(&server, "ios").await;
    let token = &user.first.token;
    // fill every table the account can reach
    let ops: Vec<(String, Vec<u8>)> = (0..20).map(|_| (uuid(), random::<100>().to_vec())).collect();
    assert_eq!(submit(&api, token, &ops, None).await.status, StatusCode::OK);
    submit(
        &api,
        &other.first.token,
        &ops[..3].iter().map(|(_, p)| (uuid(), p.clone())).collect::<Vec<_>>(),
        None,
    )
    .await;
    api.post("/v1/snapshots", json!({"seq": 10, "locator": b64(b"locator")}), Some(token)).await;
    api.put(
        "/v1/storage-connection",
        json!({"expected_version": 0, "blob": b64(b"storage")}),
        Some(token),
    )
    .await;
    api.put(
        "/v1/devices/current/push-tokens/apns_background",
        json!({"token": "ab".repeat(32), "environment": "production", "topic": "dev.tdrive.app", "routing_hint": "h"}),
        Some(&phone.token),
    )
    .await;
    api.post("/v1/auth/recovery/start", json!({"email": user.email}), None).await; // a pending challenge
    server.code(&user.email, MailKind::RecoveryCode, 0).await;
    let spare_ticket = reauth(&server, token, PW).await; // an unconsumed ticket row
    let _ = spare_ticket;

    let mut request = format!("{}/v1/ws", server.ws_base).into_client_request().unwrap();
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {}", phone.token).parse().unwrap());
    request.headers_mut().insert("sec-websocket-protocol", "tdrive.v1".parse().unwrap());
    request.headers_mut().insert("tdrive-client", "ios/1.0.0".parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    ws.send(Message::Text(json!({"t": "hello", "cursor": 0}).to_string().into())).await.unwrap();
    let _ = ws.next().await;

    // no ticket, a ticket of another session, a wrong ticket: refused, nothing deleted
    let r = api
        .send(
            reqwest::Method::DELETE,
            "/v1/account",
            Some(json!({"reauth_ticket": "tdt1_nope"})),
            Some(token),
        )
        .await;
    assert_eq!(r.code(), "invalid_ticket");
    let phone_ticket = reauth(&server, &phone.token, PW).await;
    let r = api
        .send(
            reqwest::Method::DELETE,
            "/v1/account",
            Some(json!({"reauth_ticket": phone_ticket})),
            Some(token),
        )
        .await;
    assert_eq!(r.code(), "invalid_ticket", "a re-auth ticket is bound to its session");
    assert_eq!(api.get("/v1/account", Some(token)).await.status, StatusCode::OK);

    let account_id = tdrive_server::crypto::parse_uuid(&user.first.account_id).unwrap();
    let device_ids: Vec<[u8; 16]> = [&user.first.device_id, &phone.device_id]
        .iter()
        .map(|d| tdrive_server::crypto::parse_uuid(d).unwrap())
        .collect();
    let before = all_values(&server.state.db).await;
    assert!(
        before.iter().any(|(_, _, v)| v.as_slice() == account_id),
        "the account is referenced before deletion"
    );

    let ticket = reauth(&server, token, PW).await;
    let r = api
        .send(
            reqwest::Method::DELETE,
            "/v1/account",
            Some(json!({"reauth_ticket": ticket})),
            Some(token),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);

    // sockets close, sessions are gone, the old password no longer signs in
    let code = loop {
        match tokio::time::timeout(Duration::from_secs(10), ws.next()).await.unwrap() {
            Some(Ok(Message::Close(f))) => break f.map(|f| u16::from(f.code)),
            Some(Ok(_)) => {}
            _ => break None,
        }
    };
    assert_eq!(code, Some(4403));
    assert_eq!(api.get("/v1/account", Some(token)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(api.get("/v1/account", Some(&phone.token)).await.status, StatusCode::UNAUTHORIZED);
    let err = login(&server, &user.email, PW, "ios").await.unwrap_err();
    assert_eq!(err.0, StatusCode::UNAUTHORIZED);

    // no row anywhere references the account, its devices or its e-mail address
    for (table, column, value) in all_values(&server.state.db).await {
        assert!(!contains(&value, &account_id), "{table}.{column} still holds the account id");
        for d in &device_ids {
            assert!(!contains(&value, d), "{table}.{column} still holds a device id");
        }
        assert!(
            !contains(&value, user.email.as_bytes()),
            "{table}.{column} still holds the e-mail address"
        );
    }
    // the other account is intact
    assert_eq!(api.get("/v1/ops/head", Some(&other.first.token)).await.body["head"], 3);
    // the owner is told, and the address can sign up again
    server
        .mailer
        .wait_for(&user.email, MailKind::AccountDeleted, 0, Duration::from_secs(5))
        .await
        .expect("notice mail");
    User::signup(&server, "leaving@example.org", "a fresh start").await;
}

/// The export holds everything the server stores for the account (ciphertext as ciphertext),
/// streams the whole op log, leaves out verifiers and secrets, and is rate-limited.
#[tokio::test]
async fn export_contains_the_account_data_and_no_verifiers() {
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.limits.export_per_account_per_hour = 2.0;
    })
    .await;
    let api = server.api();
    let user = User::signup(&server, "export@example.org", PW).await;
    let token = &user.first.token;
    let mut sent = Vec::new();
    for _ in 0..5 {
        let batch: Vec<(String, Vec<u8>)> =
            (0..300).map(|_| (uuid(), random::<200>().to_vec())).collect();
        assert_eq!(submit(&api, token, &batch, None).await.status, StatusCode::OK);
        sent.extend(batch);
    }
    api.put(
        "/v1/storage-connection",
        json!({"expected_version": 0, "blob": b64(b"sealed-storage")}),
        Some(token),
    )
    .await;

    let response = api
        .http
        .get(format!("{}/v1/account/export", api.base))
        .header("tdrive-client", "macos/1.0.0")
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/json");
    let text = response.text().await.unwrap();
    let doc: Value = serde_json::from_str(&text).expect("the export is one JSON document");
    assert_eq!(doc["format"], "tdrive-server-export");
    assert_eq!(doc["account"]["email"], user.email);
    assert_eq!(doc["account"]["account_id"], user.first.account_id);
    assert_eq!(doc["storage_connection"]["blob"], b64(b"sealed-storage"));
    assert_eq!(doc["devices"].as_array().unwrap().len(), 1);
    let ops = doc["op_log"]["ops"].as_array().unwrap();
    assert_eq!(ops.len(), sent.len());
    assert_eq!(doc["op_log"]["head"], 1500);
    for (op, (id, payload)) in ops.iter().zip(&sent) {
        assert_eq!(op["client_op_id"], id.as_str());
        assert_eq!(op["payload"], b64(payload), "payload exported verbatim");
    }
    assert!(
        doc["key_bundle"]["wrapped_private_key"].is_null(),
        "the placeholder is not exported as a key"
    );
    // (the recovery-key hash is a verifier too)
    for forbidden in
        ["opaque_record", "token_hash", "code_hash", "ssh_private_key", "recovery_auth_hash"]
    {
        assert!(!text.contains(forbidden), "{forbidden} must not be exported");
    }
    let r = api.get("/v1/account/export", Some(token)).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = api.get("/v1/account/export", Some(token)).await;
    assert_eq!(r.code(), "rate_limited");
    assert!(r.headers.contains_key("retry-after"));
}

/// Shared albums in the export: the account's memberships with the time a
/// former one ended, the albums it owns with open invites (no token hash) and the number of
/// waiting requests, its own join requests, a summary of the log entries it signed and the
/// contributions it uploaded. Another account's rows stay out.
#[tokio::test]
#[allow(clippy::too_many_lines, clippy::many_single_char_names, clippy::similar_names)]
async fn export_contains_the_shared_album_data_of_the_account() {
    let server = TestServer::start_with(relaxed).await;
    let owner = User::signup(&server, "album-owner@example.org", PW).await;
    let member = User::signup(&server, "album-member@example.org", PW).await;
    let other = User::signup(&server, "album-other@example.org", PW).await;
    let id = |u: &User| tdrive_server::crypto::parse_uuid(&u.first.account_id).unwrap();
    let (o, m, x) = (id(&owner), id(&member), id(&other));
    let db = &server.state.db;
    let (s1, s2): ([u8; 16], [u8; 16]) = (random(), random());
    let card = [7u8; 144];
    for s in [s1, s2] {
        sqlx::query(
            "INSERT INTO spaces (id, owner_id, head_seq, head_hash, contribution_limit, created_at) \
             VALUES (?, ?, 3, ?, 1000, 10)",
        )
        .bind(&s[..])
        .bind(&o[..])
        .bind(&[0u8; 32][..])
        .execute(db)
        .await
        .unwrap();
    }
    for (s, a, role, removed) in
        [(s1, o, "owner", None), (s1, m, "member", Some(50_i64)), (s2, o, "owner", None)]
    {
        sqlx::query(
            "INSERT INTO space_members (space_id, account_id, card, role, joined_at, removed_at) \
             VALUES (?, ?, ?, ?, 20, ?)",
        )
        .bind(&s[..])
        .bind(&a[..])
        .bind(&card[..])
        .bind(role)
        .bind(removed)
        .execute(db)
        .await
        .unwrap();
    }
    for (seq, author, len) in [(0_i64, o, 200_usize), (1, m, 300), (2, m, 400), (3, x, 500)] {
        sqlx::query(
            "INSERT INTO space_log (space_id, seq, author_id, kind, entry, created_at) VALUES (?, ?, ?, 1, ?, ?)",
        )
        .bind(&s1[..])
        .bind(seq)
        .bind(&author[..])
        .bind(vec![1u8; len])
        .bind(30 + seq)
        .execute(db)
        .await
        .unwrap();
    }
    let invite: [u8; 16] = random();
    sqlx::query(
        "INSERT INTO space_invites (id, space_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, 99, 40)",
    )
    .bind(&invite[..])
    .bind(&s2[..])
    .bind(&[9u8; 32][..])
    .execute(db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO space_joins (space_id, account_id, invite_id, card, mac, created_at) VALUES (?, ?, ?, ?, ?, 41)",
    )
    .bind(&s2[..])
    .bind(&m[..])
    .bind(&invite[..])
    .bind(&card[..])
    .bind(&[5u8; 32][..])
    .execute(db)
    .await
    .unwrap();
    for (name, who, size) in [("m-1", m, 111_i64), ("x-1", x, 222)] {
        sqlx::query(
            "INSERT INTO space_inbox (space_id, name, uploader_id, size, created_at) VALUES (?, ?, ?, ?, 45)",
        )
        .bind(&s1[..])
        .bind(name)
        .bind(&who[..])
        .bind(size)
        .execute(db)
        .await
        .unwrap();
    }
    let b = tdrive_server::crypto::b64;

    let r = server.api().get("/v1/account/export", Some(&member.first.token)).await;
    assert_eq!(r.status, StatusCode::OK);
    let a = &r.body["shared_albums"];
    assert_eq!(a["memberships"].as_array().unwrap().len(), 1, "{a}");
    assert_eq!(a["memberships"][0]["space_id"], b(&s1));
    assert_eq!(a["memberships"][0]["removed_at"], 50, "a former membership with its end");
    // The member's permission and, for owned spaces, the kind.
    assert_eq!(a["memberships"][0]["permission"], "edit");
    assert_eq!(a["owned"].as_array().unwrap().len(), 0);
    assert_eq!(a["join_requests"][0]["space_id"], b(&s2));
    assert_eq!(a["join_requests"][0]["invite_id"], b(&invite));
    let log = a["log_entries"].as_array().unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!((log[0]["count"].as_i64(), log[0]["bytes"].as_i64()), (Some(2), Some(700)));
    assert_eq!((log[0]["first_at"].as_i64(), log[0]["last_at"].as_i64()), (Some(31), Some(32)));
    let inbox = a["contributions"].as_array().unwrap();
    assert_eq!(inbox.len(), 1, "only its own uploads");
    assert_eq!((inbox[0]["name"].as_str(), inbox[0]["size"].as_i64()), (Some("m-1"), Some(111)));

    let r = server.api().get("/v1/account/export", Some(&owner.first.token)).await;
    let a = &r.body["shared_albums"];
    assert_eq!(a["memberships"].as_array().unwrap().len(), 2);
    let owned = a["owned"].as_array().unwrap();
    assert_eq!(owned.len(), 2);
    let s2_row = owned.iter().find(|s| s["space_id"] == b(&s2)).unwrap();
    assert_eq!(s2_row["invites"][0]["invite_id"], b(&invite));
    assert_eq!(s2_row["join_requests_waiting"], 1);
    assert_eq!(s2_row["kind"], "album");
    assert!(!r.body.to_string().contains(&b(&[9u8; 32])), "no invite token hash");
    assert_eq!(a["log_entries"][0]["count"], 1);
    assert_eq!(a["contributions"].as_array().unwrap().len(), 0);
}
