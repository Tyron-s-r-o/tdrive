// SPDX-License-Identifier: AGPL-3.0-or-later
//! The server keeps no plaintext and logs no secrets.
//!
//! One scenario drives every flow with recognisable plaintext that a real client would only
//! ever send encrypted (file names, file contents, the storage host, device names, snapshot
//! paths) and with every secret the server hands out (session tokens, tickets, codes). Then:
//!
//! - the SQLite files (database, WAL, SHM) must not contain any plaintext string or token;
//! - the captured logs (debug level, stricter than production) must contain none of them, nor
//!   the e-mail address or the password.
//!
//! This file is its own test binary so it can own the global tracing subscriber.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use common::*;
use futures_util::{SinkExt, StreamExt};
use reqwest::StatusCode;
use serde_json::json;
use tdrive_server::mail::MailKind;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

const EMAIL: &str = "privacy.person@example.org";
const PASSWORD: &str = "Hunter2-Unique-Passphrase-7781";
const NEW_PASSWORD: &str = "Second-Unique-Passphrase-9902";
const PLAINTEXT: &[&str] = &[
    "Holiday-in-Tuscany-2026.jpg",
    "TOP-SECRET-QUARTERLY-NUMBERS",
    "/Documents/Taxes/2026/return.pdf",
    "u123456.your-storagebox.de",
    "Alice's iPhone Pro",
    "meta/snapshot-000042",
];

#[tokio::test]
#[allow(clippy::too_many_lines, clippy::many_single_char_names)] // one scenario through every flow
async fn no_plaintext_in_the_database_and_no_secrets_in_logs() {
    let capture = Capture::default();
    let writer = capture.clone();
    tracing_subscriber::fmt()
        .json()
        .with_env_filter("debug")
        .with_writer(move || writer.clone())
        .init();

    let mut server = TestServer::start().await;
    let api = server.api();
    let mut secrets: Vec<String> = Vec::new();

    let user = User::signup(&server, EMAIL, PASSWORD).await;
    secrets.push(user.first.token.clone());
    secrets.push(server.code(EMAIL, MailKind::SignupCode, 0).await);
    let mk = user.keys.master_key;

    // device name, storage connection, ops and a snapshot, all client-encrypted
    let phone = user.login(&server, "ios").await;
    secrets.push(phone.token.clone());
    let name = seal(&mk, PLAINTEXT[4].as_bytes(), b"device-name");
    let r = api
        .send(
            reqwest::Method::PATCH,
            &format!("/v1/devices/{}", phone.device_id),
            Some(json!({"display_name_ct": b64(&name)})),
            Some(&phone.token),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let storage =
        seal(&mk, format!("sftp://{}:23 ssh-ed25519 key", PLAINTEXT[3]).as_bytes(), b"storage");
    api.put(
        "/v1/storage-connection",
        json!({"expected_version": 0, "blob": b64(&storage)}),
        Some(&phone.token),
    )
    .await;

    let mut ws_request = format!("{}/v1/ws", server.ws_base).into_client_request().unwrap();
    ws_request
        .headers_mut()
        .insert("authorization", format!("Bearer {}", user.first.token).parse().unwrap());
    ws_request.headers_mut().insert("sec-websocket-protocol", "tdrive.v1".parse().unwrap());
    ws_request.headers_mut().insert("tdrive-client", "macos/1.0.0".parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_request).await.unwrap();
    ws.send(Message::Text(json!({"t": "hello", "cursor": 0}).to_string().into())).await.unwrap();
    let _welcome = ws.next().await;

    let mut batch = Vec::new();
    for (i, text) in PLAINTEXT[..3].iter().enumerate() {
        let id = uuid();
        let body = json!({"op": "create", "name": text, "content_preview": PLAINTEXT[1], "n": i});
        batch.push((
            id.clone(),
            encrypt_op(&user.keys, &user.first.account_id, &phone.device_id, &id, &body),
        ));
    }
    let r = submit(&api, &phone.token, &batch, None).await;
    assert_eq!(r.status, StatusCode::OK);
    let _inline = ws.next().await;
    let locator = seal(&mk, PLAINTEXT[5].as_bytes(), b"locator");
    api.post("/v1/snapshots", json!({"seq": 3, "locator": b64(&locator)}), Some(&phone.token))
        .await;

    // password change and recovery
    let ticket = reauth(&server, &user.first.token, PASSWORD).await;
    secrets.push(ticket.clone());
    let (record, export_key, _) = opaque_register(
        &api,
        "/v1/account/password/register",
        json!({"reauth_ticket": ticket}),
        NEW_PASSWORD,
        Some(&user.first.token),
    )
    .await;
    let wrapped =
        seal(&kek(&export_key, &user.first.account_id), &mk, &mk_aad_pub(&user.first.account_id));
    let r = api
        .post(
            "/v1/account/password/complete",
            json!({"reauth_ticket": ticket, "registration_record": b64(&record), "wrapped_master_key": b64(&wrapped),
                   "expected_key_bundle_version": 1, "revoke_other_sessions": false}),
            Some(&user.first.token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    api.post("/v1/auth/recovery/start", json!({"email": EMAIL}), None).await;
    let code = server.code(EMAIL, MailKind::RecoveryCode, 0).await;
    secrets.push(code.clone());
    let r = api
        .post(
            "/v1/auth/recovery/verify",
            json!({"email": EMAIL, "code": code, "recovery_auth_key": b64(&user.keys.rak())}),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    secrets.push(r.body["recovery_ticket"].as_str().unwrap().to_owned());
    let ((s, _), _) = login(&server, EMAIL, NEW_PASSWORD, "macos").await.unwrap();
    secrets.push(s.token.clone());
    // a failed login and an unknown account
    assert!(login(&server, EMAIL, PASSWORD, "macos").await.is_err());
    assert!(login(&server, "ghost.person@example.org", PASSWORD, "macos").await.is_err());

    drop(ws);
    server.stop().await; // closes the pool (WAL checkpoint)

    // --- the upload gateway: photo bytes, the file name the PhotoKit job sends, the upload
    // token. Needs the local sshd; without it this part is skipped (and says so).
    let photo_marker = "PHOTO-PLAINTEXT-MARKER-4711-".repeat(2000);
    let mut gateway_db = Vec::new();
    // Upload ids are capabilities (the resource URL): never logged.
    let mut upload_ids: Vec<String> = Vec::new();
    match common::sshd::LocalSshd::start() {
        Err(e) => eprintln!("SKIPPED gateway part: the local sshd cannot start here ({e})"),
        Ok(sshd) => {
            let mut gw = TestServer::start_with(|c| {
                relaxed(c);
                c.gateway.enabled = true;
                c.gateway.allow_plain_http = true;
            })
            .await;
            let owner = User::signup(&gw, "gateway.person@example.org", PASSWORD).await;
            secrets.push(owner.first.token.clone());
            let upload_token =
                enable_gateway(&gw, &sshd, sshd.port, &owner, "seal_on_receipt").await;
            secrets.push(upload_token.clone());
            let t = common::upload_client::Target::new(gw.upload_addr.unwrap(), &upload_token);
            let mut c = common::upload_client::Conn::open(&t).await;
            let mut h = common::upload_client::creation_headers(Some(11), true, photo_marker.len());
            h.push(("X-Filename", PLAINTEXT[0].to_owned()));
            c.send_head(&t, "POST", "/v1/uploads", &h).await.unwrap();
            c.send_raw(photo_marker.as_bytes()).await.unwrap();
            let (_, fin) = c.read_final(false).await.unwrap();
            assert_eq!(fin.status, 201);
            let id = fin.header("tdrive-upload-id").unwrap().to_owned();
            upload_ids.push(id.clone());
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            loop {
                let r = gw
                    .api()
                    .get("/v1/gateway/uploads?state=stored", Some(&owner.first.token))
                    .await;
                if r.body["uploads"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|u| u["upload_id"] == id.as_str())
                {
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline, "upload not stored");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            gw.stop().await;
            for suffix in ["", "-wal", "-shm"] {
                if let Ok(bytes) = std::fs::read(format!("{}{suffix}", gw.db_path.display())) {
                    gateway_db.extend(bytes);
                }
            }
            for entry in std::fs::read_dir(sshd.inbox()).unwrap() {
                let bytes = std::fs::read(entry.unwrap().path()).unwrap();
                assert!(!contains(&bytes, b"PHOTO-PLAINTEXT-MARKER"), "plaintext in the inbox");
            }
        }
    }
    assert!(!contains(&gateway_db, b"PHOTO-PLAINTEXT-MARKER"), "photo bytes in the database");
    assert!(!contains(&gateway_db, PLAINTEXT[0].as_bytes()), "file name in the database");
    assert!(!contains(&gateway_db, b"tdu1_"), "no upload token in the database");

    // --- share links: the share id (link and hex form), the access token, object
    // names, a Range value, report text and contact, and a link key ("#" + 43 base64url) pasted
    // into a report never reach the logs; the database keeps neither the token nor the key.
    let mut share_db = Vec::new();
    let mut share_markers: Vec<String> = Vec::new();
    let link_key = "uMcUol55rGeC7Rw4LLkKheLr_QK3NL6CGrk1RaTglTo";
    let sshd_options = common::sshd::SshdOptions { sftp_in_root: true, ..Default::default() };
    match common::sshd::LocalSshd::start_with(sshd_options) {
        Err(e) => eprintln!("SKIPPED share part: the local sshd cannot start here ({e})"),
        Ok(sshd) => {
            let mut sv = TestServer::start_with(|c| {
                relaxed(c);
                c.shares.enabled = true;
                c.shares.public_url = Some("http://localhost:8723".into());
                c.shares.report_email = Some("abuse@example.org".into());
            })
            .await;
            let owner = User::signup(&sv, "share.person@example.org", PASSWORD).await;
            secrets.push(owner.first.token.clone());
            let dir = "tdrive/acct/v1/shares";
            let ticket = reauth(&sv, &owner.first.token, PASSWORD).await;
            secrets.push(ticket.clone());
            let r = sv
                .api()
                .post(
                    "/v1/shares/reader",
                    json!({"reauth_ticket": ticket, "host": "127.0.0.1", "port": sshd.port, "username": sshd.user,
                           "shares_dir": dir, "host_key_fingerprint": sshd.host_fingerprint}),
                    Some(&owner.first.token),
                )
                .await;
            assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
            sshd.authorize(r.body["ssh_public_key"].as_str().unwrap());
            let box_dir = sshd.root.join(dir);
            std::fs::create_dir_all(&box_dir).unwrap();
            let probe_name = format!("probe-{}", tdrive_server::crypto::hex(&random::<16>()));
            std::fs::write(box_dir.join(&probe_name), b"probe bytes").unwrap();
            let r = sv
                .api()
                .post(
                    "/v1/shares/reader/verify",
                    json!({"probe_name": probe_name, "probe_sha256": b64(&sha256(b"probe bytes"))}),
                    Some(&owner.first.token),
                )
                .await;
            assert_eq!(r.body["ok"], true, "{:?}", r.body);
            let pk: [u8; 32] = random();
            let id = tcore_share::ShareId::for_public_key(&pk).0;
            let token: [u8; 32] = random();
            let manifest =
                format!("m-00000000000000000001-{}", tdrive_server::crypto::hex(&random::<16>()));
            let object = format!("c-{}.s0", tdrive_server::crypto::hex(&random::<16>()));
            let folder = box_dir.join(tdrive_server::crypto::hex(&id));
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join(&manifest), vec![9u8; 8192]).unwrap();
            std::fs::write(folder.join(&object), "SHARE-CIPHERTEXT-MARKER-".repeat(400)).unwrap();
            let r = sv
                .api()
                .post(
                    "/v1/shares",
                    json!({"share_id": b64(&id), "public_key": b64(&pk), "kind": "files",
                           "access_hash": b64(&sha256(&token)), "expires_at": sv.state.now() + 3600,
                           "manifest_name": manifest, "record": b64(&[3u8; 200])}),
                    Some(&owner.first.token),
                )
                .await;
            assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
            let http = reqwest::Client::new();
            let base = format!("http://{}", sv.share_addr.unwrap());
            let auth = format!("TDShare {}", b64(&token));
            let r = http
                .get(format!("{base}/v1/s/{}", b64(&id)))
                .header("authorization", &auth)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let r = http
                .get(format!("{base}/v1/s/{}/o/{object}?cache-buster=QUERY-MARKER", b64(&id)))
                .header("authorization", &auth)
                .header("range", "bytes=7-1234")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
            let _ = r.bytes().await;
            let wrong = http
                .get(format!("{base}/v1/s/{}", b64(&id)))
                .header("authorization", format!("TDShare {}", b64(&[1u8; 32])))
                .send()
                .await
                .unwrap();
            assert_eq!(wrong.status(), StatusCode::NOT_FOUND);
            let report = json!({"category": "abuse",
                                "text": format!("REPORT-TEXT-MARKER-5531 {base}/f/{}#{link_key}", b64(&id)),
                                "contact": "reporter.person@example.org"});
            let r = http
                .post(format!("{base}/v1/s/{}/report", b64(&id)))
                .header("content-type", "application/json")
                .header("authorization", &auth)
                .body(report.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::ACCEPTED);
            let _ = http.get(format!("{base}/f/{}", b64(&id))).send().await;
            for _ in 0..100 {
                let n: i64 = sqlx::query_scalar("SELECT count(*) FROM share_reports")
                    .fetch_one(&sv.state.db)
                    .await
                    .unwrap();
                if n == 1 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            sv.stop().await;
            for suffix in ["", "-wal", "-shm"] {
                if let Ok(bytes) = std::fs::read(format!("{}{suffix}", sv.db_path.display())) {
                    share_db.extend(bytes);
                }
            }
            share_markers = vec![
                b64(&id),
                tdrive_server::crypto::hex(&id),
                b64(&token),
                manifest.clone(),
                object.clone(),
                "bytes=7-1234".to_owned(),
                "QUERY-MARKER".to_owned(),
                "REPORT-TEXT-MARKER-5531".to_owned(),
                "reporter.person".to_owned(),
                link_key.to_owned(),
                "TDShare ".to_owned(),
                "SHARE-CIPHERTEXT-MARKER".to_owned(),
                probe_name.clone(),
                dir.to_owned(),
            ];
            assert!(!contains(&share_db, b64(&token).as_bytes()), "access token in the database");
            assert!(!contains(&share_db, &token), "raw access token in the database");
            assert!(!contains(&share_db, link_key.as_bytes()), "a link key in the database");
            assert!(contains(&share_db, b"#[link key removed]"), "sanity: the report was stored");
        }
    }

    // --- database files
    let mut db_bytes = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        let path = format!("{}{suffix}", server.db_path.display());
        if let Ok(bytes) = std::fs::read(&path) {
            db_bytes.extend(bytes);
        }
    }
    assert!(contains(&db_bytes, EMAIL.as_bytes()), "sanity: the e-mail is stored (by design)");
    for needle in PLAINTEXT.iter().chain([&PASSWORD, &NEW_PASSWORD]) {
        assert!(
            !contains(&db_bytes, needle.as_bytes()),
            "plaintext {needle:?} found in the database"
        );
    }
    for secret in &secrets {
        assert!(
            !contains(&db_bytes, secret.as_bytes()),
            "secret {}… found in the database",
            &secret[..6]
        );
    }
    assert!(
        !contains(&db_bytes, b"tds1_") && !contains(&db_bytes, b"tdt1_"),
        "no token prefixes at all"
    );

    // --- logs
    let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(
        logs.contains("account created") && logs.contains("/v1/auth/login/start"),
        "sanity: logs were captured"
    );
    assert!(!logs.contains("PHOTO-PLAINTEXT-MARKER"), "photo bytes in the logs");
    for needle in PLAINTEXT.iter().chain([
        &EMAIL,
        &PASSWORD,
        &NEW_PASSWORD,
        &"ghost.person",
        &"gateway.person",
    ]) {
        assert!(!logs.contains(needle), "{needle:?} found in the logs");
    }
    for secret in &secrets {
        assert!(!logs.contains(secret.as_str()), "secret {}… found in the logs", &secret[..6]);
    }
    // ("Bearer td…", not "Bearer ": sqlx logs migration SQL, whose comments mention "Bearer tokens")
    for prefix in ["tds1_", "tdt1_", "tdu1_", "Bearer td"] {
        if let Some(line) = logs.lines().find(|l| l.contains(prefix)) {
            panic!("{prefix:?} found in the logs: {}", &line[..line.len().min(400)]);
        }
    }
    for id in &upload_ids {
        assert!(
            !logs.contains(id.as_str()) && !logs.contains(&id.replace('-', "")),
            "an upload id (capability) found in the logs"
        );
    }
    for (_, payload) in &batch {
        assert!(!logs.contains(&b64(payload)), "an op payload found in the logs");
    }
    if !share_markers.is_empty() {
        assert!(logs.contains("share object stream ended"), "sanity: share logs were captured");
    }
    for marker in &share_markers {
        if let Some(line) = logs.lines().find(|l| l.contains(marker.as_str())) {
            panic!("share marker {marker:?} found in the logs: {}", &line[..line.len().min(400)]);
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}
