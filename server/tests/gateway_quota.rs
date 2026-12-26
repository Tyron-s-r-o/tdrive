// SPDX-License-Identifier: AGPL-3.0-or-later
#![allow(clippy::many_single_char_names, clippy::cast_possible_truncation)] // t, r, c; small test sizes

//! What makes the gateway safe to host: the delivery host allow-list
//! (`gateway.storage_host_suffixes`), the daily byte quota per account
//! (`gateway.account_bytes_per_day`) and the TLS certificate reload.
//!
//! Most tests here need no storage box: the account's gateway is enabled through the API
//! against a closed local port and marked verified in the database, so uploads are received
//! (deliveries fail in the background, which these tests do not look at). The one test of
//! delivery uses the throwaway local `sshd` and is skipped with a message if it cannot start.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::sshd::LocalSshd;
use common::upload_client::{self as uc, Target, test_data};
use common::*;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tdrive_server::Config;
use tdrive_server::gateway::host_allowed;

const PW: &str = "gateway quota test password";
const DAY: i64 = 86_400;
/// A syntactically valid pinned host key (nothing connects successfully in these tests).
const FINGERPRINT: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn base_config(c: &mut Config) {
    relaxed(c);
    c.gateway.enabled = true;
    c.gateway.allow_plain_http = true;
    // Deliveries cannot succeed here; keep their retries out of the way.
    c.gateway.retry_initial_secs = 3600;
    c.gateway.breaker_initial_secs = 3600;
    c.gateway.sftp_connect_timeout_secs = 2;
}

async fn server_with(configure: impl FnOnce(&mut Config)) -> TestServer {
    TestServer::start_with(|c| {
        base_config(c);
        configure(c);
    })
    .await
}

async fn enable_request(server: &TestServer, user: &User, host: &str, port: u16) -> Resp {
    let token = &user.first.token;
    let ticket = reauth(server, token, &user.password).await;
    server
        .api()
        .post(
            "/v1/gateway/enable",
            json!({"reauth_ticket": ticket, "host": host, "port": port, "username": "u1",
                   "inbox_path": "tdrive/v1/inbox", "host_key_fingerprint": FINGERPRINT}),
            Some(token),
        )
        .await
}

/// A new account that may upload: gateway enabled against a closed port, marked verified.
async fn ready_user(server: &TestServer) -> (User, String) {
    let user = User::signup(server, &format!("quota-{}@example.org", &uuid()[..8]), PW).await;
    let r = enable_request(server, &user, "127.0.0.1", 1).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    sqlx::query("UPDATE gateway_credentials SET verified_at = 1")
        .execute(&server.state.db)
        .await
        .unwrap();
    let r = server
        .api()
        .post(
            "/v1/gateway/upload-tokens",
            json!({"mode": "seal_on_receipt"}),
            Some(&user.first.token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let token = r.body["token"].as_str().unwrap().to_owned();
    (user, token)
}

fn target(server: &TestServer, token: &str) -> Target {
    Target::new(server.upload_addr.unwrap(), token)
}

/// One complete upload of `len` bytes; the interim responses and the final one.
async fn upload(t: &Target, len: usize, seed: u32) -> (Vec<uc::RawResponse>, uc::RawResponse) {
    uc::full_upload(t, &test_data(len, seed), Some(11), false).await.unwrap()
}

fn problem_code(r: &uc::RawResponse) -> String {
    serde_json::from_slice::<Value>(&r.body)
        .ok()
        .and_then(|v| v["code"].as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn assert_daily_refusal(interim: &[uc::RawResponse], r: &uc::RawResponse) {
    assert_eq!(r.status, 429, "{r:?}");
    assert!(interim.is_empty(), "refused before any 104");
    assert_eq!(problem_code(r), "daily_quota_exceeded");
    assert_eq!(r.header("content-type"), Some("application/problem+json"));
    let retry: i64 = r.header("retry-after").expect("Retry-After").parse().unwrap();
    assert!((60..=DAY).contains(&retry), "Retry-After {retry} is the time to the next UTC day");
}

async fn stored_bytes(server: &TestServer) -> Vec<(i64, i64)> {
    sqlx::query_as("SELECT day, bytes FROM gateway_daily_bytes ORDER BY day")
        .fetch_all(&server.state.db)
        .await
        .unwrap()
}

// --- storage_host_suffixes

#[test]
fn host_suffix_matching() {
    let list = vec![".your-storagebox.de".to_owned()];
    for ok in ["u123.your-storagebox.de", "U123.YOUR-STORAGEBOX.DE.", "u1-sub2.your-storagebox.de"]
    {
        assert!(host_allowed(ok, &list), "{ok}");
    }
    for bad in [
        "your-storagebox.de.evil.com",
        "evilyour-storagebox.de",
        "your-storagebox.de",
        "u123.your-storagebox.de.evil.com.",
        "127.0.0.1",
        "[::1]",
        "",
    ] {
        assert!(!host_allowed(bad, &list), "{bad}");
    }
    // case and a second suffix
    let two = vec![".Example.ORG".to_owned(), ".your-storagebox.de".to_owned()];
    assert!(host_allowed("box.example.org", &two));
    assert!(host_allowed("u9.your-storagebox.de", &two));
    assert!(!host_allowed("box.example.com", &two));
    // an empty list allows every host
    for any in ["127.0.0.1", "anything.example", "evilyour-storagebox.de"] {
        assert!(host_allowed(any, &[]), "{any}");
    }
}

#[test]
fn host_suffix_config_is_checked_at_start() {
    let mut config = Config::default();
    config.server.public_url = Some("http://localhost:8080".into());
    config.gateway.enabled = true;
    config.gateway.allow_plain_http = true;
    config.validate().unwrap();
    assert!(config.gateway.storage_host_suffixes.is_empty(), "off by default");
    assert_eq!(config.gateway.account_bytes_per_day, 0, "off by default");
    for bad in ["your-storagebox.de", ".", "", ".your-storagebox.de.", ".a..b", "*.example.org"] {
        config.gateway.storage_host_suffixes = vec![".ok.example".into(), bad.into()];
        let err = config.validate().expect_err(bad).to_string();
        assert!(err.contains("storage_host_suffixes"), "{bad}: {err}");
    }
    config.gateway.storage_host_suffixes =
        vec![".your-storagebox.de".into(), ".Example.org".into()];
    config.validate().unwrap();
}

#[tokio::test]
async fn host_outside_the_suffixes_is_refused_at_enable() {
    let server =
        server_with(|c| c.gateway.storage_host_suffixes = vec![".your-storagebox.de".into()]).await;
    let user = User::signup(&server, "host-refused@example.org", PW).await;
    for host in ["127.0.0.1", "evilyour-storagebox.de", "your-storagebox.de.evil.example"] {
        let r = enable_request(&server, &user, host, 23).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{host}: {:?}", r.body);
        assert_eq!(r.code(), "storage_host_not_allowed", "{host}");
        let detail = r.body["detail"].as_str().unwrap_or_default();
        assert!(!detail.is_empty() && !detail.contains(host), "the detail names no host: {detail}");
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM gateway_credentials")
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(rows, 0, "nothing stored, no key generated");
}

#[tokio::test]
async fn host_empty_list_keeps_todays_behaviour() {
    let server = server_with(|_| {}).await;
    let user = User::signup(&server, "host-any@example.org", PW).await;
    let r = enable_request(&server, &user, "127.0.0.1", 1).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert!(r.body["ssh_public_key"].as_str().unwrap().starts_with("ssh-ed25519 "));
}

async fn upload_row(server: &TestServer, token: &str, upload_id: &str) -> Value {
    server.api().get("/v1/gateway/uploads", Some(token)).await.body["uploads"]
        .as_array()
        .and_then(|a| a.iter().find(|u| u["upload_id"] == upload_id).cloned())
        .unwrap_or(Value::Null)
}

async fn wait_for(
    server: &TestServer,
    token: &str,
    upload_id: &str,
    secs: u64,
    done: impl Fn(&Value) -> bool,
) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        let row = upload_row(server, token, upload_id).await;
        if done(&row) {
            return row;
        }
        assert!(tokio::time::Instant::now() < deadline, "upload {upload_id} stuck at {row}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A host that the configuration no longer allows: checked at every delivery connect, counted
/// as an authentication failure; the upload stays (it fails later, like any undeliverable one).
#[tokio::test]
async fn host_no_longer_allowed_fails_delivery_as_auth_and_keeps_the_upload() {
    let sshd = match LocalSshd::start() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("SKIPPED: the local sshd cannot start here ({e})");
            return;
        }
    };
    let mut server = TestServer::start_with(|c| {
        base_config(c);
        c.gateway.retry_initial_secs = 1;
        c.gateway.breaker_initial_secs = 1;
    })
    .await;
    let user = User::signup(&server, "host-change@example.org", PW).await;
    let token = enable_gateway(&server, &sshd, sshd.port, &user, "seal_on_receipt").await;
    let session = user.first.token.clone();

    // allowed: delivered
    let (_, fin) = upload(&target(&server, &token), 30_000, 1).await;
    assert_eq!(fin.status, 201);
    let id = fin.header("tdrive-upload-id").unwrap().to_owned();
    wait_for(&server, &session, &id, 30, |u| u["state"] == "stored").await;
    let delivered = std::fs::read_dir(sshd.inbox()).unwrap().count();
    assert!(delivered > 0);

    // the operator restricts the hosts; 127.0.0.1 is not among them any more
    server.config.gateway.storage_host_suffixes = vec![".your-storagebox.de".into()];
    let server = server.restart().await;
    let (_, fin) = upload(&target(&server, &token), 30_000, 2).await;
    assert_eq!(fin.status, 201, "receiving is not affected");
    let id = fin.header("tdrive-upload-id").unwrap().to_owned();
    let row = wait_for(&server, &session, &id, 30, |u| u["last_error"] == "auth_failed").await;
    assert_eq!(row["state"], "received", "kept for a later attempt, not deleted: {row}");
    assert!(row["attempts"].as_i64().unwrap() >= 1);
    assert_eq!(
        std::fs::read_dir(sshd.inbox()).unwrap().count(),
        delivered,
        "nothing was delivered"
    );
    assert!(
        std::fs::read_dir(&server.config.gateway.temp_dir).unwrap().count() >= 1,
        "the sealed upload is still in the temp directory"
    );
    // verify goes through the same check
    let r = server.api().post("/v1/gateway/verify", json!({}), Some(&session)).await;
    assert_eq!(r.body["ok"], false, "{:?}", r.body);
}

// --- account_bytes_per_day

#[tokio::test]
async fn daily_under_the_quota_is_accepted_and_counted() {
    let server = server_with(|c| c.gateway.account_bytes_per_day = 100_000).await;
    let (_, token) = ready_user(&server).await;
    let t = target(&server, &token);
    let (_, fin) = upload(&t, 40_000, 1).await;
    assert_eq!(fin.status, 201);
    let today = server.state.now().div_euclid(DAY);
    assert_eq!(stored_bytes(&server).await, vec![(today, 40_000)], "written when the upload ends");
    let (_, fin) = upload(&t, 60_000, 2).await;
    assert_eq!(fin.status, 201, "exactly the quota is still allowed");
    assert_eq!(stored_bytes(&server).await, vec![(today, 100_000)]);
}

#[tokio::test]
async fn daily_creation_that_would_cross_is_refused_with_retry_after() {
    let server = server_with(|c| c.gateway.account_bytes_per_day = 100_000).await;
    let (_, token) = ready_user(&server).await;
    let t = target(&server, &token);
    for seed in 0..2 {
        assert_eq!(upload(&t, 40_000, seed).await.1.status, 201);
    }
    let (interim, fin) = upload(&t, 40_000, 3).await;
    assert_daily_refusal(&interim, &fin);
    // what still fits is accepted
    assert_eq!(upload(&t, 20_000, 4).await.1.status, 201);
    // used up: also an upload of unknown length (incomplete creation without Upload-Length)
    let mut c = uc::Conn::open(&t).await;
    c.send_head(&t, "POST", "/v1/uploads", &uc::creation_headers(Some(11), false, 0))
        .await
        .unwrap();
    let (interim, fin) = c.read_final(false).await.unwrap();
    assert_daily_refusal(&interim, &fin);
    // another account is not affected
    let (_, other) = ready_user(&server).await;
    assert_eq!(upload(&target(&server, &other), 40_000, 5).await.1.status, 201);

    let metrics = tdrive_server::metrics::render(&server.state.db);
    let lines: Vec<&str> =
        metrics.lines().filter(|l| l.starts_with("tdrive_gateway_quota_refusals_total")).collect();
    assert_eq!(lines.len(), 1, "one series, no account label: {lines:?}");
    let count = lines[0]
        .strip_prefix("tdrive_gateway_quota_refusals_total{kind=\"daily_bytes\"} ")
        .unwrap_or_else(|| panic!("{}", lines[0]));
    // Other tests of this binary share the process-wide registry.
    assert!(count.parse::<u64>().unwrap() >= 2, "{count}");
}

#[tokio::test]
async fn daily_append_on_a_used_quota_is_refused_until_the_next_day() {
    let server = server_with(|c| c.gateway.account_bytes_per_day = 100_000).await;
    let (_, token) = ready_user(&server).await;
    let t = target(&server, &token);
    // an upload of 60 000 bytes that stops after 20 000
    let data = test_data(60_000, 7);
    let resource = uc::start_and_cut(&t, &data, 20_000, Some(11)).await.unwrap();
    let offset = uc::head(&t, &resource, Some(11)).await.offset().unwrap();
    assert!(offset <= 20_000);
    // meanwhile the account uses up the rest of the day
    assert_eq!(upload(&t, 80_000, 8).await.1.status, 201);
    let r =
        uc::patch(&t, &resource, offset, &data[offset as usize..], true, Some(11)).await.unwrap();
    assert_daily_refusal(&[], &r);
    assert_eq!(
        uc::head(&t, &resource, Some(11)).await.offset(),
        Some(offset),
        "the upload is kept"
    );
    // the next UTC day it continues where it stopped
    server.clock.advance(DAY);
    let r =
        uc::patch(&t, &resource, offset, &data[offset as usize..], true, Some(11)).await.unwrap();
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.complete(), Some(true));
    assert_eq!(r.header("tdrive-upload-received"), Some("60000"));
}

/// A body that crosses the quota in the middle finishes: the phone is not cut at 99 %.
#[tokio::test]
async fn daily_in_flight_body_finishes_after_the_quota_is_used_up() {
    let server = server_with(|c| c.gateway.account_bytes_per_day = 100_000).await;
    let (_, token) = ready_user(&server).await;
    let t = target(&server, &token);
    let data = test_data(60_000, 9);
    let mut a = uc::Conn::open(&t).await;
    a.send_head(&t, "POST", "/v1/uploads", &uc::creation_headers(Some(11), true, data.len()))
        .await
        .unwrap();
    a.send_raw(&data[..10_000]).await.unwrap();
    assert_eq!(a.read_response(false).await.unwrap().status, 104);
    tokio::time::sleep(Duration::from_millis(200)).await;
    // a second upload takes the account to its quota while the first is still streaming
    assert_eq!(upload(&t, 90_000, 10).await.1.status, 201);
    a.send_raw(&data[10_000..]).await.unwrap();
    let (_, fin) = a.read_final(false).await.unwrap();
    assert_eq!(fin.status, 201, "the streaming body finishes: {fin:?}");
    assert_eq!(fin.header("tdrive-upload-received"), Some("60000"));
    let today = server.state.now().div_euclid(DAY);
    assert_eq!(stored_bytes(&server).await, vec![(today, 150_000)]);
    // and only then is the account refused
    let (interim, fin) = upload(&t, 1000, 11).await;
    assert_daily_refusal(&interim, &fin);
}

#[tokio::test]
async fn daily_next_day_is_accepted() {
    let server = server_with(|c| c.gateway.account_bytes_per_day = 50_000).await;
    let (_, token) = ready_user(&server).await;
    let t = target(&server, &token);
    assert_eq!(upload(&t, 50_000, 1).await.1.status, 201);
    let (interim, fin) = upload(&t, 50_000, 2).await;
    assert_daily_refusal(&interim, &fin);
    server.clock.advance(DAY);
    assert_eq!(upload(&t, 50_000, 3).await.1.status, 201, "a new UTC day starts at zero");
    let (interim, fin) = upload(&t, 1, 4).await;
    assert_daily_refusal(&interim, &fin);
    let today = server.state.now().div_euclid(DAY);
    assert_eq!(stored_bytes(&server).await, vec![(today - 1, 50_000), (today, 50_000)]);
}

#[tokio::test]
async fn daily_zero_never_refuses_and_stores_nothing() {
    let server = server_with(|_| {}).await;
    assert_eq!(server.config.gateway.account_bytes_per_day, 0);
    let (_, token) = ready_user(&server).await;
    let t = target(&server, &token);
    for seed in 0..6 {
        assert_eq!(upload(&t, 200_000, seed).await.1.status, 201);
    }
    assert!(stored_bytes(&server).await.is_empty(), "nothing is counted without a quota");
}

#[tokio::test]
async fn daily_count_survives_a_restart() {
    let server = server_with(|c| c.gateway.account_bytes_per_day = 100_000).await;
    let (_, token) = ready_user(&server).await;
    assert_eq!(upload(&target(&server, &token), 80_000, 1).await.1.status, 201);
    let server = server.restart().await;
    let t = target(&server, &token);
    let (interim, fin) = upload(&t, 40_000, 2).await;
    assert_daily_refusal(&interim, &fin);
    assert_eq!(upload(&t, 20_000, 3).await.1.status, 201);
}

#[tokio::test]
async fn daily_rows_older_than_two_days_are_deleted_by_the_hourly_cleanup() {
    let server = server_with(|c| c.gateway.account_bytes_per_day = 100_000).await;
    let (user, _) = ready_user(&server).await;
    let account = tdrive_server::crypto::parse_uuid(&user.first.account_id).unwrap();
    let today = server.state.now().div_euclid(DAY);
    for day in [today - 5, today - 3, today - 2, today - 1, today] {
        sqlx::query("INSERT INTO gateway_daily_bytes (account_id, day, bytes) VALUES (?, ?, 7)")
            .bind(&account[..])
            .bind(day)
            .execute(&server.state.db)
            .await
            .unwrap();
    }
    tdrive_server::jobs::cleanup(&server.state).await.unwrap();
    let days: Vec<i64> = stored_bytes(&server).await.into_iter().map(|(d, _)| d).collect();
    assert_eq!(days, vec![today - 2, today - 1, today]);
}

// --- TLS reload

struct TestCert {
    der: Vec<u8>,
    cert_pem: String,
    key_pem: String,
}

fn test_cert() -> TestCert {
    let c = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    TestCert {
        der: c.cert.der().to_vec(),
        cert_pem: c.cert.pem(),
        key_pem: c.signing_key.serialize_pem(),
    }
}

type TlsStream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

/// Connects with TLS (trusting `certs`) and returns the stream and the certificate it was shown.
async fn tls_connect(addr: std::net::SocketAddr, certs: &[&TestCert]) -> (TlsStream, Vec<u8>) {
    use tokio_rustls::rustls;
    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots.add(rustls::pki_types::CertificateDer::from(c.der.clone())).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(rustls::pki_types::ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let shown = tls.get_ref().1.peer_certificates().unwrap()[0].to_vec();
    (tls, shown)
}

/// Reads until `needle` has arrived; returns everything read.
async fn read_until(tls: &mut TlsStream, needle: &str) -> String {
    use tokio::io::AsyncReadExt;
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let text = String::from_utf8_lossy(&got).into_owned();
        if text.contains(needle) {
            return text;
        }
        let n = tokio::time::timeout(Duration::from_secs(10), tls.read(&mut buf))
            .await
            .expect("response in time")
            .unwrap();
        assert!(n > 0, "connection closed before {needle:?}: {text}");
        got.extend_from_slice(&buf[..n]);
    }
}

#[tokio::test]
async fn tls_reload_serves_the_new_certificate_without_dropping_an_upload() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let server = server_with(|_| {}).await;
    let (_, token) = ready_user(&server).await;
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    let (a, b) = (test_cert(), test_cert());
    std::fs::write(&cert_path, &a.cert_pem).unwrap();
    std::fs::write(&key_path, &a.key_pem).unwrap();
    let tls = tdrive_server::gateway::listener::GatewayTls::load(&cert_path, &key_path).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tdrive_server::start_gateway_listener(&server.state, listener, Some(tls.clone())).unwrap();

    // an upload starts under certificate A …
    let (mut up, shown) = tls_connect(addr, &[&a, &b]).await;
    assert_eq!(shown, a.der);
    let data = test_data(80_000, 21);
    let head = format!(
        "POST /v1/uploads HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\
         Upload-Draft-Interop-Version: 11\r\nUpload-Complete: ?1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        data.len()
    );
    up.write_all(head.as_bytes()).await.unwrap();
    up.write_all(&data[..30_000]).await.unwrap();
    let interim = read_until(&mut up, "\r\n\r\n").await;
    assert!(interim.starts_with("HTTP/1.1 104 "), "{interim}");
    // … and an idle kept-alive connection is open too
    let (mut idle, _) = tls_connect(addr, &[&a, &b]).await;
    idle.write_all(b"OPTIONS /v1/uploads HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
    assert!(read_until(&mut idle, "\r\n\r\n").await.starts_with("HTTP/1.1 200 "));

    // the certificate is renewed: files replaced, reload
    std::fs::write(&cert_path, &b.cert_pem).unwrap();
    std::fs::write(&key_path, &b.key_pem).unwrap();
    let not_after = tls.reload().expect("reload").expect("not-after of the new certificate");
    assert_eq!(not_after.len(), 20, "{not_after}");
    assert!(not_after.ends_with('Z') && not_after.as_bytes()[10] == b'T', "{not_after}");

    // new connections see B
    let (_, shown) = tls_connect(addr, &[&a, &b]).await;
    assert_eq!(shown, b.der, "a new connection gets the new certificate");
    // the connections that were open keep working
    idle.write_all(b"OPTIONS /v1/uploads HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
    assert!(read_until(&mut idle, "\r\n\r\n").await.starts_with("HTTP/1.1 200 "));
    up.write_all(&data[30_000..]).await.unwrap();
    let mut rest = Vec::new();
    let _ = up.read_to_end(&mut rest).await;
    let rest = String::from_utf8_lossy(&rest);
    assert!(rest.contains("HTTP/1.1 201 Created"), "the upload in progress finished: {rest}");
    assert!(rest.contains("TDrive-Upload-Received: 80000"), "{rest}");

    // unusable files keep the certificate in use
    std::fs::write(&cert_path, "not a certificate").unwrap();
    assert!(tls.reload().is_err(), "garbage is refused");
    assert_eq!(tls_connect(addr, &[&a, &b]).await.1, b.der);
    std::fs::write(&cert_path, &a.cert_pem).unwrap(); // certificate A with key B
    assert!(tls.reload().is_err(), "a key that does not match is refused");
    assert_eq!(tls_connect(addr, &[&a, &b]).await.1, b.der);
    std::fs::remove_file(&key_path).unwrap();
    assert!(tls.reload().is_err(), "a missing file is refused");
    assert_eq!(tls_connect(addr, &[&a, &b]).await.1, b.der);
}
