// SPDX-License-Identifier: AGPL-3.0-or-later
#![allow(clippy::cast_possible_truncation, clippy::too_many_lines, clippy::many_single_char_names)] // small sizes; scenarios; l, a, p, n, b

//! Regression tests for an internal security review. Each test fails on the code the review
//! examined. The gateway tests use a throwaway local `sshd`
//! (skipped with a message if it cannot start); different client IPs are simulated with a
//! trusted proxy on 127.0.0.1 and `X-Forwarded-For`.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::sshd::LocalSshd;
use common::upload_client::{self as uc, Target};
use common::*;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tdrive_server::Config;
use tdrive_server::mail::MailKind;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PW: &str = "security review password";

fn sshd() -> Option<LocalSshd> {
    match LocalSshd::start() {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("SKIPPED: the local sshd cannot start here ({e})");
            None
        }
    }
}

fn gw(c: &mut Config) {
    relaxed(c);
    c.gateway.enabled = true;
    c.gateway.allow_plain_http = true;
    c.gateway.retry_initial_secs = 1;
    c.gateway.retry_max_secs = 2;
    c.gateway.breaker_initial_secs = 1;
    c.gateway.sftp_timeout_secs = 5;
}

fn acct(s: &str) -> Vec<u8> {
    tdrive_server::crypto::parse_uuid(s).unwrap().to_vec()
}

/// Accepts TCP connections and never answers; counts accepted and peak open connections.
async fn tarpit() -> (u16, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let now = Arc::new(AtomicUsize::new(0));
    let (a, p) = (accepted.clone(), peak.clone());
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            a.fetch_add(1, Ordering::SeqCst);
            let n = now.fetch_add(1, Ordering::SeqCst) + 1;
            p.fetch_max(n, Ordering::SeqCst);
            let now = now.clone();
            tokio::spawn(async move {
                let mut b = [0u8; 1024];
                while matches!(s.read(&mut b).await, Ok(k) if k > 0) {}
                now.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (port, accepted, peak)
}

/// Accepts TCP connections and closes them at once (a box refusing during the handshake).
async fn closer() -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let a = accepted.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            a.fetch_add(1, Ordering::SeqCst);
            drop(s);
        }
    });
    (port, accepted)
}

async fn point_storage_at(server: &TestServer, user: &User, host: &str, port: u16) {
    sqlx::query("UPDATE gateway_credentials SET host = ?, port = ? WHERE account_id = ?")
        .bind(host)
        .bind(i64::from(port))
        .bind(acct(&user.first.account_id))
        .execute(&server.state.db)
        .await
        .unwrap();
}

async fn upload_row(server: &TestServer, token: &str, id: &str) -> Value {
    let list = server.api().get("/v1/gateway/uploads", Some(token)).await.body["uploads"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    list.into_iter().find(|u| u["upload_id"] == id).unwrap_or(Value::Null)
}

async fn upload(server: &TestServer, token: &str, len: usize, seed: u32) -> uc::RawResponse {
    uc::full_upload(
        &Target::new(server.upload_addr.unwrap(), token),
        &uc::test_data(len, seed),
        Some(11),
        false,
    )
    .await
    .unwrap()
    .1
}

/// Whether the server closed `s` within `within` (EOF, reset, or a response followed by EOF).
async fn closed_within(s: &mut TcpStream, within: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    let mut b = [0u8; 4096];
    loop {
        match tokio::time::timeout_at(deadline, s.read(&mut b)).await {
            Err(_) => return false,
            Ok(Ok(0) | Err(_)) => return true,
            Ok(Ok(_)) => {}
        }
    }
}

/// Whether `s` is still open (nothing to read, no EOF) right now.
async fn still_open(s: &mut TcpStream) -> bool {
    let mut b = [0u8; 64];
    tokio::time::timeout(Duration::from_millis(50), s.read(&mut b)).await.is_err()
}

async fn options_answered(addr: SocketAddr) -> bool {
    let Ok(mut s) = TcpStream::connect(addr).await else { return false };
    if s.write_all(b"OPTIONS /v1/uploads HTTP/1.1\r\nHost: x\r\n\r\n").await.is_err() {
        return false;
    }
    let mut b = [0u8; 256];
    matches!(tokio::time::timeout(Duration::from_secs(3), s.read(&mut b)).await, Ok(Ok(n)) if n > 0 && b.starts_with(b"HTTP/1.1 200"))
}

// ---------------------------------------------------------------------------------------------
// Delivery fairness, budgets, circuit breaking

/// Two accounts on the same box; the attacker's storage turns into a tarpit (accepts TCP, never
/// answers) and the attacker queues 300 uploads. Returns the honest account's upload id, its
/// creation time and the tarpit's accepted-connection counter.
async fn tarpit_scenario(
    server: &TestServer,
    sshd: &LocalSshd,
) -> (User, String, Instant, Arc<AtomicUsize>) {
    let attacker = User::signup(server, "tarpit@example.org", PW).await;
    let victim = User::signup(server, "honest@example.org", PW).await;
    let a_tok = enable_gateway(server, sshd, sshd.port, &attacker, "seal_on_receipt").await;
    let v_tok = enable_gateway(server, sshd, sshd.port, &victim, "seal_on_receipt").await;
    let (hole, accepted, _peak) = tarpit().await;
    point_storage_at(server, &attacker, "127.0.0.1", hole).await;
    for i in 0..300u32 {
        assert_eq!(upload(server, &a_tok, 10, i).await.status, 201, "attacker upload {i}");
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let fin = upload(server, &v_tok, 1000, 7).await;
    assert_eq!(fin.status, 201);
    let id = fin.header("tdrive-upload-id").unwrap().to_owned();
    (victim, id, Instant::now(), accepted)
}

async fn wait_stored(server: &TestServer, user: &User, id: &str, t0: Instant, limit: Duration) {
    loop {
        if upload_row(server, &user.first.token, id).await["state"] == "stored" {
            return;
        }
        assert!(t0.elapsed() < limit, "the honest upload waits behind the tarpit account");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// H1 (fairness): a backlog of 300 due uploads of one account, whose two connections hang (and
/// have not failed yet, so no breaker is involved), does not keep another account's upload from
/// being scheduled (before: only the 256 oldest due uploads of the whole server were looked at,
/// and all of them were skipped while the account's connections were busy).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h1_one_accounts_backlog_does_not_hide_another_accounts_uploads() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start_with(|c| {
        gw(c);
        c.gateway.sftp_connect_timeout_secs = 60;
        c.gateway.sftp_timeout_secs = 60;
    })
    .await;
    let (victim, id, t0, _) = tarpit_scenario(&server, &sshd).await;
    wait_stored(&server, &victim, &id, t0, Duration::from_secs(6)).await;
}

/// H1 (circuit breaker): with only two connections in total, which the tarpit can take, the
/// honest upload is still stored within seconds, and the tarpit sees only the first attempts:
/// the breaker defers the rest of the backlog instead of retrying it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h1_the_breaker_stops_retrying_a_tarpit_and_delivery_keeps_flowing() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start_with(|c| {
        gw(c);
        c.gateway.sftp_connections_global = 2;
        c.gateway.sftp_connections_failing = 1;
        c.gateway.sftp_connect_timeout_secs = 3;
        c.gateway.sftp_timeout_secs = 3;
        c.gateway.retry_initial_secs = 60;
        c.gateway.retry_max_secs = 600;
        c.gateway.breaker_initial_secs = 60;
    })
    .await;
    let (victim, id, t0, accepted) = tarpit_scenario(&server, &sshd).await;
    wait_stored(&server, &victim, &id, t0, Duration::from_secs(12)).await;
    tokio::time::sleep(Duration::from_secs(8)).await;
    let n = accepted.load(Ordering::SeqCst);
    eprintln!("H1: honest upload stored after {:?}; tarpit accepted {n}", t0.elapsed());
    assert!(n <= 3, "the breaker stops retrying the tarpit: {n} connections");
}

/// Uploads not yet stored are capped per account (`429` + `Retry-After`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h1_pending_uploads_are_capped_per_account() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start_with(|c| {
        gw(c);
        c.gateway.account_pending_uploads = 3;
        c.gateway.sftp_connect_timeout_secs = 2;
    })
    .await;
    let user = User::signup(&server, "pending@example.org", PW).await;
    let tok = enable_gateway(&server, &sshd, sshd.port, &user, "seal_on_receipt").await;
    let (hole, _, _) = tarpit().await;
    point_storage_at(&server, &user, "127.0.0.1", hole).await;
    for i in 0..3 {
        assert_eq!(upload(&server, &tok, 100, i).await.status, 201);
    }
    let fin = upload(&server, &tok, 100, 9).await;
    assert_eq!(fin.status, 429, "a fourth pending upload is refused");
    assert!(fin.header("retry-after").is_some());
}

/// A box that keeps closing connections during the handshake ("busy") uses up the retry
/// budget after a grace of consecutive failures, and complete uploads that cannot be delivered
/// for `delivery_max_age_secs` fail and lose their temp files.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l3_busy_counts_after_a_grace_and_undeliverable_uploads_expire() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start_with(|c| {
        gw(c);
        c.gateway.retry_initial_secs = 1;
        c.gateway.retry_max_secs = 1;
        c.gateway.breaker_initial_secs = 1;
    })
    .await;
    let user = User::signup(&server, "busy@example.org", PW).await;
    let tok = enable_gateway(&server, &sshd, sshd.port, &user, "seal_on_receipt").await;
    let (port, accepted) = closer().await;
    point_storage_at(&server, &user, "127.0.0.1", port).await;
    let fin = upload(&server, &tok, 500, 1).await;
    let id = fin.header("tdrive-upload-id").unwrap().to_owned();
    let t0 = Instant::now();
    loop {
        let row = upload_row(&server, &user.first.token, &id).await;
        if row["attempts"].as_i64().unwrap_or(0) >= 1 {
            assert_eq!(row["last_error"], "busy", "{row:?}");
            break;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "busy never counts: {row:?} after {} connections",
            accepted.load(Ordering::SeqCst)
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // Past the delivery age the upload fails and its temp files go.
    let gwy = server.state.gateway.clone().unwrap();
    let dir = gwy.upload_dir(&tdrive_server::crypto::parse_uuid(&id).unwrap());
    server.clock.advance(15 * 86_400);
    let t0 = Instant::now();
    loop {
        tdrive_server::gateway::expire(&server.state, &gwy).await.unwrap();
        let row = upload_row(&server, &user.first.token, &id).await;
        if row["state"] == "failed" {
            assert_eq!(row["last_error"], "delivery_expired");
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(10), "{row:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(!dir.exists(), "temp files of an expired delivery are deleted");
}

// ---------------------------------------------------------------------------------------------
// Gateway connection slots

/// When the table is full of connections that send nothing, a new connection is served and
/// the one that waited longest is closed (before: the new one was dropped for 120 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_a_full_connection_table_sheds_the_longest_idle_connection() {
    let server = TestServer::start_with(|c| {
        gw(c);
        c.gateway.connections_max = 16;
    })
    .await;
    let up = server.upload_addr.unwrap();
    let mut idle = Vec::new();
    for _ in 0..16 {
        idle.push(TcpStream::connect(up).await.unwrap());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(options_answered(up).await, "a 17th connection is served");
    assert!(
        closed_within(&mut idle[0], Duration::from_secs(2)).await,
        "the oldest idle connection was shed"
    );
    assert!(still_open(&mut idle[15]).await, "the newest idle connection is kept");
}

/// A connection that sends nothing is closed after `first_byte_timeout_secs`, not after the
/// keep-alive idle timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_silent_connections_are_closed_after_the_first_byte_timeout() {
    let server = TestServer::start_with(|c| {
        gw(c);
        c.gateway.first_byte_timeout_secs = 1;
        c.gateway.idle_timeout_secs = 30;
        c.gateway.head_timeout_secs = 30;
    })
    .await;
    let mut s = TcpStream::connect(server.upload_addr.unwrap()).await.unwrap();
    assert!(
        closed_within(&mut s, Duration::from_secs(4)).await,
        "a silent connection is closed after ~1 s"
    );
}

/// H2 (and the disabled-check gap "gateway per-IP connection cap"): at the per-IP limit, a new
/// connection from the same source replaces that source's longest-idle connection; the total
/// from one source never exceeds the limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_the_per_ip_cap_holds_and_sheds_the_sources_own_idle_connection() {
    let server = TestServer::start_with(|c| {
        gw(c);
        c.gateway.connections_per_ip = 4;
        c.gateway.connections_max = 100;
    })
    .await;
    let up = server.upload_addr.unwrap();
    let mut idle = Vec::new();
    for _ in 0..4 {
        idle.push(TcpStream::connect(up).await.unwrap());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(options_answered(up).await);
    let mut closed = 0;
    for s in &mut idle {
        if closed_within(s, Duration::from_millis(500)).await {
            closed += 1;
        }
    }
    assert!(closed >= 1, "the per-IP cap closed one of the source's idle connections");
}

/// A request body that trickles is cut off once it falls below the minimum average rate
/// after the grace period (progress-based), although every single read arrives in time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_trickling_bodies_are_cut_off() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start_with(|c| {
        gw(c);
        c.gateway.body_timeout_secs = 30;
        c.gateway.idle_timeout_secs = 30;
        c.gateway.min_body_rate_bytes_per_sec = 1000;
        c.gateway.min_body_rate_grace_secs = 1;
    })
    .await;
    let user = User::signup(&server, "trickle@example.org", PW).await;
    let tok = enable_gateway(&server, &sshd, sshd.port, &user, "seal_on_receipt").await;
    let t = Target::new(server.upload_addr.unwrap(), &tok);
    let mut c = uc::Conn::open(&t).await;
    c.send_head(&t, "POST", "/v1/uploads", &uc::creation_headers(Some(11), true, 100_000))
        .await
        .unwrap();
    let started = Instant::now();
    let mut cut = false;
    while started.elapsed() < Duration::from_secs(8) {
        if c.send_raw(&[7u8; 10]).await.is_err() {
            cut = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    let cut = cut || c.sees_eof().await;
    assert!(
        cut && started.elapsed() < Duration::from_secs(8),
        "a 25 B/s body is cut off after the grace period"
    );
}

// ---------------------------------------------------------------------------------------------
// Lockout by e-mail address

fn behind_proxy(c: &mut Config) {
    c.server.trusted_proxies = vec!["127.0.0.1".into()];
}

/// Junk sign-ins and recovery attempts for an address, from many sources, do not lock its
/// owner out: sign-in from a source the account uses, re-authentication, and recovery with the
/// code and phrase all work. The limits that remain bound online guessing (10 per source per
/// 15 min, 30 per hour from unfamiliar sources), identically for unknown addresses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m1_nobody_can_lock_an_address_owner_out() {
    let server = TestServer::start_with(behind_proxy).await; // default limits
    let victim = User::signup(&server, "lockout-victim@example.org", PW).await;
    let api = server.api();
    // The victim's devices use this source (127.0.0.1, no X-Forwarded-For).
    assert_eq!(api.get("/v1/account", Some(&victim.first.token)).await.status, StatusCode::OK);

    let junk = |email: &'static str| {
        let api = api.clone();
        async move {
            let mut passed = 0;
            for s in 1..=8 {
                for _ in 0..5 {
                    let r = api
                        .post_via(
                            "/v1/auth/login/start",
                            json!({"email": email, "ke1": "AA"}),
                            &format!("203.0.113.{s}"),
                            None,
                        )
                        .await;
                    if r.status != StatusCode::TOO_MANY_REQUESTS {
                        passed += 1;
                    }
                }
            }
            passed
        }
    };
    let passed_known = junk("lockout-victim@example.org").await;
    let passed_unknown = junk("nobody-here@example.org").await;
    assert_eq!(passed_known, 30, "30 per hour from unfamiliar sources");
    assert_eq!(
        passed_known, passed_unknown,
        "unknown addresses are limited exactly alike (no enumeration)"
    );
    // one source alone: 10 per 15 minutes per address, then back-off
    let mut statuses = Vec::new();
    for _ in 0..11 {
        statuses.push(
            api.post_via(
                "/v1/auth/login/start",
                json!({"email": "other-person@example.org", "ke1": "AA"}),
                "198.51.100.200",
                None,
            )
            .await
            .status,
        );
    }
    assert!(
        statuses[..10].iter().all(|s| *s != StatusCode::TOO_MANY_REQUESTS)
            && statuses[10] == StatusCode::TOO_MANY_REQUESTS,
        "{statuses:?}"
    );

    // The owner still signs in from their own source and re-authenticates on their devices.
    assert!(login(&server, &victim.email, PW, "ios").await.is_ok(), "the owner is not locked out");
    let (r, _) =
        opaque_login(&api, "/v1/auth/reauth/start", None, PW, Some(&victim.first.token)).await;
    assert_eq!(r.status, StatusCode::OK, "re-authentication is not charged to anonymous buckets");
    let ticket = reauth(&server, &victim.first.token, PW).await;
    assert!(ticket.starts_with("tdt1_"));

    // Recovery: junk verifications from several sources, and recovery/start requests, cannot
    // burn the owner's limits, mails or code.
    for s in 1..=3 {
        for _ in 0..10 {
            api.post_via(
                "/v1/auth/recovery/verify",
                json!({"email": victim.email, "code": "00000000", "recovery_auth_key": "AA"}),
                &format!("198.51.100.{s}"),
                None,
            )
            .await;
        }
    }
    for s in 1..=3 {
        let r = api
            .post_via(
                "/v1/auth/recovery/start",
                json!({"email": victim.email}),
                &format!("192.0.2.{s}"),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED);
    }
    assert_eq!(
        api.post("/v1/auth/recovery/start", json!({"email": victim.email}), None).await.status,
        StatusCode::ACCEPTED
    );
    let code = server.code(&victim.email, MailKind::RecoveryCode, 0).await;
    assert!(
        server
            .mailer
            .wait_for(&victim.email, MailKind::RecoveryCode, 1, Duration::from_millis(300))
            .await
            .is_none(),
        "four requests within the resend interval: one mail, the code stays valid"
    );
    let wrong = if code == "11111111" { "22222222" } else { "11111111" };
    for _ in 0..6 {
        let r = api
            .post_via(
                "/v1/auth/recovery/verify",
                json!({"email": victim.email, "code": wrong, "recovery_auth_key": b64(&[9; 32])}),
                "198.51.100.99",
                None,
            )
            .await;
        assert_eq!(r.code(), "invalid_recovery");
    }
    let r = api
        .post("/v1/auth/recovery/verify", json!({"email": victim.email, "code": code, "recovery_auth_key": b64(&victim.keys.rak())}), None)
        .await;
    assert_eq!(r.status, StatusCode::OK, "the owner recovers with code and phrase: {:?}", r.body);
}

/// A failed code check takes the same minimum time whether or not a challenge exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l6_failed_code_checks_take_a_uniform_minimum_time() {
    let server = TestServer::start().await;
    let existing = User::signup(&server, "has-account@example.org", PW).await;
    let api = server.api();
    for e in [existing.email.as_str(), "no-account@example.org"] {
        api.post("/v1/auth/signup/start", json!({"email": e}), None).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    for e in ["no-account@example.org", existing.email.as_str()] {
        let t = Instant::now();
        let r =
            api.post("/v1/auth/signup/verify", json!({"email": e, "code": "00000001"}), None).await;
        assert_eq!(r.code(), "invalid_code");
        assert!(t.elapsed() >= Duration::from_millis(150), "{e}: {:?}", t.elapsed());
    }
}

// ---------------------------------------------------------------------------------------------
// Where the gateway connects; verify

/// `enable` refuses loopback, private, link-local, multicast and reserved destinations
/// (after resolving names) and ports outside the allow-list; a public address on a storage port
/// is accepted (no connection is made by `enable`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m2_enable_refuses_non_public_destinations_and_other_ports() {
    let server = TestServer::start_with(|c| {
        gw(c);
        c.gateway.storage_allow_loopback = false;
    })
    .await;
    let user = User::signup(&server, "ssrf@example.org", PW).await;
    let api = server.api();
    let ticket = reauth(&server, &user.first.token, PW).await;
    let enable = |host: &str, port: u16| {
        json!({"reauth_ticket": ticket, "host": host, "port": port, "username": "u123", "inbox_path": "inbox",
               "host_key_fingerprint": format!("SHA256:{}", "A".repeat(43))})
    };
    for (host, port) in [
        ("127.0.0.1", 23),
        ("localhost", 23),
        ("[::1]", 22),
        ("10.0.0.5", 23),
        ("192.168.1.10", 22),
        ("172.20.0.1", 22),
        ("100.64.1.1", 22),
        ("169.254.169.254", 22),
        ("[fe80::1]", 22),
        ("224.0.0.1", 22),
        ("0.0.0.0", 22),
        ("[::ffff:127.0.0.1]", 23),
        ("88.99.1.2", 2222),
        ("88.99.1.2", 80),
    ] {
        let r = api.post("/v1/gateway/enable", enable(host, port), Some(&user.first.token)).await;
        assert_eq!(
            (r.status, r.code()),
            (StatusCode::BAD_REQUEST, "storage_host_not_allowed"),
            "{host}:{port}"
        );
    }
    let r = api.post("/v1/gateway/enable", enable("88.99.1.2", 23), Some(&user.first.token)).await;
    assert_eq!(r.status, StatusCode::OK, "a public address on a storage port: {:?}", r.body);
}

/// The destination is checked again on the resolved address at every connect: storage
/// that now points at a loopback address (DNS rebinding) is never connected to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m2_connect_time_check_refuses_a_rebound_destination() {
    let server = TestServer::start_with(|c| {
        gw(c);
        c.gateway.storage_allow_loopback = false;
    })
    .await;
    let user = User::signup(&server, "rebind@example.org", PW).await;
    let api = server.api();
    let ticket = reauth(&server, &user.first.token, PW).await;
    let r = api
        .post(
            "/v1/gateway/enable",
            json!({"reauth_ticket": ticket, "host": "88.99.1.2", "port": 23, "username": "u123", "inbox_path": "inbox",
                   "host_key_fingerprint": format!("SHA256:{}", "A".repeat(43))}),
            Some(&user.first.token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    // The name now resolves to loopback (simulated by the stored host), and it was verified.
    let (port, accepted, _) = tarpit().await;
    point_storage_at(&server, &user, "127.0.0.1", port).await;
    sqlx::query("UPDATE gateway_credentials SET verified_at = 1 WHERE account_id = ?")
        .bind(acct(&user.first.account_id))
        .execute(&server.state.db)
        .await
        .unwrap();
    let tok = api
        .post(
            "/v1/gateway/upload-tokens",
            json!({"mode": "seal_on_receipt"}),
            Some(&user.first.token),
        )
        .await
        .body["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let fin = upload(&server, &tok, 100, 1).await;
    assert_eq!(fin.status, 201);
    let id = fin.header("tdrive-upload-id").unwrap().to_owned();
    let t0 = Instant::now();
    loop {
        let row = upload_row(&server, &user.first.token, &id).await;
        if row["last_error"].is_string() {
            assert_eq!(row["last_error"], "destination_not_allowed", "{row:?}");
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(10), "{row:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 0, "no connection to the rebound address");
}

/// `verify` reveals nothing about hosts that did not prove the pinned key (one answer, one
/// duration), is rate-limited per account, and takes the account's connection permits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m2_verify_is_uniform_rate_limited_and_budgeted() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start_with(|c| {
        gw(c);
        c.gateway.sftp_connect_timeout_secs = 2;
        c.gateway.verify_per_account_per_hour = 4.0;
    })
    .await;
    let user = User::signup(&server, "oracle@example.org", PW).await;
    let api = server.api();
    let tok = user.first.token.clone();
    let closed_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let (silent, _, _) = tarpit().await;
    let enable = |port: u16, fingerprint: String| {
        let server = &server;
        let api = api.clone();
        let tok = tok.clone();
        async move {
            let ticket = reauth(server, &tok, PW).await;
            let r = api
                .post(
                    "/v1/gateway/enable",
                    json!({"reauth_ticket": ticket, "host": "127.0.0.1", "port": port, "username": "nobody", "inbox_path": "inbox", "host_key_fingerprint": fingerprint}),
                    Some(&tok),
                )
                .await;
            assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        }
    };
    for (label, port, fp) in [
        ("closed port", closed_port, sshd.host_fingerprint.clone()),
        ("HTTP service", server.addr.port(), sshd.host_fingerprint.clone()),
        ("silent service", silent, sshd.host_fingerprint.clone()),
        ("SSH server with another key", sshd.port, format!("SHA256:{}", "A".repeat(43))),
    ] {
        enable(port, fp).await;
        let t = Instant::now();
        let r = api.post("/v1/gateway/verify", json!({}), Some(&tok)).await;
        assert_eq!(
            (r.body["ok"].clone(), r.body["detail"].clone()),
            (json!(false), json!("unreachable")),
            "{label}"
        );
        assert!(
            t.elapsed() >= Duration::from_millis(1900),
            "{label} answered after {:?}",
            t.elapsed()
        );
    }
    let r = api.post("/v1/gateway/verify", json!({}), Some(&tok)).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "verify is rate-limited per account");

    // Budget: four parallel verifies of another account open at most two connections.
    let other = User::signup(&server, "budget@example.org", PW).await;
    let (hole, _, peak) = tarpit().await;
    let ticket = reauth(&server, &other.first.token, PW).await;
    let r = api
        .post(
            "/v1/gateway/enable",
            json!({"reauth_ticket": ticket, "host": "127.0.0.1", "port": hole, "username": "nobody", "inbox_path": "inbox", "host_key_fingerprint": sshd.host_fingerprint}),
            Some(&other.first.token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let api = api.clone();
        let tok = other.first.token.clone();
        set.spawn(
            async move { api.post("/v1/gateway/verify", json!({}), Some(&tok)).await.status },
        );
    }
    while set.join_next().await.is_some() {}
    assert!(
        peak.load(Ordering::SeqCst) <= 2,
        "verify takes the per-account budget: peak {}",
        peak.load(Ordering::SeqCst)
    );
}

// ---------------------------------------------------------------------------------------------
// Main API timeouts and connection cap

/// The main API closes connections with a partial request head or a stalled body after the
/// configured timeouts, and closes connections beyond `connections_max` at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m3_main_api_times_out_stalled_requests_and_caps_connections() {
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.server.header_read_timeout_secs = 2;
        c.server.body_read_timeout_secs = 2;
        c.server.connections_max = 8;
    })
    .await;
    let mut partial = TcpStream::connect(server.addr).await.unwrap();
    partial.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n").await.unwrap();
    let mut body = TcpStream::connect(server.addr).await.unwrap();
    body.write_all(
        b"POST /v1/auth/signup/start HTTP/1.1\r\nHost: x\r\nTDrive-Client: ios/1.0.0\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{",
    )
    .await
    .unwrap();
    assert!(closed_within(&mut partial, Duration::from_secs(5)).await, "a partial head is cut off");
    assert!(closed_within(&mut body, Duration::from_secs(6)).await, "a stalled body is cut off");

    let mut held = Vec::new();
    for _ in 0..8 {
        let mut s = TcpStream::connect(server.addr).await.unwrap();
        s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n").await.unwrap();
        held.push(s);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut ninth = TcpStream::connect(server.addr).await.unwrap();
    let _ = ninth.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n").await;
    let mut b = [0u8; 64];
    let r = tokio::time::timeout(Duration::from_secs(1), ninth.read(&mut b)).await;
    assert!(
        matches!(r, Ok(Ok(0) | Err(_))),
        "a connection beyond connections_max is closed: {r:?}"
    );
    drop(held);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        server.api().get("/healthz", None).await.status,
        StatusCode::OK,
        "slots are released"
    );
}

// ---------------------------------------------------------------------------------------------
// Trusted proxies and forwarded headers

/// `X-Forwarded-For` is ignored unless the peer is a trusted proxy; behind one, the
/// right-most untrusted address is the client, so a client cannot spoof its way around limits
/// by sending its own header.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m4_forwarded_headers_count_only_from_trusted_proxies() {
    // no trusted proxy: the header is ignored, all six requests share the peer's limit
    let direct = TestServer::start_with(|_| {}).await;
    let api = direct.api();
    let mut last = StatusCode::OK;
    for i in 0..6 {
        last = api
            .post_via(
                "/v1/auth/signup/start",
                json!({"email": format!("d{i}@example.org")}),
                &format!("198.51.100.{i}"),
                None,
            )
            .await
            .status;
    }
    assert_eq!(
        last,
        StatusCode::TOO_MANY_REQUESTS,
        "a spoofed header from an untrusted peer changes nothing"
    );

    let proxied = TestServer::start_with(behind_proxy).await;
    let api = proxied.api();
    for i in 0..6 {
        let r = api
            .post_via(
                "/v1/auth/signup/start",
                json!({"email": format!("p{i}@example.org")}),
                &format!("198.51.100.{i}"),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "distinct clients behind the trusted proxy");
    }
    // a client-supplied first hop does not help: the proxy appends the real address
    let mut last = StatusCode::OK;
    for i in 0..6 {
        last = api
            .post_via(
                "/v1/auth/signup/start",
                json!({"email": format!("s{i}@example.org")}),
                &format!("10.9.8.{i}, 203.0.113.77"),
                None,
            )
            .await
            .status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS, "keyed by the right-most untrusted hop");
}

// ---------------------------------------------------------------------------------------------
// Mail budget

/// One source cannot use up the global mail budget; signups to arbitrary addresses cannot
/// use up the reserve for recovery codes; one request is at most one mail, and an address gets
/// at most one mail per resend interval.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m5_mail_budget_is_per_source_reserved_and_not_amplified() {
    let server = TestServer::start_with(|c| {
        behind_proxy(c);
        c.limits.mail_global_per_hour = 12.0;
        c.limits.mail_recovery_reserved_per_hour = 4.0; // 8 for signup codes and notices
    })
    .await;
    let owner = User::signup(&server, "owner@example.org", PW).await; // 1 signup mail
    let api = server.api();
    // one source: 5 requests, 5 mails; the 6th is refused for the source only
    for i in 0..5 {
        let r = api
            .post_via(
                "/v1/auth/signup/start",
                json!({"email": format!("a{i}@example.org")}),
                "198.51.100.1",
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED);
    }
    let r = api
        .post_via("/v1/auth/signup/start", json!({"email": "a9@example.org"}), "198.51.100.1", None)
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    // another source still gets mail (2 left), then the signup budget is spent: still 202
    for i in 0..5 {
        let r = api
            .post_via(
                "/v1/auth/signup/start",
                json!({"email": format!("b{i}@example.org")}),
                "198.51.100.2",
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "the response never reveals the budget");
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut b_mails = 0;
    for i in 0..5 {
        if server
            .mailer
            .wait_for(
                &format!("b{i}@example.org"),
                MailKind::SignupCode,
                0,
                Duration::from_millis(100),
            )
            .await
            .is_some()
        {
            b_mails += 1;
        }
    }
    assert_eq!(b_mails, 2, "the signup budget (8 an hour) is exhausted");
    // recovery codes have their reserve; three requests for one address: one mail
    for s in 3..=5 {
        let r = api
            .post_via(
                "/v1/auth/recovery/start",
                json!({"email": owner.email}),
                &format!("198.51.100.{s}"),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED);
    }
    assert!(
        server
            .mailer
            .wait_for(&owner.email, MailKind::RecoveryCode, 0, Duration::from_secs(5))
            .await
            .is_some(),
        "recovery still works"
    );
    assert!(
        server
            .mailer
            .wait_for(&owner.email, MailKind::RecoveryCode, 1, Duration::from_millis(300))
            .await
            .is_none(),
        "no amplification"
    );
}

// ---------------------------------------------------------------------------------------------
// Checks that could once be disabled without a failing test

/// SSH host-key pinning. A box with another host key is refused even when
/// the gateway key is installed there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_key_pinning_refuses_a_box_with_another_key() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start_with(|c| {
        gw(c);
        c.gateway.sftp_connect_timeout_secs = 2;
    })
    .await;
    let user = User::signup(&server, "pinning@example.org", PW).await;
    let api = server.api();
    let ticket = reauth(&server, &user.first.token, PW).await;
    let r = api
        .post(
            "/v1/gateway/enable",
            json!({"reauth_ticket": ticket, "host": "127.0.0.1", "port": sshd.port, "username": sshd.user,
                   "inbox_path": sshd.inbox().display().to_string(), "host_key_fingerprint": format!("SHA256:{}", "B".repeat(43))}),
            Some(&user.first.token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    sshd.authorize(r.body["ssh_public_key"].as_str().unwrap());
    let r = api.post("/v1/gateway/verify", json!({}), Some(&user.first.token)).await;
    assert_eq!(r.body["ok"], false, "a box with an unpinned host key is refused");
    assert!(
        std::fs::read_dir(sshd.inbox()).map_or(true, |mut d| d.next().is_none()),
        "nothing was written"
    );
}

/// Disabled-check gap: the owner check of `DELETE /v1/gateway/uploads/{id}`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forgetting_another_accounts_upload_is_refused() {
    let server = TestServer::start_with(gw).await;
    let owner = User::signup(&server, "owner-of-upload@example.org", PW).await;
    let other = User::signup(&server, "intruder@example.org", PW).await;
    let id = tdrive_server::crypto::new_id();
    sqlx::query(
        "INSERT INTO gateway_uploads (id, account_id, device_id, mode, state, target_name, durable_offset, attempts, created_at, \
         updated_at, expires_at, stored_bytes) VALUES (?, ?, ?, 'seal_on_receipt', 'stored', 'abc', 10, 0, 1, 1, 4000000000, 10)",
    )
    .bind(&id[..])
    .bind(acct(&owner.first.account_id))
    .bind(acct(&owner.first.device_id))
    .execute(&server.state.db)
    .await
    .unwrap();
    let path = format!("/v1/gateway/uploads/{}", tdrive_server::crypto::uuid_string(&id));
    let r = server.api().delete(&path, Some(&other.first.token)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "another account's upload");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM gateway_uploads")
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(rows, 1, "the owner's upload is untouched");
    assert_eq!(
        server.api().delete(&path, Some(&owner.first.token)).await.status,
        StatusCode::NO_CONTENT
    );
}

/// Disabled-check gap: uploads are accepted only while the gateway is verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploads_need_a_verified_gateway() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start_with(gw).await;
    let user = User::signup(&server, "unverified@example.org", PW).await;
    let tok = enable_gateway(&server, &sshd, sshd.port, &user, "seal_on_receipt").await;
    sqlx::query("UPDATE gateway_credentials SET verified_at = NULL WHERE account_id = ?")
        .bind(acct(&user.first.account_id))
        .execute(&server.state.db)
        .await
        .unwrap();
    let fin = upload(&server, &tok, 100, 1).await;
    assert_eq!(fin.status, 403, "no uploads to an unverified gateway");
}

/// Disabled-check gap: the gateway KEK binds each sealed SSH key to its account. A key moved to
/// another account's row does not open, even though the box would accept it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_ssh_key_does_not_open_for_another_account() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start_with(gw).await;
    let a = User::signup(&server, "key-a@example.org", PW).await;
    let b = User::signup(&server, "key-b@example.org", PW).await;
    enable_gateway(&server, &sshd, sshd.port, &a, "seal_on_receipt").await;
    enable_gateway(&server, &sshd, sshd.port, &b, "seal_on_receipt").await;
    let sealed_a: Vec<u8> = sqlx::query_scalar(
        "SELECT ssh_private_key_ct FROM gateway_credentials WHERE account_id = ?",
    )
    .bind(acct(&a.first.account_id))
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    sqlx::query("UPDATE gateway_credentials SET ssh_private_key_ct = ? WHERE account_id = ?")
        .bind(&sealed_a)
        .bind(acct(&b.first.account_id))
        .execute(&server.state.db)
        .await
        .unwrap();
    let r = server.api().post("/v1/gateway/verify", json!({}), Some(&b.first.token)).await;
    assert_eq!(
        (r.body["ok"].clone(), r.body["detail"].clone()),
        (json!(false), json!("auth_failed")),
        "{:?}",
        r.body
    );
}

/// Disabled-check gap: `inbox_path` validation (no traversal, no odd characters).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enable_refuses_bad_inbox_paths() {
    let server = TestServer::start_with(gw).await;
    let user = User::signup(&server, "inbox@example.org", PW).await;
    let ticket = reauth(&server, &user.first.token, PW).await;
    for inbox in ["../etc", "inbox/../../x", "in box", "inbox;rm", "a//b", "./x"] {
        let r = server
            .api()
            .post(
                "/v1/gateway/enable",
                json!({"reauth_ticket": ticket, "host": "127.0.0.1", "port": 22, "username": "u", "inbox_path": inbox,
                       "host_key_fingerprint": format!("SHA256:{}", "A".repeat(43))}),
                Some(&user.first.token),
            )
            .await;
        assert_eq!(r.code(), "invalid_request", "{inbox}");
    }
}

/// Disabled-check gap: an open WebSocket re-checks its session at every heartbeat, so a session
/// that disappears without an explicit sign-out (expiry, database change) closes it with 4401.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websockets_recheck_the_session_every_heartbeat() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let server = TestServer::start_with(|c| {
        relaxed(c);
        c.limits.ws_heartbeat_secs = 1;
        c.limits.ws_idle_timeout_secs = 3;
    })
    .await;
    let user = User::signup(&server, "socket@example.org", PW).await;
    let mut request = format!("{}/v1/ws", server.ws_base).into_client_request().unwrap();
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {}", user.first.token).parse().unwrap());
    request.headers_mut().insert("sec-websocket-protocol", "tdrive.v1".parse().unwrap());
    request.headers_mut().insert("tdrive-client", "macos/1.0.0".parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    ws.send(Message::Text(json!({"t": "hello", "cursor": 0}).to_string().into())).await.unwrap();
    // The session vanishes behind the server's back (no sign-out that closes sockets).
    sqlx::query("DELETE FROM sessions").execute(&server.state.db).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let code = loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Err(_) => break None,
            Ok(Some(Ok(Message::Close(frame)))) => break frame.map(|f| u16::from(f.code)),
            Ok(Some(Ok(Message::Ping(p)))) => {
                let _ = ws.send(Message::Pong(p)).await;
            }
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(_)) | None) => break Some(0),
        }
    };
    assert_eq!(code, Some(4401), "the socket closes at the next heartbeat");
}

// ---------------------------------------------------------------------------------------------
// Smaller findings

/// After `DELETE /v1/account` the address and the op payloads are gone from the database
/// file and its WAL (`secure_delete` + checkpoint), not just from the tables.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l1_deleted_accounts_leave_no_readable_bytes_in_the_database_files() {
    let server = TestServer::start().await;
    let email = "deleted-marker-7731@example.org";
    let user = User::signup(&server, email, PW).await;
    let api = server.api();
    let marker = b"OP-PAYLOAD-MARKER-0123456789-ABCDEFGHIJ".to_vec();
    assert_eq!(
        submit(&api, &user.first.token, &[(uuid(), marker.clone())], None).await.status,
        StatusCode::OK
    );
    let ticket = reauth(&server, &user.first.token, PW).await;
    let r = api
        .send(
            reqwest::Method::DELETE,
            "/v1/account",
            Some(json!({"reauth_ticket": ticket})),
            Some(&user.first.token),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    let mut files = Vec::new();
    for suffix in ["", "-wal"] {
        files.extend(
            std::fs::read(format!("{}{suffix}", server.db_path.display())).unwrap_or_default(),
        );
    }
    assert!(!find(&files, email.as_bytes()), "the deleted address is still in the database files");
    assert!(!find(&files, &marker), "a deleted op payload is still in the database files");
}

/// A size-limited upload token's limit also holds for appends through the resource URL.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l2_token_size_limit_holds_for_appends() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start_with(gw).await;
    let user = User::signup(&server, "sizelimit@example.org", PW).await;
    enable_gateway(&server, &sshd, sshd.port, &user, "seal_on_receipt").await;
    let r = server
        .api()
        .post("/v1/gateway/upload-tokens", json!({"max_bytes": 1000}), Some(&user.first.token))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let small = r.body["token"].as_str().unwrap().to_owned();
    let t = Target::new(server.upload_addr.unwrap(), &small);
    let mut c = uc::Conn::open(&t).await;
    c.send_head(&t, "POST", "/v1/uploads", &uc::creation_headers(Some(11), false, 10))
        .await
        .unwrap();
    c.send_raw(&uc::test_data(10, 4)).await.unwrap();
    let (_, fin) = c.read_final(false).await.unwrap();
    let res = uc::resource_path(fin.header("location").unwrap());
    let fin = uc::patch(&t.anonymous(), &res, 10, &uc::test_data(50_000, 5), true, Some(11))
        .await
        .unwrap();
    assert_eq!(fin.status, 413, "50,010 bytes with a 1000-byte token");
}

/// The database directory and file are private to the server's user.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l8_database_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let server = TestServer::start().await;
    let file = std::fs::metadata(&server.db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(file & 0o077, 0, "database file mode {file:o}");
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("fresh/data/tdrive.sqlite3");
    let config =
        tdrive_server::config::DatabaseConfig { path: nested.clone(), ..Default::default() };
    let pool = tdrive_server::db::connect(&config).await.unwrap();
    pool.close().await;
    let parent = std::fs::metadata(nested.parent().unwrap()).unwrap().permissions().mode() & 0o777;
    assert_eq!(parent, 0o700, "data directory mode {parent:o}");
    assert_eq!(std::fs::metadata(&nested).unwrap().permissions().mode() & 0o077, 0);
}
