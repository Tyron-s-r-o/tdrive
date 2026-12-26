// SPDX-License-Identifier: AGPL-3.0-or-later
//! Clients that read slowly or not at all: what they may cost the server, and that merely slow
//! ones are served in full.

mod common;

use std::time::{Duration, Instant};

use common::sshd::{LocalSshd, SshdOptions};
use common::*;
use reqwest::StatusCode;
use serde_json::json;
use tcore_crypto::MasterKey;
use tcore_crypto::rng::OsRandom;
use tcore_space::identity::AccountSigningKey;
use tcore_space::names;
use tcore_space::state::SpaceState;
use tdrive_server::Config;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const DIR: &str = "tdrive/acct/v1/spaces";
const PW: &str = "slow client passphrase";
const MIB: usize = 1 << 20;

fn base(c: &mut Config) {
    relaxed(c);
    c.shares.enabled = true;
    c.shares.public_url = Some("http://localhost:8723".into());
    c.shares.storage_allow_loopback = true;
    c.shares.sftp_connect_timeout_secs = 5;
    c.server.response_memory_bytes = 16 * MIB;
}

/// A user with an album: a 16 MiB object on the box, and a log and an op log of about 10 MiB each.
struct Heavy {
    _sshd: LocalSshd,
    user: User,
    space: [u8; 16],
    object: Vec<u8>,
    object_path: String,
    entries: Vec<Vec<u8>>,
}

impl Heavy {
    fn token(&self) -> &str {
        &self.user.first.token
    }

    fn log_path(&self) -> String {
        format!("/v1/spaces/{}/log?after=0", b64(&self.space))
    }
}

async fn heavy(server: &TestServer) -> Option<Heavy> {
    let options = SshdOptions { sftp_in_root: true, ..SshdOptions::default() };
    let sshd = match LocalSshd::start_with(options) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("SKIPPED: the local sshd cannot start here ({e})");
            return None;
        }
    };
    let api = server.api();
    let user = User::signup(server, &format!("heavy-{}@example.org", &uuid()[..8]), PW).await;
    let token = &user.first.token;

    // The album box key.
    let ticket = reauth(server, token, PW).await;
    let body = json!({"reauth_ticket": ticket, "host": "127.0.0.1", "port": sshd.port,
        "username": sshd.user, "spaces_dir": DIR, "host_key_fingerprint": sshd.host_fingerprint});
    let r = api.post("/v1/spaces/box-key", body, Some(token)).await;
    sshd.authorize(r.body["ssh_public_key"].as_str().unwrap());
    let dir = sshd.root.join(DIR);
    std::fs::create_dir_all(&dir).unwrap();
    let name = format!("probe-{}", tdrive_server::crypto::hex(&random::<16>()));
    std::fs::write(dir.join(&name), b"probe").unwrap();
    let body = json!({"probe_name": name, "probe_sha256": b64(&sha256(b"probe"))});
    let r = api.post("/v1/spaces/box-key/verify", body, Some(token)).await;
    assert_eq!(r.body["ok"], true, "{:?}", r.body);

    // An album with one large object ...
    let account = tdrive_server::crypto::parse_uuid(&user.first.account_id).unwrap();
    let device = tdrive_server::crypto::parse_uuid(&user.first.device_id).unwrap();
    let sk = AccountSigningKey::derive(&MasterKey::from_bytes(random()), account);
    let space: [u8; 16] = random();
    let (_, genesis) = SpaceState::genesis(space, &sk, device, &mut OsRandom).unwrap();
    let r = api.post("/v1/spaces", json!({"entry": b64(&genesis.encode())}), Some(token)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let object: Vec<u8> = (0..16 * MIB).map(|i| u8::try_from(i * 7 % 251).unwrap()).collect();
    let segment = names::segment(&random(), 0);
    let folder = dir.join(tdrive_server::crypto::hex(&space));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join(&segment), &object).unwrap();

    // ... a long log (the server does not look into entries it stored) and many ops.
    let mut entries = Vec::new();
    for seq in 1..=40i64 {
        let entry: Vec<u8> = (0..256 * 1024 - usize::try_from(seq).unwrap())
            .map(|i| u8::try_from((i + 3) % 256).unwrap())
            .collect();
        sqlx::query("INSERT INTO space_log (space_id, seq, author_id, kind, entry, created_at) VALUES (?, ?, ?, 2, ?, 0)")
            .bind(&space[..]).bind(seq).bind(&account[..]).bind(&entry)
            .execute(&server.state.db).await.unwrap();
        entries.push(entry);
    }
    for _ in 0..10 {
        let ops: Vec<_> = (0..20)
            .map(|_| json!({"client_op_id": uuid(), "payload": b64(&vec![5; 50 * 1024])}))
            .collect();
        let r = api.post("/v1/ops", json!({"ops": ops}), Some(token)).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    }
    let object_path = format!("/v1/spaces/{}/o/{segment}", b64(&space));
    Some(Heavy { _sshd: sshd, user, space, object, object_path, entries })
}

/// Sends a request and reads nothing.
async fn request(server: &TestServer, path: &str, token: &str, forwarded: &str) -> TcpStream {
    let mut s = TcpStream::connect(server.addr).await.unwrap();
    let head = format!(
        "GET {path} HTTP/1.1\r\nHost: x\r\nTDrive-Client: macos/1.0.0\r\nAuthorization: Bearer {token}\r\n\
         X-Forwarded-For: {forwarded}\r\n\r\n"
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s
}

/// Reads up to `chunk` bytes, then waits for `pause`, until the server closes or `want` bytes of
/// the body arrived. Returns the status line and the body.
async fn read_slowly(
    s: &mut TcpStream,
    want: usize,
    chunk: usize,
    pause: Duration,
) -> (String, Vec<u8>) {
    let mut all = Vec::new();
    let mut buf = vec![0; chunk];
    let mut body_at = None;
    loop {
        match s.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => all.extend_from_slice(&buf[..n]),
        }
        if body_at.is_none() {
            body_at = all.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4);
        }
        if body_at.is_some_and(|at| all.len() - at >= want) {
            break;
        }
        tokio::time::sleep(pause).await;
    }
    let at = body_at.unwrap_or(all.len());
    let status = String::from_utf8_lossy(&all).lines().next().unwrap_or_default().to_owned();
    (status, all.split_off(at))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clients_that_never_read_hold_little_memory_and_are_cut_off() {
    let server = TestServer::start_with(|c| {
        base(c);
        c.server.send_grace_secs = 3;
        // Requests refused while the budget is used up get a short answer; such a connection is
        // closed as an idle one, well within the wait below.
        c.server.header_read_timeout_secs = 5;
    })
    .await;
    let Some(h) = heavy(&server).await else { return };
    let honest = User::signup(&server, "honest@example.org", PW).await;
    submit_one(&server, &honest).await;

    let mut silent = Vec::new();
    for i in 0..60 {
        let path = match i % 3 {
            0 => h.object_path.clone(),
            1 => h.log_path(),
            _ => "/v1/ops?after=0".to_owned(),
        };
        silent.push(request(&server, &path, h.token(), "203.0.113.1").await);
    }
    let start = Instant::now();
    let mut most = 0;
    while start.elapsed() < Duration::from_secs(4) {
        most = most.max(server.state.responses.in_use());
        // Everybody else is served meanwhile.
        let r = server.api().get("/v1/ops?after=0", Some(&honest.first.token)).await;
        assert_eq!((r.status, r.body["head"].as_i64()), (StatusCode::OK, Some(1)));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(most > 0, "the budget is used");
    assert!(most <= 4 * MIB, "one account holds a quarter of the budget at most: {most}");

    // The server hangs up without being read from; nothing stays reserved. For a while, not just
    // at one moment: between two responses the next request may still be on its way to its share,
    // and would then be sent in full to the reader below.
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut free_since = Instant::now();
    while free_since.elapsed() < Duration::from_secs(3) {
        let in_use = server.state.responses.in_use();
        if in_use > 0 {
            free_since = Instant::now();
        }
        assert!(Instant::now() < deadline, "still {in_use} reserved");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for s in &mut silent {
        let end = tokio::time::timeout(
            Duration::from_secs(20),
            read_slowly(s, usize::MAX, MIB, Duration::ZERO),
        )
        .await;
        let (_, body) = end.expect("the server closed the connection");
        assert!(body.len() < 9 * MIB, "cut off, not finished: {}", body.len());
    }
}

async fn submit_one(server: &TestServer, user: &User) {
    let ops = json!({"ops": [{"client_op_id": uuid(), "payload": b64(b"payload")}]});
    let r = server.api().post("/v1/ops", ops, Some(&user.first.token)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_clients_get_everything() {
    let server = TestServer::start_with(|c| {
        base(c);
        c.server.send_grace_secs = 1;
    })
    .await;
    let Some(h) = heavy(&server).await else { return };

    // Pauses add up to far more than the grace; the rate stays above the minimum.
    let start = Instant::now();
    let mut s = request(&server, &h.object_path, h.token(), "203.0.113.1").await;
    let (status, body) =
        read_slowly(&mut s, h.object.len(), 256 * 1024, Duration::from_millis(60)).await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert!(body == h.object, "every byte in order: {}", body.len());
    assert!(start.elapsed() > Duration::from_secs(3), "{:?}", start.elapsed());

    // The log page as before: valid JSON with every entry, its length announced.
    let http = reqwest::Client::new();
    let r = http
        .get(format!("{}{}", server.base, h.log_path()))
        .header("tdrive-client", "macos/1.0.0")
        .bearer_auth(h.token())
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()["content-type"], "application/json");
    let announced = r.content_length().unwrap();
    let text = r.bytes().await.unwrap();
    assert_eq!(announced, text.len() as u64);
    let page: serde_json::Value = serde_json::from_slice(&text).unwrap();
    let got: Vec<_> =
        page["entries"].as_array().unwrap().iter().map(|e| unb64(e.as_str().unwrap())).collect();
    assert!(got == h.entries, "{} entries", got.len());
    assert_eq!(page["head_seq"], 0, "the head and signed head follow the entries");
    assert!(page["head_hash"].is_string() && page["signed_head"].is_null());
    let empty = format!("/v1/spaces/{}/log?after=1000", b64(&h.space));
    let r = server.api().get(&empty, Some(h.token())).await;
    assert_eq!(r.body["entries"], json!([]));

    // A range beyond the first MiB, and one that ends inside it.
    for (a, b) in [(5usize, 9usize), (3 * MIB - 7, 9 * MIB + 11)] {
        let r = http
            .get(format!("{}{}", server.base, h.object_path))
            .header("tdrive-client", "macos/1.0.0")
            .header("range", format!("bytes={a}-{b}"))
            .bearer_auth(h.token())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        assert!(r.bytes().await.unwrap() == h.object[a..=b], "{a}-{b}");
    }
    assert_eq!(server.state.responses.in_use(), 0);
}

/// Revocation is immediate also for a response in progress.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_member_does_not_get_the_rest() {
    let server = TestServer::start_with(base).await;
    let Some(h) = heavy(&server).await else { return };
    let mut s = request(&server, &h.object_path, h.token(), "203.0.113.1").await;
    let (_, first) = read_slowly(&mut s, 1024, 4096, Duration::ZERO).await;
    assert!(!first.is_empty());
    tokio::time::sleep(Duration::from_millis(1100)).await;
    sqlx::query("UPDATE space_members SET removed_at = 1 WHERE space_id = ?")
        .bind(&h.space[..])
        .execute(&server.state.db)
        .await
        .unwrap();
    let (_, rest) = read_slowly(&mut s, usize::MAX, MIB, Duration::ZERO).await;
    assert!(rest.len() < h.object.len() - MIB, "stopped: {}", rest.len());
}

/// Behind a proxy on this machine all connections come from 127.0.0.1: the limit follows the
/// client address the trusted proxy names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_in_progress_are_limited_per_client_behind_a_proxy() {
    let server = TestServer::start_with(|c| {
        base(c);
        c.server.trusted_proxies = vec!["127.0.0.1".into()];
        c.server.connections_per_ip = 3;
    })
    .await;
    let Some(h) = heavy(&server).await else { return };
    let mut held = Vec::new();
    for _ in 0..3 {
        let mut s = request(&server, &h.object_path, h.token(), "203.0.113.1").await;
        read_slowly(&mut s, 1, 64, Duration::ZERO).await;
        held.push(s);
    }
    let ask = |from: &'static str| {
        let (server, token) = (&server, h.token());
        async move {
            let mut s = request(server, "/v1/ops/head", token, from).await;
            read_slowly(&mut s, 1, 4096, Duration::ZERO).await.0
        }
    };
    assert_eq!(ask("203.0.113.1").await, "HTTP/1.1 429 Too Many Requests");
    assert_eq!(ask("203.0.113.2").await, "HTTP/1.1 200 OK", "other clients of the proxy");
    drop(held);
    let deadline = Instant::now() + Duration::from_secs(10);
    while ask("203.0.113.1").await != "HTTP/1.1 200 OK" {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
