// SPDX-License-Identifier: AGPL-3.0-or-later
//! Share links on the server: the reader key, the owner API, the
//! public share listener, limits, takedown, reports, the static viewer — against a throwaway local
//! `sshd` whose SFTP sessions start in a temporary root (like a Storage Box home). Tests skip
//! with a message when the local sshd cannot start.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::items_after_statements,
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::unnecessary_literal_unwrap,
    clippy::manual_assert_eq // `assert!(a == b)` on byte bodies: no megabyte dumps on failure
)] // test scenarios

mod common;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use common::sshd::{LocalSshd, SshdOptions};
use common::*;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tdrive_server::Config;
use tdrive_server::mail::MailKind;
use tdrive_server::shares::cli::{self, Command};

/// `shares_dir` as the app sends it (relative to the login directory).
const DIR: &str = "tdrive/acct/v1/shares";
const MANIFEST: &str = "m-00000000000000000001-0123456789abcdef0123456789abcdef";

fn base(c: &mut Config) {
    relaxed(c);
    c.shares.enabled = true;
    c.shares.public_url = Some("http://localhost:8723".into());
    c.shares.storage_allow_loopback = true;
    c.shares.sftp_connect_timeout_secs = 5;
    c.shares.report_email = Some("abuse@example.org".into());
}

struct Env {
    server: TestServer,
    sshd: LocalSshd,
    user: User,
    http: reqwest::Client,
}

fn start_sshd(options: SshdOptions) -> Option<LocalSshd> {
    match LocalSshd::start_with(SshdOptions { sftp_in_root: true, ..options }) {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!(
                "SKIPPED: the local sshd cannot start here ({e}); share tests need /usr/sbin/sshd"
            );
            None
        }
    }
}

async fn env_full(configure: impl FnOnce(&mut Config), options: SshdOptions) -> Option<Env> {
    let sshd = start_sshd(options)?;
    let server = TestServer::start_with(|c| {
        base(c);
        configure(c);
    })
    .await;
    let user = User::signup(
        &server,
        &format!("share-{}@example.org", &uuid()[..8]),
        "share test passphrase",
    )
    .await;
    enable_reader(&server, &sshd, &user).await;
    Some(Env { server, sshd, user, http: reqwest::Client::new() })
}

async fn env_with(configure: impl FnOnce(&mut Config)) -> Option<Env> {
    env_full(configure, SshdOptions::default()).await
}

async fn env() -> Option<Env> {
    env_with(|_| {}).await
}

fn box_dir(sshd: &LocalSshd) -> PathBuf {
    sshd.root.join(DIR)
}

/// Reader enable (re-auth), key installed, probe written, verify.
async fn enable_reader(server: &TestServer, sshd: &LocalSshd, user: &User) {
    let api = server.api();
    let token = &user.first.token;
    let ticket = reauth(server, token, &user.password).await;
    let r = api
        .post(
            "/v1/shares/reader",
            json!({"reauth_ticket": ticket, "host": "127.0.0.1", "port": sshd.port, "username": sshd.user,
                   "shares_dir": DIR, "host_key_fingerprint": sshd.host_fingerprint}),
            Some(token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let line = r.body["ssh_public_key"].as_str().unwrap();
    assert!(
        line.starts_with("ssh-ed25519 ")
            && line.contains(" tdrive-share-reader localhost:8723 day-"),
        "{line}"
    );
    sshd.authorize(line);
    let r = verify_probe(server, sshd, user, None).await;
    assert_eq!(r.body["ok"], true, "{:?}", r.body);
}

async fn verify_probe(
    server: &TestServer,
    sshd: &LocalSshd,
    user: &User,
    wrong: Option<&str>,
) -> Resp {
    let probe: [u8; 32] = random();
    let name = format!("probe-{}", tdrive_server::crypto::hex(&random::<16>()));
    std::fs::create_dir_all(box_dir(sshd)).unwrap();
    std::fs::write(box_dir(sshd).join(&name), probe).unwrap();
    let hash = match wrong {
        Some(w) => w.to_owned(),
        None => b64(&sha256(&probe)),
    };
    let r = server
        .api()
        .post(
            "/v1/shares/reader/verify",
            json!({"probe_name": name, "probe_sha256": hash}),
            Some(&user.first.token),
        )
        .await;
    let _ = std::fs::remove_file(box_dir(sshd).join(&name));
    r
}

/// A share as a sender device would make it (random bytes stand in for ciphertext: the server
/// never decrypts).
#[derive(Clone)]
struct Share {
    id: [u8; 16],
    id_text: String,
    public_key: [u8; 32],
    token: [u8; 32],
    manifest: String,
}

impl Share {
    fn new() -> Self {
        let public_key: [u8; 32] = random();
        let id = tcore_share::ShareId::for_public_key(&public_key).0;
        Self { id, id_text: b64(&id), public_key, token: random(), manifest: MANIFEST.to_owned() }
    }

    fn token_text(&self) -> String {
        b64(&self.token)
    }

    fn access_hash(&self) -> String {
        b64(&sha256(&self.token))
    }

    fn folder(&self, sshd: &LocalSshd) -> PathBuf {
        box_dir(sshd).join(tdrive_server::crypto::hex(&self.id))
    }

    /// Writes the manifest (`len` bytes) and the given objects into the share folder.
    fn write(&self, sshd: &LocalSshd, manifest_len: usize, objects: &[(&str, &[u8])]) {
        let dir = self.folder(sshd);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(&self.manifest), pattern(manifest_len, 7)).unwrap();
        for (name, bytes) in objects {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
    }

    fn body(&self, expires_at: i64) -> Value {
        json!({"share_id": self.id_text, "public_key": b64(&self.public_key), "kind": "photos",
               "access_hash": self.access_hash(), "expires_at": expires_at,
               "manifest_name": self.manifest, "record": b64(&[0x5e; 300])})
    }
}

/// Deterministic test bytes.
fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed).wrapping_add((i >> 10) as u8))
        .collect()
}

fn now(server: &TestServer) -> i64 {
    server.state.now()
}

async fn register(env: &Env, share: &Share) -> Resp {
    register_as(env, &env.user, share, now(&env.server) + 86_400).await
}

async fn register_as(env: &Env, user: &User, share: &Share, expires_at: i64) -> Resp {
    env.server.api().post("/v1/shares", share.body(expires_at), Some(&user.first.token)).await
}

/// A ready share with one object `c-…​.s0` of `len` bytes; returns the share and the object.
async fn ready_share(env: &Env, len: usize) -> (Share, String, Vec<u8>) {
    let share = Share::new();
    let name = format!("c-{}.s0", tdrive_server::crypto::hex(&random::<16>()));
    let bytes = pattern(len, 3);
    share.write(&env.sshd, 8192, &[(&name, &bytes)]);
    let r = register(env, &share).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    (share, name, bytes)
}

struct Pub {
    status: StatusCode,
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
}

impl Pub {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

async fn public(
    env: &Env,
    method: reqwest::Method,
    path: &str,
    token: Option<&str>,
    range: Option<&str>,
) -> Pub {
    let url = format!("http://{}{path}", env.server.share_addr.unwrap());
    let mut req = env.http.request(method, url);
    if let Some(t) = token {
        req = req.header("authorization", format!("TDShare {t}"));
    }
    if let Some(r) = range {
        req = req.header("range", r);
    }
    let resp = req.send().await.expect("share listener answers");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.bytes().await.map(|b| b.to_vec()).unwrap_or_default();
    Pub { status, headers, body }
}

async fn get(env: &Env, path: &str, token: Option<&str>) -> Pub {
    public(env, reqwest::Method::GET, path, token, None).await
}

fn assert_api_headers(p: &Pub) {
    let h = &p.headers;
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["cross-origin-resource-policy"], "same-origin");
    assert_eq!(h["referrer-policy"], "no-referrer");
    assert!(h.keys().all(|k| !k.as_str().starts_with("access-control-")), "no CORS headers: {h:?}");
    assert!(!h.contains_key("set-cookie") && !h.contains_key("etag"));
}

fn cli_run(env: &Env, command: Command) -> impl Future<Output = anyhow::Result<String>> + '_ {
    cli::run(&env.server.state.db, command)
}

// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn shares_are_off_by_default_and_every_share_route_answers_404() {
    let server = TestServer::start().await;
    let api = server.api();
    let user = User::signup(&server, "off@example.org", "share test passphrase").await;
    let t = Some(user.first.token.as_str());
    let meta = api.get("/v1/meta", None).await;
    assert_eq!(meta.body["shares"]["enabled"], false);
    assert_eq!(meta.body["shares"]["public_url"], Value::Null);
    assert!(server.share_addr.is_none(), "no share listener");
    for (method, path) in [
        (reqwest::Method::GET, "/v1/shares/reader"),
        (reqwest::Method::POST, "/v1/shares/reader"),
        (reqwest::Method::DELETE, "/v1/shares/reader"),
        (reqwest::Method::POST, "/v1/shares/reader/verify"),
        (reqwest::Method::GET, "/v1/shares"),
        (reqwest::Method::POST, "/v1/shares"),
        (reqwest::Method::PATCH, "/v1/shares/PlwpqHamaT3csS6VKi80Vw"),
        (reqwest::Method::DELETE, "/v1/shares/PlwpqHamaT3csS6VKi80Vw"),
    ] {
        let body = (method != reqwest::Method::GET && method != reqwest::Method::DELETE)
            .then(|| json!({}));
        let r = api.send(method.clone(), path, body, t).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{method} {path}");
    }
    let r = api.get("/v1/shares", t).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // The public API is never on the main listener, enabled or not.
    assert_eq!(api.get("/v1/s/PlwpqHamaT3csS6VKi80Vw", None).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn meta_advertises_shares_and_the_main_api_never_serves_the_public_routes() {
    let Some(env) = env().await else { return };
    let api = env.server.api();
    let meta = api.get("/v1/meta", None).await;
    assert_eq!(
        meta.body["shares"],
        json!({"enabled": true, "public_url": "http://localhost:8723", "max_lifetime_days": 365, "report_email": "abuse@example.org"})
    );
    let (share, name, _) = ready_share(&env, 1000).await;
    for path in [
        format!("/v1/s/{}", share.id_text),
        format!("/v1/s/{}/o/{name}", share.id_text),
        format!("/p/{}", share.id_text),
    ] {
        let r = env
            .http
            .get(format!("{}{path}", env.server.base))
            .header("authorization", format!("TDShare {}", share.token_text()))
            .header("tdrive-client", "macos/1.0.0")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path} on the main API");
    }
}

#[tokio::test]
async fn reader_key_needs_reauth_and_verify_reads_the_probe_read_only() {
    let Some(sshd) = start_sshd(SshdOptions::default()) else { return };
    let server = TestServer::start_with(base).await;
    let user = User::signup(&server, "reader@example.org", "share test passphrase").await;
    let api = server.api();
    let t = Some(user.first.token.as_str());
    let enable = |ticket: &str, dir: &str| {
        json!({"reauth_ticket": ticket, "host": "127.0.0.1", "port": sshd.port, "username": sshd.user,
               "shares_dir": dir, "host_key_fingerprint": sshd.host_fingerprint})
    };
    assert_eq!(api.get("/v1/shares/reader", t).await.status, StatusCode::NOT_FOUND);
    // No re-auth, a forged one, one of another session: refused.
    let r = api
        .post(
            "/v1/shares/reader",
            enable("tdt1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", DIR),
            t,
        )
        .await;
    assert_eq!(r.code(), "invalid_ticket");
    let other = user.login(&server, "ios").await;
    let foreign = reauth(&server, &other.token, &user.password).await;
    let r = api.post("/v1/shares/reader", enable(&foreign, DIR), t).await;
    assert_eq!(r.code(), "invalid_ticket", "a ticket of another session");
    // Bad shares_dir values never reach the box.
    for dir in ["/abs/shares", "../up", "a/../b", "~/shares", "a//b", "shares/"] {
        let ticket = reauth(&server, t.unwrap(), &user.password).await;
        let r = api.post("/v1/shares/reader", enable(&ticket, dir), t).await;
        assert_eq!(r.code(), "invalid_request", "{dir}");
    }
    let ticket = reauth(&server, t.unwrap(), &user.password).await;
    let r = api.post("/v1/shares/reader", enable(&ticket, DIR), t).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let line = r.body["ssh_public_key"].as_str().unwrap().to_owned();
    assert!(r.body["ssh_key_fingerprint"].as_str().unwrap().starts_with("SHA256:"));
    let g = api.get("/v1/shares/reader", t).await;
    assert_eq!(g.body["verified_at"], Value::Null);
    assert_eq!(g.body["shares_dir"], DIR);
    assert_eq!(g.body["ssh_public_key"], line.as_str());
    // Key not installed yet: auth_failed (the host key was proven).
    let r = verify_probe(&server, &sshd, &user, None).await;
    assert_eq!(
        (r.body["ok"].clone(), r.body["detail"].clone()),
        (json!(false), json!("auth_failed"))
    );
    sshd.authorize(&line);
    let r = verify_probe(&server, &sshd, &user, Some(&b64(&[0u8; 32]))).await;
    assert_eq!(r.body["detail"], "integrity_mismatch");
    let r = api
        .post("/v1/shares/reader/verify", json!({"probe_name": "probe-00000000000000000000000000000000", "probe_sha256": b64(&[0u8; 32])}), t)
        .await;
    assert_eq!(r.body["detail"], "not_found");
    for bad in ["../probe-00000000000000000000000000000000", "t-0", "probe-0000"] {
        let r = api
            .post(
                "/v1/shares/reader/verify",
                json!({"probe_name": bad, "probe_sha256": b64(&[0u8; 32])}),
                t,
            )
            .await;
        assert_eq!(r.code(), "invalid_request", "{bad}");
    }
    // A symlink as probe is refused (lstat, never followed).
    let target_file = box_dir(&sshd).join("real-file");
    std::fs::write(&target_file, b"x").unwrap();
    std::os::unix::fs::symlink(
        &target_file,
        box_dir(&sshd).join("probe-11111111111111111111111111111111"),
    )
    .unwrap();
    let r = api
        .post("/v1/shares/reader/verify", json!({"probe_name": "probe-11111111111111111111111111111111", "probe_sha256": b64(&sha256(b"x"))}), t)
        .await;
    assert_eq!(r.body["detail"], "not_found", "symlinked probe");
    let r = verify_probe(&server, &sshd, &user, None).await;
    assert_eq!((r.body["ok"].clone(), r.body["detail"].clone()), (json!(true), json!("ok")));
    assert!(api.get("/v1/shares/reader", t).await.body["verified_at"].is_i64());
    // A new key resets verification.
    let ticket = reauth(&server, t.unwrap(), &user.password).await;
    let r = api.post("/v1/shares/reader", enable(&ticket, DIR), t).await;
    assert_ne!(r.body["ssh_public_key"].as_str().unwrap(), line);
    assert_eq!(api.get("/v1/shares/reader", t).await.body["verified_at"], Value::Null);
    // The stored seed is encrypted (no OpenSSH private key text in the database).
    let ct: Vec<u8> = sqlx::query_scalar("SELECT ssh_private_key_ct FROM share_readers")
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(ct.len(), 24 + 32 + 16);
    // Rate limit: 10 enables per hour per account (4 used above, counting the refused ones that
    // reached the limiter).
    let mut limited = false;
    for _ in 0..12 {
        let ticket = reauth(&server, t.unwrap(), &user.password).await;
        if api.post("/v1/shares/reader", enable(&ticket, DIR), t).await.status
            == StatusCode::TOO_MANY_REQUESTS
        {
            limited = true;
            break;
        }
    }
    assert!(limited, "reader enable is rate-limited");
}

#[tokio::test]
async fn the_destination_rules_apply_to_the_reader() {
    let Some(sshd) = start_sshd(SshdOptions::default()) else { return };
    let server = TestServer::start_with(|c| {
        base(c);
        c.shares.storage_allow_loopback = false;
    })
    .await;
    let user = User::signup(&server, "dest@example.org", "share test passphrase").await;
    let ticket = reauth(&server, &user.first.token, &user.password).await;
    let r = server
        .api()
        .post(
            "/v1/shares/reader",
            json!({"reauth_ticket": ticket, "host": "127.0.0.1", "port": sshd.port, "username": sshd.user,
                   "shares_dir": DIR, "host_key_fingerprint": sshd.host_fingerprint}),
            Some(&user.first.token),
        )
        .await;
    assert_eq!(r.code(), "storage_host_not_allowed");
}

#[tokio::test]
async fn registration_checks_the_id_the_reader_the_manifest_and_is_idempotent() {
    let Some(env) = env().await else { return };
    let api = env.server.api();
    let t = Some(env.user.first.token.as_str());
    let in_a_day = now(&env.server) + 86_400;
    let share = Share::new();
    // Not written yet.
    let r = register(&env, &share).await;
    assert_eq!(r.code(), "manifest_not_found");
    // share_id must be the hash of the public key.
    let mut forged = share.body(in_a_day);
    forged["public_key"] = json!(b64(&random::<32>()));
    assert_eq!(api.post("/v1/shares", forged, t).await.code(), "invalid_request");
    // Field rules.
    for (field, value) in [
        ("share_id", json!("PlwpqHamaT3csS6VKi80Vx")),
        ("share_id", json!(tdrive_server::crypto::hex(&share.id))),
        ("access_hash", json!(b64(&[1u8; 31]))),
        ("kind", json!("videos")),
        ("manifest_name", json!("m-00000000000000000002-0123456789abcdef0123456789abcdef")),
        ("manifest_name", json!("t-0")),
        ("manifest_name", json!("m-1-0123456789abcdef0123456789abcdef")),
        ("expires_at", json!(now(&env.server) - 1)),
        ("expires_at", json!(now(&env.server) + 366 * 86_400)),
        ("record", json!("")),
    ] {
        let mut b = share.body(in_a_day);
        b[field] = value.clone();
        assert_eq!(
            api.post("/v1/shares", b, t).await.status,
            StatusCode::BAD_REQUEST,
            "{field} = {value}"
        );
    }
    let mut b = share.body(in_a_day);
    b["record"] = json!(b64(&vec![1u8; 32_769]));
    assert_eq!(api.post("/v1/shares", b, t).await.status, StatusCode::PAYLOAD_TOO_LARGE);
    // Manifest object: regular file of 4 164 … 4 194 420 bytes.
    share.write(&env.sshd, 4163, &[]);
    assert_eq!(register(&env, &share).await.code(), "manifest_not_found", "too small");
    share.write(&env.sshd, 4_194_421, &[]);
    assert_eq!(register(&env, &share).await.status, StatusCode::PAYLOAD_TOO_LARGE, "too large");
    let manifest_path = share.folder(&env.sshd).join(&share.manifest);
    std::fs::remove_file(&manifest_path).unwrap();
    std::fs::create_dir(&manifest_path).unwrap();
    assert_eq!(register(&env, &share).await.code(), "manifest_not_found", "a directory");
    std::fs::remove_dir(&manifest_path).unwrap();
    let real = share.folder(&env.sshd).join("elsewhere");
    std::fs::write(&real, pattern(8192, 1)).unwrap();
    std::os::unix::fs::symlink(&real, &manifest_path).unwrap();
    assert_eq!(register(&env, &share).await.code(), "manifest_not_found", "a symlink");
    std::fs::remove_file(&manifest_path).unwrap();
    share.write(&env.sshd, 4_194_420, &[]);
    let r = register(&env, &share).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(r.body["share_id"], share.id_text.as_str());
    let created = r.body["created_at"].clone();
    // A lost 201: the same request again is 200 with the same share.
    let again = register(&env, &share).await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(
        (again.body["share_id"].clone(), again.body["created_at"].clone()),
        (json!(share.id_text), created)
    );
    // Not identical: 409 (only reachable with the share's public key).
    let mut other_token = share.clone();
    other_token.token = random();
    assert_eq!(register(&env, &other_token).await.code(), "share_exists");
    let second = User::signup(&env.server, "second@example.org", "share test passphrase").await;
    assert_eq!(
        register_as(&env, &second, &share, in_a_day).await.code(),
        "share_exists",
        "another account"
    );
    // Without a verified reader: 409.
    let fresh = Share::new();
    fresh.write(&env.sshd, 8192, &[]);
    assert_eq!(
        register_as(&env, &second, &fresh, in_a_day).await.code(),
        "share_reader_not_verified"
    );
}

#[tokio::test]
async fn public_api_serves_ranges_and_answers_every_token_failure_with_the_same_404() {
    let Some(env) = env().await else { return };
    let (share, name, bytes) = ready_share(&env, 3 * 1024 * 1024 + 123).await;
    let token = share.token_text();
    let t = Some(token.as_str());
    let status = get(&env, &format!("/v1/s/{}", share.id_text), t).await;
    assert_eq!(status.status, StatusCode::OK);
    assert_api_headers(&status);
    let exp = status.json()["expires_at"].clone();
    assert_eq!(
        status.json(),
        json!({"status": "active", "kind": "photos", "expires_at": exp, "manifest": MANIFEST})
    );
    // Whole object, then ranges.
    let path = format!("/v1/s/{}/o/{name}", share.id_text);
    let whole = get(&env, &path, t).await;
    assert_eq!(whole.status, StatusCode::OK);
    assert_eq!(whole.headers["content-type"], "application/octet-stream");
    assert_eq!(whole.headers["content-length"], bytes.len().to_string().as_str());
    assert!(whole.body == bytes, "bytes equal");
    assert_api_headers(&whole);
    let len = bytes.len();
    for (range, a, b) in [
        ("bytes=0-0", 0, 0),
        ("bytes=10-99", 10, 99),
        ("bytes=1048575-1048628", 1_048_575, 1_048_628),
        (&format!("bytes={}-", len - 52)[..], len - 52, len - 1),
        ("bytes=-52", len - 52, len - 1),
        (&format!("bytes=5-{}", len + 100)[..], 5, len - 1),
    ] {
        let p = public(&env, reqwest::Method::GET, &path, t, Some(range)).await;
        assert_eq!(p.status, StatusCode::PARTIAL_CONTENT, "{range}");
        assert_eq!(p.headers["content-range"], format!("bytes {a}-{b}/{len}").as_str(), "{range}");
        assert!(p.body == bytes[a..=b], "{range}: bytes equal");
    }
    for range in [
        format!("bytes={len}-"),
        "bytes=0-1,4-5".to_owned(),
        "bytes=9-3".to_owned(),
        "bytes=-0".to_owned(),
    ] {
        let p = public(&env, reqwest::Method::GET, &path, t, Some(&range)).await;
        assert_eq!(p.status, StatusCode::RANGE_NOT_SATISFIABLE, "{range}");
        assert_eq!(p.headers["content-range"], format!("bytes */{len}").as_str());
    }
    // Only GET (and POST report): HEAD and OPTIONS 405, no CORS preflight answer.
    for method in [reqwest::Method::HEAD, reqwest::Method::OPTIONS] {
        assert_eq!(
            public(&env, method.clone(), &path, t, None).await.status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method}"
        );
    }
    // Unknown id, missing, malformed, wrong token, token of another share: one identical 404.
    let (other, _, _) = ready_share(&env, 10).await;
    let unknown = Share::new();
    let reference = get(&env, &format!("/v1/s/{}", unknown.id_text), t).await;
    assert_eq!(reference.status, StatusCode::NOT_FOUND);
    let headers_of = |p: &Pub| {
        let mut h: Vec<(String, String)> = p
            .headers
            .iter()
            .filter(|(k, _)| *k != "date")
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned()))
            .collect();
        h.sort();
        h
    };
    let wrong = b64(&random::<32>());
    let other_token = other.token_text();
    let cases: Vec<(String, Option<&str>)> = vec![
        (format!("/v1/s/{}", share.id_text), None),
        (format!("/v1/s/{}", share.id_text), Some("short")),
        (format!("/v1/s/{}", share.id_text), Some(&wrong)),
        (format!("/v1/s/{}", share.id_text), Some(other_token.as_str())),
        (format!("/v1/s/{}", &share.id_text[..21]), t),
        (format!("/v1/s/{}/o/{name}", share.id_text), Some(&wrong)),
        (format!("/v1/s/{}/o/{name}", unknown.id_text), t),
        (format!("/v1/s/{}/o/../../etc/passwd", share.id_text), t),
        (format!("/v1/s/{}/o/{name}.part", share.id_text), t),
        (format!("/v1/s/{}/o/probe-00000000000000000000000000000000", share.id_text), t),
        ("/v1/s/".to_owned(), t),
        ("/v1/nothing".to_owned(), t),
    ];
    for (path, token) in &cases {
        let p = get(&env, path, *token).await;
        assert_eq!(p.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(p.body, reference.body, "{path}: same body");
        assert_eq!(headers_of(&p), headers_of(&reference), "{path}: same headers");
    }
    // Also with the bare "Bearer" scheme.
    let bearer = env
        .http
        .get(format!("http://{}/v1/s/{}", env.server.share_addr.unwrap(), share.id_text))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(bearer.status(), StatusCode::NOT_FOUND);
    // With a valid token: names the share does not hold are object_not_found.
    let other_manifest = "m-00000000000000000001-ffffffffffffffffffffffffffffffff";
    std::fs::write(share.folder(&env.sshd).join(other_manifest), pattern(9000, 1)).unwrap();
    let p = get(&env, &format!("/v1/s/{}/o/{other_manifest}", share.id_text), t).await;
    assert_eq!(
        (p.status, p.json()["code"].clone()),
        (StatusCode::NOT_FOUND, json!("object_not_found")),
        "only the registered m- name"
    );
    let p = get(&env, &format!("/v1/s/{}/o/{MANIFEST}", share.id_text), t).await;
    assert_eq!(p.status, StatusCode::OK);
    assert_eq!(p.body.len(), 8192);
    let missing = format!("c-{}.s0", "ab".repeat(16));
    assert_eq!(
        get(&env, &format!("/v1/s/{}/o/{missing}", share.id_text), t).await.json()["code"],
        "object_not_found"
    );
    // Symlinks and directories are never served.
    let secret = env.sshd.root.join("not-shared.bin");
    std::fs::write(&secret, b"PRIVATE").unwrap();
    let link = format!("c-{}.s0", "cd".repeat(16));
    std::os::unix::fs::symlink(&secret, share.folder(&env.sshd).join(&link)).unwrap();
    let p = get(&env, &format!("/v1/s/{}/o/{link}", share.id_text), t).await;
    assert_eq!(p.json()["code"], "object_not_found", "symlink refused");
    assert!(!String::from_utf8_lossy(&p.body).contains("PRIVATE"));
    let dir = format!("c-{}.s1", "cd".repeat(16));
    std::fs::create_dir(share.folder(&env.sshd).join(&dir)).unwrap();
    assert_eq!(
        get(&env, &format!("/v1/s/{}/o/{dir}", share.id_text), t).await.json()["code"],
        "object_not_found"
    );
    // Thumbnail packs.
    std::fs::write(share.folder(&env.sshd).join("t-0"), pattern(500, 9)).unwrap();
    assert_eq!(get(&env, &format!("/v1/s/{}/o/t-0", share.id_text), t).await.body, pattern(500, 9));
}

#[tokio::test]
async fn unknown_ids_and_wrong_tokens_take_the_same_time() {
    let Some(env) = env_with(|c| {
        c.shares.requests_per_ip_per_min = 1_000_000.0;
        c.shares.requests_per_share_per_min = 1_000_000.0;
    })
    .await
    else {
        return;
    };
    let (share, _, _) = ready_share(&env, 10).await;
    let wrong = b64(&random::<32>());
    let unknown = Share::new();
    let known = format!("/v1/s/{}", share.id_text);
    let unk = format!("/v1/s/{}", unknown.id_text);
    let mut a = Vec::new();
    let mut b = Vec::new();
    let mut c = Vec::new();
    for i in 0..600 {
        let (path, token, out) = match i % 3 {
            0 => (&known, Some(wrong.as_str()), &mut a),
            1 => (&unk, Some(wrong.as_str()), &mut b),
            _ => (&known, None, &mut c),
        };
        let started = Instant::now();
        let p = get(&env, path, token).await;
        out.push(started.elapsed());
        assert_eq!(p.status, StatusCode::NOT_FOUND);
    }
    let median = |v: &mut Vec<Duration>| {
        v.sort();
        v[v.len() / 2]
    };
    let (ma, mb, mc) = (median(&mut a), median(&mut b), median(&mut c));
    eprintln!("median: wrong token {ma:?}, unknown id {mb:?}, no token {mc:?}");
    let close = |x: Duration, y: Duration| {
        let d = x.abs_diff(y);
        d < Duration::from_micros(1500) || d.as_secs_f64() < 0.35 * x.max(y).as_secs_f64()
    };
    assert!(close(ma, mb) && close(ma, mc), "timing classes differ: {ma:?} {mb:?} {mc:?}");
}

#[tokio::test]
async fn revoke_expiry_takedown_and_account_block_end_serving_and_cannot_race_back() {
    let Some(env) = env().await else { return };
    let api = env.server.api();
    let t = Some(env.user.first.token.as_str());
    let (share, name, _) = ready_share(&env, 100).await;
    let token = share.token_text();
    let status = |s: &Share| format!("/v1/s/{}", s.id_text);
    // Takedown (CLI) → 451 removed; nothing may change; enable undoes it.
    cli_run(&env, Command::Disable { id: share.id_text.clone(), reason: "copyright".into() })
        .await
        .unwrap();
    let p = get(&env, &status(&share), Some(&token)).await;
    assert_eq!(
        (p.status, p.json()),
        (
            StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
            json!({"status": "removed", "reason": "copyright"})
        )
    );
    assert_api_headers(&p);
    let p = get(&env, &format!("/v1/s/{}/o/{name}", share.id_text), Some(&token)).await;
    assert_eq!(p.status, StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
    let r = api
        .send(
            reqwest::Method::PATCH,
            &format!("/v1/shares/{}", share.id_text),
            Some(json!({"expected_version": 1, "expires_at": now(&env.server) + 3600})),
            t,
        )
        .await;
    assert_eq!(
        (r.status, r.body["reason"].clone()),
        (StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS, json!("copyright"))
    );
    let list = api.get("/v1/shares", t).await;
    assert_eq!(list.body["shares"][0]["state"], "removed");
    assert_eq!(list.body["shares"][0]["taken_down"]["reason"], "copyright");
    assert!(
        cli_run(&env, Command::Disable { id: share.id_text.clone(), reason: "abuse".into() })
            .await
            .is_err(),
        "already down"
    );
    let shown =
        cli_run(&env, Command::Show { id: tdrive_server::crypto::hex(&share.id) }).await.unwrap();
    assert!(
        shown.contains("state      removed") && shown.contains("reason     copyright"),
        "{shown}"
    );
    assert!(
        !shown.contains(&share.access_hash()) && !shown.contains(&b64(&[0x5e; 300])),
        "no hash, no record"
    );
    cli_run(&env, Command::Enable { id: share.id_text.clone() }).await.unwrap();
    assert_eq!(get(&env, &status(&share), Some(&token)).await.status, StatusCode::OK);
    // Account block: 451 account_blocked, no new shares.
    let account = env.user.first.account_id.clone();
    cli_run(&env, Command::BlockAccount { account: account.clone(), reason: "abuse".into() })
        .await
        .unwrap();
    let p = get(&env, &status(&share), Some(&token)).await;
    assert_eq!(p.json(), json!({"status": "removed", "reason": "account_blocked"}));
    let fresh = Share::new();
    fresh.write(&env.sshd, 8192, &[]);
    assert_eq!(register(&env, &fresh).await.code(), "sharing_blocked");
    assert_eq!(
        api.get("/v1/shares", t).await.body["shares"][0]["taken_down"]["reason"],
        "account_blocked"
    );
    cli_run(&env, Command::UnblockAccount { account: account.clone() }).await.unwrap();
    assert!(cli_run(&env, Command::UnblockAccount { account }).await.is_err());
    assert_eq!(get(&env, &status(&share), Some(&token)).await.status, StatusCode::OK);
    // Revoke → 410 revoked, final: no PATCH revives it, enable cannot either.
    let r = api.delete(&format!("/v1/shares/{}", share.id_text), t).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        api.delete(&format!("/v1/shares/{}", share.id_text), t).await.status,
        StatusCode::NO_CONTENT,
        "idempotent"
    );
    let p = get(&env, &status(&share), Some(&token)).await;
    assert_eq!((p.status, p.json()), (StatusCode::GONE, json!({"status": "revoked"})));
    let r = api
        .send(
            reqwest::Method::PATCH,
            &format!("/v1/shares/{}", share.id_text),
            Some(json!({"expected_version": 1, "expires_at": now(&env.server) + 3600})),
            t,
        )
        .await;
    assert_eq!((r.status, r.body["state"].clone()), (StatusCode::GONE, json!("revoked")));
    cli_run(&env, Command::Disable { id: share.id_text.clone(), reason: "other".into() })
        .await
        .unwrap();
    assert!(
        cli_run(&env, Command::Enable { id: share.id_text.clone() }).await.is_err(),
        "revoked stays revoked"
    );
    // Expiry is evaluated at request time.
    let (short, _, _) = ready_share(&env, 10).await;
    env.server.clock.advance(86_400);
    let p = get(&env, &status(&short), Some(&short.token_text())).await;
    assert_eq!((p.status, p.json()), (StatusCode::GONE, json!({"status": "expired"})));
    let r = api
        .send(
            reqwest::Method::PATCH,
            &format!("/v1/shares/{}", short.id_text),
            Some(json!({"expected_version": 1, "expires_at": now(&env.server) + 3600})),
            t,
        )
        .await;
    assert_eq!(r.body["state"], "expired", "an expired share cannot be extended back");
    // Ended shares stay listed for retention_days, then become tombstones forever.
    let listed: Vec<String> = api.get("/v1/shares", t).await.body["shares"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["state"].as_str().unwrap().to_owned())
        .collect();
    assert!(
        listed.contains(&"expired".to_owned()) && listed.contains(&"removed".to_owned()),
        "{listed:?}"
    );
    env.server.clock.advance(31 * 86_400);
    tdrive_server::shares::cleanup(&env.server.state).await.unwrap();
    assert_eq!(api.get("/v1/shares", t).await.body["shares"], json!([]));
    let tombs: i64 = sqlx::query_scalar("SELECT count(*) FROM share_tombstones")
        .fetch_one(&env.server.state.db)
        .await
        .unwrap();
    assert_eq!(tombs, 2);
    // The ids can never be registered again (also not by their owner with the right key).
    let again = Share { manifest: MANIFEST.into(), ..short.clone() };
    assert_eq!(register(&env, &again).await.code(), "share_exists");
    assert!(
        cli_run(&env, Command::Show { id: short.id_text.clone() })
            .await
            .unwrap_err()
            .to_string()
            .contains("tombstone")
    );
}

#[tokio::test]
async fn patch_needs_the_version_and_reauth_to_lengthen_and_lists_page() {
    let Some(env) = env().await else { return };
    let api = env.server.api();
    let t = Some(env.user.first.token.as_str());
    let (share, _, _) = ready_share(&env, 10).await;
    let path = format!("/v1/shares/{}", share.id_text);
    let patch = |body: Value| api.send(reqwest::Method::PATCH, &path, Some(body), t);
    let n = now(&env.server);
    // Shortening needs no re-auth.
    let r = patch(json!({"expected_version": 1, "expires_at": n + 3600})).await;
    assert_eq!((r.status, r.body["record_version"].clone()), (StatusCode::OK, json!(2)));
    // Lengthening does.
    let r = patch(json!({"expected_version": 2, "expires_at": n + 7200})).await;
    assert_eq!(r.code(), "invalid_ticket");
    let ticket = reauth(&env.server, t.unwrap(), &env.user.password).await;
    let r = patch(json!({"expected_version": 2, "expires_at": n + 7200, "reauth_ticket": ticket}))
        .await;
    assert_eq!((r.status, r.body["expires_at"].clone()), (StatusCode::OK, json!(n + 7200)));
    // Version conflict tells the current version; record replaced.
    let r = patch(json!({"expected_version": 1, "record": b64(&[1; 64])})).await;
    assert_eq!(
        (r.status, r.code(), r.body["record_version"].clone()),
        (StatusCode::CONFLICT, "version_conflict", json!(3))
    );
    let r = patch(json!({"expected_version": 3, "record": b64(&[1; 64])})).await;
    assert_eq!(r.body["record_version"], 4);
    assert_eq!(
        patch(json!({"expected_version": 4})).await.code(),
        "invalid_request",
        "nothing to change"
    );
    assert_eq!(
        patch(json!({"expected_version": 4, "expires_at": n - 1})).await.code(),
        "invalid_request"
    );
    // Another account sees 404 for everything.
    let other = User::signup(&env.server, "other@example.org", "share test passphrase").await;
    let o = Some(other.first.token.as_str());
    assert_eq!(
        api.send(
            reqwest::Method::PATCH,
            &path,
            Some(json!({"expected_version": 4, "expires_at": n + 60})),
            o
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(api.delete(&path, o).await.status, StatusCode::NOT_FOUND);
    assert_eq!(api.get("/v1/shares", o).await.body["shares"], json!([]));
    // Pagination: newest first, limit, cursor.
    for _ in 0..4 {
        env.server.clock.advance(1);
        ready_share(&env, 10).await;
    }
    let mut seen = Vec::new();
    let mut cursor = String::new();
    loop {
        let r = api.get(&format!("/v1/shares?limit=2&cursor={cursor}"), t).await;
        assert_eq!(r.status, StatusCode::OK);
        let page = r.body["shares"].as_array().unwrap().clone();
        assert!(page.len() <= 2);
        for s in &page {
            assert!(s["record"].as_str().is_some_and(|r| !r.is_empty()));
            assert!(s.get("access_hash").is_none());
            seen.push((
                s["created_at"].as_i64().unwrap(),
                s["share_id"].as_str().unwrap().to_owned(),
            ));
        }
        match r.body["next_cursor"].as_str() {
            Some(c) => cursor = c.to_owned(),
            None => break,
        }
    }
    assert_eq!(seen.len(), 5);
    assert!(seen.windows(2).all(|w| w[0].0 >= w[1].0), "newest first: {seen:?}");
    assert_eq!(seen.last().unwrap().1, share.id_text, "the first share is last");
    assert_eq!(api.get("/v1/shares?limit=201", t).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(api.get("/v1/shares?cursor=@@", t).await.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn request_rate_limits_count_valid_tokens_only_per_share() {
    let Some(env) = env_with(|c| {
        c.shares.requests_per_share_per_min = 3.0;
        c.shares.requests_per_ip_per_min = 40.0;
    })
    .await
    else {
        return;
    };
    let (share, _, _) = ready_share(&env, 10).await;
    let path = format!("/v1/s/{}", share.id_text);
    let wrong = b64(&random::<32>());
    for _ in 0..10 {
        assert_eq!(get(&env, &path, Some(&wrong)).await.status, StatusCode::NOT_FOUND);
    }
    let token = share.token_text();
    for _ in 0..3 {
        assert_eq!(
            get(&env, &path, Some(&token)).await.status,
            StatusCode::OK,
            "id-only requests did not use the budget"
        );
    }
    let p = get(&env, &path, Some(&token)).await;
    assert_eq!(p.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(p.headers.contains_key("retry-after"));
    // Per IP: before any database work, for every request.
    let mut limited = None;
    for i in 0..40 {
        if get(&env, "/v1/s/PlwpqHamaT3csS6VKi80Vw", None).await.status
            == StatusCode::TOO_MANY_REQUESTS
        {
            limited = Some(i);
            break;
        }
    }
    assert!(limited.is_some(), "per-IP limit");
}

#[tokio::test]
async fn live_share_and_creation_limits() {
    let Some(env) = env_with(|c| {
        c.shares.max_live_per_account = 2;
        c.shares.max_rows_per_account = 3;
        c.shares.creations_per_account_per_hour = 4.0;
    })
    .await
    else {
        return;
    };
    let api = env.server.api();
    let t = Some(env.user.first.token.as_str());
    let (a, _, _) = ready_share(&env, 10).await;
    env.server.clock.advance(1); // created_at decides which ended row is the oldest
    ready_share(&env, 10).await;
    env.server.clock.advance(1);
    let c = Share::new();
    c.write(&env.sshd, 8192, &[]);
    let r = register(&env, &c).await;
    assert_eq!((r.status, r.code()), (StatusCode::TOO_MANY_REQUESTS, "too_many_shares"));
    assert!(r.headers.contains_key("retry-after"));
    // Revoked shares do not count as live; rows beyond max_rows become tombstones (oldest ended).
    api.delete(&format!("/v1/shares/{}", a.id_text), t).await;
    assert_eq!(register(&env, &c).await.status, StatusCode::CREATED);
    api.delete(&format!("/v1/shares/{}", c.id_text), t).await;
    let d = Share::new();
    d.write(&env.sshd, 8192, &[]);
    assert_eq!(register(&env, &d).await.status, StatusCode::CREATED);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM shares")
        .fetch_one(&env.server.state.db)
        .await
        .unwrap();
    assert_eq!(rows, 3);
    let tomb: i64 = sqlx::query_scalar("SELECT count(*) FROM share_tombstones WHERE id = ?")
        .bind(&a.id[..])
        .fetch_one(&env.server.state.db)
        .await
        .unwrap();
    assert_eq!(tomb, 1, "the oldest ended row became a tombstone");
    // Creations per hour (4 created so far).
    api.delete(&format!("/v1/shares/{}", d.id_text), t).await;
    let e = Share::new();
    e.write(&env.sshd, 8192, &[]);
    let r = register(&env, &e).await;
    assert_eq!((r.status, r.code()), (StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
}

/// Opens a ciphertext response and reads its first chunk; the rest stays unread.
async fn open_stream(env: &Env, share: &Share, name: &str) -> reqwest::Response {
    let mut r = env
        .http
        .get(format!("http://{}/v1/s/{}/o/{name}", env.server.share_addr.unwrap(), share.id_text))
        .header("authorization", format!("TDShare {}", share.token_text()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.chunk().await.unwrap().is_some());
    r
}

/// Reads the rest; `Ok(n)` if the body completed with `n` more bytes, `Err` if it was cut.
async fn drain(mut r: reqwest::Response) -> Result<usize, String> {
    let mut n = 0;
    loop {
        match tokio::time::timeout(Duration::from_secs(20), r.chunk()).await {
            Err(_) => return Err("timeout".into()),
            Ok(Err(e)) => return Err(e.to_string()),
            Ok(Ok(None)) => return Ok(n),
            Ok(Ok(Some(c))) => n += c.len(),
        }
    }
}

fn shares_state(env: &Env) -> std::sync::Arc<tdrive_server::shares::Shares> {
    env.server.state.shares.clone().unwrap()
}

async fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn stream_slots_per_share_and_revoke_stops_streams_in_progress() {
    let Some(env) = env_with(|c| {
        c.shares.streams_per_share = 2;
        c.shares.streams_per_account = 3;
    })
    .await
    else {
        return;
    };
    let big = 24 * 1024 * 1024;
    let (share, name, _) = ready_share(&env, big).await;
    let s1 = open_stream(&env, &share, &name).await;
    let s2 = open_stream(&env, &share, &name).await;
    let p =
        get(&env, &format!("/v1/s/{}/o/{name}", share.id_text), Some(&share.token_text())).await;
    assert_eq!(
        (p.status, p.json()["code"].clone()),
        (StatusCode::TOO_MANY_REQUESTS, json!("rate_limited")),
        "third stream of the share"
    );
    assert!(p.headers.contains_key("retry-after"));
    // The account's other share still gets a slot (3 per account), then the account is full.
    let (other, other_name, _) = ready_share(&env, big).await;
    let s3 = open_stream(&env, &other, &other_name).await;
    let p =
        get(&env, &format!("/v1/s/{}/o/{other_name}", other.id_text), Some(&other.token_text()))
            .await;
    assert_eq!(p.status, StatusCode::TOO_MANY_REQUESTS, "account full");
    drop(s3);
    let sh = shares_state(&env);
    wait_until("slot freed after the client left", || sh.streams.of_share(&other.id) == 0).await;
    // Revoke: the open streams stop at once, slots are freed.
    let r = env
        .server
        .api()
        .delete(&format!("/v1/shares/{}", share.id_text), Some(&env.user.first.token))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(drain(s1).await.is_err(), "stream 1 cut");
    assert!(drain(s2).await.is_err(), "stream 2 cut");
    wait_until("slots freed after revoke", || sh.streams.of_share(&share.id) == 0).await;
}

#[tokio::test]
async fn a_cli_takedown_stops_a_stalled_stream_at_the_next_recheck() {
    let Some(env) = env_with(|c| c.shares.recheck_secs = 1).await else { return };
    let (share, name, _) = ready_share(&env, 24 * 1024 * 1024).await;
    let s = open_stream(&env, &share, &name).await;
    // Another process (the CLI) changes the database; the server learns it by re-checking.
    cli_run(&env, Command::Disable { id: share.id_text.clone(), reason: "illegal_content".into() })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(drain(s).await.is_err(), "stream cut by the re-check");
    let sh = shares_state(&env);
    wait_until("slot freed", || sh.streams.of_share(&share.id) == 0).await;
}

#[tokio::test]
async fn slow_readers_are_closed_after_the_grace_period() {
    let Some(env) = env_with(|c| {
        c.shares.streams_per_share = 1;
        c.shares.min_send_rate = 64 * 1024 * 1024;
        c.shares.min_send_rate_grace_secs = 2;
    })
    .await
    else {
        return;
    };
    let (share, name, _) = ready_share(&env, 48 * 1024 * 1024).await;
    // A client that sends the request and never reads.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut sock = tokio::net::TcpStream::connect(env.server.share_addr.unwrap()).await.unwrap();
    let req = format!(
        "GET /v1/s/{}/o/{name} HTTP/1.1\r\nHost: x\r\nAuthorization: TDShare {}\r\n\r\n",
        share.id_text,
        share.token_text()
    );
    sock.write_all(req.as_bytes()).await.unwrap();
    let sh = shares_state(&env);
    wait_until("stream started", || sh.streams.of_share(&share.id) == 1).await;
    let started = Instant::now();
    wait_until("slow stream closed", || sh.streams.of_share(&share.id) == 0).await;
    assert!(started.elapsed() < Duration::from_secs(10));
    // The connection is gone: reading reaches the end long before 48 MiB.
    let mut total = 0usize;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        match tokio::time::timeout(Duration::from_secs(10), sock.read(&mut buf)).await {
            Ok(Ok(0) | Err(_)) => break,
            Ok(Ok(n)) => total += n,
            Err(elapsed) => panic!("connection still open ({elapsed})"),
        }
    }
    assert!(total < 48 * 1024 * 1024, "{total}");
    // The slot is free for the next reader.
    let p = get(&env, &format!("/v1/s/{}", share.id_text), Some(&share.token_text())).await;
    assert_eq!(p.status, StatusCode::OK);
}

#[tokio::test]
async fn daily_egress_per_share_and_account_refuses_and_cuts_streams() {
    let Some(env) = env_with(|c| {
        c.shares.egress_per_share_per_day = 1024 * 1024;
        c.shares.egress_per_account_per_day = 2_621_440;
    })
    .await
    else {
        return;
    };
    let (share, name, bytes) = ready_share(&env, 4 * 1024 * 1024).await;
    let path = format!("/v1/s/{}/o/{name}", share.id_text);
    let token = share.token_text();
    // Small ranges fit.
    let p = public(&env, reqwest::Method::GET, &path, Some(&token), Some("bytes=0-99")).await;
    assert!(p.body == bytes[..100]);
    // A whole read is cut once the share's daily budget is used.
    let r = env
        .http
        .get(format!("http://{}{path}", env.server.share_addr.unwrap()))
        .header("authorization", format!("TDShare {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(drain(r).await.is_err(), "cut at the share limit");
    let p = get(&env, &path, Some(&token)).await;
    assert_eq!(
        (p.status, p.json()["code"].clone()),
        (StatusCode::TOO_MANY_REQUESTS, json!("share_egress_exceeded"))
    );
    let retry: u64 = p.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((60..=86_400).contains(&retry));
    // The account's other links keep the rest of the account budget.
    let (other, other_name, _) = ready_share(&env, 900 * 1024).await;
    let p =
        get(&env, &format!("/v1/s/{}/o/{other_name}", other.id_text), Some(&other.token_text()))
            .await;
    assert_eq!(p.status, StatusCode::OK);
    let (third, third_name, _) = ready_share(&env, 900 * 1024).await;
    let p =
        get(&env, &format!("/v1/s/{}/o/{third_name}", third.id_text), Some(&third.token_text()))
            .await;
    assert_eq!(p.status, StatusCode::OK);
    // Over the account's budget now: refused for every link; stored per account per day.
    let p =
        get(&env, &format!("/v1/s/{}/o/{other_name}", other.id_text), Some(&other.token_text()))
            .await;
    assert_eq!(p.json()["code"], "share_egress_exceeded");
    shares_state(&env).egress.flush(&env.server.state.db).await;
    let stored: i64 = sqlx::query_scalar("SELECT bytes FROM share_egress_daily")
        .fetch_one(&env.server.state.db)
        .await
        .unwrap();
    assert!(stored >= 2_621_440, "{stored}");
    // The status route stays available (no ciphertext).
    assert_eq!(
        get(&env, &format!("/v1/s/{}", share.id_text), Some(&token)).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn reports_are_always_accepted_stored_without_link_keys_and_mailed() {
    let Some(env) = env_with(|c| {
        c.shares.reports_per_ip_per_hour = 1000.0;
        c.shares.report_mails_per_hour = 2.0;
    })
    .await
    else {
        return;
    };
    let (share, _, _) = ready_share(&env, 10).await;
    let key = "uMcUol55rGeC7Rw4LLkKheLr_QK3NL6CGrk1RaTglTo";
    let text = format!("Look: https://share.example/p/{}#{key} REPORT-TEXT-MARKER", share.id_text);
    let post = |id: String, body: String, token: Option<String>, ctype: &'static str| {
        let mut req = env
            .http
            .post(format!("http://{}/v1/s/{id}/report", env.server.share_addr.unwrap()))
            .header("content-type", ctype)
            .body(body);
        if let Some(t) = token {
            req = req.header("authorization", format!("TDShare {t}"));
        }
        req.send()
    };
    let good =
        json!({"category": "copyright", "text": text, "contact": "me@example.org"}).to_string();
    // Same answer for a valid token, no token, an unknown id and a malformed id.
    for (id, token) in [
        (share.id_text.clone(), Some(share.token_text())),
        (share.id_text.clone(), None),
        (Share::new().id_text, None),
        ("not-an-id".to_owned(), None),
    ] {
        let r = post(id.clone(), good.clone(), token, "application/json").await.unwrap();
        assert_eq!(r.status(), StatusCode::ACCEPTED, "{id}");
        assert_eq!(r.text().await.unwrap(), "{}");
    }
    // JSON only (a form post from another site cannot be made without a failing preflight).
    let r = post(share.id_text.clone(), good.clone(), None, "text/plain").await.unwrap();
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let r = post(
        share.id_text.clone(),
        "category=abuse".into(),
        None,
        "application/x-www-form-urlencoded",
    )
    .await
    .unwrap();
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    for bad in [
        json!({"category": "spam"}).to_string(),
        json!({"category": "abuse", "text": "x".repeat(2001)}).to_string(),
        json!({"category": "abuse", "contact": "x".repeat(255)}).to_string(),
        "{".to_owned(),
    ] {
        let r = post(share.id_text.clone(), bad, None, "application/json").await.unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }
    // Stored twice (the two for the existing share), the key removed; mails carry the text.
    let db = env.server.state.db.clone();
    let mut rows: Vec<(String, Option<String>, Option<String>, i64)> = Vec::new();
    for _ in 0..100 {
        rows = sqlx::query_as(
            "SELECT category, text, contact, token_valid FROM share_reports ORDER BY id",
        )
        .fetch_all(&db)
        .await
        .unwrap();
        if rows.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(rows.len(), 2, "reports for unknown ids are dropped");
    let mut valid: Vec<i64> = rows.iter().map(|r| r.3).collect();
    valid.sort_unstable();
    assert_eq!(valid, [0, 1], "one came with the valid token");
    for (_, text, contact, _) in &rows {
        let text = text.as_deref().unwrap();
        assert!(
            !text.contains(key)
                && text.contains("#[link key removed]")
                && text.contains("REPORT-TEXT-MARKER"),
            "{text}"
        );
        assert_eq!(contact.as_deref(), Some("me@example.org"));
    }
    // A report is mailed after it is stored.
    let report_mails = || -> Vec<_> {
        env.server
            .mailer
            .messages()
            .into_iter()
            .filter(|m| m.kind == MailKind::ShareReport)
            .collect()
    };
    wait_until("both reports mailed", || report_mails().len() >= 2).await;
    let mails = report_mails();
    assert_eq!(mails.len(), 2);
    assert_eq!(mails[0].to, "abuse@example.org");
    assert!(mails[0].body.contains(key), "the mail carries the text as written");
    assert!(mails[0].body.contains(&share.id_text) && mails[0].body.contains("shares disable"));
    // Beyond report_mails_per_hour: stored, counted for the digest, not mailed.
    post(share.id_text.clone(), good.clone(), None, "application/json").await.unwrap();
    let sh = shares_state(&env);
    wait_until("third report counted for the digest", || {
        sh.reports_waiting.load(std::sync::atomic::Ordering::Relaxed) == 1
    })
    .await;
    tdrive_server::shares::public::send_report_digest(&env.server.state, &sh);
    wait_until("digest mail", || {
        env.server.mailer.messages().iter().any(|m| m.subject.contains("1 more waiting"))
    })
    .await;
    // The CLI lists them.
    let listed =
        cli_run(&env, Command::Reports { since_days: Some(1), share: Some(share.id_text.clone()) })
            .await
            .unwrap();
    assert!(
        listed.contains("copyright") && listed.contains("token valid") && !listed.contains(key),
        "{listed}"
    );
    // The cap per share: at most 100 stored without the link's token (reports with it have a
    // cap of their own, so junk without the link cannot crowd them out).
    for _ in 0..105 {
        post(
            share.id_text.clone(),
            json!({"category": "abuse"}).to_string(),
            None,
            "application/json",
        )
        .await
        .unwrap();
    }
    let without = "SELECT count(*) FROM share_reports WHERE token_valid = 0";
    let mut n = 0i64;
    for _ in 0..100 {
        n = sqlx::query_scalar(without).fetch_one(&db).await.unwrap();
        if n >= 100 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            n = sqlx::query_scalar(without).fetch_one(&db).await.unwrap();
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(n, 100);
    // A report with the link's token is still stored after the cap without it.
    post(
        share.id_text.clone(),
        json!({"category": "abuse"}).to_string(),
        Some(share.token_text()),
        "application/json",
    )
    .await
    .unwrap();
    let with = "SELECT count(*) FROM share_reports WHERE token_valid = 1";
    let mut m = 0i64;
    for _ in 0..100 {
        m = sqlx::query_scalar(with).fetch_one(&db).await.unwrap();
        if m >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(m, 2, "the report with the token is stored");
}

#[tokio::test]
async fn report_limits_per_ip_and_in_total() {
    let Some(env) = env_with(|c| {
        c.shares.reports_per_ip_per_hour = 3.0;
        c.shares.reports_global_per_hour = 200.0;
    })
    .await
    else {
        return;
    };
    let url =
        format!("http://{}/v1/s/PlwpqHamaT3csS6VKi80Vw/report", env.server.share_addr.unwrap());
    let mut statuses = Vec::new();
    for _ in 0..4 {
        let r = env
            .http
            .post(&url)
            .header("content-type", "application/json")
            .body(r#"{"category":"abuse"}"#)
            .send()
            .await
            .unwrap();
        statuses.push(r.status());
    }
    assert_eq!(
        statuses,
        [
            StatusCode::ACCEPTED,
            StatusCode::ACCEPTED,
            StatusCode::ACCEPTED,
            StatusCode::TOO_MANY_REQUESTS
        ]
    );
}

#[tokio::test]
async fn reader_removal_revokes_every_share_and_account_deletion_tombstones_them() {
    let Some(env) = env().await else { return };
    let api = env.server.api();
    let t = Some(env.user.first.token.as_str());
    let (a, _, _) = ready_share(&env, 10).await;
    let (b, _, _) = ready_share(&env, 10).await;
    let r = api.delete("/v1/shares/reader", t).await;
    assert_eq!((r.status, r.body["revoked"].clone()), (StatusCode::OK, json!(2)));
    assert_eq!(
        get(&env, &format!("/v1/s/{}", a.id_text), Some(&a.token_text())).await.json()["status"],
        "revoked"
    );
    assert_eq!(api.get("/v1/shares/reader", t).await.status, StatusCode::NOT_FOUND);
    // Re-enable, one more share, a report, then delete the account.
    enable_reader(&env.server, &env.sshd, &env.user).await;
    let (c, _, _) = ready_share(&env, 10).await;
    let r = env
        .http
        .post(format!("http://{}/v1/s/{}/report", env.server.share_addr.unwrap(), c.id_text))
        .header("content-type", "application/json")
        .body(r#"{"category":"abuse","text":"x"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    let db = env.server.state.db.clone();
    for _ in 0..100 {
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM share_reports").fetch_one(&db).await.unwrap();
        if n == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let ticket = reauth(&env.server, t.unwrap(), &env.user.password).await;
    let r = api
        .send(reqwest::Method::DELETE, "/v1/account", Some(json!({"reauth_ticket": ticket})), t)
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    for table in
        ["shares", "share_readers", "share_reports", "share_egress_daily", "share_account_blocks"]
    {
        let n: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(n, 0, "{table} emptied");
    }
    let tombs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM share_tombstones").fetch_one(&db).await.unwrap();
    assert_eq!(tombs, 3);
    for s in [&a, &b, &c] {
        assert_eq!(
            get(&env, &format!("/v1/s/{}", s.id_text), Some(&s.token_text())).await.status,
            StatusCode::NOT_FOUND
        );
    }
}

#[tokio::test]
async fn export_contains_the_reader_without_its_seed_and_the_shares_without_hashes() {
    let Some(env) = env().await else { return };
    let (share, _, _) = ready_share(&env, 10).await;
    let r = env.server.api().get("/v1/account/export", Some(&env.user.first.token)).await;
    assert_eq!(r.status, StatusCode::OK);
    let text = r.body.to_string();
    let links = &r.body["share_links"];
    assert_eq!(links["share_reader"]["shares_dir"], DIR);
    assert!(links["share_reader"].get("ssh_private_key_ct").is_none());
    assert_eq!(links["shares"][0]["share_id"], share.id_text.as_str());
    assert!(!text.contains(&share.access_hash()), "no access hash");
}

#[tokio::test]
async fn a_read_only_box_serves_everything() {
    let Some(env) =
        env_full(|_| {}, SshdOptions { read_only: true, ..SshdOptions::default() }).await
    else {
        return;
    };
    let (share, name, bytes) = ready_share(&env, 300_000).await;
    let p =
        get(&env, &format!("/v1/s/{}/o/{name}", share.id_text), Some(&share.token_text())).await;
    assert_eq!(p.status, StatusCode::OK);
    assert!(p.body == bytes);
}

/// The dev fixture written by tcore-share: register it, fetch the manifest with the
/// access token derived from the link, and open it with the reference implementation.
#[tokio::test]
async fn the_dev_fixture_registers_and_its_manifest_opens_after_a_round_trip() {
    let Some(env) = env().await else { return };
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("share-viewer/dev/fixtures/photos");
    let Ok(text) = std::fs::read_to_string(fixture.join("share.json")) else {
        eprintln!("SKIPPED: no dev fixture at {}", fixture.display());
        return;
    };
    let meta: Value = serde_json::from_str(&text).unwrap();
    let hex_id = meta["share_id_hex"].as_str().unwrap();
    let dst = box_dir(&env.sshd).join(hex_id);
    std::fs::create_dir_all(&dst).unwrap();
    for entry in std::fs::read_dir(fixture.join("shares").join(hex_id)).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), dst.join(entry.file_name())).unwrap();
    }
    let unhex = |s: &str| {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    let link = tcore_share::Link::parse_with(
        meta["link"].as_str().unwrap(),
        tcore_share::LinkOptions { allow_http_localhost: true },
    )
    .unwrap();
    let keys = link.keys();
    let token = keys.access_token();
    assert_eq!(token.hash().to_vec(), unhex(meta["access_hash"].as_str().unwrap()));
    let body = json!({"share_id": meta["share_id"], "public_key": b64(&unhex(meta["public_key"].as_str().unwrap())),
                      "kind": meta["kind"], "access_hash": b64(&token.hash()), "expires_at": now(&env.server) + 3600,
                      "manifest_name": meta["manifest_name"], "record": b64(&[1; 64])});
    let r = env.server.api().post("/v1/shares", body, Some(&env.user.first.token)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let token_text = token.to_base64();
    let status =
        get(&env, &format!("/v1/s/{}", meta["share_id"].as_str().unwrap()), Some(&token_text))
            .await;
    let name = status.json()["manifest"].as_str().unwrap().to_owned();
    let manifest = get(
        &env,
        &format!("/v1/s/{}/o/{name}", meta["share_id"].as_str().unwrap()),
        Some(&token_text),
    )
    .await;
    assert_eq!(manifest.status, StatusCode::OK);
    let opened = tcore_share::manifest::open_manifest(
        &keys,
        tcore_share::ManifestName::parse(&name).unwrap(),
        &manifest.body,
    )
    .expect("the served manifest opens");
    assert_eq!(opened.manifest.items.len(), meta["items"].as_u64().unwrap() as usize);
}

#[tokio::test]
async fn the_viewer_is_the_same_page_for_every_id_with_the_header_set() {
    let viewer = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(viewer.path().join("assets/fonts")).unwrap();
    std::fs::create_dir_all(viewer.path().join("wasm")).unwrap();
    std::fs::write(viewer.path().join("index.html"), "<!doctype html><title>t</title>").unwrap();
    std::fs::write(viewer.path().join("assets/viewer.js"), "export {}").unwrap();
    std::fs::write(viewer.path().join("assets/viewer.0123abcd.js"), "export {}").unwrap();
    std::fs::write(viewer.path().join("assets/fonts/a.woff2"), "w").unwrap();
    std::fs::write(viewer.path().join("assets/sw.js"), "self.x=1").unwrap();
    std::fs::write(viewer.path().join("wasm/tshare.wasm"), b"\0asm").unwrap();
    std::fs::write(viewer.path().join("secret.txt"), "NOT-PUBLIC").unwrap();
    std::os::unix::fs::symlink(
        viewer.path().join("secret.txt"),
        viewer.path().join("assets/link.js"),
    )
    .unwrap();
    let aasa = viewer.path().join("aasa.json");
    std::fs::write(&aasa, r#"{"applinks":{"details":[]}}"#).unwrap();
    let dir = viewer.path().to_path_buf();
    let server = TestServer::start_with(move |c| {
        base(c);
        c.shares.viewer_dir = dir;
        c.shares.aasa_file = Some(aasa);
    })
    .await;
    let http = reqwest::Client::new();
    let addr = server.share_addr.unwrap();
    let fetch = |path: String| {
        let http = http.clone();
        async move {
            let r = http.get(format!("http://{addr}{path}")).send().await.unwrap();
            let status = r.status();
            let headers = r.headers().clone();
            (status, headers, r.bytes().await.unwrap().to_vec())
        }
    };
    let (s, h, first) = fetch("/p/PlwpqHamaT3csS6VKi80Vw".into()).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["content-type"], "text/html; charset=utf-8");
    assert_eq!(h["cache-control"], "no-cache");
    assert_eq!(h["content-security-policy"], tdrive_server::shares::static_files::CSP);
    for (name, value) in tdrive_server::shares::static_files::VIEWER_HEADERS {
        assert_eq!(h[*name], *value, "{name}");
    }
    assert!(!h.contains_key("set-cookie"));
    for path in [
        "/f/PlwpqHamaT3csS6VKi80Vw",
        "/p/PlwpqHamaT3csS6VKi80Vw/",
        "/f/anything-at-all",
        "/p/x?utm=1",
    ] {
        let (s, _, body) = fetch(path.into()).await;
        assert_eq!((s, &body), (StatusCode::OK, &first), "{path}: the same bytes for every id");
    }
    let (s, h, _) = fetch("/assets/viewer.js?v=3".into()).await;
    assert_eq!(
        (s, h["content-type"].to_str().unwrap()),
        (StatusCode::OK, "text/javascript; charset=utf-8")
    );
    assert_eq!(h["cache-control"], "public, max-age=31536000, immutable", "versioned");
    assert_eq!(fetch("/assets/viewer.js".into()).await.1["cache-control"], "no-cache");
    assert_eq!(
        fetch("/assets/viewer.0123abcd.js".into()).await.1["cache-control"],
        "public, max-age=31536000, immutable"
    );
    assert_eq!(fetch("/assets/fonts/a.woff2".into()).await.1["content-type"], "font/woff2");
    let (s, h, body) = fetch("/assets/tshare.wasm".into()).await;
    assert_eq!(
        (s, h["content-type"].to_str().unwrap(), body),
        (StatusCode::OK, "application/wasm", b"\0asm".to_vec())
    );
    for bad in [
        "/assets/../secret.txt",
        "/assets/..%2fsecret.txt",
        "/assets/link.js",
        "/assets/x.html",
        "/secret.txt",
        "/index.html",
        "/assets/",
    ] {
        let (s, _, body) = fetch(bad.into()).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{bad}");
        assert!(!String::from_utf8_lossy(&body).contains("NOT-PUBLIC"));
    }
    let (s, h, body) = fetch("/sw.js".into()).await;
    assert_eq!((s, body), (StatusCode::OK, b"self.x=1".to_vec()));
    assert_eq!(h["service-worker-allowed"], "/");
    assert_eq!(h["cache-control"], "no-cache");
    let (s, _, body) = fetch("/robots.txt".into()).await;
    assert_eq!(
        (s, String::from_utf8(body).unwrap()),
        (StatusCode::OK, "User-agent: *\nDisallow: /\n".into())
    );
    let (s, h, _) = fetch("/.well-known/apple-app-site-association".into()).await;
    assert_eq!((s, h["content-type"].to_str().unwrap()), (StatusCode::OK, "application/json"));
    // The viewer is not on the main listener.
    let r = http.get(format!("{}/p/PlwpqHamaT3csS6VKi80Vw", server.base)).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    // Without the viewer installed: 503 with a plain page; AASA off: 404.
    let empty = tempfile::tempdir().unwrap();
    let path = empty.path().to_path_buf();
    let bare = TestServer::start_with(move |c| {
        base(c);
        c.shares.viewer_dir = path;
    })
    .await;
    let r = http.get(format!("http://{}/p/x", bare.share_addr.unwrap())).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    let r = http
        .get(format!("http://{}/.well-known/apple-app-site-association", bare.share_addr.unwrap()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

/// `aasa_file` is served byte for byte at the well-known path of the share listener: `200`,
/// `application/json`, no redirect.
#[tokio::test]
async fn the_aasa_file_is_served_without_redirect() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("index.html"), "<!doctype html><title>t</title>").unwrap();
    let file = dir.path().join("aasa.json");
    let shipped = br#"{"applinks": {"details": []}}
"#;
    std::fs::write(&file, shipped).unwrap();
    let viewer = dir.path().to_path_buf();
    let server = TestServer::start_with(move |c| {
        base(c);
        c.shares.viewer_dir = viewer;
        c.shares.aasa_file = Some(file);
    })
    .await;
    let http =
        reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let addr = server.share_addr.unwrap();
    let r = http
        .get(format!("http://{addr}/.well-known/apple-app-site-association"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "no redirect");
    assert!(r.headers().get("location").is_none());
    assert_eq!(r.headers()["content-type"], "application/json");
    assert!(r.bytes().await.unwrap().to_vec() == shipped, "served byte for byte");
    // Not on the main listener.
    let r = http
        .get(format!("{}/.well-known/apple-app-site-association", server.base))
        .send()
        .await
        .unwrap();
    assert_ne!(r.status(), StatusCode::OK);
}

/// The AGPL's offer of the source: `/source` on the share host and `source_url` in `/v1/meta`
/// lead to `server.source_url`, and the invite pages link to `/source`.
#[tokio::test]
async fn the_source_code_is_offered() {
    const URL: &str = "https://git.example.com/me/tdrive";
    let server = TestServer::start_with(|c| {
        base(c);
        c.server.source_url = URL.into();
    })
    .await;
    assert_eq!(server.api().get("/v1/meta", None).await.body["source_url"], URL);
    let http =
        reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let share = format!("http://{}", server.share_addr.unwrap());
    let r = http.get(format!("{share}/source")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(r.headers()["location"], URL);
    for page in ["/a/x", "/s/x"] {
        let text = http.get(format!("{share}{page}")).send().await.unwrap().text().await.unwrap();
        assert!(text.contains("href=\"/source\""), "{page}: {text}");
    }
    // The viewer that ships with the server links to it too.
    let viewer = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("share-viewer/assets/viewer.js");
    assert!(std::fs::read_to_string(viewer).unwrap().contains("href: \"/source\""));
}

#[tokio::test]
async fn config_validation_for_shares() {
    let mut c = Config::default();
    c.server.public_url = Some("http://localhost:8080".into());
    c.shares.enabled = true;
    assert!(c.validate().is_err(), "public_url required");
    c.shares.public_url = Some("https://share.example.com/path".into());
    assert!(c.validate().is_err(), "an origin only");
    c.shares.public_url = Some("http://share.example.com".into());
    assert!(c.validate().is_err(), "https only (http for localhost)");
    c.shares.public_url = Some("https://share.example.com".into());
    c.validate().unwrap();
    c.shares.listen = "0.0.0.0:8092".parse().unwrap();
    assert!(c.validate().is_err(), "plain HTTP on a public interface");
    c.shares.listen = c.server.listen;
    assert!(c.validate().is_err(), "same address as the main API");
    c.shares.listen = "127.0.0.1:8092".parse().unwrap();
    c.shares.report_email = Some("not an address".into());
    assert!(c.validate().is_err());
    c.shares.report_email = Some("abuse@example.com".into());
    c.shares.streams_per_account = 1;
    assert!(c.validate().is_err(), "account streams below share streams");
    c.shares.streams_per_account = 32;
    c.shares.storage_host_suffixes = vec!["your-storagebox.de".into()];
    assert!(c.validate().is_err(), "suffix needs the leading dot");
    c.shares.storage_host_suffixes = vec![".your-storagebox.de".into()];
    c.validate().unwrap();
}

#[tokio::test]
async fn a_takedown_stops_a_flowing_stream_at_the_byte_recheck() {
    let Some(env) = env_with(|c| {
        c.shares.recheck_secs = 3600;
        c.shares.recheck_bytes = 256 * 1024;
    })
    .await
    else {
        return;
    };
    let (share, name, _) = ready_share(&env, 24 * 1024 * 1024).await;
    let s = open_stream(&env, &share, &name).await;
    cli_run(&env, Command::Disable { id: share.id_text.clone(), reason: "malware".into() })
        .await
        .unwrap();
    let result = drain(s).await;
    assert!(result.is_err(), "cut while the client keeps reading: {result:?}");
}

#[tokio::test]
async fn the_share_listener_limits_connections_per_peer() {
    let Some(env) = env_with(|c| c.shares.connections_per_ip = 2).await else { return };
    use tokio::io::AsyncReadExt;
    let addr = env.server.share_addr.unwrap();
    let held = [
        tokio::net::TcpStream::connect(addr).await.unwrap(),
        tokio::net::TcpStream::connect(addr).await.unwrap(),
    ];
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut third = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 16];
    let closed = tokio::time::timeout(Duration::from_secs(5), third.read(&mut buf)).await;
    assert!(matches!(closed, Ok(Ok(0) | Err(_))), "third connection closed at once: {closed:?}");
    drop(held);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(get(&env, "/robots.txt", None).await.status, StatusCode::OK);
}

#[tokio::test]
async fn metrics_count_share_requests_without_share_labels() {
    let Some(env) = env().await else { return };
    let (share, name, _) = ready_share(&env, 5000).await;
    let token = share.token_text();
    assert_eq!(
        get(&env, &format!("/v1/s/{}/o/{name}", share.id_text), Some(&token)).await.status,
        StatusCode::OK
    );
    get(&env, &format!("/v1/s/{}", Share::new().id_text), Some(&token)).await;
    let text = tdrive_server::metrics::render(&env.server.state.db);
    assert!(
        text.contains("tdrive_share_requests_total{route=\"/v1/s/{id}/o/{name}\",status=\"200\"}"),
        "{text}"
    );
    assert!(text.contains("tdrive_share_requests_total{route=\"/v1/s/{id}\",status=\"404\"}"));
    assert!(text.contains("tdrive_shares_total{label=\"created\"}"));
    let sent = text
        .lines()
        .find_map(|l| l.strip_prefix("tdrive_share_bytes_sent_total "))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap();
    assert!(sent >= 5000);
    assert!(!text.contains(&share.id_text) && !text.contains(&name), "no per-share labels");
}

#[tokio::test]
async fn concurrent_patches_never_revive_a_revoked_share() {
    let Some(env) = env().await else { return };
    let t = env.user.first.token.clone();
    for round in 0..3 {
        let (share, _, _) = ready_share(&env, 10).await;
        let path = format!("/v1/shares/{}", share.id_text);
        let n = now(&env.server);
        let mut tasks = Vec::new();
        for i in 0..12i64 {
            let api = env.server.api();
            let (path, t) = (path.clone(), t.clone());
            tasks.push(tokio::spawn(async move {
                if i == 6 {
                    api.delete(&path, Some(&t)).await.status
                } else {
                    // Without a ticket a shortening passes; a lengthening (another patch
                    // shortened it more meanwhile) is 400 invalid_ticket.
                    let body = json!({"expected_version": 1 + i % 4, "expires_at": n + 3000 - i});
                    api.send(reqwest::Method::PATCH, &path, Some(body), Some(&t)).await.status
                }
            }));
        }
        let mut statuses = Vec::new();
        for task in tasks {
            statuses.push(task.await.unwrap());
        }
        assert!(
            statuses.iter().all(|s| [
                StatusCode::OK,
                StatusCode::NO_CONTENT,
                StatusCode::CONFLICT,
                StatusCode::GONE,
                StatusCode::BAD_REQUEST
            ]
            .contains(s)),
            "round {round}: {statuses:?}"
        );
        let p = get(&env, &format!("/v1/s/{}", share.id_text), Some(&share.token_text())).await;
        assert_eq!(p.json(), json!({"status": "revoked"}), "round {round}");
        let r = env
            .server
            .api()
            .send(
                reqwest::Method::PATCH,
                &path,
                Some(json!({"expected_version": 99, "expires_at": n + 10})),
                Some(&t),
            )
            .await;
        assert_eq!(r.status, StatusCode::GONE);
    }
}
