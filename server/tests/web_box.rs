// SPDX-License-Identifier: AGPL-3.0-or-later
//! The web box reader and the box proxy against a throwaway
//! local `sshd` whose SFTP sessions start in a temporary root (like a Storage Box home): reader
//! enable / verify / remove, the name grammar (traversal, symlink, non-file), `Range`, roles,
//! limits. Tests skip with a message when the local sshd cannot start.

#![allow(clippy::too_many_lines, clippy::manual_assert_eq, clippy::cast_possible_truncation)] // test scenarios; no byte dumps

mod common;

use std::path::PathBuf;

use common::sshd::{LocalSshd, SshdOptions};
use common::*;
use reqwest::{Method, StatusCode};
use serde_json::json;
use tdrive_server::Config;

/// The storage root relative to the login directory (main-account install).
const ROOT: &str = "tdrive/acct/v1";
const PW: &str = "web box password";
const H: &str = "0123456789abcdef0123456789abcdef";
const H2: &str = "fedcba9876543210fedcba9876543210";

fn base(c: &mut Config) {
    relaxed(c);
    c.web_app.enabled = true;
    c.web_app.origin = Some("http://localhost:8094".into());
    c.web_app.storage_allow_loopback = true;
    c.web_app.sftp_connect_timeout_secs = 5;
}

struct Env {
    server: TestServer,
    sshd: LocalSshd,
    user: User,
    root_dir: String,
}

fn start_sshd(options: SshdOptions) -> Option<LocalSshd> {
    match LocalSshd::start_with(SshdOptions { sftp_in_root: true, ..options }) {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!(
                "SKIPPED: the local sshd cannot start here ({e}); web box tests need /usr/sbin/sshd"
            );
            None
        }
    }
}

async fn env_full(
    configure: impl FnOnce(&mut Config),
    options: SshdOptions,
    root_dir: &str,
) -> Option<Env> {
    let sshd = start_sshd(options)?;
    let server = TestServer::start_with(|c| {
        base(c);
        configure(c);
    })
    .await;
    let user = User::signup(&server, &format!("webbox-{}@example.org", &uuid()[..8]), PW).await;
    let env = Env { server, sshd, user, root_dir: root_dir.to_owned() };
    enable_reader(&env).await;
    Some(env)
}

async fn env() -> Option<Env> {
    env_full(|_| {}, SshdOptions::default(), ROOT).await
}

impl Env {
    fn root(&self) -> PathBuf {
        if self.root_dir.is_empty() {
            self.sshd.root.clone()
        } else {
            self.sshd.root.join(&self.root_dir)
        }
    }

    /// Writes an object as a device would (`rel` below the storage root).
    fn put(&self, rel: &str, bytes: &[u8]) {
        let p = self.root().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    async fn get(&self, path: &str, token: Option<&str>, range: Option<&str>) -> reqwest::Response {
        let mut req = reqwest::Client::new()
            .get(format!("{}{path}", self.server.base))
            .header("tdrive-client", "web/0.1.0");
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        if let Some(r) = range {
            req = req.header("range", r);
        }
        req.send().await.unwrap()
    }
}

/// Reader enable (re-auth), key installed, probe written, verify.
async fn enable_reader(env: &Env) {
    let api = env.server.api();
    let token = &env.user.first.token;
    let ticket = reauth(&env.server, token, PW).await;
    let r = api
        .post(
            "/v1/web/reader",
            json!({"reauth_ticket": ticket, "host": "127.0.0.1", "port": env.sshd.port,
                   "username": env.sshd.user, "root_dir": env.root_dir,
                   "host_key_fingerprint": env.sshd.host_fingerprint}),
            Some(token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let line = r.body["ssh_public_key"].as_str().unwrap();
    assert!(
        line.starts_with("ssh-ed25519 ") && line.contains(" tdrive-web-reader localhost:8094 day-"),
        "{line}"
    );
    env.sshd.authorize(line);
    let r = verify_probe(env, None).await;
    assert_eq!(r.body, json!({"ok": true, "detail": "ok"}));
}

async fn verify_probe(env: &Env, wrong: Option<&str>) -> Resp {
    let probe: [u8; 32] = random();
    let name = format!("probe-{}", tdrive_server::crypto::hex(&random::<16>()));
    std::fs::create_dir_all(env.root()).unwrap();
    std::fs::write(env.root().join(&name), probe).unwrap();
    let hash = wrong.map_or_else(|| b64(&sha256(&probe)), str::to_owned);
    let r = env
        .server
        .api()
        .post(
            "/v1/web/reader/verify",
            json!({"probe_name": name, "probe_sha256": hash}),
            Some(&env.user.first.token),
        )
        .await;
    let _ = std::fs::remove_file(env.root().join(&name));
    r
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed).wrapping_add((i >> 10) as u8))
        .collect()
}

fn header<'a>(r: &'a reqwest::Response, name: &str) -> &'a str {
    r.headers().get(name).map_or("", |v| v.to_str().unwrap())
}

#[tokio::test]
async fn every_class_is_served_with_ranges() {
    let Some(env) = env().await else { return };
    let token = env.user.first.token.clone();
    let blob = pattern(3 * 1024 * 1024 + 17, 1);
    let snap = format!("snapshot-00000000000000000007-{H}");
    env.put(&format!("blobs/01/23/{H}"), &blob);
    env.put(&format!("packs/01/{H}"), b"pack bytes");
    env.put(&format!("thumbs/fe/{H2}"), b"thumb pack");
    env.put(&format!("meta/{snap}"), b"sealed snapshot");

    let r = env.get(&format!("/v1/box/o/blobs/{H}"), Some(&token), None).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(header(&r, "content-type"), "application/octet-stream");
    assert_eq!(header(&r, "accept-ranges"), "bytes");
    assert_eq!(header(&r, "cache-control"), "no-store");
    assert_eq!(header(&r, "x-content-type-options"), "nosniff");
    assert_eq!(header(&r, "cross-origin-resource-policy"), "same-origin");
    assert_eq!(header(&r, "referrer-policy"), "no-referrer");
    assert_eq!(header(&r, "content-length"), blob.len().to_string());
    assert!(r.headers().get("access-control-allow-origin").is_none());
    assert!(r.bytes().await.unwrap().as_ref() == blob.as_slice(), "whole blob");

    for (class, name, body) in [
        ("packs", H, &b"pack bytes"[..]),
        ("thumbs", H2, b"thumb pack"),
        ("meta", snap.as_str(), b"sealed snapshot"),
    ] {
        let r = env.get(&format!("/v1/box/o/{class}/{name}"), Some(&token), None).await;
        assert_eq!(r.status(), StatusCode::OK, "{class}");
        assert_eq!(r.bytes().await.unwrap().as_ref(), body, "{class}");
    }

    let size = blob.len();
    let cases: Vec<(String, usize, usize)> = vec![
        ("bytes=0-0".into(), 0, 0),
        ("bytes=52-1075".into(), 52, 1075),
        (format!("bytes={}-", size - 100), size - 100, size - 1),
        ("bytes=-4096".into(), size - 4096, size - 1),
        (format!("bytes=1000-{}", size * 2), 1000, size - 1),
        ("bytes=1048576-2097151".into(), 1_048_576, 2_097_151),
    ];
    for (range, a, b) in cases {
        let r = env.get(&format!("/v1/box/o/blobs/{H}"), Some(&token), Some(&range)).await;
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT, "{range}");
        assert_eq!(header(&r, "content-range"), format!("bytes {a}-{b}/{size}"), "{range}");
        assert_eq!(header(&r, "content-length"), (b - a + 1).to_string());
        assert!(r.bytes().await.unwrap().as_ref() == &blob[a..=b], "{range}");
    }
    for range in [
        format!("bytes={size}-"),
        format!("bytes={}-{}", size + 5, size + 10),
        "bytes=10-5".into(),
        "bytes=-0".into(),
        "bytes=0-1,5-6".into(),
    ] {
        let r = env.get(&format!("/v1/box/o/blobs/{H}"), Some(&token), Some(&range)).await;
        assert_eq!(r.status(), StatusCode::RANGE_NOT_SATISFIABLE, "{range}");
        assert_eq!(header(&r, "content-range"), format!("bytes */{size}"), "{range}");
    }
    // another unit or bad syntax is ignored: the whole object
    let r = env.get(&format!("/v1/box/o/packs/{H}"), Some(&token), Some("items=0-1")).await;
    assert_eq!(r.status(), StatusCode::OK);
    // an empty object
    env.put(&format!("packs/aa/{}", "a".repeat(32)), b"");
    let r = env.get(&format!("/v1/box/o/packs/{}", "a".repeat(32)), Some(&token), None).await;
    assert_eq!((r.status(), header(&r, "content-length")), (StatusCode::OK, "0"));
    let r = env
        .get(&format!("/v1/box/o/packs/{}", "a".repeat(32)), Some(&token), Some("bytes=0-"))
        .await;
    assert_eq!(r.status(), StatusCode::RANGE_NOT_SATISFIABLE);
}

#[tokio::test]
async fn names_outside_the_grammar_symlinks_and_directories_are_not_found() {
    let Some(env) = env().await else { return };
    let token = env.user.first.token.clone();
    env.put(&format!("packs/01/{H}"), b"ok");
    // files outside the four classes exist on the box, but no name reaches them
    env.put("meta/heads/device-1", b"checkpoint");
    env.put("inbox/upload.bin", b"inbox");
    env.put("secret.txt", b"secret");
    std::fs::write(env.sshd.root.join("outside.txt"), b"outside").unwrap();
    let not_found = [
        "/v1/box/o/blobs/..".to_owned(),
        "/v1/box/o/blobs/%2e%2e".to_owned(),
        "/v1/box/o/packs/..%2f..%2fsecret.txt".to_owned(),
        "/v1/box/o/packs/01%2f0123456789abcdef0123456789abcdef".to_owned(),
        format!("/v1/box/o/packs/{}", H.to_uppercase()),
        format!("/v1/box/o/packs/{}", &H[..31]),
        format!("/v1/box/o/packs/{H}0"),
        format!("/v1/box/o/packs/{H}%00"),
        "/v1/box/o/meta/heads".to_owned(),
        "/v1/box/o/meta/snapshot-1-0123456789abcdef0123456789abcdef".to_owned(),
        format!("/v1/box/o/meta/{H}"),
        format!("/v1/box/o/inbox/{H}"),
        format!("/v1/box/o/shares/{H}"),
        format!("/v1/box/o/Packs/{H}"),
        format!("/v1/box/o/blobs/{H}"), // missing
    ];
    for path in &not_found {
        let r = env.get(path, Some(&token), None).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
    }
    // a symlink to a real file is not followed, a directory is not a file
    let link_target = env.root().join(format!("packs/01/{H}"));
    let link = env.root().join(format!("packs/02/{}", "2".repeat(32)));
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&link_target, &link).unwrap();
    let r = env.get(&format!("/v1/box/o/packs/{}", "2".repeat(32)), Some(&token), None).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND, "symlink");
    let outside = env.root().join(format!("packs/03/{}", "3".repeat(32)));
    std::fs::create_dir_all(outside.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(env.sshd.root.join("outside.txt"), &outside).unwrap();
    let r = env.get(&format!("/v1/box/o/packs/{}", "3".repeat(32)), Some(&token), None).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND, "symlink out of the root");
    std::fs::create_dir_all(env.root().join(format!("packs/04/{}", "4".repeat(32)))).unwrap();
    let r = env.get(&format!("/v1/box/o/packs/{}", "4".repeat(32)), Some(&token), None).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND, "directory");
    let r = env.get(&format!("/v1/box/o/packs/{H}"), Some(&token), None).await;
    assert_eq!(r.status(), StatusCode::OK);
    // HEAD and OPTIONS are refused
    let r = reqwest::Client::new()
        .head(format!("{}/v1/box/o/packs/{H}", env.server.base))
        .header("tdrive-client", "web/0.1.0")
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
    let r = env
        .server
        .api()
        .send(Method::OPTIONS, &format!("/v1/box/o/packs/{H}"), None, Some(&token))
        .await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn viewers_read_and_only_full_devices_manage_the_reader() {
    let Some(env) = env().await else { return };
    let api = env.server.api();
    env.put(&format!("packs/01/{H}"), b"for the viewer");
    let web = env.user.login_viewer(&env.server, "web").await;
    let r = env.get(&format!("/v1/box/o/packs/{H}"), Some(&web.token), None).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.bytes().await.unwrap().as_ref(), b"for the viewer");
    let r = env.get(&format!("/v1/box/o/packs/{H}"), None, None).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = env.get(&format!("/v1/box/o/packs/{H}"), Some("tds1_nope"), None).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // the viewer may see whether web access is on, not change it
    let r = api.get("/v1/web/reader", Some(&web.token)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(
        (r.body["root_dir"].as_str(), r.body["port"].as_u64()),
        (Some(ROOT), Some(u64::from(env.sshd.port)))
    );
    assert!(r.body["verified_at"].is_i64());
    for (method, path) in [
        (Method::POST, "/v1/web/reader"),
        (Method::DELETE, "/v1/web/reader"),
        (Method::POST, "/v1/web/reader/verify"),
    ] {
        let r = api.send(method.clone(), path, Some(json!({})), Some(&web.token)).await;
        assert_eq!(
            (r.status, r.code()),
            (StatusCode::FORBIDDEN, "view_only_device"),
            "{method} {path}"
        );
    }

    // another account's session reads its own (missing) reader, never this box
    let other = User::signup(&env.server, &format!("other-{}@example.org", &uuid()[..8]), PW).await;
    let r = env.get(&format!("/v1/box/o/packs/{H}"), Some(&other.first.token), None).await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let r = api.get("/v1/web/reader", Some(&other.first.token)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn reader_lifecycle_verify_failures_and_removal() {
    let Some(env) = env().await else { return };
    let api = env.server.api();
    let token = env.user.first.token.clone();
    env.put(&format!("packs/01/{H}"), b"x");
    // a wrong probe hash does not verify (the earlier verification stays)
    let r = verify_probe(&env, Some(&b64(&[0u8; 32]))).await;
    assert_eq!(r.body, json!({"ok": false, "detail": "integrity_mismatch"}));
    // bad enable bodies
    let ticket = reauth(&env.server, &token, PW).await;
    for (field, value) in [
        ("root_dir", json!("../x")),
        ("root_dir", json!("/abs")),
        ("root_dir", json!("a//b")),
        ("host_key_fingerprint", json!("MD5:xx")),
        ("username", json!("a b")),
    ] {
        let mut body = json!({"reauth_ticket": ticket, "host": "127.0.0.1", "port": env.sshd.port,
                              "username": env.sshd.user, "root_dir": ROOT,
                              "host_key_fingerprint": env.sshd.host_fingerprint});
        body[field] = value;
        let r = api.post("/v1/web/reader", body, Some(&token)).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{field}: {:?}", r.body);
    }
    // without a valid re-auth ticket
    let r = api
        .post(
            "/v1/web/reader",
            json!({"reauth_ticket": "tdt1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "host": "127.0.0.1",
                   "port": env.sshd.port, "username": env.sshd.user, "root_dir": ROOT,
                   "host_key_fingerprint": env.sshd.host_fingerprint}),
            Some(&token),
        )
        .await;
    assert_eq!((r.status, r.code()), (StatusCode::BAD_REQUEST, "invalid_ticket"), "{:?}", r.body);
    assert_eq!(
        env.get(&format!("/v1/box/o/packs/{H}"), Some(&token), None).await.status(),
        StatusCode::OK
    );

    // a new key resets verification: not served until verified
    let ticket = reauth(&env.server, &token, PW).await;
    let r = api
        .post(
            "/v1/web/reader",
            json!({"reauth_ticket": ticket, "host": "127.0.0.1", "port": env.sshd.port,
                   "username": env.sshd.user, "root_dir": ROOT,
                   "host_key_fingerprint": env.sshd.host_fingerprint}),
            Some(&token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let r2 = env.get(&format!("/v1/box/o/packs/{H}"), Some(&token), None).await;
    assert_eq!(r2.status(), StatusCode::CONFLICT);
    // the new key is not installed yet: verify says auth_failed
    env.sshd.revoke_all();
    let v = verify_probe(&env, None).await;
    assert_eq!(v.body, json!({"ok": false, "detail": "auth_failed"}));
    env.sshd.authorize(r.body["ssh_public_key"].as_str().unwrap());
    assert_eq!(verify_probe(&env, None).await.body["ok"], true);
    assert_eq!(
        env.get(&format!("/v1/box/o/packs/{H}"), Some(&token), None).await.status(),
        StatusCode::OK
    );

    // a removed key on the box: 503 storage_unavailable
    env.sshd.revoke_all();
    let ticket_conns = env.server.state.web.as_ref().unwrap();
    ticket_conns
        .pool
        .drop_account(&tdrive_server::crypto::parse_uuid(&env.user.first.account_id).unwrap())
        .await;
    let r = env.get(&format!("/v1/box/o/packs/{H}"), Some(&token), None).await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(header(&r, "retry-after"), "30");
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["code"], "storage_unavailable");

    // DELETE removes it
    let r = api.delete("/v1/web/reader", Some(&token)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(api.get("/v1/web/reader", Some(&token)).await.status, StatusCode::NOT_FOUND);
    let r = env.get(&format!("/v1/box/o/packs/{H}"), Some(&token), None).await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["code"], "web_access_not_enabled");
}

#[tokio::test]
async fn a_read_only_sub_account_rooted_at_the_storage_root_serves() {
    // The recommended install: a read-only sub-account whose directory is the storage root.
    let Some(env) =
        env_full(|_| {}, SshdOptions { read_only: true, ..SshdOptions::default() }, "").await
    else {
        return;
    };
    let token = env.user.first.token.clone();
    let blob = pattern(200_000, 9);
    env.put(&format!("blobs/01/23/{H}"), &blob);
    let r = env.get(&format!("/v1/box/o/blobs/{H}"), Some(&token), Some("bytes=100-199")).await;
    assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
    assert!(r.bytes().await.unwrap().as_ref() == &blob[100..200]);
}

#[tokio::test]
async fn daily_egress_is_limited_per_account() {
    let Some(env) =
        env_full(|c| c.web_app.egress_per_account_per_day = 1000, SshdOptions::default(), ROOT)
            .await
    else {
        return;
    };
    let token = env.user.first.token.clone();
    env.put(&format!("packs/01/{H}"), &pattern(800, 3));
    let r = env.get(&format!("/v1/box/o/packs/{H}"), Some(&token), None).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.bytes().await.unwrap().len(), 800);
    let r = env.get(&format!("/v1/box/o/packs/{H}"), Some(&token), Some("bytes=0-299")).await;
    assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
    let _ = r.bytes().await;
    let r = env.get(&format!("/v1/box/o/packs/{H}"), Some(&token), None).await;
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(header(&r, "retry-after").parse::<u64>().unwrap() >= 60);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["code"], "box_egress_exceeded");
    // the next UTC day has a new budget
    env.server.clock.advance(86_400);
    let r = env.get(&format!("/v1/box/o/packs/{H}"), Some(&token), Some("bytes=0-9")).await;
    assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
}

#[tokio::test]
async fn a_full_stream_slot_answers_429_until_it_frees() {
    let Some(env) =
        env_full(|c| c.web_app.streams_per_account = 1, SshdOptions::default(), ROOT).await
    else {
        return;
    };
    let token = env.user.first.token.clone();
    env.put(&format!("blobs/01/23/{H}"), &pattern(64 * 1024 * 1024, 5));
    env.put(&format!("packs/01/{H}"), b"small");
    // a large response the client does not read yet holds the account's only slot
    let held = env.get(&format!("/v1/box/o/blobs/{H}"), Some(&token), None).await;
    assert_eq!(held.status(), StatusCode::OK);
    let r = env.get(&format!("/v1/box/o/packs/{H}"), Some(&token), None).await;
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    drop(held);
    // the slot frees once the server notices the client is gone
    let mut ok = false;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if env.get(&format!("/v1/box/o/packs/{H}"), Some(&token), None).await.status()
            == StatusCode::OK
        {
            ok = true;
            break;
        }
    }
    assert!(ok, "the slot was released");
}
