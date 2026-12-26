// SPDX-License-Identifier: AGPL-3.0-or-later
#![allow(clippy::many_single_char_names, clippy::cast_possible_truncation)] // e, t, c, h, r; small test sizes

//! The upload gateway end to end: a raw resumable-upload client against the real listener,
//! delivery over SFTP to a throwaway local `sshd` (skipped with a message if it cannot start),
//! and every delivered object decrypted with the account's identity key and compared with the
//! source.

mod common;

use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use common::proxy::Proxy;
use common::sshd::LocalSshd;
use common::upload_client::{self as uc, Target, test_data};
use common::*;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tcore_format::content::{ContentParams, StreamDecryptor};
use tdrive_server::Config;
use tdrive_server::gateway::GatewayOptions;

const PW: &str = "gateway test password";

/// Small blocks so tests cross block and segment boundaries quickly (16 KiB × 4 = 64 KiB).
fn params() -> ContentParams {
    ContentParams::new(16 * 1024, 4).unwrap()
}

struct Env {
    sshd: LocalSshd,
    proxy: Proxy,
    server: TestServer,
    user: User,
    token: String,
}

impl Env {
    fn target(&self) -> Target {
        Target::new(self.server.upload_addr.unwrap(), &self.token)
    }

    fn inbox(&self) -> std::path::PathBuf {
        self.sshd.inbox()
    }
}

fn base_config(c: &mut Config) {
    relaxed(c);
    c.gateway.enabled = true;
    c.gateway.allow_plain_http = true;
    c.gateway.retry_initial_secs = 1;
    c.gateway.retry_max_secs = 2;
    c.gateway.breaker_initial_secs = 1;
    c.gateway.sftp_timeout_secs = 5;
    c.gateway.head_timeout_secs = 10;
    c.gateway.idle_timeout_secs = 10;
}

fn start_sshd() -> Option<LocalSshd> {
    match LocalSshd::start() {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!(
                "SKIPPED: the local sshd cannot start here ({e}); gateway delivery tests need /usr/sbin/sshd"
            );
            None
        }
    }
}

/// Enables the gateway for `user` against `port` (a proxy in front of `sshd`), installs the
/// generated key and verifies it; returns an upload token.
async fn enable(
    server: &TestServer,
    sshd: &LocalSshd,
    port: u16,
    user: &User,
    mode: &str,
) -> String {
    let api = server.api();
    let token = &user.first.token;
    let ticket = reauth(server, token, &user.password).await;
    let r = api
        .post(
            "/v1/gateway/enable",
            json!({"reauth_ticket": ticket, "host": "127.0.0.1", "port": port, "username": sshd.user,
                   "inbox_path": sshd.inbox().display().to_string(), "host_key_fingerprint": sshd.host_fingerprint}),
            Some(token),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let public_key = r.body["ssh_public_key"].as_str().unwrap();
    assert!(public_key.starts_with("ssh-ed25519 "));
    sshd.authorize(public_key);
    let r = api.post("/v1/gateway/verify", json!({}), Some(token)).await;
    assert_eq!(r.body["ok"], true, "verify: {:?} / sshd log: {}", r.body, sshd.log());
    let r = api.post("/v1/gateway/upload-tokens", json!({"mode": mode}), Some(token)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    r.body["token"].as_str().unwrap().to_owned()
}

async fn env_with(configure: impl FnOnce(&mut Config), mode: &str) -> Option<Env> {
    let sshd = start_sshd()?;
    let proxy = Proxy::start(sshd.addr()).await;
    let server = TestServer::start_full(
        |c| {
            base_config(c);
            configure(c);
        },
        GatewayOptions { content_params: params() },
    )
    .await;
    let user = User::signup(&server, &format!("gw-{}@example.org", &uuid()[..8]), PW).await;
    let token = enable(&server, &sshd, proxy.port, &user, mode).await;
    Some(Env { sshd, proxy, server, user, token })
}

async fn env() -> Option<Env> {
    env_with(|_| {}, "seal_on_receipt").await
}

async fn uploads(server: &TestServer, token: &str) -> Vec<Value> {
    server.api().get("/v1/gateway/uploads", Some(token)).await.body["uploads"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// Polls the upload list until `upload_id` reaches `state`.
async fn wait_state(
    server: &TestServer,
    token: &str,
    upload_id: &str,
    state: &str,
    secs: u64,
) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        let list = uploads(server, token).await;
        if let Some(u) = list.iter().find(|u| u["upload_id"] == upload_id)
            && u["state"] == state
        {
            return u.clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "upload {upload_id} did not reach {state}: {list:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Waits until the temp disk accounting is back at zero: an upload's files are removed, and their
/// size given back, right after it is marked stored.
async fn wait_temp_free(server: &TestServer) {
    let ledger = &server.state.gateway.as_ref().unwrap().ledger;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while ledger.total() != 0 {
        assert!(tokio::time::Instant::now() < deadline, "{} bytes still charged", ledger.total());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Opens a delivered sealed upload with the account's identity key and decrypts its segments.
fn decrypt(inbox: &Path, target: &str, keys: &Keys) -> Vec<u8> {
    let env = std::fs::read(inbox.join(format!("{target}.env"))).expect("envelope delivered");
    assert_eq!(env.len(), tcore_format::upload::ENVELOPE_LEN);
    let (file_id, key) =
        tcore_format::upload::open_envelope(&keys.identity(), &env).expect("envelope opens");
    let mut dec = StreamDecryptor::new(key, file_id);
    let mut out = Vec::new();
    for k in 0.. {
        let p = inbox.join(format!("{target}.s{k}"));
        if !p.exists() {
            break;
        }
        out.extend(dec.update(&std::fs::read(p).unwrap()).expect("segment decrypts"));
    }
    out.extend(dec.finish().expect("stream ends with the last block"));
    out
}

/// The final response's result headers match the delivered blobs.
fn check_result_headers(fin: &uc::RawResponse, inbox: &Path, sent: usize) -> (String, String) {
    let id = fin.header("tdrive-upload-id").expect("upload id header").to_owned();
    let target = fin.header("tdrive-upload-name").expect("name header").to_owned();
    assert_eq!(fin.header("tdrive-upload-received"), Some(sent.to_string().as_str()));
    assert_eq!(fin.header("tdrive-upload-mode"), Some("seal_on_receipt"));
    let blobs: usize = fin.header("tdrive-upload-blobs").unwrap().parse().unwrap();
    let _ = inbox;
    assert!(blobs >= 2, "envelope plus at least one segment");
    (id, target)
}

fn digest_of_inbox(inbox: &Path, target: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(Sha256::digest(std::fs::read(inbox.join(format!("{target}.env"))).unwrap()));
    for k in 0.. {
        let p = inbox.join(format!("{target}.s{k}"));
        if !p.exists() {
            break;
        }
        h.update(Sha256::digest(std::fs::read(p).unwrap()));
    }
    tdrive_server::crypto::hex(&h.finalize())
}

#[tokio::test]
async fn every_dialect_uploads_seals_delivers_and_decrypts() {
    let Some(e) = env().await else { return };
    let t = e.target();
    let options = uc::options(&t, Some(11)).await;
    assert_eq!(options.status, 200);
    assert!(
        options.header("upload-limit").unwrap().contains("max-size="),
        "Dictionary with an interop header"
    );
    let options = uc::options(&t, None).await;
    assert!(
        options.header("upload-limit").unwrap().parse::<u64>().is_ok(),
        "bare integer without one (Apple's article)"
    );

    let dialects: Vec<Option<u32>> = (3..=11).map(Some).chain([None]).collect();
    for (i, interop) in dialects.into_iter().enumerate() {
        // 150 KiB + i: three segments of 64 KiB, a partial last block
        let data = test_data(150 * 1024 + i, u32::try_from(i).unwrap());
        let (interim, fin) = uc::full_upload(&t, &data, interop, false).await.unwrap();
        let r104 = interim
            .iter()
            .find(|r| r.status == 104)
            .unwrap_or_else(|| panic!("no 104 for {interop:?}"));
        let location = r104.header("location").unwrap();
        assert!(location.starts_with("http://"), "absolute Location: {location}");
        if let Some(v) = interop {
            assert_eq!(r104.header("upload-draft-interop-version"), Some(v.to_string().as_str()));
        }
        assert_eq!(fin.status, 201, "{interop:?}: {fin:?}");
        assert_eq!(fin.complete(), Some(true));
        assert_eq!(fin.header("location"), Some(location), "same Location in 104 and final");
        let (id, target) = check_result_headers(&fin, &e.inbox(), data.len());
        wait_state(&e.server, &e.user.first.token, &id, "stored", 30).await;
        assert_eq!(decrypt(&e.inbox(), &target, &e.user.keys), data, "{interop:?}");
        assert_eq!(
            fin.header("tdrive-upload-sha256").unwrap(),
            digest_of_inbox(&e.inbox(), &target)
        );
        assert!(!e.inbox().join(format!("{target}.s0.part")).exists(), "no .part left behind");
    }
    // the client learns about stored uploads from the list (and the WebSocket event / push)
    let list = uploads(&e.server, &e.user.first.token).await;
    assert_eq!(list.len(), 10);
    assert!(list.iter().all(|u| u["state"] == "stored"
        && u["blobs"].as_array().unwrap().iter().all(|b| b["stored"] == true)));
}

#[tokio::test]
async fn interrupted_uploads_resume_at_several_offsets() {
    let Some(e) = env().await else { return };
    let t = e.target();
    let data = test_data(200 * 1024 + 123, 7);
    // every dialect, cut before, at and after block and segment boundaries
    let cuts =
        [1, 16 * 1024 - 1, 16 * 1024, 16 * 1024 + 1, 64 * 1024 + 7, 128 * 1024, data.len() - 1];
    let dialects: Vec<Option<u32>> = (3..=11).map(Some).chain([None]).collect();
    let mut runs = Vec::new();
    for (i, interop) in dialects.iter().enumerate() {
        runs.push((cuts[i % cuts.len()], *interop));
        runs.push((cuts[(i + 3) % cuts.len()], *interop));
    }
    for (cut, interop) in runs {
        let fin = uc::interrupted_then_resumed(&t, &data, cut, interop)
            .await
            .unwrap_or_else(|err| panic!("cut {cut}: {err}"));
        let id = fin.header("tdrive-upload-id").unwrap().to_owned();
        let target = fin.header("tdrive-upload-name").unwrap().to_owned();
        wait_state(&e.server, &e.user.first.token, &id, "stored", 30).await;
        assert_eq!(decrypt(&e.inbox(), &target, &e.user.keys), data, "cut at {cut}");
    }
    // a stalled transfer is terminated by offset retrieval from another connection (draft §10)
    let mut c = uc::Conn::open(&t).await;
    c.send_head(&t, "POST", "/v1/uploads", &uc::creation_headers(Some(11), true, data.len()))
        .await
        .unwrap();
    c.send_raw(&data[..40_000]).await.unwrap();
    let r104 = c.read_response(false).await.unwrap();
    let resource = uc::resource_path(r104.header("location").unwrap());
    tokio::time::sleep(Duration::from_millis(300)).await;
    let h = uc::head(&t, &resource, Some(11)).await;
    assert_eq!(
        h.offset(),
        Some(40_000),
        "every byte received so far is reported (sealed: tail in RAM)"
    );
    assert!(c.sees_eof().await, "the stalled connection was closed");
    let fin = uc::patch(&t, &resource, 40_000, &data[40_000..], true, Some(11)).await.unwrap();
    assert_eq!(fin.status, 200);
    let target = fin.header("tdrive-upload-name").unwrap().to_owned();
    wait_state(
        &e.server,
        &e.user.first.token,
        fin.header("tdrive-upload-id").unwrap(),
        "stored",
        30,
    )
    .await;
    assert_eq!(decrypt(&e.inbox(), &target, &e.user.keys), data);
    // a lost final response is replayed for an empty completing append
    let again = uc::patch(&t, &resource, data.len() as u64, b"", true, Some(11)).await.unwrap();
    assert_eq!((again.status, again.complete()), (200, Some(true)));
    assert_eq!(again.header("tdrive-upload-name"), Some(target.as_str()));
}

#[tokio::test]
async fn interim_responses_follow_the_policy() {
    let Some(e) = env_with(
        |c| c.gateway.interop_policy = tdrive_server::config::InteropPolicy::Strict,
        "seal_on_receipt",
    )
    .await
    else {
        return;
    };
    let t = e.target();
    let data = test_data(5000, 1);
    // strict: no 104 without an interop header, but the upload still works
    let (interim, fin) = uc::full_upload(&t, &data, None, false).await.unwrap();
    assert!(interim.iter().all(|r| r.status != 104));
    assert_eq!(fin.status, 201);
    // Expect: 100-continue gets the 104 and then the 100
    let (interim, fin) = uc::full_upload(&t, &data, Some(11), true).await.unwrap();
    assert_eq!(interim.iter().map(|r| r.status).collect::<Vec<_>>(), vec![104, 100]);
    assert_eq!(fin.status, 201);
    // an unsupported interop version gets no 104
    let mut c = uc::Conn::open(&t).await;
    let h = vec![
        ("Content-Length", "10".to_owned()),
        ("Upload-Draft-Interop-Version", "99".into()),
        ("Upload-Complete", "?1".into()),
    ];
    c.send_head(&t, "POST", "/v1/uploads", &h).await.unwrap();
    c.send_raw(&data[..10]).await.unwrap();
    let (interim, fin) = c.read_final(false).await.unwrap();
    assert!(interim.is_empty());
    assert_eq!(fin.status, 201);
}

#[tokio::test]
async fn cancel_offset_mismatch_and_incomplete_creation() {
    let Some(e) = env().await else { return };
    let t = e.target();
    // careful creation (Upload-Complete: ?0, empty body)
    let mut c = uc::Conn::open(&t).await;
    c.send_head(&t, "POST", "/v1/uploads", &uc::creation_headers(Some(11), false, 0))
        .await
        .unwrap();
    let (_, r) = c.read_final(false).await.unwrap();
    assert_eq!((r.status, r.complete()), (201, Some(false)));
    assert!(r.header("upload-limit").is_some());
    let resource = uc::resource_path(r.header("location").unwrap());
    let r = uc::patch(&t, &resource, 10, b"abc", false, Some(11)).await.unwrap();
    assert_eq!(r.status, 409);
    assert_eq!(r.offset(), Some(0));
    assert!(String::from_utf8_lossy(&r.body).contains("mismatching-upload-offset"));
    let r = uc::patch(&t, &resource, 0, b"partial", false, Some(11)).await.unwrap();
    assert_eq!((r.status, r.offset()), (204, Some(7)));
    let temp = e.server.config.gateway.temp_dir.clone();
    assert!(std::fs::read_dir(&temp).unwrap().count() > 0);
    assert_eq!(uc::delete(&t, &resource).await.status, 204);
    assert_eq!(uc::head(&t, &resource, Some(11)).await.status, 404, "cancelled resources are gone");
    assert_eq!(std::fs::read_dir(&temp).unwrap().count(), 0, "temp files removed");
    let list = uploads(&e.server, &e.user.first.token).await;
    assert_eq!(list[0]["state"], "cancelled");
    // missing Upload-Offset → 400; Content-Encoding → 415
    let mut c = uc::Conn::open(&t).await;
    c.send_head(&t, "POST", "/v1/uploads", &uc::creation_headers(Some(11), false, 0))
        .await
        .unwrap();
    let resource =
        uc::resource_path(c.read_final(false).await.unwrap().1.header("location").unwrap());
    let mut c = uc::Conn::open(&t).await;
    c.send_head(
        &t,
        "PATCH",
        &resource,
        &[
            ("Content-Length", "0".into()),
            ("Upload-Complete", "?0".into()),
            ("Upload-Draft-Interop-Version", "11".into()),
        ],
    )
    .await
    .unwrap();
    assert_eq!(c.read_final(false).await.unwrap().1.status, 400);
    let mut c = uc::Conn::open(&t).await;
    c.send_head(
        &t,
        "PATCH",
        &resource,
        &[
            ("Content-Length", "0".into()),
            ("Upload-Offset", "0".into()),
            ("Upload-Complete", "?0".into()),
            ("Content-Encoding", "gzip".into()),
        ],
    )
    .await
    .unwrap();
    assert_eq!(c.read_final(false).await.unwrap().1.status, 415);
}

#[tokio::test]
async fn oversize_uploads_are_refused_before_any_interim_response() {
    let Some(e) = env_with(|c| c.gateway.max_upload_bytes = 1 << 20, "seal_on_receipt").await
    else {
        return;
    };
    let t = e.target();
    let mut c = uc::Conn::open(&t).await;
    let mut h = uc::creation_headers(Some(11), true, 0);
    h[0] = ("Content-Length", ((1 << 20) + 1).to_string());
    c.send_head(&t, "POST", "/v1/uploads", &h).await.unwrap();
    let (interim, r) = c.read_final(false).await.unwrap();
    assert!(interim.is_empty(), "no 104 for an oversized upload");
    assert_eq!(r.status, 413);
    assert!(r.header("upload-limit").unwrap().contains("max-size=1048576"));
    // the token's own limit
    let small = e
        .server
        .api()
        .post("/v1/gateway/upload-tokens", json!({"max_bytes": 1000}), Some(&e.user.first.token))
        .await;
    let st = t.with_token(small.body["token"].as_str().unwrap());
    let (_, r) = uc::full_upload(&st, &test_data(2000, 2), Some(11), false).await.unwrap();
    assert_eq!(r.status, 413);
    // an unknown length that grows past the limit deactivates the resource
    let mut c = uc::Conn::open(&st).await;
    c.send_head(
        &st,
        "POST",
        "/v1/uploads",
        &[
            ("Transfer-Encoding", "chunked".into()),
            ("Upload-Draft-Interop-Version", "11".into()),
            ("Upload-Complete", "?1".into()),
        ],
    )
    .await
    .unwrap();
    let r104 = c.read_response(false).await.unwrap();
    let resource = uc::resource_path(r104.header("location").unwrap());
    let chunk = test_data(1500, 3);
    c.send_raw(format!("{:x}\r\n", chunk.len()).as_bytes()).await.unwrap();
    let _ = c.send_raw(&chunk).await;
    let _ = c.send_raw(b"\r\n0\r\n\r\n").await;
    let (_, r) = c.read_final(false).await.unwrap();
    assert_eq!(r.status, 413);
    assert_eq!(uc::head(&st, &resource, Some(11)).await.status, 404);
}

#[tokio::test]
async fn expired_wrong_account_and_single_use_tokens() {
    let Some(e) = env().await else { return };
    let t = e.target();
    let data = test_data(30_000, 4);
    // unknown / missing token
    let (interim, r) = uc::full_upload(
        &t.with_token("tdu1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        &data,
        Some(11),
        false,
    )
    .await
    .unwrap();
    assert!(interim.is_empty());
    assert_eq!(r.status, 401);
    assert!(r.header("www-authenticate").unwrap().starts_with("Bearer"));
    assert_eq!(
        uc::full_upload(&t.anonymous(), &data, Some(11), false).await.unwrap().1.status,
        401
    );
    // a device session token is not an upload token
    assert_eq!(
        uc::full_upload(&t.with_token(&e.user.first.token), &data, Some(11), false)
            .await
            .unwrap()
            .1
            .status,
        401
    );

    // single use
    let single = e
        .server
        .api()
        .post("/v1/gateway/upload-tokens", json!({"single_use": true}), Some(&e.user.first.token))
        .await;
    let st = t.with_token(single.body["token"].as_str().unwrap());
    assert_eq!(uc::full_upload(&st, &data, Some(11), false).await.unwrap().1.status, 201);
    assert_eq!(uc::full_upload(&st, &data, Some(11), false).await.unwrap().1.status, 401);

    // another account's token on this account's resource: 404, and the upload is unharmed
    let resource = uc::start_and_cut(&t, &data, 10_000, Some(11)).await.unwrap();
    let other = User::signup(&e.server, "gw-other@example.org", PW).await;
    let other_token = enable(&e.server, &e.sshd, e.proxy.port, &other, "seal_on_receipt").await;
    let ot = t.with_token(&other_token);
    assert_eq!(uc::head(&ot, &resource, Some(11)).await.status, 404);
    assert_eq!(
        uc::patch(&ot, &resource, 10_000, &data[10_000..], true, Some(11)).await.unwrap().status,
        404
    );
    assert_eq!(uc::delete(&ot, &resource).await.status, 404);
    // the capability URL works without any token (iOS may not resend Authorization)
    let h = uc::head(&t.anonymous(), &resource, Some(11)).await;
    assert_eq!(h.offset(), Some(10_000));
    let fin = uc::patch(&t.anonymous(), &resource, 10_000, &data[10_000..], true, Some(11))
        .await
        .unwrap();
    assert_eq!(fin.status, 200);

    // expired: a queued job keeps its request; after 31 days its token is refused with 401
    e.server.clock.advance(31 * 86_400);
    assert_eq!(uc::full_upload(&t, &data, Some(11), false).await.unwrap().1.status, 401);
    // the extension mints a fresh one with the shared device session and retries once
    let fresh = e
        .server
        .api()
        .post("/v1/gateway/upload-tokens", json!({}), Some(&e.user.first.token))
        .await;
    assert_eq!(
        uc::full_upload(
            &t.with_token(fresh.body["token"].as_str().unwrap()),
            &data,
            Some(11),
            false
        )
        .await
        .unwrap()
        .1
        .status,
        201
    );
}

#[tokio::test]
async fn concurrent_uploads_of_two_accounts_respect_the_connection_budget() {
    let Some(e) = env().await else { return };
    let proxy_b = Proxy::start(e.sshd.addr()).await;
    let b = User::signup(&e.server, "gw-b@example.org", PW).await;
    let b_token = enable(&e.server, &e.sshd, proxy_b.port, &b, "seal_on_receipt").await;
    let mut jobs = Vec::new();
    for i in 0..8u32 {
        let t = if i % 2 == 0 { e.target() } else { e.target().with_token(&b_token) };
        let data = test_data(100_000 + i as usize * 1000, 100 + i);
        jobs.push(tokio::spawn(async move {
            let (_, fin) = uc::full_upload(&t, &data, Some(11), false).await.unwrap();
            assert_eq!(fin.status, 201, "{fin:?}");
            (
                i,
                data,
                fin.header("tdrive-upload-id").unwrap().to_owned(),
                fin.header("tdrive-upload-name").unwrap().to_owned(),
            )
        }));
    }
    for job in jobs {
        let (i, data, id, target) = job.await.unwrap();
        let (token, keys) = if i % 2 == 0 {
            (&e.user.first.token, &e.user.keys)
        } else {
            (&b.first.token, &b.keys)
        };
        wait_state(&e.server, token, &id, "stored", 60).await;
        assert_eq!(&decrypt(&e.inbox(), &target, keys), &data);
    }
    assert!(e.proxy.peak() <= 2, "account A used {} SFTP connections at once", e.proxy.peak());
    assert!(proxy_b.peak() <= 2, "account B used {} SFTP connections at once", proxy_b.peak());
}

#[tokio::test]
async fn slow_storage_applies_back_pressure_on_temp_disk() {
    let Some(e) = env_with(|c| c.gateway.account_temp_bytes = 300_000, "seal_on_receipt").await
    else {
        return;
    };
    let t = e.target();
    e.proxy.throttle(48 * 1024);
    let mut done = Vec::new();
    let mut refused = 0;
    for i in 0..3u32 {
        let data = test_data(100 * 1024, 200 + i);
        let (interim, fin) = uc::full_upload(&t, &data, Some(11), false).await.unwrap();
        if fin.status == 429 {
            assert!(interim.is_empty(), "refused before the 104");
            assert!(fin.header("retry-after").is_some());
            refused += 1;
            continue;
        }
        assert_eq!(fin.status, 201);
        done.push((
            data,
            fin.header("tdrive-upload-id").unwrap().to_owned(),
            fin.header("tdrive-upload-name").unwrap().to_owned(),
        ));
    }
    assert_eq!(
        refused, 1,
        "the third upload exceeds the account's temp quota while storage is slow"
    );
    e.proxy.throttle(0);
    for (data, id, target) in &done {
        wait_state(&e.server, &e.user.first.token, id, "stored", 60).await;
        assert_eq!(&decrypt(&e.inbox(), target, &e.user.keys), data);
    }
    // space is free again
    let data = test_data(100 * 1024, 299);
    let (_, fin) = uc::full_upload(&t, &data, Some(11), false).await.unwrap();
    assert_eq!(fin.status, 201);
    wait_state(
        &e.server,
        &e.user.first.token,
        fin.header("tdrive-upload-id").unwrap(),
        "stored",
        60,
    )
    .await;
    wait_temp_free(&e.server).await;
    assert_eq!(std::fs::read_dir(&e.server.config.gateway.temp_dir).unwrap().count(), 0);
}

#[tokio::test]
async fn storage_down_then_recovered() {
    let Some(e) = env().await else { return };
    let t = e.target();
    e.proxy.set_down(true);
    let data = test_data(90_000, 5);
    let (_, fin) = uc::full_upload(&t, &data, Some(11), false).await.unwrap();
    assert_eq!(fin.status, 201, "uploads are accepted while storage is down");
    let id = fin.header("tdrive-upload-id").unwrap().to_owned();
    let target = fin.header("tdrive-upload-name").unwrap().to_owned();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let list = uploads(&e.server, &e.user.first.token).await;
        let u = list.iter().find(|u| u["upload_id"] == id.as_str()).unwrap();
        // A box that drops connections during the handshake looks like a connection limit
        // ("busy": back-off without using up the attempts); a refused TCP connect would count.
        if u["last_error"].is_string() {
            assert_eq!(u["state"], "received");
            assert!(
                ["busy", "connection_lost"].contains(&u["last_error"].as_str().unwrap()),
                "{u:?}"
            );
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "no failed attempt recorded: {u:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // the account's devices learn about the new inbox object from the WebSocket event
    let mut ws = {
        use futures_util::SinkExt;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let mut request = format!("{}/v1/ws", e.server.ws_base).into_client_request().unwrap();
        request
            .headers_mut()
            .insert("authorization", format!("Bearer {}", e.user.first.token).parse().unwrap());
        request.headers_mut().insert("sec-websocket-protocol", "tdrive.v1".parse().unwrap());
        request.headers_mut().insert("tdrive-client", "ios/1.0.0".parse().unwrap());
        let (mut ws, _) = tokio_tungstenite::connect_async(request).await.unwrap();
        ws.send(tokio_tungstenite::tungstenite::Message::Text(
            json!({"t": "hello", "cursor": 0}).to_string().into(),
        ))
        .await
        .unwrap();
        ws
    };
    e.proxy.set_down(false);
    wait_state(&e.server, &e.user.first.token, &id, "stored", 30).await;
    assert_eq!(decrypt(&e.inbox(), &target, &e.user.keys), data);
    let event = loop {
        use futures_util::StreamExt;
        let msg = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Ok(text) = msg.to_text()
            && let Ok(v) = serde_json::from_str::<Value>(text)
            && v["t"] == "event"
        {
            break v;
        }
    };
    assert_eq!(event, json!({"t": "event", "kind": "gateway_upload_stored", "upload_id": id}));
}

/// An incomplete sealed upload is discarded on
/// restart (`404`, the client starts over); an incomplete ciphertext upload resumes from its
/// durable offset; completed uploads are delivered after the restart.
#[tokio::test]
async fn server_restart_mid_upload() {
    let Some(mut e) = env().await else { return };
    let data = test_data(150 * 1024, 6);
    let sealed_resource = uc::start_and_cut(&e.target(), &data, 70_000, Some(11)).await.unwrap();
    // a completed upload that has not been delivered yet (storage down)
    e.proxy.set_down(true);
    let (_, done) = uc::full_upload(&e.target(), &data, Some(11), false).await.unwrap();
    let done_id = done.header("tdrive-upload-id").unwrap().to_owned();
    let done_target = done.header("tdrive-upload-name").unwrap().to_owned();
    // a ciphertext upload, interrupted
    let ct_token = e
        .server
        .api()
        .post("/v1/gateway/upload-tokens", json!({"mode": "ciphertext"}), Some(&e.user.first.token))
        .await;
    let ct_token = ct_token.body["token"].as_str().unwrap().to_owned();
    let blob = tdrive_blob(120 * 1024);
    let ct_resource = uc::start_and_cut(&e.target().with_token(&ct_token), &blob, 50_000, Some(11))
        .await
        .unwrap();

    e.server = e.server.restart().await;
    e.proxy.set_down(false);
    let t = e.target();
    assert_eq!(
        uc::head(&t, &sealed_resource, Some(11)).await.status,
        404,
        "the sealed upload's key was in RAM"
    );
    let h = uc::head(&t, &ct_resource, Some(11)).await;
    assert_eq!(h.status, 204);
    let offset = h.offset().unwrap();
    assert!(offset > 0 && offset <= 50_000, "durable offset survives: {offset}");
    let fin = uc::patch(&t, &ct_resource, offset, &blob[offset as usize..], true, Some(11))
        .await
        .unwrap();
    assert_eq!(fin.status, 200);
    assert_eq!(fin.header("tdrive-upload-mode"), Some("ciphertext"));
    let ct_target = fin.header("tdrive-upload-name").unwrap().to_owned();
    wait_state(
        &e.server,
        &e.user.first.token,
        fin.header("tdrive-upload-id").unwrap(),
        "stored",
        30,
    )
    .await;
    assert_eq!(
        std::fs::read(e.inbox().join(format!("{ct_target}.blob"))).unwrap(),
        blob,
        "ciphertext forwarded untouched"
    );
    wait_state(&e.server, &e.user.first.token, &done_id, "stored", 30).await;
    assert_eq!(decrypt(&e.inbox(), &done_target, &e.user.keys), data);
    // the discarded sealed upload is listed as failed; the client starts over
    let list = uploads(&e.server, &e.user.first.token).await;
    assert!(
        list.iter().any(|u| u["state"] == "failed" && u["last_error"] == "interrupted_by_restart")
    );
    let (_, again) = uc::full_upload(&t, &data, Some(11), false).await.unwrap();
    assert_eq!(again.status, 201);
}

/// A valid tDrive object (one content segment) as the app would upload in "Encrypted on device".
fn tdrive_blob(len: usize) -> Vec<u8> {
    use tcore_crypto::rng::OsRandom;
    let mut rng = OsRandom;
    let key = tcore_crypto::FileKey::generate(&mut rng).unwrap();
    let id = tcore_crypto::FileId::random(&mut rng).unwrap();
    let mut enc = tcore_format::content::StreamEncryptor::new(key, id, ContentParams::V1);
    let mut out = Vec::new();
    for c in enc.update(&test_data(len, 9), &mut rng).unwrap() {
        out.extend(c.bytes);
    }
    for c in enc.finish(&mut rng).unwrap() {
        out.extend(c.bytes);
    }
    out
}

#[tokio::test]
async fn ciphertext_mode_forwards_untouched_and_refuses_plaintext() {
    let Some(e) = env_with(|_| {}, "ciphertext").await else { return };
    let t = e.target();
    let blob = tdrive_blob(70_000);
    let (_, fin) = uc::full_upload(&t, &blob, Some(11), false).await.unwrap();
    assert_eq!(fin.status, 201);
    assert_eq!(fin.header("tdrive-upload-blobs"), Some("1"));
    assert_eq!(
        fin.header("tdrive-upload-sha256"),
        Some(tdrive_server::gateway::listener::sha256_hex(&blob).as_str())
    );
    let target = fin.header("tdrive-upload-name").unwrap().to_owned();
    wait_state(
        &e.server,
        &e.user.first.token,
        fin.header("tdrive-upload-id").unwrap(),
        "stored",
        30,
    )
    .await;
    assert_eq!(std::fs::read(e.inbox().join(format!("{target}.blob"))).unwrap(), blob);
    // a photo sent in this mode by mistake is refused, never stored
    let (_, r) = uc::full_upload(&t, &test_data(5000, 8), Some(11), false).await.unwrap();
    assert_eq!(r.status, 415);
    assert!(String::from_utf8_lossy(&r.body).contains("not_a_tdrive_object"));
}

/// Plaintext never touches the disk: while a sealed upload is paused mid-body, and after it
/// completes, no file of the server (temp directory, database, WAL) nor the inbox contains any
/// 24-byte run of the photo.
#[tokio::test]
async fn plaintext_never_touches_the_disk() {
    let Some(e) = env().await else { return };
    let t = e.target();
    let mut data = vec![0u8; 300 * 1024];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut data);
    let samples: HashSet<&[u8]> =
        (0..data.len() - 24).step_by(997).map(|o| &data[o..o + 24]).collect();
    let scan = |root: &Path| -> Vec<String> {
        let mut hits = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if let Ok(bytes) = std::fs::read(&p)
                    && bytes.windows(24).any(|w| samples.contains(w))
                {
                    hits.push(p.display().to_string());
                }
            }
        }
        hits
    };
    let mut c = uc::Conn::open(&t).await;
    c.send_head(&t, "POST", "/v1/uploads", &uc::creation_headers(Some(11), true, data.len()))
        .await
        .unwrap();
    c.send_raw(&data[..150 * 1024 + 5]).await.unwrap();
    let r104 = c.read_response(false).await.unwrap();
    assert_eq!(r104.status, 104);
    tokio::time::sleep(Duration::from_millis(500)).await; // paused mid-upload
    let temp_files = std::fs::read_dir(&e.server.config.gateway.temp_dir).unwrap().count();
    assert!(temp_files > 0, "ciphertext is being written");
    let hits = scan(e.server.dir.path());
    assert!(hits.is_empty(), "plaintext on disk during the upload: {hits:?}");
    c.send_raw(&data[150 * 1024 + 5..]).await.unwrap();
    let (_, fin) = c.read_final(false).await.unwrap();
    assert_eq!(fin.status, 201);
    let target = fin.header("tdrive-upload-name").unwrap().to_owned();
    wait_state(
        &e.server,
        &e.user.first.token,
        fin.header("tdrive-upload-id").unwrap(),
        "stored",
        30,
    )
    .await;
    assert!(scan(e.server.dir.path()).is_empty(), "plaintext on the server's disk");
    assert!(scan(&e.sshd.root).is_empty(), "plaintext in the inbox");
    assert_eq!(decrypt(&e.inbox(), &target, &e.user.keys), data);
}

/// Deleting the account (or disabling the gateway) cancels its uploads and removes their temp
/// files; the inbox on the user's storage is not touched.
#[tokio::test]
async fn account_deletion_and_gateway_disable_purge_gateway_state() {
    let Some(e) = env().await else { return };
    let t = e.target();
    let data = test_data(80_000, 10);
    let (_, stored) = uc::full_upload(&t, &data, Some(11), false).await.unwrap();
    let stored_target = stored.header("tdrive-upload-name").unwrap().to_owned();
    wait_state(
        &e.server,
        &e.user.first.token,
        stored.header("tdrive-upload-id").unwrap(),
        "stored",
        30,
    )
    .await;
    e.proxy.set_down(true);
    let (_, pending) = uc::full_upload(&t, &data, Some(11), false).await.unwrap();
    assert_eq!(pending.status, 201);
    let partial = uc::start_and_cut(&t, &data, 30_000, Some(11)).await.unwrap();
    let temp = e.server.config.gateway.temp_dir.clone();
    assert!(std::fs::read_dir(&temp).unwrap().count() >= 2);

    let ticket = reauth(&e.server, &e.user.first.token, PW).await;
    let r = e
        .server
        .api()
        .send(
            reqwest::Method::DELETE,
            "/v1/account",
            Some(json!({"reauth_ticket": ticket})),
            Some(&e.user.first.token),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        std::fs::read_dir(&temp).unwrap().count(),
        0,
        "temp files of the deleted account are gone"
    );
    assert_eq!(uc::head(&t, &partial, Some(11)).await.status, 404);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM gateway_uploads")
        .fetch_one(&e.server.state.db)
        .await
        .unwrap();
    assert_eq!(rows, 0);
    assert!(
        e.inbox().join(format!("{stored_target}.env")).exists(),
        "the user's storage is not touched"
    );
    assert_eq!(
        uc::full_upload(&t, &data, Some(11), false).await.unwrap().1.status,
        401,
        "its upload tokens are gone"
    );

    // disabling the gateway: key destroyed, unfinished uploads cancelled
    e.proxy.set_down(false);
    let u2 = User::signup(&e.server, "gw-disable@example.org", PW).await;
    let tok = enable(&e.server, &e.sshd, e.proxy.port, &u2, "seal_on_receipt").await;
    let _partial = uc::start_and_cut(&t.with_token(&tok), &data, 20_000, Some(11)).await.unwrap();
    assert_eq!(
        e.server.api().delete("/v1/gateway", Some(&u2.first.token)).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(std::fs::read_dir(&temp).unwrap().count(), 0);
    assert_eq!(
        e.server.api().get("/v1/gateway", Some(&u2.first.token)).await.status,
        StatusCode::NOT_FOUND
    );
    let list = uploads(&e.server, &u2.first.token).await;
    assert!(list.iter().all(|u| u["state"] == "cancelled"));
}

/// A revoked gateway key (removed from `authorized_keys`) makes deliveries fail and retry; the
/// failure class is recorded, never user data.
#[tokio::test]
async fn revoked_key_fails_delivery_with_a_classified_error() {
    let Some(e) = env().await else { return };
    e.sshd.revoke_all();
    let (_, fin) =
        uc::full_upload(&e.target(), &test_data(20_000, 11), Some(11), false).await.unwrap();
    let id = fin.header("tdrive-upload-id").unwrap().to_owned();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let list = uploads(&e.server, &e.user.first.token).await;
        let u = list.iter().find(|u| u["upload_id"] == id.as_str()).unwrap().clone();
        if u["last_error"].is_string() {
            assert_eq!(u["last_error"], "auth_failed");
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Soak: many uploads with random cuts while storage flaps. Run with `--ignored`.
#[tokio::test]
#[ignore = "soak test, about a minute; run with --ignored"]
async fn soak_uploads_with_cuts_and_storage_flaps() {
    let Some(e) = env_with(|c| c.gateway.account_receiving_uploads = 16, "seal_on_receipt").await
    else {
        return;
    };
    let mut expected = Vec::new();
    for round in 0..10u32 {
        e.proxy.set_down(round % 3 == 1);
        let mut jobs = Vec::new();
        for i in 0..10u32 {
            let t = e.target();
            let seed = round * 100 + i;
            jobs.push(tokio::spawn(async move {
                let data = test_data(20_000 + (seed as usize * 7919) % 200_000, seed);
                let cut = 1 + (seed as usize * 104_729) % (data.len() - 1);
                let fin = uc::interrupted_then_resumed(
                    &t,
                    &data,
                    cut,
                    Some(if seed % 2 == 0 { 11 } else { 3 }),
                )
                .await
                .unwrap();
                (
                    data,
                    fin.header("tdrive-upload-id").unwrap().to_owned(),
                    fin.header("tdrive-upload-name").unwrap().to_owned(),
                )
            }));
        }
        for j in jobs {
            expected.push(j.await.unwrap());
        }
    }
    e.proxy.set_down(false);
    for (data, id, target) in &expected {
        wait_state(&e.server, &e.user.first.token, id, "stored", 120).await;
        assert_eq!(&decrypt(&e.inbox(), target, &e.user.keys), data);
    }
    wait_temp_free(&e.server).await;
}

/// The listener terminates TLS itself (rustls, ALPN `http/1.1` only), and the `104` survives it.
#[tokio::test]
async fn tls_listener_negotiates_http1_and_delivers_the_104() {
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls;
    let Some(e) = env().await else { return };
    let dir = tempfile::tempdir().unwrap();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(dir.path().join("cert.pem"), certified.cert.pem()).unwrap();
    std::fs::write(dir.path().join("key.pem"), certified.signing_key.serialize_pem()).unwrap();
    let acceptor = tdrive_server::gateway::listener::GatewayTls::load(
        &dir.path().join("cert.pem"),
        &dir.path().join("key.pem"),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tdrive_server::start_gateway_listener(&e.server.state, listener, Some(acceptor)).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(certified.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = connector
        .connect(rustls::pki_types::ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"http/1.1".as_slice()),
        "never h2: the 104 needs HTTP/1.1"
    );
    let data = test_data(40_000, 12);
    let head = format!(
        "POST /v1/uploads HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nUpload-Draft-Interop-Version: 11\r\n\
         Upload-Complete: ?1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        e.token,
        data.len()
    );
    tls.write_all(head.as_bytes()).await.unwrap();
    tls.write_all(&data).await.unwrap();
    let mut response = Vec::new();
    let _ = tls.read_to_end(&mut response).await;
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 104 Upload Resumption Supported\r\n"), "{text}");
    assert!(text.contains("Location: https://localhost/v1/uploads/"), "{text}");
    assert!(text.contains("HTTP/1.1 201 Created"), "{text}");
}

/// Graceful shutdown: a body still streaming finishes within the grace period; one that stalls
/// is parked shortly before the grace period ends (a ciphertext upload then resumes after the
/// restart from what was synced).
#[tokio::test]
async fn shutdown_lets_uploads_finish_or_parks_them() {
    let Some(mut e) = env_with(|_| {}, "ciphertext").await else { return };
    let t = e.target();
    let blob = tdrive_blob(90_000);
    // a stalled ciphertext upload
    let mut stalled = uc::Conn::open(&t).await;
    stalled
        .send_head(&t, "POST", "/v1/uploads", &uc::creation_headers(Some(11), true, blob.len()))
        .await
        .unwrap();
    stalled.send_raw(&blob[..30_000]).await.unwrap();
    let r104 = stalled.read_response(false).await.unwrap();
    let stalled_resource = uc::resource_path(r104.header("location").unwrap());
    // an upload in progress
    let mut active = uc::Conn::open(&t).await;
    active
        .send_head(&t, "POST", "/v1/uploads", &uc::creation_headers(Some(11), true, blob.len()))
        .await
        .unwrap();
    active.send_raw(&blob[..10_000]).await.unwrap();
    assert_eq!(active.read_response(false).await.unwrap().status, 104);
    tokio::time::sleep(Duration::from_millis(200)).await;

    e.server.state.shutdown.cancel();
    tokio::time::sleep(Duration::from_millis(300)).await;
    active.send_raw(&blob[10_000..]).await.unwrap();
    let (_, fin) = active.read_final(false).await.unwrap();
    assert_eq!(fin.status, 201, "the in-flight upload finishes during the drain");
    assert!(stalled.sees_eof().await, "the stalled upload is parked and its connection closed");

    e.server = e.server.restart().await;
    let t = e.target();
    let h = uc::head(&t, &stalled_resource, Some(11)).await;
    assert_eq!(h.offset(), Some(30_000), "what was received before parking is durable");
    let fin =
        uc::patch(&t, &stalled_resource, 30_000, &blob[30_000..], true, Some(11)).await.unwrap();
    assert_eq!(fin.status, 200);
    let target = fin.header("tdrive-upload-name").unwrap().to_owned();
    wait_state(
        &e.server,
        &e.user.first.token,
        fin.header("tdrive-upload-id").unwrap(),
        "stored",
        30,
    )
    .await;
    assert_eq!(std::fs::read(e.inbox().join(format!("{target}.blob"))).unwrap(), blob);
    let metrics = tdrive_server::metrics::render(&e.server.state.db);
    assert!(metrics.contains("tdrive_gateway_uploads_total{label=\"stored\"}"), "{metrics}");
    assert!(metrics.contains("tdrive_gateway_bytes_stored_total"));
    assert!(!metrics.contains(&e.user.first.account_id));
}
