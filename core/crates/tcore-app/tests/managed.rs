// SPDX-License-Identifier: Apache-2.0
//! Managed storage through the facade: the real server binary with managed storage
//! switched on, a local `sshd` as the slot's sub-account, and a small HTTP proxy in front of the
//! server that answers the claim and status endpoints itself.
//!
//! Why the proxy: a slot is provisioned by the server over SSH with the sub-account's password,
//! and the local `sshd` has no password login (the server's own tests use an in-process hook for
//! that, which the binary does not have). So the server's real answers are used for everything
//! it can give here — `/v1/meta`, "no slot", unknown and malformed invite codes, sign-up and the
//! sealed storage connection — and the proxy plays a server that has a slot for this account
//! (claim, complete, status) with the exact wire shapes of `server/src/managed/api.rs`.
//!
//! Skipped with a message (and passing) when the local `sshd` cannot start.

#![allow(clippy::too_many_lines, reason = "one scenario per test")]

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{
    TestServer, content, device, email, eventually, location, scratch, sign_up, sshd, sshd_in_root,
};
use tcore_app::{AccountState, AppError, ManagedRefusal, NodeId, Problem, SharedAlbumStorage};
use tcore_store::sftp::{KeyInstallAuth, SftpKey, install_public_key};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PW: &str = "correct horse battery staple";
const GIB: u64 = 1 << 30;

// ---------------------------------------------------------------------------------------------
// the proxy

/// Canned answers (status, JSON body) for the managed-storage endpoints; `None` forwards the
/// request to the real server.
#[derive(Default)]
struct Fake {
    claim: Option<(u16, String)>,
    complete: Option<(u16, String)>,
    status: Option<(u16, String)>,
    /// Bodies of the claims the proxy answered.
    claims: Vec<String>,
    completes: usize,
    /// Answers `/v1/spaces/box-key` (`GET`) and `…/managed` (`POST`), by method.
    box_key: Option<BoxKey>,
}

type BoxKey = Box<dyn FnMut(&str) -> (u16, String) + Send>;

type Shared = Arc<Mutex<Fake>>;

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

async fn serve(mut c: TcpStream, upstream: u16, fake: Shared) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let head_end = loop {
        let mut chunk = [0u8; 8192];
        let n = c.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut first = head.split(' ');
    let (method, path) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    let canned = {
        let mut f = fake.lock().unwrap();
        match (method, path) {
            ("GET", "/v1/spaces/box-key") | ("POST", "/v1/spaces/box-key/managed") => {
                f.box_key.as_mut().map(|answer| answer(method))
            }
            ("POST", "/v1/managed-storage/claim") => f.claim.clone(),
            ("POST", "/v1/managed-storage/claim/complete") => f.complete.clone(),
            ("GET", "/v1/managed-storage") => f.status.clone(),
            _ => None,
        }
    };
    if let Some((status, body)) = canned {
        let length: usize =
            header(&head, "content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
        while buf.len() < head_end + length {
            let mut chunk = [0u8; 8192];
            let n = c.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        {
            let mut f = fake.lock().unwrap();
            match path {
                "/v1/managed-storage/claim" => {
                    f.claims.push(String::from_utf8_lossy(&buf[head_end..]).into_owned());
                }
                "/v1/managed-storage/claim/complete" => f.completes += 1,
                _ => {}
            }
        }
        let response = if status == 204 {
            "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_owned()
        } else {
            let kind = if status < 300 { "application/json" } else { "application/problem+json" };
            format!(
                "HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        c.write_all(response.as_bytes()).await?;
        c.shutdown().await?;
        return Ok(());
    }
    // Forwarded: one request per connection (the server closes after answering), so every
    // request passes the switch above. WebSocket upgrades keep their headers.
    let mut up = TcpStream::connect(("127.0.0.1", upstream)).await?;
    let head = if header(&head, "upgrade").is_some() {
        head
    } else {
        let mut lines: Vec<&str> = head
            .trim_end_matches("\r\n")
            .split("\r\n")
            .filter(|l| !l.to_ascii_lowercase().starts_with("connection:"))
            .collect();
        lines.push("Connection: close");
        format!("{}\r\n\r\n", lines.join("\r\n"))
    };
    up.write_all(head.as_bytes()).await?;
    up.write_all(&buf[head_end..]).await?;
    tokio::io::copy_bidirectional(&mut c, &mut up).await?;
    Ok(())
}

async fn proxy(upstream: u16, fake: Shared) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((c, _)) = listener.accept().await {
            tokio::spawn(serve(c, upstream, fake.clone()));
        }
    });
    format!("http://127.0.0.1:{port}")
}

fn problem(status: u16, code: &str) -> (u16, String) {
    (status, format!(r#"{{"type":"about:blank","title":"x","status":{status},"code":"{code}"}}"#))
}

fn status_json(quota: u64, used: Option<u64>, over: bool, readonly: bool) -> (u16, String) {
    let used = used.map_or("null".to_owned(), |u| u.to_string());
    let measured = if used == "null" { "null" } else { r#""2026-12-18T10:00:00Z""# };
    (
        200,
        format!(
            r#"{{"slot_id":"0b6f8a52-0d7b-4c8e-9f55-1c3c2b6c9a10","quota_bytes":{quota},
                "used_bytes":{used},"measured_at":{measured},"over_quota":{over},"readonly":{readonly}}}"#
        ),
    )
}

/// The server with managed storage switched on (a Hetzner API that is never reached: nothing
/// here provisions a slot).
async fn managed_server() -> TestServer {
    let secrets = scratch("managed-secrets");
    let token = secrets.join("hetzner.token");
    std::fs::write(&token, "test-token-0123456789\n").unwrap();
    let token = token.display().to_string();
    TestServer::start_with(&[
        ("TDRIVE_MANAGED_STORAGE__ENABLED", "true"),
        ("TDRIVE_MANAGED_STORAGE__STORAGE_BOX_ID", "42"),
        ("TDRIVE_MANAGED_STORAGE__HETZNER_TOKEN_FILE", &token),
        ("TDRIVE_MANAGED_STORAGE__HETZNER_API_BASE", "http://127.0.0.1:9/v1"),
    ])
    .await
}

fn set_mode_below(dir: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                if e.path().is_dir() {
                    stack.push(e.path());
                }
            }
        }
        let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode));
    }
}

// ---------------------------------------------------------------------------------------------
// tests

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invite_connects_managed_storage_with_its_quota() {
    let Some(sshd) = sshd() else { return };
    let server = managed_server().await;
    let fake: Shared = Arc::default();
    let url = proxy(server.port, fake.clone()).await;
    let a = device(&url, "managed", false).await;

    // --- before sign-in: the server says it offers managed storage
    assert!(a.profile.server_offers_managed_storage().await.unwrap());
    sign_up(&server, &a, &email(), PW).await;
    assert_eq!(a.profile.status().account, AccountState::NeedsStorage);

    // --- the real server: no slot, wrong and malformed codes
    assert_eq!(a.profile.managed_storage_status(true).await.unwrap(), None);
    for code in ["TDM-0000-0000-0000", "not an invite code"] {
        assert_eq!(
            a.profile.claim_managed_storage(code).await.unwrap_err(),
            AppError::ManagedStorage(ManagedRefusal::InviteInvalid),
            "{code}"
        );
    }
    assert!(matches!(
        a.profile.claim_managed_storage("   ").await.unwrap_err(),
        AppError::InvalidInput(_)
    ));

    // --- a slot for this account: the local sshd as the sub-account. On a Storage Box the
    // server reports the home `.` (the login directory) and the drive folder is relative to it;
    // the local sshd runs commands in the user's real home, so relative folders do not work
    // here. Its home is therefore absolute (as with the server's own test hook), and the
    // folders above the account's drive folder exist (on a box the relative path is created).
    // It has no password login.
    let home = std::fs::canonicalize(sshd.root()).unwrap().display().to_string();
    let (account, _) = a.profile.identity().unwrap();
    let drive_root = PathBuf::from(&home).join(tcore_app::account_root(account));
    std::fs::create_dir_all(drive_root.parent().unwrap()).unwrap();
    let quota = 2 * GIB;
    {
        let mut f = fake.lock().unwrap();
        f.claim = Some((
            200,
            format!(
                r#"{{"slot_id":"0b6f8a52-0d7b-4c8e-9f55-1c3c2b6c9a10","host":"127.0.0.1","port":{},
                    "username":"{}","password":"one-time-password","host_key_fingerprint":"{}",
                    "home":"{home}","quota_bytes":{quota}}}"#,
                sshd.port(),
                sshd.config("").user,
                sshd.host_fingerprint()
            ),
        ));
        f.complete = Some((204, String::new()));
        f.status = Some(status_json(quota, Some(512 << 20), false, false));
    }
    // First attempt: the password is refused (no password login here), nothing is saved and the
    // server is not told the claim is complete.
    assert_eq!(
        a.profile.claim_managed_storage("tdm-abcd-efgh-jkmn").await.unwrap_err(),
        AppError::StorageAuthFailed
    );
    assert_eq!(a.profile.status().account, AccountState::NeedsStorage);
    assert_eq!(fake.lock().unwrap().completes, 0);
    assert!(a.secrets.get("storage").unwrap().is_none());
    // What a Storage Box's `install-ssh-key` would have done with the password.
    let pending = a.secrets.get("storage-key-pending").unwrap().expect("pending key kept");
    let key = SftpKey::from_openssh(&String::from_utf8(pending).unwrap(), None).unwrap();
    install_public_key(
        &sshd.config(""),
        KeyInstallAuth::Key(sshd.key()),
        &key.public_key_openssh().unwrap(),
        &home,
    )
    .await
    .unwrap();

    // Again with the same code: the installed key is used, the rest of the connection runs,
    // the server is told the password is no longer needed.
    let info = a.profile.claim_managed_storage("TDM-ABCD-EFGH-JKMN").await.unwrap();
    assert!(info.report.passed(), "{:?}", info.report);
    assert_eq!(
        (info.host.as_str(), info.port, info.quota_bytes),
        ("127.0.0.1", sshd.port(), quota)
    );
    assert_eq!(info.host_key_fingerprint, sshd.host_fingerprint());
    assert_eq!(info.home, home);
    {
        let f = fake.lock().unwrap();
        assert_eq!(f.completes, 1);
        assert_eq!(f.claims.len(), 2);
        assert!(
            f.claims.iter().all(|c| c.contains("TDM-ABCD-EFGH-JKMN") || c.contains("tdm-abcd"))
        );
    }
    assert_eq!(a.profile.status().account, AccountState::Ready);
    assert!(a.secrets.get("storage").unwrap().is_some());
    assert!(a.secrets.get("storage-key-pending").unwrap().is_none());

    // --- the drive lives in this account's folder below the slot's home
    let root = drive_root;
    assert!(root.is_dir());

    // --- storage works: a file goes up
    let data = content(200_000, 7, b"MANAGED-MARKER");
    a.profile.import_bytes(NodeId::ROOT, "managed.bin", data, 0).await.unwrap();
    let stored = eventually(Duration::from_secs(60), || {
        a.profile.usage().ok().filter(|u| u.file_bytes == 200_000 && u.file_pending_bytes == 0)
    })
    .await;
    assert!(stored.is_some(), "upload did not finish: {:?}", a.profile.status());
    assert!(common::files_below(&root.join("blobs")).len() > 1);

    // --- the space is the quota, with the server's measurement
    let space = a.profile.storage_space().await.unwrap();
    assert_eq!((space.total, space.used, space.free), (quota, 512 << 20, quota - (512 << 20)));
    // not measured yet: this account's own tree counts
    fake.lock().unwrap().status = Some(status_json(quota, None, false, false));
    let s = a.profile.managed_storage_status(true).await.unwrap().unwrap();
    assert_eq!((s.quota_bytes, s.used_bytes, s.over_quota), (quota, None, false));
    let space = a.profile.storage_space().await.unwrap();
    assert_eq!((space.total, space.used, space.free), (quota, 200_000, quota - 200_000));
    assert!(!a.profile.status().problems.contains(&Problem::StorageFull));

    // --- the storage fills up while a file uploads: the box refuses the writes (the folders are
    // read-only) and the server says so. The core finds out by itself, stops trying and tells.
    let used = quota + quota / 10;
    set_mode_below(&root, 0o555);
    fake.lock().unwrap().status = Some(status_json(quota, Some(used), true, true));
    a.profile
        .import_bytes(NodeId::ROOT, "too-much.bin", content(200_000, 9, b"FULL"), 0)
        .await
        .unwrap();
    let full = eventually(Duration::from_secs(30), || {
        a.profile.status().problems.contains(&Problem::StorageFull).then_some(())
    })
    .await;
    assert!(full.is_some(), "nobody noticed: {:?}", a.profile.status());
    let space = a.profile.storage_space().await.unwrap();
    assert_eq!((space.total, space.used, space.free), (quota, used, 0));
    let left = a.profile.storage_room().await.unwrap();
    assert_eq!(
        (left.total, left.used, left.waiting, left.free, left.full),
        (quota, used, 200_000, 0, true)
    );
    // The uploads wait instead of failing again and again...
    tokio::time::sleep(Duration::from_secs(1)).await;
    let failures = |p: &tcore_app::Profile| {
        p.diagnostic_log(500).unwrap().iter().filter(|e| e.kind == "upload_failed").count()
    };
    let before = failures(&a.profile);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(failures(&a.profile), before, "still trying");
    assert_eq!(a.profile.usage().unwrap().file_pending_bytes, 200_000);
    assert_eq!(a.profile.upload_pause(), tcore_app::UploadPause::default(), "not a user's pause");
    // ... also after the person paused and resumed, and new content is refused.
    a.profile.set_uploads_paused(None, true).await.unwrap();
    a.profile.set_uploads_paused(None, false).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(failures(&a.profile), before, "a resume does not start them");
    let refused =
        a.profile.import_bytes(NodeId::ROOT, "more.bin", content(200_000, 3, b"MORE"), 0).await;
    assert_eq!(refused.unwrap_err(), AppError::StorageFull);

    // --- room again (the quota was raised): everything goes on by itself
    set_mode_below(&root, 0o755);
    fake.lock().unwrap().status = Some(status_json(quota * 2, Some(used), false, false));
    let done = eventually(Duration::from_secs(60), || {
        a.profile.usage().ok().filter(|u| u.file_pending_bytes == 0)
    })
    .await;
    assert!(done.is_some(), "{:?} {:?}", a.profile.status(), a.profile.transfers());
    assert!(!a.profile.status().problems.contains(&Problem::StorageFull));
    let left = a.profile.storage_room().await.unwrap();
    assert_eq!((left.waiting, left.free, left.full), (0, quota * 2 - used, false));

    // --- the server's other refusals of a claim
    for (answer, refusal) in [
        (problem(409, "password_gone"), ManagedRefusal::PasswordGone),
        (problem(409, "already_managed"), ManagedRefusal::AlreadyManaged),
        (problem(503, "managed_storage_disabled"), ManagedRefusal::Unavailable),
        (problem(404, "invite_invalid"), ManagedRefusal::InviteInvalid),
    ] {
        fake.lock().unwrap().claim = Some(answer);
        assert_eq!(
            a.profile.claim_managed_storage("TDM-ABCD-EFGH-JKMN").await.unwrap_err(),
            AppError::ManagedStorage(refusal)
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_without_managed_storage_says_so() {
    let server = TestServer::start().await;
    let a = device(&server.url(), "unmanaged", false).await;
    assert!(!a.profile.server_offers_managed_storage().await.unwrap());
    sign_up(&server, &a, &email(), PW).await;
    // `503 managed_storage_disabled`: not managed.
    assert_eq!(a.profile.managed_storage_status(true).await.unwrap(), None);
    assert_eq!(
        a.profile.claim_managed_storage("TDM-0000-0000-0000").await.unwrap_err(),
        AppError::ManagedStorage(ManagedRefusal::Unavailable)
    );
}

/// The first share on Tyron storage: the server needs about two minutes and allows ten starts an
/// hour. The app asks every three seconds, and starts it once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preparing_the_first_share_is_started_once_and_then_only_watched() {
    #[derive(Default)]
    struct Server {
        state: Option<&'static str>,
        gets: usize,
        posts: usize,
        /// `GET`s left until it is ready.
        left: usize,
        /// Starts answered with 429 from this one on.
        allowed: usize,
    }
    let Some(sshd) = sshd_in_root() else { return };
    let server = TestServer::start().await;
    let fake: Shared = Arc::default();
    let url = proxy(server.port, fake.clone()).await;
    let a = device(&url, "first-share", false).await;
    sign_up(&server, &a, &email(), PW).await;
    // A folder relative to the login directory, as on a Storage Box.
    let mut loc = location(&sshd, None);
    loc.root = "drive".into();
    let host = a.profile.probe_storage(&loc).await.unwrap().fingerprint;
    a.profile.connect_storage(loc.clone(), &host, None).await.unwrap_err();
    let pending = a.secrets.get("storage-key-pending").unwrap().unwrap();
    let key = SftpKey::from_openssh(&String::from_utf8(pending).unwrap(), None).unwrap();
    let home = std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned();
    let line = key.public_key_openssh().unwrap();
    let by = KeyInstallAuth::Key(sshd.key());
    install_public_key(&sshd.config(""), by, &line, &home).await.unwrap();
    a.profile.connect_storage(loc, &host, None).await.unwrap();

    let state = Arc::new(Mutex::new(Server { left: 40, allowed: 10, ..Server::default() }));
    let s = Arc::clone(&state);
    fake.lock().unwrap().box_key = Some(Box::new(move |method| {
        let mut s = s.lock().unwrap();
        if method == "POST" {
            s.posts += 1;
            if s.posts > s.allowed {
                return problem(429, "rate_limited");
            }
            s.state = Some("provisioning");
            return (202, r#"{"state":"provisioning"}"#.into());
        }
        s.gets += 1;
        if s.state == Some("provisioning") {
            s.left = s.left.saturating_sub(1);
            if s.left == 0 {
                s.state = Some("ready");
            }
        }
        match s.state {
            None => problem(404, "not_found"),
            Some(st) => {
                let verified = if st == "ready" { "1" } else { "null" };
                (200, format!(r#"{{"mode":"managed","managed":"{st}","verified_at":{verified}}}"#))
            }
        }
    }));
    let ask = || a.profile.shared_album_storage();
    // Two minutes of asking every three seconds.
    for i in 0..40 {
        assert_eq!(ask().await.unwrap(), SharedAlbumStorage::Preparing, "{i}");
    }
    assert_eq!(ask().await.unwrap(), SharedAlbumStorage::Ready);
    assert_eq!(state.lock().unwrap().posts, 1, "started once");

    // After an error it is started again, however often it fails; the server's limit is no
    // failure of the network.
    {
        let mut s = state.lock().unwrap();
        (s.left, s.posts) = (usize::MAX, 0);
    }
    for i in 0..14 {
        state.lock().unwrap().state = Some("error");
        assert_eq!(ask().await.unwrap(), SharedAlbumStorage::Preparing, "{i}");
    }
    assert_eq!(state.lock().unwrap().posts, 14);
    // An older sub-account is being removed: wait for that too.
    state.lock().unwrap().state = Some("deleting");
    assert_eq!(ask().await.unwrap(), SharedAlbumStorage::Preparing);
    assert_eq!(state.lock().unwrap().posts, 14);

    // The server was restarted and forgot it: the state never moves. After ten minutes it is
    // started again, once per ten minutes, also when the app was restarted meanwhile.
    for stuck in ["deleting", "provisioning"] {
        {
            let mut s = state.lock().unwrap();
            (s.state, s.posts, s.allowed) = (Some(stuck), 0, 0);
        }
        for _ in 0..3 {
            assert_eq!(ask().await.unwrap(), SharedAlbumStorage::Preparing);
        }
        a.profile.age_storage_preparation_for_tests(9 * 60 * 1000);
        ask().await.unwrap();
        assert_eq!(state.lock().unwrap().posts, 0, "{stuck}: still within its time");
        for posts in 1..3 {
            a.profile.age_storage_preparation_for_tests(10 * 60 * 1000);
            for _ in 0..3 {
                assert_eq!(ask().await.unwrap(), SharedAlbumStorage::Preparing);
            }
            assert_eq!(state.lock().unwrap().posts, posts, "{stuck}");
        }
    }
}
