// SPDX-License-Identifier: Apache-2.0
//! End-to-end: the real server binary, a local `sshd`, and devices driven only through the
//! facade (`tcore_app::Profile`).
//!
//! Skipped with a message (and passing) when the local `sshd` cannot start.

#![allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    reason = "test"
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{
    Device, FileSecretStore, TestServer, config, connect, contains, content, device, email,
    files_below, scratch, sign_up, sshd,
};
use tcore_app::{
    AccountState, AppError, EntryKind, ListOptions, NodeId, Problem, Profile, SecretStore,
    SyncState, TransferKind,
};

const PW: &str = "correct horse battery staple";
const IDLE: Duration = Duration::from_secs(60);

async fn idle(d: &Device) {
    let s = d.profile.wait_idle(IDLE).await;
    assert_eq!(s.sync, SyncState::Idle, "not idle: {s:?}");
    assert!(s.problems.is_empty(), "{:?}", s.problems);
}

fn find(d: &Device, folder: NodeId, name: &str) -> Option<tcore_app::Entry> {
    d.profile
        .list(folder, ListOptions::default())
        .ok()?
        .entries
        .into_iter()
        .find(|e| e.name == name)
}

async fn read_all(d: &Device, node: NodeId) -> Vec<u8> {
    let r = d.profile.open_file(node).unwrap();
    r.read(0, r.size()).await.unwrap()
}

async fn export(d: &Device, node: NodeId, tag: &str) -> Vec<u8> {
    let dest = d.dir.join(format!("export-{tag}"));
    let t = d.profile.export_file(node, &dest).await.unwrap();
    d.profile.wait_export(&t.id, IDLE).await.unwrap();
    std::fs::read(&dest).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_and_three_devices_through_the_facade() {
    let Some(sshd) = sshd() else { return };
    let mut server = TestServer::start().await;
    let url = server.url();
    let mail = email();

    // --- Device A: sign-up, storage.
    let a = device(&url, "a", false).await;
    assert_eq!(a.profile.status().account, AccountState::SignedOut);
    let phrase = sign_up(&server, &a, &mail, PW).await;
    assert_eq!(phrase.split_whitespace().count(), 24);
    assert_eq!(a.profile.status().account, AccountState::NeedsStorage);
    let report = connect(&a, &sshd, None).await;
    assert_eq!(report.steps.len(), 4);
    assert_eq!(a.profile.status().account, AccountState::Ready);
    // The keychain holds the secrets; the profile directory none of them.
    let names = a.secrets.get("storage").unwrap().expect("storage connection in the keychain");
    drop(names);

    // --- A builds a tree: tiny packed files, a multi-block file, a multi-segment file
    // (reduced sizes: 1 KiB blocks, 4 KiB segments).
    let docs = a.profile.create_folder(NodeId::ROOT, "Docs-PLAINTEXT-NAME").await.unwrap();
    let photos = a.profile.create_folder(NodeId::ROOT, "Photos").await.unwrap();
    let tiny = content(100, 1, b"PLAINTEXT-CONTENT-MARKER");
    let blocks = content(3000, 2, b"PLAINTEXT-CONTENT-MARKER");
    let multi = content(10 * 1024 + 123, 3, b"PLAINTEXT-CONTENT-MARKER");
    let src = a.dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("multi.bin"), &multi).unwrap();
    std::fs::write(src.join("blocks.bin"), &blocks).unwrap();
    let tiny_id =
        a.profile.import_bytes(docs, "tiny-PLAINTEXT-NAME.txt", tiny.clone(), 1).await.unwrap();
    let blocks_id =
        a.profile.import_file(docs, &src.join("blocks.bin"), Some("medium.txt")).await.unwrap();
    let multi_id = a.profile.import_file(docs, &src.join("multi.bin"), None).await.unwrap();
    a.profile
        .import_bytes(photos, "small2.txt", content(1500, 4, b"PLAINTEXT-CONTENT-MARKER"), 1)
        .await
        .unwrap();
    // Listed at once (pending), with paging and sorting.
    let page = a.profile.list(docs, ListOptions { limit: 2, ..ListOptions::default() }).unwrap();
    assert_eq!((page.entries.len(), page.total), (2, 3));
    let by_size = a
        .profile
        .list(
            docs,
            ListOptions {
                sort: tcore_app::SortKey::Size,
                ascending: false,
                ..ListOptions::default()
            },
        )
        .unwrap();
    assert_eq!(by_size.entries[0].id, multi_id);
    idle(&a).await;
    // Uploads went through the transfer queue and are done.
    assert!(a.profile.transfers().unwrap().iter().all(|t| t.kind == TransferKind::Upload));

    // --- Device B signs in and gets everything, including the storage connection.
    let b = device(&url, "b", false).await;
    assert_eq!(b.profile.sign_in(&mail, PW.into(), "iPhone B").await.unwrap(), AccountState::Ready);
    idle(&b).await;
    let docs_b = find(&b, NodeId::ROOT, "Docs-PLAINTEXT-NAME").expect("Docs on B");
    assert_eq!(docs_b.kind, EntryKind::Folder);
    assert_eq!(find(&b, docs, "multi.bin").unwrap().size, Some(multi.len() as u64));
    assert_eq!(read_all(&b, tiny_id).await, tiny);
    assert_eq!(read_all(&b, blocks_id).await, blocks);
    assert_eq!(export(&b, multi_id, "multi").await, multi);
    // Ranged reads across a block and a segment boundary.
    let r = b.profile.open_file(multi_id).unwrap();
    assert_eq!(r.read(4090, 20).await.unwrap(), multi[4090..4110].to_vec());
    assert_eq!(r.read(1000, 50).await.unwrap(), multi[1000..1050].to_vec());
    assert_eq!(
        r.read(multi.len() as u64 - 5, 100).await.unwrap(),
        multi[multi.len() - 5..].to_vec()
    );
    // Devices list.
    let devices = b.profile.devices().await.unwrap();
    assert_eq!(devices.len(), 2);
    assert!(devices.iter().any(|d| d.current && d.name.as_deref() == Some("iPhone B")));

    // --- B sees A's changes live (WebSocket; the poll interval is 30 s).
    let mut watch = b.profile.watch_folder(docs).unwrap();
    let first = watch.next().await.unwrap().unwrap();
    assert!(first.reset && first.added.len() == 3);
    let started = std::time::Instant::now();
    let live = a.profile.import_bytes(docs, "live.txt", b"hello".to_vec(), 5).await.unwrap();
    let delta = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let c = watch.next().await.unwrap().unwrap();
            if c.added.iter().any(|e| e.id == live) {
                return c;
            }
        }
    })
    .await
    .expect("B saw the new file live");
    assert!(!delta.reset);
    assert!(started.elapsed() < Duration::from_secs(20));

    // --- Thumbnails.
    a.profile.put_thumbnail(blocks_id, b"PLAINTEXT-THUMB-IMAGE").await.unwrap();
    idle(&a).await;
    idle(&b).await;
    let thumb = b.profile.thumbnail(blocks_id).await.unwrap().expect("thumbnail on B");
    assert_eq!(thumb.bytes, b"PLAINTEXT-THUMB-IMAGE");
    assert_eq!(Some(thumb.version), find(&b, docs, "medium.txt").unwrap().version);
    // A replaced thumbnail is no longer named by its file (reported once a week old; nothing
    // is a week old here).
    a.profile.put_thumbnail(blocks_id, b"PLAINTEXT-THUMB-IMAGE-2").await.unwrap();
    idle(&a).await;
    assert_eq!(a.profile.thumbnail_garbage().await.unwrap().count, 0);

    // --- Offline edits on both, concurrent edits of one file → a conflict copy.
    server.stop().await;
    let ea = content(2500, 20, b"VERSION-A");
    let eb = content(3500, 30, b"VERSION-B");
    std::fs::write(src.join("edit-a"), &ea).unwrap();
    std::fs::write(b.dir.join("edit-b"), &eb).unwrap();
    a.profile.update_file(blocks_id, &src.join("edit-a")).await.unwrap();
    a.profile.rename(tiny_id, "renamed.txt").await.unwrap();
    b.profile.update_file(blocks_id, &b.dir.join("edit-b")).await.unwrap();
    b.profile.move_item(multi_id, photos, None).await.unwrap();
    assert!(find(&a, docs, "renamed.txt").is_some(), "the local view shows the change offline");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_ne!(a.profile.status().sync, SyncState::Idle);
    server.restart().await;
    a.profile.sync_now();
    b.profile.sync_now();
    for _ in 0..2 {
        idle(&a).await;
        idle(&b).await;
    }
    // `idle` is this device's view: the other device's last op may still be on its way (the
    // head arrives over the WebSocket a moment later), so the copy can appear just after.
    let copy_a =
        common::eventually(Duration::from_secs(30), || find(&a, docs, "medium (conflict).txt"))
            .await
            .expect("conflict copy on A");
    let copy_b =
        common::eventually(Duration::from_secs(30), || find(&b, docs, "medium (conflict).txt"))
            .await
            .expect("conflict copy on B");
    assert_eq!(copy_a.conflict_of, Some(blocks_id));
    assert_eq!(copy_b.conflict_of, Some(blocks_id));
    let (m, c) = (read_all(&a, blocks_id).await, read_all(&b, copy_a.id).await);
    assert!((m == ea && c == eb) || (m == eb && c == ea), "both versions survive");
    assert!(find(&a, photos, "multi.bin").is_some() && find(&b, docs, "renamed.txt").is_some());

    // --- Trash, restore, delete permanently, search.
    a.profile.trash(photos).await.unwrap();
    idle(&a).await;
    idle(&b).await;
    assert!(find(&b, NodeId::ROOT, "Photos").is_none());
    let trash = b.profile.list_trash(ListOptions::default()).unwrap();
    assert_eq!(trash.entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["Photos"]);
    assert!(b.profile.search("multi", false, 10).unwrap().is_empty(), "in the trash");
    assert_eq!(b.profile.search("multi", true, 10).unwrap().len(), 1);
    b.profile.restore(photos).await.unwrap();
    idle(&b).await;
    idle(&a).await;
    assert!(find(&a, NodeId::ROOT, "Photos").is_some());
    let hits = a.profile.search("MEDIUM", false, 10).unwrap();
    assert_eq!(hits.len(), 2, "{hits:?}");
    a.profile.trash(live).await.unwrap();
    assert_eq!(a.profile.empty_trash().await.unwrap(), 1);
    idle(&a).await;
    assert!(a.profile.list_trash(ListOptions::default()).unwrap().entries.is_empty());

    // --- Password change on A while B is online: B keeps working.
    a.profile.change_password(PW.into(), "new password 2".into(), false).await.unwrap();
    let from_b = b.profile.create_folder(NodeId::ROOT, "after-password-change").await.unwrap();
    idle(&b).await;
    idle(&a).await;
    assert!(a.profile.item(from_b).is_ok());
    let wrong = device(&url, "wrong", false).await;
    assert_eq!(
        wrong.profile.sign_in(&mail, PW.into(), "x").await.unwrap_err(),
        AppError::InvalidCredentials
    );

    // --- Recovery on a third device with the 24 words: the other devices are signed out.
    let c = device(&url, "c", false).await;
    let skip = server.codes_sent(&mail);
    c.profile.recovery_start(&mail).await.unwrap();
    let code = server.code(&mail, skip).await;
    let state =
        c.profile.recover(&mail, &code, &phrase, "recovered pw".into(), "Mac C").await.unwrap();
    assert_eq!(state, AccountState::Ready);
    idle(&c).await;
    assert!(find(&c, docs, "renamed.txt").is_some());
    assert_eq!(read_all(&c, copy_a.id).await, c_content(&ea, &eb, &m));
    let signed_out = common::eventually(Duration::from_secs(30), || {
        a.profile.status().problems.contains(&Problem::SignedOutRemotely).then_some(())
    })
    .await;
    assert!(signed_out.is_some(), "A learns it was signed out: {:?}", a.profile.status());

    // --- Restore a device from the storage snapshot.
    // D starts with sync paused (the app reports no network), restores the tree from the newest
    // snapshot on the storage, then continues with the log.
    let d = device(&url, "d", false).await;
    d.profile.set_online(false).await;
    d.profile.sign_in(&mail, "recovered pw".into(), "Mac D").await.unwrap();
    d.profile.restore_from_storage().await.unwrap();
    let imported = common::eventually(Duration::from_secs(30), || {
        let s = tcore_meta_import_seq(&d);
        (s > 0).then_some(s)
    })
    .await;
    assert!(imported.is_some(), "D bootstrapped from a snapshot on the storage");
    assert!(
        find(&d, docs, "renamed.txt").is_some()
            || find(&d, NodeId::ROOT, "Docs-PLAINTEXT-NAME").is_some(),
        "the snapshot's tree is listed before any log op"
    );
    d.profile.set_online(true).await;
    idle(&d).await;
    assert!(find(&d, docs, "renamed.txt").is_some());
    assert_eq!(read_all(&d, multi_id).await, multi);

    // --- No plaintext names or content on the storage or in the server database.
    for p in [&a, &b, &c, &d] {
        p.profile.shutdown().await;
    }
    server.stop().await;
    let mut stored = files_below(sshd.root());
    stored.retain(|p| !p.to_string_lossy().contains("/.ssh/"));
    let mut server_files = files_below(&server.dir);
    server_files.retain(|p| p.to_string_lossy().contains("sqlite3"));
    assert!(!stored.is_empty() && !server_files.is_empty());
    for needle in [
        &b"PLAINTEXT-NAME"[..],
        b"PLAINTEXT-CONTENT-MARKER",
        b"PLAINTEXT-THUMB",
        b"VERSION-A",
        b"renamed.txt",
        b"medium",
    ] {
        assert_eq!(
            contains(&stored, needle),
            None,
            "plaintext {} on the storage",
            String::from_utf8_lossy(needle)
        );
        assert_eq!(
            contains(&server_files, needle),
            None,
            "plaintext {} in the server database",
            String::from_utf8_lossy(needle)
        );
    }
}

fn c_content(ea: &[u8], eb: &[u8], head: &[u8]) -> Vec<u8> {
    if head == ea { eb.to_vec() } else { ea.to_vec() }
}

fn tcore_meta_import_seq(d: &Device) -> u64 {
    let db = tcore_meta::db::Db::open(d.dir.join("profile.sqlite3")).unwrap();
    tcore_meta::db::StateRead::import_seq(db.conn()).unwrap()
}

/// Real content parameters (1 MiB blocks): a file over several blocks, read back by another
/// device with ranged reads and an export; the profile directory holds no secret.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_sizes_and_no_secrets_on_disk() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let url = server.url();
    let mail = email();
    let a = device(&url, "ra", true).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    let big = content((3 << 20) + 4321, 7, b"REAL-SIZE-MARKER");
    std::fs::write(a.dir.join("big.bin"), &big).unwrap();
    let id = a.profile.import_file(NodeId::ROOT, &a.dir.join("big.bin"), None).await.unwrap();
    idle(&a).await;
    let b = device(&url, "rb", true).await;
    b.profile.sign_in(&mail, PW.into(), "B").await.unwrap();
    idle(&b).await;
    let r = b.profile.open_file(id).unwrap();
    assert_eq!(r.size(), big.len() as u64);
    let at = (1u64 << 20) - 10;
    assert_eq!(r.read(at, 30).await.unwrap(), big[at as usize..at as usize + 30].to_vec());
    assert_eq!(export(&b, id, "big").await, big);
    let space = b.profile.storage_space().await.unwrap();
    assert!(space.total > 0 && space.used <= space.total);
    // No key, token or SSH key material in either profile directory.
    let master = a.secrets.get("master-key").unwrap().unwrap();
    let session = a.secrets.get("session").unwrap().unwrap();
    let ssh = a.secrets.get("storage").unwrap().unwrap();
    for p in [&a, &b] {
        p.profile.shutdown().await;
        let files = files_below(&p.dir);
        assert_eq!(contains(&files, &master), None, "master key on disk");
        assert_eq!(contains(&files, b"tds1_"), None, "session token on disk");
        assert_eq!(contains(&files, b"OPENSSH PRIVATE KEY"), None, "SSH key on disk");
        assert_eq!(contains(&files, &session[33..60]), None);
        assert_eq!(contains(&files, &ssh[..ssh.len().min(64)]), None);
    }
}

/// A device is killed (SIGKILL, a separate process) in the middle of an upload; reopened, it
/// resumes from the partial object on the storage instead of starting again, and the other
/// device gets the file intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn killed_mid_upload_resumes_after_restart() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let url = server.url();
    let mail = email();
    let proxy = tcore_store::testing::FaultProxy::start(sshd.addr()).await.unwrap();
    let dir = scratch("kill");
    let secrets_dir = dir.join("keychain");
    let secrets: Arc<dyn SecretStore> = Arc::new(FileSecretStore(secrets_dir.clone()));
    let profile_dir = dir.join("profile");
    let a = Device {
        profile: Profile::open(&profile_dir, config(&url, true), Arc::clone(&secrets))
            .await
            .unwrap(),
        dir: profile_dir.clone(),
        secrets,
    };
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, Some(proxy.port())).await;
    a.profile.shutdown().await;
    drop(a);
    let big = content(48 << 20, 9, b"KILLED-UPLOAD");
    let source = dir.join("big.bin");
    std::fs::write(&source, &big).unwrap();

    // The child process imports the file; the connection is cut after 12 MiB, and while the
    // child waits to retry it is killed.
    let cut_at = 12u64 << 20;
    proxy.kill_after_upstream_bytes(cut_at);
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "child_device_for_kill_test",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("TDRIVE_E2E_CHILD", "1")
        .env("TDRIVE_E2E_SERVER", &url)
        .env("TDRIVE_E2E_PROFILE", &profile_dir)
        .env("TDRIVE_E2E_SECRETS", &secrets_dir)
        .env("TDRIVE_E2E_SOURCE", &source)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let cut = common::eventually(Duration::from_secs(120), || {
        (proxy.upstream_bytes() >= cut_at).then_some(())
    })
    .await;
    assert!(cut.is_some(), "the child started uploading");
    proxy.refuse_new(true);
    child.start_kill().unwrap();
    let _ = child.wait().await;
    let part = common::files_below(sshd.root())
        .into_iter()
        .find(|p| p.to_string_lossy().ends_with(".part"));
    let part = part.expect("a partial upload is on the storage");
    let partial = std::fs::metadata(&part).unwrap().len();
    assert!(partial > 1 << 20, "{partial} bytes were stored before the kill");
    proxy.refuse_new(false);

    // Reopen in this process: the queue in the database resumes the upload.
    let before = proxy.upstream_bytes();
    let secrets: Arc<dyn SecretStore> = Arc::new(FileSecretStore(secrets_dir));
    let a = Device {
        profile: Profile::open(&profile_dir, config(&url, true), secrets.clone()).await.unwrap(),
        dir: profile_dir,
        secrets,
    };
    assert_eq!(a.profile.status().account, AccountState::Ready);
    idle(&a).await;
    let resumed = proxy.upstream_bytes() - before;
    eprintln!(
        "kill test: {} bytes in the file, {partial} stored before the kill, {resumed} sent after the restart",
        big.len()
    );
    assert!(
        resumed < big.len() as u64 - partial / 2,
        "resumed ({resumed} bytes sent after the restart, {partial} were stored)"
    );
    let b = device(&url, "kb", true).await;
    b.profile.sign_in(&mail, PW.into(), "B").await.unwrap();
    idle(&b).await;
    let e = find(&b, NodeId::ROOT, "big.bin").expect("the file arrived");
    assert_eq!(export(&b, e.id, "big").await, big);
    a.profile.shutdown().await;
    b.profile.shutdown().await;
}

/// The device process of [`killed_mid_upload_resumes_after_restart`].
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "child process of killed_mid_upload_resumes_after_restart"]
async fn child_device_for_kill_test() {
    if std::env::var("TDRIVE_E2E_CHILD").is_err() {
        return;
    }
    let var = |k: &str| std::env::var(k).unwrap();
    let secrets: Arc<dyn SecretStore> = Arc::new(FileSecretStore(var("TDRIVE_E2E_SECRETS").into()));
    let p =
        Profile::open(var("TDRIVE_E2E_PROFILE"), config(&var("TDRIVE_E2E_SERVER"), true), secrets)
            .await
            .unwrap();
    p.import_file(NodeId::ROOT, std::path::Path::new(&var("TDRIVE_E2E_SOURCE")), None)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(600)).await;
}

/// Pausing and resuming a transfer, cancelling an upload (the new file is abandoned).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfers_pause_resume_cancel() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let url = server.url();
    let mail = email();
    let proxy = tcore_store::testing::FaultProxy::start(sshd.addr()).await.unwrap();
    let a = device(&url, "ta", true).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, Some(proxy.port())).await;
    // The connection is cut a little into the uploads and new connections are refused: the
    // uploads wait as retrying transfers.
    proxy.kill_after_upstream_bytes(256 << 10);
    let id = a
        .profile
        .import_bytes(NodeId::ROOT, "cancel-me.bin", content(3 << 20, 1, b"X"), 1)
        .await
        .unwrap();
    let keep = a
        .profile
        .import_bytes(NodeId::ROOT, "keep.bin", content(2 << 20, 2, b"Y"), 1)
        .await
        .unwrap();
    let t = common::eventually(Duration::from_secs(60), || {
        let list = a.profile.transfers().ok()?;
        let both =
            list.iter().any(|t| t.node == Some(id)) && list.iter().any(|t| t.node == Some(keep));
        both.then_some(list)
    })
    .await
    .expect("two upload transfers");
    proxy.refuse_new(true);
    proxy.kill_all();
    let cancel = t.iter().find(|t| t.node == Some(id)).expect("transfer of cancel-me").id;
    let pause = t.iter().find(|t| t.node == Some(keep)).expect("transfer of keep").id;
    a.profile.pause_transfer(pause).unwrap();
    a.profile.cancel_transfer(cancel).await.unwrap();
    assert!(a.profile.item(id).is_err(), "the cancelled file is gone");
    // Cancelling one small (packed) file while storage is unreachable: only it is dropped.
    let small = a
        .profile
        .import_bytes(NodeId::ROOT, "small-cancel.txt", b"tiny".to_vec(), 1)
        .await
        .unwrap();
    assert!(a.profile.cancel_upload(small).await.unwrap(), "a pending upload to cancel");
    assert!(a.profile.item(small).is_err(), "the cancelled small file is gone");
    assert!(a.profile.item(keep).is_ok(), "the other upload stays");
    proxy.refuse_new(false);
    a.profile.sync_now();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let st = a.profile.transfers().unwrap().into_iter().find(|t| t.id == pause).unwrap();
    assert_eq!(st.state, tcore_app::TransferState::Paused);
    a.profile.resume_transfer(pause).unwrap();
    idle(&a).await;
    assert!(a.profile.item(keep).is_ok());
    assert!(
        a.profile
            .list(NodeId::ROOT, ListOptions::default())
            .unwrap()
            .entries
            .iter()
            .all(|e| e.name != "cancel-me.bin")
    );
    // Sign-out retires the device and wipes the local state.
    a.profile.sign_out(false).await.unwrap();
    assert_eq!(a.profile.status().account, AccountState::SignedOut);
    assert!(a.secrets.get("master-key").unwrap().is_none());
    assert!(!a.dir.join("profile.sqlite3").exists());
}
