// SPDX-License-Identifier: Apache-2.0
//! The server's keys on the storage (share reader, photo gateway, shared-album folder, web
//! reader) leave the box's `authorized_keys` when they are replaced, turned off or the account is
//! deleted, against the real `tdrive-server` and a local `sshd`:
//!
//! - setting a key up again leaves one line, the new one; turning it off leaves none; every
//!   other line, the drive's own key among them, stays byte for byte;
//! - with the box unreachable, the server's key is destroyed all the same, the caller learns that
//!   the line is still there, and it goes with the next attempt;
//! - a line with another comment stays, even when the server names its key;
//! - deleting the account removes all of them.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::*;
use tcore_app::{AppError, NodeId, ShareReaderState};
use tokio::net::{TcpListener, TcpStream};

const READER: &str = "tdrive-share-reader";
const GATEWAY: &str = "tdrive-gateway";
const ALBUMS: &str = "tdrive-album-box";
const WEB: &str = "tdrive-web-reader";

fn home(sshd: &tcore_store::testing::LocalSshd) -> String {
    std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned()
}

fn keys_file(home: &str) -> String {
    std::fs::read_to_string(Path::new(home).join(".ssh/authorized_keys")).unwrap()
}

/// The lines of the server's keys with `comment`.
fn lines(home: &str, comment: &str) -> Vec<String> {
    keys_file(home).lines().filter(|l| l.contains(comment)).map(str::to_owned).collect()
}

/// A TCP forwarder to `to` that drops every new connection while `up` is false.
async fn switchable_proxy(to: u16) -> (u16, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let up = Arc::new(AtomicBool::new(true));
    let gate = Arc::clone(&up);
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            if !gate.load(Ordering::SeqCst) {
                continue;
            }
            tokio::spawn(async move {
                let Ok(mut server) = TcpStream::connect(("127.0.0.1", to)).await else { return };
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    (port, up)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaced_and_removed_keys_leave_the_box() {
    let Some(sshd) = sshd_in_root() else { return };
    let server = TestServer::start().await;
    let d = device(&server.url(), "server-keys", false).await;
    sign_up(&server, &d, &email(), "pw").await;
    connect(&d, &sshd, None).await;
    let home = home(&sshd);
    // Somebody else's key and a comment: never touched.
    let path = Path::new(&home).join(".ssh/authorized_keys");
    let mut before = std::fs::read_to_string(&path).unwrap();
    before.push_str("# laptop\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOther laptop\n");
    std::fs::write(&path, &before).unwrap();
    let p = &d.profile;

    p.set_up_share_reader_for_tests(Some("pw".into()), &home).await.unwrap();
    let first = lines(&home, READER);
    assert_eq!(first.len(), 1, "{first:?}");
    p.set_up_share_reader_for_tests(Some("pw".into()), &home).await.unwrap();
    let second = lines(&home, READER);
    assert_eq!(second.len(), 1, "the replaced key is gone: {second:?}");
    assert_ne!(first, second);
    assert_eq!(p.share_reader_state().await.unwrap(), ShareReaderState::Ready);

    for _ in 0..2 {
        let v = p.enable_photo_gateway_on_storage_for_tests("pw".into(), &home).await.unwrap();
        assert!(v.ok, "{v:?}");
        assert_eq!(lines(&home, GATEWAY).len(), 1, "{}", keys_file(&home));
        p.set_up_shared_album_storage_for_tests(Some("pw".into()), &home).await.unwrap();
        assert_eq!(lines(&home, ALBUMS).len(), 1, "{}", keys_file(&home));
    }

    // Off: exactly that line goes.
    assert_eq!(p.remove_share_reader_for_tests(&home).await.unwrap(), 0);
    assert!(lines(&home, READER).is_empty(), "{}", keys_file(&home));
    assert_eq!((lines(&home, GATEWAY).len(), lines(&home, ALBUMS).len()), (1, 1));
    p.disable_photo_gateway_for_tests(&home).await.unwrap();
    assert!(lines(&home, GATEWAY).is_empty(), "{}", keys_file(&home));
    let album = lines(&home, ALBUMS);
    assert_eq!(keys_file(&home), format!("{before}{}\n", album[0]), "nothing else changed");
    // Again, with nothing set up.
    p.remove_share_reader_for_tests(&home).await.unwrap();
    p.disable_photo_gateway_for_tests(&home).await.unwrap();

    p.create_folder(NodeId::ROOT, "Still works").await.unwrap();
    let report = p.test_connection().await.unwrap();
    assert!(report.passed(), "{report:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_that_could_not_be_removed_goes_later() {
    let Some(sshd) = sshd_in_root() else { return };
    let server = TestServer::start().await;
    let d = device(&server.url(), "server-keys-down", false).await;
    sign_up(&server, &d, &email(), "pw").await;
    let (port, up) = switchable_proxy(sshd.addr().port()).await;
    connect(&d, &sshd, Some(port)).await;
    let home = home(&sshd);
    let before = keys_file(&home);
    let p = &d.profile;
    p.set_up_share_reader_for_tests(Some("pw".into()), &home).await.unwrap();
    assert_eq!(lines(&home, READER).len(), 1);

    up.store(false, Ordering::SeqCst);
    let err = p.remove_share_reader_for_tests(&home).await.unwrap_err();
    assert!(matches!(err, AppError::StorageUnreachable(_)), "reported: {err}");
    let err = p.remove_share_reader_for_tests(&home).await.unwrap_err();
    assert!(matches!(err, AppError::StorageUnreachable(_)), "and again: {err}");
    assert_eq!(
        p.share_reader_state().await.unwrap(),
        ShareReaderState::NotSetUp { requires_password: true },
        "the server's key is destroyed although the box is away"
    );
    assert_eq!(lines(&home, READER).len(), 1, "its line is still on the box");
    let remembered = std::fs::read_to_string(d.dir.join("stale-server-keys")).unwrap();
    assert_eq!(remembered.lines().count(), 1);
    assert!(remembered.contains(READER) && !remembered.contains("PRIVATE"));

    up.store(true, Ordering::SeqCst);
    p.disable_photo_gateway_for_tests(&home).await.unwrap();
    assert_eq!(keys_file(&home), before, "removed with the next change of a server key");
    assert!(!d.dir.join("stale-server-keys").exists());

    // An old line that cannot be removed never fails a set-up: here it carries another comment.
    let path = Path::new(&home).join(".ssh/authorized_keys");
    p.set_up_share_reader_for_tests(Some("pw".into()), &home).await.unwrap();
    std::fs::write(&path, keys_file(&home).replace(READER, "mine")).unwrap();
    p.set_up_share_reader_for_tests(Some("pw".into()), &home).await.unwrap();
    assert_eq!(p.share_reader_state().await.unwrap(), ShareReaderState::Ready);
    assert_eq!(lines(&home, READER).len(), 1, "the new key is installed");
    assert_eq!(lines(&home, " mine").len(), 1);
    // A set-up that fails half-way keeps the old line in mind for the next one.
    up.store(false, Ordering::SeqCst);
    let old = lines(&home, READER);
    p.set_up_share_reader_for_tests(Some("pw".into()), &home).await.unwrap_err();
    assert_eq!(lines(&home, READER), old);
    up.store(true, Ordering::SeqCst);
    p.set_up_share_reader_for_tests(Some("pw".into()), &home).await.unwrap();
    let new = lines(&home, READER);
    assert!(new.len() == 1 && new != old, "{new:?}");

    // The person renamed the line: it is theirs now. Said once, not tried for ever.
    let renamed = keys_file(&home).replace(READER, "me@laptop");
    std::fs::write(&path, &renamed).unwrap();
    let err = p.remove_share_reader_for_tests(&home).await.unwrap_err();
    assert!(matches!(err, AppError::Rejected(_)), "{err}");
    assert_eq!(keys_file(&home), renamed);
    p.remove_share_reader_for_tests(&home).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_the_account_removes_every_server_key() {
    let Some(sshd) = sshd_in_root() else { return };
    let port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let server = TestServer::start_with(&[
        ("TDRIVE_WEB_APP__ENABLED", "true"),
        ("TDRIVE_WEB_APP__LISTEN", &format!("127.0.0.1:{port}")),
        ("TDRIVE_WEB_APP__ORIGIN", &format!("http://localhost:{port}")),
        ("TDRIVE_WEB_APP__STORAGE_ALLOW_LOOPBACK", "true"),
    ])
    .await;
    let d = device(&server.url(), "server-keys-delete", false).await;
    sign_up(&server, &d, &email(), "pw").await;
    connect(&d, &sshd, None).await;
    let home = home(&sshd);
    let before = keys_file(&home);
    let p = &d.profile;
    p.set_up_share_reader_for_tests(Some("pw".into()), &home).await.unwrap();
    p.enable_photo_gateway_on_storage_for_tests("pw".into(), &home).await.unwrap();
    p.set_up_shared_album_storage_for_tests(Some("pw".into()), &home).await.unwrap();
    p.enable_web_access_for_tests(Some("pw".into()), &home).await.unwrap();
    for c in [READER, GATEWAY, ALBUMS, WEB] {
        assert_eq!(lines(&home, c).len(), 1, "{c}: {}", keys_file(&home));
    }

    // A wrong password deletes nothing.
    p.delete_account_for_tests("nope".into(), &home).await.unwrap_err();
    assert_eq!(lines(&home, READER).len(), 1);

    p.delete_account_for_tests("pw".into(), &home).await.unwrap();
    assert_eq!(keys_file(&home), before, "only the drive's own key is left");
}
