// SPDX-License-Identifier: Apache-2.0
//! Two accounts, one storage: the real server binary and a local `sshd`, devices driven only
//! through the facade.
//!
//! - Connecting a folder that holds another account's drive is refused with a fresh folder
//!   to use instead; nothing is saved, and the other account's data is not touched.
//! - Another account's checkpoints that appear later in a folder in use (a 0.1.0 client sharing
//!   it) stop syncing as before, are reported as foreign data, and once they are moved away
//!   "check again" resumes.
//!
//! Skipped with a message (and passing) when the local `sshd` cannot start. Every folder is
//! below the sshd's scratch directory (the per-account default `tdrive/<id>/v1` is relative to
//! the login directory, which for the local sshd is the real home: it is mapped below the
//! scratch directory here, never used as is).

#![allow(clippy::too_many_lines, clippy::cast_possible_truncation, reason = "test")]

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{Device, TestServer, connect, device, email, eventually, location, sign_up, sshd};
use tcore_app::{
    AccountState, AppError, NodeId, Problem, StorageLocation, SyncState, VerificationFailure,
    account_root,
};
use tcore_store::sftp::{KeyInstallAuth, SftpKey, install_public_key};
use tcore_store::testing::LocalSshd;

const IDLE: Duration = Duration::from_secs(60);

async fn idle(d: &Device) {
    let s = d.profile.wait_idle(IDLE).await;
    assert_eq!(s.sync, SyncState::Idle, "not idle: {s:?}");
    assert!(s.problems.is_empty(), "{:?}", s.problems);
}

fn heads(root: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(root.join("meta/heads"))
        .map_or_else(|_| Vec::new(), |rd| rd.flatten().map(|e| e.path()).collect())
}

/// Installs the key the facade generated for `d` (the local sshd has no password sign-in).
async fn install_pending_key(d: &Device, sshd: &LocalSshd) {
    let pending = d
        .secrets
        .get("storage-key-pending")
        .unwrap()
        .expect("pending key kept for the next attempt");
    let key = SftpKey::from_openssh(&String::from_utf8(pending).unwrap(), None).unwrap();
    let home = std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned();
    install_public_key(
        &sshd.config(""),
        KeyInstallAuth::Key(sshd.key()),
        &key.public_key_openssh().unwrap(),
        &home,
    )
    .await
    .unwrap();
}

fn foreign_halt(d: &Device) -> Option<()> {
    d.profile
        .status()
        .problems
        .iter()
        .any(|p| matches!(p, Problem::VerificationFailed { kind: VerificationFailure::ForeignData, code, .. } if code == "checkpoint_invalid"))
        .then_some(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_accounts_never_share_one_storage_folder() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let url = server.url();
    let scratch_root = std::fs::canonicalize(sshd.root()).unwrap();

    // --- Account A on the sshd's folder (the way 0.1.0 used `tdrive/v1`).
    let a = device(&url, "share-a", false).await;
    sign_up(&server, &a, &email(), "password of a").await;
    connect(&a, &sshd, None).await;
    let a_loc = location(&sshd, None);
    let a_root = PathBuf::from(&a_loc.root);
    a.profile.import_bytes(NodeId::ROOT, "a.txt", b"account a".to_vec(), 1).await.unwrap();
    idle(&a).await;
    eventually(IDLE, || (!heads(&a_root).is_empty()).then_some(()))
        .await
        .expect("A wrote its checkpoint");

    // --- Account B tries the same folder: refused, with a fresh folder to use instead.
    let b = device(&url, "share-b", false).await;
    sign_up(&server, &b, &email(), "password of b").await;
    let host = b.profile.probe_storage(&a_loc).await.unwrap();
    assert_eq!(
        b.profile.connect_storage(a_loc.clone(), &host.fingerprint, None).await.unwrap_err(),
        AppError::StorageAuthFailed
    );
    install_pending_key(&b, &sshd).await;
    let err = b.profile.connect_storage(a_loc.clone(), &host.fingerprint, None).await.unwrap_err();
    let b_id = b.profile.identity().map(|(acct, _)| acct);
    let suggested = match err {
        AppError::StorageInUse { suggested_root } => suggested_root,
        other => panic!("expected StorageInUse, got {other:?}"),
    };
    assert_eq!(Some(suggested.clone()), b_id.map(account_root), "B's own folder is proposed first");
    assert_eq!(b.profile.status().account, AccountState::NeedsStorage, "nothing was saved");
    assert!(b.secrets.get("storage").unwrap().is_none(), "no connection in the keychain");
    // B wrote nothing into A's folder: no test file left, no checkpoint but A's.
    let a_device =
        a.profile.identity().unwrap().1.as_bytes().iter().fold(String::new(), |mut h, b| {
            use std::fmt::Write;
            let _ = write!(h, "{b:02x}");
            h
        });
    assert!(
        common::files_below(&a_root).iter().all(|p| !p.to_string_lossy().contains(".tdrive-test-"))
    );
    assert!(
        heads(&a_root).iter().all(|p| p
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(&a_device)),
        "{:?}",
        heads(&a_root)
    );

    // "Use a different folder": B connects its own folder (mapped below the scratch directory)
    // without the password: the key installed in the first attempt is still there.
    let b_root = scratch_root.join(&suggested);
    // An absolute root's parents are not created by the store (a relative one's are, on the box).
    std::fs::create_dir_all(b_root.parent().unwrap()).unwrap();
    let b_loc = StorageLocation { root: b_root.to_string_lossy().into_owned(), ..a_loc.clone() };
    let report = b.profile.connect_storage(b_loc.clone(), &host.fingerprint, None).await.unwrap();
    assert!(report.passed(), "{report:?}");
    assert_eq!(b.profile.status().account, AccountState::Ready);
    b.profile.import_bytes(NodeId::ROOT, "b.txt", b"account b".to_vec(), 1).await.unwrap();
    idle(&b).await;
    eventually(IDLE, || (!heads(&b_root).is_empty()).then_some(()))
        .await
        .expect("B wrote its checkpoint");
    idle(&a).await;

    // B's folder is B's own: connecting it again (settings, "change storage") is accepted.
    // (A new key is made for a new connection: installed as the box password would.)
    assert_eq!(
        b.profile.connect_storage(b_loc.clone(), &host.fingerprint, None).await.unwrap_err(),
        AppError::StorageAuthFailed
    );
    install_pending_key(&b, &sshd).await;
    b.profile.connect_storage(b_loc, &host.fingerprint, None).await.unwrap();

    // --- Later, B's checkpoints appear in A's folder (an old client sharing it): A stops
    // syncing, and says why.
    let copied: Vec<PathBuf> = heads(&b_root)
        .into_iter()
        .map(|p| {
            let to = a_root.join("meta/heads").join(p.file_name().unwrap());
            std::fs::copy(&p, &to).unwrap();
            to
        })
        .collect();
    a.profile.sync_now();
    eventually(Duration::from_secs(90), || foreign_halt(&a))
        .await
        .expect("A halts and reports another account's data");
    assert_eq!(a.profile.status().sync, SyncState::Halted);
    // "Check again" while the foreign checkpoints are still there: halted again.
    assert!(a.profile.retry_sync().await.unwrap(), "the checkpoint halt is lifted for a new look");
    eventually(Duration::from_secs(90), || foreign_halt(&a))
        .await
        .expect("still another account's data: halted again");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        foreign_halt(&a).is_some() && a.profile.status().sync == SyncState::Halted,
        "{:?}",
        a.profile.status()
    );

    // Moved away (the owner's fix), "check again": A syncs again, nothing lost.
    for p in &copied {
        std::fs::remove_file(p).unwrap();
    }
    assert!(a.profile.retry_sync().await.unwrap());
    a.profile.import_bytes(NodeId::ROOT, "a2.txt", b"after".to_vec(), 1).await.unwrap();
    idle(&a).await;
    let names: Vec<String> = a
        .profile
        .list(NodeId::ROOT, tcore_app::ListOptions::default())
        .unwrap()
        .entries
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(
        names.contains(&"a.txt".to_owned()) && names.contains(&"a2.txt".to_owned()),
        "{names:?}"
    );
    // A retry with nothing to lift changes nothing.
    assert!(!a.profile.retry_sync().await.unwrap());

    a.profile.shutdown().await;
    b.profile.shutdown().await;
    for d in [&a, &b] {
        let _ = std::fs::remove_dir_all(&d.dir);
    }
}
