// SPDX-License-Identifier: Apache-2.0
//! End-to-end: a companion profile — a second device of the same account on the
//! same machine, in its own directory with its own install secret and secret store, next to
//! the app's profile. Real server binary and local `sshd`; skipped with a message (and passing)
//! when the local `sshd` cannot start.

#![allow(clippy::too_many_lines, reason = "test")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Device, TestServer, config, connect, email, eventually, scratch, sign_up, sshd};
use tcore_app::{
    AccountState, AppError, InstallSecret, ListOptions, MemorySecretStore, NodeId, Problem,
    Profile, SecretStore, SyncState, create_companion_profile,
};

const PW: &str = "companion password";
const IDLE: Duration = Duration::from_secs(60);

fn secret(b: u8) -> InstallSecret {
    InstallSecret::from_bytes(&[b; 32]).unwrap()
}

fn has(p: &Profile, folder: NodeId, name: &str) -> bool {
    p.list(folder, ListOptions::default())
        .is_ok_and(|page| page.entries.iter().any(|e| e.name == name))
}

/// The app's profile: signed up with its own install secret, storage connected.
async fn app(server: &TestServer, sshd: &tcore_store::testing::LocalSshd, mail: &str) -> Device {
    let dir = scratch("companion-app");
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
    let mut cfg = config(&server.url(), false);
    cfg.install_secret = Some(secret(1));
    let profile = Profile::open(&dir, cfg, Arc::clone(&secrets)).await.unwrap();
    let d = Device { profile, dir, secrets };
    sign_up(server, &d, mail, PW).await;
    connect(&d, sshd, None).await;
    d
}

/// A companion's configuration: its own install secret, the extension's tuning.
fn companion_config(server: &TestServer, own: u8) -> tcore_app::ProfileConfig {
    let mut cfg = config(&server.url(), false);
    cfg.install_secret = Some(secret(own));
    cfg.websocket = false;
    cfg.connections = (1, 0);
    cfg.reader_cache_blocks = 1;
    cfg.thumbnail_cache_bytes = 8 << 20;
    cfg.sqlite_cache_kib = Some(256);
    cfg
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_companion_lives_next_to_the_app_and_leaves_cleanly() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let mail = email();
    let app = app(&server, &sshd, &mail).await;
    let app_secret = secret(1);

    // R3 guard: the app's own secret, or none, is refused before anything reaches the server.
    let refused = create_companion_profile(
        scratch("companion-refused"),
        {
            let mut c = companion_config(&server, 1);
            c.install_secret = Some(secret(1));
            c
        },
        Arc::new(MemorySecretStore::new()),
        &mail,
        PW.into(),
        "tDrive · Files",
        Some(&app_secret),
    )
    .await;
    assert!(matches!(refused, Err(AppError::InvalidInput(_))), "{refused:?}");
    let refused = create_companion_profile(
        scratch("companion-nosecret"),
        {
            let mut c = companion_config(&server, 2);
            c.install_secret = None;
            c
        },
        Arc::new(MemorySecretStore::new()),
        &mail,
        PW.into(),
        "tDrive · Files",
        Some(&app_secret),
    )
    .await;
    assert!(matches!(refused, Err(AppError::InvalidInput(_))), "{refused:?}");
    // A wrong password leaves a closed, signed-out directory.
    let wrong_dir = scratch("companion-wrong");
    let wrong = create_companion_profile(
        &wrong_dir,
        companion_config(&server, 2),
        Arc::new(MemorySecretStore::new()),
        &mail,
        "not the password".into(),
        "tDrive · Files",
        Some(&app_secret),
    )
    .await;
    assert!(matches!(wrong, Err(AppError::InvalidCredentials)), "{wrong:?}");

    // The companion: its own directory, secrets and install secret; the app keeps running.
    let comp_dir = scratch("companion");
    let comp_secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
    let comp = create_companion_profile(
        &comp_dir,
        companion_config(&server, 2),
        Arc::clone(&comp_secrets),
        &mail,
        PW.into(),
        "tDrive · Files",
        Some(&app_secret),
    )
    .await
    .unwrap();
    assert_eq!(comp.status().account, AccountState::Ready);
    assert!(comp_secrets.get("session").unwrap().is_some(), "its own secret store");

    // R3: the app is still signed in, sees two devices, and both sync at the same time.
    let devices = app.profile.devices().await.unwrap();
    assert_eq!(devices.len(), 2, "{devices:?}");
    let comp_device = devices.iter().find(|d| !d.current).unwrap();
    assert_eq!(comp_device.name.as_deref(), Some("tDrive · Files"));
    assert_eq!(app.profile.status().account, AccountState::Ready);
    assert!(
        !app.profile.status().problems.contains(&Problem::SignedOutRemotely),
        "{:?}",
        app.profile.status().problems
    );
    app.profile.create_folder(NodeId::ROOT, "From the app").await.unwrap();
    // The companion has no WebSocket: it learns about new ops when asked to sync.
    eventually(Duration::from_secs(30), || {
        comp.sync_now();
        has(&comp, NodeId::ROOT, "From the app").then_some(())
    })
    .await
    .expect("the companion syncs the app's change");
    comp.create_folder(NodeId::ROOT, "From Finder").await.unwrap();
    eventually(Duration::from_secs(30), || {
        has(&app.profile, NodeId::ROOT, "From Finder").then_some(())
    })
    .await
    .expect("the app syncs the companion's change");
    let s = comp.wait_idle(IDLE).await;
    assert_eq!(s.sync, SyncState::Idle, "{s:?}");
    assert!(s.storage_connections <= 1, "one storage connection: {s:?}");
    assert!(!s.server_connected, "no WebSocket");

    // Turning it off: signed out on the server, secrets and directory gone; twice is fine.
    comp.sign_out_and_wipe().await.unwrap();
    assert!(!comp_dir.exists());
    assert!(comp_secrets.get("session").unwrap().is_none());
    assert!(comp_secrets.get("master-key").unwrap().is_none());
    comp.sign_out_and_wipe().await.unwrap();
    assert!(!comp_dir.exists());
    let devices = app.profile.devices().await.unwrap();
    assert_eq!(devices.len(), 1, "{devices:?}");
    assert!(devices[0].current);
    drop(comp);

    // Turning it on again with the same companion secret: one companion device again.
    let again_dir = scratch("companion-again");
    let again_secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
    let again = create_companion_profile(
        &again_dir,
        companion_config(&server, 2),
        Arc::clone(&again_secrets),
        &mail,
        PW.into(),
        "tDrive · Files",
        Some(&app_secret),
    )
    .await
    .unwrap();
    assert_eq!(app.profile.devices().await.unwrap().len(), 2, "replaced, not added");
    // Creating it into a signed-in directory is refused (and leaves it closed).
    again.shutdown().await;
    drop(again);
    let twice = create_companion_profile(
        &again_dir,
        companion_config(&server, 2),
        Arc::clone(&again_secrets),
        &mail,
        PW.into(),
        "tDrive · Files",
        Some(&app_secret),
    )
    .await;
    assert!(matches!(twice, Err(AppError::AlreadySignedIn)), "{twice:?}");
    let again =
        Profile::open(&again_dir, companion_config(&server, 2), again_secrets).await.unwrap();
    assert_eq!(again.status().account, AccountState::Ready);

    // Signed out remotely (the app removes it): its calls fail with an expired session, and it
    // wipes itself when asked.
    let id = app.profile.devices().await.unwrap().into_iter().find(|d| !d.current).unwrap().id;
    app.profile.remove_device(id).await.unwrap();
    let err = again.devices().await.unwrap_err();
    assert_eq!(err, AppError::SessionExpired, "{err}");
    eventually(Duration::from_secs(30), || {
        again.sync_now();
        again.status().problems.contains(&Problem::SignedOutRemotely).then_some(())
    })
    .await
    .expect("a revoked companion notices without a WebSocket");
    again.sign_out_and_wipe().await.unwrap();
    assert!(!again_dir.exists());
    assert_eq!(app.profile.devices().await.unwrap().len(), 1);
    assert_eq!(app.profile.status().account, AccountState::Ready, "the app stays signed in");

    app.profile.shutdown().await;
}
