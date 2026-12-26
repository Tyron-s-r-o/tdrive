// SPDX-License-Identifier: Apache-2.0
//! Problems found when the apps were first wired to the core, kept as regression tests:
//!
//! - "transfer queue: database is locked" about once in three runs: concurrent writers on the
//!   profile database (the transfer queue read-then-wrote in a deferred transaction). Hammered
//!   here with concurrent uploads, listings, renames and remote changes on one profile; any
//!   error fails the test.
//! - A profile directory is opened by one process at a time; a second opener gets
//!   [`AppError::ProfileInUse`].
//! - A change made while another device's feed is still connecting reaches it at once (not
//!   only at the next poll, 30 s later).
//!
//! The server-backed tests skip (passing) when the local `sshd` cannot start.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    reason = "test"
)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{TestServer, config, connect, content, device, email, scratch, sign_up, sshd};
use tcore_app::{
    AppError, ListOptions, MemorySecretStore, NodeId, Profile, SecretStore, SyncState,
};

const PW: &str = "correct horse battery staple";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_profile_directory_has_one_opener_at_a_time() {
    let dir = scratch("lock");
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
    let cfg = config("http://127.0.0.1:9", false);
    let first = Profile::open(&dir, cfg.clone(), Arc::clone(&secrets)).await.unwrap();
    let second = Profile::open(&dir, cfg.clone(), Arc::clone(&secrets)).await;
    assert_eq!(second.err(), Some(AppError::ProfileInUse));
    first.shutdown().await;
    drop(first);
    let again = Profile::open(&dir, cfg, secrets).await;
    assert!(again.is_ok(), "the lock goes with the profile: {:?}", again.err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_facade_calls_never_see_a_locked_database() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let url = server.url();
    let mail = email();
    let a = device(&url, "hammer-a", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    let b = device(&url, "hammer-b", false).await;
    b.profile.sign_in(&mail, PW.to_owned(), "Mac B").await.unwrap();
    let folder = a.profile.create_folder(NodeId::ROOT, "hammer").await.unwrap();
    let errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut tasks = Vec::new();
    // Uploads (small packed files and multi-segment ones) on A.
    for t in 0..3u8 {
        let (p, errors) = (a.profile.clone(), Arc::clone(&errors));
        tasks.push(tokio::spawn(async move {
            let mut i = 0u32;
            // Bounded: the point is concurrency, not volume (each blob is a full SFTP upload).
            while Instant::now() < deadline && i < 30 {
                let size = if i.is_multiple_of(3) { 9_000 } else { 700 };
                if let Err(e) = p
                    .import_bytes(folder, &format!("f-{t}-{i}.bin"), content(size, t, b"H"), 1)
                    .await
                {
                    errors.lock().unwrap().push(format!("import: {e}"));
                }
                i += 1;
            }
        }));
    }
    // Listings, item lookups, transfer lists and status on A.
    {
        let (p, errors) = (a.profile.clone(), Arc::clone(&errors));
        tasks.push(tokio::spawn(async move {
            while Instant::now() < deadline {
                match p.list(folder, ListOptions::default()) {
                    Ok(page) => {
                        for e in page.entries.iter().take(3) {
                            if let Err(err) = p.item(e.id)
                                && err != AppError::NotFound
                            {
                                errors.lock().unwrap().push(format!("item: {err}"));
                            }
                        }
                    }
                    Err(e) => errors.lock().unwrap().push(format!("list: {e}")),
                }
                if let Err(e) = p.transfers() {
                    errors.lock().unwrap().push(format!("transfers: {e}"));
                }
                let _ = p.status();
                tokio::task::yield_now().await;
            }
        }));
    }
    // Renames and folders on A.
    {
        let (p, errors) = (a.profile.clone(), Arc::clone(&errors));
        tasks.push(tokio::spawn(async move {
            let mut i = 0u32;
            while Instant::now() < deadline {
                match p.create_folder(folder, &format!("d-{i}")).await {
                    Ok(id) => {
                        if let Err(e) = p.rename(id, &format!("d-{i}-renamed")).await {
                            errors.lock().unwrap().push(format!("rename: {e}"));
                        }
                    }
                    Err(e) => errors.lock().unwrap().push(format!("create folder: {e}")),
                }
                p.sync_now();
                i += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }));
    }
    // Remote changes from B that A fetches and applies meanwhile.
    {
        let (p, errors) = (b.profile.clone(), Arc::clone(&errors));
        tasks.push(tokio::spawn(async move {
            let mut i = 0u32;
            while Instant::now() < deadline && i < 40 {
                if let Err(e) = p
                    .import_bytes(NodeId::ROOT, &format!("b-{i}.txt"), content(500, 9, b"B"), 1)
                    .await
                {
                    errors.lock().unwrap().push(format!("B import: {e}"));
                }
                i += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let errors = errors.lock().unwrap().clone();
    assert!(
        errors.is_empty(),
        "{} errors, first: {:?}",
        errors.len(),
        errors.iter().take(5).collect::<Vec<_>>()
    );
    for d in [&a, &b] {
        let s = d.profile.wait_idle(Duration::from_secs(300)).await;
        assert_eq!(s.sync, SyncState::Idle, "{s:?}");
        assert!(s.problems.is_empty(), "{:?}", s.problems);
    }
    let a_names = a.profile.list(folder, ListOptions::default()).unwrap().entries.len();
    assert!(a_names > 10, "the hammer made changes ({a_names})");
    // "Idle" is relative to the head a device knows; B learns A's last changes from the feed.
    let converged = common::eventually(Duration::from_secs(60), || {
        (b.profile.list(folder, ListOptions::default()).ok()?.entries.len() == a_names)
            .then_some(())
    })
    .await;
    assert!(converged.is_some(), "both devices converge on {a_names} entries");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_made_while_the_feed_connects_arrives_without_waiting_for_the_poll() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let url = server.url();
    let mail = email();
    let a = device(&url, "window-a", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    let b = device(&url, "window-b", false).await;
    b.profile.sign_in(&mail, PW.to_owned(), "Mac B").await.unwrap();
    b.profile.wait_idle(Duration::from_secs(60)).await;
    let common::Device { profile, dir, secrets } = b;
    profile.shutdown().await;
    drop(profile);
    let cfg = config(&url, false);
    for round in 0..5u32 {
        // B starts again (a new feed connection); A changes something at once, while B's feed
        // is connecting and its first fetch may be in flight.
        let reopened = Profile::open(&dir, cfg.clone(), Arc::clone(&secrets)).await.unwrap();
        let name = format!("window-{round}.txt");
        a.profile.import_bytes(NodeId::ROOT, &name, content(300, 3, b"W"), 1).await.unwrap();
        let started = Instant::now();
        let seen = common::eventually(Duration::from_secs(12), || {
            reopened
                .list(NodeId::ROOT, ListOptions::default())
                .ok()?
                .entries
                .iter()
                .any(|e| e.name == name)
                .then_some(())
        })
        .await;
        assert!(
            seen.is_some(),
            "round {round}: B did not see {name} within 12 s (the poll interval is 30 s)"
        );
        assert!(started.elapsed() < Duration::from_secs(12));
        reopened.shutdown().await;
        drop(reopened);
    }
}
