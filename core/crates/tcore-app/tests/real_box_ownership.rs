// SPDX-License-Identifier: Apache-2.0
//! Storage ownership against the real Storage Box test sub-account (with a local server): what a
//! folder holds as an account sees it (empty / own / foreign) and a first connection into the
//! per-account folder layout `tdrive/<account id>/v1`. Ignored by default; run manually:
//!
//! ```text
//! RUSTUP_TOOLCHAIN=stable cargo test -p tcore-app --test real_box_ownership -- --ignored --nocapture
//! ```
//!
//! Credentials come from `~/.config/tdrive/storage-box.env` as for `real_box.rs`; nothing identifying
//! the account (host, user, key) is printed. Everything happens inside one new directory
//! `verify-<random>/` (the per-account layout is created inside it, never at the box's top
//! level), a few KiB are written, and the directory is deleted and verified gone at the end —
//! also after a failure.

#![allow(clippy::too_many_lines, clippy::cast_possible_truncation, reason = "test")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{TestServer, email};
use tcore_app::{
    AccountState, MemorySecretStore, NodeId, Profile, SecretStore, StorageContents,
    StorageLocation, SyncState, account_root,
};
use tcore_store::sftp::{HostKeyPolicy, PoolConfig, SftpConfig, SftpKey, SftpStore};
use tcore_store::{BlobPath, BlobStore, EntryKind, Lane, StoreError, delete_tree, list_all};

struct Creds {
    host: String,
    port: u16,
    user: String,
    key: String,
}

fn credentials() -> Option<Creds> {
    let home = std::env::var("HOME").ok()?;
    let text =
        std::fs::read_to_string(std::path::Path::new(&home).join(".config/tdrive/storage-box.env"))
            .ok()?;
    let (mut host, mut port, mut user, mut key) = (None, None, None, None);
    for line in text.lines() {
        let line = line.trim().trim_start_matches("export ").trim();
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim().trim_matches('"').trim_matches('\'').to_owned();
        match k.trim() {
            "SBOX_HOST" => host = Some(v),
            "SBOX_PORT" => port = v.parse().ok(),
            "SBOX_USER" => user = Some(v),
            "SBOX_KEY" => key = Some(v),
            _ => {}
        }
    }
    let key_path = key?;
    let key_path =
        key_path.strip_prefix("~/").map_or(key_path.clone(), |rest| format!("{home}/{rest}"));
    let key = std::fs::read_to_string(key_path).ok()?;
    Some(Creds { host: host?, port: port.unwrap_or(23), user: user?, key })
}

/// An error's kind only (its text may name the host).
fn kind(e: &impl std::fmt::Debug) -> String {
    format!("{e:?}").split(['(', ' ', '{']).next().unwrap_or_default().to_owned()
}

fn config(url: &str) -> tcore_app::ProfileConfig {
    let mut c = common::config(url, true);
    c.connections = (1, 1);
    c
}

async fn profile(
    url: &str,
    tag: &str,
    server: &TestServer,
    key: &str,
) -> (Profile, Arc<dyn SecretStore>) {
    let dir = common::scratch(tag);
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
    let p = Profile::open(&dir, config(url), Arc::clone(&secrets)).await.unwrap();
    common::sign_up(
        server,
        &common::Device { profile: p.clone(), dir, secrets: Arc::clone(&secrets) },
        &email(),
        "pw ownership",
    )
    .await;
    // The existing test key stands in for the generated one (not installed: that would change
    // the sub-account).
    secrets.set("storage-key-pending", key.as_bytes()).unwrap();
    (p, secrets)
}

fn admin_store(cred: &Creds, fingerprint: Option<&str>) -> SftpStore {
    let mut cfg = SftpConfig::new(cred.host.clone(), cred.user.clone());
    cfg.port = cred.port;
    cfg.root = String::new();
    cfg.host_key = fingerprint
        .map_or(HostKeyPolicy::TrustOnFirstUse, |fp| HostKeyPolicy::Pinned(vec![fp.to_owned()]));
    cfg.pool =
        PoolConfig { interactive_connections: 1, bulk_connections: 1, ..PoolConfig::default() };
    SftpStore::new(cfg, SftpKey::from_openssh(&cred.key, None).unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Storage Box: run manually (see the module documentation)"]
async fn real_storage_box_ownership() {
    let Some(cred) = credentials() else {
        eprintln!("SKIPPED: no credentials for the test sub-account");
        return;
    };
    let server = TestServer::start().await;
    let url = server.url();
    let tag: String = {
        let n =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        format!("{:016x}", (n as u64) ^ (u64::from(std::process::id()) << 32))
    };
    let dir_name = format!("verify-{tag}");
    let at = |root: String| StorageLocation {
        host: cred.host.clone(),
        port: cred.port,
        user: cred.user.clone(),
        root,
    };
    let mut confirmed: Vec<String> = Vec::new();
    let mut fingerprint: Option<String> = None;

    let result: Result<(), String> = async {
        let (a, a_secrets) = profile(&url, "own-a", &server, &cred.key).await;
        let a_id = a.identity().ok_or("A has no identity")?.0;
        let a_root = format!("{dir_name}/{}", account_root(a_id));
        let host = a.probe_storage(&at(a_root.clone())).await.map_err(|e| format!("probe: {}", kind(&e)))?;
        fingerprint = Some(host.fingerprint.clone());

        // Before anything is written: the per-account folder is empty for A.
        let before = a.inspect_storage_for_tests(at(a_root.clone()), &host.fingerprint).await.map_err(|e| format!("inspect: {}", kind(&e)))?;
        if before != StorageContents::Empty {
            return Err(format!("fresh folder classified {before:?}"));
        }
        confirmed.push("a missing per-account folder is Empty".into());

        // First connection into the per-account layout (the nested folders are created).
        let report = a.connect_storage(at(a_root.clone()), &host.fingerprint, None).await.map_err(|e| format!("connect: {}", kind(&e)))?;
        if !report.passed() || a.status().account != AccountState::Ready {
            return Err(format!("connection test failed: {:?}", report.steps.iter().map(|s| format!("{:?}", s.step)).collect::<Vec<_>>()));
        }
        a.import_bytes(NodeId::ROOT, "ownership.txt", b"real box ownership check".to_vec(), 1).await.map_err(|e| format!("import: {}", kind(&e)))?;
        let s = a.wait_idle(Duration::from_mins(5)).await;
        if s.sync != SyncState::Idle {
            return Err(format!("A not idle: {:?} {:?}", s.sync, s.problems));
        }
        confirmed.push("first connect into tdrive/<account id>/v1 (inside the test directory) passed the connection test and synced".into());

        // The layout on the box: `tdrive/<A's id>/v1/meta/heads/<A's checkpoint>`.
        let admin = admin_store(&cred, Some(&host.fingerprint));
        let tdrive = list_all(&admin, Lane::Interactive, &BlobPath::new(format!("{dir_name}/tdrive")).unwrap()).await.map_err(|e| format!("list: {}", kind(&e)))?;
        let names: Vec<String> = tdrive.iter().filter(|e| matches!(e.kind, EntryKind::Dir)).map(|e| e.name.clone()).collect();
        let a_hex = account_root(a_id).split('/').nth(1).unwrap_or_default().to_owned();
        if names != vec![a_hex] {
            return Err(format!("unexpected folders below tdrive/: {}", names.len()));
        }
        let mut heads = Vec::new();
        for _ in 0..60 {
            heads = list_all(&admin, Lane::Interactive, &BlobPath::new(format!("{a_root}/meta/heads")).unwrap()).await.unwrap_or_default();
            if !heads.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        admin.shutdown().await;
        if heads.is_empty() {
            return Err("no checkpoint in the per-account folder".into());
        }
        confirmed.push(format!("per-account folder holds {} checkpoint file(s) under meta/heads", heads.len()));

        // Now A's own.
        let own = a.inspect_storage_for_tests(at(a_root.clone()), &host.fingerprint).await.map_err(|e| format!("inspect: {}", kind(&e)))?;
        if own != StorageContents::Own {
            return Err(format!("A's folder classified {own:?} for A"));
        }
        confirmed.push("the folder is Own for its account (checkpoint authenticates)".into());
        // Connecting it again ("change storage", the test key again) is accepted.
        a_secrets.set("storage-key-pending", cred.key.as_bytes()).map_err(|e| format!("secret: {}", kind(&e)))?;
        a.connect_storage(at(a_root.clone()), &host.fingerprint, None).await.map_err(|e| format!("reconnect: {}", kind(&e)))?;
        confirmed.push("connecting the own folder again is accepted".into());
        a.shutdown().await;

        // Another account: A's folder is foreign, its own folder next to it is empty.
        let (b, _) = profile(&url, "own-b", &server, &cred.key).await;
        let b_id = b.identity().ok_or("B has no identity")?.0;
        let foreign = b.inspect_storage_for_tests(at(a_root.clone()), &host.fingerprint).await.map_err(|e| format!("inspect: {}", kind(&e)))?;
        if foreign != StorageContents::Foreign {
            return Err(format!("A's folder classified {foreign:?} for B"));
        }
        let b_own = b.inspect_storage_for_tests(at(format!("{dir_name}/{}", account_root(b_id))), &host.fingerprint).await.map_err(|e| format!("inspect: {}", kind(&e)))?;
        if b_own != StorageContents::Empty {
            return Err(format!("B's folder classified {b_own:?}"));
        }
        let legacy = b.inspect_storage_for_tests(at(format!("{dir_name}/tdrive/v1")), &host.fingerprint).await.map_err(|e| format!("inspect: {}", kind(&e)))?;
        if legacy != StorageContents::Empty {
            return Err(format!("legacy-style folder classified {legacy:?}"));
        }
        confirmed.push("another account sees the folder as Foreign; its own per-account folder and a legacy tdrive/v1 next to it as Empty".into());
        b.shutdown().await;
        Ok(())
    }
    .await;

    // Clean up: delete the test directory and verify it is gone (also after a failure).
    let admin = admin_store(&cred, fingerprint.as_deref());
    let dir = BlobPath::new(dir_name.clone()).unwrap();
    let removed = delete_tree(&admin, Lane::Bulk, &dir).await;
    let gone = matches!(admin.stat(Lane::Bulk, &dir).await, Err(StoreError::NotFound));
    let listed = list_all(&admin, Lane::Bulk, &BlobPath::root())
        .await
        .map(|l| l.iter().any(|e| e.name == dir_name));
    admin.shutdown().await;
    for c in &confirmed {
        println!("real box confirmed: {c}");
    }
    if let Ok((files, dirs)) = removed {
        println!("real box: cleanup removed {files} files and {dirs} directories");
    }
    println!(
        "real box: test directory deleted: {}, absent from the listing: {}",
        gone,
        listed.as_ref().ok() == Some(&false)
    );
    assert!(gone, "the test directory is gone");
    assert_eq!(listed.ok(), Some(false), "the test directory is not listed any more");
    if let Err(e) = result {
        panic!("real box run failed: {e}");
    }
}
