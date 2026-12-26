// SPDX-License-Identifier: Apache-2.0
//! The two-device scenario once against the real Storage Box test sub-account, with a local
//! server. Ignored by default; run manually:
//!
//! ```text
//! RUSTUP_TOOLCHAIN=stable cargo test --release -p tcore-app --test real_box -- --ignored --nocapture
//! ```
//!
//! Credentials come from `~/.config/tdrive/storage-box.env` (`SBOX_HOST`, `SBOX_PORT`, `SBOX_USER`,
//! `SBOX_KEY` = path of a private key that already works; the last `SBOX_KEY` line wins). The
//! account key is NOT installed on the box (that would change the sub-account): the existing
//! key is handed to the facade as its pending key. Limits: at most 400 MiB written, at most 4
//! connections (2 per device), everything under one directory `tdrive-e2e-<random>/`, which is
//! deleted and verified gone. Nothing identifying the account (host, user, key path) is
//! printed.

#![allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::unreadable_literal,
    clippy::too_many_lines,
    reason = "test"
)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{TestServer, content, email};
use tcore_app::{
    AccountState, ListOptions, MemorySecretStore, NodeId, Profile, SecretStore, StorageLocation,
    SyncState,
};
use tcore_store::sftp::{HostKeyPolicy, PoolConfig, SftpConfig, SftpKey, SftpStore};
use tcore_store::{BlobPath, BlobStore, Lane, StoreError, delete_tree, list_all};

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
    let mut host = None;
    let mut port = None;
    let mut user = None;
    let mut key = None;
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

fn config(url: &str) -> tcore_app::ProfileConfig {
    let mut c = common::config(url, true);
    c.connections = (1, 1);
    c
}

async fn idle(p: &Profile, what: &str) {
    let s = p.wait_idle(Duration::from_mins(30)).await;
    assert_eq!(
        s.sync,
        SyncState::Idle,
        "{what}: not idle ({:?}, problems {:?})",
        s.sync,
        s.problems
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "real Storage Box: run manually (see the module documentation)"]
async fn real_storage_box_two_devices() {
    let Some(cred) = credentials() else {
        eprintln!("SKIPPED: no credentials for the test sub-account");
        return;
    };
    let server = TestServer::start().await;
    let url = server.url();
    let mail = email();
    let tag: String = {
        let n =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        format!("{:08x}", (n as u64) ^ u64::from(std::process::id()))
    };
    let dir_name = format!("tdrive-e2e-{tag}");
    let location = StorageLocation {
        host: cred.host.clone(),
        port: cred.port,
        user: cred.user.clone(),
        root: dir_name.clone(),
    };
    let mut numbers = Vec::new();

    let result = async {
        // --- A: sign up, connect (the existing test key stands in for the generated one).
        let a_dir = common::scratch("box-a");
        let a_secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
        let a = Profile::open(&a_dir, config(&url), Arc::clone(&a_secrets)).await.unwrap();
        common::sign_up(&server, &common::Device { profile: a.clone(), dir: a_dir.clone(), secrets: Arc::clone(&a_secrets) }, &mail, "pw one").await;
        a_secrets.set("storage-key-pending", cred.key.as_bytes()).unwrap();
        let t = Instant::now();
        let host = a.probe_storage(&location).await.map_err(|e| format!("probe: {e}"))?;
        numbers.push(format!("probe (host found + SSH): {} ms", t.elapsed().as_millis()));
        let t = Instant::now();
        let report = a.connect_storage(location.clone(), &host.fingerprint, None).await.map_err(|e| format!("connect: {e}"))?;
        numbers.push(format!(
            "connection test: {} ms ({}), remote sha256: {}",
            t.elapsed().as_millis(),
            report.steps.iter().map(|s| format!("{:?} {} ms", s.step, s.duration.as_millis())).collect::<Vec<_>>().join(", "),
            report.remote_hash
        ));
        assert_eq!(a.status().account, AccountState::Ready);

        // --- A uploads: a file over one full real segment (256 MiB + 4 MiB), one of a few
        // blocks, tiny packed ones.
        let docs = a.create_folder(NodeId::ROOT, "Docs").await.unwrap();
        let big = content((260 << 20) + 123, 5, b"BOX-E2E");
        let medium = content((3 << 20) + 7, 6, b"BOX-E2E");
        std::fs::write(a_dir.join("big.bin"), &big).unwrap();
        std::fs::write(a_dir.join("medium.bin"), &medium).unwrap();
        let t = Instant::now();
        let big_id = a.import_file(docs, &a_dir.join("big.bin"), None).await.unwrap();
        let medium_id = a.import_file(docs, &a_dir.join("medium.bin"), None).await.unwrap();
        for i in 0..5u8 {
            a.import_bytes(docs, &format!("tiny-{i}.txt"), content(300 + usize::from(i), i, b"T"), 1).await.unwrap();
        }
        let staged = t.elapsed();
        idle(&a, "A after uploads").await;
        let up = t.elapsed();
        let bytes_up = (big.len() + medium.len()) as f64;
        numbers.push(format!(
            "upload of {:.1} MiB incl. staging copy + pinning ({} ms) and verification: {:.1} s, {:.1} MB/s",
            bytes_up / 1048576.0,
            staged.as_millis(),
            up.as_secs_f64(),
            bytes_up / 1e6 / up.as_secs_f64()
        ));

        // --- B signs in, sees the tree, gets changes live, downloads and verifies.
        let b_dir = common::scratch("box-b");
        let b = Profile::open(&b_dir, config(&url), Arc::new(MemorySecretStore::new())).await.unwrap();
        b.sign_in(&mail, "pw one".into(), "B").await.unwrap();
        idle(&b, "B after sign-in").await;
        let listed = b.list(docs, ListOptions::default()).unwrap();
        assert_eq!(listed.total, 7);
        let mut watch = b.watch_folder(docs).unwrap();
        watch.next().await.unwrap();
        let t = Instant::now();
        let live = a.create_folder(docs, "live").await.unwrap();
        let seen = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let c = watch.next().await.unwrap().unwrap();
                if c.added.iter().any(|e| e.id == live) {
                    return;
                }
            }
        })
        .await;
        assert!(seen.is_ok(), "B saw A's folder live");
        numbers.push(format!("live change A → B: {} ms", t.elapsed().as_millis()));
        let r = b.open_file(medium_id).unwrap();
        let t = Instant::now();
        let piece = r.read(1 << 20, 4096).await.unwrap();
        numbers.push(format!("ranged read 4 KiB (cold): {} ms", t.elapsed().as_millis()));
        assert_eq!(piece, medium[1 << 20..(1 << 20) + 4096].to_vec());
        let dest = b_dir.join("big.out");
        let t = Instant::now();
        let ticket = b.export_file(big_id, &dest).await.unwrap();
        b.wait_export(&ticket.id, Duration::from_secs(3600)).await.unwrap();
        let down = t.elapsed();
        numbers.push(format!("download (export) of {:.1} MiB: {:.1} s, {:.1} MB/s", big.len() as f64 / 1048576.0, down.as_secs_f64(), big.len() as f64 / 1e6 / down.as_secs_f64()));
        assert!(std::fs::read(&dest).unwrap() == big, "downloaded content matches");
        let _ = std::fs::remove_file(&dest);
        b.rename(medium_id, "renamed.bin").await.unwrap();
        idle(&b, "B after rename").await;
        idle(&a, "A after B's rename").await;
        assert_eq!(a.item(medium_id).unwrap().name, "renamed.bin");
        let space = b.storage_space().await.unwrap();
        numbers.push(format!("storage: {:.1} GiB used of {:.1} GiB", space.used as f64 / 1073741824.0, space.total as f64 / 1073741824.0));
        a.shutdown().await;
        b.shutdown().await;

        // Diagnostics API: 16 MiB each way inside the same directory.
        let d = tcore_app::diagnostics::sftp_throughput(&location, &host.fingerprint, &cred.key, 16).await.map_err(|e| format!("diag: {e}"))?;
        numbers.push(format!("diagnostics 16 MiB: connect {} ms, up {:.1} MB/s, down {:.1} MB/s, remote hash {}", d.connect.as_millis(), d.upload_mb_per_s, d.download_mb_per_s, d.remote_hash));
        Ok::<String, String>(host.fingerprint)
    }
    .await;

    // --- Clean up: delete the directory and verify it is gone (also after a failure).
    let mut cfg = SftpConfig::new(cred.host.clone(), cred.user.clone());
    cfg.port = cred.port;
    cfg.root = String::new();
    cfg.host_key = match &result {
        Ok(fp) => HostKeyPolicy::Pinned(vec![fp.clone()]),
        Err(_) => HostKeyPolicy::TrustOnFirstUse,
    };
    cfg.pool =
        PoolConfig { interactive_connections: 1, bulk_connections: 1, ..PoolConfig::default() };
    let store = SftpStore::new(cfg, SftpKey::from_openssh(&cred.key, None).unwrap()).unwrap();
    let dir = BlobPath::new(dir_name.clone()).unwrap();
    let removed = delete_tree(&store, Lane::Bulk, &dir).await;
    let gone = matches!(store.stat(Lane::Bulk, &dir).await, Err(StoreError::NotFound));
    let listed = list_all(&store, Lane::Bulk, &BlobPath::root())
        .await
        .map(|l| l.iter().any(|e| e.name == dir_name));
    store.shutdown().await;
    for n in &numbers {
        println!("real box: {n}");
    }
    if let Ok((files, dirs)) = removed {
        println!("real box: cleanup removed {files} files and {dirs} directories");
    }
    assert!(gone, "the test directory is gone");
    assert_eq!(listed.ok(), Some(false), "the test directory is not listed any more");
    if let Err(e) = result {
        panic!("real box run failed: {e}");
    }
}
