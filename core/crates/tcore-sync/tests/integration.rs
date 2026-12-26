// SPDX-License-Identifier: Apache-2.0
//! A realistic session over the real layers: content encryption (`tcore-format`), key
//! wrapping (`tcore-crypto`), storage (`tcore-store`: local directory and in-memory stores),
//! transfers (`tcore-transfer` upload engine), SQLite (`tcore-meta`), and the in-memory server.
//!
//! Two devices build a tree with files of several sizes (a multi-segment one with reduced
//! segment sizes, single-segment ones, small packed ones), edit offline on both, reconnect and
//! converge; garbage of a permanently deleted file is collected; a third device is restored
//! from the box snapshot alone, with the server gone.

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    reason = "test"
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_crypto::{AccountId, DeviceId, MasterKey};
use tcore_format::content::ContentParams;
use tcore_meta::db::{Db, StateRead, export_tree};
use tcore_meta::sealed::tree_hash;
use tcore_meta::{NodeId, NodeKind, TreeRead};
use tcore_store::{BlobStore, CancelToken, LocalDirStore, MemoryStore};
use tcore_sync::driver::{Executor, SyncDriver, list_folder, versions_of};
use tcore_sync::{
    Engine, EngineConfig, EngineKeys, FileContent, Intent, MemoryTransport, OpLogTransport, Phase,
};

const MK: [u8; 32] = [42; 32];

fn config() -> EngineConfig {
    EngineConfig {
        page_limit: 50,
        batch_limit: 20,
        poll_interval_ms: 200,
        checkpoint_interval_ms: 100,
        checkpoint_read_interval_ms: 300,
        snapshot_every_ops: 1,
        trash_retention_ms: 30 * 86_400_000,
        purge_interval_ms: 60_000,
        gc_interval_ms: 300,
        gc_quiet_ms: 0,
        gc_min_age_ms: 0,
        gc_list_units: 2,
        gc_pass_max_age_ms: 7 * 86_400_000,
        part_max_age_ms: 7 * 86_400_000,
        snapshots_kept: 2,
        max_uploads: 3,
        // Reduced sizes: 1 KiB blocks, 4 KiB segments.
        content_params: ContentParams::new(1024, 4).expect("params"),
        pack_threshold: 2048,
        max_pack_size: 64 * 1024,
        min_backoff_ms: 20,
        max_backoff_ms: 200,
        write_checkpoints: true,
        write_snapshots: true,
        purge_trash: true,
        seal_ops: true,
    }
}

struct Device {
    driver: Arc<SyncDriver<DeterministicRandom>>,
    transport: Arc<MemoryTransport>,
}

fn device(
    dir: &Path,
    name: &str,
    account: AccountId,
    id: DeviceId,
    transport: &MemoryTransport,
    store: Arc<dyn BlobStore>,
) -> Device {
    let db = Db::open(dir.join(format!("{name}.sqlite3"))).expect("db");
    let keys = EngineKeys::from_master(account, id, &MasterKey::from_bytes(MK));
    let collection = keys.collection().clone();
    let engine = Engine::open(db, keys, config(), DeterministicRandom::new(name.as_bytes()))
        .expect("engine");
    let t = Arc::new(transport.for_device(id));
    let exec = Executor::new(t.clone(), store, collection);
    Device { driver: SyncDriver::new(engine, exec, None, Duration::from_millis(10)), transport: t }
}

async fn settle(d: &Device) {
    let cancel = CancelToken::new();
    let st = d
        .driver
        .run_until_idle(&*d.transport, Duration::from_secs(30), &cancel)
        .await
        .expect("idle");
    assert!(st.halt.is_none(), "halted: {:?}", st.halt);
}

async fn find(d: &Device, folder: NodeId, name: &str) -> Option<tcore_meta::db::LocalEntry> {
    d.driver
        .with_engine(|e| list_folder(e, folder).expect("list"))
        .await
        .into_iter()
        .find(|e| e.name == name && !e.trashed)
}

async fn content(d: &Device, node: NodeId, tmp: &Path, tag: &str) -> Vec<u8> {
    let versions = d.driver.with_engine(|e| versions_of(e, node).expect("versions")).await;
    let head = d
        .driver
        .with_engine(|e| {
            tcore_meta::db::SqlTree::new(e.db().conn(), None)
                .node(node)
                .ok()
                .flatten()
                .and_then(|n| n.head)
        })
        .await
        .expect("head");
    let v = versions.into_iter().find(|v| v.id == head).expect("head version");
    let out = tmp.join(format!("out-{tag}"));
    d.driver.open_content(&v, &out).await.expect("download");
    std::fs::read(out).expect("read")
}

/// Large content, pinned with the test content parameters.
fn large(path: String, size: u64) -> FileContent {
    let (block_digests, digest) =
        tcore_sync::spec::pin_source(std::path::Path::new(&path), size, config().content_params)
            .expect("pin");
    FileContent::Large { path, size, block_digests, digest }
}

fn bytes(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(17).wrapping_add(seed)).collect()
}

fn write_source(dir: &Path, name: &str, data: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, data).expect("write");
    p
}

async fn tree_hash_of(d: &Device) -> [u8; 32] {
    d.driver.with_engine(|e| tree_hash(&export_tree(e.db().conn()).expect("tree"))).await
}

async fn session(store: Arc<dyn BlobStore>, dir: &Path) {
    let account = AccountId([7; 16]);
    let (ida, idb, idc) = (DeviceId([0xa; 16]), DeviceId([0xb; 16]), DeviceId([0xc; 16]));
    let server = MemoryTransport::new(ida);
    let a = device(dir, "a", account, ida, &server, store.clone());
    let b = device(dir, "b", account, idb, &server, store.clone());
    let cancel = CancelToken::new();

    // --- A builds a tree.
    let big = bytes(10 * 1024 + 123, 1); // 3 segments of 4 KiB
    let medium = bytes(3000, 2); // one segment
    let big_path = write_source(dir, "big.bin", &big);
    let medium_path = write_source(dir, "medium.txt", &medium);
    let r = a
        .driver
        .submit(
            vec![
                Intent::CreateFolder { parent: NodeId::ROOT, name: "Docs".into() },
                Intent::CreateFolder { parent: NodeId::ROOT, name: "Photos".into() },
            ],
            &cancel,
        )
        .await
        .expect("submit");
    let docs = r[0].as_ref().expect("docs").node;
    let photos = r[1].as_ref().expect("photos").node;
    let r = a
        .driver
        .submit(
            vec![
                Intent::CreateFile {
                    parent: docs,
                    name: "big.bin".into(),
                    content: large(big_path.to_string_lossy().into(), big.len() as u64),
                    modified_ms: 1,
                    digest: None,
                },
                Intent::CreateFile {
                    parent: docs,
                    name: "medium.txt".into(),
                    content: large(medium_path.to_string_lossy().into(), medium.len() as u64),
                    modified_ms: 1,
                    digest: None,
                },
                Intent::CreateFile {
                    parent: docs,
                    name: "small1.txt".into(),
                    content: FileContent::Small(bytes(100, 3)),
                    modified_ms: 1,
                    digest: None,
                },
                Intent::CreateFile {
                    parent: docs,
                    name: "small2.txt".into(),
                    content: FileContent::Small(bytes(500, 4)),
                    modified_ms: 1,
                    digest: None,
                },
                Intent::CreateFile {
                    parent: photos,
                    name: "doomed.txt".into(),
                    content: FileContent::Small(bytes(50, 5)),
                    modified_ms: 1,
                    digest: None,
                },
                Intent::CreateFile {
                    parent: photos,
                    name: "old.bin".into(),
                    content: large(big_path.to_string_lossy().into(), big.len() as u64),
                    modified_ms: 1,
                    digest: None,
                },
            ],
            &cancel,
        )
        .await
        .expect("submit");
    assert!(r.iter().all(Result::is_ok), "{r:?}");
    let doomed = r[4].as_ref().expect("doomed").node;
    let old_bin = r[5].as_ref().expect("old").node;
    settle(&a).await;
    settle(&b).await;

    // --- B sees everything and decrypts A's content.
    let big_b = find(&b, docs, "big.bin").await.expect("big on B");
    assert_eq!(big_b.size, Some(big.len() as u64));
    assert_eq!(content(&b, big_b.id, dir, "big-b").await, big);
    let small1 = find(&b, docs, "small1.txt").await.expect("small1 on B");
    assert_eq!(content(&b, small1.id, dir, "small1-b").await, bytes(100, 3));
    let medium_node = find(&b, docs, "medium.txt").await.expect("medium").id;

    // --- Both edit offline.
    server.set_offline(true);
    let medium_a = bytes(2500, 20);
    let medium_b = bytes(3500, 30);
    let pa = write_source(dir, "medium-a.txt", &medium_a);
    let pb = write_source(dir, "medium-b.txt", &medium_b);
    let r = a
        .driver
        .submit(
            vec![
                Intent::Rename { node: small1.id, name: "renamed.txt".into() },
                Intent::UpdateFile {
                    node: medium_node,
                    content: large(pa.to_string_lossy().into(), medium_a.len() as u64),
                    modified_ms: 2,
                    digest: None,
                },
                Intent::Trash { node: doomed },
            ],
            &cancel,
        )
        .await
        .expect("a offline");
    assert!(r.iter().all(Result::is_ok), "{r:?}");
    let r = b
        .driver
        .submit(
            vec![
                Intent::UpdateFile {
                    node: medium_node,
                    content: large(pb.to_string_lossy().into(), medium_b.len() as u64),
                    modified_ms: 3,
                    digest: None,
                },
                Intent::CreateFile {
                    parent: photos,
                    name: "new.jpg".into(),
                    content: FileContent::Small(bytes(1500, 6)),
                    modified_ms: 3,
                    digest: None,
                },
                Intent::Move { node: big_b.id, parent: photos, name: None },
            ],
            &cancel,
        )
        .await
        .expect("b offline");
    assert!(r.iter().all(Result::is_ok), "{r:?}");
    // Offline, the local view already shows the changes.
    assert!(find(&a, docs, "renamed.txt").await.is_some());
    assert!(find(&b, photos, "big.bin").await.is_some());
    let status = b.driver.with_engine(|e| e.status(0).expect("status")).await;
    assert!(status.pending_ops >= 3);

    // Let the engines try (and fail) while offline: uploads go to the box, ops wait.
    let _ = a.driver.run_until_idle(&*a.transport, Duration::from_millis(300), &cancel).await;
    let _ = b.driver.run_until_idle(&*b.transport, Duration::from_millis(300), &cancel).await;

    // --- Reconnect and converge.
    server.set_offline(false);
    settle(&a).await;
    settle(&b).await;
    settle(&a).await;
    settle(&b).await;
    assert_eq!(tree_hash_of(&a).await, tree_hash_of(&b).await, "devices converged");

    // The concurrent edits of medium.txt: both versions kept, one in a "(conflict)" copy.
    let m = find(&a, docs, "medium.txt").await.expect("medium");
    let copy = find(&a, docs, "medium (conflict).txt").await.expect("conflict copy");
    // Both devices know the copy is a content conflict of medium.txt.
    assert_eq!(copy.conflict_of, Some(medium_node), "flagged as a conflict copy on A");
    let copy_b = find(&b, docs, "medium (conflict).txt").await.expect("conflict copy on B");
    assert_eq!(copy_b.conflict_of, Some(medium_node), "flagged as a conflict copy on B");
    assert!(m.conflict_of.is_none());
    assert!(
        m.modified_ms.is_some_and(|t| t == 2 || t == 3),
        "modification time of the head version"
    );
    let got_m = content(&b, m.id, dir, "m").await;
    let got_c = content(&a, copy.id, dir, "c").await;
    assert!(
        (got_m == medium_a && got_c == medium_b) || (got_m == medium_b && got_c == medium_a),
        "both versions survive"
    );
    assert!(find(&a, photos, "big.bin").await.is_some(), "B's move arrived");
    assert!(find(&b, docs, "renamed.txt").await.is_some(), "A's rename arrived");
    assert_eq!(
        content(&a, find(&a, photos, "new.jpg").await.expect("new").id, dir, "new").await,
        bytes(1500, 6)
    );

    // --- Permanent delete; garbage collection removes the segments of the deleted file (the
    // pack of the deleted small file stays: other entries of it are still referenced).
    let old_segments: Vec<String> = a
        .driver
        .with_engine(|e| versions_of(e, old_bin).expect("versions"))
        .await
        .into_iter()
        .flat_map(|v| v.content.blobs())
        .map(tcore_meta::sealed::segment_blob_path)
        .collect();
    assert_eq!(old_segments.len(), 3);
    let r = a.driver.submit(vec![Intent::Trash { node: old_bin }], &cancel).await.expect("trash");
    assert!(r[0].is_ok(), "{r:?}");
    let r = a
        .driver
        .submit(vec![Intent::Delete { node: doomed }, Intent::Delete { node: old_bin }], &cancel)
        .await
        .expect("delete");
    assert!(r.iter().all(Result::is_ok), "{r:?}");
    settle(&a).await;
    settle(&b).await;
    // Garbage collection waits until every device has acknowledged the deletion in its
    // checkpoint, so both keep running.
    let mut collected = false;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        settle(&b).await;
        settle(&a).await;
        let mut gone = true;
        for p in &old_segments {
            let path = tcore_store::BlobPath::new(p.clone()).expect("path");
            gone &= matches!(
                store.stat(tcore_store::Lane::Bulk, &path).await,
                Err(tcore_store::StoreError::NotFound)
            );
        }
        if gone {
            collected = true;
            break;
        }
    }
    assert!(collected, "garbage collection removed the deleted file's segments");
    // Every blob the tree references is still on the box and decrypts.
    assert_eq!(
        content(&b, find(&b, photos, "big.bin").await.expect("big").id, dir, "big-after-gc").await,
        big
    );
    assert_eq!(
        content(&b, find(&b, docs, "small2.txt").await.expect("s2").id, dir, "s2").await,
        bytes(500, 4)
    );

    // --- A third device restores from the box alone (server gone).
    let final_hash = tree_hash_of(&a).await;
    let final_seq = a.driver.with_engine(|e| e.db().conn().applied_seq().expect("seq")).await;
    settle(&a).await; // make sure A's snapshot at the head is written
    server.set_offline(true);
    let c = device(dir, "c", account, idc, &server, store.clone());
    c.driver.restore_from_box(&cancel).await;
    let runner = {
        let d = c.driver.clone();
        let t = c.transport.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move { d.run(&*t, &cancel).await })
    };
    let mut restored = false;
    for _ in 0..300 {
        let seq = c.driver.with_engine(|e| e.db().conn().applied_seq().expect("seq")).await;
        if seq >= final_seq {
            restored = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cancel.cancel();
    runner.await.expect("join").expect("run");
    assert!(restored, "C restored from the snapshot");
    assert_eq!(tree_hash_of(&c).await, final_hash, "C's tree equals the others'");
    let status = c.driver.with_engine(|e| e.status(0).expect("status")).await;
    assert_ne!(status.phase, Phase::Halted);
    // C reads content with nothing but the box and the keys.
    let big_c = find(&c, photos, "big.bin").await.expect("big on C");
    assert_eq!(big_c.kind, NodeKind::File);
    let cancel2 = CancelToken::new();
    let _ = cancel2;
    assert_eq!(content(&c, big_c.id, dir, "big-c").await, big);
}

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tcore-sync-it-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_on_local_directory_store() {
    let dir = temp_dir("local");
    let box_dir = dir.join("box");
    std::fs::create_dir_all(&box_dir).expect("box");
    let store: Arc<dyn BlobStore> = Arc::new(LocalDirStore::new(&box_dir));
    session(store, &dir).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_on_memory_store() {
    let dir = temp_dir("memory");
    let store: Arc<dyn BlobStore> = Arc::new(MemoryStore::new());
    session(store, &dir).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A removed device is retired (its leases stop counting); a checkpoint that disappears from
/// the box is an alarm, not something to ignore.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retired_and_vanished_checkpoints() {
    let dir = temp_dir("retire");
    let store: Arc<dyn BlobStore> = Arc::new(MemoryStore::new());
    let account = AccountId([8; 16]);
    let (ida, idb, idc) = (DeviceId([0xa; 16]), DeviceId([0xb; 16]), DeviceId([0xc; 16]));
    let server = MemoryTransport::new(ida);
    let a = device(&dir, "ra", account, ida, &server, store.clone());
    let b = device(&dir, "rb", account, idb, &server, store.clone());
    let c = device(&dir, "rc", account, idc, &server, store.clone());
    let cancel = CancelToken::new();
    a.driver
        .submit(vec![Intent::CreateFolder { parent: NodeId::ROOT, name: "x".into() }], &cancel)
        .await
        .expect("submit");
    settle(&a).await;
    settle(&b).await;
    settle(&c).await;
    settle(&a).await;
    // A removes C (a lost phone): C's checkpoint is superseded by a retired one, which A then
    // reads. C itself, if it ever ran again, would stop at its own retired checkpoint.
    a.driver.retire_device(idc, &cancel).await.expect("retire");
    tokio::time::sleep(Duration::from_millis(400)).await;
    settle(&a).await;
    let seen =
        a.driver.with_engine(|e| e.db().conn().cp_seen(idc).expect("seen")).await.expect("c seen");
    assert!(seen.retired && seen.leases.is_empty());
    c.driver.with_engine(tcore_sync::Engine::force_checkpoint_round).await;
    let st = c
        .driver
        .run_until_idle(&*c.transport, Duration::from_secs(10), &cancel)
        .await
        .expect("run");
    assert_eq!(st.halt.map(|h| h.code), Some("local_state_rolled_back".to_owned()));
    // Every checkpoint of A disappears from the box: B must not shrug it off — A's last
    // checkpoint seen stays in force and B deletes nothing until it is back (no
    // halt: versions up to 0.1.6 deleted their own checkpoints after removing a device; an
    // older revision instead still halts, see `device_removal.rs`).
    let heads = tcore_store::list_all(
        store.as_ref(),
        tcore_store::Lane::Bulk,
        &tcore_store::BlobPath::new("meta/heads").expect("p"),
    )
    .await
    .expect("list");
    let a_hex = tcore_meta::sealed::id_hex(ida.as_bytes());
    for e in heads.iter().filter(|e| e.name.starts_with(&a_hex)) {
        store
            .delete(
                tcore_store::Lane::Bulk,
                &tcore_store::BlobPath::new(format!("meta/heads/{}", e.name)).expect("p"),
            )
            .await
            .expect("delete");
    }
    b.driver.with_engine(tcore_sync::Engine::force_checkpoint_round).await;
    let st = b
        .driver
        .run_until_idle(&*b.transport, Duration::from_secs(10), &cancel)
        .await
        .expect("run");
    assert!(st.halt.is_none(), "{:?}", st.halt);
    assert!(!b.driver.with_engine(|e| e.deletion_safe().expect("safe")).await, "deletion paused");
    let seen = b.driver.with_engine(|e| e.db().conn().cp_seen(ida).expect("seen")).await;
    assert!(seen.is_some_and(|s| !s.retired), "A's last checkpoint stays in force");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transport_trait_object_is_usable() {
    let t: Arc<dyn OpLogTransport> = Arc::new(MemoryTransport::new(DeviceId([1; 16])));
    assert_eq!(t.head().await.expect("head").head, 0);
}

/// A transport that reports a protocol violation (what `tcore-api` does when the server
/// contradicts itself): the engine halts instead of treating it as an outage.
#[derive(Debug)]
struct Lying(MemoryTransport);

#[async_trait::async_trait]
impl OpLogTransport for Lying {
    async fn submit(
        &self,
        ops: &[tcore_sync::OutgoingOp],
    ) -> Result<tcore_sync::SubmitResponse, tcore_sync::TransportError> {
        self.0.submit(ops).await
    }
    async fn fetch(
        &self,
        _after: u64,
        _limit: u32,
    ) -> Result<tcore_sync::FetchResult, tcore_sync::TransportError> {
        Err(tcore_sync::TransportError::Violation("head regressed".into()))
    }
    async fn head(&self) -> Result<tcore_sync::HeadInfo, tcore_sync::TransportError> {
        self.0.head().await
    }
    async fn register_snapshot(
        &self,
        seq: u64,
        locator: &[u8],
    ) -> Result<(), tcore_sync::TransportError> {
        self.0.register_snapshot(seq, locator).await
    }
    fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.0.subscribe()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protocol_violations_halt_the_engine() {
    let dir = temp_dir("violation");
    let store: Arc<dyn BlobStore> = Arc::new(MemoryStore::new());
    let id = DeviceId([0xd; 16]);
    let lying = Arc::new(Lying(MemoryTransport::new(id)));
    let db = Db::open(dir.join("v.sqlite3")).expect("db");
    let keys = EngineKeys::from_master(AccountId([9; 16]), id, &MasterKey::from_bytes(MK));
    let collection = keys.collection().clone();
    let engine = Engine::open(db, keys, config(), DeterministicRandom::new(b"v")).expect("engine");
    let driver = SyncDriver::new(
        engine,
        Executor::new(lying.clone(), store, collection),
        None,
        Duration::from_millis(10),
    );
    let st = driver
        .run_until_idle(&*lying, Duration::from_secs(10), &CancelToken::new())
        .await
        .expect("run");
    assert_eq!(st.phase, Phase::Halted);
    assert_eq!(st.halt.map(|h| h.code), Some("server_violation".to_owned()));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Cancelling the upload of a new file abandons it: nothing is submitted, the local view
/// forgets it, and its lease and upload are released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abandoning_a_pending_upload() {
    let dir = temp_dir("abandon");
    // A store that refuses every write keeps the upload pending.
    let store: Arc<dyn BlobStore> = Arc::new(MemoryStore::with_config(tcore_store::MemoryConfig {
        capacity: 0,
        ..tcore_store::MemoryConfig::default()
    }));
    let server = MemoryTransport::new(DeviceId([0xe; 16]));
    let a = device(&dir, "ab", AccountId([5; 16]), DeviceId([0xe; 16]), &server, store);
    let cancel = CancelToken::new();
    let big = bytes(6000, 9);
    let path = write_source(&dir, "big.bin", &big);
    let r = a
        .driver
        .submit(
            vec![
                Intent::CreateFolder { parent: NodeId::ROOT, name: "keep".into() },
                Intent::CreateFile {
                    parent: NodeId::ROOT,
                    name: "big.bin".into(),
                    content: large(path.to_string_lossy().into(), big.len() as u64),
                    modified_ms: 1,
                    digest: None,
                },
            ],
            &cancel,
        )
        .await
        .expect("submit");
    let file = r[1].as_ref().expect("file").node;
    let _ = a.driver.run_until_idle(&*a.transport, Duration::from_millis(500), &cancel).await;
    assert!(find(&a, NodeId::ROOT, "big.bin").await.is_some());
    let n = a.driver.abandon(file, &cancel).await.expect("abandon");
    assert_eq!(n, 1);
    assert!(find(&a, NodeId::ROOT, "big.bin").await.is_none(), "gone from the local view");
    let (outbox, uploads, leases) = a
        .driver
        .with_engine(|e| {
            let c = e.db().conn();
            (
                c.outbox().expect("o").iter().filter(|r| r.op.node() == file).count(),
                c.pending_uploads().expect("u").len(),
                c.leases().expect("l").len(),
            )
        })
        .await;
    assert_eq!((uploads, leases), (0, 0), "upload and lease released");
    assert_eq!(outbox, 0, "no change of the file is left to submit");
    assert_eq!(a.driver.abandon(file, &cancel).await.expect("again"), 0, "idempotent");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Garbage collection deletes abandoned `.part` files older than the limit, and only names this
/// client writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gc_removes_old_part_files_of_its_own_names() {
    let dir = temp_dir("parts");
    let box_dir = dir.join("box");
    std::fs::create_dir_all(&box_dir).expect("box");
    let store: Arc<dyn BlobStore> = Arc::new(LocalDirStore::new(&box_dir));
    let server = MemoryTransport::new(DeviceId([0xf; 16]));
    let a = device(&dir, "pa", AccountId([6; 16]), DeviceId([0xf; 16]), &server, store);
    let cancel = CancelToken::new();
    a.driver
        .submit(vec![Intent::CreateFolder { parent: NodeId::ROOT, name: "x".into() }], &cancel)
        .await
        .expect("submit");
    settle(&a).await;
    let blob = "0123456789abcdef0123456789abcdef";
    let shard = box_dir.join("blobs/01/23");
    std::fs::create_dir_all(&shard).expect("shard");
    let old_ours = shard.join(format!("{blob}.part"));
    let young_ours = shard.join("fedcba9876543210fedcba9876543210.part");
    let old_foreign = shard.join("holiday-photos.part");
    for p in [&old_ours, &young_ours, &old_foreign] {
        std::fs::write(p, b"partial").expect("write");
    }
    let ten_days_ago = std::time::SystemTime::now() - Duration::from_hours(240);
    for p in [&old_ours, &old_foreign] {
        std::fs::File::options()
            .write(true)
            .open(p)
            .expect("open")
            .set_modified(ten_days_ago)
            .expect("mtime");
    }
    let mut removed = false;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        settle(&a).await;
        if !old_ours.exists() {
            removed = true;
            break;
        }
    }
    assert!(removed, "the old .part of a client-written name was collected");
    assert!(young_ours.exists(), "a young .part stays (it may be resumed)");
    assert!(old_foreign.exists(), "names this client never writes are not touched");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Acknowledges submissions at the next position without storing them
/// (the server then gives that position to another device's op).
#[derive(Debug)]
struct Displacing(MemoryTransport, std::sync::atomic::AtomicBool);

impl Displacing {
    fn reads(&self) -> Result<(), tcore_sync::TransportError> {
        if self.1.load(std::sync::atomic::Ordering::SeqCst) {
            Ok(())
        } else {
            Err(tcore_sync::TransportError::Unavailable("closed by the test".into()))
        }
    }
}

#[async_trait::async_trait]
impl OpLogTransport for Displacing {
    async fn submit(
        &self,
        ops: &[tcore_sync::OutgoingOp],
    ) -> Result<tcore_sync::SubmitResponse, tcore_sync::TransportError> {
        let head = self.0.head().await?.head;
        let results = ops
            .iter()
            .enumerate()
            .map(|(i, o)| tcore_sync::SubmitAck {
                op_id: o.op_id,
                seq: head + 1 + i as u64,
                duplicate: false,
            })
            .collect();
        Ok(tcore_sync::SubmitResponse { results, head: head + ops.len() as u64 })
    }
    async fn fetch(
        &self,
        after: u64,
        limit: u32,
    ) -> Result<tcore_sync::FetchResult, tcore_sync::TransportError> {
        self.reads()?;
        self.0.fetch(after, limit).await
    }
    async fn head(&self) -> Result<tcore_sync::HeadInfo, tcore_sync::TransportError> {
        self.reads()?;
        self.0.head().await
    }
    async fn register_snapshot(
        &self,
        seq: u64,
        locator: &[u8],
    ) -> Result<(), tcore_sync::TransportError> {
        self.0.register_snapshot(seq, locator).await
    }
    fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.0.subscribe()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_acknowledged_own_op_displaced_by_another_halts() {
    let dir = temp_dir("displaced");
    let store: Arc<dyn BlobStore> = Arc::new(MemoryStore::new());
    let account = AccountId([4; 16]);
    let (ida, idb) = (DeviceId([0x1a; 16]), DeviceId([0x1b; 16]));
    let server = MemoryTransport::new(ida);
    let b = device(&dir, "db", account, idb, &server, store.clone());
    // A talks to a server that acknowledges A's op at position 1 but never stores it.
    let lying =
        Arc::new(Displacing(server.for_device(ida), std::sync::atomic::AtomicBool::new(true)));
    let db = Db::open(dir.join("da.sqlite3")).expect("db");
    let keys = EngineKeys::from_master(account, ida, &MasterKey::from_bytes(MK));
    let collection = keys.collection().clone();
    let engine = Engine::open(db, keys, config(), DeterministicRandom::new(b"da")).expect("engine");
    let a = SyncDriver::new(
        engine,
        Executor::new(lying.clone(), store, collection),
        None,
        Duration::from_millis(10),
    );
    let cancel = CancelToken::new();
    let st = a.run_until_idle(&*lying, Duration::from_secs(10), &cancel).await.expect("caught up");
    assert!(st.halt.is_none());
    // Reads stall (so A cannot notice yet); A's op is acknowledged at position 1.
    lying.1.store(false, std::sync::atomic::Ordering::SeqCst);
    a.submit(vec![Intent::CreateFolder { parent: NodeId::ROOT, name: "mine".into() }], &cancel)
        .await
        .expect("submit");
    let _ = a.run_until_idle(&*lying, Duration::from_millis(800), &cancel).await;
    let acked = a.with_engine(|e| e.db().conn().outbox().expect("outbox")).await;
    assert_eq!(acked.len(), 1);
    assert_eq!(acked[0].seq, Some(1), "the lying server acknowledged position 1");
    // Position 1 goes to B's op.
    b.driver
        .submit(vec![Intent::CreateFolder { parent: NodeId::ROOT, name: "theirs".into() }], &cancel)
        .await
        .expect("b");
    settle(&b).await;
    lying.1.store(true, std::sync::atomic::Ordering::SeqCst);
    let st = a.run_until_idle(&*lying, Duration::from_secs(10), &cancel).await.expect("run");
    assert_eq!(
        st.halt.map(|h| h.code),
        Some("own_op_mismatch".to_owned()),
        "A notices its op was displaced"
    );
    // The op that revealed it is not applied.
    let applied = a.with_engine(|e| e.db().conn().applied_seq().expect("seq")).await;
    assert_eq!(applied, 0, "the displacing op was rolled back with the halt");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Counts listings of the content area (`blobs/…`): a garbage collection's storage listing.
#[derive(Debug)]
struct ListingCounter {
    inner: Arc<dyn BlobStore>,
    content_lists: std::sync::atomic::AtomicU64,
}

#[async_trait::async_trait]
impl BlobStore for ListingCounter {
    fn capabilities(&self) -> tcore_store::Capabilities {
        self.inner.capabilities()
    }
    async fn stat(
        &self,
        lane: tcore_store::Lane,
        path: &tcore_store::BlobPath,
    ) -> tcore_store::StoreResult<tcore_store::BlobStat> {
        self.inner.stat(lane, path).await
    }
    async fn list(
        &self,
        lane: tcore_store::Lane,
        dir: &tcore_store::BlobPath,
        cursor: Option<&tcore_store::ListCursor>,
        limit: usize,
    ) -> tcore_store::StoreResult<tcore_store::ListPage> {
        if dir.as_str().starts_with("blobs") {
            self.content_lists.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        self.inner.list(lane, dir, cursor, limit).await
    }
    async fn create_dir_all(
        &self,
        lane: tcore_store::Lane,
        dir: &tcore_store::BlobPath,
    ) -> tcore_store::StoreResult<()> {
        self.inner.create_dir_all(lane, dir).await
    }
    async fn remove_dir(
        &self,
        lane: tcore_store::Lane,
        dir: &tcore_store::BlobPath,
    ) -> tcore_store::StoreResult<()> {
        self.inner.remove_dir(lane, dir).await
    }
    async fn delete(
        &self,
        lane: tcore_store::Lane,
        path: &tcore_store::BlobPath,
    ) -> tcore_store::StoreResult<()> {
        self.inner.delete(lane, path).await
    }
    async fn delete_many(
        &self,
        lane: tcore_store::Lane,
        paths: &[tcore_store::BlobPath],
    ) -> Vec<tcore_store::StoreResult<()>> {
        self.inner.delete_many(lane, paths).await
    }
    async fn rename(
        &self,
        lane: tcore_store::Lane,
        from: &tcore_store::BlobPath,
        to: &tcore_store::BlobPath,
        mode: tcore_store::RenameMode,
    ) -> tcore_store::StoreResult<()> {
        self.inner.rename(lane, from, to, mode).await
    }
    async fn space(
        &self,
        lane: tcore_store::Lane,
    ) -> tcore_store::StoreResult<tcore_store::SpaceInfo> {
        self.inner.space(lane).await
    }
    async fn remote_sha256(
        &self,
        lane: tcore_store::Lane,
        path: &tcore_store::BlobPath,
    ) -> tcore_store::StoreResult<tcore_store::Sha256Digest> {
        self.inner.remote_sha256(lane, path).await
    }
    async fn open_reader(
        &self,
        lane: tcore_store::Lane,
        path: &tcore_store::BlobPath,
    ) -> tcore_store::StoreResult<Box<dyn tcore_store::BlobReader>> {
        self.inner.open_reader(lane, path).await
    }
    async fn open_writer(
        &self,
        lane: tcore_store::Lane,
        path: &tcore_store::BlobPath,
        mode: tcore_store::WriteMode,
    ) -> tcore_store::StoreResult<Box<dyn tcore_store::BlobWriter>> {
        self.inner.open_writer(lane, path, mode).await
    }
    async fn read_range(
        &self,
        lane: tcore_store::Lane,
        path: &tcore_store::BlobPath,
        range: tcore_store::ByteRange,
    ) -> tcore_store::StoreResult<tcore_store::Bytes> {
        self.inner.read_range(lane, path, range).await
    }
    async fn put_many(
        &self,
        lane: tcore_store::Lane,
        items: Vec<(tcore_store::BlobPath, tcore_store::Bytes)>,
        options: tcore_store::PutManyOptions,
    ) -> Vec<tcore_store::StoreResult<()>> {
        self.inner.put_many(lane, items, options).await
    }
}

fn counted_device(
    dir: &Path,
    name: &str,
    cfg: EngineConfig,
    transport: &MemoryTransport,
    store: Arc<ListingCounter>,
) -> Device {
    let db = Db::open(dir.join(format!("{name}.sqlite3"))).expect("db");
    let id = DeviceId([0x2c; 16]);
    let keys = EngineKeys::from_master(AccountId([8; 16]), id, &MasterKey::from_bytes(MK));
    let collection = keys.collection().clone();
    let engine =
        Engine::open(db, keys, cfg, DeterministicRandom::new(name.as_bytes())).expect("engine");
    let t = Arc::new(transport.for_device(id));
    let exec = Executor::new(t.clone(), store, collection);
    Device { driver: SyncDriver::new(engine, exec, None, Duration::from_millis(10)), transport: t }
}

/// The whole-storage listing of a garbage collection runs once per interval — not again at every
/// launch — and only after the device had a quiet time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gc_listing_waits_for_quiet_and_survives_a_relaunch() {
    let dir = temp_dir("gcsched");
    let store = Arc::new(ListingCounter {
        inner: Arc::new(MemoryStore::new()),
        content_lists: std::sync::atomic::AtomicU64::new(0),
    });
    let server = MemoryTransport::new(DeviceId([0x2c; 16]));
    let lists = || store.content_lists.load(std::sync::atomic::Ordering::SeqCst);
    let mut cfg = EngineConfig { gc_interval_ms: 3_600_000, gc_quiet_ms: 0, ..config() };
    let mut server = server;

    // First launch: the first collection runs (nothing recorded yet).
    let a = counted_device(&dir, "g", cfg.clone(), &server, store.clone());
    let cancel = CancelToken::new();
    a.driver
        .submit(vec![Intent::CreateFolder { parent: NodeId::ROOT, name: "x".into() }], &cancel)
        .await
        .expect("submit");
    settle(&a).await;
    let mut listed = false;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        settle(&a).await;
        if lists() > 0 {
            listed = true;
            break;
        }
    }
    assert!(listed, "the first collection listed the storage");
    settle(&a).await;
    drop(a);

    // A relaunch within the interval: no listing.
    let after_first = lists();
    let b = counted_device(&dir, "g", cfg.clone(), &server, store.clone());
    for _ in 0..10 {
        settle(&b).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(lists(), after_first, "a relaunch does not list the storage again");
    drop(b);

    // Due (a new device on a new account, never collected), with changes of its own coming in:
    // it waits for a quiet time.
    cfg.gc_interval_ms = 1;
    cfg.gc_quiet_ms = 60_000;
    server = MemoryTransport::new(DeviceId([0x2c; 16]));
    let fresh = Arc::new(ListingCounter {
        inner: Arc::new(MemoryStore::new()),
        content_lists: std::sync::atomic::AtomicU64::new(0),
    });
    let c = counted_device(&dir, "h", cfg, &server, fresh.clone());
    for i in 0..5 {
        c.driver
            .submit(
                vec![Intent::CreateFolder { parent: NodeId::ROOT, name: format!("y{i}") }],
                &cancel,
            )
            .await
            .expect("submit");
        settle(&c).await;
    }
    assert_eq!(
        fresh.content_lists.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no listing before a quiet time"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Format revision 5 across devices: the `tdrive.sha256` attribute a device writes with a
/// version reaches the others; a version written without one (a client before revision 5)
/// leaves the old value bound to the old version, so readers see no digest; a device restored
/// from the box snapshot alone has the attribute as the others do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn content_digest_across_devices_and_snapshot() {
    let dir = temp_dir("digest");
    let store: Arc<dyn BlobStore> = Arc::new(MemoryStore::new());
    let account = AccountId([8; 16]);
    let (ida, idb, idc) = (DeviceId([0x1a; 16]), DeviceId([0x1b; 16]), DeviceId([0x1c; 16]));
    let server = MemoryTransport::new(ida);
    let a = device(&dir, "da", account, ida, &server, store.clone());
    let b = device(&dir, "db", account, idb, &server, store.clone());
    let cancel = CancelToken::new();
    let sha = |b: &[u8]| tcore_crypto::hash::sha256(&[b]);
    // The digest a reader may use: bound to the head version, else none.
    let bound = |e: &tcore_meta::db::LocalEntry| {
        e.content_digest
            .as_deref()
            .and_then(tcore_sync::decode_content_digest)
            .filter(|(v, _)| Some(*v) == e.head)
            .map(|(_, d)| d)
    };

    // A writes a large and a small file with digests.
    let big = bytes(5000, 11);
    let big_path = write_source(&dir, "d-big.bin", &big);
    let small = bytes(300, 12);
    let r = a
        .driver
        .submit(
            vec![
                Intent::CreateFile {
                    parent: NodeId::ROOT,
                    name: "big.bin".into(),
                    content: large(big_path.to_string_lossy().into(), big.len() as u64),
                    modified_ms: 1,
                    digest: Some(sha(&big)),
                },
                Intent::CreateFile {
                    parent: NodeId::ROOT,
                    name: "small.txt".into(),
                    content: FileContent::Small(small.clone()),
                    modified_ms: 1,
                    digest: Some(sha(&small)),
                },
            ],
            &cancel,
        )
        .await
        .expect("submit");
    assert!(r.iter().all(Result::is_ok), "{r:?}");
    let big_id = r[0].as_ref().expect("big").node;
    settle(&a).await;
    settle(&b).await;
    let on_b = find(&b, NodeId::ROOT, "big.bin").await.expect("big on B");
    assert_eq!(bound(&on_b), Some(sha(&big)), "B reads A's digest");
    let on_b = find(&b, NodeId::ROOT, "small.txt").await.expect("small on B");
    assert_eq!(bound(&on_b), Some(sha(&small)));

    // B writes a new version without a digest (as a 0.1.x client): nobody sees a digest.
    let edited = bytes(6000, 13);
    let edited_path = write_source(&dir, "d-edit.bin", &edited);
    let r = b
        .driver
        .submit(
            vec![Intent::UpdateFile {
                node: big_id,
                content: large(edited_path.to_string_lossy().into(), edited.len() as u64),
                modified_ms: 2,
                digest: None,
            }],
            &cancel,
        )
        .await
        .expect("update");
    assert!(r[0].is_ok(), "{r:?}");
    let on_b = find(&b, NodeId::ROOT, "big.bin").await.expect("big on B");
    assert!(on_b.content_digest.is_some(), "the old value stays stored");
    assert_eq!(bound(&on_b), None, "pending: stale at once");
    settle(&b).await;
    settle(&a).await;
    let on_a = find(&a, NodeId::ROOT, "big.bin").await.expect("big on A");
    assert_eq!(on_a.size, Some(edited.len() as u64), "A has B's version");
    assert_eq!(bound(&on_a), None, "A sees no digest for B's version");
    assert_eq!(content(&a, big_id, &dir, "d-edit").await, edited);

    // A writes another version with a digest; it is bound again everywhere.
    let third = bytes(7000, 14);
    let third_path = write_source(&dir, "d-third.bin", &third);
    let r = a
        .driver
        .submit(
            vec![Intent::UpdateFile {
                node: big_id,
                content: large(third_path.to_string_lossy().into(), third.len() as u64),
                modified_ms: 3,
                digest: Some(sha(&third)),
            }],
            &cancel,
        )
        .await
        .expect("update");
    assert!(r[0].is_ok(), "{r:?}");
    settle(&a).await;
    settle(&b).await;
    assert_eq!(bound(&find(&b, NodeId::ROOT, "big.bin").await.expect("B")), Some(sha(&third)));

    // A third device restores from the box snapshot alone: the attribute came with the tree.
    let final_seq = a.driver.with_engine(|e| e.db().conn().applied_seq().expect("seq")).await;
    settle(&a).await;
    server.set_offline(true);
    let c = device(&dir, "dc", account, idc, &server, store.clone());
    c.driver.restore_from_box(&cancel).await;
    let runner = {
        let d = c.driver.clone();
        let t = c.transport.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move { d.run(&*t, &cancel).await })
    };
    let mut restored = false;
    for _ in 0..300 {
        let seq = c.driver.with_engine(|e| e.db().conn().applied_seq().expect("seq")).await;
        if seq >= final_seq {
            restored = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cancel.cancel();
    runner.await.expect("join").expect("run");
    assert!(restored, "C restored from the snapshot");
    let imported = c.driver.with_engine(|e| e.db().conn().import_seq().expect("import")).await;
    assert!(imported > 0, "C bootstrapped from a snapshot, not the log");
    let on_c = find(&c, NodeId::ROOT, "big.bin").await.expect("big on C");
    assert_eq!(bound(&on_c), Some(sha(&third)), "the snapshot keeps the attribute");
    let on_c = find(&c, NodeId::ROOT, "small.txt").await.expect("small on C");
    assert_eq!(bound(&on_c), Some(sha(&small)));
    let _ = std::fs::remove_dir_all(&dir);
}

/// All-or-nothing submit: one rejected intent rolls the whole batch back — nothing
/// in the outbox, the local view unchanged — and the same batch without it is recorded whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn atomic_submit_records_all_or_nothing() {
    let dir = temp_dir("atomic");
    let store: Arc<dyn BlobStore> = Arc::new(MemoryStore::new());
    let server = MemoryTransport::new(DeviceId([0x2a; 16]));
    let a = device(&dir, "at", AccountId([9; 16]), DeviceId([0x2a; 16]), &server, store);
    let cancel = CancelToken::new();
    let r = a
        .driver
        .submit(vec![Intent::CreateFolder { parent: NodeId::ROOT, name: "Taken".into() }], &cancel)
        .await
        .expect("submit");
    assert!(r[0].is_ok());
    let outbox = |d: &Device| {
        let driver = d.driver.clone();
        async move { driver.with_engine(|e| e.db().conn().outbox_count().expect("n")).await }
    };
    let before = outbox(&a).await;
    let big = bytes(5000, 21);
    let path = write_source(&dir, "a-big.bin", &big);
    let batch = |name: &str| {
        vec![
            Intent::CreateFolder { parent: NodeId::ROOT, name: "New".into() },
            Intent::CreateFile {
                parent: NodeId::ROOT,
                name: "big.bin".into(),
                content: large(path.to_string_lossy().into(), big.len() as u64),
                modified_ms: 1,
                digest: Some(tcore_crypto::hash::sha256(&[&big])),
            },
            Intent::CreateFile {
                parent: NodeId::ROOT,
                name: name.into(),
                content: FileContent::Small(b"s".to_vec()),
                modified_ms: 1,
                digest: None,
            },
        ]
    };
    let refused = a.driver.submit_atomic(batch("taken"), &cancel).await.expect("atomic");
    let reason = refused.expect_err("the last name is taken");
    assert_eq!(tcore_sync::name_taken_in(&reason), Some("taken"));
    assert_eq!(outbox(&a).await, before, "nothing recorded");
    for n in ["New", "big.bin"] {
        assert!(find(&a, NodeId::ROOT, n).await.is_none(), "{n} not in the local view");
    }
    let uploads = a.driver.with_engine(|e| e.db().conn().pending_uploads().expect("u").len()).await;
    assert_eq!(uploads, 0, "no upload recorded");
    let ok = a.driver.submit_atomic(batch("free.txt"), &cancel).await.expect("atomic");
    let accepted = ok.expect("all accepted");
    assert_eq!(accepted.len(), 3);
    for n in ["New", "big.bin", "free.txt"] {
        assert!(find(&a, NodeId::ROOT, n).await.is_some(), "{n}");
    }
    settle(&a).await;
    let big_id = find(&a, NodeId::ROOT, "big.bin").await.expect("big").id;
    assert_eq!(content(&a, big_id, &dir, "atomic").await, big);
    let _ = std::fs::remove_dir_all(&dir);
}
