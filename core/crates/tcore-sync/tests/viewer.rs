// SPDX-License-Identifier: Apache-2.0
//! Viewer (read-only) devices at the engine level (META-MODEL §11): a viewer
//! catches up and verifies like any device, but never writes to the storage, never seals an
//! op, never talks to the server except to read, and does not hold back garbage collection.

#![allow(clippy::too_many_lines, clippy::cast_possible_truncation, reason = "test")]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_crypto::{AccountId, DeviceId, MasterKey};
use tcore_format::content::ContentParams;
use tcore_meta::NodeId;
use tcore_meta::db::{Db, OutboxState, StateRead, export_tree};
use tcore_meta::sealed::tree_hash;
use tcore_store::{BlobStore, CancelToken, LocalDirStore};
use tcore_sync::driver::{Executor, SyncDriver, versions_of};
use tcore_sync::{
    Engine, EngineConfig, EngineError, EngineKeys, FetchResult, FileContent, HeadInfo, Intent,
    MemoryTransport, OpLogTransport, OutgoingOp, ReplaceFile, SubmitResponse, TransportError,
};
use tokio::sync::watch;

const MK: [u8; 32] = [42; 32];

fn config() -> EngineConfig {
    EngineConfig {
        page_limit: 50,
        batch_limit: 20,
        poll_interval_ms: 200,
        checkpoint_interval_ms: 50,
        checkpoint_read_interval_ms: 200,
        snapshot_every_ops: 5,
        purge_interval_ms: 50,
        // Expired trash at once: a viewer must still not purge it.
        trash_retention_ms: 0,
        gc_interval_ms: 200,
        gc_quiet_ms: 0,
        gc_min_age_ms: 0,
        gc_list_units: 4,
        content_params: ContentParams::new(1024, 4).expect("params"),
        pack_threshold: 2048,
        max_pack_size: 64 * 1024,
        min_backoff_ms: 20,
        max_backoff_ms: 200,
        ..EngineConfig::default()
    }
}

/// What a viewer profile runs with (`tcore_app::ProfileConfig::effective_engine`).
fn viewer_config() -> EngineConfig {
    EngineConfig {
        write_checkpoints: false,
        write_snapshots: false,
        purge_trash: false,
        seal_ops: false,
        gc_interval_ms: 0,
        max_uploads: 0,
        ..config()
    }
}

/// The in-memory server for one device, counting the calls that write on the server.
#[derive(Debug)]
struct Counting {
    inner: MemoryTransport,
    submits: AtomicU64,
    registers: AtomicU64,
}

#[async_trait]
impl OpLogTransport for Counting {
    async fn submit(&self, ops: &[OutgoingOp]) -> Result<SubmitResponse, TransportError> {
        self.submits.fetch_add(1, Ordering::SeqCst);
        self.inner.submit(ops).await
    }
    async fn fetch(&self, after: u64, limit: u32) -> Result<FetchResult, TransportError> {
        self.inner.fetch(after, limit).await
    }
    async fn head(&self) -> Result<HeadInfo, TransportError> {
        self.inner.head().await
    }
    async fn register_snapshot(&self, seq: u64, locator: &[u8]) -> Result<(), TransportError> {
        self.registers.fetch_add(1, Ordering::SeqCst);
        self.inner.register_snapshot(seq, locator).await
    }
    fn subscribe(&self) -> watch::Receiver<u64> {
        self.inner.subscribe()
    }
}

struct Device {
    id: DeviceId,
    driver: Arc<SyncDriver<DeterministicRandom>>,
    transport: Arc<Counting>,
}

fn device(
    dir: &Path,
    name: &str,
    id: DeviceId,
    cfg: EngineConfig,
    server: &MemoryTransport,
    store: Arc<dyn BlobStore>,
) -> Device {
    let db = Db::open(dir.join(format!("{name}.sqlite3"))).expect("db");
    let keys = EngineKeys::from_master(AccountId([9; 16]), id, &MasterKey::from_bytes(MK));
    let collection = keys.collection().clone();
    let engine =
        Engine::open(db, keys, cfg, DeterministicRandom::new(name.as_bytes())).expect("engine");
    let t = Arc::new(Counting {
        inner: server.for_device(id),
        submits: AtomicU64::new(0),
        registers: AtomicU64::new(0),
    });
    let exec = Executor::new(t.clone(), store, collection);
    Device {
        id,
        driver: SyncDriver::new(engine, exec, None, Duration::from_millis(10)),
        transport: t,
    }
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

/// Runs `d` for `ms` milliseconds of ticks (periodic work: checkpoints, snapshots, purge, GC).
async fn run_for(d: &Device, ms: u64) {
    let cancel = CancelToken::new();
    let runner = {
        let (drv, t, c) = (d.driver.clone(), d.transport.clone(), cancel.clone());
        tokio::spawn(async move { drv.run(&*t, &c).await })
    };
    tokio::time::sleep(Duration::from_millis(ms)).await;
    cancel.cancel();
    runner.await.expect("join").expect("run");
}

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tcore-sync-viewer-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

/// Every file below `root` with its size and content digest.
fn listing(root: &Path) -> Vec<(String, u64, [u8; 32])> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let bytes = std::fs::read(&p).expect("read");
                let rel = p.strip_prefix(root).expect("below").to_string_lossy().into_owned();
                out.push((rel, bytes.len() as u64, tcore_crypto::hash::sha256(&[&bytes])));
            }
        }
    }
    out.sort();
    out
}

fn bytes(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(13).wrapping_add(seed)).collect()
}

async fn tree_hash_of(d: &Device) -> [u8; 32] {
    d.driver.with_engine(|e| tree_hash(&export_tree(e.db().conn()).expect("tree"))).await
}

async fn applied(d: &Device) -> u64 {
    d.driver.with_engine(|e| e.db().conn().applied_seq().expect("seq")).await
}

/// Behaviours 1 and 2: a viewer catches up an account with checkpoints and snapshots, and over
/// many checkpoint intervals, ticks and an expired trash it writes nothing to the storage and
/// nothing to the server; every way to record a change is refused and leaves the outbox empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn viewer_writes_nothing_and_refuses_changes() {
    let dir = temp_dir("nowrite");
    let box_dir = dir.join("box");
    std::fs::create_dir_all(&box_dir).expect("box");
    let store: Arc<dyn BlobStore> = Arc::new(LocalDirStore::new(&box_dir));
    let (ida, idv) = (DeviceId([0xa1; 16]), DeviceId([0xe1; 16]));
    let server = MemoryTransport::new(ida);
    let a = device(&dir, "a", ida, config(), &server, store.clone());
    let cancel = CancelToken::new();

    // --- A makes 20 ops (folders, a small and a large file, one item in the trash).
    let mut intents: Vec<Intent> = (0..16)
        .map(|i| Intent::CreateFolder { parent: NodeId::ROOT, name: format!("f{i}") })
        .collect();
    intents.push(Intent::CreateFile {
        parent: NodeId::ROOT,
        name: "small.txt".into(),
        content: FileContent::Small(bytes(300, 1)),
        modified_ms: 1,
        digest: None,
    });
    let big = bytes(6000, 2);
    let big_path = dir.join("big.bin");
    std::fs::write(&big_path, &big).expect("write");
    let (block_digests, digest) =
        tcore_sync::spec::pin_source(&big_path, big.len() as u64, config().content_params)
            .expect("pin");
    intents.push(Intent::CreateFile {
        parent: NodeId::ROOT,
        name: "big.bin".into(),
        content: FileContent::Large {
            path: big_path.to_string_lossy().into(),
            size: big.len() as u64,
            block_digests,
            digest,
        },
        modified_ms: 1,
        digest: None,
    });
    let r = a.driver.submit(intents, &cancel).await.expect("submit");
    assert!(r.iter().all(Result::is_ok), "{r:?}");
    let first = r[0].as_ref().expect("f0").node;
    let small = r[16].as_ref().expect("small").node;
    let r = a.driver.submit(vec![Intent::Trash { node: first }], &cancel).await.expect("trash");
    assert!(r[0].is_ok());
    settle(&a).await;
    let r = a
        .driver
        .submit(vec![Intent::Rename { node: small, name: "small-2.txt".into() }], &cancel)
        .await
        .expect("rename");
    assert!(r[0].is_ok());
    settle(&a).await;
    // A has written checkpoints and a snapshot by now; it stops (its own expired-trash purge
    // and collections would change the box later).
    let a_hex = tcore_meta::sealed::id_hex(ida.as_bytes());
    let before = listing(&box_dir);
    assert!(before.iter().any(|(p, _, _)| p.starts_with(&format!("meta/heads/{a_hex}-"))));
    assert!(before.iter().any(|(p, _, _)| p.starts_with("meta/") && p.contains("snap")));
    let a_seq = applied(&a).await;
    assert!(a_seq >= 20, "A made at least 20 ops ({a_seq})");
    let a_hash = tree_hash_of(&a).await;

    // --- The viewer catches up and runs for many checkpoint, purge and GC intervals.
    let v = device(&dir, "v", idv, viewer_config(), &server, store.clone());
    settle(&v).await;
    assert_eq!(applied(&v).await, a_seq, "the viewer caught up");
    assert_eq!(tree_hash_of(&v).await, a_hash, "the viewer's tree equals A's");
    v.driver.with_engine(Engine::force_checkpoint_round).await;
    run_for(&v, 800).await;
    settle(&v).await;
    let after = listing(&box_dir);
    let v_hex = tcore_meta::sealed::id_hex(idv.as_bytes());
    assert!(
        !after.iter().any(|(p, _, _)| p.contains(&v_hex)),
        "no checkpoint of the viewer: {after:?}"
    );
    assert_eq!(after, before, "the storage is byte-identical after the viewer's session");
    assert_eq!(v.transport.submits.load(Ordering::SeqCst), 0, "nothing submitted");
    assert_eq!(v.transport.registers.load(Ordering::SeqCst), 0, "no snapshot registered");
    let st = v.driver.with_engine(|e| e.status(0).expect("status")).await;
    assert_eq!((st.pending_ops, st.pending_uploads), (0, 0));
    assert!(v.driver.with_engine(|e| e.session_ready()).await, "the viewer verified the log");

    // --- Behaviour 2: every way to record or seal a change is refused.
    let refused = v
        .driver
        .submit(vec![Intent::CreateFolder { parent: NodeId::ROOT, name: "x".into() }], &cancel)
        .await;
    assert_eq!(refused.unwrap_err(), EngineError::ReadOnly);
    let refused = v
        .driver
        .submit_atomic(vec![Intent::Rename { node: small, name: "y".into() }], &cancel)
        .await;
    assert_eq!(refused.unwrap_err(), EngineError::ReadOnly);
    let refused = v
        .driver
        .replace_file(
            ReplaceFile {
                existing: small,
                expected: None,
                name: None,
                content: FileContent::Small(bytes(10, 3)),
                modified_ms: 2,
                digest: None,
            },
            &cancel,
        )
        .await;
    assert_eq!(refused.unwrap_err(), EngineError::ReadOnly);
    assert_eq!(v.driver.retire_device(v.id, &cancel).await.unwrap_err(), EngineError::ReadOnly);
    assert_eq!(v.driver.retire_device(ida, &cancel).await.unwrap_err(), EngineError::ReadOnly);
    let st = v.driver.with_engine(|e| e.status(0).expect("status")).await;
    assert_eq!(st.pending_ops, 0, "the outbox stays empty");
    let outbox = v.driver.with_engine(|e| e.db().conn().outbox().expect("outbox").len()).await;
    assert_eq!(outbox, 0);
    run_for(&v, 200).await;
    assert_eq!(listing(&box_dir), before, "still nothing written");
    assert_eq!(v.transport.submits.load(Ordering::SeqCst), 0);

    // --- Defence in depth: a change recorded before the profile became a viewer (by a full
    // engine that never got to seal it) is never sealed or submitted by the viewer.
    drop(v);
    let idw = DeviceId([0xe2; 16]);
    {
        let w = device(&dir, "w", idw, config(), &server, store.clone());
        let r = w
            .driver
            .submit(
                vec![Intent::CreateFolder { parent: NodeId::ROOT, name: "early".into() }],
                &cancel,
            )
            .await
            .expect("recorded");
        assert!(r[0].is_ok());
        let sealed = w.driver.with_engine(|e| e.db().conn().sealed_ops().expect("sealed")).await;
        assert!(sealed.is_empty(), "not sealed before the session is ready");
    }
    let w = device(&dir, "w", idw, viewer_config(), &server, store.clone());
    run_for(&w, 600).await;
    let rows = w.driver.with_engine(|e| e.db().conn().outbox().expect("outbox")).await;
    assert_eq!(rows.len(), 1);
    assert!(rows.iter().all(|r| r.state != OutboxState::Sealed && r.counter.is_none()));
    assert_eq!(w.transport.submits.load(Ordering::SeqCst), 0, "never submitted");
    assert_eq!(listing(&box_dir), before, "nothing written for it either");
    drop(w);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Behaviour 3: a viewer that is behind does not hold back garbage collection (it has no
/// checkpoint); a full device stopped at an older checkpoint still does (control).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn viewer_does_not_hold_back_garbage_collection() {
    for full_behind in [false, true] {
        let tag = if full_behind { "gc-full" } else { "gc-viewer" };
        let dir = temp_dir(tag);
        let box_dir = dir.join("box");
        std::fs::create_dir_all(&box_dir).expect("box");
        let store: Arc<dyn BlobStore> = Arc::new(LocalDirStore::new(&box_dir));
        let (ida, idb) = (DeviceId([0xa2; 16]), DeviceId([0xb2; 16]));
        let server = MemoryTransport::new(ida);
        let a = device(&dir, "a", ida, config(), &server, store.clone());
        let cancel = CancelToken::new();
        let big = bytes(9000, 5);
        let big_path = dir.join("doomed.bin");
        std::fs::write(&big_path, &big).expect("write");
        let (block_digests, digest) =
            tcore_sync::spec::pin_source(&big_path, big.len() as u64, config().content_params)
                .expect("pin");
        let r = a
            .driver
            .submit(
                vec![Intent::CreateFile {
                    parent: NodeId::ROOT,
                    name: "doomed.bin".into(),
                    content: FileContent::Large {
                        path: big_path.to_string_lossy().into(),
                        size: big.len() as u64,
                        block_digests,
                        digest,
                    },
                    modified_ms: 1,
                    digest: None,
                }],
                &cancel,
            )
            .await
            .expect("submit");
        let doomed = r[0].as_ref().expect("doomed").node;
        settle(&a).await;
        // The other device catches up now (and stops): a viewer, or a full device that writes
        // its checkpoint at this position.
        let cfg = if full_behind { config() } else { viewer_config() };
        let b = device(&dir, "b", idb, cfg, &server, store.clone());
        settle(&b).await;
        if full_behind {
            run_for(&b, 300).await;
        }
        drop(b);
        let segments: Vec<PathBuf> = a
            .driver
            .with_engine(|e| versions_of(e, doomed).expect("versions"))
            .await
            .into_iter()
            .flat_map(|v| v.content.blobs())
            .map(|blob| box_dir.join(tcore_meta::sealed::segment_blob_path(blob)))
            .collect();
        assert_eq!(segments.len(), 3);
        assert!(segments.iter().all(|p| p.exists()));
        let r = a.driver.submit(vec![Intent::Trash { node: doomed }], &cancel).await.expect("t");
        assert!(r[0].is_ok());
        let r = a.driver.submit(vec![Intent::Delete { node: doomed }], &cancel).await.expect("d");
        assert!(r[0].is_ok());
        settle(&a).await;
        let mut collected = false;
        for _ in 0..30 {
            run_for(&a, 100).await;
            settle(&a).await;
            if segments.iter().all(|p| !p.exists()) {
                collected = true;
                break;
            }
        }
        if full_behind {
            assert!(!collected, "a full device behind holds the released blobs back");
        } else {
            assert!(collected, "a viewer behind does not hold garbage collection back");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
