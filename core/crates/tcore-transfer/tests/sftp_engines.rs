// SPDX-License-Identifier: Apache-2.0
//! Engines and manager over SFTP against a throwaway local `sshd` behind a
//! TCP fault proxy: connections cut mid-upload and mid-download, refused
//! connections, short writes and wrong remote hashes. Skipped with a message
//! if `sshd` cannot start. `local_throughput` and `soak` are `#[ignore]`d.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    reason = "test arithmetic on small, known values"
)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tcore_store::sftp::{SftpConfig, SftpStore};
use tcore_store::testing::{FaultProxy, FaultyStore, LocalSshd, pattern, skip};
use tcore_store::{
    BlobPath, BlobStore, Bytes, CancelToken, ErrorClass, Lane, PutManyOptions, Sha256Digest,
    StoreError,
};
use tcore_transfer::{
    BytesSource, DownloadRequest, DownloadSpec, FileResolver, FileSink, JobResolver, JobSpec,
    JobState, LocalRef, ManagerConfig, MemoryQueueStore, MemorySink, NoObserver, Priority,
    QueueStore, RetryPolicy, TransferManager, UploadRequest, UploadSpec, VerifiedBy, download,
    put_small_batch, upload,
};

const STRIDE: u64 = (1 << 20) + 20;

fn p(s: &str) -> BlobPath {
    BlobPath::new(s).unwrap()
}

struct Rig {
    sshd: LocalSshd,
    proxy: FaultProxy,
}

impl Rig {
    async fn start(test: &str) -> Option<Self> {
        match LocalSshd::start() {
            Ok(sshd) => {
                let proxy = FaultProxy::start(sshd.addr()).await.unwrap();
                Some(Self { sshd, proxy })
            }
            Err(reason) => {
                skip(test, &reason);
                None
            }
        }
    }

    fn config(&self, sub: &str) -> SftpConfig {
        self.sshd.config_on_port(self.proxy.port(), sub)
    }

    fn store(&self, sub: &str) -> SftpStore {
        SftpStore::new(self.config(sub), self.sshd.key()).unwrap()
    }
}

fn temp_file(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "tcore-transfer-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ))
}

fn req(dest: &str) -> UploadRequest {
    UploadRequest { block_size: STRIDE, ..UploadRequest::new(p(dest)) }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_upload_resumes_and_verifies_over_sftp() {
    let Some(rig) = Rig::start("a_cut_upload_resumes_and_verifies_over_sftp").await else { return };
    let store = rig.store("up");
    store.connect().await.unwrap();
    let src = BytesSource(Bytes::from(pattern(1, 0, 24 << 20)));
    rig.proxy.kill_after_upstream_bytes(10 << 20);
    let e = upload(&store, &src, &req("blobs/aa/x"), &NoObserver, &CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(e.class(), ErrorClass::Transient, "{e:?}");
    assert_eq!(store.stat(Lane::Interactive, &p("blobs/aa/x")).await, Err(StoreError::NotFound));
    let partial = store.stat(Lane::Interactive, &p("blobs/aa/x.part")).await.unwrap().size;
    assert!(partial > 0 && partial < 24 << 20, "{partial}");
    let out =
        upload(&store, &src, &req("blobs/aa/x"), &NoObserver, &CancelToken::new()).await.unwrap();
    assert!(out.resumed_from > 0 && out.resumed_from % STRIDE == 0, "{out:?}");
    assert!(out.resumed_from <= partial);
    assert_eq!(out.verified_by, VerifiedBy::RemoteHash);
    assert_eq!(
        store.remote_sha256(Lane::Interactive, &p("blobs/aa/x")).await.unwrap(),
        Sha256Digest::of(&src.0)
    );
    assert_eq!(
        store.stat(Lane::Interactive, &p("blobs/aa/x.part")).await,
        Err(StoreError::NotFound)
    );
    store.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_download_resumes_into_a_file_over_sftp() {
    let Some(rig) = Rig::start("a_cut_download_resumes_into_a_file_over_sftp").await else {
        return;
    };
    let store = rig.store("down");
    store.connect().await.unwrap();
    let data = pattern(2, 0, 20 << 20);
    upload(
        &store,
        &BytesSource(Bytes::from(data.clone())),
        &req("b/x"),
        &NoObserver,
        &CancelToken::new(),
    )
    .await
    .unwrap();
    let file = temp_file("down");
    let base = DownloadRequest { block_size: STRIDE, ..DownloadRequest::new(p("b/x")) };
    rig.proxy.kill_after_downstream_bytes(7 << 20);
    let mut sink = FileSink::open(&file, false).await.unwrap();
    let e = download(&store, &base, &mut sink, None, &NoObserver, &CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(e.class(), ErrorClass::Transient, "{e:?}");
    drop(sink);
    let mut sink = FileSink::open(&file, true).await.unwrap();
    let have = tcore_transfer::DownloadSink::persisted_len(&sink);
    assert!(have > 0 && have < 20 << 20, "{have}");
    let resumed = DownloadRequest { resume_from: have, ..base.clone() };
    let out = download(&store, &resumed, &mut sink, None, &NoObserver, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(out.resumed_from, have / STRIDE * STRIDE);
    assert!(std::fs::read(&file).unwrap() == data, "resumed file differs");
    std::fs::remove_file(&file).unwrap();

    // Parallel ranges on separate bulk streams.
    let par = DownloadRequest { parallel: 2, ..base };
    let mut mem = MemorySink::default();
    let out =
        download(&store, &par, &mut mem, None, &NoObserver, &CancelToken::new()).await.unwrap();
    assert_eq!(out.readers, 2);
    assert!(mem.data == data, "parallel download differs");
    assert!(store.pool_stats().peak_connections <= 3);
    store.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_hashes_and_short_writes_never_reach_the_final_name_over_sftp() {
    let Some(rig) =
        Rig::start("wrong_hashes_and_short_writes_never_reach_the_final_name_over_sftp").await
    else {
        return;
    };
    let sftp = rig.store("faults");
    sftp.connect().await.unwrap();
    let store = FaultyStore::new(Arc::new(sftp.clone()));
    let src = BytesSource(Bytes::from(pattern(3, 0, 5 << 20)));
    let cancel = CancelToken::new();

    store.faults().corrupt_hash.store(1, Ordering::SeqCst);
    let e = upload(&store, &src, &req("f/x"), &NoObserver, &cancel).await.unwrap_err();
    assert_eq!(e.class(), ErrorClass::Integrity);
    assert_eq!(sftp.stat(Lane::Bulk, &p("f/x")).await, Err(StoreError::NotFound));
    assert_eq!(sftp.stat(Lane::Bulk, &p("f/x.part")).await, Err(StoreError::NotFound));

    store.faults().drop_tail_on_finish.store(4096, Ordering::SeqCst);
    let e = upload(&store, &src, &req("f/x"), &NoObserver, &cancel).await.unwrap_err();
    assert_eq!(e.class(), ErrorClass::Integrity);
    assert_eq!(sftp.stat(Lane::Bulk, &p("f/x")).await, Err(StoreError::NotFound));
    assert_eq!(sftp.stat(Lane::Bulk, &p("f/x.part")).await, Err(StoreError::NotFound));

    // A connection cut mid-upload at the store level, then a clean retry.
    store.faults().cut_writes_after(2 << 20);
    let e = upload(&store, &src, &req("f/x"), &NoObserver, &cancel).await.unwrap_err();
    assert_eq!(e.class(), ErrorClass::Transient);
    assert_eq!(sftp.stat(Lane::Bulk, &p("f/x")).await, Err(StoreError::NotFound));
    let out = upload(&store, &src, &req("f/x"), &NoObserver, &cancel).await.unwrap();
    assert_eq!(out.resumed_from, STRIDE);

    // No remote hashing on the server: sampled read-back instead.
    let mut cfg = rig.config("nohash");
    cfg.hash_command = "tdrive-no-such-command".into();
    let nohash = SftpStore::new(cfg, rig.sshd.key()).unwrap();
    let out = upload(&nohash, &src, &req("n/x"), &NoObserver, &cancel).await.unwrap();
    assert!(matches!(out.verified_by, VerifiedBy::Sampled { .. }), "{out:?}");
    nohash.shutdown().await;
    sftp.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_manager_rides_out_refused_connections_over_sftp() {
    let Some(rig) = Rig::start("the_manager_rides_out_refused_connections_over_sftp").await else {
        return;
    };
    let mut cfg = rig.config("mgr");
    cfg.pool.acquire_timeout = Duration::from_millis(500);
    let store = Arc::new(SftpStore::new(cfg, rig.sshd.key()).unwrap());
    let dir = temp_file("mgr");
    std::fs::create_dir_all(&dir).unwrap();
    let mut specs = Vec::new();
    for i in 0..5u64 {
        let f = dir.join(format!("src{i}"));
        std::fs::write(&f, pattern(i, 0, (2 << 20) + 12_345 * i as usize)).unwrap();
        specs.push(JobSpec::Upload(UploadSpec {
            block_size: STRIDE,
            ..UploadSpec::new(LocalRef::File(f), p(&format!("m/{i}")))
        }));
    }
    let config = ManagerConfig {
        retry: RetryPolicy {
            backoff: tcore_store::Backoff::new(
                Duration::from_millis(100),
                Duration::from_millis(400),
            ),
            ..RetryPolicy::default()
        },
        ..ManagerConfig::for_store(&store.capabilities())
    };
    let manager = TransferManager::new(
        Arc::clone(&store) as Arc<dyn BlobStore>,
        Arc::new(MemoryQueueStore::new()) as Arc<dyn QueueStore>,
        Arc::new(FileResolver) as Arc<dyn JobResolver>,
        config,
    )
    .unwrap();
    rig.proxy.refuse_new(true);
    manager.start();
    let ids: Vec<_> =
        specs.into_iter().map(|s| manager.enqueue(s, Priority::Bulk).unwrap()).collect();
    // Refused jobs go to `Retrying` between attempts (with as many bulk slots as jobs, all of
    // them may be mid-attempt at any one instant: look for a while, not once).
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while manager.stats().retrying == 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(manager.stats().retrying >= 1, "{:?}", manager.stats());
    rig.proxy.refuse_new(false);
    manager.retry_now();
    let mut refused = 0;
    for id in &ids {
        let rec =
            tokio::time::timeout(Duration::from_secs(60), manager.wait(*id, &CancelToken::new()))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(rec.state, JobState::Done, "{rec:?}");
        if rec.last_error.as_ref().is_some_and(|e| e.code == "busy") {
            refused += 1;
        }
    }
    assert!(refused >= 2, "jobs that met a refusal: {refused}");
    // Download them back through the manager.
    let mut downs = Vec::new();
    for i in 0..2u64 {
        let out = dir.join(format!("out{i}"));
        downs.push((
            i,
            out.clone(),
            manager
                .enqueue(
                    JobSpec::Download(DownloadSpec {
                        block_size: STRIDE,
                        ..DownloadSpec::new(p(&format!("m/{i}")), LocalRef::File(out))
                    }),
                    Priority::Interactive,
                )
                .unwrap(),
        ));
    }
    for (i, out, id) in downs {
        let rec = manager.wait(id, &CancelToken::new()).await.unwrap();
        assert_eq!(rec.state, JobState::Done);
        assert!(
            std::fs::read(out).unwrap() == pattern(i, 0, (2 << 20) + 12_345 * i as usize),
            "download {i} differs"
        );
    }
    assert!(rig.proxy.peak_active() <= 3, "{}", rig.proxy.peak_active());
    manager.shutdown().await;
    store.shutdown().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn small_objects_and_packs_over_sftp() {
    let Some(rig) = Rig::start("small_objects_and_packs_over_sftp").await else { return };
    let store = rig.store("small");
    store.connect().await.unwrap();
    let cancel = CancelToken::new();
    let items = |tag: &str| -> Vec<(BlobPath, Bytes)> {
        (0..300u64)
            .map(|i| (p(&format!("{tag}/{:02x}/{i}", i % 8)), Bytes::from(pattern(i, 0, 4096))))
            .collect()
    };
    let (r, atomic) =
        put_small_batch(&store, Lane::Bulk, items("a"), PutManyOptions::default(), &cancel)
            .await
            .unwrap();
    assert!(r.iter().all(Result::is_ok));
    let plain = PutManyOptions { atomic: false, ..PutManyOptions::default() };
    let (r, direct) =
        put_small_batch(&store, Lane::Bulk, items("b"), plain, &cancel).await.unwrap();
    assert!(r.iter().all(Result::is_ok));
    let pack = BytesSource(Bytes::from(pattern(7, 0, 300 * 4096)));
    let t0 = Instant::now();
    upload(&store, &pack, &req("packs/p1"), &NoObserver, &cancel).await.unwrap();
    let pack_secs = t0.elapsed().as_secs_f64();
    eprintln!(
        "local sshd (debug build): 300 x 4 KiB atomic {:.0}/s, direct {:.0}/s; same bytes as one pack {:.0} objects/s",
        atomic.objects_per_sec(),
        direct.objects_per_sec(),
        300.0 / pack_secs
    );
    assert!(atomic.objects_per_sec() > 30.0 && direct.objects_per_sec() > 30.0);
    let back = store
        .read_range(Lane::Interactive, &p("a/05/5"), tcore_store::ByteRange::new(0, 4096))
        .await
        .unwrap();
    assert!(back == pattern(5, 0, 4096), "small object differs");
    store.shutdown().await;
}

/// Local throughput numbers (loopback; says nothing about Hetzner). Run with
/// `cargo test --release -p tcore-transfer --test sftp_engines -- --ignored local_throughput --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "benchmark; run explicitly in release mode"]
async fn local_throughput() {
    let Ok(sshd) = LocalSshd::start() else { return skip("local_throughput", "no sshd") };
    let store = SftpStore::new(sshd.config("bench"), sshd.key()).unwrap();
    store.connect().await.unwrap();
    let cancel = CancelToken::new();
    let size = 256usize << 20;
    let src = BytesSource(Bytes::from(pattern(1, 0, size)));
    let t0 = Instant::now();
    let up = upload(&store, &src, &req("bench/big"), &NoObserver, &cancel).await.unwrap();
    let total = t0.elapsed().as_secs_f64();
    let hash = {
        let t = Instant::now();
        store.remote_sha256(Lane::Bulk, &p("bench/big")).await.unwrap();
        t.elapsed().as_secs_f64()
    };
    let mb = size as f64 / 1e6;
    eprintln!(
        "upload 256 MiB: {:.0} MB/s end to end incl. verify ({:.2} s, remote sha256 {hash:.2} s)",
        mb / total,
        total
    );
    eprintln!("  verified by {:?}", up.verified_by);
    for parallel in [1, 2] {
        let mut sink = MemorySink::default();
        let t = Instant::now();
        let d = DownloadRequest { parallel, ..DownloadRequest::new(p("bench/big")) };
        download(&store, &d, &mut sink, None, &NoObserver, &cancel).await.unwrap();
        eprintln!(
            "download 256 MiB, {parallel} reader(s): {:.0} MB/s",
            mb / t.elapsed().as_secs_f64()
        );
    }
    for (n, len) in [(1000usize, 4096usize), (300, 64 * 1024)] {
        for atomic in [true, false] {
            let items: Vec<_> = (0..n)
                .map(|i| {
                    (
                        p(&format!("bench/s{len}{atomic}/{i}")),
                        Bytes::from(pattern(i as u64, 0, len)),
                    )
                })
                .collect();
            let opts = PutManyOptions { atomic, ..PutManyOptions::default() };
            let (r, s) = put_small_batch(&store, Lane::Bulk, items, opts, &cancel).await.unwrap();
            assert!(r.iter().all(Result::is_ok));
            eprintln!(
                "{n} x {} KiB pipelined (atomic {atomic}): {:.0} objects/s, {:.1} MB/s",
                len / 1024,
                s.objects_per_sec(),
                s.mb_per_sec()
            );
        }
    }
    let pack = BytesSource(Bytes::from(pattern(3, 0, 16 << 20)));
    let t = Instant::now();
    upload(&store, &pack, &req("bench/pack"), &NoObserver, &cancel).await.unwrap();
    let secs = t.elapsed().as_secs_f64();
    eprintln!(
        "16 MiB pack (= 4,096 x 4 KiB objects): {:.0} objects/s, {:.0} MB/s",
        4096.0 / secs,
        16.777 / secs
    );
    store.shutdown().await;
}

/// Long-running mixed load with random connection cuts and refusals.
/// `TDRIVE_SOAK_SECS` sets the duration (default 120).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "soak test; run explicitly"]
#[allow(clippy::too_many_lines, reason = "one linear soak scenario")]
async fn soak() {
    let Some(rig) = Rig::start("soak").await else { return };
    let secs: u64 =
        std::env::var("TDRIVE_SOAK_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(120);
    let mut cfg = rig.config("soak");
    cfg.pool.acquire_timeout = Duration::from_secs(2);
    let store = Arc::new(SftpStore::new(cfg, rig.sshd.key()).unwrap());
    let resolver = Arc::new(FileResolver);
    let manager = TransferManager::new(
        Arc::clone(&store) as Arc<dyn BlobStore>,
        Arc::new(MemoryQueueStore::new()) as Arc<dyn QueueStore>,
        resolver as Arc<dyn JobResolver>,
        ManagerConfig {
            retry: RetryPolicy {
                backoff: tcore_store::Backoff::new(
                    Duration::from_millis(50),
                    Duration::from_secs(2),
                ),
                ..RetryPolicy::default()
            },
            finished_cap: 64,
            ..ManagerConfig::for_store(&store.capabilities())
        },
    )
    .unwrap();
    manager.start();
    let metrics = tokio::runtime::Handle::current().metrics();
    let baseline = metrics.num_alive_tasks();
    let dir = temp_file("soak");
    std::fs::create_dir_all(&dir).unwrap();
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut round = 0u64;
    let mut max_tasks = 0;
    while Instant::now() < deadline {
        round += 1;
        let mut jobs = Vec::new();
        for k in 0..6u64 {
            let seed = round * 100 + k;
            let len = 1000 + (seed * 7_919_993 % (12 << 20)) as usize;
            let f = dir.join(format!("u{seed}"));
            std::fs::write(&f, pattern(seed, 0, len)).unwrap();
            let spec = JobSpec::Upload(UploadSpec {
                block_size: STRIDE,
                ..UploadSpec::new(LocalRef::File(f.clone()), p(&format!("s/{seed}")))
            });
            let prio = if k % 3 == 0 { Priority::Interactive } else { Priority::Bulk };
            jobs.push((seed, len, f, manager.enqueue(spec, prio).unwrap()));
        }
        // Chaos while the round runs.
        let chaos = round % 4;
        tokio::time::sleep(Duration::from_millis(150)).await;
        match chaos {
            0 => rig.proxy.kill_all(),
            1 => {
                rig.proxy.refuse_new(true);
                tokio::time::sleep(Duration::from_millis(400)).await;
                rig.proxy.refuse_new(false);
            }
            2 => rig.proxy.kill_after_upstream_bytes(3 << 20),
            _ => {}
        }
        manager.retry_now();
        for (seed, len, f, id) in jobs {
            let rec = tokio::time::timeout(
                Duration::from_secs(120),
                manager.wait(id, &CancelToken::new()),
            )
            .await
            .expect("job stuck")
            .unwrap();
            assert_eq!(rec.state, JobState::Done, "{rec:?}");
            let out = dir.join(format!("d{seed}"));
            let d = manager
                .enqueue(
                    JobSpec::Download(DownloadSpec {
                        block_size: STRIDE,
                        ..DownloadSpec::new(p(&format!("s/{seed}")), LocalRef::File(out.clone()))
                    }),
                    Priority::Bulk,
                )
                .unwrap();
            if seed % 2 == 0 {
                rig.proxy.kill_after_downstream_bytes(1 << 20);
            }
            manager.retry_now();
            let rec = manager.wait(d, &CancelToken::new()).await.unwrap();
            assert_eq!(rec.state, JobState::Done, "{rec:?}");
            assert!(
                std::fs::read(&out).unwrap() == pattern(seed, 0, len),
                "download {seed} differs"
            );
            std::fs::remove_file(out).unwrap();
            std::fs::remove_file(f).unwrap();
            store.delete(Lane::Bulk, &p(&format!("s/{seed}"))).await.unwrap();
        }
        max_tasks = max_tasks.max(metrics.num_alive_tasks());
        assert!(rig.proxy.peak_active() <= 3, "{}", rig.proxy.peak_active());
    }
    eprintln!(
        "soak: {round} rounds in {secs} s; alive tasks baseline {baseline}, max {max_tasks}; pool {:?}; manager {:?}",
        store.pool_stats(),
        manager.stats()
    );
    assert!(max_tasks <= baseline + 40, "task growth: {baseline} -> {max_tasks}");
    assert!(manager.jobs().len() <= 64 + 6, "settled jobs are capped in memory");
    manager.shutdown().await;
    store.shutdown().await;
    std::fs::remove_dir_all(&dir).unwrap();
}
