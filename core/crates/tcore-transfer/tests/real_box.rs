// SPDX-License-Identifier: Apache-2.0
//! One upload → cut → resume → verify → download → delete cycle against the
//! real Storage Box test sub-account. `#[ignore]`: run explicitly, once:
//!
//! ```text
//! cargo test --release -p tcore-transfer --test real_box -- --ignored --nocapture
//! ```
//!
//! Credentials come from `TDRIVE_SBOX_ENV` or `~/.config/tdrive/storage-box.env`
//! (`SBOX_HOST`, `SBOX_PORT`, `SBOX_USER`, `SBOX_KEY`; the last occurrence
//! wins) and are never printed. Limits: at most 300 MiB written (counted at a
//! local TCP relay, protocol overhead included), at most 3 connections, every
//! byte inside one fresh `tdrive-test-<random>/` directory, which is deleted
//! at the end — also after a failure — and checked to be gone.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    reason = "a measurement script"
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use futures::FutureExt;
use tcore_store::sftp::{HostKeyPolicy, SftpConfig, SftpKey, SftpStore};
use tcore_store::testing::{FaultProxy, pattern};
use tcore_store::{
    BlobPath, BlobStore, ByteRange, Bytes, CancelToken, ErrorClass, Lane, PutManyOptions,
    Sha256Digest, StoreError, delete_tree, jitter_fraction, list_all,
};
use tcore_transfer::{
    BytesSource, DownloadRequest, DownloadSink, FileSink, MemorySink, NoObserver, UploadRequest,
    VerifiedBy, download, put_small_batch, upload,
};

const MIB: u64 = 1 << 20;
const WRITE_BUDGET: u64 = 300 * MIB;
const STRIDE: u64 = MIB + 20;

fn env_file() -> PathBuf {
    std::env::var_os("TDRIVE_SBOX_ENV").map_or_else(
        || {
            PathBuf::from(std::env::var("HOME").unwrap_or_default())
                .join(".config/tdrive/storage-box.env")
        },
        PathBuf::from,
    )
}

fn load_env() -> Option<BTreeMap<String, String>> {
    let text = std::fs::read_to_string(env_file()).ok()?;
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let l = l.strip_prefix("export ").unwrap_or(l);
        if let Some((k, v)) = l.split_once('=') {
            map.insert(
                k.trim().to_owned(),
                v.trim().trim_matches('"').trim_matches('\'').to_owned(),
            );
        }
    }
    Some(map)
}

fn mbps(bytes: u64, d: Duration) -> f64 {
    bytes as f64 / 1e6 / d.as_secs_f64().max(1e-9)
}

fn percentile(v: &mut [f64], q: f64) -> f64 {
    v.sort_by(f64::total_cmp);
    v[((v.len() - 1) as f64 * q).round() as usize]
}

struct Budget<'a>(&'a FaultProxy);

impl Budget<'_> {
    fn check(&self, step: &str) {
        let up = self.0.upstream_bytes();
        assert!(up <= WRITE_BUDGET, "write budget exceeded before {step}: {up} bytes");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "talks to the real Storage Box; run explicitly, once"]
async fn real_box_cycle() {
    let Some(env) = load_env() else {
        eprintln!("SKIPPED real_box_cycle: no credentials file");
        return;
    };
    let (Some(host), Some(user), Some(key_path)) =
        (env.get("SBOX_HOST"), env.get("SBOX_USER"), env.get("SBOX_KEY"))
    else {
        eprintln!("SKIPPED real_box_cycle: incomplete credentials");
        return;
    };
    let port: u16 = env.get("SBOX_PORT").and_then(|p| p.parse().ok()).unwrap_or(23);
    let key_path = key_path.strip_prefix("~/").map_or_else(
        || PathBuf::from(key_path),
        |rest| PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(rest),
    );
    let key_text = std::fs::read_to_string(&key_path).expect("cannot read the key file");
    let key = SftpKey::from_openssh(&key_text, None).expect("unusable key");
    drop(key_text);

    // A local relay counts the bytes written and lets the test cut connections.
    let target = tokio::net::lookup_host((host.as_str(), port))
        .await
        .expect("name resolution failed")
        .next()
        .expect("no address");
    let proxy = FaultProxy::start(target).await.unwrap();
    let mut cfg = SftpConfig::new("127.0.0.1", user.clone());
    cfg.port = proxy.port();
    cfg.host_key = HostKeyPolicy::TrustOnFirstUse;
    assert_eq!(cfg.pool.max_connections(), 3);
    let store = SftpStore::new(cfg, key).unwrap();

    let suffix = Sha256Digest::of(
        format!("{:?}{}{}", Instant::now(), std::process::id(), jitter_fraction()).as_bytes(),
    )
    .to_hex();
    let dir_name = format!("tdrive-test-{}", &suffix[..12]);
    assert!(dir_name.starts_with("tdrive-test-"));
    let dir = BlobPath::new(dir_name.clone()).unwrap();
    let d = |p: &str| dir.join(p).unwrap();

    let t = Instant::now();
    let info = store.connect().await.expect("connect");
    eprintln!(
        "connected in {:.0} ms; extensions: {:?}",
        t.elapsed().as_secs_f64() * 1e3,
        info.extensions.keys().collect::<Vec<_>>()
    );
    let first_key = store.observed_host_key();
    assert!(first_key.is_some());
    assert_eq!(store.stat(Lane::Interactive, &dir).await, Err(StoreError::NotFound), "fresh dir");
    store.create_dir_all(Lane::Interactive, &dir).await.unwrap();

    let budget = Budget(&proxy);
    let result = std::panic::AssertUnwindSafe(async {
        let cancel = CancelToken::new();
        let space = store.space(Lane::Interactive).await.unwrap();
        eprintln!("free space query ok (total > free: {})", space.total >= space.free);

        // 1. 64 MiB upload, cut after ~20 MiB, then resumed and verified remotely.
        budget.check("upload A");
        let a = BytesSource(Bytes::from(pattern(1, 0, (64 * MIB) as usize)));
        let req_a = UploadRequest { block_size: STRIDE, ..UploadRequest::new(d("blobs/aa/a")) };
        proxy.kill_after_upstream_bytes(20 * MIB);
        let t = Instant::now();
        let e = upload(&store, &a, &req_a, &NoObserver, &cancel).await.unwrap_err();
        let cut_after = t.elapsed();
        assert_eq!(e.class(), ErrorClass::Transient, "{e:?}");
        assert_eq!(store.stat(Lane::Interactive, &d("blobs/aa/a")).await, Err(StoreError::NotFound));
        let partial = store.stat(Lane::Interactive, &d("blobs/aa/a.part")).await.unwrap().size;
        let t = Instant::now();
        let out = upload(&store, &a, &req_a, &NoObserver, &cancel).await.unwrap();
        let resumed = t.elapsed();
        assert_eq!(out.verified_by, VerifiedBy::RemoteHash);
        assert!(out.resumed_from > 0 && out.resumed_from % STRIDE == 0 && out.resumed_from <= partial);
        assert_eq!(store.observed_host_key(), first_key, "same host key on every connection");
        eprintln!(
            "upload A 64 MiB: cut after {:.1} s; remote held {:.2} MiB, resumed from {:.2} MiB; \
             resumed part {:.1} MB/s incl. fsync + sha256sum + rename ({:.1} s)",
            cut_after.as_secs_f64(),
            partial as f64 / MIB as f64,
            out.resumed_from as f64 / MIB as f64,
            mbps(out.bytes_sent, resumed),
            resumed.as_secs_f64()
        );
        let t = Instant::now();
        let h = store.remote_sha256(Lane::Interactive, &d("blobs/aa/a")).await.unwrap();
        assert_eq!(h, Sha256Digest::of(&a.0));
        eprintln!("remote sha256 of 64 MiB: {:.2} s", t.elapsed().as_secs_f64());

        // 2. Two 32 MiB uploads at once on the two bulk connections.
        budget.check("uploads B, C");
        let b = BytesSource(Bytes::from(pattern(2, 0, (32 * MIB) as usize)));
        let c = BytesSource(Bytes::from(pattern(3, 0, (32 * MIB) as usize)));
        let (rb, rc) = (
            UploadRequest { block_size: STRIDE, ..UploadRequest::new(d("blobs/bb/b")) },
            UploadRequest { block_size: STRIDE, ..UploadRequest::new(d("blobs/cc/c")) },
        );
        let t = Instant::now();
        let (ob, oc) = tokio::join!(
            upload(&store, &b, &rb, &NoObserver, &cancel),
            upload(&store, &c, &rc, &NoObserver, &cancel)
        );
        let both = t.elapsed();
        ob.unwrap();
        oc.unwrap();
        eprintln!("uploads B + C (2 x 32 MiB in parallel): {:.1} MB/s aggregate incl. verify", mbps(64 * MIB, both));

        // 3. Many small objects, then the same bytes as one pack.
        budget.check("small objects");
        let items = |tag: &str| -> Vec<(BlobPath, Bytes)> {
            (0..200u64).map(|i| (d(&format!("small/{tag}/{i}")), Bytes::from(pattern(i, 0, 4096)))).collect()
        };
        let (r, atomic) = put_small_batch(&store, Lane::Bulk, items("atomic"), PutManyOptions::default(), &cancel)
            .await
            .unwrap();
        assert!(r.iter().all(Result::is_ok));
        let direct_opts = PutManyOptions { atomic: false, ..PutManyOptions::default() };
        let (r, direct) =
            put_small_batch(&store, Lane::Bulk, items("direct"), direct_opts, &cancel).await.unwrap();
        assert!(r.iter().all(Result::is_ok));
        let pack = BytesSource(Bytes::from(pattern(4, 0, (8 * MIB) as usize)));
        let t = Instant::now();
        upload(&store, &pack, &UploadRequest::new(d("packs/p1")), &NoObserver, &cancel).await.unwrap();
        let pack_t = t.elapsed();
        eprintln!(
            "200 x 4 KiB pipelined: {:.0}/s atomic (temp + rename), {:.0}/s direct; \
             8 MiB pack (= 2,048 x 4 KiB) {:.0} objects/s incl. verify",
            atomic.objects_per_sec(),
            direct.objects_per_sec(),
            2048.0 / pack_t.as_secs_f64()
        );

        // 4. Ranged reads on the interactive lane.
        let mut reader = store.open_reader(Lane::Interactive, &d("blobs/aa/a")).await.unwrap();
        let (mut big, mut small) = (Vec::new(), Vec::new());
        for i in 0..20u64 {
            let off = (jitter_fraction() * (63 * MIB) as f64) as u64 + i;
            let t = Instant::now();
            let got = reader.read_at(ByteRange::new(off, MIB)).await.unwrap();
            big.push(t.elapsed().as_secs_f64() * 1e3);
            assert!(got == pattern(1, off, MIB as usize), "ranged read differs");
            let t = Instant::now();
            reader.read_at(ByteRange::new(off, 4096)).await.unwrap();
            small.push(t.elapsed().as_secs_f64() * 1e3);
        }
        reader.close().await;
        eprintln!(
            "ranged reads (open handle): 1 MiB p50 {:.0} ms / p95 {:.0} ms; 4 KiB p50 {:.0} ms / p95 {:.0} ms",
            percentile(&mut big, 0.5),
            percentile(&mut big, 0.95),
            percentile(&mut small, 0.5),
            percentile(&mut small, 0.95)
        );

        // 5. Download A into a file, cut after ~16 MiB, resumed; then B with 2 readers.
        let file = std::env::temp_dir().join(format!("{dir_name}-a"));
        let base = DownloadRequest { block_size: STRIDE, ..DownloadRequest::new(d("blobs/aa/a")) };
        proxy.kill_after_downstream_bytes(16 * MIB);
        let mut sink = FileSink::open(&file, false).await.unwrap();
        let t = Instant::now();
        let e = download(&store, &base, &mut sink, None, &NoObserver, &cancel).await.unwrap_err();
        let first = t.elapsed();
        assert_eq!(e.class(), ErrorClass::Transient, "{e:?}");
        drop(sink);
        let mut sink = FileSink::open(&file, true).await.unwrap();
        let have = sink.persisted_len();
        let t = Instant::now();
        let out = download(&store, &DownloadRequest { resume_from: have, ..base.clone() }, &mut sink, None, &NoObserver, &cancel)
            .await
            .unwrap();
        let rest = t.elapsed();
        let got = std::fs::read(&file).unwrap();
        let _ = std::fs::remove_file(&file);
        assert!(Sha256Digest::of(&got) == Sha256Digest::of(&a.0), "downloaded A differs");
        eprintln!(
            "download A 64 MiB: cut after {:.1} s with {:.2} MiB persisted; resumed part {:.1} MB/s ({:.1} s)",
            first.as_secs_f64(),
            have as f64 / MIB as f64,
            mbps(out.bytes_received, rest),
            rest.as_secs_f64()
        );
        for parallel in [1, 2] {
            let mut mem = MemorySink::default();
            let t = Instant::now();
            let req = DownloadRequest { parallel, block_size: STRIDE, ..DownloadRequest::new(d("blobs/bb/b")) };
            let out = download(&store, &req, &mut mem, None, &NoObserver, &cancel).await.unwrap();
            assert!(mem.data == b.0, "downloaded B differs");
            eprintln!("download B 32 MiB with {} reader(s): {:.1} MB/s", out.readers, mbps(32 * MIB, t.elapsed()));
        }
        let stats = store.pool_stats();
        eprintln!("pool: {stats:?}; relay peak connections {}", proxy.peak_active());
        assert!(stats.peak_connections <= 3 && proxy.peak_active() <= 3);
    })
    .catch_unwind()
    .await;

    // Always clean up, then check that the directory is gone.
    let t = Instant::now();
    let removed = delete_tree(&store, Lane::Bulk, &dir).await;
    let gone = store.stat(Lane::Interactive, &dir).await;
    let listed = list_all(&store, Lane::Interactive, &BlobPath::root()).await.unwrap_or_default();
    eprintln!(
        "cleanup: {:?} in {:.1} s; directory stat after delete: {:?}; still listed: {}",
        removed,
        t.elapsed().as_secs_f64(),
        gone.as_ref().err(),
        listed.iter().any(|e| e.name == dir_name)
    );
    eprintln!(
        "written through the relay: {:.1} MiB (budget 300); read: {:.1} MiB; peak connections {}",
        proxy.upstream_bytes() as f64 / MIB as f64,
        proxy.downstream_bytes() as f64 / MIB as f64,
        proxy.peak_active()
    );
    store.shutdown().await;
    assert!(removed.is_ok());
    assert_eq!(gone, Err(StoreError::NotFound));
    assert!(!listed.iter().any(|e| e.name == dir_name));
    assert!(proxy.upstream_bytes() <= WRITE_BUDGET);
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
