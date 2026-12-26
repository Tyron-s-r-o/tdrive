// SPDX-License-Identifier: Apache-2.0
//! Photo-import throughput benchmark: many medium files (3–8 MB) plus thumbnails through the
//! same path as the tPhotos direct importer (`import_photo_resource`, `put_photo_thumbnail`,
//! confirmation), with every storage call timed. Ignored by default; run manually:
//!
//! ```text
//! RUSTUP_TOOLCHAIN=stable cargo test --release -p tcore-app --test import_bench -- --ignored --nocapture
//! ```
//!
//! Settings (environment):
//! - `BENCH_TARGET`: `local` (default: a local sshd behind a relay with `BENCH_RTT_MS` round
//!   trip, default 26, and an uplink cap of `BENCH_RATE_MBPS` MB/s, default 16) or `box` (the
//!   Storage Box test sub-account from `~/.config/tdrive/storage-box.env`; everything in one fresh
//!   `bench-<random>/` directory, deleted and checked gone at the end; credentials never printed).
//! - `BENCH_POLICY`: comma list of `old` (the importer's gate before this change: 8 unconfirmed
//!   resources, confirmation needs the whole profile's `pending_changes == 0`, 3 s polling),
//!   `asset` (per-asset confirmation, gate `BENCH_GATE`, default 48), `flood` (no gate: import
//!   everything, then wait until idle). Default `old,asset`.
//! - `BENCH_CORE=old`: the pool and engine shape before the throughput change (one stream per
//!   bulk connection, three uploads at once), for before/after numbers from one build.
//! - `BENCH_FILES` (default 150 local, 80 box), `BENCH_CONCURRENCY` (assets at once, default 6),
//!   `BENCH_SERVER_RTT_MS` (relay in front of the local sync server, default 30).

#![allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    reason = "a measurement script"
)]

mod common;

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};
use tcore_app::{
    AssetDraft, MemorySecretStore, NodeId, Platform, Profile, ProfileConfig, SecretStore,
    StorageLocation,
};
use tcore_store::sftp::{
    HostKeyPolicy, KeyInstallAuth, PoolConfig, SftpConfig, SftpKey, SftpStore, install_public_key,
};
use tcore_store::testing::LocalSshd;
use tcore_store::{
    BlobPath, BlobReader, BlobStat, BlobStore, BlobWriter, ByteRange, Bytes, Capabilities, Lane,
    ListCursor, ListPage, PutManyOptions, RenameMode, Sha256Digest, SpaceInfo, StoreError,
    StoreResult, WriteMode, delete_tree, list_all,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// ---------------------------------------------------------------------------------------------
// Timing store

#[derive(Debug, Default)]
struct Stats {
    ops: Mutex<BTreeMap<String, (u64, Duration, Duration)>>,
}

impl Stats {
    fn add(&self, key: String, d: Duration) {
        let mut m = self.ops.lock().unwrap();
        let e = m.entry(key).or_insert((0, Duration::ZERO, Duration::ZERO));
        e.0 += 1;
        e.1 += d;
        e.2 = e.2.max(d);
    }

    fn take(&self) -> BTreeMap<String, (u64, Duration, Duration)> {
        std::mem::take(&mut *self.ops.lock().unwrap())
    }
}

fn tag(op: &str, lane: Lane, path: &BlobPath) -> String {
    let lane = match lane {
        Lane::Interactive => "i",
        Lane::Bulk => "b",
    };
    let area = path.as_str().split('/').next().unwrap_or("");
    let area = if area.is_empty() { "/" } else { area };
    format!("{op:<14} {lane} {area}")
}

#[derive(Debug)]
struct Timed {
    inner: Arc<dyn BlobStore>,
    stats: Arc<Stats>,
}

macro_rules! timed {
    ($self:ident, $key:expr, $call:expr) => {{
        let t = Instant::now();
        let r = $call.await;
        $self.stats.add($key, t.elapsed());
        r
    }};
}

#[async_trait]
impl BlobStore for Timed {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    async fn stat(&self, lane: Lane, path: &BlobPath) -> StoreResult<BlobStat> {
        timed!(self, tag("stat", lane, path), self.inner.stat(lane, path))
    }
    async fn list(
        &self,
        lane: Lane,
        dir: &BlobPath,
        cursor: Option<&ListCursor>,
        limit: usize,
    ) -> StoreResult<ListPage> {
        timed!(self, tag("list", lane, dir), self.inner.list(lane, dir, cursor, limit))
    }
    async fn create_dir_all(&self, lane: Lane, dir: &BlobPath) -> StoreResult<()> {
        timed!(self, tag("mkdir", lane, dir), self.inner.create_dir_all(lane, dir))
    }
    async fn remove_dir(&self, lane: Lane, dir: &BlobPath) -> StoreResult<()> {
        timed!(self, tag("rmdir", lane, dir), self.inner.remove_dir(lane, dir))
    }
    async fn delete(&self, lane: Lane, path: &BlobPath) -> StoreResult<()> {
        timed!(self, tag("delete", lane, path), self.inner.delete(lane, path))
    }
    async fn delete_many(&self, lane: Lane, paths: &[BlobPath]) -> Vec<StoreResult<()>> {
        let key = tag("delete_many", lane, paths.first().unwrap_or(&BlobPath::root()));
        timed!(self, key, self.inner.delete_many(lane, paths))
    }
    async fn rename(
        &self,
        lane: Lane,
        from: &BlobPath,
        to: &BlobPath,
        mode: RenameMode,
    ) -> StoreResult<()> {
        timed!(self, tag("rename", lane, to), self.inner.rename(lane, from, to, mode))
    }
    async fn space(&self, lane: Lane) -> StoreResult<SpaceInfo> {
        timed!(self, tag("space", lane, &BlobPath::root()), self.inner.space(lane))
    }
    async fn remote_sha256(&self, lane: Lane, path: &BlobPath) -> StoreResult<Sha256Digest> {
        timed!(self, tag("remote_sha256", lane, path), self.inner.remote_sha256(lane, path))
    }
    async fn open_reader(&self, lane: Lane, path: &BlobPath) -> StoreResult<Box<dyn BlobReader>> {
        timed!(self, tag("open_reader", lane, path), self.inner.open_reader(lane, path))
    }
    async fn open_writer(
        &self,
        lane: Lane,
        path: &BlobPath,
        mode: WriteMode,
    ) -> StoreResult<Box<dyn BlobWriter>> {
        let w =
            timed!(self, tag("open_writer", lane, path), self.inner.open_writer(lane, path, mode))?;
        Ok(Box::new(TimedWriter {
            inner: w,
            stats: Arc::clone(&self.stats),
            lane,
            writing: Duration::ZERO,
        }))
    }
    async fn read_range(
        &self,
        lane: Lane,
        path: &BlobPath,
        range: ByteRange,
    ) -> StoreResult<Bytes> {
        timed!(self, tag("read_range", lane, path), self.inner.read_range(lane, path, range))
    }
    async fn put_many(
        &self,
        lane: Lane,
        items: Vec<(BlobPath, Bytes)>,
        options: PutManyOptions,
    ) -> Vec<StoreResult<()>> {
        let key = tag("put_many", lane, items.first().map_or(&BlobPath::root(), |i| &i.0));
        timed!(self, key, self.inner.put_many(lane, items, options))
    }
}

#[derive(Debug)]
struct TimedWriter {
    inner: Box<dyn BlobWriter>,
    stats: Arc<Stats>,
    lane: Lane,
    writing: Duration,
}

#[async_trait]
impl BlobWriter for TimedWriter {
    fn path(&self) -> &BlobPath {
        self.inner.path()
    }
    fn initial_size(&self) -> u64 {
        self.inner.initial_size()
    }
    fn position(&self) -> u64 {
        self.inner.position()
    }
    async fn write(&mut self, data: Bytes) -> StoreResult<()> {
        let t = Instant::now();
        let r = self.inner.write(data).await;
        self.writing += t.elapsed();
        r
    }
    async fn flush(&mut self) -> StoreResult<()> {
        self.inner.flush().await
    }
    async fn truncate(&mut self, len: u64) -> StoreResult<()> {
        timed!(self, tag("truncate", self.lane, self.inner.path()), self.inner.truncate(len))
    }
    async fn finish(self: Box<Self>, sync: bool) -> StoreResult<u64> {
        let Self { inner, stats, lane, writing } = *self;
        let path = inner.path().clone();
        stats.add(tag("write(data)", lane, &path), writing);
        let t = Instant::now();
        let r = inner.finish(sync).await;
        stats.add(tag("finish(fsync)", lane, &path), t.elapsed());
        r
    }
}

// ---------------------------------------------------------------------------------------------
// Latency relay with an uplink cap

#[derive(Debug)]
struct Bucket {
    rate: f64,
    next: Mutex<tokio::time::Instant>,
}

impl Bucket {
    /// When `n` bytes have left at the capped rate.
    fn reserve(&self, n: usize) -> tokio::time::Instant {
        let mut next = self.next.lock().unwrap();
        let start = (*next).max(tokio::time::Instant::now());
        *next = start + Duration::from_secs_f64(n as f64 / self.rate);
        *next
    }
}

struct Relay {
    port: u16,
    up: Arc<AtomicU64>,
}

async fn relay(target: SocketAddr, one_way: Duration, up_rate: Option<f64>) -> Relay {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let up = Arc::new(AtomicU64::new(0));
    let bucket = up_rate
        .map(|rate| Arc::new(Bucket { rate, next: Mutex::new(tokio::time::Instant::now()) }));
    let counter = Arc::clone(&up);
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let Ok(server) = TcpStream::connect(target).await else { continue };
            let _ = client.set_nodelay(true);
            let _ = server.set_nodelay(true);
            let (cr, cw) = client.into_split();
            let (sr, sw) = server.into_split();
            tokio::spawn(pipe(cr, sw, one_way, bucket.clone(), Some(Arc::clone(&counter))));
            tokio::spawn(pipe(sr, cw, one_way, None, None));
        }
    });
    Relay { port, up }
}

async fn pipe(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    delay: Duration,
    bucket: Option<Arc<Bucket>>,
    counter: Option<Arc<AtomicU64>>,
) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match from.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut due = tokio::time::Instant::now() + delay;
                    if let Some(b) = &bucket {
                        due = due.max(b.reserve(n));
                    }
                    if let Some(c) = &counter {
                        c.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    if tx.send((due, buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
    });
    while let Some((due, data)) = rx.recv().await {
        tokio::time::sleep_until(due).await;
        if to.write_all(&data).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
    reader.abort();
}

// ---------------------------------------------------------------------------------------------
// Workload

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

struct Item {
    path: PathBuf,
    size: u64,
    key: String,
    thumb: Vec<u8>,
}

fn fill(seed: u64, buf: &mut [u8]) {
    let mut x = seed | 1;
    for chunk in buf.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        chunk.copy_from_slice(&x.to_le_bytes()[..chunk.len()]);
    }
}

fn workload(dir: &Path, n: usize) -> Vec<Item> {
    std::fs::create_dir_all(dir).unwrap();
    let mut rng = 0x9e37_79b9_7f4a_7c15_u64;
    (0..n)
        .map(|i| {
            rng =
                rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            let size = 3_000_000 + (rng >> 33) % 5_000_001;
            let path = dir.join(format!("img-{i:04}.jpg"));
            let mut data = vec![0u8; size as usize];
            fill(rng ^ i as u64, &mut data);
            std::fs::write(&path, &data).unwrap();
            let mut thumb = vec![0u8; 40_000];
            fill(rng.rotate_left(17), &mut thumb);
            Item { path, size, key: format!("bench:{i}"), thumb }
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Policy {
    Old,
    Asset,
    Flood,
}

struct Imported {
    asset: NodeId,
    resource: NodeId,
    at: Instant,
}

#[derive(Default)]
struct Calls {
    export: Vec<f64>,
    import: Vec<f64>,
    thumb: Vec<f64>,
    to_confirm: Vec<f64>,
}

fn summary(v: &mut [f64]) -> String {
    if v.is_empty() {
        return "-".into();
    }
    v.sort_by(f64::total_cmp);
    let mean = v.iter().sum::<f64>() / v.len() as f64;
    format!(
        "mean {:.0} ms, p50 {:.0}, p95 {:.0}",
        mean,
        v[v.len() / 2],
        v[(v.len() - 1) * 95 / 100]
    )
}

static FAILURES: Mutex<BTreeMap<String, u32>> = Mutex::new(BTreeMap::new());

fn note_failure(call: &str, e: &tcore_app::AppError) {
    let text = e.to_string();
    eprintln!("bench: {call} failed: {text}");
    *FAILURES.lock().unwrap().entry(format!("{call}: {text}")).or_insert(0) += 1;
}

/// One asset the way the direct importer does it: "export" (a local copy), import, thumbnail.
async fn import_one(p: &Profile, it: &Item, work: &Path) -> (Imported, [f64; 3]) {
    let t = Instant::now();
    let copy = work.join(it.path.file_name().unwrap());
    let (src, dst) = (it.path.clone(), copy.clone());
    tokio::task::spawn_blocking(move || std::fs::copy(src, dst)).await.unwrap().unwrap();
    let export = t.elapsed().as_secs_f64() * 1e3;
    let t = Instant::now();
    let draft = AssetDraft { source_key: Some(it.key.clone()), ..AssetDraft::default() };
    // Failures are retried as the importer does (thumbnails: three attempts), and counted.
    let mut attempt = 0;
    let (asset, resource) = loop {
        match p.import_photo_resource(&copy, draft.clone()).await {
            Ok(ids) => break ids,
            Err(e) => {
                attempt += 1;
                note_failure("import_photo_resource", &e);
                assert!(attempt < 5, "import failed 5 times: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    };
    let import = t.elapsed().as_secs_f64() * 1e3;
    let _ = std::fs::remove_file(&copy);
    let t = Instant::now();
    for attempt in 1..=3 {
        match p.put_photo_thumbnail(asset, &it.thumb).await {
            Ok(()) => break,
            Err(e) => {
                note_failure("put_photo_thumbnail", &e);
                assert!(attempt < 3, "thumbnail failed 3 times: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
    let thumb = t.elapsed().as_secs_f64() * 1e3;
    (Imported { asset, resource, at: Instant::now() }, [export, import, thumb])
}

/// Which unconfirmed imports are confirmed now.
fn confirm(p: &Profile, policy: Policy, waiting: &mut Vec<Imported>, calls: &mut Calls) -> usize {
    if waiting.is_empty() {
        return 0;
    }
    let global = p.status().pending_changes;
    let assets: Vec<NodeId> = waiting.iter().map(|w| w.asset).collect();
    let pending = p.photo_assets_with_pending_changes(&assets).unwrap();
    let before = waiting.len();
    waiting.retain(|w| {
        let uploaded = p
            .photo_asset(w.asset)
            .unwrap()
            .resources
            .iter()
            .any(|r| r.id == w.resource && r.uploaded);
        let done = uploaded
            && match policy {
                Policy::Old => global == 0,
                Policy::Asset | Policy::Flood => !pending.contains(&w.asset),
            };
        if done {
            calls.to_confirm.push(w.at.elapsed().as_secs_f64() * 1e3);
        }
        !done
    });
    before - waiting.len()
}

struct RunResult {
    files: usize,
    bytes: u64,
    elapsed: Duration,
    calls: Calls,
    ops: BTreeMap<String, (u64, Duration, Duration)>,
    uplink: u64,
}

async fn run_policy(
    p: &Profile,
    items: &[Item],
    policy: Policy,
    work: &Path,
    stats: &Stats,
) -> RunResult {
    let concurrency: usize = env_or("BENCH_CONCURRENCY", 6);
    let gate: usize = env_or("BENCH_GATE", if policy == Policy::Old { 8 } else { 48 });
    let max_bytes: u64 = 1 << 30;
    let per_pass = 24;
    std::fs::create_dir_all(work).unwrap();
    let _ = stats.take();
    let started = Instant::now();
    let mut calls = Calls::default();
    let mut queue: VecDeque<&Item> = items.iter().collect();
    let mut waiting: Vec<Imported> = Vec::new();
    let sizes: BTreeMap<NodeId, u64> = BTreeMap::new();
    let mut sizes = sizes;
    if policy == Policy::Flood {
        let mut running = FuturesUnordered::new();
        let mut next = queue.into_iter();
        loop {
            while running.len() < concurrency {
                let Some(it) = next.next() else { break };
                running.push(import_one(p, it, work));
            }
            let Some((imp, t)) = running.next().await else { break };
            calls.export.push(t[0]);
            calls.import.push(t[1]);
            calls.thumb.push(t[2]);
            waiting.push(imp);
        }
        let s = p.wait_idle(Duration::from_secs(3600)).await;
        assert_eq!(s.pending_changes, 0, "idle: {s:?}");
        confirm(p, policy, &mut waiting, &mut calls);
        assert!(waiting.is_empty());
    } else {
        // The direct importer's passes: confirm, then up to `per_pass` assets with
        // `concurrency` at once while the gate allows, then wait.
        loop {
            let confirmed = confirm(p, policy, &mut waiting, &mut calls);
            if queue.is_empty() && waiting.is_empty() {
                break;
            }
            let mut planned: VecDeque<&Item> =
                (0..per_pass).filter_map(|_| queue.pop_front()).collect();
            let mut running = FuturesUnordered::new();
            let mut blocked = false;
            let mut progress = false;
            loop {
                while running.len() < concurrency && !planned.is_empty() {
                    let bytes: u64 =
                        waiting.iter().map(|w| sizes.get(&w.resource).copied().unwrap_or(0)).sum();
                    if !waiting.is_empty() && (waiting.len() >= gate || bytes >= max_bytes) {
                        blocked = true;
                        break;
                    }
                    let it = planned.pop_front().unwrap();
                    running.push(async move { (import_one(p, it, work).await, it.size) });
                }
                let Some(((imp, t), size)) = running.next().await else { break };
                calls.export.push(t[0]);
                calls.import.push(t[1]);
                calls.thumb.push(t[2]);
                sizes.insert(imp.resource, size);
                waiting.push(imp);
                progress = true;
            }
            while let Some(it) = planned.pop_back() {
                queue.push_front(it);
            }
            let wait = if blocked {
                (confirmed == 0).then_some(Duration::from_secs(3))
            } else if progress || confirmed > 0 {
                None
            } else {
                Some(Duration::from_secs(3))
            };
            if let Some(w) = wait {
                tokio::time::sleep(w).await;
            }
        }
    }
    RunResult {
        files: items.len(),
        bytes: items.iter().map(|i| i.size).sum(),
        elapsed: started.elapsed(),
        calls,
        ops: stats.take(),
        uplink: 0,
    }
}

fn report(label: &str, mut r: RunResult) {
    let secs = r.elapsed.as_secs_f64();
    println!(
        "\n=== {label}: {} files, {:.1} MB in {:.1} s → {:.2} MB/s, {:.1} files/min (uplink bytes {:.1} MB)",
        r.files,
        r.bytes as f64 / 1e6,
        secs,
        r.bytes as f64 / 1e6 / secs,
        r.files as f64 * 60.0 / secs,
        r.uplink as f64 / 1e6
    );
    println!("  export (local copy): {}", summary(&mut r.calls.export));
    println!("  import_photo_resource: {}", summary(&mut r.calls.import));
    println!("  put_photo_thumbnail: {}", summary(&mut r.calls.thumb));
    println!("  import → confirmed: {}", summary(&mut r.calls.to_confirm));
    for (what, n) in std::mem::take(&mut *FAILURES.lock().unwrap()) {
        println!("  FAILED (retried) {n}×: {what}");
    }
    println!(
        "  {:<24} {:>6} {:>10} {:>9} {:>9}",
        "storage call (lane, area)", "count", "total s", "mean ms", "max ms"
    );
    let mut ops: Vec<_> = r.ops.into_iter().collect();
    ops.sort_by_key(|o| std::cmp::Reverse(o.1.1));
    for (k, (n, total, max)) in ops {
        println!(
            "  {k:<24} {n:>6} {:>10.2} {:>9.1} {:>9.1}",
            total.as_secs_f64(),
            total.as_secs_f64() * 1e3 / n as f64,
            max.as_secs_f64() * 1e3
        );
    }
}

fn production_config(url: &str, old_core: bool) -> ProfileConfig {
    let mut c = ProfileConfig::new(url, Platform::Macos, "1.0.0");
    c.insecure_ksf_for_tests = true;
    if old_core {
        // The pool and engine shape before this change: one stream per bulk connection, three
        // uploads at once.
        c.engine.max_uploads = 3;
    }
    c
}

async fn connect_local(
    p: &Profile,
    secrets: &Arc<dyn SecretStore>,
    sshd: &LocalSshd,
    port: u16,
    root: &str,
) {
    let c = sshd.config(root);
    let loc =
        StorageLocation { host: "127.0.0.1".into(), port, user: c.user.clone(), root: c.root };
    let host = p.probe_storage(&loc).await.unwrap();
    let _ = p.connect_storage(loc.clone(), &host.fingerprint, None).await.unwrap_err();
    let pending = secrets.get("storage-key-pending").unwrap().unwrap();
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
    let report = p.connect_storage(loc, &host.fingerprint, None).await.unwrap();
    assert!(report.passed(), "{report:?}");
}

struct Creds {
    host: String,
    port: u16,
    user: String,
    key: String,
}

fn credentials() -> Option<Creds> {
    let home = std::env::var("HOME").ok()?;
    let text =
        std::fs::read_to_string(Path::new(&home).join(".config/tdrive/storage-box.env")).ok()?;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "benchmark: run manually (see the module documentation)"]
async fn photo_import_throughput() {
    let target = std::env::var("BENCH_TARGET").unwrap_or_else(|_| "local".into());
    let real_box = target == "box";
    let n: usize = env_or("BENCH_FILES", if real_box { 80 } else { 150 });
    let policies: Vec<Policy> = std::env::var("BENCH_POLICY")
        .unwrap_or_else(|_| "old,asset".into())
        .split(',')
        .map(|s| match s.trim() {
            "old" => Policy::Old,
            "asset" => Policy::Asset,
            "flood" => Policy::Flood,
            other => panic!("unknown policy {other}"),
        })
        .collect();
    let old_core = std::env::var("BENCH_CORE").is_ok_and(|v| v == "old");
    tcore_app::testing::set_bulk_streams_per_connection(old_core.then_some(1));
    let stats = Arc::new(Stats::default());
    {
        let stats = Arc::clone(&stats);
        tcore_app::testing::set_store_wrapper(Some(Arc::new(
            move |inner: Arc<dyn BlobStore>| -> Arc<dyn BlobStore> {
                Arc::new(Timed { inner, stats: Arc::clone(&stats) })
            },
        )));
    }
    let base = common::scratch("bench");
    let t = Instant::now();
    let items = workload(&base.join("src"), n);
    println!(
        "workload: {n} files, {:.1} MB, written in {} ms",
        items.iter().map(|i| i.size).sum::<u64>() as f64 / 1e6,
        t.elapsed().as_millis()
    );

    let server = common::TestServer::start().await;
    let server_rtt: u64 = env_or("BENCH_SERVER_RTT_MS", 30);
    let srelay = relay(
        SocketAddr::from(([127, 0, 0, 1], server.port)),
        Duration::from_millis(server_rtt / 2),
        None,
    )
    .await;
    let url = format!("http://127.0.0.1:{}", srelay.port);

    let creds = if real_box {
        Some(credentials().expect("credentials of the test sub-account"))
    } else {
        None
    };
    let sshd = if real_box { None } else { Some(LocalSshd::start().expect("local sshd")) };
    let rtt: u64 = env_or("BENCH_RTT_MS", 26);
    let rate: f64 = env_or("BENCH_RATE_MBPS", 16.0);
    let local_relay = match &sshd {
        Some(s) => Some(relay(s.addr(), Duration::from_millis(rtt / 2), Some(rate * 1e6)).await),
        None => None,
    };
    let box_dir = format!(
        "bench-{:08x}",
        (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
            as u64)
            ^ u64::from(std::process::id())
    );
    let fingerprint: Mutex<Option<String>> = Mutex::new(None);

    let result = futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(async {
        for (i, policy) in policies.iter().enumerate() {
            let dir = common::scratch(&format!("bench-{policy:?}"));
            let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
            let p = Profile::open(&dir, production_config(&url, old_core), Arc::clone(&secrets))
                .await
                .unwrap();
            let mail = common::email();
            common::sign_up(
                &server,
                &common::Device {
                    profile: p.clone(),
                    dir: dir.clone(),
                    secrets: Arc::clone(&secrets),
                },
                &mail,
                "pw",
            )
            .await;
            let root = format!("run{i}-{policy:?}").to_lowercase();
            if let (Some(s), Some(r)) = (&sshd, &local_relay) {
                connect_local(&p, &secrets, s, r.port, &root).await;
            } else if let Some(c) = &creds {
                secrets.set("storage-key-pending", c.key.as_bytes()).unwrap();
                let loc = StorageLocation {
                    host: c.host.clone(),
                    port: c.port,
                    user: c.user.clone(),
                    root: format!("{box_dir}/{root}"),
                };
                let host = p.probe_storage(&loc).await.unwrap();
                *fingerprint.lock().unwrap() = Some(host.fingerprint.clone());
                let report = p.connect_storage(loc, &host.fingerprint, None).await.unwrap();
                assert!(report.passed(), "connection test failed");
            }
            let idle = p.wait_idle(Duration::from_secs(120)).await;
            assert_eq!(idle.sync, tcore_app::SyncState::Idle, "{idle:?}");
            let up0 = local_relay.as_ref().map_or(0, |r| r.up.load(Ordering::Relaxed));
            let mut r = run_policy(&p, &items, *policy, &dir.join("work"), &stats).await;
            r.uplink = local_relay.as_ref().map_or(0, |r| r.up.load(Ordering::Relaxed)) - up0;
            let core = if old_core { "core before" } else { "core after" };
            let label = if real_box {
                format!("box, {core}, importer {policy:?}")
            } else {
                format!("local {rtt} ms RTT, {rate} MB/s cap, {core}, importer {policy:?}")
            };
            report(&label, r);
            p.shutdown().await;
            let _ = std::fs::remove_dir_all(&dir);
        }
    }))
    .await;
    tcore_app::testing::set_store_wrapper(None);
    tcore_app::testing::set_bulk_streams_per_connection(None);
    let _ = std::fs::remove_dir_all(&base);

    if let Some(c) = creds {
        let mut cfg = SftpConfig::new(c.host.clone(), c.user.clone());
        cfg.port = c.port;
        cfg.host_key = fingerprint
            .lock()
            .unwrap()
            .clone()
            .map_or(HostKeyPolicy::TrustOnFirstUse, |f| HostKeyPolicy::Pinned(vec![f]));
        cfg.pool =
            PoolConfig { interactive_connections: 1, bulk_connections: 1, ..PoolConfig::default() };
        let store = SftpStore::new(cfg, SftpKey::from_openssh(&c.key, None).unwrap()).unwrap();
        let dir = BlobPath::new(box_dir.clone()).unwrap();
        let removed = delete_tree(&store, Lane::Bulk, &dir).await;
        let gone = matches!(store.stat(Lane::Bulk, &dir).await, Err(StoreError::NotFound));
        let listed = list_all(&store, Lane::Bulk, &BlobPath::root())
            .await
            .map(|l| l.iter().any(|e| e.name == box_dir));
        store.shutdown().await;
        if let Ok((files, dirs)) = removed {
            println!("box cleanup: removed {files} files and {dirs} directories");
        }
        assert!(gone, "the bench directory is gone");
        assert_eq!(listed.ok(), Some(false), "the bench directory is not listed any more");
        println!("box cleanup: bench directory deleted and verified gone");
    }
    if let Err(e) = result {
        let msg = e
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()));
        eprintln!("bench run failed: {}", msg.unwrap_or_default());
        std::panic::resume_unwind(e);
    }
}
