// SPDX-License-Identifier: Apache-2.0
//! Library-size scaling benchmark: how photo-import throughput, per-change work and idle CPU
//! behave as the account's library grows (0 → 5k → 15k → 50k assets). Ignored by default; run
//! manually:
//!
//! ```text
//! TDRIVE_SERVER_BIN=… RUSTUP_TOOLCHAIN=stable cargo test --release -p tcore-app --test scale_bench -- --ignored --nocapture
//! ```
//!
//! - The library is grown through the real import path (`import_photo_resource` +
//!   `put_photo_thumbnail` of small files, many at once, no network delay), then each level is
//!   measured with a local sshd behind a relay with `SCALE_RTT_MS` (26) round trip and a
//!   `SCALE_RATE_MBPS` (16) MB/s uplink cap, and the sync server behind 30 ms.
//! - The box also gets `SCALE_BLOBS_PER_ASSET` (2.5) content objects per asset under
//!   `blobs/ab/cd/` (young, unreferenced files written directly into the sshd's directory), the
//!   shape of a real library's segments, so a whole-store listing costs what it costs there.
//! - Per level: `SCALE_BATCH` (60) files of 3–8 MB imported the way the direct importer does
//!   (gate 48 unconfirmed, per-asset confirmation polled every 3 s) while a simulated library
//!   window reloads on every change (sections, counts ×4, usage, 4 pages, debounced 250 ms, as
//!   `CorePhotoLibraryService` does); then idle CPU over `SCALE_IDLE_S` (20) s; then a relaunch
//!   (shutdown, open) and what the storage sees in the `SCALE_LAUNCH_S` (45) s after it.
//! - `SCALE_LEVELS` (default `0,5000,15000,50000`).

#![allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::manual_is_multiple_of,
    clippy::format_collect,
    clippy::too_many_lines,
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    reason = "a measurement script"
)]

mod common;

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};
use tcore_app::{
    AssetDraft, CaptureTime, MemorySecretStore, NodeId, PhotoFilter, PhotoScale, Platform, Profile,
    ProfileConfig, SecretStore, StorageLocation, TimeSource,
};
use tcore_store::sftp::{KeyInstallAuth, SftpKey, install_public_key};
use tcore_store::testing::LocalSshd;
use tcore_store::{
    BlobPath, BlobReader, BlobStat, BlobStore, BlobWriter, ByteRange, Bytes, Capabilities, Lane,
    ListCursor, ListPage, PutManyOptions, RenameMode, Sha256Digest, SpaceInfo, StoreResult,
    WriteMode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// ---------------------------------------------------------------------------------------------
// Timing store (calls and written bytes by operation, lane and top-level area)

#[derive(Debug, Default)]
struct Stats {
    ops: Mutex<BTreeMap<String, (u64, Duration, u64)>>,
}

impl Stats {
    fn add(&self, key: String, d: Duration, bytes: u64) {
        let mut m = self.ops.lock().unwrap();
        let e = m.entry(key).or_insert((0, Duration::ZERO, 0));
        e.0 += 1;
        e.1 += d;
        e.2 += bytes;
    }

    fn take(&self) -> BTreeMap<String, (u64, Duration, u64)> {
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
    format!("{op} {lane} {area}")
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
        $self.stats.add($key, t.elapsed(), 0);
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
        let w = self.inner.open_writer(lane, path, mode).await?;
        Ok(Box::new(TimedWriter {
            inner: w,
            stats: Arc::clone(&self.stats),
            lane,
            started: Instant::now(),
            bytes: 0,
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
        let bytes = items.iter().map(|i| i.1.len() as u64).sum();
        let t = Instant::now();
        let r = self.inner.put_many(lane, items, options).await;
        self.stats.add(key, t.elapsed(), bytes);
        r
    }
}

#[derive(Debug)]
struct TimedWriter {
    inner: Box<dyn BlobWriter>,
    stats: Arc<Stats>,
    lane: Lane,
    started: Instant,
    bytes: u64,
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
        self.bytes += data.len() as u64;
        self.inner.write(data).await
    }
    async fn flush(&mut self) -> StoreResult<()> {
        self.inner.flush().await
    }
    async fn truncate(&mut self, len: u64) -> StoreResult<()> {
        self.inner.truncate(len).await
    }
    async fn finish(self: Box<Self>, sync: bool) -> StoreResult<u64> {
        let Self { inner, stats, lane, started, bytes } = *self;
        let path = inner.path().clone();
        let r = inner.finish(sync).await;
        stats.add(tag("write", lane, &path), started.elapsed(), bytes);
        r
    }
}

// ---------------------------------------------------------------------------------------------
// Relay with an adjustable delay and uplink cap

#[derive(Debug)]
struct Shape {
    one_way_ms: AtomicU64,
    /// Bytes per second; 0 = no cap.
    rate: AtomicU64,
    next: Mutex<tokio::time::Instant>,
}

impl Shape {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            one_way_ms: AtomicU64::new(0),
            rate: AtomicU64::new(0),
            next: Mutex::new(tokio::time::Instant::now()),
        })
    }
    fn set(&self, rtt_ms: u64, rate: u64) {
        self.one_way_ms.store(rtt_ms / 2, Ordering::SeqCst);
        self.rate.store(rate, Ordering::SeqCst);
    }
    fn due(&self, n: usize, capped: bool) -> tokio::time::Instant {
        let now = tokio::time::Instant::now();
        let mut due = now + Duration::from_millis(self.one_way_ms.load(Ordering::Relaxed));
        let rate = self.rate.load(Ordering::Relaxed);
        if capped && rate > 0 {
            let mut next = self.next.lock().unwrap();
            let start = (*next).max(now);
            *next = start + Duration::from_secs_f64(n as f64 / rate as f64);
            due = due.max(*next);
        }
        due
    }
}

async fn relay(target: SocketAddr, shape: Arc<Shape>, up: Arc<AtomicU64>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let Ok(server) = TcpStream::connect(target).await else { continue };
            let _ = client.set_nodelay(true);
            let _ = server.set_nodelay(true);
            let (cr, cw) = client.into_split();
            let (sr, sw) = server.into_split();
            tokio::spawn(pipe(cr, sw, Arc::clone(&shape), true, Some(Arc::clone(&up))));
            tokio::spawn(pipe(sr, cw, Arc::clone(&shape), false, None));
        }
    });
    port
}

async fn pipe(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    shape: Arc<Shape>,
    capped: bool,
    counter: Option<Arc<AtomicU64>>,
) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match from.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let due = shape.due(n, capped);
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
// Helpers

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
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

/// CPU seconds this process used so far (user + system).
fn cpu_seconds() -> f64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "time=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    // [[dd-]hh:]mm:ss.cc
    let mut secs = 0.0;
    for part in text.split(':') {
        secs = secs * 60.0 + part.trim().parse::<f64>().unwrap_or(0.0);
    }
    secs
}

fn draft(i: usize) -> AssetDraft {
    // Spread over ten years (about 3,650 days), like a real library.
    let base: i64 = 1_450_000_000_000;
    let t = base + (i as i64 * 7_919 % 3_650) * 86_400_000 + (i as i64 % 86_400) * 1000;
    AssetDraft {
        source_key: Some(format!("scale:{i}")),
        capture: Some(CaptureTime {
            utc_ms: t,
            tz_offset_min: Some(60),
            source: TimeSource::Library,
        }),
        kind: if i % 3 == 0 { 1 | 4 } else { 1 },
        width: 4032,
        height: 3024,
        uti: Some("public.heic".into()),
        ..AssetDraft::default()
    }
}

/// Grows the library from `from` to `to` assets (small files, thumbnails), `width` at once.
async fn seed(p: &Profile, from: usize, to: usize, work: &Path) -> f64 {
    std::fs::create_dir_all(work).unwrap();
    let width: usize = env_or("SCALE_SEED_WIDTH", 32);
    let t = Instant::now();
    let mut next = from;
    let mut running = FuturesUnordered::new();
    let mut done = 0usize;
    let mut lap = Instant::now();
    loop {
        while running.len() < width && next < to {
            let i = next;
            next += 1;
            let path = work.join(format!("seed-{i}.heic"));
            running.push(async move {
                let mut data = vec![0u8; 1500 + i % 1000];
                fill(i as u64 + 1, &mut data);
                tokio::fs::write(&path, &data).await.unwrap();
                let (asset, _) = loop {
                    match p.import_photo_resource(&path, draft(i)).await {
                        Ok(ids) => break ids,
                        Err(e) => {
                            eprintln!("seed: import {i}: {e}");
                            tokio::time::sleep(Duration::from_millis(500)).await;
                        }
                    }
                };
                let _ = tokio::fs::remove_file(&path).await;
                let mut thumb = vec![0u8; 1200];
                fill(i as u64 ^ 0xabcd, &mut thumb);
                for _ in 0..3 {
                    if p.put_photo_thumbnail(asset, &thumb).await.is_ok() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            });
        }
        if running.next().await.is_none() {
            break;
        }
        done += 1;
        if done % 2500 == 0 {
            println!(
                "  seeded {} (last 2500: {:.1} /s)",
                from + done,
                2500.0 / lap.elapsed().as_secs_f64()
            );
            lap = Instant::now();
        }
    }
    let s = p.wait_idle(Duration::from_secs(3600)).await;
    assert_eq!(s.pending_changes, 0, "seeded library idle: {s:?}");
    (to - from) as f64 / t.elapsed().as_secs_f64()
}

/// Content objects as a real library has them (`blobs/ab/cd/<id>`), written straight into the
/// sshd's directory: young and unreferenced (garbage collection keeps them for a day).
fn add_fake_blobs(root: &Path, from: usize, to: usize) {
    for i in from..to {
        let mut id = [0u8; 16];
        fill(i as u64 * 31 + 7, &mut id);
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        let dir = root.join("blobs").join(&hex[0..2]).join(&hex[2..4]);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(&hex), b"x").unwrap();
    }
}

// ---------------------------------------------------------------------------------------------
// The library window's reaction to change notifications (CorePhotoLibraryService)

#[derive(Default)]
struct UiStats {
    reloads: AtomicU64,
    micros: AtomicU64,
}

fn ui_reload(p: &Profile) {
    let filter = PhotoFilter::default();
    let _ = p.photo_sections(PhotoScale::Day, filter);
    let _ = p.photo_counts(false, false);
    let _ = p.photo_counts(false, false);
    let _ = p.photo_counts(false, true);
    let _ = p.photo_counts(true, false);
    let _ = p.usage();
    let mut after = None;
    for _ in 0..4 {
        let rows = p.photo_page(filter, None, after, 120).unwrap_or_default();
        after = rows.last().map(|r| (r.t, r.id));
        if after.is_none() {
            break;
        }
    }
}

fn spawn_ui(p: Profile, stop: Arc<AtomicBool>, stats: Arc<UiStats>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut w = p.watch_photos();
        let _ = w.next().await;
        while !stop.load(Ordering::SeqCst) {
            let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(500), w.next()).await
            else {
                continue;
            };
            tokio::time::sleep(Duration::from_millis(250)).await;
            let q = p.clone();
            let t = Instant::now();
            tokio::task::spawn_blocking(move || ui_reload(&q)).await.unwrap();
            stats.reloads.fetch_add(1, Ordering::Relaxed);
            stats.micros.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
        }
    })
}

// ---------------------------------------------------------------------------------------------
// The direct importer's loop (gate 48, per-asset confirmation, 3 s polling)

struct Item {
    path: PathBuf,
    size: u64,
    index: usize,
}

fn workload(dir: &Path, n: usize, salt: u64) -> Vec<Item> {
    std::fs::create_dir_all(dir).unwrap();
    let mut rng = 0x9e37_79b9_7f4a_7c15_u64 ^ salt;
    (0..n)
        .map(|i| {
            rng =
                rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            let size = 3_000_000 + (rng >> 33) % 5_000_001;
            let path = dir.join(format!("img-{salt}-{i:04}.heic"));
            let mut data = vec![0u8; size as usize];
            fill(rng ^ i as u64, &mut data);
            std::fs::write(&path, &data).unwrap();
            Item { path, size, index: 10_000_000 + salt as usize * 10_000 + i }
        })
        .collect()
}

struct Waiting {
    asset: NodeId,
    resource: NodeId,
    size: u64,
    at: Instant,
}

async fn import_one(p: &Profile, it: &Item, work: &Path) -> Waiting {
    let copy = work.join(it.path.file_name().unwrap());
    tokio::fs::copy(&it.path, &copy).await.unwrap();
    let (asset, resource) = loop {
        match p.import_photo_resource(&copy, draft(it.index)).await {
            Ok(ids) => break ids,
            Err(e) => {
                eprintln!("bench: import: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    };
    let _ = tokio::fs::remove_file(&copy).await;
    let mut thumb = vec![0u8; 40_000];
    fill(it.index as u64, &mut thumb);
    for _ in 0..3 {
        if p.put_photo_thumbnail(asset, &thumb).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Waiting { asset, resource, size: it.size, at: Instant::now() }
}

fn confirm(
    p: &Profile,
    waiting: &mut Vec<Waiting>,
    latency: &mut Vec<f64>,
    check_ms: &mut Vec<f64>,
) -> usize {
    if waiting.is_empty() {
        return 0;
    }
    let t = Instant::now();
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
        let done = uploaded && !pending.contains(&w.asset);
        if done {
            latency.push(w.at.elapsed().as_secs_f64());
        }
        !done
    });
    check_ms.push(t.elapsed().as_secs_f64() * 1e3);
    before - waiting.len()
}

struct Batch {
    secs: f64,
    bytes: u64,
    files: usize,
    import_ms: f64,
    confirm_s: f64,
    check_ms: f64,
}

async fn import_batch(p: &Profile, items: &[Item], work: &Path) -> Batch {
    std::fs::create_dir_all(work).unwrap();
    let gate = 48;
    let concurrency = 6;
    let started = Instant::now();
    let mut queue: VecDeque<&Item> = items.iter().collect();
    let mut waiting: Vec<Waiting> = Vec::new();
    let (mut latency, mut check, mut import_ms) = (Vec::new(), Vec::new(), Vec::new());
    loop {
        let confirmed = confirm(p, &mut waiting, &mut latency, &mut check);
        if queue.is_empty() && waiting.is_empty() {
            break;
        }
        let mut planned: VecDeque<&Item> = (0..24).filter_map(|_| queue.pop_front()).collect();
        let mut running = FuturesUnordered::new();
        let (mut blocked, mut progress) = (false, false);
        loop {
            while running.len() < concurrency && !planned.is_empty() {
                let bytes: u64 = waiting.iter().map(|w| w.size).sum();
                if !waiting.is_empty() && (waiting.len() >= gate || bytes >= 1 << 30) {
                    blocked = true;
                    break;
                }
                let it = planned.pop_front().unwrap();
                running.push(async move {
                    let t = Instant::now();
                    let w = import_one(p, it, work).await;
                    (w, t.elapsed().as_secs_f64() * 1e3)
                });
            }
            let Some((w, ms)) = running.next().await else { break };
            import_ms.push(ms);
            waiting.push(w);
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
    let mean = |v: &[f64]| if v.is_empty() { 0.0 } else { v.iter().sum::<f64>() / v.len() as f64 };
    Batch {
        secs: started.elapsed().as_secs_f64(),
        bytes: items.iter().map(|i| i.size).sum(),
        files: items.len(),
        import_ms: mean(&import_ms),
        confirm_s: mean(&latency),
        check_ms: mean(&check),
    }
}

fn print_ops(title: &str, ops: &BTreeMap<String, (u64, Duration, u64)>) {
    println!("  {title}:");
    let mut v: Vec<_> = ops.iter().collect();
    v.sort_by_key(|o| std::cmp::Reverse(o.1.1));
    for (k, (n, total, bytes)) in v.into_iter().take(12) {
        println!(
            "    {k:<24} {n:>7} calls {:>8.1} s {:>9.1} MB",
            total.as_secs_f64(),
            *bytes as f64 / 1e6
        );
    }
}

// ---------------------------------------------------------------------------------------------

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

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "benchmark: run manually (see the module documentation)"]
async fn library_scaling() {
    let levels: Vec<usize> = std::env::var("SCALE_LEVELS")
        .unwrap_or_else(|_| "0,5000,15000,50000".into())
        .split(',')
        .map(|s| s.trim().parse().unwrap())
        .collect();
    let batch: usize = env_or("SCALE_BATCH", 60);
    let rtt: u64 = env_or("SCALE_RTT_MS", 26);
    let rate: f64 = env_or("SCALE_RATE_MBPS", 16.0);
    let per_asset: f64 = env_or("SCALE_BLOBS_PER_ASSET", 2.5);
    let idle_s: u64 = env_or("SCALE_IDLE_S", 20);
    let launch_s: u64 = env_or("SCALE_LAUNCH_S", 45);
    let stats = Arc::new(Stats::default());
    {
        let stats = Arc::clone(&stats);
        tcore_app::testing::set_store_wrapper(Some(Arc::new(
            move |inner: Arc<dyn BlobStore>| -> Arc<dyn BlobStore> {
                Arc::new(Timed { inner, stats: Arc::clone(&stats) })
            },
        )));
    }
    let base = common::scratch("scale");
    let server = common::TestServer::start().await;
    let server_shape = Shape::new();
    let sport = relay(
        SocketAddr::from(([127, 0, 0, 1], server.port)),
        Arc::clone(&server_shape),
        Arc::new(AtomicU64::new(0)),
    )
    .await;
    let url = format!("http://127.0.0.1:{sport}");
    let sshd = LocalSshd::start().expect("local sshd");
    let box_shape = Shape::new();
    let up = Arc::new(AtomicU64::new(0));
    let bport = relay(sshd.addr(), Arc::clone(&box_shape), Arc::clone(&up)).await;

    let dir = base.join("profile");
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
    let mut cfg = ProfileConfig::new(&url, Platform::Macos, "1.0.0");
    cfg.insecure_ksf_for_tests = true;
    let mut p = Profile::open(&dir, cfg.clone(), Arc::clone(&secrets)).await.unwrap();
    common::sign_up(
        &server,
        &common::Device { profile: p.clone(), dir: dir.clone(), secrets: Arc::clone(&secrets) },
        &common::email(),
        "pw",
    )
    .await;
    connect_local(&p, &secrets, &sshd, bport, "lib").await;
    let box_root = std::fs::canonicalize(sshd.root()).unwrap().join("lib");
    let idle = p.wait_idle(Duration::from_secs(120)).await;
    assert_eq!(idle.sync, tcore_app::SyncState::Idle, "{idle:?}");

    let mut have = 0usize;
    let mut rows = Vec::new();
    for (li, &level) in levels.iter().enumerate() {
        // Grow the library (no delay, no cap).
        server_shape.set(0, 0);
        box_shape.set(0, 0);
        let mut seed_rate = 0.0;
        if level > have {
            println!("\n== seeding {have} → {level}");
            seed_rate = seed(&p, have, level, &base.join("seed")).await;
            add_fake_blobs(
                &box_root,
                (have as f64 * per_asset) as usize,
                (level as f64 * per_asset) as usize,
            );
            have = level;
        }
        let _ = stats.take();

        // An importer's check "already in the library?" for every photo (pages of 500, by the
        // asset ids derived from the source keys), as a second import of the same library does.
        if have > 0 {
            let ids: Vec<NodeId> = (0..have)
                .map(|i| tcore_meta::photo::asset_for_source(&format!("scale:{i}")))
                .collect();
            let t = Instant::now();
            let mut found = 0usize;
            for page in ids.chunks(500) {
                found += p
                    .photo_asset_states(page)
                    .unwrap()
                    .iter()
                    .filter(|s| s.resources.iter().all(|r| r.uploaded))
                    .count();
            }
            let secs = t.elapsed().as_secs_f64();
            println!(
                "  library check: {found} of {have} assets found uploaded in {secs:.2} s ({:.0} assets/s)",
                have as f64 / secs
            );
        }

        // Import a batch of real-sized photos through the relay.
        server_shape.set(30, 0);
        box_shape.set(rtt, (rate * 1e6) as u64);
        let items = workload(&base.join(format!("src-{li}")), batch, li as u64 + 1);
        let stop = Arc::new(AtomicBool::new(false));
        let ui = Arc::new(UiStats::default());
        let ui_task = spawn_ui(p.clone(), Arc::clone(&stop), Arc::clone(&ui));
        let cpu0 = cpu_seconds();
        let up0 = up.load(Ordering::Relaxed);
        let b = import_batch(&p, &items, &base.join("work")).await;
        let cpu_import = cpu_seconds() - cpu0;
        let sent = up.load(Ordering::Relaxed) - up0;
        let s = p.wait_idle(Duration::from_secs(600)).await;
        let import_ops = stats.take();
        for it in &items {
            let _ = std::fs::remove_file(&it.path);
        }
        let reloads = ui.reloads.load(Ordering::Relaxed);
        let reload_ms = ui.micros.load(Ordering::Relaxed) as f64 / 1e3 / reloads.max(1) as f64;

        // Idle.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let _ = stats.take();
        let r0 = ui.reloads.load(Ordering::Relaxed);
        let cpu1 = cpu_seconds();
        tokio::time::sleep(Duration::from_secs(idle_s)).await;
        let idle_cpu = (cpu_seconds() - cpu1) / idle_s as f64 * 100.0;
        let idle_reloads = ui.reloads.load(Ordering::Relaxed) - r0;
        let idle_ops = stats.take();
        stop.store(true, Ordering::SeqCst);
        let _ = ui_task.await;

        // Relaunch: what the storage sees right after the profile opens again.
        p.shutdown().await;
        drop(p);
        let cpu2 = cpu_seconds();
        p = Profile::open(&dir, cfg.clone(), Arc::clone(&secrets)).await.unwrap();
        tokio::time::sleep(Duration::from_secs(launch_s)).await;
        let launch_cpu = (cpu_seconds() - cpu2) / launch_s as f64 * 100.0;
        let launch_ops = stats.take();
        let lists: u64 =
            launch_ops.iter().filter(|(k, _)| k.starts_with("list ")).map(|(_, v)| v.0).sum();
        let dirs = std::fs::read_dir(box_root.join("blobs")).map_or(0, |d| {
            d.filter_map(Result::ok)
                .map(|e| std::fs::read_dir(e.path()).map_or(0, Iterator::count))
                .sum::<usize>()
        });

        println!(
            "\n=== {level} assets: import {:.2} MB/s ({:.1} files/min, sent {:.1} MB for {:.1} MB), import call {:.0} ms, confirm {:.1} s, check {:.1} ms; \
             UI reloads {reloads} × {reload_ms:.1} ms; import CPU {:.0} %; idle CPU {idle_cpu:.1} %, idle reloads {idle_reloads}; \
             relaunch: {lists} listings in {launch_s} s ({dirs} content dirs on the box), CPU {launch_cpu:.1} %; seeding {seed_rate:.0}/s; idle {s:?}",
            b.bytes as f64 / 1e6 / b.secs,
            b.files as f64 * 60.0 / b.secs,
            sent as f64 / 1e6,
            b.bytes as f64 / 1e6,
            b.import_ms,
            b.confirm_s,
            b.check_ms,
            cpu_import / b.secs * 100.0,
        );
        print_ops("storage during the import", &import_ops);
        print_ops("storage while idle", &idle_ops);
        print_ops("storage after relaunch", &launch_ops);
        rows.push((level, b.bytes as f64 / 1e6 / b.secs, reload_ms, idle_cpu, lists, launch_cpu));
    }
    println!("\nlevel  MB/s  reload_ms  idle_cpu%  relaunch_lists  relaunch_cpu%");
    for (l, mbps, rl, ic, ls, lc) in rows {
        println!("{l:>6} {mbps:>5.2} {rl:>9.1} {ic:>9.1} {ls:>14} {lc:>13.1}");
    }
    p.shutdown().await;
    tcore_app::testing::set_store_wrapper(None);
    let _ = std::fs::remove_dir_all(&base);
}
