// SPDX-License-Identifier: Apache-2.0
//! Connection pool and lanes of the SFTP provider against a throwaway local
//! `sshd`, with a TCP fault proxy in between. Skipped (with a message) when
//! `sshd` cannot start.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    reason = "test arithmetic on small, known values"
)]

use std::time::{Duration, Instant};

use tcore_store::sftp::{SftpConfig, SftpStore};
use tcore_store::testing::{FaultProxy, LocalSshd, pattern, skip};
use tcore_store::{BlobPath, BlobStore, ByteRange, Bytes, ErrorClass, Lane, StoreError, WriteMode};

fn p(s: &str) -> BlobPath {
    BlobPath::new(s).unwrap()
}

struct Rig {
    sshd: LocalSshd,
    proxy: FaultProxy,
}

impl Rig {
    async fn start(test: &str, extra_sshd: &[&str]) -> Option<Self> {
        let sshd = match LocalSshd::start_with(extra_sshd) {
            Ok(s) => s,
            Err(reason) => {
                skip(test, &reason);
                return None;
            }
        };
        let proxy = FaultProxy::start(sshd.addr()).await.unwrap();
        Some(Self { sshd, proxy })
    }

    fn config(&self, sub: &str) -> SftpConfig {
        self.sshd.config_on_port(self.proxy.port(), sub)
    }

    fn store(&self, cfg: SftpConfig) -> SftpStore {
        SftpStore::new(cfg, self.sshd.key()).unwrap()
    }
}

async fn put(store: &SftpStore, path: &BlobPath, seed: u64, len: usize) {
    let mut w = store.open_writer(Lane::Bulk, path, WriteMode::Truncate).await.unwrap();
    for off in (0..len).step_by(1 << 20) {
        let n = (1 << 20).min(len - off);
        w.write(Bytes::from(pattern(seed, off as u64, n))).await.unwrap();
    }
    w.finish(true).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn budget_is_never_exceeded_and_channels_are_reused() {
    let Some(rig) = Rig::start("budget_is_never_exceeded_and_channels_are_reused", &[]).await
    else {
        return;
    };
    let store = rig.store(rig.config("budget"));
    store.connect().await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..6u64 {
        let s = store.clone();
        tasks.push(tokio::spawn(async move {
            put(&s, &p(&format!("bulk{i}")), i, 3 << 20).await;
        }));
    }
    for _ in 0..24 {
        let s = store.clone();
        tasks.push(tokio::spawn(async move {
            let _ = s.stat(Lane::Interactive, &BlobPath::root()).await.unwrap();
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    for i in 0..6u64 {
        let data = store
            .read_range(Lane::Interactive, &p(&format!("bulk{i}")), ByteRange::new(0, 3 << 20))
            .await
            .unwrap();
        assert!(data == pattern(i, 0, 3 << 20), "content differs");
    }
    let stats = store.pool_stats();
    assert!(stats.peak_connections <= 3, "{stats:?}");
    assert!(rig.proxy.peak_active() <= 3, "proxy saw {}", rig.proxy.peak_active());
    // Sequential interactive calls reuse one connection and its channels.
    let accepted = rig.proxy.accepted();
    for _ in 0..100 {
        store.stat(Lane::Interactive, &BlobPath::root()).await.unwrap();
    }
    assert_eq!(rig.proxy.accepted(), accepted, "no new connections for sequential calls");
    store.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interactive_lane_stays_prompt_while_bulk_is_saturated() {
    let Some(rig) = Rig::start("interactive_lane_stays_prompt_while_bulk_is_saturated", &[]).await
    else {
        return;
    };
    let store = rig.store(rig.config("lanes"));
    store.connect().await.unwrap();
    // Every bulk stream is held by an open writer.
    let streams = store.capabilities().bulk_streams;
    let mut writers = Vec::new();
    for i in 0..streams {
        writers.push(
            store.open_writer(Lane::Bulk, &p(&format!("w{i}")), WriteMode::Truncate).await.unwrap(),
        );
    }
    let t0 = Instant::now();
    store.stat(Lane::Interactive, &p("w0")).await.unwrap();
    assert!(t0.elapsed() < Duration::from_secs(2), "interactive waited {:?}", t0.elapsed());
    // One more bulk call queues (back-pressure) …
    let queued =
        tokio::time::timeout(Duration::from_millis(300), store.stat(Lane::Bulk, &p("w0"))).await;
    assert!(queued.is_err(), "bulk call should wait for a free stream");
    // … and runs as soon as a stream is released.
    drop(writers.pop());
    let after =
        tokio::time::timeout(Duration::from_secs(5), store.stat(Lane::Bulk, &p("w0"))).await;
    assert!(after.unwrap().is_ok());
    drop(writers);
    let stats = store.pool_stats();
    assert_eq!((stats.interactive_connections, stats.bulk_connections), (1, 2), "{stats:?}");
    store.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interactive_reads_keep_a_stream_while_writes_fill_the_lane() {
    let Some(rig) =
        Rig::start("interactive_reads_keep_a_stream_while_writes_fill_the_lane", &[]).await
    else {
        return;
    };
    let store = rig.store(rig.config("reserve"));
    store.connect().await.unwrap();
    put(&store, &p("seen"), 9, 1000).await;
    // Writes take every interactive stream they may (an import storing thumbnails) …
    let streams = store.capabilities().interactive_streams;
    let reserve = tcore_store::sftp::PoolConfig::default().interactive_read_reserve;
    assert!(streams > reserve && reserve >= 1);
    let mut writers = Vec::new();
    for i in 0..streams - reserve {
        writers.push(
            store
                .open_writer(Lane::Interactive, &p(&format!("t{i}")), WriteMode::Truncate)
                .await
                .unwrap(),
        );
    }
    // … one more write waits for them, not for the reads' stream …
    let more = tokio::time::timeout(
        Duration::from_millis(300),
        store.open_writer(Lane::Interactive, &p("t-more"), WriteMode::Truncate),
    )
    .await;
    assert!(more.is_err(), "a write beyond the lane's write streams should wait");
    // … while a read (a thumbnail being shown) is served at once, again and again.
    for _ in 0..5 {
        let t0 = Instant::now();
        let bytes =
            store.read_range(Lane::Interactive, &p("seen"), ByteRange::new(0, 1000)).await.unwrap();
        assert_eq!(bytes.len(), 1000);
        assert!(t0.elapsed() < Duration::from_secs(2), "the read waited {:?}", t0.elapsed());
    }
    // A finished write lets the next one in.
    let mut w = writers.pop().unwrap();
    w.write(Bytes::from_static(b"thumb")).await.unwrap();
    w.finish(true).await.unwrap();
    let next = tokio::time::timeout(
        Duration::from_secs(5),
        store.open_writer(Lane::Interactive, &p("t-next"), WriteMode::Truncate),
    )
    .await;
    drop(next.expect("the write gate let the next write in").unwrap());
    drop(writers);
    store.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bulk_streams_spread_over_connections_then_share_them() {
    let Some(rig) = Rig::start("bulk_streams_spread_over_connections_then_share_them", &[]).await
    else {
        return;
    };
    let cfg = rig.config("spread");
    let (conns, per) = (cfg.pool.bulk_connections, cfg.pool.bulk_streams_per_connection);
    assert!(conns >= 2 && per >= 2, "default pool has several channels per bulk connection");
    let store = rig.store(cfg);
    store.connect().await.unwrap();
    // As many writers as connections: one connection each (bandwidth), not channels of one.
    let mut writers = Vec::new();
    for i in 0..conns {
        writers.push(
            store.open_writer(Lane::Bulk, &p(&format!("s{i}")), WriteMode::Truncate).await.unwrap(),
        );
    }
    let stats = store.pool_stats();
    assert_eq!((stats.bulk_connections, stats.bulk_streams_in_use), (conns, conns), "{stats:?}");
    // The rest share those connections as extra channels: no connection beyond the budget.
    for i in conns..conns * per {
        writers.push(
            store.open_writer(Lane::Bulk, &p(&format!("s{i}")), WriteMode::Truncate).await.unwrap(),
        );
    }
    let stats = store.pool_stats();
    assert_eq!(
        (stats.bulk_connections, stats.bulk_streams_in_use),
        (conns, conns * per),
        "{stats:?}"
    );
    let budget = conns + rig.config("spread").pool.interactive_connections;
    assert!(rig.proxy.peak_active() <= budget, "proxy saw {}", rig.proxy.peak_active());
    // All of them write at once.
    let mut tasks = Vec::new();
    for (i, mut w) in writers.into_iter().enumerate() {
        tasks.push(tokio::spawn(async move {
            w.write(Bytes::from(pattern(i as u64, 0, 1 << 20))).await.unwrap();
            w.finish(true).await.unwrap();
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    for i in 0..conns * per {
        let data = store
            .read_range(Lane::Bulk, &p(&format!("s{i}")), ByteRange::new(0, 1 << 20))
            .await
            .unwrap();
        assert!(data == pattern(i as u64, 0, 1 << 20), "content differs");
    }
    store.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_exec_channels_are_waited_out() {
    // The server allows two sessions per connection while the client believes in ten: many
    // concurrent `sha256sum` channels are refused and must be retried, not failed.
    let Some(rig) = Rig::start("refused_exec_channels_are_waited_out", &["MaxSessions 2"]).await
    else {
        return;
    };
    let store = rig.store(rig.config("exec"));
    store.connect().await.unwrap();
    put(&store, &p("h"), 4, 1 << 20).await;
    let want = tcore_store::Sha256Digest::of(&pattern(4, 0, 1 << 20));
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let s = store.clone();
        tasks.push(tokio::spawn(async move { s.remote_sha256(Lane::Bulk, &p("h")).await }));
    }
    for t in tasks {
        match t.await.unwrap() {
            Ok(d) => assert_eq!(d, want),
            Err(StoreError::Unsupported(_)) => {
                skip("refused_exec_channels_are_waited_out", "no sha256sum on this sshd");
                store.shutdown().await;
                return;
            }
            Err(e) => panic!("remote hash failed: {e:?}"),
        }
    }
    assert!(store.pool_stats().refusals >= 1, "{:?}", store.pool_stats());
    store.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_connections_shrink_the_lane_without_failing() {
    let Some(rig) = Rig::start("refused_connections_shrink_the_lane_without_failing", &[]).await
    else {
        return;
    };
    // The "server" accepts only two connections: interactive + one bulk.
    rig.proxy.limit_connections(2);
    let store = rig.store(rig.config("shrink"));
    store.connect().await.unwrap();
    let (x_path, y_path) = (p("x"), p("y"));
    tokio::join!(put(&store, &x_path, 1, 4 << 20), put(&store, &y_path, 2, 4 << 20));
    let x = store.read_range(Lane::Interactive, &p("x"), ByteRange::new(0, 4 << 20)).await.unwrap();
    assert!(x == pattern(1, 0, 4 << 20), "content differs");
    let stats = store.pool_stats();
    assert!(stats.refusals >= 1 && rig.proxy.refused() >= 1, "{stats:?}");
    assert!(rig.proxy.peak_active() <= 2);
    assert_eq!(stats.bulk_connections, 1, "{stats:?}");
    store.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusal_of_every_connection_is_busy_and_recovers() {
    let Some(rig) = Rig::start("refusal_of_every_connection_is_busy_and_recovers", &[]).await
    else {
        return;
    };
    let mut cfg = rig.config("");
    cfg.pool.acquire_timeout = Duration::from_secs(1);
    let store = rig.store(cfg);
    rig.proxy.refuse_new(true);
    let t0 = Instant::now();
    let e = store.stat(Lane::Interactive, &BlobPath::root()).await.unwrap_err();
    assert_eq!(e.class(), ErrorClass::Busy, "{e:?}");
    assert!(t0.elapsed() < Duration::from_secs(5));
    assert!(store.pool_stats().refusals >= 1);
    rig.proxy.refuse_new(false);
    // The slot backs off; within the next acquire window it reconnects.
    store.stat(Lane::Interactive, &BlobPath::root()).await.unwrap();
    store.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_connection_is_reported_and_replaced() {
    let Some(rig) = Rig::start("a_cut_connection_is_reported_and_replaced", &[]).await else {
        return;
    };
    let store = rig.store(rig.config("cut"));
    store.connect().await.unwrap();
    let mut w = store.open_writer(Lane::Bulk, &p("f"), WriteMode::Truncate).await.unwrap();
    w.write(Bytes::from(pattern(3, 0, 1 << 20))).await.unwrap();
    w.flush().await.unwrap();
    rig.proxy.kill_all();
    let mut failed = None;
    for i in 0..64u64 {
        if let Err(e) = w.write(Bytes::from(pattern(3, (1 + i) << 20, 1 << 20))).await {
            failed = Some(e);
            break;
        }
    }
    let e = match failed {
        Some(e) => e,
        None => w.flush().await.unwrap_err(),
    };
    assert_eq!(e.class(), ErrorClass::Transient, "{e:?}");
    drop(w);
    // The next call reconnects; the acknowledged prefix survived.
    let mut w = store.open_writer(Lane::Bulk, &p("f"), WriteMode::Resume).await.unwrap();
    assert!(w.initial_size() >= 1 << 20);
    w.truncate(1 << 20).await.unwrap();
    w.write(Bytes::from(pattern(3, 1 << 20, 1 << 20))).await.unwrap();
    w.finish(true).await.unwrap();
    let all =
        store.read_range(Lane::Interactive, &p("f"), ByteRange::new(0, 2 << 20)).await.unwrap();
    assert!(all == pattern(3, 0, 2 << 20), "content differs");
    assert!(store.pool_stats().connects >= 3, "{:?}", store.pool_stats());
    store.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_network_loss_times_out_and_reconnects() {
    let Some(rig) = Rig::start("a_silent_network_loss_times_out_and_reconnects", &[]).await else {
        return;
    };
    let mut cfg = rig.config("");
    cfg.request_timeout = Duration::from_secs(2);
    cfg.keepalive_interval = Duration::from_secs(1);
    cfg.keepalive_max = 2;
    let store = rig.store(cfg);
    store.stat(Lane::Interactive, &BlobPath::root()).await.unwrap();
    rig.proxy.stall_all();
    let t0 = Instant::now();
    let e = store.stat(Lane::Interactive, &BlobPath::root()).await.unwrap_err();
    assert_eq!(e.class(), ErrorClass::Transient, "{e:?}");
    assert!(t0.elapsed() < Duration::from_secs(10), "took {:?}", t0.elapsed());
    store.stat(Lane::Interactive, &BlobPath::root()).await.unwrap();
    store.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_session_limit_is_waited_out() {
    let Some(rig) = Rig::start("a_server_session_limit_is_waited_out", &["MaxSessions 2"]).await
    else {
        return;
    };
    let store = rig.store(rig.config("sessions"));
    store.connect().await.unwrap();
    put(&store, &p("r"), 9, 1 << 20).await;
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let s = store.clone();
        tasks.push(tokio::spawn(async move {
            s.read_range(Lane::Interactive, &p("r"), ByteRange::new(0, 1 << 20)).await
        }));
    }
    for t in tasks {
        assert!(t.await.unwrap().unwrap() == pattern(9, 0, 1 << 20), "content differs");
    }
    assert!(store.pool_stats().refusals >= 1, "{:?}", store.pool_stats());
    store.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_connections_close_and_shutdown_is_clean() {
    let Some(rig) = Rig::start("idle_connections_close_and_shutdown_is_clean", &[]).await else {
        return;
    };
    let mut cfg = rig.config("");
    cfg.pool.idle_timeout = Duration::from_millis(400);
    let store = rig.store(cfg);
    store.stat(Lane::Interactive, &BlobPath::root()).await.unwrap();
    store.stat(Lane::Bulk, &BlobPath::root()).await.unwrap();
    assert_eq!(rig.proxy.active(), 2);
    let deadline = Instant::now() + Duration::from_secs(5);
    while rig.proxy.active() > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(rig.proxy.active(), 0, "idle connections were not closed");
    store.stat(Lane::Interactive, &BlobPath::root()).await.unwrap();
    store.shutdown().await;
    let deadline = Instant::now() + Duration::from_secs(3);
    while rig.proxy.active() > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(rig.proxy.active(), 0);
    assert_eq!(store.stat(Lane::Interactive, &BlobPath::root()).await, Err(StoreError::Cancelled));
}
