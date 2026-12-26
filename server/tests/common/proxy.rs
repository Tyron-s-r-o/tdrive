// SPDX-License-Identifier: AGPL-3.0-or-later
#![allow(clippy::cast_precision_loss)] // throttling arithmetic on small numbers

//! A localhost TCP proxy in front of the test `sshd`: storage can be made slow (throttled),
//! taken down (connections refused and cut) and brought back, and the number of concurrent
//! connections is recorded (the per-account SFTP budget).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

struct State {
    target: SocketAddr,
    down: AtomicBool,
    bytes_per_sec: AtomicU64,
    active: AtomicUsize,
    peak: AtomicUsize,
    accepted: AtomicUsize,
    kill: watch::Sender<u64>,
}

/// The proxy; dropping it stops accepting.
pub struct Proxy {
    pub port: u16,
    state: Arc<State>,
    task: tokio::task::JoinHandle<()>,
}

impl Proxy {
    pub async fn start(target: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(State {
            target,
            down: AtomicBool::new(false),
            bytes_per_sec: AtomicU64::new(0),
            active: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            accepted: AtomicUsize::new(0),
            kill: watch::Sender::new(0),
        });
        let st = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else { continue };
                if st.down.load(Ordering::SeqCst) {
                    drop(client);
                    continue;
                }
                st.accepted.fetch_add(1, Ordering::SeqCst);
                let st = st.clone();
                tokio::spawn(async move {
                    let Ok(server) = TcpStream::connect(st.target).await else { return };
                    let n = st.active.fetch_add(1, Ordering::SeqCst) + 1;
                    st.peak.fetch_max(n, Ordering::SeqCst);
                    let mut kill = st.kill.subscribe();
                    let (cr, cw) = client.into_split();
                    let (sr, sw) = server.into_split();
                    tokio::select! {
                        () = pipe(cr, sw, st.clone()) => {}
                        () = pipe(sr, cw, st.clone()) => {}
                        _ = kill.changed() => {}
                    }
                    st.active.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Self { port, state, task }
    }

    /// Storage down: refuse new connections and cut the existing ones (or back up).
    pub fn set_down(&self, down: bool) {
        self.state.down.store(down, Ordering::SeqCst);
        if down {
            self.state.kill.send_modify(|e| *e += 1);
        }
    }

    /// Limits throughput per direction and connection (0 = unlimited).
    pub fn throttle(&self, bytes_per_sec: u64) {
        self.state.bytes_per_sec.store(bytes_per_sec, Ordering::SeqCst);
    }

    /// Most connections open at the same time.
    pub fn peak(&self) -> usize {
        self.state.peak.load(Ordering::SeqCst)
    }

    /// Connections accepted so far.
    pub fn accepted(&self) -> usize {
        self.state.accepted.load(Ordering::SeqCst)
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
        self.state.kill.send_modify(|e| *e += 1);
    }
}

async fn pipe(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    st: Arc<State>,
) {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let bps = st.bytes_per_sec.load(Ordering::SeqCst);
        if bps > 0 {
            tokio::time::sleep(Duration::from_secs_f64(n as f64 / bps as f64)).await;
        }
        if to.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}
