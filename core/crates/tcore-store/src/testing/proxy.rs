// SPDX-License-Identifier: Apache-2.0
//! TCP fault-injection proxy between a store and its server.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const OFF: u64 = u64::MAX;

#[derive(Debug)]
struct State {
    target: SocketAddr,
    refuse: AtomicBool,
    max_active: AtomicUsize,
    active: AtomicUsize,
    peak_active: AtomicUsize,
    accepted: AtomicUsize,
    refused: AtomicUsize,
    /// Incremented to cut every connection that exists at that moment.
    kill: watch::Sender<u64>,
    /// Connections opened before this epoch stop forwarding (silent loss).
    stall: watch::Sender<u64>,
    up_bytes: AtomicU64,
    down_bytes: AtomicU64,
    kill_after_up: AtomicU64,
    kill_after_down: AtomicU64,
    next_id: AtomicU64,
}

impl State {
    fn kill_all(&self) {
        self.kill.send_modify(|e| *e += 1);
    }

    fn count(&self, up: bool, n: u64) {
        let (bytes, limit) = if up {
            (&self.up_bytes, &self.kill_after_up)
        } else {
            (&self.down_bytes, &self.kill_after_down)
        };
        let total = bytes.fetch_add(n, Ordering::SeqCst) + n;
        let l = limit.load(Ordering::SeqCst);
        if l != OFF
            && total >= l
            && limit.compare_exchange(l, OFF, Ordering::SeqCst, Ordering::SeqCst).is_ok()
        {
            self.kill_all();
        }
    }
}

/// A localhost TCP proxy in front of a server, with switches for refusing,
/// capping, cutting and stalling connections. Dropping it cuts everything.
#[derive(Debug)]
pub struct FaultProxy {
    port: u16,
    state: Arc<State>,
    accept: JoinHandle<()>,
}

impl FaultProxy {
    /// Starts a proxy on a random `127.0.0.1` port forwarding to `target`.
    ///
    /// # Errors
    ///
    /// If the listening socket cannot be bound.
    pub async fn start(target: SocketAddr) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let state = Arc::new(State {
            target,
            refuse: AtomicBool::new(false),
            max_active: AtomicUsize::new(usize::MAX),
            active: AtomicUsize::new(0),
            peak_active: AtomicUsize::new(0),
            accepted: AtomicUsize::new(0),
            refused: AtomicUsize::new(0),
            kill: watch::Sender::new(0),
            stall: watch::Sender::new(0),
            up_bytes: AtomicU64::new(0),
            down_bytes: AtomicU64::new(0),
            kill_after_up: AtomicU64::new(OFF),
            kill_after_down: AtomicU64::new(OFF),
            next_id: AtomicU64::new(1),
        });
        let st = Arc::clone(&state);
        let accept = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let refuse = st.refuse.load(Ordering::SeqCst)
                    || st.active.load(Ordering::SeqCst) >= st.max_active.load(Ordering::SeqCst);
                if refuse {
                    // Accept-then-close: what a server at its connection limit does.
                    st.refused.fetch_add(1, Ordering::SeqCst);
                    drop(client);
                    continue;
                }
                st.accepted.fetch_add(1, Ordering::SeqCst);
                let active = st.active.fetch_add(1, Ordering::SeqCst) + 1;
                st.peak_active.fetch_max(active, Ordering::SeqCst);
                tokio::spawn(forward(Arc::clone(&st), client));
            }
        });
        Ok(Self { port, state, accept })
    }

    /// The proxy's port on `127.0.0.1`.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Refuse (accept and immediately close) every new connection while `on`.
    pub fn refuse_new(&self, on: bool) {
        self.state.refuse.store(on, Ordering::SeqCst);
    }

    /// Refuse new connections while `n` are open.
    pub fn limit_connections(&self, n: usize) {
        self.state.max_active.store(n, Ordering::SeqCst);
    }

    /// Cuts every open connection now (both sockets closed).
    pub fn kill_all(&self) {
        self.state.kill_all();
    }

    /// Cuts every connection once `n` more bytes went client → server. One shot.
    pub fn kill_after_upstream_bytes(&self, n: u64) {
        let base = self.state.up_bytes.load(Ordering::SeqCst);
        self.state.kill_after_up.store(base.saturating_add(n), Ordering::SeqCst);
    }

    /// Cuts every connection once `n` more bytes went server → client. One shot.
    pub fn kill_after_downstream_bytes(&self, n: u64) {
        let base = self.state.down_bytes.load(Ordering::SeqCst);
        self.state.kill_after_down.store(base.saturating_add(n), Ordering::SeqCst);
    }

    /// Existing connections stop forwarding without closing (a silent network loss).
    pub fn stall_all(&self) {
        let id = self.state.next_id.load(Ordering::SeqCst);
        self.state.stall.send_replace(id);
    }

    /// Connections open right now.
    #[must_use]
    pub fn active(&self) -> usize {
        self.state.active.load(Ordering::SeqCst)
    }

    /// Most connections open at the same time.
    #[must_use]
    pub fn peak_active(&self) -> usize {
        self.state.peak_active.load(Ordering::SeqCst)
    }

    /// Connections accepted and forwarded so far.
    #[must_use]
    pub fn accepted(&self) -> usize {
        self.state.accepted.load(Ordering::SeqCst)
    }

    /// Connections refused so far.
    #[must_use]
    pub fn refused(&self) -> usize {
        self.state.refused.load(Ordering::SeqCst)
    }

    /// Bytes forwarded client → server.
    #[must_use]
    pub fn upstream_bytes(&self) -> u64 {
        self.state.up_bytes.load(Ordering::SeqCst)
    }

    /// Bytes forwarded server → client.
    #[must_use]
    pub fn downstream_bytes(&self) -> u64 {
        self.state.down_bytes.load(Ordering::SeqCst)
    }
}

impl Drop for FaultProxy {
    fn drop(&mut self) {
        self.accept.abort();
        self.state.kill_all();
    }
}

async fn forward(state: Arc<State>, client: TcpStream) {
    let id = state.next_id.fetch_add(1, Ordering::SeqCst);
    let mut kill = state.kill.subscribe();
    let epoch = *kill.borrow_and_update();
    if let Ok(server) = TcpStream::connect(state.target).await {
        let _ = client.set_nodelay(true);
        let _ = server.set_nodelay(true);
        let (cr, cw) = client.into_split();
        let (sr, sw) = server.into_split();
        let up = pump(Arc::clone(&state), id, cr, sw, true);
        let down = pump(Arc::clone(&state), id, sr, cw, false);
        tokio::select! {
            _ = kill.wait_for(|e| *e != epoch) => {}
            () = async { tokio::join!(up, down); } => {}
        }
    }
    state.active.fetch_sub(1, Ordering::SeqCst);
}

async fn pump(
    state: Arc<State>,
    id: u64,
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    up: bool,
) {
    let mut stall = state.stall.subscribe();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if *stall.borrow_and_update() > id {
            // Silent loss: hold the sockets open, forward nothing, until killed.
            std::future::pending::<()>().await;
        }
        let n = tokio::select! {
            r = from.read(&mut buf) => match r {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            },
            _ = stall.changed() => continue,
        };
        state.count(up, n as u64);
        if to.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}
