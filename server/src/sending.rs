// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a client that reads slowly, or not at all, can cost the main API and the web app host.
//!
//! - [`SendGuard`] wraps a client's socket: while writes are blocked because the client does not
//!   read, a time allowance runs down (`server.send_grace_secs`), and every byte the client does
//!   take adds to it at `server.send_min_rate`. When it is used up the connection is closed, and
//!   with it everything the response held. Fast and merely slow clients never notice.
//! - [`Budget`] bounds the bytes held for responses in progress: over the whole server
//!   (`server.response_memory_bytes`) and, at a quarter of that, per account. A large response
//!   reserves its share before it is built and gives it back when its body has been sent or
//!   dropped.
//! - [`Sources`] counts what one client address has open (`server.connections_per_ip`):
//!   connections for clients that connect directly, requests in progress for clients behind a
//!   trusted proxy. Loopback addresses are not counted: there the proxy is the peer.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};

use crate::ratelimit::{RateKey, rate_key, source_material};

/// How long a request waits for a slot or for memory before it is refused.
pub const WAIT: Duration = Duration::from_secs(10);

/// A semaphore per key (account), created when needed.
#[derive(Debug)]
pub struct Keyed {
    permits: usize,
    map: Mutex<HashMap<[u8; 16], Arc<Semaphore>>>,
}

impl Keyed {
    /// `permits` for every key.
    #[must_use]
    pub fn new(permits: usize) -> Self {
        Self { permits, map: Mutex::default() }
    }

    fn of(&self, key: [u8; 16]) -> Arc<Semaphore> {
        let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= 1024 {
            // Nobody holds or waits for a permit of an entry only the map refers to.
            map.retain(|_, s| Arc::strong_count(s) > 1);
        }
        map.entry(key).or_insert_with(|| Arc::new(Semaphore::new(self.permits))).clone()
    }

    /// `n` permits of `key` (at most all of them), waiting up to `wait`; `None` when they do not
    /// become free in time.
    pub async fn acquire(
        &self,
        key: [u8; 16],
        n: usize,
        wait: Duration,
    ) -> Option<OwnedSemaphorePermit> {
        let n = u32::try_from(n.min(self.permits)).ok()?;
        tokio::time::timeout(wait, self.of(key).acquire_many_owned(n)).await.ok()?.ok()
    }
}

const UNIT: usize = 1024;

fn units(bytes: usize) -> usize {
    bytes.div_ceil(UNIT)
}

/// Memory for responses in progress (see the module docs).
#[derive(Debug)]
pub struct Budget {
    total: usize,
    global: Arc<Semaphore>,
    accounts: Keyed,
}

impl Budget {
    /// A budget of `bytes`.
    #[must_use]
    pub fn new(bytes: usize) -> Self {
        let total = units(bytes).clamp(4, u32::MAX as usize >> 4);
        Self { total, global: Arc::new(Semaphore::new(total)), accounts: Keyed::new(total / 4) }
    }

    /// Reserves `bytes` for a response to `account` (never more than the account's whole share),
    /// waiting up to [`WAIT`]. `None`: the server is busy, answer `503`.
    pub async fn reserve(&self, account: [u8; 16], bytes: usize) -> Option<Reservation> {
        let n = units(bytes).min(self.total / 4);
        let until = Instant::now() + WAIT;
        let account = self.accounts.acquire(account, n, WAIT).await?;
        let n = u32::try_from(n).ok()?;
        let global = tokio::time::timeout_at(until, self.global.clone().acquire_many_owned(n))
            .await
            .ok()?
            .ok()?;
        Some(Reservation { account, global })
    }

    /// Bytes reserved now.
    #[must_use]
    pub fn in_use(&self) -> usize {
        (self.total - self.global.available_permits()) * UNIT
    }
}

/// A share of the [`Budget`], given back when dropped.
#[derive(Debug)]
pub struct Reservation {
    account: OwnedSemaphorePermit,
    global: OwnedSemaphorePermit,
}

impl Reservation {
    /// Gives back what is reserved above `bytes`.
    pub fn shrink(&mut self, bytes: usize) {
        for permit in [&mut self.account, &mut self.global] {
            let extra = permit.num_permits().saturating_sub(units(bytes));
            drop(permit.split(extra));
        }
    }
}

/// `body`, keeping `held` until it has been sent or dropped.
pub fn hold<T: Send + Unpin + 'static>(body: Body, held: T) -> Body {
    Body::new(Held { body, _held: held })
}

struct Held<T> {
    body: Body,
    _held: T,
}

impl<T: Unpin> HttpBody for Held<T> {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.get_mut().body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

/// Open connections or requests per client address.
#[derive(Debug, Clone)]
pub struct Sources {
    max: usize,
    counts: Arc<Mutex<HashMap<RateKey, usize>>>,
}

/// One counted connection or request; released on drop.
#[derive(Debug)]
pub struct SourcePermit(Option<(Sources, RateKey)>);

impl Sources {
    /// At most `max` per IPv4 address or IPv6 /64.
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self { max, counts: Arc::default() }
    }

    /// Counts one more for `ip`; `None` when it has all it may have. Loopback (and unknown)
    /// addresses are not counted.
    #[must_use]
    pub fn enter(&self, ip: IpAddr) -> Option<SourcePermit> {
        let ip = crate::config::canonical_ip(ip);
        if ip.is_loopback() || ip.is_unspecified() {
            return Some(SourcePermit(None));
        }
        let key = rate_key("open", &source_material(ip, 64));
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let n = counts.entry(key).or_default();
        if *n >= self.max {
            return None;
        }
        *n += 1;
        Some(SourcePermit(Some((self.clone(), key))))
    }
}

impl Drop for SourcePermit {
    fn drop(&mut self) {
        let Some((sources, key)) = self.0.take() else { return };
        let mut counts = sources.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = counts.get_mut(&key) {
            *n -= 1;
            if *n == 0 {
                counts.remove(&key);
            }
        }
    }
}

/// A client's socket that is closed when the client stops reading (see the module docs).
#[derive(Debug)]
pub struct SendGuard<S> {
    io: S,
    grace: Duration,
    min_rate: f64,
    /// How much longer writes may stay blocked.
    left: Duration,
    blocked_since: Option<Instant>,
    timer: Pin<Box<Sleep>>,
}

impl<S> SendGuard<S> {
    /// Allows `grace` of blocked writes, refilled by `min_rate` bytes per second.
    pub fn new(io: S, grace: Duration, min_rate: u64) -> Self {
        #[allow(clippy::cast_precision_loss)]
        let min_rate = min_rate.max(1) as f64;
        Self {
            io,
            grace,
            min_rate,
            left: grace,
            blocked_since: None,
            timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
        }
    }

    fn account(
        &mut self,
        cx: &mut Context<'_>,
        written: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        match written {
            Poll::Ready(Ok(n)) => {
                if let Some(since) = self.blocked_since.take() {
                    self.left = self.left.saturating_sub(since.elapsed());
                }
                #[allow(clippy::cast_precision_loss)]
                let earned = Duration::from_secs_f64(n as f64 / self.min_rate);
                self.left = self.left.saturating_add(earned).min(self.grace);
                Poll::Ready(Ok(n))
            }
            Poll::Pending => {
                if self.blocked_since.is_none() {
                    let now = Instant::now();
                    self.blocked_since = Some(now);
                    self.timer.as_mut().reset(now + self.left);
                }
                ready!(self.timer.as_mut().poll(cx));
                crate::metrics::send_stalled();
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the client stopped reading",
                )))
            }
            error @ Poll::Ready(Err(_)) => error,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SendGuard<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SendGuard<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = Pin::new(&mut this.io).poll_write(cx, buf);
        this.account(cx, written)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = Pin::new(&mut this.io).poll_write_vectored(cx, bufs);
        this.account(cx, written)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Reads `chunk` bytes every `pause` from the other end of a small pipe while 256 KiB are
    /// written through the guard (grace 10 s, 1 KiB/s).
    async fn send_to(chunk: usize, pause: Duration) -> io::Result<()> {
        let (near, mut far) = tokio::io::duplex(1024);
        let reader = tokio::spawn(async move {
            let mut buf = vec![0; chunk];
            loop {
                tokio::time::sleep(pause).await;
                if chunk > 0 && far.read(&mut buf).await.unwrap_or(0) == 0 {
                    break;
                }
            }
        });
        let mut guard = SendGuard::new(near, Duration::from_secs(10), 1024);
        let result = guard.write_all(&vec![0; 256 * 1024]).await;
        reader.abort();
        result
    }

    #[tokio::test(start_paused = true)]
    async fn only_clients_below_the_minimum_rate_are_cut_off() {
        let start = Instant::now();
        let e = send_to(0, Duration::from_secs(1)).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed().as_secs() <= 11, "a client that never reads: after the grace");
        // 100 bytes a second for ever: progress, but below the rate.
        let e = send_to(100, Duration::from_secs(1)).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        // Slow, with pauses, but above it: everything arrives however long it takes.
        let start = Instant::now();
        send_to(1024, Duration::from_millis(900)).await.unwrap();
        assert!(start.elapsed() > Duration::from_secs(200), "{:?}", start.elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn one_account_never_takes_the_whole_budget() {
        let b = Budget::new(16 << 20);
        let a = b.reserve([1; 16], 64 << 20).await.unwrap();
        assert_eq!(b.in_use(), 4 << 20, "an account's share at most");
        assert!(b.reserve([1; 16], 1).await.is_none(), "it has to wait for itself");
        let mut other = b.reserve([2; 16], 4 << 20).await.unwrap();
        other.shrink(1 << 20);
        assert_eq!(b.in_use(), 5 << 20);
        drop(other);
        drop(hold(Body::from("x"), a));
        assert_eq!(b.in_use(), 0);
    }

    #[test]
    fn sources_are_counted_but_the_local_proxy_is_not() {
        let s = Sources::new(2);
        let ip = |t: &str| t.parse::<IpAddr>().unwrap();
        let first = s.enter(ip("203.0.113.5")).unwrap();
        let _second = s.enter(ip("::ffff:203.0.113.5")).unwrap();
        assert!(s.enter(ip("203.0.113.5")).is_none());
        let _other = s.enter(ip("203.0.113.6")).unwrap();
        drop(first);
        let _again = s.enter(ip("203.0.113.5")).unwrap();
        let _v6 = [s.enter(ip("2001:db8::1")).unwrap(), s.enter(ip("2001:db8::2")).unwrap()];
        assert!(s.enter(ip("2001:db8::3")).is_none(), "one /64 is one source");
        let _local: Vec<_> = (0..50).map(|_| s.enter(ip("127.0.0.1")).unwrap()).collect();
    }
}
