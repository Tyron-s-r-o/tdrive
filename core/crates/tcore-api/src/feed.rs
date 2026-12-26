// SPDX-License-Identifier: Apache-2.0
//! The real-time feed: `GET /v1/ws` plus HTTP catch-up, as one stream.
//!
//! In [`FeedMode::Ops`] (the default) the feed delivers ops in strict sequence order starting
//! after the subscription cursor: every seq exactly once, across reconnects, server restarts and
//! dropped frames. The WebSocket only signals; whatever it does not deliver inline is fetched
//! over HTTP (`GET /v1/ops`) from the last delivered seq, and each page is validated like
//! [`ApiClient::fetch_ops`]. After catching up the feed sends `ack`, so the server resumes inline
//! delivery. In [`FeedMode::Signals`] it only reports new heads; the consumer fetches by itself
//! and calls [`Feed::ack`].
//!
//! Reconnects use exponential backoff with full jitter (1 s … 60 s by default, reset once a
//! connection stayed up for `stable_after`), a random 0–10 s pause after the server's `1001`
//! shutdown close, and resume from the last delivered seq. Silence longer than the idle timeout
//! (server pings every 25 s) counts as a dead connection; the feed pings after `ping_after` of
//! silence itself.
//!
//! Memory is bounded: frames are at most 64 KiB, the consumer channel holds `buffer` events of
//! at most one page each (a page is at most `page_limit` ops of at most 64 KiB, and the server
//! stops pages at about 8 MiB), so the feed never holds more than about
//! `(buffer + 1) × min(page_limit × 64 KiB, 8 MiB)` of ops — 40 MiB with the defaults and
//! maximal ops, a few hundred KiB with typical ones. While the channel is full the feed stops
//! reading the socket (the server then coalesces heads, or closes with `4008`, after which the
//! feed reconnects and catches up).
//!
//! The feed ends — with [`FeedEvent::Ended`], then `None` — on shutdown, a signed-out, revoked or
//! expired session (`4401`: logout, logout of the other devices or of all, a password change that
//! signed the others out, expiry), removal of this device (`4403`: device removed, recovery on
//! another device, account deleted), compaction past the cursor (`4410` or `410`; bootstrap from
//! the snapshot and subscribe again), and on any protocol violation: a head going backwards,
//! malformed or binary frames, gaps the HTTP fetch confirms. The server is not trusted, so those
//! are alarms, not reasons to retry.

use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tcore_crypto::{AccountId, DeviceId};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::backoff::uniform;
use crate::codec::{field_id, field_u64, request_i64};
use crate::oplog::{check_contiguous, op_from_wire};
use crate::wire::{ClientFrame, ServerFrame};
use crate::ws::{WsMessage, WsRequest, WsStream};
use crate::{
    ApiClient, ApiError, Backoff, CancelToken, OpRecord, SnapshotInfo, UploadId, Violation,
};

/// What the feed delivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FeedMode {
    /// Ops in order, without gaps or duplicates ([`FeedEvent::Ops`]).
    #[default]
    Ops,
    /// Only new heads ([`FeedEvent::Head`]); the consumer fetches and acks.
    Signals,
}

/// Tuning of a feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedOptions {
    /// What to deliver.
    pub mode: FeedMode,
    /// Events buffered for the consumer (at least 1).
    pub buffer: usize,
    /// Ops per HTTP catch-up page (1–1000).
    pub page_limit: u32,
    /// Reconnect backoff.
    pub backoff: Backoff,
    /// Upper bound of the random pause after a `1001` (server shutdown) close.
    pub shutdown_jitter: Duration,
    /// Connect, upgrade and `welcome`.
    pub handshake_timeout: Duration,
    /// Silence after which the connection counts as dead (at least twice the server heartbeat).
    pub idle_timeout: Duration,
    /// Silence after which the feed sends a ping.
    pub ping_after: Duration,
    /// A connection that lasted this long resets the backoff.
    pub stable_after: Duration,
}

impl Default for FeedOptions {
    fn default() -> Self {
        Self {
            mode: FeedMode::Ops,
            buffer: 4,
            page_limit: 200,
            backoff: Backoff::reconnect(),
            shutdown_jitter: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(60),
            ping_after: Duration::from_secs(25),
            stable_after: Duration::from_secs(10),
        }
    }
}

/// Consecutive ops, the first right after the previously delivered one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpBatch {
    /// The ops, contiguous.
    pub ops: Vec<OpRecord>,
    /// The server's head when they were delivered.
    pub head: u64,
}

/// Account events; they carry only ids and versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountEvent {
    /// A device signed in.
    DeviceAdded(DeviceId),
    /// A device was removed or signed out.
    DeviceRemoved(DeviceId),
    /// The key bundle changed (password change, recovery, new recovery phrase).
    KeyBundleChanged {
        /// New version.
        version: u64,
    },
    /// The storage connection changed.
    StorageConnectionChanged {
        /// New version.
        version: u64,
    },
    /// A snapshot was registered.
    SnapshotRegistered {
        /// Its seq.
        seq: u64,
    },
    /// The upload gateway stored an upload on the box (`gateway_upload_stored`): adopt it
    /// ([`ApiClient::gateway_uploads`]), then [`ApiClient::forget_gateway_upload`].
    GatewayUploadStored(UploadId),
    /// A shared album changed or someone asked to join one this account owns
    /// (`space_changed`, `space_join_requested`): look at the shared albums again.
    SharedAlbumsChanged,
}

/// Why a feed ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedEnd {
    /// [`Feed::shutdown`] or the [`Feed`] was dropped.
    Shutdown,
    /// Close `4401` (or `401` when connecting): this session was signed out — `logout`,
    /// `logout/others` or `logout/all` from any device, a password change that signed the other
    /// devices out — or it expired. Sign in again.
    SessionExpired,
    /// Close `4403`: this device was removed (from another device, by a recovery elsewhere) or
    /// the account was deleted.
    DeviceRemoved,
    /// The session the feed was started with is no longer stored on this device (signed out
    /// here, or another account signed in). Local, not the server's word: unlike
    /// [`SessionExpired`](Self::SessionExpired) it says nothing about the server's session.
    SessionGone,
    /// Ops after the cursor were compacted (`4410`, `410`): bootstrap from the snapshot.
    CursorCompacted {
        /// Compaction point, if known.
        compacted_through: Option<u64>,
        /// Newest snapshot, if known.
        latest_snapshot: Option<SnapshotInfo>,
    },
    /// Anything else that cannot be fixed by reconnecting, notably
    /// [`ApiError::ProtocolViolation`].
    Failed(ApiError),
}

/// An event of the feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedEvent {
    /// New ops ([`FeedMode::Ops`]).
    Ops(OpBatch),
    /// A newer head ([`FeedMode::Signals`]).
    Head(u64),
    /// An account event.
    Account(AccountEvent),
    /// The last event.
    Ended(FeedEnd),
}

/// Why the connection went away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disconnect {
    /// The server closed it (`4008` slow consumer, `4429` too many connections, `4400`, …).
    Closed {
        /// Close code, if sent.
        code: Option<u16>,
    },
    /// The server is restarting (`1001`).
    ServerShutdown,
    /// Connecting or reading failed.
    Error(ApiError),
    /// Nothing arrived within the idle timeout.
    IdleTimeout,
    /// [`Feed::reconnect_now`].
    ReconnectRequested,
}

/// Connection state, reported to the [`FeedObserver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    /// Connecting (attempt 0 is the first since the last stable connection).
    Connecting {
        /// Attempt number.
        attempt: u32,
    },
    /// `welcome` received.
    Connected {
        /// The server's head.
        head: u64,
    },
    /// Disconnected; the next attempt starts after `delay`.
    Waiting {
        /// Attempt number of the next try.
        attempt: u32,
        /// Pause before it.
        delay: Duration,
        /// Why the previous connection ended.
        cause: Disconnect,
    },
    /// The feed ended (see [`FeedEvent::Ended`]).
    Stopped,
}

/// Receives connection-state changes. Called on a runtime worker, in order; must return quickly
/// and must not call back into the feed synchronously.
pub trait FeedObserver: Send + Sync {
    /// The state changed.
    fn connection_state_changed(&self, state: &ConnectionState);
}

struct Shared {
    shutdown: CancelToken,
    reconnect: Notify,
    ack: watch::Sender<u64>,
}

/// A running feed. Read it with [`next`](Self::next) or as a `Stream`; dropping it stops the
/// feed.
pub struct Feed {
    events: mpsc::Receiver<FeedEvent>,
    shared: Arc<Shared>,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for Feed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Feed")
    }
}

impl Feed {
    /// The next event; `None` after [`FeedEvent::Ended`].
    pub async fn next(&mut self) -> Option<FeedEvent> {
        self.events.recv().await
    }

    /// Drops the current connection and reconnects at once (network changed, app came to the
    /// foreground); resets nothing else.
    pub fn reconnect_now(&self) {
        self.shared.reconnect.notify_one();
    }

    /// [`FeedMode::Signals`]: the consumer has applied everything up to `seq`. Sent to the
    /// server as `ack` and used as the cursor of the next reconnect.
    pub fn ack(&self, seq: u64) {
        self.shared.ack.send_if_modified(|current| {
            let raise = seq > *current;
            *current = (*current).max(seq);
            raise
        });
    }

    /// Stops the feed (close `1000`) and waits until its task has finished.
    pub async fn shutdown(mut self) {
        self.shared.shutdown.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for Feed {
    fn drop(&mut self) {
        self.shared.shutdown.cancel();
    }
}

impl futures::Stream for Feed {
    type Item = FeedEvent;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<FeedEvent>> {
        self.events.poll_recv(cx)
    }
}

impl ApiClient {
    /// Starts a feed for the signed-in account. `cursor` is the last seq the caller has
    /// (verified and) applied; ops after it are delivered. Must be called within a Tokio runtime;
    /// the feed runs as a task on it until it ends or the [`Feed`] is dropped.
    ///
    /// # Errors
    ///
    /// [`ApiError::NotSignedIn`], [`ApiError::InvalidInput`] for bad options or a cursor above
    /// `i64::MAX`, [`ApiError::Internal`] outside a Tokio runtime.
    pub fn subscribe(
        &self,
        cursor: u64,
        options: FeedOptions,
        observer: Option<Arc<dyn FeedObserver>>,
    ) -> Result<Feed, ApiError> {
        request_i64("cursor", cursor)?;
        if options.buffer == 0 || !(1..=1000).contains(&options.page_limit) {
            return Err(ApiError::InvalidInput("feed buffer or page limit"));
        }
        let account = self.stored_session()?.account_id;
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| ApiError::Internal("no Tokio runtime"))?;
        let (tx, events) = mpsc::channel(options.buffer);
        let shared = Arc::new(Shared {
            shutdown: CancelToken::new(),
            reconnect: Notify::new(),
            ack: watch::Sender::new(cursor),
        });
        let runner = Runner {
            client: self.clone(),
            options,
            tx,
            shared: shared.clone(),
            observer,
            account,
            delivered: cursor,
            emitted_head: cursor,
        };
        let task = runtime.spawn(runner.run());
        Ok(Feed { events, shared, task: Some(task) })
    }
}

/// How one connection ended.
enum Outcome {
    End(FeedEnd),
    Retry { cause: Disconnect, retry_after: Option<Duration> },
}

impl Outcome {
    fn retry(cause: Disconnect) -> Self {
        Self::Retry { cause, retry_after: None }
    }
}

struct Runner {
    client: ApiClient,
    options: FeedOptions,
    tx: mpsc::Sender<FeedEvent>,
    shared: Arc<Shared>,
    observer: Option<Arc<dyn FeedObserver>>,
    account: AccountId,
    /// Ops mode: last seq delivered. Signals mode: highest seq the consumer acked.
    delivered: u64,
    /// Signals mode: highest head reported.
    emitted_head: u64,
}

impl Runner {
    async fn run(mut self) {
        let end = self.connect_loop().await;
        self.state(&ConnectionState::Stopped);
        let shutdown = self.shared.shutdown.clone();
        tokio::select! {
            () = shutdown.cancelled() => {
                let _ = self.tx.try_send(FeedEvent::Ended(end));
            }
            _ = self.tx.send(FeedEvent::Ended(end.clone())) => {}
        }
    }

    fn state(&self, state: &ConnectionState) {
        if let Some(observer) = &self.observer {
            observer.connection_state_changed(state);
        }
    }

    async fn connect_loop(&mut self) -> FeedEnd {
        let mut attempt = 0u32;
        loop {
            if self.shared.shutdown.is_cancelled() {
                return FeedEnd::Shutdown;
            }
            self.state(&ConnectionState::Connecting { attempt });
            let started = Instant::now();
            let (cause, retry_after) = match self.connection().await {
                Outcome::End(end) => return end,
                Outcome::Retry { cause, retry_after } => (cause, retry_after),
            };
            if started.elapsed() >= self.options.stable_after {
                attempt = 0;
            }
            let delay = match &cause {
                Disconnect::ReconnectRequested => Duration::ZERO,
                Disconnect::ServerShutdown => uniform(self.options.shutdown_jitter),
                _ => {
                    let backoff = self.options.backoff.delay(attempt);
                    retry_after.map_or(backoff, |r| backoff.max(r.min(Duration::from_secs(3600))))
                }
            };
            attempt = attempt.saturating_add(1);
            self.state(&ConnectionState::Waiting { attempt, delay, cause });
            let shutdown = self.shared.shutdown.clone();
            let shared = self.shared.clone();
            tokio::select! {
                () = shutdown.cancelled() => return FeedEnd::Shutdown,
                () = shared.reconnect.notified() => {}
                () = tokio::time::sleep(delay) => {}
            }
        }
    }

    /// One connection, from connecting to its end.
    async fn connection(&mut self) -> Outcome {
        let session = match self.client.stored_session() {
            Ok(s) if s.account_id == self.account => s,
            Ok(_) | Err(ApiError::NotSignedIn) => return Outcome::End(FeedEnd::SessionGone),
            // The store could not be read (an iPhone's Keychain while it is locked): not a
            // sign-out; try again later.
            Err(e) => return Outcome::retry(Disconnect::Error(e)),
        };
        let config = &self.client.inner.config;
        let request = WsRequest {
            url: config.server.websocket(),
            host: config.server.host().to_owned(),
            port: config.server.port(),
            tls: config.server.uses_tls(),
            bearer: session.token,
            client_header: config.client.header(),
        };
        let shutdown = self.shared.shutdown.clone();
        let connect = self.client.inner.ws.connect(request, self.options.handshake_timeout);
        let mut conn = tokio::select! {
            () = shutdown.cancelled() => return Outcome::End(FeedEnd::Shutdown),
            result = connect => match result {
                Ok(conn) => conn,
                Err(e) => return Self::failure(e),
            },
        };
        let outcome = self.handshake_and_serve(&mut conn).await;
        if matches!(
            outcome,
            Outcome::End(FeedEnd::Shutdown)
                | Outcome::Retry { cause: Disconnect::ReconnectRequested, .. }
        ) {
            conn.close(1000).await;
        }
        outcome
    }

    async fn handshake_and_serve(&mut self, conn: &mut Box<dyn WsStream>) -> Outcome {
        if self.options.mode == FeedMode::Signals {
            // Acks given while disconnected count for the next hello.
            self.delivered = self.delivered.max(*self.shared.ack.borrow());
        }
        let cursor = self.delivered;
        let Ok(cursor_i) = i64::try_from(cursor) else {
            return Outcome::End(FeedEnd::Failed(ApiError::InvalidInput("cursor")));
        };
        let before = self.client.head_floor(self.account);
        if let Err(e) = conn.send_text(frame(&ClientFrame::Hello { cursor: cursor_i })).await {
            return Self::failure(e);
        }
        let shutdown = self.shared.shutdown.clone();
        let welcome = tokio::select! {
            () = shutdown.cancelled() => return Outcome::End(FeedEnd::Shutdown),
            w = tokio::time::timeout(self.options.handshake_timeout, self.await_welcome(conn)) => match w {
                Err(_) => return Outcome::retry(Disconnect::Error(ApiError::Timeout)),
                Ok(Err(outcome)) => return outcome,
                Ok(Ok(w)) => w,
            },
        };
        let (head, compacted, heartbeat) = welcome;
        if head < cursor {
            return violation(Violation::HeadRegressed { known: cursor, served: head });
        }
        if let Err(e) = self.client.observe_head_since(self.account, before, head, compacted) {
            return Outcome::End(FeedEnd::Failed(e));
        }
        self.state(&ConnectionState::Connected { head });
        let idle = self.options.idle_timeout.max(heartbeat.saturating_mul(2));
        self.serve(conn, head, idle).await
    }

    /// Reads until `welcome`: `(head, compacted_through, heartbeat)`.
    async fn await_welcome(
        &mut self,
        conn: &mut Box<dyn WsStream>,
    ) -> Result<(u64, u64, Duration), Outcome> {
        let mut error_code = None;
        loop {
            match conn.recv().await {
                None => return Err(Self::closed_without_frame(error_code.as_deref())),
                Some(Err(e)) => return Err(Self::failure(e)),
                Some(Ok(WsMessage::Ping | WsMessage::Pong)) => {}
                Some(Ok(WsMessage::Binary(_))) => {
                    return Err(violation(Violation::Frame("binary frame")));
                }
                Some(Ok(WsMessage::Close(code))) => {
                    return Err(self.on_close(code, error_code.as_deref()).await);
                }
                Some(Ok(WsMessage::Text(text))) => match serde_json::from_str::<ServerFrame>(&text)
                {
                    Ok(ServerFrame::Welcome { head, compacted_through, heartbeat_secs }) => {
                        let parse = || -> Result<_, ApiError> {
                            let head = field_u64("welcome.head", head)?;
                            let compacted =
                                field_u64("welcome.compacted_through", compacted_through)?;
                            let heartbeat = match heartbeat_secs {
                                None => 25,
                                Some(h @ 1..=3600) => h.unsigned_abs(),
                                Some(_) => {
                                    return Err(ApiError::violation(Violation::InvalidField(
                                        "heartbeat_secs",
                                    )));
                                }
                            };
                            Ok((head, compacted, Duration::from_secs(heartbeat)))
                        };
                        return parse().map_err(|e| Outcome::End(FeedEnd::Failed(e)));
                    }
                    Ok(ServerFrame::Error { code }) => error_code = code,
                    Ok(ServerFrame::Other) => {}
                    Ok(_) => return Err(violation(Violation::Frame("frame before welcome"))),
                    Err(_) => return Err(violation(Violation::Frame("malformed frame"))),
                },
            }
        }
    }

    async fn serve(
        &mut self,
        conn: &mut Box<dyn WsStream>,
        welcome_head: u64,
        idle: Duration,
    ) -> Outcome {
        let mut target = welcome_head;
        let mut conn_head = welcome_head;
        let mut error_code: Option<String> = None;
        let signals = self.options.mode == FeedMode::Signals;
        if signals && let Err(o) = self.emit_head(welcome_head).await {
            return o;
        }
        let mut ack_rx = self.shared.ack.subscribe();
        let mut last_rx = Instant::now();
        let mut pinged = false;
        let shutdown = self.shared.shutdown.clone();
        let shared = self.shared.clone();
        loop {
            if !signals && self.delivered < target {
                if let Err(o) = self.catch_up(&mut target).await {
                    return o;
                }
                let Ok(seq) = i64::try_from(self.delivered) else {
                    return violation(Violation::InvalidField("seq"));
                };
                if let Err(e) = conn.send_text(frame(&ClientFrame::Ack { seq })).await {
                    return Self::failure(e);
                }
            }
            let message = tokio::select! {
                biased;
                () = shutdown.cancelled() => return Outcome::End(FeedEnd::Shutdown),
                () = shared.reconnect.notified() => return Outcome::retry(Disconnect::ReconnectRequested),
                changed = ack_rx.changed(), if signals => {
                    if changed.is_err() {
                        return Outcome::End(FeedEnd::Shutdown);
                    }
                    let acked = *ack_rx.borrow_and_update();
                    self.delivered = self.delivered.max(acked);
                    let Ok(seq) = i64::try_from(acked) else { continue };
                    if let Err(e) = conn.send_text(frame(&ClientFrame::Ack { seq })).await {
                        return Self::failure(e);
                    }
                    continue;
                }
                m = conn.recv() => m,
                () = tokio::time::sleep_until(last_rx + self.options.ping_after), if !pinged => {
                    pinged = true;
                    if let Err(e) = conn.send_ping().await {
                        return Self::failure(e);
                    }
                    continue;
                }
                () = tokio::time::sleep_until(last_rx + idle) => return Outcome::retry(Disconnect::IdleTimeout),
            };
            last_rx = Instant::now();
            pinged = false;
            let text = match message {
                None => return Self::closed_without_frame(error_code.as_deref()),
                Some(Err(e)) => return Self::failure(e),
                Some(Ok(WsMessage::Ping | WsMessage::Pong)) => continue,
                Some(Ok(WsMessage::Binary(_))) => {
                    return violation(Violation::Frame("binary frame"));
                }
                Some(Ok(WsMessage::Close(code))) => {
                    return self.on_close(code, error_code.as_deref()).await;
                }
                Some(Ok(WsMessage::Text(text))) => text,
            };
            let Ok(frame) = serde_json::from_str::<ServerFrame>(&text) else {
                return violation(Violation::Frame("malformed frame"));
            };
            let step = match frame {
                ServerFrame::Welcome { .. } => Err(violation(Violation::Frame("second welcome"))),
                ServerFrame::Head { head } => self.on_head(head, &mut conn_head, &mut target).await,
                ServerFrame::Ops { ops, head } => {
                    match self.on_head(head, &mut conn_head, &mut target).await {
                        Err(o) => Err(o),
                        Ok(()) if signals => Ok(()),
                        // `on_head` rejected negative heads.
                        Ok(()) => self.on_inline_ops(&ops, head.unsigned_abs()).await,
                    }
                }
                ServerFrame::Event { kind, device_id, version, seq, upload_id } => {
                    self.on_event(&kind, device_id.as_deref(), version, seq, upload_id.as_deref())
                        .await
                }
                ServerFrame::Error { code } => {
                    error_code = code.filter(|c| c.len() <= 64);
                    Ok(())
                }
                ServerFrame::Other => Ok(()),
            };
            if let Err(o) = step {
                return o;
            }
        }
    }

    async fn on_head(
        &mut self,
        head: i64,
        conn_head: &mut u64,
        target: &mut u64,
    ) -> Result<(), Outcome> {
        let head = u64::try_from(head).map_err(|_| violation(Violation::InvalidField("head")))?;
        if head < *conn_head {
            return Err(violation(Violation::HeadRegressed { known: *conn_head, served: head }));
        }
        *conn_head = head;
        *target = (*target).max(head);
        self.client.observe_op_head(self.account, head);
        if self.options.mode == FeedMode::Signals {
            self.emit_head(head).await?;
        }
        Ok(())
    }

    async fn on_inline_ops(
        &mut self,
        ops: &[crate::wire::OpOut],
        head: u64,
    ) -> Result<(), Outcome> {
        let payload_max = self.client.inner.config.limits.op_payload_bytes;
        let ops = ops
            .iter()
            .map(|op| op_from_wire(op, payload_max))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| Outcome::End(FeedEnd::Failed(e)))?;
        if ops.last().is_some_and(|op| op.seq > head)
            || ops.windows(2).any(|w| w[1].seq != w[0].seq + 1)
        {
            return Err(violation(Violation::Frame("inline ops not contiguous up to head")));
        }
        let fresh: Vec<OpRecord> = ops.into_iter().filter(|op| op.seq > self.delivered).collect();
        // Only exactly continuing ops are delivered inline; anything else is fetched over HTTP
        // (the head was already raised), where contiguity is enforced against the cursor.
        if fresh.first().is_some_and(|op| op.seq == self.delivered + 1) {
            let last = check_contiguous(self.delivered, &fresh)
                .map_err(|e| Outcome::End(FeedEnd::Failed(e)))?;
            self.send(FeedEvent::Ops(OpBatch { ops: fresh, head })).await?;
            self.delivered = last;
        }
        Ok(())
    }

    async fn on_event(
        &mut self,
        kind: &str,
        device_id: Option<&str>,
        version: Option<i64>,
        seq: Option<i64>,
        upload_id: Option<&str>,
    ) -> Result<(), Outcome> {
        let fail = |e| Outcome::End(FeedEnd::Failed(e));
        let device = || field_id::<DeviceId>("event.device_id", device_id.unwrap_or_default());
        let positive = |field, v: Option<i64>| match v.map(u64::try_from) {
            Some(Ok(v)) if v > 0 => Ok(v),
            _ => Err(ApiError::violation(Violation::InvalidField(field))),
        };
        let event = match kind {
            "device_added" => AccountEvent::DeviceAdded(device().map_err(fail)?),
            "device_removed" => AccountEvent::DeviceRemoved(device().map_err(fail)?),
            "key_bundle_changed" => AccountEvent::KeyBundleChanged {
                version: positive("event.version", version).map_err(fail)?,
            },
            "storage_connection_changed" => AccountEvent::StorageConnectionChanged {
                version: positive("event.version", version).map_err(fail)?,
            },
            "snapshot_registered" => {
                AccountEvent::SnapshotRegistered { seq: positive("event.seq", seq).map_err(fail)? }
            }
            "gateway_upload_stored" => AccountEvent::GatewayUploadStored(
                field_id::<UploadId>("event.upload_id", upload_id.unwrap_or_default())
                    .map_err(fail)?,
            ),
            "space_changed" | "space_join_requested" => AccountEvent::SharedAlbumsChanged,
            // Additive protocol: events this build does not know are skipped.
            _ => return Ok(()),
        };
        self.send(FeedEvent::Account(event)).await
    }

    /// HTTP catch-up from the last delivered seq to at least `target`.
    async fn catch_up(&mut self, target: &mut u64) -> Result<(), Outcome> {
        while self.delivered < *target {
            let page = match self
                .client
                .fetch_ops(self.delivered, self.options.page_limit, &self.shared.shutdown)
                .await
            {
                Ok(page) => page,
                Err(e) => return Err(Self::failure(e)),
            };
            *target = (*target).max(page.head);
            let Some(last) = page.ops.last().map(|op| op.seq) else { break };
            self.send(FeedEvent::Ops(OpBatch { ops: page.ops, head: page.head })).await?;
            self.delivered = last;
        }
        Ok(())
    }

    async fn emit_head(&mut self, head: u64) -> Result<(), Outcome> {
        if head > self.emitted_head {
            self.emitted_head = head;
            self.send(FeedEvent::Head(head)).await?;
        }
        Ok(())
    }

    /// Hands an event to the consumer, waiting for room (this is the backpressure).
    async fn send(&self, event: FeedEvent) -> Result<(), Outcome> {
        let shutdown = self.shared.shutdown.clone();
        tokio::select! {
            () = shutdown.cancelled() => Err(Outcome::End(FeedEnd::Shutdown)),
            sent = self.tx.send(event) => sent.map_err(|_| Outcome::End(FeedEnd::Shutdown)),
        }
    }

    /// Classifies an error from connecting, reading or catching up.
    fn failure(e: ApiError) -> Outcome {
        match e {
            ApiError::Cancelled => Outcome::End(FeedEnd::Shutdown),
            ApiError::SessionExpired => Outcome::End(FeedEnd::SessionExpired),
            ApiError::NotSignedIn => Outcome::End(FeedEnd::SessionGone),
            ApiError::CursorCompacted { compacted_through, latest_snapshot } => {
                Outcome::End(FeedEnd::CursorCompacted {
                    compacted_through: Some(compacted_through),
                    latest_snapshot,
                })
            }
            ApiError::RateLimited { retry_after } => {
                Outcome::Retry { cause: Disconnect::Error(e), retry_after: Some(retry_after) }
            }
            ApiError::ServerUnavailable { retry_after } => {
                Outcome::Retry { cause: Disconnect::Error(e), retry_after }
            }
            ApiError::Offline
            | ApiError::Timeout
            | ApiError::Tls
            | ApiError::ConnectionLost
            | ApiError::ServerInternal
            // A session store that cannot be read right now (a locked Keychain).
            | ApiError::SessionStore(_) => Outcome::retry(Disconnect::Error(e)),
            other => Outcome::End(FeedEnd::Failed(other)),
        }
    }

    fn closed_without_frame(error_code: Option<&str>) -> Outcome {
        if error_code == Some("cursor_compacted") {
            return Outcome::End(FeedEnd::CursorCompacted {
                compacted_through: None,
                latest_snapshot: None,
            });
        }
        Outcome::retry(Disconnect::Error(ApiError::ConnectionLost))
    }

    async fn on_close(&self, code: Option<u16>, error_code: Option<&str>) -> Outcome {
        match code {
            Some(4401) => Outcome::End(FeedEnd::SessionExpired),
            Some(4403) => Outcome::End(FeedEnd::DeviceRemoved),
            Some(4410) => Outcome::End(self.compacted_end().await),
            _ if error_code == Some("cursor_compacted") => Outcome::End(self.compacted_end().await),
            Some(1001) => Outcome::retry(Disconnect::ServerShutdown),
            code => Outcome::retry(Disconnect::Closed { code }),
        }
    }

    /// Best effort: the compaction point and snapshot for [`FeedEnd::CursorCompacted`].
    async fn compacted_end(&self) -> FeedEnd {
        let lookup = self.client.op_log_position(&self.shared.shutdown);
        match tokio::time::timeout(Duration::from_secs(10), lookup).await {
            Ok(Ok(p)) => FeedEnd::CursorCompacted {
                compacted_through: Some(p.compacted_through),
                latest_snapshot: p.latest_snapshot,
            },
            _ => FeedEnd::CursorCompacted { compacted_through: None, latest_snapshot: None },
        }
    }
}

fn violation(v: Violation) -> Outcome {
    Outcome::End(FeedEnd::Failed(ApiError::violation(v)))
}

fn frame(f: &ClientFrame) -> String {
    serde_json::to_string(f).unwrap_or_default()
}
