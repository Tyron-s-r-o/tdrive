// SPDX-License-Identifier: AGPL-3.0-or-later
//! Real-time fan-out: per-account head `watch` channels, account
//! event broadcasts, the registry of open `WebSocket` connections (for limits and revocation) and the
//! WebSocket protocol `tdrive.v1`.
//!
//! Memory is bounded per connection: the head is a `watch` (latest value wins, a slow consumer
//! skips intermediate heads), events go through a small broadcast ring whose overflow closes
//! the connection, and the connection produces its next frame only after the previous one has
//! been written; a write that does not complete within `ws_slow_consumer_secs` closes it
//! with `4008`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocket, WebSocketUpgrade};
use axum::response::{IntoResponse, Response};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::Instant;

use crate::AppState;
use crate::api::AuthSession;
use crate::crypto::uuid_string;
use crate::error::ApiError;

/// The WebSocket subprotocol.
pub const SUBPROTOCOL: &str = "tdrive.v1";

/// Close codes.
#[allow(missing_docs)]
pub mod close {
    pub const NORMAL: u16 = 1000;
    pub const GOING_AWAY: u16 = 1001;
    pub const PROTOCOL: u16 = 4400;
    pub const SESSION_REVOKED: u16 = 4401;
    pub const DEVICE_REMOVED: u16 = 4403;
    pub const CURSOR_COMPACTED: u16 = 4410;
    pub const TOO_MANY: u16 = 4429;
    pub const SLOW_CONSUMER: u16 = 4008;
}

/// Account events delivered as `{"t":"event","kind":…}`. Payloads carry only ids and
/// versions.
#[derive(Debug, Clone, Copy)]
pub enum Event {
    /// A device signed in.
    DeviceAdded([u8; 16]),
    /// A device was removed or signed out.
    DeviceRemoved([u8; 16]),
    /// The key bundle changed (password change, recovery, new recovery phrase).
    KeyBundleChanged(i64),
    /// The storage connection blob changed.
    StorageConnectionChanged(i64),
    /// A snapshot was registered.
    SnapshotRegistered(i64),
    /// A gateway upload reached the Storage Box inbox.
    GatewayUploadStored([u8; 16]),
    /// Someone asked to join a shared album this account owns.
    SpaceJoinRequested([u8; 16]),
    /// A shared album's log changed.
    SpaceChanged([u8; 16]),
}

impl Event {
    fn to_json(self) -> String {
        let value = match self {
            Self::DeviceAdded(id) => {
                json!({"t":"event","kind":"device_added","device_id":uuid_string(&id)})
            }
            Self::DeviceRemoved(id) => {
                json!({"t":"event","kind":"device_removed","device_id":uuid_string(&id)})
            }
            Self::KeyBundleChanged(v) => {
                json!({"t":"event","kind":"key_bundle_changed","version":v})
            }
            Self::StorageConnectionChanged(v) => {
                json!({"t":"event","kind":"storage_connection_changed","version":v})
            }
            Self::SnapshotRegistered(seq) => {
                json!({"t":"event","kind":"snapshot_registered","seq":seq})
            }
            Self::GatewayUploadStored(id) => {
                json!({"t":"event","kind":"gateway_upload_stored","upload_id":uuid_string(&id)})
            }
            Self::SpaceJoinRequested(id) => {
                json!({"t":"event","kind":"space_join_requested","space_id":uuid_string(&id)})
            }
            Self::SpaceChanged(id) => {
                json!({"t":"event","kind":"space_changed","space_id":uuid_string(&id)})
            }
        };
        value.to_string()
    }
}

struct Conn {
    session_id: [u8; 16],
    device_id: [u8; 16],
    close: mpsc::Sender<u16>,
}

struct AccountHub {
    head: watch::Sender<i64>,
    events: broadcast::Sender<Arc<str>>,
    conns: HashMap<u64, Conn>,
}

/// Registry of live connections per account, and the highest seq each device is known to
/// hold (from WebSocket hello/ack/inline delivery and HTTP catch-up), which the push scheduler
/// uses to skip devices that are already current.
#[derive(Clone, Default)]
pub struct Hub {
    accounts: Arc<Mutex<HashMap<[u8; 16], AccountHub>>>,
    next_id: Arc<AtomicU64>,
    synced: Arc<Mutex<HashMap<[u8; 16], i64>>>,
}

/// Bound on remembered device positions (one entry per device that synced since start-up).
const SYNCED_MAX: usize = 1_000_000;

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hub")
    }
}

/// A connection's subscription; unregisters on drop.
pub struct Registration {
    hub: Hub,
    account: [u8; 16],
    id: u64,
    /// Account head (latest value wins).
    pub head: watch::Receiver<i64>,
    /// Account events.
    pub events: broadcast::Receiver<Arc<str>>,
    /// Close requests (revocation).
    pub close: mpsc::Receiver<u16>,
}

impl std::fmt::Debug for Registration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registration").field("id", &self.id).finish_non_exhaustive()
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut map = self.hub.lock();
        if let Some(acct) = map.get_mut(&self.account) {
            acct.conns.remove(&self.id);
            if acct.conns.is_empty() {
                map.remove(&self.account);
            }
        }
    }
}

/// Connection limit reached.
#[derive(Debug, Clone, Copy)]
pub struct TooManyConnections;

impl Hub {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 16], AccountHub>> {
        self.accounts.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Registers a connection, enforcing the per-device and per-account limits.
    ///
    /// # Errors
    ///
    /// [`TooManyConnections`] when a limit is reached.
    pub fn register(
        &self,
        account: [u8; 16],
        session_id: [u8; 16],
        device_id: [u8; 16],
        per_device: usize,
        per_account: usize,
    ) -> Result<Registration, TooManyConnections> {
        let mut map = self.lock();
        let acct = map.entry(account).or_insert_with(|| AccountHub {
            head: watch::channel(0).0,
            events: broadcast::channel(64).0,
            conns: HashMap::new(),
        });
        let on_device = acct.conns.values().filter(|c| c.device_id == device_id).count();
        if acct.conns.len() >= per_account || on_device >= per_device {
            if acct.conns.is_empty() {
                map.remove(&account);
            }
            return Err(TooManyConnections);
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (close_tx, close_rx) = mpsc::channel(1);
        acct.conns.insert(id, Conn { session_id, device_id, close: close_tx });
        Ok(Registration {
            hub: self.clone(),
            account,
            id,
            head: acct.head.subscribe(),
            events: acct.events.subscribe(),
            close: close_rx,
        })
    }

    /// Publishes a new head (only ever increases).
    pub fn publish_head(&self, account: &[u8; 16], head: i64) {
        if let Some(acct) = self.lock().get(account) {
            acct.head.send_if_modified(|current| {
                if head > *current {
                    *current = head;
                    true
                } else {
                    false
                }
            });
        }
    }

    /// Publishes an account event to every connection of the account.
    pub fn publish_event(&self, account: &[u8; 16], event: Event) {
        if let Some(acct) = self.lock().get(account) {
            let _ = acct.events.send(Arc::from(event.to_json()));
        }
    }

    /// Closes the connections of the given sessions with `code`.
    pub fn close_sessions(&self, account: &[u8; 16], sessions: &[[u8; 16]], code: u16) {
        if let Some(acct) = self.lock().get(account) {
            for conn in acct.conns.values().filter(|c| sessions.contains(&c.session_id)) {
                let _ = conn.close.try_send(code);
            }
        }
    }

    /// Closes the connections of the given devices with `code`.
    pub fn close_devices(&self, account: &[u8; 16], devices: &[[u8; 16]], code: u16) {
        if let Some(acct) = self.lock().get(account) {
            for conn in acct.conns.values().filter(|c| devices.contains(&c.device_id)) {
                let _ = conn.close.try_send(code);
            }
        }
    }

    /// Closes every connection of an account with `code` (account deletion).
    pub fn close_account(&self, account: &[u8; 16], code: u16) {
        if let Some(acct) = self.lock().get(account) {
            for conn in acct.conns.values() {
                let _ = conn.close.try_send(code);
            }
        }
    }

    /// Open connections of an account.
    #[must_use]
    pub fn connections(&self, account: &[u8; 16]) -> usize {
        self.lock().get(account).map_or(0, |a| a.conns.len())
    }

    /// Records that `device` holds every op up to `seq` (never lowers the value).
    pub fn note_synced(&self, device: &[u8; 16], seq: i64) {
        let mut map = self.synced.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= SYNCED_MAX && !map.contains_key(device) {
            map.clear();
        }
        let entry = map.entry(*device).or_insert(seq);
        *entry = (*entry).max(seq);
    }

    /// The highest seq `device` is known to hold (0 if unknown).
    #[must_use]
    pub fn synced(&self, device: &[u8; 16]) -> i64 {
        self.synced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(device)
            .copied()
            .unwrap_or(0)
    }

    /// Forgets a removed device.
    pub fn forget_device(&self, device: &[u8; 16]) {
        self.synced.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(device);
    }
}

#[derive(Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
enum ClientMessage {
    Hello {
        cursor: i64,
    },
    Ack {
        seq: i64,
    },
    #[serde(other)]
    Unknown,
}

/// `GET /v1/ws`: authenticates (a Bearer session, or with the web client on a single-use
/// `?ticket=` from the app's origin), then upgrades.
pub async fn upgrade(
    State(state): State<AppState>,
    crate::web::ws_ticket::WsAuth(auth): crate::web::ws_ticket::WsAuth,
    ws: WebSocketUpgrade,
) -> Response {
    if !ws.requested_protocols().any(|p| p.as_bytes() == SUBPROTOCOL.as_bytes()) {
        return ApiError::invalid_request("the WebSocket subprotocol tdrive.v1 is required")
            .into_response();
    }
    let limits = &state.config.limits;
    let ws = ws
        .protocols([SUBPROTOCOL])
        .max_message_size(4096)
        .max_frame_size(4096)
        .write_buffer_size(0)
        .max_write_buffer_size(
            limits.ws_outbound_buffer_bytes.max(limits.ws_inline_max_bytes + 1024),
        );
    let token = state.tasks.token();
    ws.on_upgrade(move |socket| async move {
        let _token = token;
        Connection::run(state, auth, socket).await;
    })
}

type Tx = SplitSink<WebSocket, Message>;
type Rx = SplitStream<WebSocket>;

enum SendError {
    Closed,
    Slow,
}

struct Connection {
    state: AppState,
    auth: AuthSession,
    tx: Tx,
    slow: Duration,
}

struct WsGauge;
impl Drop for WsGauge {
    fn drop(&mut self) {
        crate::metrics::ws_connections(-1);
    }
}

enum Step {
    Head,
    HeadClosed,
    Event(Result<Arc<str>, broadcast::error::RecvError>),
    Incoming(Option<Result<Message, axum::Error>>),
    Close(u16),
    Shutdown,
    Tick,
}

/// What the main loop does after handling one step.
enum Flow {
    Continue,
    Stop,
    Close(u16, &'static str),
}

/// Per-connection delivery position.
struct Cursor {
    /// Highest seq the client is known to have (hello cursor, acks, inline deliveries).
    client_pos: i64,
    /// Highest head the client has been told about.
    sent_head: i64,
}

impl Connection {
    async fn run(state: AppState, auth: AuthSession, socket: WebSocket) {
        crate::metrics::ws_connections(1);
        let _gauge = WsGauge;
        let (tx, mut rx) = socket.split();
        let limits = state.config.limits.clone();
        let mut conn = Connection {
            state,
            auth,
            tx,
            slow: Duration::from_secs(limits.ws_slow_consumer_secs.max(1)),
        };
        let Ok(mut reg) = conn.state.hub.register(
            conn.auth.account_id,
            conn.auth.session_id,
            conn.auth.device_id,
            limits.ws_per_device,
            limits.ws_per_account,
        ) else {
            return conn.close(close::TOO_MANY, "too many connections").await;
        };
        let cursor = match conn.handshake(&mut rx).await {
            Ok(cursor) => cursor,
            Err(Flow::Close(code, reason)) => return conn.close(code, reason).await,
            Err(_) => return,
        };
        let flow = conn.main_loop(&mut rx, &mut reg, cursor).await;
        if let Flow::Close(code, reason) = flow {
            conn.close(code, reason).await;
        }
    }

    /// Reads `hello`, checks the cursor against compaction and sends `welcome`. Runs after the
    /// hub subscription, so no commit can slip between the head read here and the watch.
    async fn handshake(&mut self, rx: &mut Rx) -> Result<Cursor, Flow> {
        let limits = &self.state.config.limits;
        let hello =
            tokio::time::timeout(Duration::from_secs(limits.ws_hello_timeout_secs), next_text(rx))
                .await;
        let cursor = match hello {
            Ok(Some(text)) => match serde_json::from_str::<ClientMessage>(&text) {
                Ok(ClientMessage::Hello { cursor }) if cursor >= 0 => cursor,
                _ => return Err(Flow::Close(close::PROTOCOL, "expected hello")),
            },
            Ok(None) => return Err(Flow::Stop),
            Err(_) => return Err(Flow::Close(close::PROTOCOL, "hello timeout")),
        };
        let account = self.auth.account_id;
        let position: Option<(i64, i64)> =
            sqlx::query_as("SELECT op_head_seq, op_compacted_through FROM accounts WHERE id = ?")
                .bind(&account[..])
                .fetch_optional(&self.state.db)
                .await
                .ok()
                .flatten();
        let Some((head, compacted)) = position else {
            return Err(Flow::Close(close::SESSION_REVOKED, "unauthorized"));
        };
        self.state.hub.publish_head(&account, head);
        if cursor < compacted {
            let frame = json!({"t":"error","code":"cursor_compacted"}).to_string();
            self.send(Message::Text(frame.into())).await.map_err(|_| Flow::Stop)?;
            return Err(Flow::Close(close::CURSOR_COMPACTED, "cursor compacted"));
        }
        let welcome = json!({
            "t": "welcome", "head": head, "compacted_through": compacted,
            "heartbeat_secs": self.state.config.limits.ws_heartbeat_secs,
        });
        self.send(Message::Text(welcome.to_string().into())).await.map_err(|_| Flow::Stop)?;
        self.state.hub.note_synced(&self.auth.device_id, cursor.min(head));
        Ok(Cursor { client_pos: cursor, sent_head: head })
    }

    async fn main_loop(&mut self, rx: &mut Rx, reg: &mut Registration, mut cursor: Cursor) -> Flow {
        let limits = self.state.config.limits.clone();
        let mut last_rx = Instant::now();
        let idle = Duration::from_secs(limits.ws_idle_timeout_secs);
        let heartbeat = Duration::from_secs(limits.ws_heartbeat_secs);
        let mut tick = tokio::time::interval_at(Instant::now() + heartbeat, heartbeat);
        let shutdown = self.state.shutdown.clone();
        loop {
            let step = tokio::select! {
                biased;
                () = shutdown.cancelled() => Step::Shutdown,
                code = reg.close.recv() => Step::Close(code.unwrap_or(close::SESSION_REVOKED)),
                msg = rx.next() => Step::Incoming(msg),
                changed = reg.head.changed() => if changed.is_ok() { Step::Head } else { Step::HeadClosed },
                ev = reg.events.recv() => Step::Event(ev),
                _ = tick.tick() => Step::Tick,
            };
            let flow = match step {
                Step::Shutdown => Flow::Close(close::GOING_AWAY, "server shutting down"),
                Step::Close(code) if code == close::DEVICE_REMOVED => {
                    Flow::Close(code, "device removed")
                }
                Step::Close(code) => Flow::Close(code, "session revoked"),
                Step::HeadClosed | Step::Event(Err(broadcast::error::RecvError::Closed)) => {
                    Flow::Stop
                }
                Step::Incoming(msg) => {
                    last_rx = Instant::now();
                    let before = cursor.client_pos;
                    let flow = Self::on_incoming(msg, reg, &mut cursor);
                    if cursor.client_pos > before {
                        self.state.hub.note_synced(&self.auth.device_id, cursor.client_pos);
                    }
                    flow
                }
                Step::Head => self.on_head(reg, &mut cursor).await,
                Step::Event(Ok(event)) => {
                    self.send_or_stop(Message::Text(Utf8Bytes::from(&*event))).await
                }
                Step::Event(Err(broadcast::error::RecvError::Lagged(_))) => {
                    crate::metrics::ws_closed_slow();
                    Flow::Close(close::SLOW_CONSUMER, "slow consumer")
                }
                Step::Tick => {
                    if last_rx.elapsed() > idle {
                        // Peer silent for longer than the idle timeout: treat as dead.
                        Flow::Stop
                    } else if !self.session_alive().await {
                        Flow::Close(close::SESSION_REVOKED, "session revoked")
                    } else {
                        self.send_or_stop(Message::Ping(Vec::new().into())).await
                    }
                }
            };
            if !matches!(flow, Flow::Continue) {
                return flow;
            }
        }
    }

    fn on_incoming(
        msg: Option<Result<Message, axum::Error>>,
        reg: &Registration,
        cursor: &mut Cursor,
    ) -> Flow {
        match msg {
            Some(Ok(Message::Text(text))) => match serde_json::from_str::<ClientMessage>(&text) {
                Ok(ClientMessage::Ack { seq }) => {
                    let head_now = *reg.head.borrow();
                    if seq >= 0 && seq <= head_now.max(cursor.sent_head) {
                        cursor.client_pos = cursor.client_pos.max(seq);
                    }
                    Flow::Continue
                }
                Ok(ClientMessage::Unknown) => Flow::Continue,
                Ok(ClientMessage::Hello { .. }) | Err(_) => {
                    Flow::Close(close::PROTOCOL, "protocol error")
                }
            },
            Some(Ok(Message::Binary(_))) => {
                Flow::Close(close::PROTOCOL, "binary frames are not allowed")
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => Flow::Continue,
            Some(Ok(Message::Close(_)) | Err(_)) | None => Flow::Stop,
        }
    }

    /// A new head: inline ops if the client is exactly caught up and they fit, else `head`.
    async fn on_head(&mut self, reg: &mut Registration, cursor: &mut Cursor) -> Flow {
        let new_head = *reg.head.borrow_and_update();
        if new_head <= cursor.sent_head {
            return Flow::Continue;
        }
        let caught_up = cursor.client_pos >= cursor.sent_head;
        let inline = if caught_up && new_head > cursor.client_pos {
            self.inline_ops(cursor.client_pos, new_head).await
        } else {
            None
        };
        let flow = if let Some(frame) = inline {
            let flow = self.send_or_stop(Message::Text(frame.into())).await;
            cursor.client_pos = new_head;
            if matches!(flow, Flow::Continue) {
                self.state.hub.note_synced(&self.auth.device_id, new_head);
            }
            flow
        } else {
            self.send_or_stop(Message::Text(json!({"t":"head","head":new_head}).to_string().into()))
                .await
        };
        cursor.sent_head = new_head;
        flow
    }

    async fn send_or_stop(&mut self, msg: Message) -> Flow {
        match self.send(msg).await {
            Ok(()) => Flow::Continue,
            Err(_) => Flow::Stop,
        }
    }

    /// Sends one frame; a frame that cannot be written within the slow-consumer timeout closes
    /// the connection with `4008`.
    async fn send(&mut self, msg: Message) -> Result<(), SendError> {
        match tokio::time::timeout(self.slow, self.tx.send(msg)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(SendError::Closed),
            Err(_) => {
                crate::metrics::ws_closed_slow();
                tracing::info!(acct = %self.state.acct_tag(&self.auth.account_id), "closing slow WebSocket consumer");
                let frame = CloseFrame {
                    code: close::SLOW_CONSUMER,
                    reason: Utf8Bytes::from_static("slow consumer"),
                };
                let _ = tokio::time::timeout(
                    Duration::from_secs(1),
                    self.tx.send(Message::Close(Some(frame))),
                )
                .await;
                Err(SendError::Slow)
            }
        }
    }

    async fn close(mut self, code: u16, reason: &'static str) {
        let frame = CloseFrame { code, reason: Utf8Bytes::from_static(reason) };
        let _ =
            tokio::time::timeout(Duration::from_secs(2), self.tx.send(Message::Close(Some(frame))))
                .await;
        let _ = tokio::time::timeout(Duration::from_secs(1), self.tx.close()).await;
    }

    async fn session_alive(&self) -> bool {
        let alive: Result<Option<i64>, _> =
            sqlx::query_scalar("SELECT 1 FROM sessions WHERE id = ? AND expires_at > ?")
                .bind(&self.auth.session_id[..])
                .bind(self.state.now())
                .fetch_optional(&self.state.db)
                .await;
        // A database hiccup is not a revocation.
        !matches!(alive, Ok(None))
    }

    /// The `ops` frame for `(after, head]` if it fits the inline limit.
    async fn inline_ops(&self, after: i64, head: i64) -> Option<String> {
        let limits = &self.state.config.limits;
        let want = u32::try_from(head - after).ok()?.min(limits.op_page_max_ops);
        let page = crate::oplog::fetch_page(
            &self.state.db,
            &self.auth.account_id,
            after,
            want,
            limits.ws_inline_max_bytes,
        )
        .await
        .ok()?;
        if page.last_seq() != Some(head) {
            return None;
        }
        let frame = json!({"t":"ops","ops":page.ops,"head":head}).to_string();
        (frame.len() <= limits.ws_inline_max_bytes).then_some(frame)
    }
}

async fn next_text(rx: &mut Rx) -> Option<String> {
    loop {
        match rx.next().await? {
            Ok(Message::Text(text)) => return Some(text.to_string()),
            Ok(Message::Ping(_) | Message::Pong(_)) => {}
            Ok(Message::Binary(_) | Message::Close(_)) | Err(_) => return None,
        }
    }
}
