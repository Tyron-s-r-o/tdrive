// SPDX-License-Identifier: Apache-2.0
//! The sync engine's server interface on top of `tcore-api`: [`ApiOpLog`] implements
//! `tcore_sync::OpLogTransport` (submit, fetch, head, snapshots over HTTPS; head signals from the
//! WebSocket feed) and forwards account events.
//!
//! Error mapping: network, 5xx and `503` → `Unavailable`; `429` →
//! `RateLimited`; `409 idempotency_conflict` / `snapshot_out_of_order` → `Conflict`;
//! `401`/`403` → `Unauthorized`; a protocol violation the API client detected (a head going
//! backwards, an inconsistent page, a mismatched submit answer) → `Violation`, which halts the
//! engine like any verification failure; everything else → `Other`. No retries here: the engine
//! retries with backoff (the API client still retries idempotent requests after timeouts).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use tcore_api::{
    AccountEvent, ApiClient, ApiError, CancelToken, ConnectionState, DeviceId, FeedEnd, FeedEvent,
    FeedMode, FeedObserver, FeedOptions, NewOp,
};
use tcore_meta::RemoteOp;
use tcore_sync::{
    FetchResult, HeadInfo, OpLogTransport, OpsPage, OutgoingOp, SnapshotRef, SubmitAck,
    SubmitResponse, TransportError,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Something the feed reported that the profile acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Notice {
    /// The server said so: a `401` (session revoked or expired), WebSocket close `4401`/`4403`
    /// or a `device_removed` event for this device. Never a local failure — a session store
    /// that cannot be read (an iPhone's Keychain while it is locked), the network — which
    /// would lock the profile (a viewer even wipes itself) while its session still works.
    SignedOut,
    /// Another device signed in or was removed.
    DevicesChanged,
    /// The key bundle changed (a password change or recovery elsewhere).
    KeyBundleChanged,
    /// The storage connection changed on another device.
    StorageChanged,
    /// The feed hit a protocol violation.
    Violation(String),
    /// The photo gateway delivered an upload to the box.
    GatewayUploadStored(tcore_api::UploadId),
    /// A shared album changed, or someone asked to join one this account owns.
    SharedAlbumsChanged,
}

/// `OpLogTransport` over the API client.
#[derive(Debug)]
pub(crate) struct ApiOpLog {
    api: ApiClient,
    own_device: DeviceId,
    heads: watch::Sender<u64>,
    acked: watch::Sender<u64>,
    connected: watch::Sender<bool>,
    notices: watch::Sender<Option<Notice>>,
    cancel: CancelToken,
    reconnect: Arc<tokio::sync::Notify>,
    feed: Mutex<Option<JoinHandle<()>>>,
    /// Successful authenticated requests are noted here (the viewer's 24-hour storage lock).
    contact: Arc<crate::viewer::ServerContact>,
    /// A viewer: a `401` from any op-log request is reported as [`Notice::SignedOut`] too (it
    /// wipes itself), not only the feed's close codes.
    signed_out_on_401: bool,
}

pub(crate) fn map_error(e: ApiError) -> TransportError {
    match e {
        ApiError::Offline
        | ApiError::Timeout
        | ApiError::Tls
        | ApiError::ConnectionLost
        | ApiError::ServerUnavailable { .. }
        | ApiError::ServerInternal
        | ApiError::Cancelled => TransportError::Unavailable(e.to_string()),
        ApiError::RateLimited { retry_after } => TransportError::RateLimited {
            retry_after_ms: u64::try_from(retry_after.as_millis()).unwrap_or(u64::MAX),
        },
        ApiError::IdempotencyConflict
        | ApiError::SnapshotOutOfOrder
        | ApiError::HeadMismatch { .. } => TransportError::Conflict(e.to_string()),
        ApiError::SessionExpired
        | ApiError::Forbidden
        | ApiError::AccountDisabled
        | ApiError::NotSignedIn => TransportError::Unauthorized,
        ApiError::ProtocolViolation(v) => TransportError::Violation(format!("{v:?}")),
        other => TransportError::Other(other.to_string()),
    }
}

/// How long the feed waits before subscribing again after `failures` failures in a row:
/// doubling from 2 s up to 5 minutes, never less than `floor`.
fn resubscribe_delay(failures: u32, floor: Duration) -> Duration {
    let backoff = Duration::from_secs(2).saturating_mul(1u32 << failures.min(8));
    backoff.min(Duration::from_secs(300)).max(floor)
}

struct Observer(watch::Sender<bool>, Arc<crate::viewer::ServerContact>);

impl FeedObserver for Observer {
    fn connection_state_changed(&self, state: &ConnectionState) {
        let connected = matches!(state, ConnectionState::Connected { .. });
        if connected {
            // The WebSocket is authenticated: connecting is a successful request.
            self.1.note_ok();
        }
        self.0.send_replace(connected);
    }
}

impl ApiOpLog {
    /// A transport for the signed-in device; call [`start_feed`](Self::start_feed) to receive
    /// live head signals.
    pub fn new(
        api: ApiClient,
        own_device: DeviceId,
        contact: Arc<crate::viewer::ServerContact>,
        signed_out_on_401: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            api,
            own_device,
            heads: watch::Sender::new(0),
            acked: watch::Sender::new(0),
            connected: watch::Sender::new(false),
            notices: watch::Sender::new(None),
            cancel: CancelToken::new(),
            reconnect: Arc::new(tokio::sync::Notify::new()),
            feed: Mutex::new(None),
            contact,
            signed_out_on_401,
        })
    }

    /// Notes the outcome of an authenticated request: a success for the viewer's storage lock;
    /// for a viewer, a `401` as the end of the session.
    fn outcome<T>(&self, r: &Result<T, ApiError>) {
        match r {
            Ok(_) | Err(ApiError::CursorCompacted { .. }) => self.contact.note_ok(),
            Err(ApiError::SessionExpired) if self.signed_out_on_401 => {
                self.notices.send_replace(Some(Notice::SignedOut));
            }
            Err(_) => {}
        }
    }

    /// Whether the WebSocket is connected.
    pub fn connected(&self) -> watch::Receiver<bool> {
        self.connected.subscribe()
    }

    /// Account events and the feed's end.
    pub fn notices(&self) -> watch::Receiver<Option<Notice>> {
        self.notices.subscribe()
    }

    /// Starts the WebSocket feed (signals mode) from `cursor` (the engine's applied position).
    /// It reconnects by itself; it is restarted after compaction ends it.
    pub fn start_feed(self: &Arc<Self>, cursor: u64) {
        let this = Arc::downgrade(self);
        let task = tokio::spawn(async move {
            let mut cursor = cursor;
            // Failed subscriptions or feeds in a row (backoff); a connected feed resets it.
            let mut failures = 0u32;
            loop {
                let Some(me) = this.upgrade() else { return };
                let options = FeedOptions { mode: FeedMode::Signals, ..FeedOptions::default() };
                let observer: Arc<dyn FeedObserver> =
                    Arc::new(Observer(me.connected.clone(), Arc::clone(&me.contact)));
                let mut feed = match me.api.subscribe(cursor, options, Some(observer)) {
                    Ok(feed) => feed,
                    // Signed out on this device: the profile stops the transport itself.
                    Err(ApiError::NotSignedIn) => return,
                    // Not the server's word (the session store cannot be read now): again later.
                    Err(_) => {
                        let cancel = me.cancel.clone();
                        drop(me);
                        let delay = resubscribe_delay(failures, Duration::ZERO);
                        failures = failures.saturating_add(1);
                        tokio::select! {
                            () = cancel.cancelled() => return,
                            () = tokio::time::sleep(delay) => {}
                        }
                        continue;
                    }
                };
                let mut acks = me.acked.subscribe();
                let cancel = me.cancel.clone();
                let reconnect = Arc::clone(&me.reconnect);
                drop(me);
                let end = loop {
                    tokio::select! {
                        () = cancel.cancelled() => { feed.shutdown().await; return; }
                        () = reconnect.notified() => feed.reconnect_now(),
                        changed = acks.changed() => {
                            if changed.is_ok() { feed.ack(*acks.borrow_and_update()); }
                        }
                        ev = feed.next() => {
                            let Some(me) = this.upgrade() else { return };
                            if matches!(ev, Some(FeedEvent::Head(_) | FeedEvent::Ops(_) | FeedEvent::Account(_))) {
                                failures = 0;
                            }
                            match ev {
                                Some(FeedEvent::Head(h)) => { me.heads.send_if_modified(|v| { let up = h > *v; *v = (*v).max(h); up }); }
                                Some(FeedEvent::Ops(batch)) => { me.heads.send_if_modified(|v| { let up = batch.head > *v; *v = (*v).max(batch.head); up }); }
                                Some(FeedEvent::Account(e)) => {
                                    let notice = match e {
                                        AccountEvent::DeviceRemoved(d) if d == me.own_device => Notice::SignedOut,
                                        AccountEvent::DeviceAdded(_) | AccountEvent::DeviceRemoved(_) => Notice::DevicesChanged,
                                        AccountEvent::KeyBundleChanged { .. } => Notice::KeyBundleChanged,
                                        AccountEvent::StorageConnectionChanged { .. } => Notice::StorageChanged,
                                        AccountEvent::SnapshotRegistered { .. } => continue,
                                        AccountEvent::GatewayUploadStored(id) => Notice::GatewayUploadStored(id),
                                        AccountEvent::SharedAlbumsChanged => Notice::SharedAlbumsChanged,
                                    };
                                    me.notices.send_replace(Some(notice));
                                }
                                Some(FeedEvent::Ended(end)) => break end,
                                None => break FeedEnd::Shutdown,
                            }
                        }
                    }
                };
                let Some(me) = this.upgrade() else { return };
                me.connected.send_replace(false);
                match end {
                    // Shut down, or signed out on this device: the profile stops the transport.
                    FeedEnd::Shutdown | FeedEnd::SessionGone => return,
                    FeedEnd::SessionExpired | FeedEnd::DeviceRemoved => {
                        me.notices.send_replace(Some(Notice::SignedOut));
                        return;
                    }
                    FeedEnd::CursorCompacted { compacted_through, .. } => {
                        // The engine bootstraps from the snapshot on its next fetch; follow the
                        // log from the compaction point meanwhile.
                        cursor = compacted_through.unwrap_or(cursor).max(*me.acked.borrow());
                        me.heads.send_if_modified(|v| {
                            let up = cursor > *v;
                            *v = (*v).max(cursor);
                            up
                        });
                    }
                    FeedEnd::Failed(e) => {
                        me.notices.send_replace(Some(Notice::Violation(e.to_string())));
                        cursor = *me.acked.borrow();
                        let cancel = me.cancel.clone();
                        drop(me);
                        let delay = resubscribe_delay(failures, Duration::from_secs(30));
                        failures = failures.saturating_add(1);
                        tokio::select! {
                            () = cancel.cancelled() => return,
                            () = tokio::time::sleep(delay) => {}
                        }
                    }
                }
            }
        });
        *self.feed.lock().unwrap_or_else(PoisonError::into_inner) = Some(task);
    }

    /// Asks the server for the op log's head once and announces it to the engine (a profile
    /// without the WebSocket: nothing else tells it about new ops). A revoked session is
    /// reported as [`Notice::SignedOut`].
    pub fn poll_head(self: &Arc<Self>) {
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        let me = Arc::clone(self);
        rt.spawn(async move {
            let r = me.api.op_log_position(&me.cancel).await;
            if r.is_ok() {
                me.contact.note_ok();
            }
            match r {
                Ok(p) => {
                    me.heads.send_if_modified(|v| {
                        let up = p.head > *v;
                        *v = (*v).max(p.head);
                        up
                    });
                }
                // Only the server's `401`; not a session missing or unreadable on this device.
                Err(ApiError::SessionExpired) => {
                    me.notices.send_replace(Some(Notice::SignedOut));
                }
                Err(_) => {}
            }
        });
    }

    /// Asks the feed to reconnect now (network changed, app in the foreground).
    pub fn reconnect(&self) {
        self.reconnect.notify_one();
    }

    /// Stops the feed and cancels in-flight requests.
    pub async fn shutdown(&self) {
        self.cancel.cancel();
        let task = self.feed.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(t) = task {
            let _ = t.await;
        }
        self.connected.send_replace(false);
    }
}

#[async_trait]
impl OpLogTransport for ApiOpLog {
    async fn submit(&self, ops: &[OutgoingOp]) -> Result<SubmitResponse, TransportError> {
        let batch: Vec<NewOp> = ops
            .iter()
            .map(|o| NewOp { client_op_id: o.op_id, payload: o.payload.clone() })
            .collect();
        let outcome = self.api.submit_ops(&batch, None, &self.cancel).await;
        self.outcome(&outcome);
        let outcome = outcome.map_err(map_error)?;
        Ok(SubmitResponse {
            results: outcome
                .acks
                .into_iter()
                .map(|a| SubmitAck { op_id: a.client_op_id, seq: a.seq, duplicate: a.duplicate })
                .collect(),
            head: outcome.head,
        })
    }

    async fn fetch(&self, after: u64, limit: u32) -> Result<FetchResult, TransportError> {
        let r = self.api.fetch_ops(after, limit.clamp(1, 1000), &self.cancel).await;
        self.outcome(&r);
        match r {
            Ok(page) => {
                let last = page.cursor_after(after);
                if last > after {
                    self.acked.send_if_modified(|v| {
                        let up = last > *v;
                        *v = (*v).max(last);
                        up
                    });
                }
                Ok(FetchResult::Page(OpsPage {
                    ops: page
                        .ops
                        .into_iter()
                        .map(|o| RemoteOp {
                            seq: o.seq,
                            device: o.device_id,
                            op_id: o.client_op_id,
                            payload: o.payload,
                        })
                        .collect(),
                    head: page.head,
                    compacted_through: page.compacted_through,
                    has_more: page.has_more,
                }))
            }
            Err(ApiError::CursorCompacted { compacted_through, latest_snapshot }) => {
                Ok(FetchResult::Compacted {
                    compacted_through,
                    latest_snapshot: latest_snapshot
                        .map(|s| SnapshotRef { seq: s.seq, locator: s.locator }),
                })
            }
            Err(e) => Err(map_error(e)),
        }
    }

    async fn head(&self) -> Result<HeadInfo, TransportError> {
        let p = self.api.op_log_position(&self.cancel).await;
        self.outcome(&p);
        let p = p.map_err(map_error)?;
        Ok(HeadInfo {
            head: p.head,
            compacted_through: p.compacted_through,
            latest_snapshot: p
                .latest_snapshot
                .map(|s| SnapshotRef { seq: s.seq, locator: s.locator }),
        })
    }

    async fn register_snapshot(&self, seq: u64, locator: &[u8]) -> Result<(), TransportError> {
        let r = self.api.register_snapshot(seq, locator, &self.cancel).await;
        self.outcome(&r);
        r.map_err(map_error)
    }

    fn subscribe(&self) -> watch::Receiver<u64> {
        self.heads.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_map_to_the_engine_classes() {
        assert!(matches!(map_error(ApiError::Offline), TransportError::Unavailable(_)));
        assert!(matches!(
            map_error(ApiError::ServerUnavailable { retry_after: None }),
            TransportError::Unavailable(_)
        ));
        assert_eq!(
            map_error(ApiError::RateLimited { retry_after: Duration::from_secs(3) }),
            TransportError::RateLimited { retry_after_ms: 3000 }
        );
        assert!(matches!(map_error(ApiError::IdempotencyConflict), TransportError::Conflict(_)));
        assert!(matches!(map_error(ApiError::SnapshotOutOfOrder), TransportError::Conflict(_)));
        assert_eq!(map_error(ApiError::SessionExpired), TransportError::Unauthorized);
        assert!(matches!(
            map_error(ApiError::ProtocolViolation(tcore_api::Violation::MalformedBody)),
            TransportError::Violation(_)
        ));
        assert!(matches!(map_error(ApiError::QuotaExceeded), TransportError::Other(_)));
    }

    #[test]
    fn resubscribing_backs_off() {
        assert_eq!(resubscribe_delay(0, Duration::ZERO), Duration::from_secs(2));
        assert_eq!(resubscribe_delay(3, Duration::ZERO), Duration::from_secs(16));
        assert_eq!(resubscribe_delay(30, Duration::ZERO), Duration::from_secs(300));
        assert_eq!(resubscribe_delay(0, Duration::from_secs(30)), Duration::from_secs(30));
    }

    // -- the sign-out signal (a locked iPhone's Keychain is none) -------

    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tcore_api::transport::{HttpRequest, HttpResponse, HttpTransport, ResponseBody};
    use tcore_api::ws::{WsConnector, WsRequest, WsStream};
    use tcore_api::{
        AccountId, ClientConfig, ClientIdentity, Platform, ServerUrl, SessionStore,
        SessionStoreError, SessionToken, StoredSession,
    };

    const ACCOUNT: AccountId = AccountId([0x11; 16]);
    const DEVICE: DeviceId = DeviceId([0x22; 16]);

    /// A session store whose reads fail while `failing` (an iPhone's Keychain while locked).
    #[derive(Debug, Default)]
    struct FlakyStore {
        failing: AtomicBool,
        /// Reads that succeed before `failing` takes effect.
        ok_reads: AtomicUsize,
        loads: AtomicUsize,
    }

    impl SessionStore for FlakyStore {
        fn load(&self) -> Result<Option<StoredSession>, SessionStoreError> {
            self.loads.fetch_add(1, Ordering::SeqCst);
            let spare = self
                .ok_reads
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            if self.failing.load(Ordering::SeqCst) && !spare {
                return Err(SessionStoreError("errSecInteractionNotAllowed".into()));
            }
            Ok(Some(StoredSession {
                account_id: ACCOUNT,
                device_id: DEVICE,
                token: SessionToken::parse(format!("tds1_{}", "Q".repeat(43))).unwrap(),
                expires_at: 0,
            }))
        }
        fn save(&self, _: &StoredSession) -> Result<(), SessionStoreError> {
            Ok(())
        }
        fn clear(&self) -> Result<(), SessionStoreError> {
            Ok(())
        }
    }

    /// Every request: `401 unauthorized` (a revoked session).
    #[derive(Debug, Default)]
    struct Unauthorized(AtomicUsize);

    struct Body(Option<bytes::Bytes>);

    #[async_trait]
    impl ResponseBody for Body {
        async fn next_chunk(&mut self) -> Result<Option<bytes::Bytes>, ApiError> {
            Ok(self.0.take())
        }
    }

    #[async_trait]
    impl HttpTransport for Unauthorized {
        async fn send(&self, _: HttpRequest) -> Result<HttpResponse, ApiError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(HttpResponse {
                status: 401,
                content_type: Some("application/problem+json".into()),
                content_length: None,
                retry_after: None,
                session_expires: None,
                body: Box::new(Body(Some(bytes::Bytes::from_static(
                    br#"{"code":"unauthorized","status":401}"#,
                )))),
            })
        }
    }

    /// Every handshake is refused with `401` (a revoked session), counted.
    #[derive(Debug, Default)]
    struct RevokedWs(AtomicUsize);

    #[async_trait]
    impl WsConnector for RevokedWs {
        async fn connect(&self, _: WsRequest, _: Duration) -> Result<Box<dyn WsStream>, ApiError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(ApiError::SessionExpired)
        }
    }

    fn client(store: Arc<FlakyStore>) -> (ApiClient, Arc<Unauthorized>, Arc<RevokedWs>) {
        let mut c = ClientConfig::new(
            ServerUrl::parse("http://127.0.0.1:9").unwrap(),
            ClientIdentity::new(Platform::Ios, "1.0.0").unwrap(),
        );
        c.request_timeout = Duration::from_millis(400);
        let http = Arc::new(Unauthorized::default());
        let ws = Arc::new(RevokedWs::default());
        (ApiClient::with_transports(c, store, http.clone(), ws.clone()), http, ws)
    }

    fn transport(api: ApiClient, viewer: bool) -> Arc<ApiOpLog> {
        let contact = Arc::new(crate::viewer::ServerContact::new(viewer, crate::viewer::now_ms()));
        ApiOpLog::new(api, DEVICE, contact, viewer)
    }

    async fn until(what: impl Fn() -> bool) -> bool {
        for _ in 0..200 {
            if what() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        what()
    }

    /// A session store that cannot be read is no sign-out — not for a full device (it would
    /// lock the profile) and not for a viewer (it would wipe itself): not when subscribing, not
    /// when the feed reconnects, not from a request or a head poll. The feed keeps trying.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unreadable_session_store_is_not_a_sign_out() {
        for viewer in [false, true] {
            // Subscribing fails: the feed subscribes again later.
            let store = Arc::new(FlakyStore::default());
            store.failing.store(true, Ordering::SeqCst);
            let (api, http, ws) = client(Arc::clone(&store));
            let t = transport(api, viewer);
            t.start_feed(0);
            t.poll_head();
            assert!(t.fetch(0, 10).await.is_err());
            assert!(until(|| store.loads.load(Ordering::SeqCst) >= 4).await, "subscribes again");
            assert_eq!(*t.notices().borrow(), None, "viewer {viewer}");
            assert_eq!(http.0.load(Ordering::SeqCst), 0);
            assert_eq!(ws.0.load(Ordering::SeqCst), 0);
            t.shutdown().await;

            // Subscribed; reconnecting reads the store and fails: the feed retries.
            let store = Arc::new(FlakyStore::default());
            store.ok_reads.store(1, Ordering::SeqCst);
            store.failing.store(true, Ordering::SeqCst);
            let (api, _, ws) = client(Arc::clone(&store));
            let t = transport(api, viewer);
            t.start_feed(0);
            assert!(until(|| store.loads.load(Ordering::SeqCst) >= 3).await, "reconnects");
            assert_eq!(*t.notices().borrow(), None, "viewer {viewer}");
            assert_eq!(ws.0.load(Ordering::SeqCst), 0);
            t.shutdown().await;
        }
    }

    /// The server's word is a sign-out: a `401` on the WebSocket handshake for every device,
    /// a `401` from any request for a viewer (which then wipes itself).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_real_401_is_a_sign_out() {
        for viewer in [false, true] {
            let (api, _, ws) = client(Arc::new(FlakyStore::default()));
            let t = transport(api, viewer);
            t.start_feed(0);
            assert!(until(|| *t.notices().borrow() == Some(Notice::SignedOut)).await);
            assert_eq!(ws.0.load(Ordering::SeqCst), 1);
            t.shutdown().await;
        }
        // A viewer: a `401` from a request alone.
        let (api, http, _) = client(Arc::new(FlakyStore::default()));
        let t = transport(api, true);
        assert_eq!(t.fetch(0, 10).await.unwrap_err(), TransportError::Unauthorized);
        assert_eq!(http.0.load(Ordering::SeqCst), 1);
        assert_eq!(*t.notices().borrow(), Some(Notice::SignedOut));
        // A full device leaves a request's `401` to the engine (no notice from it).
        let (api, _, _) = client(Arc::new(FlakyStore::default()));
        let t = transport(api, false);
        assert_eq!(t.fetch(0, 10).await.unwrap_err(), TransportError::Unauthorized);
        assert_eq!(*t.notices().borrow(), None);
    }
}
