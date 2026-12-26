// SPDX-License-Identifier: AGPL-3.0-or-later
//! Push: the [`PushNotifier`] seam the rest of the server calls, the
//! scheduler that turns op-log activity into at most one silent push per device and interval,
//! and the two ways a push leaves the server — APNs directly ([`apns`]) or through the push
//! relay ([`relay`]).
//!
//! Scheduling rules:
//!
//! - triggers (a new head, a stored gateway upload) are debounced per account
//!   (`push.debounce_millis`), so a burst of operations produces one push per device;
//! - a device is skipped if it is the only origin of the ops in the burst, or if it is already
//!   known to hold the new head (WebSocket hello/ack/inline delivery or HTTP catch-up);
//! - a device gets at most one push per `push.min_interval_secs` (File Provider tokens:
//!   `fileprovider_min_interval_secs`), tracked in `push_tokens.last_push_at`; a device that is
//!   due later is re-checked when its interval ends, and skipped then if it caught up;
//! - with `push.upload_topics` set (the apps that adopt gateway uploads: tPhotos), a stored
//!   gateway upload wakes only the tokens of those bundle ids, at most once per
//!   `push.upload_min_interval_secs` per device (a burst of photos: one push, then a trailing
//!   one), and those tokens are not woken for op-log activity. If stored uploads still wait
//!   `push.upload_reminder_secs` after the last one, the account gets one reminder push. The
//!   upload itself never depends on any of this: a push that is not sent or not delivered
//!   (iOS throttles background pushes and drops them for a force-quit app) only means the app
//!   adopts the upload when it is next opened;
//! - dead tokens are deleted (APNs `410` after the registration time, `BadDeviceToken`,
//!   `DeviceTokenNotForTopic`, or the relay's `410`).
//!
//! Payloads carry no seq, count or id: only `content-available` and the client-chosen random
//! routing hint (none at all through the relay).

pub mod apns;
pub mod relay;

use std::collections::{HashMap, HashSet};
use std::fmt::Debug;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::AppState;

/// Receives the triggers that drive pushes. Implementations must not block.
pub trait PushNotifier: Send + Sync + Debug {
    /// The account's op-log head advanced to `head` through ops submitted by `origin_device`.
    fn head_advanced(&self, account_id: [u8; 16], origin_device: [u8; 16], head: i64);

    /// Something the account's devices should look at without a new head (a gateway upload
    /// reached the inbox).
    fn account_event(&self, account_id: [u8; 16], kind: &'static str);

    /// The account was deleted: forget anything scheduled for it.
    fn account_deleted(&self, _account_id: [u8; 16]) {}
}

/// The push notifier for `push.mode = "off"`: does nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPush;

impl PushNotifier for NoopPush {
    fn head_advanced(&self, _account_id: [u8; 16], _origin_device: [u8; 16], _head: i64) {}

    fn account_event(&self, _account_id: [u8; 16], _kind: &'static str) {}
}

/// Which push a token receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PushKind {
    /// Silent background push (`apns_background`).
    Background,
    /// File Provider signal (`apns_fileprovider`).
    FileProvider,
}

impl PushKind {
    fn from_column(kind: &str) -> Option<Self> {
        match kind {
            "apns_background" => Some(Self::Background),
            "apns_fileprovider" => Some(Self::FileProvider),
            _ => None,
        }
    }
}

/// Result of one send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Accepted by APNs (or the relay).
    Delivered,
    /// The token is dead: delete it.
    DeadToken,
    /// Temporary failure; retry after the given time (or a default back-off).
    Retry(Option<Duration>),
    /// Permanent failure for this attempt (configuration, refused); logged, not retried soon.
    Failed(&'static str),
}

impl Outcome {
    /// Metric label.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::DeadToken => "dead_token",
            Self::Retry(_) => "retry",
            Self::Failed(_) => "failed",
        }
    }
}

/// How pushes leave this server.
#[derive(Debug)]
pub enum Transport {
    /// APNs with this server's provider key.
    Apns(Arc<apns::ApnsClient>),
    /// Through the push relay.
    Relay(relay::RelayForwarder),
}

/// One stored push token.
#[derive(Debug, Clone)]
pub struct Target {
    /// Device.
    pub device_id: [u8; 16],
    /// Kind.
    pub kind: PushKind,
    /// Token as stored (hex, or a relay-sealed blob in base64url).
    pub token: String,
    /// `production` or `sandbox`.
    pub environment: String,
    /// Bundle id.
    pub topic: String,
    /// Client-chosen random routing hint.
    pub routing_hint: String,
    /// Registration time.
    pub registered_at: i64,
    /// Last push, if any.
    pub last_push_at: Option<i64>,
}

impl Transport {
    async fn send(&self, target: &Target, now: i64) -> Outcome {
        match self {
            Self::Apns(client) => {
                let push = apns::ApnsPush {
                    device_token: &target.token,
                    environment: &target.environment,
                    bundle_id: &target.topic,
                    kind: target.kind,
                    hint: Some(&target.routing_hint),
                    registered_at: target.registered_at,
                };
                client.send(&push, now).await
            }
            Self::Relay(forwarder) => forwarder.forward(&target.token).await,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Trigger {
    Head { account: [u8; 16], origin: [u8; 16], head: i64 },
    Event { account: [u8; 16] },
    Deleted { account: [u8; 16] },
}

/// The scheduler's [`PushNotifier`] handle: queues triggers for the worker.
#[derive(Debug, Clone)]
pub struct Scheduler {
    tx: mpsc::Sender<Trigger>,
}

/// Receiving side of the scheduler queue (passed to [`spawn_worker`]).
#[derive(Debug)]
pub struct SchedulerQueue(mpsc::Receiver<Trigger>);

impl Scheduler {
    /// A scheduler handle and the queue its worker reads.
    #[must_use]
    pub fn new() -> (Self, SchedulerQueue) {
        let (tx, rx) = mpsc::channel(65_536);
        (Self { tx }, SchedulerQueue(rx))
    }

    fn queue(&self, trigger: Trigger) {
        if self.tx.try_send(trigger).is_err() {
            crate::metrics::push_sent("dropped");
        }
    }
}

impl PushNotifier for Scheduler {
    fn head_advanced(&self, account_id: [u8; 16], origin_device: [u8; 16], head: i64) {
        self.queue(Trigger::Head { account: account_id, origin: origin_device, head });
    }

    fn account_event(&self, account_id: [u8; 16], _kind: &'static str) {
        self.queue(Trigger::Event { account: account_id });
    }

    fn account_deleted(&self, account_id: [u8; 16]) {
        self.queue(Trigger::Deleted { account: account_id });
    }
}

/// Pending work for one account.
#[derive(Debug)]
struct Pending {
    due: Instant,
    head: i64,
    /// Devices whose ops are in this burst (a lone origin is not woken for its own ops).
    origins: HashSet<[u8; 16]>,
    /// A non-op event (gateway upload) is part of this burst: wake every device.
    event: bool,
    /// Devices pushed for this burst already (not again when the burst is re-checked).
    done: HashSet<([u8; 16], PushKind)>,
}

impl Pending {
    fn new(due: Instant) -> Self {
        Self { due, head: 0, origins: HashSet::new(), event: false, done: HashSet::new() }
    }
}

/// Starts the scheduler worker on the state's task tracker.
pub fn spawn_worker(state: &AppState, queue: SchedulerQueue, transport: Transport) {
    let state = state.clone();
    let tasks = state.tasks.clone();
    tasks.spawn(async move { Worker::new(state, transport).run(queue.0).await });
}

/// Sends in flight at once (each may wait for APNs or for the relay's jitter).
const MAX_IN_FLIGHT: usize = 128;

/// The result of one send, applied by the worker.
struct Sent {
    account: [u8; 16],
    device: [u8; 16],
    kind: PushKind,
    token: Vec<u8>,
    head: i64,
    event: bool,
    at: i64,
    outcome: Outcome,
}

struct Worker {
    state: AppState,
    transport: Arc<Transport>,
    pending: HashMap<[u8; 16], Pending>,
    /// Devices in back-off after a temporary failure.
    backoff: HashMap<([u8; 16], PushKind), Instant>,
    in_flight: tokio::task::JoinSet<Sent>,
    permits: Arc<tokio::sync::Semaphore>,
    /// Accounts with a stored gateway upload, and when to check whether it was adopted
    /// (`push.upload_reminder_secs` after the last one). Fires once: only a new upload re-arms it.
    reminders: HashMap<[u8; 16], Instant>,
}

type TokenRow = (Vec<u8>, String, Vec<u8>, String, String, String, i64, Option<i64>);

impl Worker {
    fn new(state: AppState, transport: Transport) -> Self {
        Self {
            state,
            transport: Arc::new(transport),
            pending: HashMap::new(),
            backoff: HashMap::new(),
            in_flight: tokio::task::JoinSet::new(),
            permits: Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT)),
            reminders: HashMap::new(),
        }
    }

    async fn run(mut self, mut rx: mpsc::Receiver<Trigger>) {
        let shutdown = self.state.shutdown.clone();
        loop {
            let next_due =
                self.pending.values().map(|p| p.due).chain(self.reminders.values().copied()).min();
            let sleep = async {
                match next_due {
                    Some(due) => tokio::time::sleep_until(due).await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                () = shutdown.cancelled() => break,
                trigger = rx.recv() => match trigger {
                    Some(t) => self.on_trigger(t),
                    None => break,
                },
                Some(done) = self.in_flight.join_next(), if !self.in_flight.is_empty() => {
                    if let Ok(sent) = done {
                        self.on_sent(sent).await;
                    }
                }
                () = sleep => {
                    self.process_reminders().await;
                    self.process_due().await;
                }
            }
        }
        // Pending pushes are not persisted: after a restart clients sync on launch, and the next
        // op triggers a push again.
        self.in_flight.abort_all();
    }

    fn debounce(&self) -> Duration {
        Duration::from_millis(self.state.config.push.debounce_millis)
    }

    fn on_trigger(&mut self, trigger: Trigger) {
        let debounce = self.debounce();
        let fresh = || Pending::new(Instant::now() + debounce);
        match trigger {
            Trigger::Deleted { account } => {
                self.pending.remove(&account);
                self.reminders.remove(&account);
            }
            Trigger::Head { account, origin, head } => {
                let entry = self.pending.entry(account).or_insert_with(fresh);
                if head > entry.head && entry.head > 0 {
                    // New ops after a push of this burst: everyone needs another look.
                    entry.done.clear();
                }
                entry.head = entry.head.max(head);
                entry.origins.insert(origin);
            }
            Trigger::Event { account } => {
                let entry = self.pending.entry(account).or_insert_with(fresh);
                entry.event = true;
                entry.done.clear();
                let push = &self.state.config.push;
                if !push.upload_topics.is_empty() && push.upload_reminder_secs > 0 {
                    let at = Instant::now() + Duration::from_secs(push.upload_reminder_secs);
                    self.reminders.insert(account, at);
                }
            }
        }
    }

    /// For every account whose reminder time came: if stored gateway uploads still wait for
    /// adoption, one more upload push (subject to the same per-device interval). Not re-armed.
    async fn process_reminders(&mut self) {
        let now = Instant::now();
        let due: Vec<[u8; 16]> =
            self.reminders.iter().filter(|(_, at)| **at <= now).map(|(a, _)| *a).collect();
        for account in due {
            self.reminders.remove(&account);
            let waiting: Result<i64, sqlx::Error> = sqlx::query_scalar(
                "SELECT count(*) FROM gateway_uploads WHERE account_id = ? AND state = 'stored'",
            )
            .bind(&account[..])
            .fetch_one(&self.state.db)
            .await;
            match waiting {
                Ok(0) => {}
                Ok(waiting) => {
                    crate::metrics::push_upload_reminder();
                    tracing::info!(acct = %self.state.acct_tag(&account), waiting, "gateway uploads still wait for adoption: reminder push");
                    let entry = self.pending.entry(account).or_insert_with(|| Pending::new(now));
                    entry.event = true;
                    entry.done.clear();
                }
                Err(err) => tracing::error!(error = %err, "push reminder check failed"),
            }
        }
    }

    async fn process_due(&mut self) {
        let now = Instant::now();
        let due: Vec<[u8; 16]> =
            self.pending.iter().filter(|(_, p)| p.due <= now).map(|(a, _)| *a).collect();
        for account in due {
            let Some(mut pending) = self.pending.remove(&account) else { continue };
            match self.process_account(&account, &mut pending).await {
                Ok(Some(next)) => {
                    pending.due = next;
                    self.pending.insert(account, pending);
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::error!(error = %err, "push scheduling failed");
                    pending.due = Instant::now() + Duration::from_secs(60);
                    self.pending.insert(account, pending);
                }
            }
        }
    }

    /// Starts a send to every eligible device of the account; returns when to look again
    /// (devices whose interval or back-off has not ended yet), or `None` when the burst is done.
    async fn process_account(
        &mut self,
        account: &[u8; 16],
        pending: &mut Pending,
    ) -> Result<Option<Instant>, sqlx::Error> {
        let rows: Vec<TokenRow> = sqlx::query_as(
            "SELECT device_id, kind, token, environment, topic, routing_hint, registered_at, last_push_at \
             FROM push_tokens WHERE account_id = ?",
        )
        .bind(&account[..])
        .fetch_all(&self.state.db)
        .await?;
        let lone_origin =
            (pending.origins.len() == 1).then(|| pending.origins.iter().next().copied()).flatten();
        let now = self.state.now();
        let mut recheck: Option<Instant> = None;
        for (device, kind, token, environment, topic, hint, registered_at, last_push_at) in rows {
            let Ok(device) = <[u8; 16]>::try_from(device.as_slice()) else { continue };
            let Some(kind) = PushKind::from_column(&kind) else { continue };
            if pending.done.contains(&(device, kind)) {
                continue;
            }
            // With `upload_topics`, a stored upload concerns only the apps that adopt uploads,
            // and those apps are woken for nothing else.
            let upload_topics = &self.state.config.push.upload_topics;
            let adopts_uploads = upload_topics.contains(&topic);
            let upload_push = adopts_uploads && pending.event;
            if adopts_uploads && !pending.event {
                continue;
            }
            let event = pending.event && (upload_topics.is_empty() || adopts_uploads);
            if !event
                && (lone_origin == Some(device) || self.state.hub.synced(&device) >= pending.head)
            {
                continue;
            }
            if let Some(until) = self.backoff.get(&(device, kind)).copied() {
                if until > Instant::now() {
                    recheck = Some(recheck.map_or(until, |r| r.min(until)));
                    continue;
                }
                self.backoff.remove(&(device, kind));
            }
            let interval = i64::try_from(match kind {
                _ if upload_push => self.state.config.push.upload_min_interval_secs,
                PushKind::Background => self.state.config.push.min_interval_secs,
                PushKind::FileProvider => self.state.config.push.fileprovider_min_interval_secs,
            })
            .unwrap_or(i64::MAX);
            if let Some(last) = last_push_at
                && now - last < interval
            {
                let wait =
                    Duration::from_secs(u64::try_from(interval - (now - last)).unwrap_or(1).max(1));
                let at = Instant::now() + wait;
                recheck = Some(recheck.map_or(at, |r| r.min(at)));
                continue;
            }
            pending.done.insert((device, kind));
            let target = Target {
                device_id: device,
                kind,
                token: String::from_utf8_lossy(&token).into_owned(),
                environment,
                topic,
                routing_hint: hint,
                registered_at,
                last_push_at,
            };
            let transport = self.transport.clone();
            let permits = self.permits.clone();
            let (account, head) = (*account, pending.head);
            if upload_push {
                crate::metrics::push_upload_wake();
            }
            self.in_flight.spawn(async move {
                let _permit = permits.acquire_owned().await;
                let outcome = transport.send(&target, now).await;
                Sent { account, device, kind, token, head, event, at: now, outcome }
            });
        }
        Ok(recheck)
    }

    /// Applies the result of one send.
    async fn on_sent(&mut self, sent: Sent) {
        crate::metrics::push_sent(sent.outcome.label());
        let result = match sent.outcome {
            Outcome::Delivered => sqlx::query("UPDATE push_tokens SET last_push_at = ? WHERE device_id = ? AND kind = ? AND token = ?")
                .bind(sent.at)
                .bind(&sent.device[..])
                .bind(column(sent.kind))
                .bind(&sent.token)
                .execute(&self.state.db)
                .await
                .map(drop),
            Outcome::DeadToken => {
                // Only the token that failed: a newer registration stays.
                let r = sqlx::query("DELETE FROM push_tokens WHERE device_id = ? AND kind = ? AND token = ?")
                    .bind(&sent.device[..])
                    .bind(column(sent.kind))
                    .bind(&sent.token)
                    .execute(&self.state.db)
                    .await
                    .map(drop);
                tracing::info!(acct = %self.state.acct_tag(&sent.account), "removed a dead push token");
                r
            }
            Outcome::Retry(after) => {
                let wait = after.unwrap_or(Duration::from_secs(60)).clamp(Duration::from_secs(1), Duration::from_secs(3600));
                let at = Instant::now() + wait;
                self.backoff.insert((sent.device, sent.kind), at);
                let debounce = self.debounce();
                let entry = self.pending.entry(sent.account).or_insert_with(|| Pending::new(at));
                entry.done.remove(&(sent.device, sent.kind));
                entry.head = entry.head.max(sent.head);
                entry.event |= sent.event;
                entry.due = entry.due.min(at).max(Instant::now() + debounce.min(wait));
                Ok(())
            }
            Outcome::Failed(reason) => {
                tracing::warn!(reason, "push not sent");
                Ok(())
            }
        };
        if let Err(err) = result {
            tracing::error!(error = %err, "recording a push result failed");
        }
    }
}

fn column(kind: PushKind) -> &'static str {
    match kind {
        PushKind::Background => "apns_background",
        PushKind::FileProvider => "apns_fileprovider",
    }
}
