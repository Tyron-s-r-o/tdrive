// SPDX-License-Identifier: Apache-2.0
//! The narrow interface to the coordination server's op log.
//!
//! `tcore-api` implements [`OpLogTransport`] over HTTPS and the WebSocket; this crate depends
//! only on the trait. [`MemoryTransport`] is an honest in-memory server for tests (idempotent
//! submission, gapless sequence numbers, paging, snapshots registry, compaction).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use tcore_crypto::{DeviceId, OpId};
use tcore_meta::RemoteOp;
use tokio::sync::watch;

/// One op to submit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingOp {
    /// Its `client_op_id` (idempotency key).
    pub op_id: OpId,
    /// Sealed payload.
    pub payload: Vec<u8>,
}

/// The server's answer for one submitted op.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubmitAck {
    /// The op.
    pub op_id: OpId,
    /// Assigned position.
    pub seq: u64,
    /// It was a retry of an op the server already had.
    pub duplicate: bool,
}

/// Answer to a submission (`POST /v1/ops`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitResponse {
    /// One per op, in request order.
    pub results: Vec<SubmitAck>,
    /// Head after the submission.
    pub head: u64,
}

/// A snapshot registered with the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRef {
    /// Position.
    pub seq: u64,
    /// Sealed locator (purpose 5).
    pub locator: Vec<u8>,
}

/// One page of the log (`GET /v1/ops`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpsPage {
    /// Ops with `seq > after`, ascending.
    pub ops: Vec<RemoteOp>,
    /// Current head.
    pub head: u64,
    /// Ops up to here were compacted.
    pub compacted_through: u64,
    /// More pages follow.
    pub has_more: bool,
}

/// Result of a fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchResult {
    /// A page.
    Page(OpsPage),
    /// `410 cursor_compacted`: bootstrap from a snapshot first.
    Compacted {
        /// Compaction point.
        compacted_through: u64,
        /// Newest registered snapshot.
        latest_snapshot: Option<SnapshotRef>,
    },
}

/// The op-log position (`GET /v1/ops/head`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadInfo {
    /// Head.
    pub head: u64,
    /// Compaction point.
    pub compacted_through: u64,
    /// Newest registered snapshot.
    pub latest_snapshot: Option<SnapshotRef>,
}

/// Transport failures. Only [`TransportError::Conflict`] is not retryable as is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// Network or server unavailable: retry with backoff.
    Unavailable(String),
    /// `429`: retry after the given delay.
    RateLimited {
        /// Milliseconds to wait.
        retry_after_ms: u64,
    },
    /// `409 idempotency_conflict` / `snapshot_out_of_order`: the request contradicts the
    /// server's records.
    Conflict(String),
    /// `401` / `403`: sign in again.
    Unauthorized,
    /// The server answered something its protocol does not allow (detected by the API client:
    /// a head going backwards, an inconsistent page, an answer that does not match the
    /// request). Not retried: the engine halts like for any verification failure.
    Violation(String),
    /// Anything else.
    Other(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(m) => write!(f, "server unavailable: {m}"),
            Self::RateLimited { retry_after_ms } => {
                write!(f, "rate limited for {retry_after_ms} ms")
            }
            Self::Conflict(m) => write!(f, "conflict: {m}"),
            Self::Unauthorized => f.write_str("unauthorized"),
            Self::Violation(m) => write!(f, "protocol violation: {m}"),
            Self::Other(m) => write!(f, "server error: {m}"),
        }
    }
}

impl std::error::Error for TransportError {}

/// The op-log interface of the coordination server.
#[async_trait]
pub trait OpLogTransport: Send + Sync + fmt::Debug {
    /// `POST /v1/ops`: 1–500 ops, all or nothing, in request order.
    async fn submit(&self, ops: &[OutgoingOp]) -> Result<SubmitResponse, TransportError>;

    /// `GET /v1/ops?after=&limit=`.
    async fn fetch(&self, after: u64, limit: u32) -> Result<FetchResult, TransportError>;

    /// `GET /v1/ops/head`.
    async fn head(&self) -> Result<HeadInfo, TransportError>;

    /// `POST /v1/snapshots`.
    async fn register_snapshot(&self, seq: u64, locator: &[u8]) -> Result<(), TransportError>;

    /// New heads as the server signals them (WebSocket `head` / `ops`); a hint only.
    fn subscribe(&self) -> watch::Receiver<u64>;
}

#[derive(Debug, Clone)]
struct Stored {
    seq: u64,
    device: DeviceId,
    op_id: OpId,
    payload: Vec<u8>,
    hash: [u8; 32],
}

#[derive(Debug, Default)]
struct ServerState {
    log: Vec<Stored>,
    by_id: HashMap<[u8; 16], usize>,
    compacted_through: u64,
    snapshots: Vec<SnapshotRef>,
    offline: bool,
}

/// An honest in-memory server for one account. Each device gets a handle bound to its
/// `device_id` ([`MemoryTransport::for_device`]); all handles share the log.
#[derive(Debug, Clone)]
pub struct MemoryTransport {
    state: Arc<Mutex<ServerState>>,
    heads: Arc<watch::Sender<u64>>,
    device: DeviceId,
}

impl MemoryTransport {
    /// A new, empty server; returns the handle of `device`.
    #[must_use]
    pub fn new(device: DeviceId) -> Self {
        Self { state: Arc::default(), heads: Arc::new(watch::Sender::new(0)), device }
    }

    /// A handle to the same server for another device.
    #[must_use]
    pub fn for_device(&self, device: DeviceId) -> Self {
        Self { state: Arc::clone(&self.state), heads: Arc::clone(&self.heads), device }
    }

    /// Makes every call fail with [`TransportError::Unavailable`] (or work again).
    pub fn set_offline(&self, offline: bool) {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).offline = offline;
    }

    /// Drops ops up to the newest registered snapshot (server compaction).
    pub fn compact(&self) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(latest) = s.snapshots.last().map(|r| r.seq) {
            s.compacted_through = s.compacted_through.max(latest);
        }
    }

    /// Current head.
    #[must_use]
    pub fn head_now(&self) -> u64 {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).log.len() as u64
    }

    fn check(&self) -> Result<std::sync::MutexGuard<'_, ServerState>, TransportError> {
        let s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.offline {
            return Err(TransportError::Unavailable("offline".into()));
        }
        Ok(s)
    }
}

#[async_trait]
impl OpLogTransport for MemoryTransport {
    async fn submit(&self, ops: &[OutgoingOp]) -> Result<SubmitResponse, TransportError> {
        let head = {
            let mut s = self.check()?;
            let mut results = Vec::with_capacity(ops.len());
            for op in ops {
                let hash = tcore_format::oplog::payload_hash(&op.payload);
                if let Some(&i) = s.by_id.get(op.op_id.as_bytes())
                    && s.log[i].hash != hash
                {
                    return Err(TransportError::Conflict("idempotency_conflict".into()));
                }
            }
            for op in ops {
                let hash = tcore_format::oplog::payload_hash(&op.payload);
                if let Some(&i) = s.by_id.get(op.op_id.as_bytes()) {
                    results.push(SubmitAck { op_id: op.op_id, seq: s.log[i].seq, duplicate: true });
                    continue;
                }
                let seq = s.log.len() as u64 + 1;
                let idx = s.log.len();
                s.log.push(Stored {
                    seq,
                    device: self.device,
                    op_id: op.op_id,
                    payload: op.payload.clone(),
                    hash,
                });
                s.by_id.insert(*op.op_id.as_bytes(), idx);
                results.push(SubmitAck { op_id: op.op_id, seq, duplicate: false });
            }
            let head = s.log.len() as u64;
            drop(s);
            (results, head)
        };
        self.heads.send_replace(head.1);
        Ok(SubmitResponse { results: head.0, head: head.1 })
    }

    async fn fetch(&self, after: u64, limit: u32) -> Result<FetchResult, TransportError> {
        let s = self.check()?;
        if after < s.compacted_through {
            return Ok(FetchResult::Compacted {
                compacted_through: s.compacted_through,
                latest_snapshot: s.snapshots.last().cloned(),
            });
        }
        let start = usize::try_from(after).unwrap_or(usize::MAX).min(s.log.len());
        let end = start.saturating_add(limit as usize).min(s.log.len());
        let ops = s.log[start..end]
            .iter()
            .map(|o| RemoteOp {
                seq: o.seq,
                device: o.device,
                op_id: o.op_id,
                payload: o.payload.clone(),
            })
            .collect();
        Ok(FetchResult::Page(OpsPage {
            ops,
            head: s.log.len() as u64,
            compacted_through: s.compacted_through,
            has_more: end < s.log.len(),
        }))
    }

    async fn head(&self) -> Result<HeadInfo, TransportError> {
        let s = self.check()?;
        Ok(HeadInfo {
            head: s.log.len() as u64,
            compacted_through: s.compacted_through,
            latest_snapshot: s.snapshots.last().cloned(),
        })
    }

    async fn register_snapshot(&self, seq: u64, locator: &[u8]) -> Result<(), TransportError> {
        let mut s = self.check()?;
        if seq > s.log.len() as u64 || s.snapshots.last().is_some_and(|l| l.seq >= seq) {
            return Err(TransportError::Conflict("snapshot_out_of_order".into()));
        }
        s.snapshots.push(SnapshotRef { seq, locator: locator.to_vec() });
        Ok(())
    }

    fn subscribe(&self) -> watch::Receiver<u64> {
        self.heads.subscribe()
    }
}
