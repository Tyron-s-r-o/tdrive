// SPDX-License-Identifier: Apache-2.0
//! The encrypted op log over HTTP.
//!
//! Sealed ops pass through untouched: the client sends `{client_op_id, payload}` and gets back
//! `{seq, device_id, client_op_id, payload, received_at}`. Everything the server adds is checked
//! before it reaches the caller:
//!
//! - a submit answer must list exactly the submitted ids in order, with new ops on consecutive
//!   seqs ending at the returned head;
//! - a page must continue the cursor without gaps (`after + 1`, `after + 2`, …), stay within
//!   `limit`, and agree with its own `head` and `has_more`;
//! - head and compaction point never go backwards ([`Floors`](crate::Floors)).
//!
//! Verifying the payloads themselves (AEAD, per-device counters, the chain hash `C_n`) is the
//! sync engine's job; [`OpRecord::payload_hash`] gives it `SHA-256(p)`.

use std::collections::HashSet;

use tcore_crypto::{DeviceId, OpId};

use crate::client::{Auth, Call, json_body};
use crate::codec::{b64, field_b64, field_id, field_u64, request_i64};
use crate::transport::Method;
use crate::wire::{
    OpIn, OpOut, PageOut, PositionOut, SnapshotBody, SnapshotOut, SubmitBody, SubmitOut,
};
use crate::{ApiClient, ApiError, CancelToken, Violation};

/// One op to submit: the idempotency key and the sealed bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOp {
    /// Random id, persisted with the pending op before the first send; every retry reuses it.
    pub client_op_id: OpId,
    /// The sealed op (`tcore_format::envelope`, purpose 0x01), at most 64 KiB.
    pub payload: Vec<u8>,
}

/// The server's answer for one submitted op.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpAck {
    /// The op.
    pub client_op_id: OpId,
    /// The assigned sequence number (for a retry: the one assigned before).
    pub seq: u64,
    /// The op was already stored (a retry of an earlier submission).
    pub duplicate: bool,
}

/// Answer to a submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitOutcome {
    /// One per submitted op, in submission order.
    pub acks: Vec<OpAck>,
    /// The head after the submission.
    pub head: u64,
}

/// One op as stored by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpRecord {
    /// Sequence number (per account, gapless from 1).
    pub seq: u64,
    /// Submitting device, as the server labels it (re-verified inside the AEAD by the reader).
    pub device_id: DeviceId,
    /// The op's idempotency key (also bound into the AEAD).
    pub client_op_id: OpId,
    /// The sealed op, byte for byte as submitted.
    pub payload: Vec<u8>,
    /// Server receive time (unix seconds).
    pub received_at: i64,
}

impl OpRecord {
    /// `SHA-256(payload)`: the server's `payload_hash`, the input of the chain hash and of
    /// `prev_device_op_hash` (`docs/format/objects.md` §3).
    #[must_use]
    pub fn payload_hash(&self) -> [u8; 32] {
        tcore_format::oplog::payload_hash(&self.payload)
    }
}

/// One page of ops after a cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpPage {
    /// Ops `after + 1 ..`, contiguous.
    pub ops: Vec<OpRecord>,
    /// Current head.
    pub head: u64,
    /// Ops up to here are compacted away.
    pub compacted_through: u64,
    /// More ops follow this page.
    pub has_more: bool,
}

impl OpPage {
    /// The cursor after this page (the last seq, or the request's `after` for an empty page).
    #[must_use]
    pub fn cursor_after(&self, after: u64) -> u64 {
        self.ops.last().map_or(after, |op| op.seq)
    }
}

/// A registered snapshot (its locator is a sealed object only devices can read).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    /// Seq the snapshot covers.
    pub seq: u64,
    /// Sealed locator (purpose 0x05).
    pub locator: Vec<u8>,
    /// Registering device.
    pub device_id: DeviceId,
    /// Unix seconds.
    pub created_at: i64,
}

/// Op-log position (`GET /v1/ops/head`, and part of sign-in).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpLogPosition {
    /// Highest assigned seq.
    pub head: u64,
    /// Ops up to here were compacted.
    pub compacted_through: u64,
    /// Newest registered snapshot.
    pub latest_snapshot: Option<SnapshotInfo>,
}

pub(crate) fn snapshot_from_wire(s: &SnapshotOut) -> Result<SnapshotInfo, ApiError> {
    Ok(SnapshotInfo {
        seq: field_u64("latest_snapshot.seq", s.seq)?,
        locator: field_b64("latest_snapshot.locator", &s.locator, 64 << 10)?,
        device_id: field_id("latest_snapshot.device_id", &s.device_id)?,
        created_at: s.created_at,
    })
}

pub(crate) fn position_from_wire(p: &PositionOut) -> Result<OpLogPosition, ApiError> {
    let position = OpLogPosition {
        head: field_u64("head", p.head)?,
        compacted_through: field_u64("compacted_through", p.compacted_through)?,
        latest_snapshot: p.latest_snapshot.as_ref().map(snapshot_from_wire).transpose()?,
    };
    if let Some(s) = &position.latest_snapshot
        && s.seq > position.head
    {
        return Err(ApiError::violation(Violation::InvalidField("latest_snapshot.seq")));
    }
    Ok(position)
}

/// Validates one op from a page or an inline frame.
pub(crate) fn op_from_wire(op: &OpOut, payload_max: usize) -> Result<OpRecord, ApiError> {
    let seq = field_u64("ops.seq", op.seq)?;
    if seq == 0 {
        return Err(ApiError::violation(Violation::InvalidField("ops.seq")));
    }
    Ok(OpRecord {
        seq,
        device_id: field_id("ops.device_id", &op.device_id)?,
        client_op_id: field_id("ops.client_op_id", &op.client_op_id)?,
        payload: field_b64("ops.payload", &op.payload, payload_max)?,
        received_at: op.received_at,
    })
}

/// Checks that `ops` continue `after` without gaps; returns the last seq.
pub(crate) fn check_contiguous(after: u64, ops: &[OpRecord]) -> Result<u64, ApiError> {
    let mut expected = after;
    for op in ops {
        expected = expected
            .checked_add(1)
            .ok_or(ApiError::violation(Violation::InvalidField("ops.seq")))?;
        if op.seq != expected {
            return Err(ApiError::violation(Violation::LogGap { expected, found: op.seq }));
        }
    }
    Ok(expected)
}

impl ApiClient {
    /// `POST /v1/ops`: appends 1–500 sealed ops, all or nothing. Retried after timeouts and lost
    /// connections (the `client_op_id`s make that safe: a retry returns the stored seqs with
    /// `duplicate = true`). With `expected_head`, the batch is accepted only if the head is
    /// still that value (`409 head_mismatch` otherwise; a pure retry is not re-checked).
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidInput`] for an empty, oversized or duplicate-id batch (nothing sent),
    /// [`ApiError::HeadMismatch`], [`ApiError::IdempotencyConflict`], [`ApiError::QuotaExceeded`],
    /// [`ApiError::RateLimited`], [`ApiError::ProtocolViolation`] if the answer does not match the
    /// batch, transport errors.
    pub async fn submit_ops(
        &self,
        ops: &[NewOp],
        expected_head: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<SubmitOutcome, ApiError> {
        let limits = self.inner.config.limits;
        if ops.is_empty() {
            return Err(ApiError::InvalidInput("empty batch"));
        }
        if ops.len() > limits.ops_per_batch {
            return Err(ApiError::InvalidInput("too many ops in one batch"));
        }
        let mut ids = HashSet::with_capacity(ops.len());
        let mut size = 64usize;
        for op in ops {
            if !ids.insert(op.client_op_id) {
                return Err(ApiError::InvalidInput("client_op_id twice in one batch"));
            }
            if op.payload.is_empty() || op.payload.len() > limits.op_payload_bytes {
                return Err(ApiError::InvalidInput("op payload size"));
            }
            size += op.payload.len().div_ceil(3) * 4 + 96;
        }
        if size > limits.submit_body_bytes {
            return Err(ApiError::InvalidInput("batch exceeds the request size limit"));
        }
        let session = self.stored_session()?;
        let body = SubmitBody {
            ops: ops
                .iter()
                .map(|op| OpIn {
                    client_op_id: op.client_op_id.to_string(),
                    payload: b64(&op.payload),
                })
                .collect(),
            expected_head: expected_head.map(|h| request_i64("expected_head", h)).transpose()?,
        };
        let call = Call {
            method: Method::Post,
            path: "/ops".to_owned(),
            auth: Auth::Session,
            body: Some(json_body(&body)?),
            retry: true,
            limit: limits.json_bytes,
            timeout: None,
        };
        let before = self.head_floor(session.account_id);
        let reply = self.call(&call, cancel).await?;
        let out: SubmitOut = reply.json()?;
        let outcome = check_submit(ops, &out)?;
        if outcome.head < before.0 {
            return Err(ApiError::violation(Violation::HeadRegressed {
                known: before.0,
                served: outcome.head,
            }));
        }
        self.with_floors(session.account_id, |f| {
            f.op_head = f.op_head.max(outcome.head);
            Ok(())
        })?;
        Ok(outcome)
    }

    /// `GET /v1/ops?after=&limit=`: one page of ops with `seq > after`, validated (see the
    /// module documentation).
    ///
    /// # Errors
    ///
    /// [`ApiError::CursorCompacted`] when `after` is below the compaction point (bootstrap from
    /// the snapshot), [`ApiError::ProtocolViolation`] for gaps, regressions or inconsistent
    /// pages, [`ApiError::InvalidInput`] for `limit` outside 1–1000, transport errors.
    pub async fn fetch_ops(
        &self,
        after: u64,
        limit: u32,
        cancel: &CancelToken,
    ) -> Result<OpPage, ApiError> {
        if !(1..=1000).contains(&limit) {
            return Err(ApiError::InvalidInput("limit must be 1 to 1000"));
        }
        let after_i = request_i64("after", after)?;
        let session = self.stored_session()?;
        let limits = self.inner.config.limits;
        let call = Call::get(format!("/ops?after={after_i}&limit={limit}"), limits.ops_page_bytes);
        let before = self.head_floor(session.account_id);
        let reply = match self.call(&call, cancel).await {
            Err(ApiError::CursorCompacted { compacted_through, latest_snapshot }) => {
                if compacted_through <= after {
                    return Err(ApiError::violation(Violation::InvalidField("compacted_through")));
                }
                return Err(ApiError::CursorCompacted { compacted_through, latest_snapshot });
            }
            other => other?,
        };
        let out: PageOut = reply.json()?;
        let head = field_u64("head", out.head)?;
        let compacted_through = field_u64("compacted_through", out.compacted_through)?;
        if out.ops.len() > limit as usize {
            return Err(ApiError::violation(Violation::InconsistentPage(
                "more ops than the limit",
            )));
        }
        let ops = out
            .ops
            .iter()
            .map(|op| op_from_wire(op, limits.op_payload_bytes))
            .collect::<Result<Vec<_>, _>>()?;
        if after > head {
            return Err(ApiError::violation(Violation::HeadRegressed {
                known: after,
                served: head,
            }));
        }
        if after < compacted_through {
            return Err(ApiError::violation(Violation::InconsistentPage(
                "ops served below the compaction point",
            )));
        }
        let last = check_contiguous(after, &ops)?;
        if last > head {
            return Err(ApiError::violation(Violation::InconsistentPage("op above head")));
        }
        match (ops.is_empty(), out.has_more) {
            (true, true) => {
                return Err(ApiError::violation(Violation::InconsistentPage(
                    "empty page with has_more",
                )));
            }
            (true, false) if after < head => {
                return Err(ApiError::violation(Violation::InconsistentPage(
                    "no ops although below head",
                )));
            }
            (false, false) if last != head => {
                return Err(ApiError::violation(Violation::InconsistentPage(
                    "page ends below head without has_more",
                )));
            }
            (false, true) if last == head => {
                return Err(ApiError::violation(Violation::InconsistentPage("has_more at head")));
            }
            _ => {}
        }
        self.observe_head_since(session.account_id, before, head, compacted_through)?;
        Ok(OpPage { ops, head, compacted_through, has_more: out.has_more })
    }

    /// Pages through the log from `after`, `limit` ops per request.
    #[must_use]
    pub fn ops_pager(&self, after: u64, limit: u32) -> OpPager {
        OpPager { client: self.clone(), cursor: after, limit, done: false }
    }

    /// `GET /v1/ops/head`: head, compaction point and newest snapshot.
    ///
    /// # Errors
    ///
    /// [`ApiError::ProtocolViolation`] on regression, transport and session errors.
    pub async fn op_log_position(&self, cancel: &CancelToken) -> Result<OpLogPosition, ApiError> {
        let session = self.stored_session()?;
        let before = self.head_floor(session.account_id);
        let reply =
            self.call(&Call::get("/ops/head", self.inner.config.limits.json_bytes), cancel).await?;
        let position = position_from_wire(&reply.json()?)?;
        self.observe_head_since(
            session.account_id,
            before,
            position.head,
            position.compacted_through,
        )?;
        Ok(position)
    }

    /// `POST /v1/snapshots`: registers a snapshot written to the Storage Box (`seq ≤ head`, above
    /// the previous one; at most one per minute). Not retried: a repeat would be out of order.
    ///
    /// # Errors
    ///
    /// [`ApiError::SnapshotOutOfOrder`], [`ApiError::RateLimited`], transport errors.
    pub async fn register_snapshot(
        &self,
        seq: u64,
        locator: &[u8],
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        if seq == 0
            || locator.is_empty()
            || locator.len() > self.inner.config.limits.key_material_bytes
        {
            return Err(ApiError::InvalidInput("snapshot seq or locator size"));
        }
        let locator = b64(locator);
        let body = SnapshotBody { seq: request_i64("seq", seq)?, locator: &locator };
        let call = Call::send(
            Method::Post,
            "/snapshots",
            Auth::Session,
            &body,
            self.inner.config.limits.json_bytes,
        )?;
        self.call(&call, cancel).await?;
        Ok(())
    }

    /// `GET /v1/snapshots/latest`.
    ///
    /// # Errors
    ///
    /// Transport and session errors, [`ApiError::ProtocolViolation`].
    pub async fn latest_snapshot(
        &self,
        cancel: &CancelToken,
    ) -> Result<Option<SnapshotInfo>, ApiError> {
        match self
            .call(&Call::get("/snapshots/latest", self.inner.config.limits.json_bytes), cancel)
            .await
        {
            Ok(reply) => Ok(Some(snapshot_from_wire(&reply.json()?)?)),
            Err(ApiError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// Cross-checks a submit answer against the batch.
fn check_submit(ops: &[NewOp], out: &SubmitOut) -> Result<SubmitOutcome, ApiError> {
    let bad = |what| ApiError::violation(Violation::SubmitMismatch(what));
    if out.results.len() != ops.len() {
        return Err(bad("number of results"));
    }
    let head = field_u64("head", out.head)?;
    let mut acks = Vec::with_capacity(ops.len());
    let mut seen = HashSet::with_capacity(ops.len());
    let mut fresh: Vec<u64> = Vec::new();
    for (op, result) in ops.iter().zip(&out.results) {
        let id: OpId = field_id("results.client_op_id", &result.client_op_id)?;
        if id != op.client_op_id {
            return Err(bad("results not in submission order"));
        }
        let seq = field_u64("results.seq", result.seq)?;
        if seq == 0 || seq > head || !seen.insert(seq) {
            return Err(bad("seq out of range or repeated"));
        }
        if !result.duplicate {
            fresh.push(seq);
        }
        acks.push(OpAck { client_op_id: id, seq, duplicate: result.duplicate });
    }
    // New ops get head - n + 1 ..= head, in request order.
    if let Some(&last) = fresh.last()
        && (last != head || fresh.windows(2).any(|w| w[1] != w[0] + 1))
    {
        return Err(bad("new ops not on consecutive seqs ending at head"));
    }
    Ok(SubmitOutcome { acks, head })
}

/// Pages through the log (see [`ApiClient::ops_pager`]).
#[derive(Debug, Clone)]
pub struct OpPager {
    client: ApiClient,
    cursor: u64,
    limit: u32,
    done: bool,
}

impl OpPager {
    /// The next page, or `None` once a page with `has_more = false` was returned.
    ///
    /// # Errors
    ///
    /// As [`ApiClient::fetch_ops`].
    pub async fn next_page(&mut self, cancel: &CancelToken) -> Result<Option<OpPage>, ApiError> {
        if self.done {
            return Ok(None);
        }
        let page = self.client.fetch_ops(self.cursor, self.limit, cancel).await?;
        self.cursor = page.cursor_after(self.cursor);
        self.done = !page.has_more;
        Ok(Some(page))
    }

    /// The cursor after the pages returned so far.
    #[must_use]
    pub fn cursor(&self) -> u64 {
        self.cursor
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::OpOutcomeOut;

    fn op(n: u8) -> NewOp {
        NewOp { client_op_id: OpId([n; 16]), payload: vec![n] }
    }

    fn result(n: u8, seq: i64, duplicate: bool) -> OpOutcomeOut {
        OpOutcomeOut { client_op_id: OpId([n; 16]).to_string(), seq, duplicate }
    }

    #[test]
    fn submit_answers_are_cross_checked() {
        let ops = [op(1), op(2), op(3)];
        let ok = SubmitOut {
            results: vec![result(1, 5, false), result(2, 6, false), result(3, 7, false)],
            head: 7,
        };
        assert_eq!(check_submit(&ops, &ok).unwrap().head, 7);
        let retry = SubmitOut {
            results: vec![result(1, 2, true), result(2, 3, true), result(3, 4, true)],
            head: 9,
        };
        assert!(check_submit(&ops, &retry).unwrap().acks.iter().all(|a| a.duplicate));
        let mixed = SubmitOut {
            results: vec![result(1, 2, true), result(2, 8, false), result(3, 9, false)],
            head: 9,
        };
        assert!(check_submit(&ops, &mixed).is_ok());
        for bad in [
            SubmitOut { results: vec![result(1, 5, false), result(2, 6, false)], head: 6 },
            SubmitOut {
                results: vec![result(2, 5, false), result(1, 6, false), result(3, 7, false)],
                head: 7,
            },
            SubmitOut {
                results: vec![result(1, 5, false), result(2, 7, false), result(3, 8, false)],
                head: 8,
            },
            SubmitOut {
                results: vec![result(1, 5, false), result(2, 6, false), result(3, 7, false)],
                head: 9,
            },
            SubmitOut {
                results: vec![result(1, 5, false), result(2, 6, false), result(3, 7, false)],
                head: 6,
            },
            SubmitOut {
                results: vec![result(1, 2, true), result(2, 2, true), result(3, 3, true)],
                head: 3,
            },
            SubmitOut {
                results: vec![result(1, 0, true), result(2, 1, true), result(3, 3, true)],
                head: 3,
            },
            SubmitOut {
                results: vec![result(1, -1, true), result(2, 1, true), result(3, 3, true)],
                head: 3,
            },
        ] {
            assert!(matches!(check_submit(&ops, &bad), Err(ApiError::ProtocolViolation(_))));
        }
    }

    #[test]
    fn contiguity() {
        let rec = |seq| OpRecord {
            seq,
            device_id: DeviceId([0; 16]),
            client_op_id: OpId([0; 16]),
            payload: vec![1],
            received_at: 0,
        };
        assert_eq!(check_contiguous(4, &[rec(5), rec(6)]).unwrap(), 6);
        assert_eq!(check_contiguous(4, &[]).unwrap(), 4);
        assert_eq!(
            check_contiguous(4, &[rec(5), rec(7)]),
            Err(ApiError::violation(Violation::LogGap { expected: 6, found: 7 }))
        );
        assert_eq!(
            check_contiguous(4, &[rec(4)]),
            Err(ApiError::violation(Violation::LogGap { expected: 5, found: 4 }))
        );
        assert!(check_contiguous(u64::MAX, &[rec(1)]).is_err());
    }

    #[allow(dead_code)]
    fn assert_types_are_send(client: &ApiClient) {
        fn send<T: Send>(_: T) {}
        let token = CancelToken::new();
        send(client.fetch_ops(0, 1, &token));
    }
}
