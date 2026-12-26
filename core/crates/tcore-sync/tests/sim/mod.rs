// SPDX-License-Identifier: Apache-2.0
//! Deterministic simulation of devices, server and storage box (Trinity-style).
//!
//! One seeded PRNG drives everything: which in-flight request completes next (so responses
//! are reordered), user edits, crashes (also inside transactions, through the database's crash
//! hooks), restarts, partitions, outages, long offline periods with server compaction, lost
//! responses after the effect happened, duplicated submissions, garbage collection racing
//! uploads, and, in adversarial runs, a malicious server. After quiescence the invariants are
//! checked. A failure prints its seed; `World::run(seed, cfg)` reproduces it exactly.

#![allow(
    dead_code,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::missing_panics_doc,
    clippy::struct_excessive_bools,
    clippy::needless_pass_by_value,
    clippy::bool_to_int_with_if,
    clippy::collapsible_if,
    clippy::case_sensitive_file_extension_comparisons,
    clippy::nonminimal_bool,
    clippy::match_same_arms,
    reason = "test harness"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_crypto::{AccountId, BlobId, DeviceId, MasterKey, OpId, hash};
use tcore_format::content::ContentParams;
use tcore_format::envelope::{self, ObjectContext};
use tcore_meta::apply::{ApplyCtx, apply};
use tcore_meta::db::{Db, StateRead, export_tree};
use tcore_meta::sealed::{parse_snapshot_name, tree_hash};
use tcore_meta::{MemTree, NodeId, NodeKind, OpRecord, RemoteOp, Stamp, TreeOp, TreeRead, name};
use tcore_sync::{
    Action, Engine, EngineConfig, EngineError, EngineKeys, FetchResult, FileContent, HeadInfo,
    Input, Intent, ListedBlob, ListedPage, OpsPage, OutgoingOp, SnapshotRef, StorageFailure,
    SubmitAck, SubmitResponse, TransportError, UploadSource,
};

// ---------------------------------------------------------------------------------------------
// PRNG

/// `SplitMix64`.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    pub const fn new(seed: u64) -> Self {
        Self(seed ^ 0x9e37_79b9_7f4a_7c15)
    }

    pub const fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub const fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }

    pub fn chance(&mut self, p: f64) -> bool {
        (self.next() >> 11) as f64 / ((1u64 << 53) as f64) < p
    }

    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.below(hi - lo + 1)
    }
}

// ---------------------------------------------------------------------------------------------
// Configuration

/// A malicious server behaviour, aimed at one victim device (or half the devices for a fork).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attack {
    /// Flip a byte of one op served to the victim.
    Tamper,
    /// Serve one op under another device id.
    Reattribute,
    /// Leave one op out (visible gap).
    Drop,
    /// Leave one op out and renumber the rest (consistent lie).
    DropRenumber,
    /// Swap two adjacent ops.
    Reorder,
    /// Re-insert an older op at a new position.
    Replay,
    /// Serve an older head than the victim already verified.
    Rollback,
    /// Stop serving new ops to the victim.
    Freeze,
    /// Acknowledge the victim's ops at wrong positions.
    LieAck,
    /// Split the devices into two histories.
    Fork,
    /// Split the devices into two histories, then answer the victim's next fetch with a false
    /// compaction claim (`410`, compacted just past its position), so it bootstraps from the
    /// newest snapshot on the box — possibly one of the other branch.
    ///
    /// The victim may then end on a third view: the other branch through that snapshot,
    /// followed only by its own later ops (the server put them there). That is a fork view the
    /// server can build without any compaction claim (serve one branch's ops, then the device's
    /// own); it is accepted exactly in that shape (`own_ops_after_import`), and like every fork
    /// it must agree with all head checkpoints on the box unless the device halted, and be
    /// detected by some device.
    ForkCompaction,
}

impl Attack {
    pub const ALL: [Self; 11] = [
        Self::Tamper,
        Self::Reattribute,
        Self::Drop,
        Self::DropRenumber,
        Self::Reorder,
        Self::Replay,
        Self::Rollback,
        Self::Freeze,
        Self::LieAck,
        Self::Fork,
        Self::ForkCompaction,
    ];

    /// Error codes that are the right reaction to this attack.
    pub fn accepted_codes(self) -> &'static [&'static str] {
        const FORK: &[&str] = &[
            "gap",
            "unexpected_seq",
            "device_gap",
            "device_fork",
            "replay",
            "base_invalid",
            "base_chain_mismatch",
            "own_op_mismatch",
            "local_state_rolled_back",
            "head_rollback",
            "withheld",
            "checkpoint_fork",
            "checkpoint_rollback",
            "ack_invalid",
            "snapshot_invalid",
            "snapshot_unverifiable",
        ];
        match self {
            Self::Tamper | Self::Reattribute => &["forged"],
            Self::Drop => &["gap", "head_rollback"],
            Self::Rollback => &["head_rollback", "unexpected_seq", "withheld"],
            Self::LieAck => &["ack_invalid", "own_op_mismatch", "head_rollback"],
            Self::Freeze => &["withheld", "head_rollback", "checkpoint_fork"],
            _ => FORK,
        }
    }
}

/// Parameters of one simulated run.
#[derive(Debug, Clone)]
pub struct SimConfig {
    pub devices: usize,
    pub steps: usize,
    pub crash_weight: u64,
    pub mid_tx_crash: f64,
    pub offline_weight: u64,
    pub long_offline: bool,
    pub outage_weight: u64,
    pub request_fail: f64,
    pub response_loss: f64,
    /// Share of fetch and head requests the server answers when they are sent rather than when
    /// the answer is delivered: answers to concurrent requests then arrive out of order (a page
    /// older than a submit answer that overtook it), as over real HTTP.
    pub early_answers: f64,
    pub duplicate_submit: f64,
    pub gc: bool,
    pub compaction: bool,
    pub attack: Option<Attack>,
    pub backup_restore: bool,
    pub large_files: bool,
    /// Photo-library adoption races: devices create assets and resources at ids derived from
    /// a small shared pool (as two devices adopting the same gateway upload do), so creates of
    /// the same id race constantly (`docs/format/photos.md` §2–§3).
    pub photo_races: bool,
    /// Crash device `.0` at its `.1`-th crash-hook call (between two statements of a
    /// transaction, or at a commit) — the systematic crash sweep.
    pub crash_at_hook: Option<(usize, i64)>,
}

impl SimConfig {
    pub fn honest(devices: usize, steps: usize) -> Self {
        Self {
            devices,
            steps,
            crash_weight: 2,
            mid_tx_crash: 0.04,
            offline_weight: 3,
            long_offline: false,
            outage_weight: 1,
            request_fail: 0.03,
            response_loss: 0.03,
            early_answers: 0.3,
            duplicate_submit: 0.05,
            gc: true,
            compaction: false,
            attack: None,
            backup_restore: false,
            large_files: true,
            photo_races: false,
            crash_at_hook: None,
        }
    }

    pub fn calm(devices: usize, steps: usize) -> Self {
        Self {
            crash_weight: 0,
            mid_tx_crash: 0.0,
            offline_weight: 0,
            outage_weight: 0,
            request_fail: 0.0,
            response_loss: 0.0,
            early_answers: 0.0,
            duplicate_submit: 0.0,
            ..Self::honest(devices, steps)
        }
    }
}

fn engine_config() -> EngineConfig {
    EngineConfig {
        page_limit: 7,
        batch_limit: 5,
        poll_interval_ms: 60_000,
        checkpoint_interval_ms: 300_000,
        checkpoint_read_interval_ms: 900_000,
        snapshot_every_ops: 15,
        trash_retention_ms: 2 * 86_400_000,
        purge_interval_ms: 3_600_000,
        gc_interval_ms: 4 * 3_600_000,
        gc_quiet_ms: 0,
        gc_min_age_ms: 0,
        gc_list_units: 3,
        gc_pass_max_age_ms: 2 * 86_400_000,
        part_max_age_ms: 7 * 86_400_000,
        snapshots_kept: 2,
        max_uploads: 3,
        content_params: ContentParams::new(16, 4).expect("params"),
        pack_threshold: 48,
        max_pack_size: 400,
        min_backoff_ms: 500,
        max_backoff_ms: 60_000,
        write_checkpoints: true,
        write_snapshots: true,
        purge_trash: true,
        seal_ops: true,
    }
}

// ---------------------------------------------------------------------------------------------
// Server

#[derive(Debug, Clone)]
struct Stored {
    seq: u64,
    device: DeviceId,
    op_id: OpId,
    payload: Vec<u8>,
    hash: [u8; 32],
    at: u64,
}

#[derive(Debug, Clone, Default)]
struct Branch {
    log: Vec<Stored>,
    by_id: BTreeMap<[u8; 16], usize>,
    compacted: u64,
    snapshots: Vec<(u64, Vec<u8>, u64)>,
}

#[derive(Debug)]
struct AttackState {
    kind: Attack,
    victim: usize,
    trigger: u64,
    forked: bool,
}

#[derive(Debug, Default)]
struct Server {
    branches: Vec<Branch>,
    branch_of: Vec<usize>,
    outage: bool,
    attack: Option<AttackState>,
    /// Submissions answered with a lie (`Attack::LieAck`).
    lies: u64,
    /// False compaction claims made (`Attack::ForkCompaction`).
    compaction_lies: std::cell::Cell<u64>,
}

impl Server {
    fn branch(&self, dev: usize) -> &Branch {
        &self.branches[self.branch_of[dev]]
    }

    fn maybe_fork(&mut self) {
        let Some(a) = &mut self.attack else { return };
        if !matches!(a.kind, Attack::Fork | Attack::ForkCompaction)
            || a.forked
            || (self.branches[0].log.len() as u64) < a.trigger
        {
            return;
        }
        a.forked = true;
        let mut b = self.branches[0].clone();
        b.snapshots.clear();
        self.branches.push(b);
        for (i, br) in self.branch_of.iter_mut().enumerate() {
            if i % 2 == 1 {
                *br = 1;
            }
        }
    }

    /// The log as the device sees it (attacks applied).
    fn view(&self, dev: usize) -> Vec<RemoteOp> {
        let br = self.branch(dev);
        let mut ops: Vec<RemoteOp> = br
            .log
            .iter()
            .map(|o| RemoteOp {
                seq: o.seq,
                device: o.device,
                op_id: o.op_id,
                payload: o.payload.clone(),
            })
            .collect();
        let Some(a) = &self.attack else { return ops };
        if a.victim != dev || (ops.len() as u64) < a.trigger + 1 {
            return ops;
        }
        let t = a.trigger as usize; // index of op seq t+1
        match a.kind {
            Attack::Tamper => {
                let p = &mut ops[t].payload;
                let i = p.len() / 2;
                p[i] ^= 0x40;
            }
            Attack::Reattribute => {
                ops[t].device = DeviceId([0xee; 16]);
            }
            Attack::Drop => {
                ops.remove(t);
            }
            Attack::DropRenumber => {
                ops.remove(t);
                for (i, o) in ops.iter_mut().enumerate() {
                    o.seq = i as u64 + 1;
                }
            }
            Attack::Reorder => {
                if ops.len() > t + 1 {
                    ops.swap(t, t + 1);
                    for (i, o) in ops.iter_mut().enumerate() {
                        o.seq = i as u64 + 1;
                    }
                }
            }
            Attack::Replay => {
                let copy = ops[t / 2].clone();
                ops.insert(t, copy);
                for (i, o) in ops.iter_mut().enumerate() {
                    o.seq = i as u64 + 1;
                }
            }
            Attack::Freeze => ops.truncate(t),
            Attack::Rollback | Attack::LieAck | Attack::Fork | Attack::ForkCompaction => {}
        }
        ops
    }

    fn fetch(&self, dev: usize, after: u64, limit: u32) -> FetchResult {
        let br = self.branch(dev);
        if after < br.compacted {
            return FetchResult::Compacted {
                compacted_through: br.compacted,
                latest_snapshot: br
                    .snapshots
                    .last()
                    .map(|s| SnapshotRef { seq: s.0, locator: s.1.clone() }),
            };
        }
        if let Some(a) = &self.attack
            && a.kind == Attack::ForkCompaction
            && a.forked
            && a.victim == dev
            && after > 0
            && self.compaction_lies.get() < 2
        {
            // Point the victim at the other branch's newest snapshot, if any.
            self.compaction_lies.set(self.compaction_lies.get() + 1);
            let other = &self.branches[1 - self.branch_of[dev].min(1)];
            return FetchResult::Compacted {
                compacted_through: after + 1,
                latest_snapshot: other
                    .snapshots
                    .last()
                    .map(|s| SnapshotRef { seq: s.0, locator: s.1.clone() }),
            };
        }
        if let Some(a) = &self.attack
            && a.kind == Attack::Rollback
            && a.victim == dev
            && after > a.trigger
        {
            return FetchResult::Page(OpsPage {
                ops: Vec::new(),
                head: a.trigger,
                compacted_through: 0,
                has_more: false,
            });
        }
        let view = self.view(dev);
        let head = view.last().map_or(0, |o| o.seq);
        let ops: Vec<RemoteOp> =
            view.into_iter().filter(|o| o.seq > after).take(limit as usize).collect();
        let has_more = ops.last().is_some_and(|o| o.seq < head);
        FetchResult::Page(OpsPage { ops, head, compacted_through: br.compacted, has_more })
    }

    fn head(&self, dev: usize) -> HeadInfo {
        let br = self.branch(dev);
        let head = match &self.attack {
            Some(a)
                if a.victim == dev
                    && matches!(
                        a.kind,
                        Attack::Freeze
                            | Attack::Drop
                            | Attack::DropRenumber
                            | Attack::Reorder
                            | Attack::Replay
                    ) =>
            {
                self.view(dev).last().map_or(0, |o| o.seq).max(if a.kind == Attack::Drop {
                    br.log.len() as u64
                } else {
                    0
                })
            }
            _ => br.log.len() as u64,
        };
        HeadInfo {
            head,
            compacted_through: br.compacted,
            latest_snapshot: br
                .snapshots
                .last()
                .map(|s| SnapshotRef { seq: s.0, locator: s.1.clone() }),
        }
    }

    fn submit(
        &mut self,
        dev: usize,
        device: DeviceId,
        ops: &[OutgoingOp],
        now: u64,
    ) -> Result<SubmitResponse, TransportError> {
        self.maybe_fork();
        let b = self.branch_of[dev];
        let br = &mut self.branches[b];
        for op in ops {
            let h = tcore_format::oplog::payload_hash(&op.payload);
            if let Some(&i) = br.by_id.get(op.op_id.as_bytes())
                && br.log[i].hash != h
            {
                return Err(TransportError::Conflict("idempotency_conflict".into()));
            }
        }
        let mut results = Vec::new();
        for op in ops {
            let h = tcore_format::oplog::payload_hash(&op.payload);
            if let Some(&i) = br.by_id.get(op.op_id.as_bytes()) {
                results.push(SubmitAck { op_id: op.op_id, seq: br.log[i].seq, duplicate: true });
                continue;
            }
            let seq = br.log.len() as u64 + 1;
            br.by_id.insert(*op.op_id.as_bytes(), br.log.len());
            br.log.push(Stored {
                seq,
                device,
                op_id: op.op_id,
                payload: op.payload.clone(),
                hash: h,
                at: now,
            });
            results.push(SubmitAck { op_id: op.op_id, seq, duplicate: false });
        }
        let mut head = br.log.len() as u64;
        if let Some(a) = &self.attack
            && a.kind == Attack::LieAck
            && a.victim == dev
            && head > a.trigger
        {
            for r in &mut results {
                r.seq += 1;
            }
            head += 1;
            self.lies += 1;
        }
        self.maybe_fork();
        Ok(SubmitResponse { results, head })
    }

    fn register_snapshot(
        &mut self,
        dev: usize,
        seq: u64,
        locator: &[u8],
        now: u64,
    ) -> Result<(), TransportError> {
        let b = self.branch_of[dev];
        let br = &mut self.branches[b];
        if seq > br.log.len() as u64 || br.snapshots.last().is_some_and(|s| s.0 >= seq) {
            return Err(TransportError::Conflict("snapshot_out_of_order".into()));
        }
        br.snapshots.push((seq, locator.to_vec(), now));
        Ok(())
    }

    /// Compaction: below a snapshot registered `age` ago and older than
    /// `retention`; forgets the compacted op ids like the real server.
    fn compact(&mut self, now: u64, age: u64, retention: u64) {
        for br in &mut self.branches {
            let Some(snap) = br.snapshots.iter().rev().find(|s| s.2 + age <= now).map(|s| s.0)
            else {
                continue;
            };
            let old = br.log.iter().take_while(|o| o.at + retention <= now).count() as u64;
            let through = snap.min(old);
            if through > br.compacted {
                for o in &br.log[br.compacted as usize..through as usize] {
                    br.by_id.remove(o.op_id.as_bytes());
                }
                br.compacted = through;
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Storage box

#[derive(Debug, Default)]
struct BoxStore {
    objects: BTreeMap<String, (Vec<u8>, u64)>,
    outage: bool,
    deleted: BTreeSet<String>,
}

fn blob_of_path(path: &str) -> Option<BlobId> {
    let parts: Vec<&str> = path.split('/').collect();
    let id = match parts.as_slice() {
        ["blobs", _, _, id] | ["packs", _, id] => *id,
        _ => return None,
    };
    tcore_meta::sealed::parse_id_hex(id).map(BlobId)
}

// ---------------------------------------------------------------------------------------------
// Oracle: the honest log applied independently

#[derive(Debug, Clone)]
struct OpInfo {
    stamp: Stamp,
    base_seq: u64,
    op: TreeOp,
}

/// The digest a writer records with a version (format revision 5): half the writes, chosen by
/// size without drawing from the random stream, come from older clients that record none.
fn with_digest(content: &FileContent) -> Option<[u8; 32]> {
    content.size().is_multiple_of(2).then(|| content.digest())
}

/// Delegates to a [`MemTree`] and records which op removed which version.
struct Recording<'a> {
    inner: &'a mut MemTree,
    current: Stamp,
    removed: &'a mut BTreeMap<tcore_crypto::FileId, Stamp>,
}

impl TreeRead for Recording<'_> {
    fn node(&self, id: NodeId) -> tcore_meta::MetaResult<Option<tcore_meta::Node>> {
        self.inner.node(id)
    }
    fn tomb(&self, id: NodeId) -> tcore_meta::MetaResult<Option<tcore_meta::Tomb>> {
        self.inner.tomb(id)
    }
    fn children(&self, parent: NodeId) -> tcore_meta::MetaResult<Vec<tcore_meta::Node>> {
        self.inner.children(parent)
    }
    fn name_taken(
        &self,
        parent: NodeId,
        key: &str,
        except: NodeId,
    ) -> tcore_meta::MetaResult<bool> {
        self.inner.name_taken(parent, key, except)
    }
    fn versions(&self, node: NodeId) -> tcore_meta::MetaResult<Vec<tcore_meta::VersionRec>> {
        self.inner.versions(node)
    }
    fn meta(&self, node: NodeId) -> tcore_meta::MetaResult<BTreeMap<String, Vec<u8>>> {
        self.inner.meta(node)
    }
}

impl tcore_meta::TreeWrite for Recording<'_> {
    fn put_node(&mut self, node: &tcore_meta::Node) -> tcore_meta::MetaResult<()> {
        self.inner.put_node(node)
    }
    fn remove_node(&mut self, id: NodeId) -> tcore_meta::MetaResult<()> {
        for v in self.inner.versions(id)? {
            self.removed.insert(v.version.id, self.current);
        }
        self.inner.remove_node(id)
    }
    fn put_tomb(&mut self, tomb: &tcore_meta::Tomb) -> tcore_meta::MetaResult<()> {
        self.inner.put_tomb(tomb)
    }
    fn remove_tomb(&mut self, id: NodeId) -> tcore_meta::MetaResult<()> {
        self.inner.remove_tomb(id)
    }
    fn add_version(&mut self, rec: &tcore_meta::VersionRec) -> tcore_meta::MetaResult<()> {
        self.inner.add_version(rec)
    }
    fn set_meta(
        &mut self,
        node: NodeId,
        key: &str,
        value: Option<&[u8]>,
    ) -> tcore_meta::MetaResult<()> {
        self.inner.set_meta(node, key, value)
    }
}

#[derive(Debug)]
struct Oracle {
    tree: MemTree,
    applied: usize,
    chain: [u8; 32],
    counters: BTreeMap<DeviceId, u64>,
    by_op: BTreeMap<[u8; 16], OpInfo>,
    by_seq: BTreeMap<u64, OpInfo>,
    occurrences: BTreeMap<[u8; 16], u32>,
    /// Version → the op that deleted it.
    removed: BTreeMap<tcore_crypto::FileId, Stamp>,
    /// Version → the deletion its op ran into (dropped).
    dropped: BTreeMap<tcore_crypto::FileId, Stamp>,
    /// Versions of creates at an id that already existed (alive or deleted): only derived ids
    /// (photo adoption) can collide, and their content is the same upload's.
    duplicates: BTreeSet<tcore_crypto::FileId>,
}

impl Oracle {
    fn new(account: AccountId) -> Self {
        Self {
            tree: MemTree::new(),
            applied: 0,
            chain: tcore_format::oplog::genesis(&account),
            counters: BTreeMap::new(),
            by_op: BTreeMap::new(),
            by_seq: BTreeMap::new(),
            occurrences: BTreeMap::new(),
            removed: BTreeMap::new(),
            dropped: BTreeMap::new(),
            duplicates: BTreeSet::new(),
        }
    }

    fn catch_up(&mut self, log: &[Stored], keys: &EngineKeys) -> Result<(), String> {
        while self.applied < log.len() {
            let o = &log[self.applied];
            self.applied += 1;
            self.chain = tcore_format::oplog::next(&self.chain, o.seq, &o.op_id, &o.payload);
            let ctx = ObjectContext::Op { account: keys.account, device: o.device, op: o.op_id };
            let plain = envelope::open(keys.metadata(), &ctx, &o.payload)
                .map_err(|e| format!("oracle open {e}"))?;
            let rec = OpRecord::decode(&plain).map_err(|e| format!("oracle decode {e}"))?;
            *self.occurrences.entry(*o.op_id.as_bytes()).or_insert(0) += 1;
            let last = self.counters.get(&o.device).copied().unwrap_or(0);
            if rec.header.counter <= last {
                continue; // an exact duplicate (stale retry after compaction): ignored
            }
            self.counters.insert(o.device, rec.header.counter);
            let stamp = Stamp { seq: o.seq, device: o.device, counter: rec.header.counter };
            let ctx = ApplyCtx {
                stamp,
                base_seq: rec.header.base_seq,
                authored_ms: rec.header.authored_ms,
                op_id: o.op_id,
            };
            let report = {
                let mut rt =
                    Recording { inner: &mut self.tree, current: stamp, removed: &mut self.removed };
                apply(&mut rt, &ctx, &rec.op).map_err(|e| format!("oracle apply {e}"))?
            };
            if report.outcome
                == tcore_meta::Outcome::NoOp(tcore_meta::NoOpReason::DroppedIntoDeleted)
                && let Some(v) = rec.op.version()
                && let Some(t) = self.tree.tomb(rec.op.node()).map_err(|e| e.to_string())?
            {
                self.dropped.insert(v.id, t.deleted);
            }
            if report.outcome == tcore_meta::Outcome::NoOp(tcore_meta::NoOpReason::Duplicate)
                && let TreeOp::CreateFile { version, .. } = &rec.op
            {
                self.duplicates.insert(version.id);
            }
            let info = OpInfo { stamp, base_seq: rec.header.base_seq, op: rec.op };
            self.by_op.insert(*o.op_id.as_bytes(), info.clone());
            self.by_seq.insert(o.seq, info);
        }
        Ok(())
    }
}

/// Structural invariants of a tree state.
pub fn check_tree(t: &MemTree) -> Result<(), String> {
    let root = t.nodes.get(&NodeId::ROOT).ok_or("no root")?;
    if root.parent != NodeId::ROOT || root.trash.is_some() {
        return Err("root changed".into());
    }
    let mut names: BTreeMap<(NodeId, String), NodeId> = BTreeMap::new();
    for n in t.nodes.values() {
        if t.tombs.contains_key(&n.id) {
            return Err(format!("{:?} is live and deleted", n.id));
        }
        if n.id.is_root() {
            continue;
        }
        let p = t.nodes.get(&n.parent).ok_or_else(|| format!("orphan {:?}", n.id))?;
        if p.kind != NodeKind::Folder {
            return Err(format!("{:?} lives in a file", n.id));
        }
        let mut cur = n.parent;
        let mut steps = 0;
        while !cur.is_root() {
            if cur == n.id || steps > t.nodes.len() {
                return Err(format!("cycle through {:?}", n.id));
            }
            cur = t.nodes.get(&cur).ok_or("broken chain")?.parent;
            steps += 1;
        }
        if n.name != name::sanitize(&n.name) {
            return Err(format!("invalid name {:?}", n.name));
        }
        if n.trash.is_none()
            && let Some(other) = names.insert((n.parent, name::key(&n.name)), n.id)
        {
            return Err(format!("duplicate name {:?} for {:?} and {:?}", n.name, n.id, other));
        }
        let versions = t.versions.get(&n.id).map_or(&[][..], Vec::as_slice);
        match n.kind {
            NodeKind::File => {
                let head = n.head.ok_or("file without head")?;
                if !versions.iter().any(|v| v.version.id == head) {
                    return Err("head is not a version of the file".into());
                }
            }
            NodeKind::Folder => {
                if n.head.is_some() || !versions.is_empty() {
                    return Err("folder with content".into());
                }
            }
        }
    }
    for id in t.versions.keys() {
        if !t.nodes.contains_key(id) {
            return Err("versions of a node that is gone".into());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Devices

struct Dev {
    id: DeviceId,
    engine: Option<Engine<DeterministicRandom>>,
    parked: Option<Db>,
    incarnation: u64,
    online: bool,
    offline_until: u64,
    countdown: Arc<AtomicI64>,
    hooks: Arc<std::sync::atomic::AtomicU64>,
    backup: Option<Db>,
    restored: bool,
    accepted_since_backup: BTreeSet<[u8; 16]>,
}

struct Io {
    dev: usize,
    incarnation: u64,
    action: Action,
    /// The server's answer, computed when the request was sent (`SimConfig::early_answers`).
    early: Option<Input>,
}

#[derive(Debug, Clone)]
struct AcceptedVersion {
    dev: usize,
    op_id: OpId,
    version: tcore_crypto::FileId,
}

/// The outcome of a run.
#[derive(Debug)]
pub struct Report {
    pub seed: u64,
    pub ops: u64,
    pub halts: Vec<(usize, String)>,
    pub final_hash: [u8; 32],
    pub stats: BTreeMap<&'static str, u64>,
}

pub struct World {
    pub seed: u64,
    cfg: SimConfig,
    rng: Rng,
    now: u64,
    keys_seed: [u8; 32],
    account: AccountId,
    server: Server,
    boxs: BoxStore,
    devs: Vec<Dev>,
    inflight: Vec<Io>,
    accepted_ops: Vec<(usize, OpId)>,
    versions: Vec<AcceptedVersion>,
    oracle: Oracle,
    /// Per device, the verified positions seen after its steps (`applied → C_applied`): a
    /// device never changes a chain hash it once verified.
    verified: Vec<BTreeMap<u64, [u8; 32]>>,
    /// Watchdog: ticks in a row at which a device had changes it should be sending (online,
    /// server and box up, no back-off) and nothing at all in flight.
    idle_due_ticks: Vec<u32>,
    violations: Vec<String>,
    stats: BTreeMap<&'static str, u64>,
    trace: Vec<String>,
}

const NAMES: &[&str] =
    &["a", "b", "A", "doc.txt", "DOC.TXT", "x", "photo.jpg", "e\u{301}", "\u{e9}", "notes"];

impl World {
    fn keys(&self, dev: usize) -> EngineKeys {
        EngineKeys::from_master(
            self.account,
            self.devs[dev].id,
            &MasterKey::from_bytes(self.keys_seed),
        )
    }

    fn oracle_keys(&self) -> EngineKeys {
        EngineKeys::from_master(
            self.account,
            DeviceId([0; 16]),
            &MasterKey::from_bytes(self.keys_seed),
        )
    }

    fn bump(&mut self, k: &'static str) {
        *self.stats.entry(k).or_insert(0) += 1;
    }

    fn note(&mut self, s: String) {
        if self.trace.len() > 4000 {
            self.trace.remove(0);
        }
        self.trace.push(format!("t={} {s}", self.now));
    }

    pub fn new(seed: u64, cfg: SimConfig) -> Self {
        let mut rng = Rng::new(seed);
        let mut keys_seed = [0u8; 32];
        keys_seed[..8].copy_from_slice(&rng.next().to_be_bytes());
        let mut acc = [0u8; 16];
        acc[..8].copy_from_slice(&rng.next().to_be_bytes());
        let account = AccountId(acc);
        let mut devs = Vec::new();
        for i in 0..cfg.devices {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&rng.next().to_be_bytes());
            id[15] = i as u8 + 1;
            devs.push(Dev {
                id: DeviceId(id),
                engine: None,
                parked: None,
                incarnation: 0,
                online: true,
                offline_until: 0,
                countdown: Arc::new(AtomicI64::new(0)),
                hooks: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                backup: None,
                restored: false,
                accepted_since_backup: BTreeSet::new(),
            });
        }
        let mut server = Server {
            branches: vec![Branch::default()],
            branch_of: vec![0; cfg.devices],
            ..Server::default()
        };
        if let Some(kind) = cfg.attack {
            let victim = rng.below(cfg.devices as u64) as usize;
            let trigger = rng.range(3, 14);
            server.attack = Some(AttackState { kind, victim, trigger, forked: false });
        }
        let mut w = Self {
            seed,
            cfg,
            rng,
            now: 1_765_000_000_000,
            keys_seed,
            account,
            server,
            boxs: BoxStore::default(),
            devs,
            inflight: Vec::new(),
            accepted_ops: Vec::new(),
            versions: Vec::new(),
            oracle: Oracle::new(account),
            verified: Vec::new(),
            idle_due_ticks: Vec::new(),
            violations: Vec::new(),
            stats: BTreeMap::new(),
            trace: Vec::new(),
        };
        w.verified = vec![BTreeMap::new(); w.devs.len()];
        w.idle_due_ticks = vec![0; w.devs.len()];
        for i in 0..w.devs.len() {
            let mut db = Db::open_in_memory().expect("db");
            let c = Arc::clone(&w.devs[i].countdown);
            let h = Arc::clone(&w.devs[i].hooks);
            db.set_crash_hook(Some(Arc::new(move |_at| {
                h.fetch_add(1, Ordering::SeqCst);
                c.fetch_sub(1, Ordering::SeqCst) == 1
            })));
            w.devs[i].parked = Some(db);
            w.start(i);
        }
        if let Some((d, k)) = w.cfg.crash_at_hook {
            w.devs[d].hooks.store(0, Ordering::SeqCst);
            w.devs[d].countdown.store(k, Ordering::SeqCst);
        }
        w
    }

    /// Crash-hook calls device `d` made so far.
    pub fn hook_calls(&self, d: usize) -> u64 {
        self.devs[d].hooks.load(Ordering::SeqCst)
    }

    fn start(&mut self, i: usize) {
        let Some(db) = self.devs[i].parked.take() else { return };
        self.devs[i].incarnation += 1;
        let mut seed = Vec::new();
        seed.extend_from_slice(&self.seed.to_be_bytes());
        seed.push(i as u8);
        seed.extend_from_slice(&self.devs[i].incarnation.to_be_bytes());
        let keys = self.keys(i);
        // Crash hooks are disarmed while opening (the engine takes the database by value).
        self.devs[i].countdown.store(0, Ordering::SeqCst);
        match Engine::open(db, keys, engine_config(), DeterministicRandom::new(&seed)) {
            Ok(engine) => {
                self.devs[i].engine = Some(engine);
                let online = self.devs[i].online;
                self.feed(i, Input::Online(online));
            }
            Err(EngineError::Meta(tcore_meta::MetaError::InjectedCrash(_))) => {
                self.bump("crash_on_open");
                // The database is gone with the engine on a failed open: reopen it.
                self.violations.push("engine open consumed the database".into());
            }
            Err(e) => self.violations.push(format!("open failed: {e}")),
        }
    }

    fn crash(&mut self, i: usize) {
        if let Some(engine) = self.devs[i].engine.take() {
            self.devs[i].parked = Some(engine.into_db());
            self.devs[i].countdown.store(0, Ordering::SeqCst);
            self.bump("crashes");
            self.note(format!("crash d{i}"));
        }
    }

    fn handle(&mut self, i: usize, r: Result<Vec<Action>, EngineError>) {
        match r {
            Ok(actions) => {
                let inc = self.devs[i].incarnation;
                if actions.iter().any(|a| matches!(a, Action::DeleteBlobs { .. })) {
                    // Garbage collection is planned only while verification is settled.
                    let safe = self.devs[i].engine.as_ref().map(|e| e.deletion_safe());
                    if !matches!(safe, Some(Ok(true))) {
                        self.violations.push(format!(
                            "d{i} planned deletions while verification was not settled ({safe:?})"
                        ));
                    }
                }
                for a in actions {
                    let early = self.answer_early(i, &a);
                    self.inflight.push(Io { dev: i, incarnation: inc, action: a, early });
                }
            }
            Err(EngineError::Meta(tcore_meta::MetaError::InjectedCrash(at))) => {
                self.bump("crashes_in_tx");
                self.note(format!("crash in tx at {at} d{i}"));
                self.crash(i);
            }
            Err(e) => {
                self.violations.push(format!("engine error on d{i}: {e}"));
                self.crash(i);
            }
        }
    }

    /// The answer to a fetch or head request computed now, at sending (sometimes).
    fn answer_early(&mut self, i: usize, a: &Action) -> Option<Input> {
        if !matches!(a, Action::Fetch { .. } | Action::Head)
            || !self.rng.chance(self.cfg.early_answers)
        {
            return None;
        }
        if !self.reachable(i) || self.server.outage || self.rng.chance(self.cfg.request_fail) {
            return None; // not served now; delivered (or failed) normally later
        }
        self.bump("early_answers");
        Some(match a {
            Action::Fetch { after, limit } => {
                Input::Fetched(Ok(self.server.fetch(i, *after, *limit)))
            }
            _ => Input::HeadFetched(Ok(self.server.head(i))),
        })
    }

    fn feed(&mut self, i: usize, input: Input) {
        let now = self.now;
        let tick = matches!(input, Input::Tick);
        let Some(engine) = self.devs[i].engine.as_mut() else { return };
        let r = engine.step(input, now);
        self.handle(i, r);
        self.note_verified(i);
        if tick {
            self.watch_tick(i);
        }
    }

    /// Records the device's verified position; a hash it verified before must not change.
    fn note_verified(&mut self, i: usize) {
        if self.devs[i].restored {
            return; // a restored backup starts over from its older state
        }
        let Some(e) = self.devs[i].engine.as_ref() else { return };
        let c = e.db().conn();
        let (Ok(applied), Ok(head)) = (c.applied_seq(), c.chain_head()) else { return };
        if let Some(before) = self.verified[i].insert(applied, head)
            && before != head
        {
            self.violations.push(format!("d{i} changed its verified chain hash at {applied}"));
        }
    }

    fn arm_crash(&mut self, i: usize) {
        if self.cfg.mid_tx_crash > 0.0 && self.rng.chance(self.cfg.mid_tx_crash) {
            let n = self.rng.range(1, 25) as i64;
            self.devs[i].countdown.store(n, Ordering::SeqCst);
        }
    }

    // --- user model -------------------------------------------------------------------------

    fn local_nodes(&self, i: usize) -> Vec<(NodeId, NodeKind, bool)> {
        let Some(engine) = self.devs[i].engine.as_ref() else { return Vec::new() };
        let c = engine.db().conn();
        let mut st = c
            .prepare(
                "SELECT id, kind, trash IS NOT NULL FROM r_node WHERE id NOT IN (SELECT id FROM l_node) \
                 UNION ALL SELECT id, kind, trashed FROM l_node WHERE present = 1 ORDER BY 1",
            )
            .expect("query");
        st.query_map([], |r| {
            let id: Vec<u8> = r.get(0)?;
            let kind: i64 = r.get(1)?;
            let t: i64 = r.get(2)?;
            Ok((
                NodeId(id.try_into().unwrap_or([0; 16])),
                if kind == 1 { NodeKind::Folder } else { NodeKind::File },
                t != 0,
            ))
        })
        .expect("rows")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect")
    }

    /// Adoption of one of a few shared "uploads": the library root, the asset and the resource
    /// at derived ids, the same content on every device.
    fn photo_intents(&mut self, i: usize) -> Vec<Intent> {
        use tcore_meta::photo::{LIBRARY_NAME, LIBRARY_ROOT, derive_id};
        let k = self.rng.below(6);
        let asset = derive_id("sim/photo-asset", &[&k.to_be_bytes()]);
        let resource = derive_id("sim/photo-resource", &[&k.to_be_bytes()]);
        let known: BTreeSet<NodeId> = self.local_nodes(i).into_iter().map(|n| n.0).collect();
        let mut v = Vec::new();
        if !known.contains(&LIBRARY_ROOT) {
            v.push(Intent::CreateFolderAt {
                node: LIBRARY_ROOT,
                parent: NodeId::ROOT,
                name: LIBRARY_NAME.into(),
            });
        }
        if !known.contains(&asset) {
            v.push(Intent::CreateFolderAt {
                node: asset,
                parent: LIBRARY_ROOT,
                name: format!("asset-{k}"),
            });
            v.push(Intent::SetMeta {
                node: asset,
                key: "p.asset".into(),
                value: Some(vec![1, k as u8]),
            });
        }
        let content = FileContent::Small(
            (0..(k as u8 + 3)).map(|b| b.wrapping_mul(17).wrapping_add(k as u8)).collect(),
        );
        v.push(Intent::CreateFileAt {
            node: resource,
            parent: asset,
            name: "original".into(),
            content,
            modified_ms: 0,
        });
        v
    }

    fn random_intent(&mut self, i: usize) -> Vec<Intent> {
        if self.cfg.photo_races && self.rng.chance(0.3) {
            return self.photo_intents(i);
        }
        let nodes = self.local_nodes(i);
        let folders: Vec<NodeId> =
            nodes.iter().filter(|n| n.1 == NodeKind::Folder && !n.2).map(|n| n.0).collect();
        let files: Vec<NodeId> =
            nodes.iter().filter(|n| n.1 == NodeKind::File).map(|n| n.0).collect();
        let trashed: Vec<NodeId> = nodes.iter().filter(|n| n.2).map(|n| n.0).collect();
        let any: Vec<NodeId> = nodes.iter().filter(|n| !n.0.is_root()).map(|n| n.0).collect();
        let pick = |rng: &mut Rng, v: &[NodeId]| -> Option<NodeId> {
            if v.is_empty() { None } else { Some(v[rng.below(v.len() as u64) as usize]) }
        };
        let name = NAMES[self.rng.below(NAMES.len() as u64) as usize].to_owned();
        let parent = pick(&mut self.rng, &folders).unwrap_or(NodeId::ROOT);
        let content = |rng: &mut Rng, large: bool| -> FileContent {
            if large && rng.chance(0.3) {
                // The simulated box never encrypts, so the pinned digests are placeholders
                // (one per 16-byte block of the simulation's content parameters).
                let size = rng.range(0, 200);
                FileContent::Large {
                    path: "sim".into(),
                    size,
                    block_digests: vec![[0; 32]; size.div_ceil(16).max(1) as usize],
                    digest: [0; 32],
                }
            } else {
                let n = rng.below(40) as usize;
                FileContent::Small((0..n).map(|k| (k as u8).wrapping_mul(31)).collect())
            }
        };
        let large = self.cfg.large_files;
        let roll = self.rng.below(100);
        let one = match roll {
            0..=14 => Some(Intent::CreateFolder { parent, name }),
            15..=34 => {
                let content = content(&mut self.rng, large);
                let digest = with_digest(&content);
                Some(Intent::CreateFile { parent, name, content, modified_ms: self.now, digest })
            }
            35..=49 => pick(&mut self.rng, &files).map(|node| {
                let content = content(&mut self.rng, large);
                let digest = with_digest(&content);
                Intent::UpdateFile { node, content, modified_ms: self.now, digest }
            }),
            50..=59 => pick(&mut self.rng, &any).map(|node| Intent::Rename { node, name }),
            60..=71 => pick(&mut self.rng, &any).map(|node| Intent::Move {
                node,
                parent,
                name: if self.rng.chance(0.2) { Some(name) } else { None },
            }),
            72..=81 => pick(&mut self.rng, &any).map(|node| Intent::Trash { node }),
            82..=87 => pick(&mut self.rng, &trashed).map(|node| Intent::Restore { node }),
            88..=93 => pick(&mut self.rng, &trashed).map(|node| Intent::Delete { node }),
            94..=96 => pick(&mut self.rng, &any).map(|node| Intent::SetMeta {
                node,
                key: "fav".into(),
                value: if self.rng.chance(0.5) { Some(vec![1]) } else { None },
            }),
            _ => {
                // A small import batch (shares packs).
                let mut v = Vec::new();
                for _ in 0..self.rng.range(2, 5) {
                    let name = NAMES[self.rng.below(NAMES.len() as u64) as usize].to_owned();
                    let content = content(&mut self.rng, large);
                    let digest = with_digest(&content);
                    v.push(Intent::CreateFile {
                        parent,
                        name,
                        content,
                        modified_ms: self.now,
                        digest,
                    });
                }
                return v;
            }
        };
        one.into_iter().collect()
    }

    fn user_edit(&mut self, i: usize) {
        if self.devs[i].engine.is_none() {
            return;
        }
        let intents = self.random_intent(i);
        if intents.is_empty() {
            return;
        }
        self.arm_crash(i);
        let now = self.now;
        let engine = self.devs[i].engine.as_mut().expect("engine");
        match engine.submit_intents(intents, now) {
            Ok((results, actions)) => {
                for r in results {
                    match r {
                        Ok(acc) => {
                            self.bump("intents_accepted");
                            self.accepted_ops.push((i, acc.op_id));
                            if self.devs[i].backup.is_some() {
                                self.devs[i].accepted_since_backup.insert(*acc.op_id.as_bytes());
                            }
                            if let Some(v) = acc.version {
                                self.versions.push(AcceptedVersion {
                                    dev: i,
                                    op_id: acc.op_id,
                                    version: v,
                                });
                            }
                        }
                        Err(_) => self.bump("intents_rejected"),
                    }
                }
                self.handle(i, Ok(actions));
            }
            Err(e) => self.handle(i, Err(e)),
        }
    }

    // --- I/O --------------------------------------------------------------------------------

    fn reachable(&self, i: usize) -> bool {
        self.devs[i].online
    }

    fn deliver(&mut self, k: usize) {
        let io = self.inflight.swap_remove(k);
        let i = io.dev;
        if std::env::var("TDRIVE_SIM_TRACE").is_ok() {
            let what = match &io.action {
                Action::Upload { path, .. } => format!("upload {path}"),
                Action::WriteCheckpoint { revision, leases, .. } => {
                    format!(
                        "write cp rev {revision} leases {:?}",
                        leases
                            .iter()
                            .map(|b| tcore_meta::sealed::id_hex(b.as_bytes())[..8].to_owned())
                            .collect::<Vec<_>>()
                    )
                }
                Action::DeleteBlobs { paths } => format!("delete {paths:?}"),
                Action::Submit { ops, .. } => format!("submit {} ops", ops.len()),
                Action::ReadCheckpoints => "read cps".into(),
                Action::ListBlobs { after, .. } => format!("list after {after:?}"),
                Action::Head => "head".into(),
                Action::Fetch { after, .. } => format!("fetch after {after}"),
                other => format!("{:?}", std::mem::discriminant(other)),
            };
            let inc =
                if io.incarnation == self.devs[i].incarnation { "" } else { " (dead incarnation)" };
            self.note(format!(
                "d{i} deliver {what}{inc} head={}",
                self.server.branches[0].log.len()
            ));
        }
        let fail = !self.reachable(i) || self.rng.chance(self.cfg.request_fail);
        let lose = self.rng.chance(self.cfg.response_loss);
        let now = self.now;
        let unavailable = || TransportError::Unavailable("sim".into());
        let sfail = || StorageFailure("sim".into());
        let server_down = self.server.outage;
        let box_down = self.boxs.outage;
        let input = match io.action {
            _ if io.early.is_some() => {
                let early = io.early.expect("early answer");
                match early {
                    Input::Fetched(_) if lose => Input::Fetched(Err(unavailable())),
                    Input::HeadFetched(_) if lose => Input::HeadFetched(Err(unavailable())),
                    other => other,
                }
            }
            Action::Fetch { after, limit } => {
                if fail || server_down {
                    Input::Fetched(Err(unavailable()))
                } else {
                    Input::Fetched(Ok(self.server.fetch(i, after, limit)))
                }
            }
            Action::Head => {
                if fail || server_down {
                    Input::HeadFetched(Err(unavailable()))
                } else {
                    Input::HeadFetched(Ok(self.server.head(i)))
                }
            }
            Action::Submit { batch, ops } => {
                if fail || server_down {
                    Input::Submitted { batch, result: Err(unavailable()) }
                } else {
                    let device = self.devs[i].id;
                    let lies_before = self.server.lies;
                    let mut r = self.server.submit(i, device, &ops, now);
                    if self.rng.chance(self.cfg.duplicate_submit) {
                        self.bump("duplicate_submits");
                        r = self.server.submit(i, device, &ops, now);
                    }
                    self.bump("submits");
                    let alive =
                        io.incarnation == self.devs[i].incarnation && self.devs[i].engine.is_some();
                    if !lose && alive && self.server.lies > lies_before {
                        // A lying answer that actually reaches a running engine.
                        self.bump("lies_delivered");
                    }
                    if lose {
                        Input::Submitted { batch, result: Err(unavailable()) }
                    } else {
                        Input::Submitted { batch, result: r }
                    }
                }
            }
            Action::Upload { blob, path, source } => {
                if fail || box_down {
                    Input::Uploaded { blob, result: Err(sfail()) }
                } else {
                    let (bytes, size, sha) = match source {
                        UploadSource::Pack(b) => {
                            let sha = hash::sha256(&[&b]);
                            let n = b.len() as u64;
                            (b, n, sha)
                        }
                        UploadSource::Segment(spec) => (
                            blob.as_bytes().to_vec(),
                            spec.ciphertext_len,
                            hash::sha256(&[blob.as_bytes()]),
                        ),
                    };
                    self.boxs.objects.insert(path, (bytes, now));
                    self.bump("uploads");
                    if lose {
                        Input::Uploaded { blob, result: Err(sfail()) }
                    } else {
                        Input::Uploaded { blob, result: Ok((sha, size)) }
                    }
                }
            }
            Action::WriteCheckpoint { device, path, bytes, revision, leases } => {
                if fail || box_down {
                    Input::CheckpointWritten { device, revision, leases, result: Err(sfail()) }
                } else {
                    self.boxs.objects.insert(path, (bytes, now));
                    if lose {
                        Input::CheckpointWritten { device, revision, leases, result: Err(sfail()) }
                    } else {
                        Input::CheckpointWritten { device, revision, leases, result: Ok(()) }
                    }
                }
            }
            Action::ReadCheckpoints => {
                if fail || box_down {
                    Input::CheckpointsRead(Err(sfail()))
                } else {
                    let files = self
                        .boxs
                        .objects
                        .iter()
                        .filter_map(|(p, (b, _))| {
                            p.strip_prefix("meta/heads/").map(|n| (n.to_owned(), b.clone()))
                        })
                        .collect();
                    Input::CheckpointsRead(Ok(files))
                }
            }
            Action::WriteSnapshot { path, bytes, seq, locator } => {
                if fail || box_down {
                    Input::SnapshotWritten { seq, locator, result: Err(sfail()) }
                } else {
                    self.boxs.objects.insert(path, (bytes, now));
                    self.bump("snapshots");
                    Input::SnapshotWritten { seq, locator, result: Ok(()) }
                }
            }
            Action::RegisterSnapshot { seq, locator } => {
                if fail || server_down {
                    Input::SnapshotRegistered(Err(unavailable()))
                } else {
                    Input::SnapshotRegistered(self.server.register_snapshot(i, seq, &locator, now))
                }
            }
            Action::ReadSnapshot { min_seq } => {
                if fail || box_down {
                    Input::SnapshotRead(Err(sfail()))
                } else {
                    let best = self
                        .boxs
                        .objects
                        .iter()
                        .filter_map(|(p, (b, _))| {
                            let name = p.strip_prefix("meta/")?;
                            let (seq, obj) = parse_snapshot_name(name)?;
                            (seq >= min_seq).then(|| (seq, obj, b.clone()))
                        })
                        .max_by_key(|x| x.0);
                    self.bump("snapshot_reads");
                    Input::SnapshotRead(Ok(best))
                }
            }
            Action::ListBlobs { after, max_units } => {
                if fail || box_down {
                    Input::BlobsListed(Err(sfail()))
                } else {
                    // As the driver lists: units `blobs/<ab>` and `packs/<ab>` in byte order
                    // after `after`, a bounded number per step; the metadata at the end.
                    let unit_of = |p: &str| -> Option<String> {
                        let mut parts = p.split('/');
                        let top = parts.next()?;
                        let dir = parts.next()?;
                        parts.next()?;
                        (top == "blobs" || top == "packs").then(|| format!("{top}/{dir}"))
                    };
                    let mut units: Vec<String> =
                        self.boxs.objects.keys().filter_map(|p| unit_of(p)).collect();
                    units.sort();
                    units.dedup();
                    units.retain(|u| after.as_deref().is_none_or(|a| u.as_str() > a));
                    let take: Vec<String> =
                        units.iter().take(max_units.max(1) as usize).cloned().collect();
                    let blobs = self
                        .boxs
                        .objects
                        .iter()
                        .filter(|(p, _)| unit_of(p).is_some_and(|u| take.contains(&u)))
                        .map(|(p, (_, t))| ListedBlob { path: p.clone(), modified_ms: Some(*t) })
                        .collect();
                    let done = units.len() <= take.len();
                    let metadata = if done {
                        self.boxs
                            .objects
                            .iter()
                            .filter(|(p, _)| {
                                p.starts_with("meta/snapshot-") || p.starts_with("meta/heads/")
                            })
                            .map(|(p, (_, t))| ListedBlob {
                                path: p.clone(),
                                modified_ms: Some(*t),
                            })
                            .collect()
                    } else {
                        Vec::new()
                    };
                    self.bump("gc_list_steps");
                    Input::BlobsListed(Ok(ListedPage {
                        blobs,
                        last_unit: take.last().cloned(),
                        done,
                        metadata,
                        yielded: false,
                    }))
                }
            }
            Action::DeleteBlobs { paths } => {
                let alive = io.incarnation == self.devs[i].incarnation;
                let unsettled = alive
                    && self.devs[i]
                        .engine
                        .as_ref()
                        .is_some_and(|e| !e.deletion_safe().unwrap_or(false));
                if unsettled {
                    // The driver re-checks before deleting: a collection planned before a halt,
                    // a compaction claim or an import deletes nothing after it.
                    self.bump("gc_paused_unsettled");
                    Input::BlobsDeleted(Err(StorageFailure(tcore_sync::DELETION_PAUSED.into())))
                } else if fail || box_down {
                    Input::BlobsDeleted(Err(sfail()))
                } else {
                    for p in &paths {
                        self.gc_check(i, p);
                        if self.boxs.objects.remove(p).is_some() {
                            self.boxs.deleted.insert(p.clone());
                            self.bump("gc_deleted");
                        }
                    }
                    Input::BlobsDeleted(Ok(()))
                }
            }
        };
        if io.incarnation != self.devs[i].incarnation || self.devs[i].engine.is_none() {
            self.bump("results_to_dead_incarnation");
            return;
        }
        self.arm_crash(i);
        self.feed(i, input);
    }

    /// A blob about to be deleted must not be referenced by the log, by any device's verified
    /// tree, or by any device's outbox.
    fn gc_check(&mut self, by: usize, path: &str) {
        let Some(blob) = blob_of_path(path) else { return };
        let keys = self.oracle_keys();
        let log = self.server.branches[0].log.clone();
        if let Err(e) = self.oracle.catch_up(&log, &keys) {
            self.violations.push(e);
        }
        if self.oracle.tree.blob_refs.contains_key(&blob) {
            self.violations.push(format!("GC on d{by} deleted {path}, referenced by the log"));
        }
        // Nor by the verified remote tree of any device the collector knows (it has read that
        // device's checkpoint), whatever history the device holds (a branch of a fork, a third
        // view, halted or not). A branch no device holds any more (its devices moved to the other
        // branch's snapshot) is not protected: nobody can lose content through it. A device
        // without a checkpoint holds no position the collector could wait for (a halted
        // device that never wrote one is simply behind). Restored backups are skipped (their
        // view is older than their own checkpoints on the box, which the collector relied on).
        let known: BTreeSet<DeviceId> = self.devs[by]
            .engine
            .as_ref()
            .map(|e| {
                let c = e.db().conn();
                c.cp_devices()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|d| c.cp_seen(*d).ok().flatten().is_some_and(|s| !s.retired))
                    .collect()
            })
            .unwrap_or_default();
        for j in 0..self.devs.len() {
            if self.devs[j].restored || !known.contains(&self.devs[j].id) {
                continue;
            }
            let db = self.devs[j].engine.as_ref().map(Engine::db).or(self.devs[j].parked.as_ref());
            let Some(db) = db else { continue };
            match export_tree(db.conn()) {
                Ok(t) if t.blob_refs.contains_key(&blob) => {
                    let halt = db.conn().halted().ok().flatten().map(|h| h.code);
                    let mut why = format!(" (d{j} applied {:?}", db.conn().applied_seq().ok());
                    if let Some(e) = self.devs[by].engine.as_ref() {
                        let c = e.db().conn();
                        let _ = write!(
                            why,
                            "; d{by}: applied {:?}, import {:?}, record {:?}; checkpoints",
                            c.applied_seq().ok(),
                            c.import_seq().ok(),
                            c.blob_record(blob).ok()
                        );
                        for d in c.cp_devices().unwrap_or_default() {
                            if let Ok(Some(seen)) = c.cp_seen(d) {
                                let who = self.devs.iter().position(|x| x.id == d);
                                let _ =
                                    write!(why, " d{who:?}@{} retired {}", seen.seq, seen.retired);
                            }
                        }
                    }
                    why.push(')');
                    self.violations.push(format!("GC on d{by} deleted {path}, referenced by d{j}'s verified tree (halt {halt:?}){why}"));
                }
                Ok(_) => {}
                Err(e) => self.violations.push(format!("d{j} tree: {e}")),
            }
        }
        for (j, d) in self.devs.iter().enumerate() {
            let db = d.engine.as_ref().map(Engine::db).or(d.parked.as_ref());
            let Some(db) = db else { continue };
            for row in db.conn().outbox().unwrap_or_default() {
                // An op already in the log is covered by the log check above (a resubmission is
                // a duplicate that adds no reference); only ops still to be submitted matter.
                if self.server.branches.iter().any(|b| b.by_id.contains_key(row.op_id.as_bytes()))
                    || self.oracle.by_op.contains_key(row.op_id.as_bytes())
                {
                    continue;
                }
                if row.op.version().is_some_and(|v| v.content.blobs().contains(&blob)) {
                    self.violations
                        .push(format!("GC on d{by} deleted {path}, needed by an op of d{j}"));
                }
            }
        }
    }

    // --- scheduler --------------------------------------------------------------------------

    fn step(&mut self) {
        self.now += self.rng.below(2_000);
        let n = self.devs.len() as u64;
        let i = self.rng.below(n) as usize;
        // Devices come back from offline periods.
        for d in 0..self.devs.len() {
            if !self.devs[d].online && self.now >= self.devs[d].offline_until {
                self.devs[d].online = true;
                self.feed(d, Input::Online(true));
            }
        }
        let weights: [u64; 9] = [
            if self.inflight.is_empty() { 0 } else { 45 },
            22,
            12,
            self.cfg.crash_weight,
            if self.devs.iter().any(|d| d.engine.is_none()) { 6 } else { 0 },
            self.cfg.offline_weight,
            self.cfg.outage_weight,
            2,
            if self.cfg.backup_restore { 1 } else { 0 },
        ];
        let total: u64 = weights.iter().sum();
        let mut roll = self.rng.below(total);
        let mut event = 0;
        for (k, w) in weights.iter().enumerate() {
            if roll < *w {
                event = k;
                break;
            }
            roll -= w;
        }
        match event {
            0 => {
                let k = self.rng.below(self.inflight.len() as u64) as usize;
                self.deliver(k);
            }
            1 => self.user_edit(i),
            2 => {
                self.now += self.rng.below(60_000);
                if self.rng.chance(0.05) {
                    self.now += self.rng.range(
                        3_600_000,
                        if self.cfg.long_offline { 3 * 86_400_000 } else { 6 * 3_600_000 },
                    );
                    self.bump("time_jumps");
                }
                if self.cfg.compaction {
                    self.server.compact(self.now, 3_600_000, 6 * 3_600_000);
                }
                self.arm_crash(i);
                self.feed(i, Input::Tick);
            }
            3 => self.crash(i),
            4 => {
                let down: Vec<usize> =
                    (0..self.devs.len()).filter(|d| self.devs[*d].engine.is_none()).collect();
                let d = down[self.rng.below(down.len() as u64) as usize];
                self.start(d);
            }
            5 => {
                if self.devs[i].online {
                    let span = if self.cfg.long_offline && self.rng.chance(0.3) {
                        self.rng.range(86_400_000, 4 * 86_400_000)
                    } else {
                        self.rng.range(1_000, 600_000)
                    };
                    self.devs[i].online = false;
                    self.devs[i].offline_until = self.now + span;
                    self.bump("partitions");
                    self.feed(i, Input::Online(false));
                }
            }
            6 => {
                if self.rng.chance(0.5) {
                    self.server.outage = !self.server.outage;
                } else {
                    self.boxs.outage = !self.boxs.outage;
                }
                self.bump("outages");
            }
            7 => {
                let head = self.server.branch(i).log.len() as u64;
                self.feed(i, Input::HeadHint(head));
                self.feed(i, Input::HeadHint(head));
            }
            _ => self.backup_or_restore(i),
        }
    }

    /// Watchdog, after every tick: a device with changes it should be sending
    /// (`Engine::submission_due`: not halted, online, no back-off, a sendable outbox row), with
    /// the server and the box up, may not sit with nothing at all in flight for three ticks in a
    /// row — that is a missed wake-up (the app integration loop once saw changes wait for over
    /// 30 s while connected).
    fn watch_tick(&mut self, d: usize) {
        let inc = self.devs[d].incarnation;
        let busy = self.inflight.iter().any(|io| io.dev == d && io.incarnation == inc);
        let due = !busy
            && self.devs[d].online
            && !self.server.outage
            && !self.boxs.outage
            && self.devs[d]
                .engine
                .as_ref()
                .is_some_and(|e| e.submission_due(self.now).unwrap_or(false));
        if !due {
            self.idle_due_ticks[d] = 0;
            return;
        }
        self.idle_due_ticks[d] += 1;
        if self.idle_due_ticks[d] >= 3 {
            self.violations.push(format!(
                "d{d} stalled: changes to send, nothing in flight, online, server and box up, no back-off, {} ticks",
                self.idle_due_ticks[d]
            ));
            self.idle_due_ticks[d] = 0;
        }
    }

    fn backup_or_restore(&mut self, i: usize) {
        if self.devs[i].restored {
            return;
        }
        if self.devs[i].backup.is_none() {
            let Some(engine) = self.devs[i].engine.as_ref() else { return };
            let mut copy = Db::open_in_memory().expect("db");
            engine.db().backup_to(&mut copy).expect("backup");
            self.devs[i].backup = Some(copy);
            self.bump("backups");
        } else {
            // Restore the device's local state from the older copy. Requests the device sent
            // before are long gone by the time a backup is restored.
            self.crash(i);
            self.inflight.retain(|io| io.dev != i);
            let mut copy = self.devs[i].backup.take().expect("backup");
            let c = Arc::clone(&self.devs[i].countdown);
            copy.set_crash_hook(Some(Arc::new(move |_at| c.fetch_sub(1, Ordering::SeqCst) == 1)));
            self.devs[i].parked = Some(copy);
            self.devs[i].restored = true;
            self.bump("restores");
            self.note(format!("restore d{i} from backup"));
        }
    }

    /// Ends faults and runs until nothing is in flight and every device is caught up and idle.
    fn quiesce(&mut self) -> Result<(), String> {
        self.server.outage = false;
        self.boxs.outage = false;
        for d in 0..self.devs.len() {
            self.devs[d].countdown.store(0, Ordering::SeqCst);
            self.devs[d].online = true;
            if self.devs[d].engine.is_none() {
                self.start(d);
            }
            self.feed(d, Input::Online(true));
        }
        self.cfg.request_fail = 0.0;
        self.cfg.response_loss = 0.0;
        self.cfg.mid_tx_crash = 0.0;
        for round in 0..1_500 {
            let mut delivered = 0u32;
            while !self.inflight.is_empty() {
                let k = self.rng.below(self.inflight.len() as u64) as usize;
                self.deliver(k);
                delivered += 1;
                if delivered > 20_000 {
                    return Err(format!(
                        "livelock: endless actions; trace tail:\n{}",
                        self.trace.join("\n")
                    ));
                }
            }
            if round > 3 && self.settled()? {
                return Ok(());
            }
            self.now += 61_000;
            for d in 0..self.devs.len() {
                if round % 50 == 49 {
                    if let Some(e) = self.devs[d].engine.as_mut() {
                        e.force_checkpoint_round();
                    }
                }
                self.feed(d, Input::Tick);
            }
        }
        Err(format!("no quiescence; trace tail:\n{}", self.trace.join("\n")))
    }

    fn settled(&self) -> Result<bool, String> {
        for (i, d) in self.devs.iter().enumerate() {
            let Some(e) = d.engine.as_ref() else { return Ok(false) };
            let c = e.db().conn();
            if c.halted().map_err(|x| x.to_string())?.is_some() {
                continue;
            }
            // The head as this device is served it (attacks change it).
            let head = self.server.view(i).last().map_or(0, |o| o.seq);
            if e.in_flight()
                || !e.session_ready()
                || !c.outbox().map_err(|x| x.to_string())?.is_empty()
                || c.applied_seq().map_err(|x| x.to_string())? < head
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    // --- invariants -------------------------------------------------------------------------

    fn device_tree(&self, i: usize) -> Result<MemTree, String> {
        let e = self.devs[i].engine.as_ref().ok_or("device down")?;
        export_tree(e.db().conn()).map_err(|x| x.to_string())
    }

    fn check_honest(&mut self) -> Result<(), String> {
        let keys = self.oracle_keys();
        let log = self.server.branches[0].log.clone();
        self.oracle.catch_up(&log, &keys)?;
        check_tree(&self.oracle.tree).map_err(|e| format!("oracle tree: {e}"))?;
        let oracle_hash = tree_hash(&self.oracle.tree);
        for i in 0..self.devs.len() {
            let e = self.devs[i].engine.as_ref().ok_or("device down at the end")?;
            let c = e.db().conn();
            if let Some(h) = c.halted().map_err(|x| x.to_string())? {
                if self.devs[i].restored
                    && matches!(h.code.as_str(), "local_state_rolled_back" | "own_op_mismatch")
                {
                    continue;
                }
                return Err(format!(
                    "d{i} halted against an honest server: {} ({})",
                    h.code, h.message
                ));
            }
            if c.applied_seq().map_err(|x| x.to_string())? != log.len() as u64 {
                return Err(format!("d{i} did not catch up"));
            }
            if c.chain_head().map_err(|x| x.to_string())? != self.oracle.chain {
                return Err(format!("d{i} chain differs"));
            }
            let t = self.device_tree(i)?;
            if tree_hash(&t) != oracle_hash {
                return Err(format!("d{i} tree differs from the oracle"));
            }
            let overlay: i64 = c
                .query_row("SELECT count(*) FROM l_node", [], |r| r.get(0))
                .map_err(|x| x.to_string())?;
            if overlay != 0 {
                return Err(format!("d{i} local view differs with an empty outbox"));
            }
        }
        // Every accepted change is in the log exactly once, or still in the outbox of a device
        // that stopped (halted after detecting its own rollback: kept locally, user warned).
        for (i, op) in &self.accepted_ops {
            if self.devs[*i].restored && self.devs[*i].accepted_since_backup.contains(op.as_bytes())
            {
                continue;
            }
            let n = self.oracle.occurrences.get(op.as_bytes()).copied().unwrap_or(0);
            if n == 0 {
                let e = self.devs[*i].engine.as_ref().ok_or("device down")?;
                let c = e.db().conn();
                let kept = c.halted().map_err(|x| x.to_string())?.is_some()
                    && c.outbox().map_err(|x| x.to_string())?.iter().any(|r| r.op_id == *op);
                if kept {
                    continue;
                }
            }
            if n != 1 {
                return Err(format!("accepted op of d{i} appears {n} times in the log"));
            }
        }
        self.check_versions()?;
        // Every referenced blob exists.
        for blob in self.oracle.tree.blob_refs.keys() {
            let h = tcore_meta::sealed::id_hex(blob.as_bytes());
            let present =
                self.boxs.objects.keys().any(|p| p.ends_with(&h) && !p.ends_with(".part"));
            if !present {
                return Err(format!("referenced blob {h} is missing on the box"));
            }
        }
        Ok(())
    }

    /// No acknowledged data is lost: every accepted file version exists, or was removed by a
    /// deletion its author had seen, or was dropped because its author had seen the deletion.
    fn check_versions(&self) -> Result<(), String> {
        let mut present: BTreeSet<tcore_crypto::FileId> = BTreeSet::new();
        for vs in self.oracle.tree.versions.values() {
            for v in vs {
                present.insert(v.version.id);
            }
        }
        for v in &self.versions {
            if present.contains(&v.version) {
                continue;
            }
            if self.devs[v.dev].restored
                && self.devs[v.dev].accepted_since_backup.contains(v.op_id.as_bytes())
            {
                continue;
            }
            let Some(info) = self.oracle.by_op.get(v.op_id.as_bytes()) else {
                // Checked above: then it is kept in a halted device's outbox.
                continue;
            };
            let seen =
                |by: &OpInfo, s: Stamp| s.seen_by(by.base_seq, by.stamp.device, by.stamp.counter);
            let node = info.op.node();
            // A create at a derived id that existed already: the same content (one gateway
            // upload adopted twice), kept by the first create.
            let mut explained = self.oracle.duplicates.contains(&v.version) && self.cfg.photo_races;
            if let Some(d) = self.oracle.removed.get(&v.version) {
                // Deleted by a permanent delete: its author must have seen the version.
                explained = self.oracle.by_seq.get(&d.seq).is_some_and(|del| seen(del, info.stamp));
            }
            if let Some(t) = self.oracle.dropped.get(&v.version) {
                // Dropped: its own author had seen the deletion.
                explained |= seen(info, *t);
            }
            if !explained {
                let tomb = self.oracle.tree.tomb(node).ok().flatten();
                let del = tomb.as_ref().and_then(|t| self.oracle.by_seq.get(&t.deleted.seq));
                let live = self.oracle.tree.node(node).ok().flatten();
                return Err(format!(
                    "version of {:?} by d{} ({}) is lost without a deletion that saw it\n  op stamp {:?} base {}\n  tomb {:?}\n  deleting op {:?}\n  live {:?}",
                    node,
                    v.dev,
                    info.op.kind(),
                    info.stamp,
                    info.base_seq,
                    tomb,
                    del.map(|d| (d.stamp, d.base_seq, d.op.kind())),
                    live,
                ));
            }
        }
        Ok(())
    }

    fn check_adversarial(&mut self) -> Result<(), String> {
        let attack = self.server.attack.as_ref().map(|a| (a.kind, a.victim)).ok_or("no attack")?;
        let keys = self.oracle_keys();
        let log = self.server.branches[0].log.clone();
        self.oracle.catch_up(&log, &keys)?;
        // Honest chain hashes of branch 0 for comparison.
        let mut honest = vec![tcore_format::oplog::genesis(&self.account)];
        for o in &log {
            let prev = *honest.last().expect("genesis");
            honest.push(tcore_format::oplog::next(&prev, o.seq, &o.op_id, &o.payload));
        }
        let mut branch1 = Vec::new();
        if self.server.branches.len() > 1 {
            branch1.push(tcore_format::oplog::genesis(&self.account));
            for o in &self.server.branches[1].log {
                let prev = *branch1.last().expect("genesis");
                branch1.push(tcore_format::oplog::next(&prev, o.seq, &o.op_id, &o.payload));
            }
        }
        let mut halted_any = false;
        let mut fork_views = 0u64;
        for i in 0..self.devs.len() {
            let e = self.devs[i].engine.as_ref().ok_or("device down at the end")?;
            let c = e.db().conn();
            let applied = c.applied_seq().map_err(|x| x.to_string())? as usize;
            let chain = c.chain_head().map_err(|x| x.to_string())?;
            let on_main = honest.get(applied) == Some(&chain);
            let on_branch = branch1.get(applied) == Some(&chain);
            if let Some(h) = c.halted().map_err(|x| x.to_string())? {
                halted_any = true;
                if !attack.0.accepted_codes().contains(&h.code.as_str()) {
                    return Err(format!(
                        "d{i} halted with {} ({}) under {:?}",
                        h.code, h.message, attack.0
                    ));
                }
            }
            let fork_view = attack.0 == Attack::ForkCompaction
                && !on_main
                && !on_branch
                && self.own_ops_after_import(i, applied, &[&honest, &branch1])?;
            fork_views += u64::from(fork_view);
            if !on_main
                && !(matches!(attack.0, Attack::Fork | Attack::ForkCompaction) && on_branch)
                && !fork_view
            {
                // A history that is neither the server's real log nor a branch of a fork.
                if !(matches!(attack.0, Attack::Replay | Attack::Reorder | Attack::DropRenumber)
                    && i == attack.1)
                {
                    let halt = c.halted().map_err(|x| x.to_string())?.map(|h| h.code);
                    let import = c.import_seq().map_err(|x| x.to_string())?;
                    // Per position: M main log, B branch 1, = both, ? neither, . unknown; then
                    // the author of the op the device's own branch holds there.
                    let view = tcore_meta::db::ChainOf(c);
                    let own = &self.server.branch(i).log;
                    let mut map = String::new();
                    for p in 1..=applied {
                        let h = tcore_meta::verify::ChainView::chain_hash(&view, p as u64)
                            .map_err(|x| x.to_string())?;
                        let ch = match h {
                            None => '.',
                            Some(h) => {
                                match (honest.get(p) == Some(&h), branch1.get(p) == Some(&h)) {
                                    (true, true) => '=',
                                    (true, false) => 'M',
                                    (false, true) => 'B',
                                    (false, false) => '?',
                                }
                            }
                        };
                        let author = own
                            .get(p - 1)
                            .and_then(|o| self.devs.iter().position(|d| d.id == o.device));
                        let _ =
                            write!(map, "{p}{ch}{} ", author.map_or("-".into(), |a| a.to_string()));
                    }
                    let halts: Vec<String> = (0..self.devs.len())
                        .map(|j| {
                            let e = self.devs[j].engine.as_ref().expect("up");
                            let h = e.db().conn().halted().ok().flatten().map(|h| h.code);
                            format!("d{j}:{h:?}@{}", e.db().conn().applied_seq().unwrap_or(0))
                        })
                        .collect();
                    return Err(format!(
                        "d{i} accepted a history that is not the log (applied {applied}, snapshot import at {import}, halt {halt:?}); \
                         branch lengths {:?}; halts {halts:?}; map {map}",
                        self.server.branches.iter().map(|b| b.log.len()).collect::<Vec<_>>()
                    ));
                }
                // The victim of a renumbering attack may have accepted a consistent lie (which
                // is undetectable by itself); it must then not be the only story: it must be
                // halted, or the final checkpoint round must have caught it on some device.
            }
            if c.halted().map_err(|x| x.to_string())?.is_none() {
                let t = self.device_tree(i)?;
                check_tree(&t).map_err(|x| format!("d{i}: {x}"))?;
            }
        }
        if fork_views > 0 {
            *self.stats.entry("fork_views").or_insert(0) += fork_views;
        }
        self.check_verified_history()?;
        self.check_head_checkpoints()?;
        // An attack the victim was exposed to must be detected by someone, unless it never
        // touched any device's view (trigger beyond the log).
        let exposed = self.attack_exposed();
        if exposed && !halted_any {
            return Err(format!("{:?} against d{} went undetected", attack.0, attack.1));
        }
        Ok(())
    }

    /// Whether device `i` holds a third view of a fork: one branch's history through the
    /// snapshot it imported, followed only by its own later ops (the server put them after
    /// that snapshot; it can build this view without any compaction claim by serving the
    /// branch's ops and then the device's own). Any other op after the import, any op of
    /// another device, or any disagreement with the branch before it, is not such a view.
    fn own_ops_after_import(
        &self,
        i: usize,
        applied: usize,
        branches: &[&Vec<[u8; 32]>],
    ) -> Result<bool, String> {
        let engine = self.devs[i].engine.as_ref().ok_or("device down")?;
        let c = engine.db().conn();
        let import = c.import_seq().map_err(|x| x.to_string())? as usize;
        if import == 0 || import > applied {
            return Ok(false);
        }
        let view = tcore_meta::db::ChainOf(c);
        let hash_at = |p: usize| {
            tcore_meta::verify::ChainView::chain_hash(&view, p as u64).map_err(|x| x.to_string())
        };
        let Some(at_import) = hash_at(import)? else { return Ok(false) };
        let Some(base) = branches.iter().find(|b| b.get(import) == Some(&at_import)) else {
            return Ok(false);
        };
        for p in 1..import {
            if let Some(mine) = hash_at(p)?
                && base.get(p) != Some(&mine)
            {
                return Ok(false);
            }
        }
        let own = &self.server.branch(i).log;
        let mut chain = at_import;
        for p in import + 1..=applied {
            let Some(o) = own.get(p - 1) else { return Ok(false) };
            if o.device != self.devs[i].id {
                return Ok(false);
            }
            chain = tcore_format::oplog::next(&chain, o.seq, &o.op_id, &o.payload);
            if hash_at(p)?.is_some_and(|mine| mine != chain) {
                return Ok(false);
            }
        }
        Ok(c.chain_head().map_err(|x| x.to_string())? == chain)
    }

    /// No device changed a chain hash it had verified (see `note_verified`).
    fn check_verified_history(&self) -> Result<(), String> {
        for (i, seen) in self.verified.iter().enumerate() {
            if self.devs[i].restored {
                continue;
            }
            let Some(e) = self.devs[i].engine.as_ref() else { continue };
            let view = tcore_meta::db::ChainOf(e.db().conn());
            for (seq, h) in seen {
                if let Some(now) = tcore_meta::verify::ChainView::chain_hash(&view, *seq)
                    .map_err(|x| x.to_string())?
                    && now != *h
                {
                    return Err(format!(
                        "d{i} holds another chain hash at {seq} than it verified there"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Every device that is not halted agrees with every head checkpoint on the box at each
    /// position both know: it stays on a history consistent with them, or it stopped.
    fn check_head_checkpoints(&mut self) -> Result<(), String> {
        let keys = self.oracle_keys();
        let mut newest: BTreeMap<DeviceId, (u64, Vec<u8>)> = BTreeMap::new();
        for (path, (bytes, _)) in &self.boxs.objects {
            let Some(name) = path.rsplit('/').next() else { continue };
            if let Some((device, revision)) = tcore_meta::sealed::parse_checkpoint_name(name)
                && path.starts_with("meta/heads/")
                && newest.get(&device).is_none_or(|(r, _)| revision > *r)
            {
                newest.insert(device, (revision, bytes.clone()));
            }
        }
        let mut checked = 0u64;
        for i in 0..self.devs.len() {
            let Some(e) = self.devs[i].engine.as_ref() else { continue };
            let c = e.db().conn();
            if c.halted().map_err(|x| x.to_string())?.is_some() {
                continue;
            }
            let applied = c.applied_seq().map_err(|x| x.to_string())?;
            let view = tcore_meta::db::ChainOf(c);
            for (device, (_, bytes)) in &newest {
                let cp = tcore_meta::sealed::Checkpoint::open(
                    keys.metadata(),
                    keys.account,
                    *device,
                    bytes,
                )
                .map_err(|x| format!("checkpoint of {device:?}: {x}"))?;
                if cp.seq > applied {
                    continue;
                }
                if let Some(mine) = tcore_meta::verify::ChainView::chain_hash(&view, cp.seq)
                    .map_err(|x| x.to_string())?
                {
                    checked += 1;
                    if mine != cp.chain {
                        return Err(format!(
                            "d{i} is not halted but disagrees with a head checkpoint at {}",
                            cp.seq
                        ));
                    }
                }
            }
        }
        *self.stats.entry("head_checkpoints_checked").or_insert(0) += checked;
        let dups = self.oracle.duplicates.len() as u64;
        self.stats.insert("photo_duplicate_creates", dups);
        Ok(())
    }

    fn attack_exposed(&self) -> bool {
        let Some(a) = &self.server.attack else { return false };
        let len = self.server.branches[0].log.len() as u64;
        match a.kind {
            Attack::Fork | Attack::ForkCompaction => {
                // Exposed if both branches grew past the fork point (histories differ).
                a.forked
                    && self.server.branches.len() > 1
                    && self.server.branches[0].log.len() as u64 > a.trigger
                    && self.server.branches[1].log.len() as u64 > a.trigger
            }
            // Exposed once a lying answer reached the victim's running engine.
            Attack::LieAck => self.stats.get("lies_delivered").copied().unwrap_or(0) > 0,
            Attack::Reorder => len > a.trigger + 1,
            _ => len > a.trigger + 1,
        }
    }

    /// Runs one seed.
    pub fn run(seed: u64, cfg: SimConfig) -> Result<Report, String> {
        let adversarial = cfg.attack.is_some();
        let mut w = Self::new(seed, cfg);
        for _ in 0..w.cfg.steps {
            w.step();
            if !w.violations.is_empty() {
                break;
            }
        }
        let fail = |w: &Self, msg: String| -> String {
            let mut s = format!("seed {} ({:?}): {msg}\n", w.seed, w.cfg.attack);
            let _ = writeln!(s, "stats: {:?}", w.stats);
            let keep = if std::env::var("TDRIVE_SIM_TRACE").is_ok() { usize::MAX } else { 30 };
            let _ = writeln!(
                s,
                "trace tail:\n{}",
                w.trace.iter().rev().take(keep).rev().cloned().collect::<Vec<_>>().join("\n")
            );
            s
        };
        if let Some(v) = w.violations.first().cloned() {
            return Err(fail(&w, v));
        }
        if let Err(e) = w.quiesce() {
            if !adversarial {
                return Err(fail(&w, e));
            }
        }
        if !w.violations.is_empty() {
            return Err(fail(&w, w.violations[0].clone()));
        }
        if adversarial {
            // Final verification round: every device writes and reads checkpoints.
            for d in 0..w.devs.len() {
                if let Some(e) = w.devs[d].engine.as_mut() {
                    e.force_checkpoint_round();
                }
                w.feed(d, Input::Tick);
            }
            let _ = w.quiesce();
            for d in 0..w.devs.len() {
                if let Some(e) = w.devs[d].engine.as_mut() {
                    e.force_checkpoint_round();
                }
                w.feed(d, Input::Tick);
            }
            let _ = w.quiesce();
            w.check_adversarial().map_err(|e| fail(&w, e))?;
        } else {
            w.check_honest().map_err(|e| fail(&w, e))?;
            w.check_verified_history().map_err(|e| fail(&w, e))?;
            w.check_head_checkpoints().map_err(|e| fail(&w, e))?;
        }
        let hooks0 = w.hook_calls(0);
        w.stats.insert("hooks_d0", hooks0);
        let mut halts = Vec::new();
        for (i, d) in w.devs.iter().enumerate() {
            if let Some(h) = d.engine.as_ref().and_then(|e| e.db().conn().halted().ok().flatten()) {
                halts.push((i, h.code));
            }
        }
        Ok(Report {
            seed,
            ops: w.server.branches[0].log.len() as u64,
            halts,
            final_hash: tree_hash(&w.oracle.tree),
            stats: w.stats,
        })
    }
}
