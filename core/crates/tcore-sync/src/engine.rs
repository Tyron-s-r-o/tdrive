// SPDX-License-Identifier: Apache-2.0
//! The sync engine: a deterministic state machine (sans I/O).
//!
//! [`Engine::step`] takes one [`Input`] (a result of an earlier [`Action`], a signal, or a
//! tick) and returns the next actions. [`Engine::submit_intents`] records local changes. The
//! async [`crate::driver`] and the deterministic simulation in the tests are two executors of
//! the same engine.
//!
//! Durable state lives only in the database; everything in `Volatile` is rebuilt after a
//! restart by re-deriving actions (every action is idempotent).
//!
//! Ordering rules:
//!
//! - **Blob first, op second**: an op that references blobs is sealed only after every blob is
//!   durable and verified on storage; a blob is uploaded only after a checkpoint listing it as
//!   a lease is on the box (so no garbage collector can take it meanwhile).
//! - **Ops in device order**: ops are sealed in authoring order, except that an op whose blobs
//!   are still uploading only holds back later ops on the *same node*; sealed ops are
//!   submitted in counter order, one batch in flight.
//! - **Verify, then apply, then confirm**: fetched ops are verified and applied in one
//!   transaction; own ops leave the outbox in that same transaction.
//! - **Session gates**: nothing is sealed or written to the box before this session has read
//!   the checkpoints (including its own: a device restored from a backup must notice) and
//!   caught up with the server; after a submission with an unknown outcome the engine catches
//!   up again before resending (after server compaction a blind resend would be appended twice).

use std::collections::{BTreeMap, BTreeSet};

use tcore_crypto::wrap::wrap_file_key;
use tcore_crypto::{BlobId, DeviceId, FileId, FileKey, ObjectId, OpId};
use tcore_format::envelope::{self, ObjectContext};
use tcore_format::{oplog, pack};
use tcore_meta::apply::{ApplyCtx, apply, is_within, trash_marks};
use tcore_meta::db::{
    BlobRecord, ChainOf, Db, K_CP_REVISION, LocalEntry, OutboxRow, OutboxState, StateRead, Tx,
};
use tcore_meta::overlay::Overlay;
use tcore_meta::sealed::{
    self, Checkpoint, CheckpointCheck, SnapshotData, check_checkpoint, checkpoint_path,
    open_snapshot, parse_checkpoint_name, parse_id_hex, parse_snapshot_name, seal_snapshot,
    snapshot_path,
};
use tcore_meta::verify::{VerifyContext, check_head, verify_next};
use tcore_meta::{
    Content, MetaError, NodeId, NodeKind, OpHeader, OpRecord, PENDING_SEQ, SegmentRef, Stamp,
    TreeOp, TreeRead, VerifyError, Version, WrappedFileKey, name,
};

use crate::spec::{
    Accepted, Action, DRIVE_COLLECTION, EngineConfig, EngineError, EngineKeys, EngineRng,
    FileContent, Input, Intent, ListedBlob, ListedPage, Phase, ReplaceFile, SegmentSpec, Status,
    UploadSource,
};
use crate::transport::{FetchResult, OpsPage, OutgoingOp, TransportError};

const K_LAST_SNAPSHOT: &str = "last_snapshot_seq";
/// When the last garbage collection finished (ms since the epoch): kept so a relaunch does not
/// list the whole storage again.
const K_LAST_GC: &str = "last_gc_ms";
/// Highest own checkpoint revision confirmed written to the box.
const K_CP_WRITTEN: &str = "cp_written";
/// How far above the last seen revision another device's retired checkpoint is written.
const RETIRE_REVISION_JUMP: u64 = 1 << 32;
/// Highest counter of this device's ops that were sealed but not acknowledged when a snapshot
/// was imported (0: none). Until each of them has its position, nothing past the snapshot is
/// fetched: the server may have placed one at or below the snapshot's position, in a history
/// the snapshot does not hold.
const K_IMPORT_OWN: &str = "import_own_unacked";
/// After a failed collection, the next one waits at least this long.
const GC_RETRY_MS: u64 = 3_600_000;
/// The collection pass whose listing is under way: when it started (ms; absent = none).
const K_GC_PASS: &str = "gc_pass_ms";
/// The last unit of the storage listing the pass has listed (UTF-8).
const K_GC_CURSOR: &str = "gc_cursor";
/// What the pass has listed, one entry per listing step (`<prefix><last unit of the step>`).
const GC_LISTED_PREFIX: &str = "gc_listed/";
const UPLOAD_SEGMENT: u8 = 1;
const UPLOAD_PACK: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
enum Gc {
    #[default]
    Idle,
    /// Listing the storage, a bounded step at a time (each step's result is kept in the
    /// database, so the listing survives a stop); `inflight`: a step is running.
    Listing {
        inflight: bool,
    },
    /// Listed; waiting for a checkpoint read started after `read_after` to be verified, for
    /// catching up to the head seen after it, and for a snapshot at the applied position.
    Waiting {
        listed: Vec<ListedBlob>,
        read_after: u64,
    },
    Deleting,
}

/// State that lives only as long as the process.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools, reason = "independent in-flight flags of a state machine")]
struct Volatile {
    online: bool,
    head_hint: u64,
    /// `head_hint` when the fetch in flight started: a higher hint arrived during it.
    hint_at_fetch: u64,
    /// What the server had vouched for when the fetch / head request in flight was sent. An
    /// answer is a rollback only if it is below that: answers to concurrent requests arrive in
    /// any order, so a page computed before a concurrent submit's commit may arrive after that
    /// submit reported the higher head.
    vouched_at_fetch: u64,
    vouched_at_head: u64,
    vouched_at_submit: u64,
    /// The checkpoint read whose withheld check the head request in flight may settle (one
    /// sent before that read completed cannot: its head may predate the checkpoints).
    head_for_read: Option<u64>,
    fetch_inflight: bool,
    last_fetch_ms: u64,
    caught_up: bool,
    head_inflight: bool,
    need_head: bool,
    submit_inflight: Option<(u64, Vec<(OpId, u64)>)>,
    next_batch: u64,
    uploads_inflight: BTreeSet<BlobId>,
    upload_retry: BTreeMap<BlobId, (u64, u64)>,
    /// Uploads the uploader held back (their kind is paused): not asked for again until
    /// released.
    uploads_held: BTreeSet<BlobId>,
    /// Uploads that ran when held ones were released: their "held" may answer the pause that
    /// is over, so the first one does not count.
    held_outdated: BTreeSet<BlobId>,
    cp_write_inflight: bool,
    /// Known devices whose checkpoint the last read did not find at all (see
    /// `on_checkpoints`): nothing is deleted while it is not empty.
    cp_missing: BTreeSet<DeviceId>,
    last_cp_write_ms: Option<u64>,
    last_cp_content: Option<(u64, u64, Vec<BlobId>)>,
    cp_read_inflight: bool,
    cp_reads_started: u64,
    cp_read_running: u64,
    own_cp_checked: bool,
    last_cp_read_ms: Option<u64>,
    pending_withheld: Vec<(DeviceId, u64)>,
    pending_withheld_read: u64,
    cp_verified_read: u64,
    cp_verified_head: u64,
    /// The last checkpoint read that completed (its id from `cp_reads_started`).
    cp_read_done: u64,
    /// Set by a compaction claim and by a snapshot import: neither the snapshot read nor the
    /// next fetch may start before a checkpoint read started after this id has completed, so
    /// the import is checked against the head checkpoints on the box as they are after the
    /// claim, and the ops after the import against those as they are after the import.
    verify_gate: Option<u64>,
    snapshot_inflight: bool,
    register_pending: Option<(u64, Vec<u8>)>,
    need_snapshot: Option<u64>,
    snapshot_read_inflight: bool,
    remote_retry_at: u64,
    remote_backoff: u64,
    box_retry_at: u64,
    box_backoff: u64,
    gc: Gc,
    last_gc_ms: Option<u64>,
    /// Since when this device has had nothing of its own to upload or send (`None`: not
    /// looked yet, or busy); garbage collection waits for `gc_quiet_ms` of it.
    quiet_since_ms: Option<u64>,
    /// No collection starts before this (after a failed or interrupted one).
    gc_retry_at: u64,
    last_purge_ms: Option<u64>,
    local_dirty: bool,
}

/// The sync engine of one account profile.
pub struct Engine<R: EngineRng> {
    db: Db,
    keys: EngineKeys,
    cfg: EngineConfig,
    rng: R,
    v: Volatile,
}

impl<R: EngineRng> std::fmt::Debug for Engine<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine").field("keys", &self.keys).finish_non_exhaustive()
    }
}

fn to_meta(e: impl Into<MetaError>) -> EngineError {
    EngineError::Meta(e.into())
}

/// Replays the outbox over a tree in projected sealing order (sealed by counter, then the rest
/// by authoring order) with provisional stamps. Returns the next provisional counter; predicted
/// content-conflict copies are added to `conflicts` (copy → original).
fn replay<S: tcore_meta::TreeWrite>(
    s: &mut S,
    rows: &[OutboxRow],
    next_counter: u64,
    device: DeviceId,
    conflicts: &mut BTreeMap<NodeId, NodeId>,
) -> Result<u64, MetaError> {
    let mut sealed: Vec<&OutboxRow> = rows.iter().filter(|r| r.counter.is_some()).collect();
    sealed.sort_by_key(|r| r.counter);
    let unsealed = rows.iter().filter(|r| r.counter.is_none());
    let mut provisional = next_counter;
    for row in sealed.into_iter().chain(unsealed) {
        let counter = row.counter.unwrap_or_else(|| {
            provisional += 1;
            provisional - 1
        });
        let ctx = ApplyCtx {
            stamp: Stamp { seq: PENDING_SEQ, device, counter },
            base_seq: row.base_seq,
            authored_ms: row.authored_ms,
            op_id: row.op_id,
        };
        if let tcore_meta::Outcome::ConflictCopy(copy) = apply(s, &ctx, &row.op)?.outcome {
            conflicts.insert(copy, row.op.node());
        }
    }
    Ok(provisional)
}

fn local_entries<B: TreeRead + ?Sized>(
    ov: &Overlay<'_, B>,
    conflicts: &BTreeMap<NodeId, NodeId>,
) -> Result<Vec<LocalEntry>, MetaError> {
    let mut out = Vec::with_capacity(ov.nodes.len());
    for (id, n) in &ov.nodes {
        match n {
            Some(n) => {
                let head = match n.head {
                    Some(h) => ov.versions(*id)?.into_iter().find(|v| v.version.id == h),
                    None => None,
                };
                let size = head.as_ref().map(|v| v.version.size);
                // Files show their content's time; folders their display time.
                let modified_ms = match n.kind {
                    NodeKind::File => head.as_ref().map(|v| v.version.modified_ms),
                    NodeKind::Folder => ov.modified(*id)?,
                };
                out.push(LocalEntry {
                    id: *id,
                    present: true,
                    kind: n.kind,
                    parent: n.parent,
                    name: n.name.clone(),
                    head: n.head,
                    trashed: n.trash.is_some(),
                    size,
                    modified_ms,
                    conflict_of: conflicts.get(id).copied(),
                    content_digest: match n.kind {
                        NodeKind::File => ov.attr(*id, crate::spec::CONTENT_DIGEST_ATTR)?,
                        NodeKind::Folder => None,
                    },
                    // Read from the outbox when listed, not stored.
                    uploading: false,
                });
            }
            None => out.push(LocalEntry {
                id: *id,
                present: false,
                kind: NodeKind::File,
                parent: NodeId::ROOT,
                name: String::new(),
                head: None,
                trashed: false,
                size: None,
                modified_ms: None,
                conflict_of: None,
                content_digest: None,
                uploading: false,
            }),
        }
    }
    Ok(out)
}

fn rebuild_local(tx: &Tx<'_>, device: DeviceId) -> Result<(), MetaError> {
    let rows = tx.outbox()?;
    let next = tx.next_counter()?;
    let base = tx.tree();
    let mut ov = Overlay::new(&base);
    let mut conflicts = BTreeMap::new();
    replay(&mut ov, &rows, next, device, &mut conflicts)?;
    let entries = local_entries(&ov, &conflicts)?;
    drop(ov);
    tx.local_replace(&entries)
}

/// Parses a content blob path (`blobs/ab/cd/<id>` or `packs/ab/<id>`).
fn parse_blob_path(path: &str) -> Option<BlobId> {
    let parts: Vec<&str> = path.split('/').collect();
    let id = match parts.as_slice() {
        ["blobs", _, _, id] | ["packs", _, id] => *id,
        _ => return None,
    };
    parse_id_hex(id).map(BlobId)
}

struct Built {
    op: TreeOp,
    blobs: Vec<BlobId>,
    node: NodeId,
    version: Option<FileId>,
}

/// An open pack within one batch of intents.
struct OpenPack {
    id: BlobId,
    len: u64,
}

impl<R: EngineRng> Engine<R> {
    /// Opens the engine on a profile database, initialising it for `keys` on first use.
    ///
    /// # Errors
    ///
    /// Database failures; a database of another account or device.
    pub fn open(
        mut db: Db,
        keys: EngineKeys,
        cfg: EngineConfig,
        rng: R,
    ) -> Result<Self, EngineError> {
        let tx = db.transaction()?;
        tx.init_identity(keys.account, keys.device)?;
        rebuild_local(&tx, keys.device)?;
        let last_gc = tx.kv_u64(K_LAST_GC)?;
        // Own confirmed revisions never exceed own revisions; more means a build up to 0.1.6
        // (45) took a removed device's retired checkpoint (written `RETIRE_REVISION_JUMP`
        // above) for its own, and its collections deleted every own checkpoint as
        // "superseded". Nothing of this device's own is known to be confirmed then: no own
        // revision is collected until the next own write is (a missing own checkpoint is
        // written again at the next read, see `on_checkpoints`).
        if tx.kv_u64(K_CP_WRITTEN)? > tx.kv_u64(K_CP_REVISION)? {
            tx.kv_set_u64(K_CP_WRITTEN, 0)?;
        }
        // A `checkpoint_rollback` halt is re-verified on every start (see
        // `lift_checkpoint_halt`): the new read decides.
        let relift = tx.halted()?.is_some_and(|h| {
            h.code == VerifyError::CheckpointRollback { device: DeviceId([0; 16]) }.code()
        });
        if relift {
            tx.clear_halt()?;
        }
        tx.commit()?;
        let v = Volatile {
            online: true,
            last_gc_ms: (last_gc > 0).then_some(last_gc),
            ..Volatile::default()
        };
        Ok(Self { db, keys, cfg, rng, v })
    }

    /// Gives the database back (tests: simulated crash and restart).
    #[must_use]
    pub fn into_db(self) -> Db {
        self.db
    }

    /// The database (read access for the apps and tests).
    #[must_use]
    pub const fn db(&self) -> &Db {
        &self.db
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &EngineConfig {
        &self.cfg
    }

    /// The keys.
    #[must_use]
    pub const fn keys(&self) -> &EngineKeys {
        &self.keys
    }

    /// Whether this engine is read-only (a viewer device, META-MODEL §11): it neither seals
    /// ops nor writes its checkpoint ([`EngineConfig::seal_ops`],
    /// [`EngineConfig::write_checkpoints`]). Intents are refused with [`EngineError::ReadOnly`];
    /// nothing is uploaded, sealed, submitted, purged or collected.
    #[must_use]
    pub const fn read_only(&self) -> bool {
        !(self.cfg.seal_ops && self.cfg.write_checkpoints)
    }

    /// Whether this session caught up with the server at least once and read the checkpoints.
    #[must_use]
    pub const fn session_ready(&self) -> bool {
        self.v.caught_up && self.v.own_cp_checked
    }

    /// Current status.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn status(&self, now_ms: u64) -> Result<Status, EngineError> {
        let c = self.db.conn();
        let halt = c.halted()?;
        let pending_ops = c.outbox_count()?;
        let pending_uploads = c.pending_upload_count()?;
        let phase = if halt.is_some() {
            Phase::Halted
        } else if !self.v.online || self.v.remote_retry_at > now_ms || self.v.box_retry_at > now_ms
        {
            Phase::Offline
        } else if pending_ops > 0 || !self.v.caught_up || self.v.head_hint > c.applied_seq()? {
            Phase::Syncing
        } else {
            Phase::Idle
        };
        Ok(Status {
            phase,
            applied_seq: c.applied_seq()?,
            server_head: c.server_head()?,
            pending_ops,
            pending_uploads,
            halt,
        })
    }

    /// Whether this device has changes it should be sending now: not halted, online, no server
    /// back-off in force, and an outbox row that is sealed but unacknowledged, or ready and not
    /// behind an unfinished upload of the same item. A watchdog for tests: while this stays
    /// true, a submission must start within a bounded time.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn submission_due(&self, now_ms: u64) -> Result<bool, EngineError> {
        if self.halted()? || !self.v.online || now_ms < self.v.remote_retry_at {
            return Ok(false);
        }
        let mut blocked: BTreeSet<NodeId> = BTreeSet::new();
        for row in self.db.conn().outbox()? {
            match row.state {
                OutboxState::Sealed => {
                    if row.seq.is_none() {
                        return Ok(true);
                    }
                }
                OutboxState::Ready if !blocked.contains(&row.op.node()) => return Ok(true),
                _ => {
                    blocked.insert(row.op.node());
                }
            }
        }
        Ok(false)
    }

    /// Whether nothing is in flight and nothing is waiting (simulation quiescence).
    #[must_use]
    pub fn in_flight(&self) -> bool {
        let v = &self.v;
        v.fetch_inflight
            || v.head_inflight
            || v.submit_inflight.is_some()
            || !v.uploads_inflight.is_empty()
            || v.cp_write_inflight
            || v.cp_read_inflight
            || v.snapshot_inflight
            || v.snapshot_read_inflight
            || !matches!(v.gc, Gc::Idle)
    }

    // ------------------------------------------------------------------------------------
    // Intents

    /// Records local changes (one transaction for the batch) and returns, per intent, the
    /// accepted node or the reason it was rejected, plus the next actions.
    ///
    /// Small files of one batch share pack blobs. Accepted intents are recorded even when
    /// others of the batch are rejected ([`Self::submit_intents_atomic`]: all or nothing).
    ///
    /// # Errors
    ///
    /// Database failures (nothing of the batch is recorded); [`EngineError::ReadOnly`] on a
    /// read-only engine.
    #[allow(clippy::type_complexity)]
    pub fn submit_intents(
        &mut self,
        intents: Vec<Intent>,
        now_ms: u64,
    ) -> Result<(Vec<Result<Accepted, String>>, Vec<Action>), EngineError> {
        if self.read_only() {
            return Err(EngineError::ReadOnly);
        }
        let results = {
            let Self { db, keys, cfg, rng, .. } = self;
            let tx = db.transaction()?;
            let results = record(&tx, keys, cfg, rng, intents, now_ms, false)?;
            tx.commit()?;
            results
        };
        let actions = self.plan(now_ms)?;
        Ok((results, actions))
    }

    /// [`Self::submit_intents`], all or nothing: when an intent is rejected, the transaction is
    /// rolled back (nothing recorded, no actions) and its reason returned.
    ///
    /// # Errors
    ///
    /// Database failures (nothing of the batch is recorded); [`EngineError::ReadOnly`] on a
    /// read-only engine.
    #[allow(clippy::type_complexity)]
    pub fn submit_intents_atomic(
        &mut self,
        intents: Vec<Intent>,
        now_ms: u64,
    ) -> Result<(Result<Vec<Accepted>, String>, Vec<Action>), EngineError> {
        if self.read_only() {
            return Err(EngineError::ReadOnly);
        }
        let outcome = {
            let Self { db, keys, cfg, rng, .. } = self;
            let tx = db.transaction()?;
            let results = record(&tx, keys, cfg, rng, intents, now_ms, true)?;
            match results.into_iter().collect::<Result<Vec<_>, String>>() {
                Ok(all) => {
                    tx.commit()?;
                    Ok(all)
                }
                // Dropping the transaction rolls it back.
                Err(reason) => Err(reason),
            }
        };
        if outcome.is_err() {
            return Ok((outcome, Vec::new()));
        }
        let actions = self.plan(now_ms)?;
        Ok((outcome, actions))
    }

    /// Replaces a file ([`ReplaceFile`]) in one transaction, all or nothing: checks that the
    /// file is still a live file outside the trash at the expected head version (otherwise
    /// [`crate::spec::CHANGED`]), then moves it to the trash and creates the new file in its
    /// folder. When the file is this device's own upload whose content has not reached the
    /// storage, its unsent changes are dropped instead (as [`Self::abandon`]); a creation that
    /// was never sent then leaves nothing to trash. Returns the new file or the reason nothing
    /// was recorded.
    ///
    /// # Errors
    ///
    /// Database failures (nothing is recorded); [`EngineError::ReadOnly`] on a read-only
    /// engine.
    pub fn replace_file(
        &mut self,
        replace: ReplaceFile,
        now_ms: u64,
    ) -> Result<(Result<Accepted, String>, Vec<Action>), EngineError> {
        if self.read_only() {
            return Err(EngineError::ReadOnly);
        }
        let outcome = {
            let Self { db, keys, cfg, rng, .. } = self;
            let tx = db.transaction()?;
            match replace_in(&tx, keys, cfg, rng, replace, now_ms)? {
                Ok(accepted) => {
                    tx.commit()?;
                    Ok(accepted)
                }
                Err(reason) => Err(reason),
            }
        };
        if outcome.is_err() {
            return Ok((outcome, Vec::new()));
        }
        let actions = self.plan(now_ms)?;
        Ok((outcome, actions))
    }

    // ------------------------------------------------------------------------------------
    // Inputs

    /// Feeds one input and returns the next actions.
    ///
    /// # Errors
    ///
    /// Database failures (including injected crashes): the caller must treat the engine as
    /// crashed and reopen it from the database.
    pub fn step(&mut self, input: Input, now_ms: u64) -> Result<Vec<Action>, EngineError> {
        match input {
            Input::SnapshotRegistered(Err(TransportError::Violation(_))) => {
                self.halt(VerifyError::ServerViolation)?;
            }
            Input::Tick | Input::SnapshotRegistered(_) => {}
            Input::Online(online) => {
                self.v.online = online;
                if online {
                    self.v.remote_retry_at = 0;
                    self.v.box_retry_at = 0;
                    self.v.remote_backoff = 0;
                    self.v.box_backoff = 0;
                    self.v.upload_retry.clear();
                }
            }
            Input::HeadHint(h) => self.v.head_hint = self.v.head_hint.max(h),
            Input::Fetched(r) => self.on_fetched(r, now_ms)?,
            Input::HeadFetched(r) => self.on_head(r, now_ms)?,
            Input::Submitted { batch, result } => self.on_submitted(batch, result, now_ms)?,
            Input::Uploaded { blob, result } => self.on_uploaded(blob, &result, now_ms)?,
            Input::CheckpointWritten { device, result, .. } if device != self.keys.device => {
                // A removed device's retired checkpoint: not this device's own write (its
                // revision is far above every own one), so nothing of the own checkpoint state
                // changes — above all not the newest own confirmed revision, below which own
                // checkpoints are collected.
                if result.is_err() {
                    self.box_failure(now_ms);
                } else {
                    self.box_ok();
                }
            }
            Input::CheckpointWritten { revision, leases, result, .. } => {
                self.v.cp_write_inflight = false;
                if result.is_err() {
                    self.box_failure(now_ms);
                } else {
                    let tx = self.db.transaction()?;
                    tx.leases_published(&leases)?;
                    if revision > tx.kv_u64(K_CP_WRITTEN)? {
                        tx.kv_set_u64(K_CP_WRITTEN, revision)?;
                    }
                    tx.commit()?;
                    self.v.last_cp_write_ms = Some(now_ms);
                    self.box_ok();
                }
            }
            Input::CheckpointsRead(r) => self.on_checkpoints(r, now_ms)?,
            Input::SnapshotWritten { seq, locator, result } => {
                self.v.snapshot_inflight = false;
                if result.is_err() {
                    self.box_failure(now_ms);
                } else {
                    let tx = self.db.transaction()?;
                    if seq > tx.kv_u64(K_LAST_SNAPSHOT)? {
                        tx.kv_set_u64(K_LAST_SNAPSHOT, seq)?;
                    }
                    tx.commit()?;
                    self.v.register_pending = Some((seq, locator));
                    self.box_ok();
                }
            }
            Input::SnapshotRead(r) => self.on_snapshot_read(r, now_ms)?,
            Input::BlobsListed(r) => match r {
                Ok(page) if matches!(self.v.gc, Gc::Listing { .. }) => {
                    self.on_listed(page, now_ms)?;
                }
                Ok(_) => {}
                Err(e) => {
                    if matches!(self.v.gc, Gc::Listing { .. }) {
                        self.v.gc = Gc::Idle;
                    }
                    // Stopped for uploads: again after the next quiet period. A storage failure:
                    // backed off, and the listing not before an hour has passed. Either way it
                    // continues after the last step that completed.
                    self.v.quiet_since_ms = None;
                    if e.0 != crate::spec::LISTING_YIELDED {
                        self.v.gc_retry_at = now_ms.saturating_add(GC_RETRY_MS);
                        self.box_failure(now_ms);
                    }
                }
            },
            Input::BlobsDeleted(r) => {
                self.v.gc = Gc::Idle;
                self.gc_done(now_ms)?;
                // A deletion the driver paused (verification became unsettled) is not a storage
                // failure: the next collection starts over.
                if r.as_ref().is_err_and(|e| e.0 != crate::spec::DELETION_PAUSED) {
                    self.box_failure(now_ms);
                }
            }
        }
        if self.v.local_dirty {
            let tx = self.db.transaction()?;
            rebuild_local(&tx, self.keys.device)?;
            tx.commit()?;
            self.v.local_dirty = false;
        }
        self.plan(now_ms)
    }

    /// A garbage collection finished: not again before `gc_interval_ms`, also after a relaunch.
    /// Its listing is dropped (the next pass lists afresh).
    fn gc_done(&mut self, now: u64) -> Result<(), EngineError> {
        self.v.last_gc_ms = Some(now);
        let tx = self.db.transaction()?;
        tx.kv_set_u64(K_LAST_GC, now)?;
        Self::drop_listing(&tx)?;
        tx.commit()?;
        Ok(())
    }

    fn drop_listing(tx: &Tx<'_>) -> Result<(), EngineError> {
        tx.kv_del(K_GC_PASS)?;
        tx.kv_del(K_GC_CURSOR)?;
        tx.kv_del_prefix(GC_LISTED_PREFIX)?;
        Ok(())
    }

    /// The pass's listing so far: where it continues, or `None` to start one (none under way,
    /// or it started more than `gc_pass_max_age_ms` ago: then what it listed is dropped).
    fn listing_cursor(&mut self, now: u64) -> Result<Option<String>, EngineError> {
        let tx = self.db.transaction()?;
        let started = tx.kv_u64(K_GC_PASS)?;
        let cursor = if started == 0 || now > started.saturating_add(self.cfg.gc_pass_max_age_ms) {
            Self::drop_listing(&tx)?;
            tx.kv_set_u64(K_GC_PASS, now.max(1))?;
            None
        } else {
            tx.kv_get(K_GC_CURSOR)?.and_then(|b| String::from_utf8(b).ok())
        };
        tx.commit()?;
        Ok(cursor)
    }

    /// A step of the listing: kept with the pass; the next step follows, unless uploads started
    /// (then after the next quiet period); once all is listed, the collection goes on with the
    /// whole listing and the metadata as listed now.
    fn on_listed(&mut self, page: ListedPage, now: u64) -> Result<(), EngineError> {
        let _ = now;
        if let Some(unit) = &page.last_unit {
            let mut w = tcore_meta::codec::Writer::new();
            w.count(page.blobs.len());
            for b in &page.blobs {
                w.str(&b.path);
                match b.modified_ms {
                    Some(m) => {
                        w.u8(1);
                        w.u64(m);
                    }
                    None => w.u8(0),
                }
            }
            let tx = self.db.transaction()?;
            tx.kv_set(&format!("{GC_LISTED_PREFIX}{unit}"), &w.finish())?;
            tx.kv_set(K_GC_CURSOR, unit.as_bytes())?;
            tx.commit()?;
        }
        if page.yielded {
            self.v.gc = Gc::Idle;
            self.v.quiet_since_ms = None;
            return Ok(());
        }
        if !page.done {
            self.v.gc = Gc::Listing { inflight: false };
            return Ok(());
        }
        let mut listed = Vec::new();
        for (_, value) in tcore_meta::db::kv_prefix(self.db.conn(), GC_LISTED_PREFIX)? {
            let mut r = tcore_meta::codec::Reader::new(&value);
            let n = r.count(1 << 24).map_err(to_meta)?;
            for _ in 0..n {
                let path = r.str(4096).map_err(to_meta)?;
                let modified_ms = if r.u8().map_err(to_meta)? == 1 {
                    Some(r.u64().map_err(to_meta)?)
                } else {
                    None
                };
                listed.push(ListedBlob { path, modified_ms });
            }
        }
        listed.extend(page.metadata);
        self.v.gc = Gc::Waiting { listed, read_after: self.v.cp_reads_started };
        Ok(())
    }

    /// Whether this device has anything of its own to upload or send.
    fn own_work(&self) -> Result<bool, EngineError> {
        let c = self.db.conn();
        Ok(!self.v.uploads_inflight.is_empty()
            || c.outbox_count()? > 0
            || c.pending_upload_count()? > 0)
    }

    /// Whether this device has had nothing of its own to upload or send for `quiet` ms (the
    /// first look starts the clock).
    fn quiet_for(&mut self, now: u64, quiet: u64) -> Result<bool, EngineError> {
        if quiet == 0 {
            return Ok(true);
        }
        if self.own_work()? {
            self.v.quiet_since_ms = None;
            return Ok(false);
        }
        let since = *self.v.quiet_since_ms.get_or_insert(now);
        Ok(now >= since.saturating_add(quiet))
    }

    /// Whether uploads of this device are running (a garbage collection's listing stops then).
    #[must_use]
    pub fn uploading(&self) -> bool {
        !self.v.uploads_inflight.is_empty()
    }

    /// Blobs whose upload failed at least `min` times in a row (each failure is a transfer that
    /// gave up after its own retries; they are tried again with a growing back-off).
    #[must_use]
    pub fn failing_uploads(&self, min: u64) -> Vec<BlobId> {
        self.v.upload_retry.iter().filter(|(_, (n, _))| *n >= min).map(|(b, _)| *b).collect()
    }

    /// Uploads held back because their kind was paused may run again (the pause was lifted).
    ///
    /// An upload that is still running may have stopped for the pause already, without its
    /// result being here: it is not held either, or it would wait for a release that has been.
    pub fn release_held_uploads(&mut self) {
        self.v.uploads_held.clear();
        self.v.held_outdated.clone_from(&self.v.uploads_inflight);
    }

    /// Forgets the uploads' back-off: every waiting upload is tried at the next step (the person
    /// asked to retry).
    pub fn retry_uploads_now(&mut self) {
        self.v.upload_retry.clear();
    }

    fn halted(&self) -> Result<bool, EngineError> {
        Ok(self.db.conn().halted()?.is_some())
    }

    fn halt(&mut self, e: VerifyError) -> Result<(), EngineError> {
        let tx = self.db.transaction()?;
        if tx.halted()?.is_none() {
            tx.set_halt(&e)?;
        }
        tx.commit()?;
        self.v.gc = Gc::Idle;
        Ok(())
    }

    fn remote_failure(&mut self, now: u64) {
        self.v.remote_backoff =
            (self.v.remote_backoff * 2).clamp(self.cfg.min_backoff_ms, self.cfg.max_backoff_ms);
        self.v.remote_retry_at = now + self.v.remote_backoff;
    }

    const fn remote_ok(&mut self) {
        self.v.remote_backoff = 0;
    }

    fn box_failure(&mut self, now: u64) {
        self.v.box_backoff =
            (self.v.box_backoff * 2).clamp(self.cfg.min_backoff_ms, self.cfg.max_backoff_ms);
        self.v.box_retry_at = now + self.v.box_backoff;
    }

    const fn box_ok(&mut self) {
        self.v.box_backoff = 0;
    }

    fn on_fetched(
        &mut self,
        r: Result<FetchResult, TransportError>,
        now: u64,
    ) -> Result<(), EngineError> {
        self.v.fetch_inflight = false;
        self.v.last_fetch_ms = now;
        match r {
            Err(TransportError::Violation(_)) => return self.halt(VerifyError::ServerViolation),
            Err(_) => self.remote_failure(now),
            Ok(FetchResult::Compacted { compacted_through, .. }) => {
                self.remote_ok();
                let applied = self.db.conn().applied_seq()?;
                if compacted_through <= applied {
                    return self.halt(VerifyError::HeadRollback {
                        reported: compacted_through,
                        verified: applied,
                    });
                }
                self.v.need_snapshot = Some(compacted_through);
                // Not caught up any more, and nothing is collected until the claim is settled.
                self.v.caught_up = false;
                self.close_verify_gate();
            }
            Ok(FetchResult::Page(page)) => {
                self.remote_ok();
                if self.halted()? {
                    return Ok(());
                }
                let has_more = page.has_more;
                let head = page.head;
                self.apply_page(&page)?;
                if !has_more && self.db.conn().applied_seq()? >= head {
                    self.v.caught_up = true;
                    // A signal above what the server then served was stale (or a lie that the
                    // head checks catch); do not fetch again in a tight loop. A signal that
                    // arrived while this fetch was in flight is newer than its page: keep it, so
                    // the next plan fetches again (a change made in that window is not left to
                    // the poll interval).
                    if self.v.head_hint <= self.v.hint_at_fetch.max(head) {
                        self.v.head_hint = head;
                    }
                } else {
                    self.v.head_hint = self.v.head_hint.max(head);
                }
            }
        }
        Ok(())
    }

    /// Highest position the server has vouched for: verified, or reported as its head in an
    /// authenticated response. An honest server's head never decreases.
    fn vouched(&self) -> Result<u64, EngineError> {
        let c = self.db.conn();
        Ok(c.applied_seq()?.max(c.server_head()?))
    }

    fn apply_page(&mut self, page: &OpsPage) -> Result<(), EngineError> {
        if let Err(e) = check_head(page.head, page.compacted_through, self.v.vouched_at_fetch) {
            return self.halt(e);
        }
        let Self { db, keys, v, .. } = self;
        let tx = db.transaction()?;
        tx.note_server_head(page.head)?;
        for op in &page.ops {
            let ctx = VerifyContext {
                account: keys.account,
                device: keys.device,
                key: keys.metadata(),
                applied_seq: tx.applied_seq()?,
                chain: tx.chain_head()?,
            };
            let verified = match verify_next(&ChainOf(tx.conn()), &ctx, op) {
                Ok(v) => v,
                Err(MetaError::Verify(e)) => {
                    tx.set_halt(&e)?;
                    tx.commit()?;
                    v.local_dirty = true;
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
            };
            if !verified.duplicate {
                let h = &verified.record.header;
                let actx = ApplyCtx {
                    stamp: Stamp { seq: verified.seq, device: h.device, counter: h.counter },
                    base_seq: h.base_seq,
                    authored_ms: h.authored_ms,
                    op_id: verified.op_id,
                };
                let report = apply(&mut tx.tree_at(verified.seq), &actx, &verified.record.op)?;
                if let tcore_meta::Outcome::ConflictCopy(copy) = report.outcome {
                    tx.conflict_copy_add(copy, verified.record.op.node())?;
                }
            }
            match tx.record_verified(&verified) {
                Ok(_) => {}
                Err(MetaError::Verify(e)) => {
                    // The op that revealed the failure (a fork, a displaced
                    // own op) is not kept: the page's transaction is rolled back and only the
                    // halt is persisted.
                    drop(tx);
                    let tx = db.transaction()?;
                    if tx.halted()?.is_none() {
                        tx.set_halt(&e)?;
                    }
                    tx.commit()?;
                    v.local_dirty = true;
                    v.gc = Gc::Idle;
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
            }
        }
        tx.commit()?;
        v.local_dirty = true;
        Ok(())
    }

    fn on_head(
        &mut self,
        r: Result<crate::transport::HeadInfo, TransportError>,
        now: u64,
    ) -> Result<(), EngineError> {
        self.v.head_inflight = false;
        let h = match r {
            Ok(h) => h,
            Err(TransportError::Violation(_)) => return self.halt(VerifyError::ServerViolation),
            Err(_) => {
                self.remote_failure(now);
                return Ok(());
            }
        };
        self.remote_ok();
        if let Err(e) = check_head(h.head, h.compacted_through, self.v.vouched_at_head) {
            return self.halt(e);
        }
        let tx = self.db.transaction()?;
        tx.note_server_head(h.head)?;
        tx.commit()?;
        self.v.head_hint = self.v.head_hint.max(h.head);
        let for_read = self.v.head_for_read.take();
        if self.v.need_head && for_read == Some(self.v.pending_withheld_read) {
            self.v.need_head = false;
            let pending = std::mem::take(&mut self.v.pending_withheld);
            for (device, seq) in pending {
                if seq > h.head {
                    return self.halt(VerifyError::Withheld {
                        device,
                        checkpoint_seq: seq,
                        server_head: h.head,
                    });
                }
            }
            self.v.cp_verified_read = self.v.pending_withheld_read;
            self.v.cp_verified_head = h.head;
        }
        Ok(())
    }

    fn on_submitted(
        &mut self,
        batch: u64,
        r: Result<crate::transport::SubmitResponse, TransportError>,
        now: u64,
    ) -> Result<(), EngineError> {
        let Some((inflight, sent)) = self.v.submit_inflight.take() else { return Ok(()) };
        if inflight != batch {
            self.v.submit_inflight = Some((inflight, sent));
            return Ok(());
        }
        let resp = match r {
            Ok(resp) => resp,
            Err(TransportError::Conflict(_)) => {
                // The server holds another payload under one of our op ids.
                return self.halt(VerifyError::AckInvalid { seq: 0 });
            }
            Err(TransportError::Violation(_)) => return self.halt(VerifyError::ServerViolation),
            Err(_) => {
                // The outcome is unknown (the server may have committed the batch). Before the
                // ops are sent again, catch up first: if they landed, the log (or, after
                // compaction, a snapshot) confirms them; a blind resend after the server
                // compacted would append them a second time.
                self.v.caught_up = false;
                self.remote_failure(now);
                return Ok(());
            }
        };
        self.remote_ok();
        let applied = self.db.conn().applied_seq()?;
        if let Err(e) = check_head(resp.head, 0, self.v.vouched_at_submit) {
            return self.halt(e);
        }
        if resp.results.len() != sent.len() {
            return self.halt(VerifyError::AckInvalid { seq: 0 });
        }
        let tx = self.db.transaction()?;
        let mut last = 0u64;
        for (ack, (op_id, counter)) in resp.results.iter().zip(&sent) {
            if ack.op_id != *op_id || ack.seq <= last || ack.seq > resp.head || ack.seq == 0 {
                drop(tx);
                return self.halt(VerifyError::AckInvalid { seq: ack.seq });
            }
            last = ack.seq;
            // An op that is no longer in the outbox was confirmed meanwhile: the acknowledged
            // position must be where it was verified.
            if ack.seq <= applied || !tx.outbox_ack(*counter, ack.seq)? {
                let ours = tx.own_confirmed_seq(self.keys.device, *counter)?;
                if ours.map(|(s, _)| s) != Some(ack.seq) {
                    drop(tx);
                    return self.halt(VerifyError::AckInvalid { seq: ack.seq });
                }
            }
        }
        tx.note_server_head(resp.head)?;
        tx.commit()?;
        self.v.head_hint = self.v.head_hint.max(resp.head);
        Ok(())
    }

    fn on_uploaded(
        &mut self,
        blob: BlobId,
        r: &Result<([u8; 32], u64), crate::spec::StorageFailure>,
        now: u64,
    ) -> Result<(), EngineError> {
        self.v.uploads_inflight.remove(&blob);
        let outdated = self.v.held_outdated.remove(&blob);
        if let Err(e) = r
            && e.0.contains(crate::spec::UPLOAD_HELD)
        {
            // Paused: no failure, no back-off; it waits for the release. (Asked again when the
            // release came first; if it is paused again, the next answer holds it.)
            if !outdated {
                self.v.uploads_held.insert(blob);
            }
            return Ok(());
        }
        let Ok((sha, size)) = r.as_ref().map(|x| *x) else {
            let (attempt, _) = self.v.upload_retry.get(&blob).copied().unwrap_or((0, 0));
            let delay = (self.cfg.min_backoff_ms << attempt.min(20)).min(self.cfg.max_backoff_ms);
            self.v.upload_retry.insert(blob, (attempt + 1, now + delay));
            return Ok(());
        };
        self.v.upload_retry.remove(&blob);
        let tx = self.db.transaction()?;
        if tx.upload(blob)?.is_none() {
            return Ok(());
        }
        tx.upload_done(blob, &sha, size)?;
        // Only the ops that wait for this blob (not the whole outbox: it holds every op of an
        // import in flight).
        for row in tx.outbox_waiting_for(blob)? {
            let blobs = tx.op_blobs(row.local_id)?;
            if blobs.iter().all(|b| b.done) {
                let hashes: BTreeMap<BlobId, [u8; 32]> =
                    blobs.iter().filter_map(|b| b.sha256.map(|h| (b.blob, h))).collect();
                let op = fill_hashes(row.op, &hashes);
                tx.outbox_update(row.local_id, &op, OutboxState::Ready)?;
            }
        }
        tx.commit()?;
        self.v.local_dirty = true;
        Ok(())
    }

    fn on_checkpoints(
        &mut self,
        r: Result<Vec<(String, Vec<u8>)>, crate::spec::StorageFailure>,
        now: u64,
    ) -> Result<(), EngineError> {
        self.v.cp_read_inflight = false;
        let Ok(files) = r else {
            self.box_failure(now);
            return Ok(());
        };
        self.box_ok();
        let read_id = self.v.cp_read_running;
        let Self { db, keys, v, .. } = self;
        let tx = db.transaction()?;
        let mut present = BTreeSet::new();
        let mut withheld = Vec::new();
        let mut failure = None;
        // The highest revision per device counts; older ones are superseded.
        let mut newest: BTreeMap<DeviceId, (u64, Vec<u8>)> = BTreeMap::new();
        for (name, bytes) in files {
            let Some((device, revision)) = parse_checkpoint_name(&name) else { continue };
            if newest.get(&device).is_none_or(|(r, _)| revision > *r) {
                newest.insert(device, (revision, bytes));
            }
        }
        for (device, (revision, bytes)) in newest {
            present.insert(device);
            let cp = match Checkpoint::open(keys.metadata(), keys.account, device, &bytes) {
                Ok(cp) if cp.revision == revision => cp,
                Ok(_) => {
                    failure = Some(VerifyError::CheckpointInvalid { device });
                    break;
                }
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            };
            if cp.device == keys.device && cp.retired {
                failure = Some(VerifyError::LocalStateRolledBack { counter: cp.counter });
                break;
            }
            let ctx = VerifyContext {
                account: keys.account,
                device: keys.device,
                key: keys.metadata(),
                applied_seq: tx.applied_seq()?,
                chain: tx.chain_head()?,
            };
            let facts = CheckpointCheck {
                high_water: tx.cp_seen(device)?.map(|s| s.revision),
                server_head: u64::MAX,
                own_counter: tx.next_counter()? - 1,
                own_revision: tx.kv_u64(K_CP_REVISION)?,
            };
            match check_checkpoint(&ChainOf(tx.conn()), &ctx, &cp, &facts) {
                Ok(out) => {
                    if let Some((s, h)) = out.commitment {
                        tx.commitment_add(device, s, &h)?;
                    }
                }
                Err(MetaError::Verify(e)) => {
                    failure = Some(e);
                    break;
                }
                Err(e) => return Err(e.into()),
            }
            withheld.push((device, cp.seq));
            tx.cp_seen_set(device, cp.revision, cp.seq, cp.retired, &cp.leases)?;
        }
        // A known device's checkpoint that is missing altogether (no revision at all, not an
        // older one: that is `checkpoint_rollback` above). Builds up to 0.1.6 (45) deleted
        // their own checkpoints after removing a device, so this is not proof of tampering,
        // and halting on it left every other device stopped until that device ran a fixed build
        // (and two such devices waited for each other for ever). Instead the device's last
        // checkpoint seen stays in force — its leases protect their blobs, its position holds
        // garbage collection back, the commitments it made stay recorded — and no blob is
        // deleted at all until every known checkpoint is back (`deletion_safe`). When it comes
        // back it is checked like any other: not below the revision seen, no fork.
        let mut missing = BTreeSet::new();
        if failure.is_none() {
            for device in tx.cp_devices()? {
                if device != keys.device
                    && !present.contains(&device)
                    && tx.cp_seen(device)?.is_some_and(|s| !s.retired)
                {
                    missing.insert(device);
                }
            }
        }
        if let Some(e) = failure {
            drop(tx);
            return self.halt(e);
        }
        tx.commit()?;
        v.cp_missing = missing;
        if !present.contains(&keys.device) {
            // This device's own checkpoint is not on the box (an earlier build's collection,
            // or a lost object): this device knows its own state, so it writes it again now.
            v.last_cp_content = None;
            v.last_cp_write_ms = None;
        }
        v.own_cp_checked = true;
        v.last_cp_read_ms = Some(now);
        v.cp_read_done = v.cp_read_done.max(read_id);
        if v.verify_gate.is_some_and(|g| v.cp_read_done > g) {
            v.verify_gate = None;
        }
        v.pending_withheld = withheld;
        v.pending_withheld_read = read_id;
        v.need_head = true;
        Ok(())
    }

    fn on_snapshot_read(
        &mut self,
        r: Result<Option<(u64, ObjectId, Vec<u8>)>, crate::spec::StorageFailure>,
        now: u64,
    ) -> Result<(), EngineError> {
        self.v.snapshot_read_inflight = false;
        let Ok(Some(found)) = r else {
            self.box_failure(now);
            return Ok(());
        };
        self.box_ok();
        let (seq, object, bytes) = found;
        let data = match open_snapshot(self.keys.metadata(), object, self.keys.account, seq, &bytes)
        {
            Ok(d) => d,
            Err(e) => return self.halt(e),
        };
        let min = self.v.need_snapshot.unwrap_or(0);
        let applied = self.db.conn().applied_seq()?;
        if seq < min {
            self.box_failure(now);
            return Ok(());
        }
        self.v.need_snapshot = None;
        if seq <= applied {
            return Ok(());
        }
        let tx = self.db.transaction()?;
        match tx.import_snapshot(&data) {
            Ok(()) => {}
            Err(MetaError::Verify(e)) => {
                drop(tx);
                return self.halt(e);
            }
            Err(e) => return Err(e.into()),
        }
        if seq > tx.kv_u64(K_LAST_SNAPSHOT)? {
            tx.kv_set_u64(K_LAST_SNAPSHOT, seq)?;
        }
        let unacked = tx
            .sealed_ops()?
            .into_iter()
            .filter(|r| r.seq.is_none())
            .filter_map(|r| r.counter)
            .max();
        tx.kv_set_u64(K_IMPORT_OWN, unacked.unwrap_or(0))?;
        tx.commit()?;
        self.v.caught_up = false;
        self.v.local_dirty = true;
        self.close_verify_gate();
        Ok(())
    }

    /// Requires a fresh checkpoint read (started from now on) before the next snapshot read
    /// or fetch.
    fn close_verify_gate(&mut self) {
        self.v.verify_gate = Some(self.v.cp_reads_started);
    }

    /// Whether own ops sealed before the last snapshot import still wait for their position
    /// while nothing past the import was applied (see `K_IMPORT_OWN`).
    fn own_ops_unplaced_after_import(&self) -> Result<bool, EngineError> {
        let c = self.db.conn();
        let limit = tcore_meta::db::kv_u64(c, K_IMPORT_OWN)?;
        if limit == 0 || c.applied_seq()? != c.import_seq()? {
            return Ok(false);
        }
        Ok(c.sealed_ops()?
            .into_iter()
            .any(|r| r.seq.is_none() && r.counter.is_some_and(|n| n <= limit)))
    }

    /// Whether no fresh checkpoint read is outstanding (see `Volatile::verify_gate`).
    fn verify_gate_open(&self) -> bool {
        self.v.verify_gate.is_none_or(|g| self.v.cp_read_done > g)
    }

    /// Whether blobs may be deleted now: not halted, no compaction claim waiting for its
    /// snapshot, no checkpoint read outstanding after a claim or an import, and no known
    /// device's checkpoint missing from the last read. The driver
    /// checks it again right before each batch of deletions, so a collection planned before a
    /// halt (or before a claim) deletes nothing after it.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn deletion_safe(&self) -> Result<bool, EngineError> {
        Ok(!self.halted()?
            && self.v.need_snapshot.is_none()
            && self.verify_gate_open()
            && self.v.cp_missing.is_empty())
    }

    /// Records that a version's content is now on this device (download on demand).
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn note_cached(
        &mut self,
        version: FileId,
        bytes: u64,
        path: Option<&str>,
        now: u64,
    ) -> Result<(), EngineError> {
        let tx = self.db.transaction()?;
        tx.cache_set(version, true, bytes, now, path)?;
        tx.commit()?;
        Ok(())
    }

    /// Abandons this device's pending changes of `node` that are not sealed yet (the user
    /// cancelled the upload of a new file or a new version): they leave the outbox, and the
    /// uploads and leases only they needed are released (META-MODEL §9: an abandoned op leaves
    /// the outbox before its lease is released, so it is never submitted). Returns how many
    /// changes were dropped and the next actions.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn abandon(&mut self, node: NodeId, now: u64) -> Result<(usize, Vec<Action>), EngineError> {
        self.abandon_many(&BTreeSet::from([node]), now)
    }

    /// [`Self::abandon`] for many nodes in one pass over the outbox (cancelling every queued
    /// upload at once).
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn abandon_many(
        &mut self,
        nodes: &BTreeSet<NodeId>,
        now: u64,
    ) -> Result<(usize, Vec<Action>), EngineError> {
        let tx = self.db.transaction()?;
        let rows: Vec<OutboxRow> = tx
            .outbox()?
            .into_iter()
            .filter(|r| nodes.contains(&r.op.node()) && r.state != OutboxState::Sealed)
            .collect();
        for row in &rows {
            tx.outbox_remove(row.local_id)?;
        }
        if !rows.is_empty() {
            rebuild_local(&tx, self.keys.device)?;
        }
        tx.commit()?;
        Ok((rows.len(), self.plan(now)?))
    }

    /// Makes the next plan write this device's checkpoint and read everyone's (after waking up,
    /// before signing out, and in tests' final verification round).
    pub fn force_checkpoint_round(&mut self) {
        self.v.last_cp_write_ms = None;
        self.v.last_cp_read_ms = None;
        self.v.last_cp_content = None;
    }

    /// Lifts a halt caused by a checkpoint read — an unreadable checkpoint
    /// (`checkpoint_invalid`) or a known device's checkpoint that went back, or (builds up to
    /// 0.1.6 (46)) disappeared (`checkpoint_rollback`) — and only those, so that the next plan reads every checkpoint
    /// again and verifies it from scratch. Returns whether a halt was lifted.
    ///
    /// Safe as a user's "check again" (and on every start for `checkpoint_rollback`): the
    /// failed read committed nothing (its transaction was rolled back), and a halted device
    /// collected nothing meanwhile, so lifting the halt is equivalent to the read never having
    /// happened. If the cause is still on the box the next read halts again with the same
    /// code; if the missing checkpoint is back at a revision not below the one seen, it is
    /// checked like any other (fork, withheld position). Every other halt (fork, rollback of
    /// the server or of this device, tampering of operations or snapshots) stays.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn retry_checkpoint_halt(&mut self) -> Result<bool, EngineError> {
        let tx = self.db.transaction()?;
        let z = DeviceId([0; 16]);
        if tx.halted()?.is_none_or(|h| {
            h.code != VerifyError::CheckpointInvalid { device: z }.code()
                && h.code != VerifyError::CheckpointRollback { device: z }.code()
        }) {
            return Ok(false);
        }
        tx.clear_halt()?;
        tx.commit()?;
        self.force_checkpoint_round();
        Ok(true)
    }

    /// Restores this device's remote tree from the newest snapshot on the box (new device,
    /// or a re-seed without the server). Returns the action to run.
    pub fn restore_from_box(&mut self) -> Vec<Action> {
        self.v.need_snapshot = Some(0);
        self.v.snapshot_read_inflight = true;
        vec![Action::ReadSnapshot { min_seq: 0 }]
    }

    // ------------------------------------------------------------------------------------
    // Planning

    /// Decides the next actions without new input (also called after every step).
    ///
    /// # Errors
    ///
    /// Database failures.
    #[allow(clippy::too_many_lines, reason = "the planner reads best as one ordered list of rules")]
    pub fn plan(&mut self, now: u64) -> Result<Vec<Action>, EngineError> {
        let mut out = Vec::new();
        let halted = self.halted()?;
        let applied = self.db.conn().applied_seq()?;
        let remote_ok = self.v.online && now >= self.v.remote_retry_at;
        let box_ok = self.v.online && now >= self.v.box_retry_at;

        // Garbage collection progress first: it may ask for reads, fetches or a snapshot.
        let mut gc_wants_read = false;
        let mut gc_wants_snapshot = false;
        if halted {
            self.v.gc = Gc::Idle;
        }
        match std::mem::take(&mut self.v.gc) {
            Gc::Idle => {
                // A read-only device never deletes; a collection also needs this device's own
                // snapshot at the position it collects at.
                let due = self.cfg.gc_interval_ms > 0
                    && !self.read_only()
                    && self.cfg.write_snapshots
                    && now >= self.v.gc_retry_at
                    && self.v.last_gc_ms.is_none_or(|t| now >= t + self.cfg.gc_interval_ms);
                if due
                    && !halted
                    && self.session_ready()
                    && box_ok
                    && self.quiet_for(now, self.cfg.gc_quiet_ms)?
                {
                    let after = self.listing_cursor(now)?;
                    self.v.gc = Gc::Listing { inflight: true };
                    out.push(Action::ListBlobs { after, max_units: self.cfg.gc_list_units.max(1) });
                }
            }
            Gc::Listing { inflight: false } => {
                // The next step, while this device stays quiet; otherwise the listing waits for
                // the next quiet period (it continues where it stopped).
                if halted || (self.cfg.gc_quiet_ms > 0 && self.own_work()?) {
                    self.v.quiet_since_ms = None;
                    self.v.gc = Gc::Idle;
                } else if box_ok {
                    let after = self.listing_cursor(now)?;
                    self.v.gc = Gc::Listing { inflight: true };
                    out.push(Action::ListBlobs { after, max_units: self.cfg.gc_list_units.max(1) });
                } else {
                    self.v.gc = Gc::Listing { inflight: false };
                }
            }
            Gc::Waiting { .. } if self.cfg.gc_quiet_ms > 0 && self.own_work()? => {
                // Own changes or uploads came up while the collection waited for its checkpoint
                // read and snapshot: give the round up (nothing was deleted) instead of writing
                // a snapshot after every op of an import; again after the next quiet period.
                self.v.quiet_since_ms = None;
                self.v.gc = Gc::Idle;
            }
            Gc::Waiting { listed, read_after } => {
                // The leases used below come from the newest checkpoints read (possibly newer
                // than the verified read): the collector must have applied everything any of
                // them vouches for, or a lease released for an op it has not applied yet would
                // expose that op's blob.
                let must_reach = self.v.cp_verified_head.max(self.max_checkpoint_seq()?);
                if self.v.cp_verified_read > read_after && !self.v.cp_missing.is_empty() {
                    // A known device's checkpoint is missing: its newer leases are unknown, so
                    // nothing is collected (again after the retry interval).
                    self.v.gc = Gc::Idle;
                    self.v.quiet_since_ms = None;
                    self.v.gc_retry_at = now.saturating_add(GC_RETRY_MS);
                } else if self.v.cp_verified_read > read_after {
                    if self.v.need_snapshot.is_some() || !self.verify_gate_open() {
                        // A compaction claim or a fresh import is not settled yet.
                        self.v.gc = Gc::Waiting { listed, read_after };
                    } else if applied < must_reach || !self.v.caught_up {
                        self.v.head_hint = self.v.head_hint.max(must_reach);
                        self.v.gc = Gc::Waiting { listed, read_after };
                    } else if kv_last_snapshot(&self.db)? < applied {
                        gc_wants_snapshot = true;
                        self.v.gc = Gc::Waiting { listed, read_after };
                    } else {
                        let paths = self.gc_candidates(&listed, now)?;
                        if paths.is_empty() {
                            self.gc_done(now)?;
                        } else {
                            self.v.gc = Gc::Deleting;
                            out.push(Action::DeleteBlobs { paths });
                        }
                    }
                } else {
                    gc_wants_read = true;
                    self.v.gc = Gc::Waiting { listed, read_after };
                }
            }
            other => self.v.gc = other,
        }

        // Expired trash: delete it (any device may; duplicates are no-ops). Not a read-only one.
        if !halted
            && self.cfg.purge_trash
            && !self.read_only()
            && self.session_ready()
            && self.v.last_purge_ms.is_none_or(|t| now >= t + self.cfg.purge_interval_ms)
        {
            self.v.last_purge_ms = Some(now);
            let cutoff = now.saturating_sub(self.cfg.trash_retention_ms);
            let expired = self.db.conn().expired_trash(cutoff)?;
            let pending: BTreeSet<NodeId> = self
                .db
                .conn()
                .outbox()?
                .into_iter()
                .filter(|r| matches!(r.op, TreeOp::Delete { .. }))
                .map(|r| r.op.node())
                .collect();
            let intents: Vec<Intent> = expired
                .into_iter()
                .filter(|n| !pending.contains(n))
                .map(|node| Intent::Delete { node })
                .collect();
            if !intents.is_empty() {
                let (_, more) = self.submit_intents(intents, now)?;
                out.extend(more);
                return Ok(out);
            }
        }

        // Checkpoint read: at session start, periodically, and for garbage collection.
        if !halted
            && !self.v.cp_read_inflight
            && box_ok
            && (!self.v.own_cp_checked
                || gc_wants_read
                || !self.verify_gate_open()
                || self
                    .v
                    .last_cp_read_ms
                    .is_none_or(|t| now >= t + self.cfg.checkpoint_read_interval_ms))
        {
            self.v.cp_read_inflight = true;
            self.v.cp_reads_started += 1;
            self.v.cp_read_running = self.v.cp_reads_started;
            out.push(Action::ReadCheckpoints);
        }
        if !halted && self.v.need_head && !self.v.head_inflight && remote_ok {
            self.v.head_inflight = true;
            self.v.vouched_at_head = self.vouched()?;
            self.v.head_for_read = Some(self.v.pending_withheld_read);
            out.push(Action::Head);
        }

        // Snapshot bootstrap.
        if let Some(min_seq) = self.v.need_snapshot
            && !halted
            && !self.v.snapshot_read_inflight
            && box_ok
            && self.verify_gate_open()
        {
            self.v.snapshot_read_inflight = true;
            out.push(Action::ReadSnapshot { min_seq });
        }

        // Fetch.
        if !halted
            && remote_ok
            && !self.v.fetch_inflight
            && self.v.need_snapshot.is_none()
            && self.verify_gate_open()
            && !self.own_ops_unplaced_after_import()?
            && (self.v.head_hint > applied
                || !self.v.caught_up
                || now >= self.v.last_fetch_ms + self.cfg.poll_interval_ms)
        {
            self.v.fetch_inflight = true;
            self.v.hint_at_fetch = self.v.head_hint;
            self.v.vouched_at_fetch = self.vouched()?;
            out.push(Action::Fetch { after: applied, limit: self.cfg.page_limit });
        }

        if !halted && self.v.own_cp_checked {
            // Checkpoint write (publishes leases before their uploads start).
            if self.cfg.write_checkpoints
                && !self.v.cp_write_inflight
                && box_ok
                && let Some(a) = self.plan_checkpoint(now)?
            {
                out.push(a);
            }
            // Uploads whose lease is published.
            if box_ok && !self.read_only() {
                out.extend(self.plan_uploads(now)?);
            }
            // Seal and submit. After a snapshot import, own ops sealed before it are re-sent
            // (only they) before anything past the import is fetched.
            let placing = self.own_ops_unplaced_after_import()?;
            let vouched = self.vouched()?;
            if !self.read_only()
                && (self.session_ready() || placing)
                && remote_ok
                && self.v.submit_inflight.is_none()
                && self.v.need_snapshot.is_none()
                && let Some(a) = self.plan_submit(now, placing)?
            {
                self.v.vouched_at_submit = vouched;
                out.push(a);
            }
            // Snapshot.
            let last_snap = kv_last_snapshot(&self.db)?;
            if self.cfg.write_snapshots
                && self.v.caught_up
                && !self.v.snapshot_inflight
                && box_ok
                && applied > last_snap
                && (applied >= last_snap + self.cfg.snapshot_every_ops || gc_wants_snapshot)
            {
                out.push(self.plan_snapshot(now)?);
            }
        }
        if let Some((seq, locator)) = self.v.register_pending.take() {
            if remote_ok {
                out.push(Action::RegisterSnapshot { seq, locator });
            } else {
                self.v.register_pending = Some((seq, locator));
            }
        }
        Ok(out)
    }

    /// Highest position in the newest checkpoint seen of any non-retired device.
    fn max_checkpoint_seq(&self) -> Result<u64, EngineError> {
        let c = self.db.conn();
        let mut max = 0;
        for d in c.cp_devices()? {
            if let Some(seen) = c.cp_seen(d)?
                && !seen.retired
            {
                max = max.max(seen.seq);
            }
        }
        Ok(max)
    }

    fn plan_checkpoint(&mut self, now: u64) -> Result<Option<Action>, EngineError> {
        let c = self.db.conn();
        let leases = c.leases()?;
        let unpublished = leases.iter().any(|(_, p)| !p);
        let applied = c.applied_seq()?;
        let counter = c.next_counter()? - 1;
        let lease_ids: Vec<BlobId> = leases.iter().map(|(b, _)| *b).collect();
        let content = (applied, counter, lease_ids.clone());
        let changed = self.v.last_cp_content.as_ref() != Some(&content);
        let due =
            self.v.last_cp_write_ms.is_none_or(|t| now >= t + self.cfg.checkpoint_interval_ms);
        if !(unpublished || (changed && due)) {
            return Ok(None);
        }
        if lease_ids.len() > sealed::MAX_LEASES {
            // Too many blobs in flight for one checkpoint; uploads wait for confirmations.
            return Ok(None);
        }
        let tx = self.db.transaction()?;
        let revision = tx.kv_u64(K_CP_REVISION)? + 1;
        tx.kv_set_u64(K_CP_REVISION, revision)?;
        let cp = Checkpoint {
            account: self.keys.account,
            device: self.keys.device,
            revision,
            seq: applied,
            chain: tx.chain_head()?,
            counter,
            written_ms: now,
            leases: lease_ids.clone(),
            retired: false,
        };
        tx.commit()?;
        let bytes = cp.seal(self.keys.metadata(), &mut self.rng)?;
        self.v.cp_write_inflight = true;
        self.v.last_cp_content = Some(content);
        Ok(Some(Action::WriteCheckpoint {
            device: self.keys.device,
            path: checkpoint_path(self.keys.device, revision),
            bytes,
            revision,
            leases: lease_ids,
        }))
    }

    /// A final, retired checkpoint for `device` (this one at sign-out, or another device the
    /// user removed): no leases, kept on the box for ever. Fork detection keeps using its
    /// commitment; garbage collection stops honouring its leases.
    ///
    /// # Errors
    ///
    /// Database failures; [`EngineError::ReadOnly`] on a read-only engine (it writes no
    /// checkpoint, its own or another device's).
    pub fn retire_checkpoint(&mut self, device: DeviceId, now: u64) -> Result<Action, EngineError> {
        if self.read_only() {
            return Err(EngineError::ReadOnly);
        }
        let tx = self.db.transaction()?;
        let seen = tx.cp_seen(device)?;
        let revision = if device == self.keys.device {
            tx.kv_u64(K_CP_REVISION)?.max(seen.as_ref().map_or(0, |s| s.revision)) + 1
        } else {
            // Far above the revision last seen: the removed device may still write a few
            // revisions of its own before it learns it was removed; the retired one must stay
            // the newest (the highest revision counts), or one such write would undo the
            // retirement (with `+ 1` the two even shared a name).
            seen.as_ref().map_or(0, |s| s.revision) + RETIRE_REVISION_JUMP
        };
        if device == self.keys.device {
            tx.kv_set_u64(K_CP_REVISION, revision)?;
        }
        let counter = if device == self.keys.device {
            tx.next_counter()? - 1
        } else {
            tcore_meta::verify::ChainView::device_chain(&ChainOf(tx.conn()), device)?
                .map_or(0, |d| d.counter)
        };
        let cp = Checkpoint {
            account: self.keys.account,
            device,
            revision,
            seq: tx.applied_seq()?,
            chain: tx.chain_head()?,
            counter,
            written_ms: now,
            leases: Vec::new(),
            retired: true,
        };
        tx.commit()?;
        let bytes = cp.seal(self.keys.metadata(), &mut self.rng)?;
        Ok(Action::WriteCheckpoint {
            device,
            path: checkpoint_path(device, revision),
            bytes,
            revision,
            leases: Vec::new(),
        })
    }

    fn plan_uploads(&mut self, now: u64) -> Result<Vec<Action>, EngineError> {
        let mut out = Vec::new();
        let pending = self.db.conn().pending_uploads()?;
        for up in pending {
            if self.v.uploads_inflight.len() >= self.cfg.max_uploads {
                break;
            }
            if self.v.uploads_inflight.contains(&up.blob)
                || self.v.uploads_held.contains(&up.blob)
                || self.v.upload_retry.get(&up.blob).is_some_and(|(_, at)| now < *at)
                || !self.db.conn().lease_published(up.blob)?
            {
                continue;
            }
            let (path, source) = if up.kind == UPLOAD_PACK {
                let mut bytes = pack::pack_header().to_vec();
                for (offset, entry) in self.db.conn().pack_entries(up.blob)? {
                    if offset != bytes.len() as u64 {
                        return Err(to_meta(MetaError::Invalid(
                            "pack entries are not contiguous".into(),
                        )));
                    }
                    bytes.extend_from_slice(&entry);
                }
                (sealed::pack_blob_path(up.blob), UploadSource::Pack(bytes))
            } else {
                let spec = SegmentSpec::decode(&up.spec).map_err(to_meta)?;
                (sealed::segment_blob_path(up.blob), UploadSource::Segment(spec))
            };
            self.v.uploads_inflight.insert(up.blob);
            out.push(Action::Upload { blob: up.blob, path, source });
        }
        Ok(out)
    }

    fn plan_submit(
        &mut self,
        now: u64,
        only_unplaced: bool,
    ) -> Result<Option<Action>, EngineError> {
        let Self { db, keys, rng, v, cfg } = self;
        let tx = db.transaction()?;
        let rows = if only_unplaced { Vec::new() } else { tx.outbox()? };
        let limit =
            if only_unplaced { tcore_meta::db::kv_u64(tx.conn(), K_IMPORT_OWN)? } else { u64::MAX };
        let mut blocked: BTreeSet<NodeId> = BTreeSet::new();
        let mut counter = tx.next_counter()?;
        let mut prev = tx.last_own_hash()?;
        let mut sealed_any = false;
        for row in rows.iter().filter(|r| r.state != OutboxState::Sealed) {
            let target = row.op.node();
            if row.state != OutboxState::Ready || blocked.contains(&target) {
                blocked.insert(target);
                continue;
            }
            let base_chain =
                tcore_meta::verify::ChainView::chain_hash(&ChainOf(tx.conn()), row.base_seq)?
                    .ok_or_else(|| {
                        to_meta(MetaError::Invalid(format!(
                            "no chain hash at base {}",
                            row.base_seq
                        )))
                    })?;
            let record = OpRecord {
                header: OpHeader {
                    account: keys.account,
                    device: keys.device,
                    counter,
                    prev_hash: prev,
                    base_seq: row.base_seq,
                    base_chain,
                    authored_ms: row.authored_ms,
                },
                op: row.op.clone(),
            };
            let payload = sealed::seal_op(keys.metadata(), row.op_id, &record, rng)?;
            let hash = oplog::payload_hash(&payload);
            tx.outbox_seal(row.local_id, counter, &payload, &hash)?;
            counter += 1;
            prev = hash;
            sealed_any = true;
        }
        let batch: Vec<(OpId, u64, Vec<u8>)> = tx
            .sealed_ops()?
            .into_iter()
            .filter(|r| r.seq.is_none() && r.counter.is_some_and(|n| n <= limit))
            .take(cfg.batch_limit)
            .filter_map(|r| Some((r.op_id, r.counter?, r.payload?)))
            .collect();
        tx.commit()?;
        if sealed_any {
            v.local_dirty = true;
        }
        let _ = now;
        if batch.is_empty() {
            return Ok(None);
        }
        v.next_batch += 1;
        let id = v.next_batch;
        v.submit_inflight = Some((id, batch.iter().map(|(o, c, _)| (*o, *c)).collect()));
        Ok(Some(Action::Submit {
            batch: id,
            ops: batch
                .into_iter()
                .map(|(op_id, _, payload)| OutgoingOp { op_id, payload })
                .collect(),
        }))
    }

    fn plan_snapshot(&mut self, now: u64) -> Result<Action, EngineError> {
        let tx = self.db.transaction()?;
        let data: SnapshotData = tx.export_snapshot(now)?;
        tx.commit()?;
        let object = ObjectId::random(&mut self.rng)?;
        let bytes = seal_snapshot(
            self.keys.metadata(),
            object,
            &data,
            self.cfg.content_params,
            &mut self.rng,
        )?;
        let path = snapshot_path(data.seq, object);
        let mut plain = Vec::with_capacity(path.len() + 16);
        plain.extend_from_slice(object.as_bytes());
        plain.extend_from_slice(path.as_bytes());
        let locator = envelope::seal(
            self.keys.metadata(),
            &ObjectContext::SnapshotLocator { account: self.keys.account, seq: data.seq },
            &plain,
            &mut self.rng,
        )?;
        self.v.snapshot_inflight = true;
        Ok(Action::WriteSnapshot { path, bytes, seq: data.seq, locator })
    }

    fn gc_candidates(&self, listed: &[ListedBlob], now: u64) -> Result<Vec<String>, EngineError> {
        let c = self.db.conn();
        let mut protected: BTreeSet<BlobId> = c.leases()?.into_iter().map(|(b, _)| b).collect();
        for up in c.pending_uploads()? {
            protected.insert(up.blob);
        }
        for row in c.outbox()? {
            if let Some(v) = row.op.version() {
                protected.extend(v.content.blobs());
            }
        }
        for d in c.cp_devices()? {
            if let Some(seen) = c.cp_seen(d)?
                && !seen.retired
            {
                protected.extend(seen.leases);
            }
        }
        let last_snapshot = kv_last_snapshot(&self.db)?;
        let mut snapshots: Vec<(u64, &str)> = Vec::new();
        let mut out = Vec::new();
        let written = tcore_meta::db::kv_u64(c, K_CP_WRITTEN)?;
        // Every device that may still hold an older history must have acknowledged (in a
        // checkpoint) the position where a blob was released: under an undetected fork the
        // other history might still reference it.
        let mut acknowledged = c.applied_seq()?;
        for d in c.cp_devices()? {
            if let Some(seen) = c.cp_seen(d)?
                && !seen.retired
            {
                acknowledged = acknowledged.min(seen.seq);
            }
        }
        let import = c.import_seq()?;
        for item in listed {
            if let Some(stem) = item.path.strip_suffix(".part") {
                // An interrupted upload. Only names this client writes, only old enough, never
                // one a lease or an own pending upload still protects (it may be resumed).
                let file = stem.rsplit('/').next().unwrap_or("");
                let blob = parse_blob_path(stem);
                let ours = blob.is_some()
                    || parse_checkpoint_name(file).is_some()
                    || parse_snapshot_name(file).is_some();
                let old = item
                    .modified_ms
                    .is_some_and(|m| now >= m.saturating_add(self.cfg.part_max_age_ms));
                if ours && old && !blob.is_some_and(|b| protected.contains(&b)) {
                    out.push(item.path.clone());
                }
                continue;
            }
            let file = item.path.rsplit('/').next().unwrap_or("");
            if let Some((device, revision)) = parse_checkpoint_name(file) {
                // Own revisions below the newest one confirmed on the box are superseded.
                if device == self.keys.device && revision < written {
                    out.push(item.path.clone());
                }
                continue;
            }
            if let Some((seq, _)) = parse_snapshot_name(file) {
                snapshots.push((seq, item.path.as_str()));
                continue;
            }
            let Some(blob) = parse_blob_path(&item.path) else { continue };
            let young =
                item.modified_ms.is_some_and(|m| now < m.saturating_add(self.cfg.gc_min_age_ms));
            if young || protected.contains(&blob) {
                continue;
            }
            let required = match c.blob_record(blob)? {
                BlobRecord::Referenced => continue,
                BlobRecord::Released(released) => released,
                BlobRecord::Unknown => import, // never referenced here (or before this device's snapshot)
            };
            if acknowledged < required {
                continue;
            }
            out.push(item.path.clone());
        }
        snapshots.sort_by_key(|s| std::cmp::Reverse(s.0));
        for (seq, path) in snapshots.into_iter().skip(self.cfg.snapshots_kept) {
            if seq < last_snapshot {
                out.push(path.to_owned());
            }
        }
        out.sort();
        Ok(out)
    }
}

fn kv_last_snapshot(db: &Db) -> Result<u64, EngineError> {
    Ok(tcore_meta::db::kv_u64(db.conn(), K_LAST_SNAPSHOT)?)
}

fn fill_hashes(op: TreeOp, hashes: &BTreeMap<BlobId, [u8; 32]>) -> TreeOp {
    let fix = |mut v: Version| {
        if let Content::Segments { segments, .. } = &mut v.content {
            for s in segments {
                if let Some(h) = hashes.get(&s.blob) {
                    s.sha256 = *h;
                }
            }
        }
        v
    };
    match op {
        TreeOp::CreateFile { node, parent, name, version } => {
            TreeOp::CreateFile { node, parent, name, version: fix(version) }
        }
        TreeOp::NewVersion { node, base, version } => {
            TreeOp::NewVersion { node, base, version: fix(version) }
        }
        other => other,
    }
}

/// Records `intents` in `tx` against the local view (one overlay for the batch: later intents
/// see earlier ones) and rebuilds the view. `atomic`: stops at the first rejection; the caller
/// then drops the transaction.
#[allow(clippy::type_complexity)]
fn record<R: EngineRng>(
    tx: &Tx<'_>,
    keys: &EngineKeys,
    cfg: &EngineConfig,
    rng: &mut R,
    intents: Vec<Intent>,
    now_ms: u64,
    atomic: bool,
) -> Result<Vec<Result<Accepted, String>>, EngineError> {
    let base_seq = tx.applied_seq()?;
    let rows = tx.outbox()?;
    let next = tx.next_counter()?;
    let base = tx.tree();
    let mut ov = Overlay::new(&base);
    let mut conflicts = BTreeMap::new();
    let mut provisional = replay(&mut ov, &rows, next, keys.device, &mut conflicts)?;
    // Nodes that exist in the local view only as a prediction of a pending op (a
    // "(conflict)" copy the replay produced): the final log may not create them, so no
    // intent may refer to them until they are confirmed.
    let created: BTreeSet<NodeId> = rows
        .iter()
        .filter(|r| matches!(r.op, TreeOp::CreateFolder { .. } | TreeOp::CreateFile { .. }))
        .map(|r| r.op.node())
        .collect();
    let mut predicted: BTreeSet<NodeId> = BTreeSet::new();
    for (id, n) in &ov.nodes {
        if n.is_some()
            && !created.contains(id)
            && base.node(*id)?.is_none()
            && base.tomb(*id)?.is_none()
        {
            predicted.insert(*id);
        }
    }
    let mut pack: Option<OpenPack> = None;
    let mut results = Vec::with_capacity(intents.len());
    for intent in intents {
        if intent_targets(&intent).iter().any(|n| predicted.contains(n)) {
            results.push(Err("the item is a conflict copy that is not confirmed yet".to_owned()));
            if atomic {
                return Ok(results);
            }
            continue;
        }
        let digest = match &intent {
            Intent::CreateFile { digest, .. } | Intent::UpdateFile { digest, .. } => *digest,
            _ => None,
        };
        let built = match build(&ov, tx, keys, cfg, rng, &mut pack, intent)? {
            Ok(b) => b,
            Err(reason) => {
                results.push(Err(reason));
                if atomic {
                    return Ok(results);
                }
                continue;
            }
        };
        let op_id = OpId::random(rng)?;
        let state =
            if built.blobs.is_empty() { OutboxState::Ready } else { OutboxState::WaitingForBlobs };
        tx.outbox_insert(op_id, &built.op, base_seq, now_ms, state, &built.blobs)?;
        let ctx = ApplyCtx {
            stamp: Stamp { seq: PENDING_SEQ, device: keys.device, counter: provisional },
            base_seq,
            authored_ms: now_ms,
            op_id,
        };
        provisional += 1;
        if let tcore_meta::Outcome::ConflictCopy(copy) = apply(&mut ov, &ctx, &built.op)?.outcome {
            conflicts.insert(copy, built.op.node());
        }
        // The plaintext digest follows its version in the same transaction (format
        // revision 5). The outbox keeps one node's ops in order, so it is sealed only
        // after the version's op.
        if let (Some(d), Some(v)) = (digest, built.version) {
            let op = TreeOp::SetMeta {
                node: built.node,
                key: crate::spec::CONTENT_DIGEST_ATTR.to_owned(),
                value: Some(crate::spec::encode_content_digest(v, &d)),
            };
            let meta_id = OpId::random(rng)?;
            tx.outbox_insert(meta_id, &op, base_seq, now_ms, OutboxState::Ready, &[])?;
            let ctx = ApplyCtx {
                stamp: Stamp { seq: PENDING_SEQ, device: keys.device, counter: provisional },
                base_seq,
                authored_ms: now_ms,
                op_id: meta_id,
            };
            provisional += 1;
            apply(&mut ov, &ctx, &op)?;
        }
        results.push(Ok(Accepted { node: built.node, version: built.version, op_id }));
    }
    let entries = local_entries(&ov, &conflicts)?;
    drop(ov);
    tx.local_replace(&entries)?;
    Ok(results)
}

/// [`Engine::replace_file`] inside its transaction.
fn replace_in<R: EngineRng>(
    tx: &Tx<'_>,
    keys: &EngineKeys,
    cfg: &EngineConfig,
    rng: &mut R,
    replace: ReplaceFile,
    now_ms: u64,
) -> Result<Result<Accepted, String>, EngineError> {
    let ReplaceFile { existing, expected, name, content, modified_ms, digest } = replace;
    let rows = tx.outbox()?;
    // The file as the caller decided on it: the local view, pending changes included.
    let (parent, old_name) = {
        let base = tx.tree();
        let mut ov = Overlay::new(&base);
        let mut conflicts = BTreeMap::new();
        replay(&mut ov, &rows, tx.next_counter()?, keys.device, &mut conflicts)?;
        let Some(n) = ov.node(existing)? else { return Ok(Err(crate::spec::CHANGED.into())) };
        if existing.is_root()
            || n.kind != NodeKind::File
            || !trash_marks(&ov, existing).map_err(to_meta)?.is_empty()
            || expected.is_some_and(|v| n.head != Some(v))
        {
            return Ok(Err(crate::spec::CHANGED.into()));
        }
        (n.parent, n.name)
    };
    // This device's own upload that has not reached the storage: its unsent changes are
    // dropped (the upload stops; the planner releases what only they needed).
    let own = |row: &&OutboxRow| row.op.node() == existing && row.state != OutboxState::Sealed;
    let uploading = rows
        .iter()
        .filter(own)
        .any(|row| row.state == OutboxState::WaitingForBlobs && row.op.version().is_some());
    let mut created_here = false;
    if uploading {
        for row in rows.iter().filter(own) {
            created_here |= matches!(row.op, TreeOp::CreateFile { .. });
            tx.outbox_remove(row.local_id)?;
        }
    }
    let mut intents = Vec::with_capacity(2);
    if !created_here {
        intents.push(Intent::Trash { node: existing });
    }
    intents.push(Intent::CreateFile {
        parent,
        name: name.unwrap_or(old_name),
        content,
        modified_ms,
        digest,
    });
    let mut created = None;
    for result in record(tx, keys, cfg, rng, intents, now_ms, true)? {
        match result {
            Ok(a) => created = Some(a),
            Err(reason) => return Ok(Err(reason)),
        }
    }
    created.map_or_else(|| Err(to_meta(MetaError::Invalid("no result".into()))), |a| Ok(Ok(a)))
}

/// Nodes an intent refers to.
fn intent_targets(i: &Intent) -> Vec<NodeId> {
    match i {
        Intent::CreateFolder { parent, .. }
        | Intent::CreateFile { parent, .. }
        | Intent::CreateFolderAt { parent, .. }
        | Intent::CreateFileAt { parent, .. } => vec![*parent],
        Intent::UpdateFile { node, .. }
        | Intent::Rename { node, .. }
        | Intent::Trash { node }
        | Intent::Restore { node }
        | Intent::Delete { node }
        | Intent::SetMeta { node, .. } => vec![*node],
        Intent::Move { node, parent, .. } => vec![*node, *parent],
    }
}

fn live<B: TreeRead + ?Sized>(ov: &Overlay<'_, B>, id: NodeId) -> Result<tcore_meta::Node, String> {
    ov.node(id).map_err(|e| e.to_string())?.ok_or_else(|| "no such node".to_owned())
}

fn visible_folder<B: TreeRead + ?Sized>(ov: &Overlay<'_, B>, id: NodeId) -> Result<(), String> {
    let n = live(ov, id)?;
    if n.kind != NodeKind::Folder {
        return Err("not a folder".into());
    }
    if !trash_marks(ov, id).map_err(|e| e.to_string())?.is_empty() {
        return Err("folder is in the trash".into());
    }
    Ok(())
}

/// An id the caller derived must not exist in the local view, alive or deleted.
fn fresh_id<B: TreeRead + ?Sized>(ov: &Overlay<'_, B>, id: NodeId) -> Result<(), String> {
    if id.is_root()
        || ov.node(id).map_err(|e| e.to_string())?.is_some()
        || ov.tomb(id).map_err(|e| e.to_string())?.is_some()
    {
        return Err("the id exists".into());
    }
    Ok(())
}

fn free_name<B: TreeRead + ?Sized>(
    ov: &Overlay<'_, B>,
    parent: NodeId,
    raw: &str,
    except: NodeId,
) -> Result<String, String> {
    let n = name::sanitize(raw);
    if ov.name_taken(parent, &name::key(&n), except).map_err(|e| e.to_string())? {
        return Err(crate::spec::name_taken_reason(&n));
    }
    Ok(n)
}

#[allow(clippy::too_many_arguments)]
fn make_version<R: EngineRng>(
    tx: &Tx<'_>,
    keys: &EngineKeys,
    cfg: &EngineConfig,
    rng: &mut R,
    pack_state: &mut Option<OpenPack>,
    content: FileContent,
    modified_ms: u64,
) -> Result<Result<(Version, Vec<BlobId>), String>, EngineError> {
    let file_id = FileId::random(rng)?;
    let file_key = FileKey::generate(rng)?;
    let wrapped = wrap_file_key(keys.collection(), &file_id, &file_key, rng)?;
    let key = WrappedFileKey { collection: DRIVE_COLLECTION, epoch: 0, wrapped };
    match content {
        FileContent::Small(bytes) => {
            if bytes.len() as u64 >= cfg.pack_threshold || bytes.len() > pack::MAX_ENTRY_PLAINTEXT {
                return Ok(Err("small content above the pack threshold".into()));
            }
            let entry_len = (bytes.len() + pack::ENTRY_OVERHEAD) as u64;
            let need_new =
                pack_state.as_ref().is_none_or(|p| p.len + entry_len > cfg.max_pack_size);
            if need_new {
                let id = BlobId::random(rng)?;
                tx.upload_insert(id, UPLOAD_PACK, &[])?;
                *pack_state = Some(OpenPack { id, len: pack::PACK_HEADER_LEN as u64 });
            }
            let p =
                pack_state.as_mut().ok_or_else(|| to_meta(MetaError::Invalid("no pack".into())))?;
            let entry = pack::seal_entry(&file_key, &ObjectId(file_id.0), &bytes, rng)?;
            let offset = p.len;
            tx.pack_entry_insert(p.id, offset, &entry)?;
            p.len += entry.len() as u64;
            let length = u32::try_from(entry.len())
                .map_err(|_| to_meta(MetaError::Invalid("entry".into())))?;
            let version = Version {
                id: file_id,
                size: bytes.len() as u64,
                modified_ms,
                key,
                content: Content::Packed { pack: p.id, offset, length },
            };
            Ok(Ok((version, vec![p.id])))
        }
        FileContent::Large { path, size, block_digests, .. } => {
            let params = cfg.content_params;
            let layout = params.layout(size)?;
            let total_blocks: u64 = (0..layout.segment_count())
                .map(|i| u64::from(layout.segment_block_count(i).unwrap_or(0)))
                .sum();
            if block_digests.len() as u64 != total_blocks {
                return Ok(Err("the content is not pinned for these content parameters".into()));
            }
            let mut segments = Vec::new();
            let mut blobs = Vec::new();
            let mut next_digest = 0usize;
            for i in 0..layout.segment_count() {
                let blob = BlobId::random(rng)?;
                let n = layout.segment_block_count(i).unwrap_or(0) as usize;
                let digests = block_digests[next_digest..next_digest + n].to_vec();
                next_digest += n;
                let spec = SegmentSpec {
                    path: path.clone(),
                    offset: u64::from(i) * params.segment_size(),
                    len: layout.segment_plaintext_len(i).unwrap_or(0),
                    index: i,
                    file_id,
                    key: key.clone(),
                    block_digests: digests,
                    block_size: params.block_size(),
                    segment_blocks: params.segment_blocks(),
                    file_size: size,
                    ciphertext_len: layout.segment_ciphertext_len(i).unwrap_or(0),
                };
                tx.upload_insert(blob, UPLOAD_SEGMENT, &spec.encode())?;
                segments.push(SegmentRef { blob, sha256: [0; 32] });
                blobs.push(blob);
            }
            let version = Version {
                id: file_id,
                size,
                modified_ms,
                key,
                content: Content::Segments {
                    block_size: params.block_size(),
                    segment_blocks: params.segment_blocks(),
                    segments,
                },
            };
            Ok(Ok((version, blobs)))
        }
    }
}

/// Validates an intent against the local view and builds its op. `Ok(Err(reason))` rejects it.
#[allow(clippy::too_many_lines)]
fn build<B: TreeRead + ?Sized, R: EngineRng>(
    ov: &Overlay<'_, B>,
    tx: &Tx<'_>,
    keys: &EngineKeys,
    cfg: &EngineConfig,
    rng: &mut R,
    pack_state: &mut Option<OpenPack>,
    intent: Intent,
) -> Result<Result<Built, String>, EngineError> {
    macro_rules! check {
        ($e:expr) => {
            match $e {
                Ok(v) => v,
                Err(reason) => return Ok(Err(reason)),
            }
        };
    }
    let built = match intent {
        Intent::CreateFolder { parent, name } => {
            check!(visible_folder(ov, parent));
            let node = NodeId::random(rng)?;
            let name = check!(free_name(ov, parent, &name, node));
            Built {
                op: TreeOp::CreateFolder { node, parent, name },
                blobs: Vec::new(),
                node,
                version: None,
            }
        }
        Intent::CreateFile { parent, name, content, modified_ms, .. } => {
            check!(visible_folder(ov, parent));
            let node = NodeId::random(rng)?;
            let name = check!(free_name(ov, parent, &name, node));
            let (version, blobs) =
                check!(make_version(tx, keys, cfg, rng, pack_state, content, modified_ms)?);
            let vid = version.id;
            Built {
                op: TreeOp::CreateFile { node, parent, name, version },
                blobs,
                node,
                version: Some(vid),
            }
        }
        Intent::CreateFolderAt { node, parent, name } => {
            check!(visible_folder(ov, parent));
            check!(fresh_id(ov, node));
            let name = check!(free_name(ov, parent, &name, node));
            Built {
                op: TreeOp::CreateFolder { node, parent, name },
                blobs: Vec::new(),
                node,
                version: None,
            }
        }
        Intent::CreateFileAt { node, parent, name, content, modified_ms } => {
            check!(visible_folder(ov, parent));
            check!(fresh_id(ov, node));
            let name = check!(free_name(ov, parent, &name, node));
            let (version, blobs) =
                check!(make_version(tx, keys, cfg, rng, pack_state, content, modified_ms)?);
            let vid = version.id;
            Built {
                op: TreeOp::CreateFile { node, parent, name, version },
                blobs,
                node,
                version: Some(vid),
            }
        }
        Intent::UpdateFile { node, content, modified_ms, .. } => {
            let n = check!(live(ov, node));
            if n.kind != NodeKind::File {
                return Ok(Err("not a file".into()));
            }
            let (version, blobs) =
                check!(make_version(tx, keys, cfg, rng, pack_state, content, modified_ms)?);
            let vid = version.id;
            Built {
                op: TreeOp::NewVersion { node, base: n.head, version },
                blobs,
                node,
                version: Some(vid),
            }
        }
        Intent::Rename { node, name } => {
            if node.is_root() || tcore_meta::photo::is_reserved(node) {
                return Ok(Err("the root has no name".into()));
            }
            let n = check!(live(ov, node));
            let name = if n.trash.is_some() {
                name::sanitize(&name)
            } else {
                check!(free_name(ov, n.parent, &name, node))
            };
            Built { op: TreeOp::Rename { node, name }, blobs: Vec::new(), node, version: None }
        }
        Intent::Move { node, parent, name } => {
            if node.is_root() || tcore_meta::photo::is_reserved(node) {
                return Ok(Err("the root cannot move".into()));
            }
            let n = check!(live(ov, node));
            check!(visible_folder(ov, parent));
            if is_within(ov, parent, node).map_err(to_meta)? {
                return Ok(Err("a folder cannot move into itself".into()));
            }
            let wanted = name.clone().unwrap_or_else(|| n.name.clone());
            let checked = check!(free_name(ov, parent, &wanted, node));
            Built {
                op: TreeOp::Move { node, parent, name: name.map(|_| checked) },
                blobs: Vec::new(),
                node,
                version: None,
            }
        }
        Intent::Trash { node } => {
            if node.is_root() || tcore_meta::photo::is_reserved(node) {
                return Ok(Err("the root cannot be trashed".into()));
            }
            check!(live(ov, node));
            if !trash_marks(ov, node).map_err(to_meta)?.is_empty() {
                return Ok(Err("already in the trash".into()));
            }
            Built { op: TreeOp::Trash { node }, blobs: Vec::new(), node, version: None }
        }
        Intent::Restore { node } => {
            check!(live(ov, node));
            if trash_marks(ov, node).map_err(to_meta)?.is_empty() {
                return Ok(Err("not in the trash".into()));
            }
            Built { op: TreeOp::Restore { node }, blobs: Vec::new(), node, version: None }
        }
        Intent::Delete { node } => {
            if tcore_meta::photo::is_reserved(node) {
                return Ok(Err("the photo library cannot be deleted".into()));
            }
            check!(live(ov, node));
            if trash_marks(ov, node).map_err(to_meta)?.is_empty() {
                return Ok(Err("only items in the trash can be deleted permanently".into()));
            }
            Built { op: TreeOp::Delete { node }, blobs: Vec::new(), node, version: None }
        }
        Intent::SetMeta { node, key, value } => {
            check!(live(ov, node));
            if key.len() > tcore_meta::op::MAX_META_KEY
                || value.as_ref().is_some_and(|v| v.len() > tcore_meta::op::MAX_META_VALUE)
            {
                return Ok(Err("attribute too large".into()));
            }
            Built {
                op: TreeOp::SetMeta { node, key, value },
                blobs: Vec::new(),
                node,
                version: None,
            }
        }
    };
    Ok(Ok(built))
}
