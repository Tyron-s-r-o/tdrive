// SPDX-License-Identifier: Apache-2.0
//! Sync state in SQLite: identity, verification state, outbox, uploads, leases, checkpoints
//! seen, snapshots, the local view overlay and the content cache.

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, params};
use tcore_crypto::{AccountId, BlobId, DeviceId, FileId, OpId};
use tcore_format::oplog;

use super::{Tx, kv_get, kv_u64};
use crate::codec::{CodecResult, Reader, Writer};
use crate::error::{MetaError, MetaResult};
use crate::ids::{NodeId, Stamp};
use crate::op::{Hash32, TreeOp, decode_tree_op, encode_tree_op};
use crate::sealed::SnapshotData;
use crate::tree::{MemTree, NodeKind, TreeWrite};
use crate::verify::{ChainView, DeviceChain, OwnSealed, VerifiedOp, VerifyError};

/// How many op hashes per device are remembered for duplicate detection.
pub const DEVICE_OP_HISTORY: u64 = 1024;
/// Recent chain hashes included in a snapshot: at least the default snapshot interval (10,000
/// ops), so a device that falls behind by less than that can prove continuity on import.
/// Snapshots also attest the chain hash at every checkpoint position the
/// writer knows.
pub const SNAPSHOT_RECENT_CHAIN: i64 = 16_384;

const K_ACCOUNT: &str = "account";
const K_DEVICE: &str = "device";
const K_APPLIED: &str = "applied_seq";
const K_CHAIN: &str = "chain_head";
const K_FLOOR: &str = "chain_floor";
const K_NEXT_COUNTER: &str = "next_counter";
const K_LAST_OWN_HASH: &str = "last_own_hash";
const K_HALT: &str = "halt";
const K_SERVER_HEAD: &str = "server_head";
const K_UNVERIFIED_BASES: &str = "unverified_bases";
const K_IMPORT: &str = "import_seq";
/// Own checkpoint revision last written.
pub const K_CP_REVISION: &str = "cp_revision";

/// Encodes a stamp as 32 bytes: `seq ‖ device ‖ counter`.
#[must_use]
pub fn encode_stamp(s: &Stamp) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&s.seq.to_be_bytes());
    out.extend_from_slice(s.device.as_bytes());
    out.extend_from_slice(&s.counter.to_be_bytes());
    out
}

/// Decodes [`encode_stamp`].
///
/// # Errors
///
/// `CodecError` unless exactly 32 bytes.
pub fn decode_stamp(b: &[u8]) -> CodecResult<Stamp> {
    let mut r = Reader::new(b);
    let s = Stamp { seq: r.u64()?, device: DeviceId(r.array()?), counter: r.u64()? };
    r.finish()?;
    Ok(s)
}

fn h32(v: &[u8]) -> MetaResult<Hash32> {
    v.try_into().map_err(|_| MetaError::Db("hash column is not 32 bytes".into()))
}

fn id16(v: &[u8]) -> MetaResult<[u8; 16]> {
    v.try_into().map_err(|_| MetaError::Db("id column is not 16 bytes".into()))
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

type RawOwn = (Vec<u8>, Option<Vec<u8>>, Option<i64>);

/// A checkpoint of another device (or this one) as last seen on the box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointSeen {
    /// Highest revision seen.
    pub revision: u64,
    /// Its verified position.
    pub seq: u64,
    /// The device was retired.
    pub retired: bool,
    /// Its blob leases.
    pub leases: Vec<BlobId>,
}

/// What the remote tree knows about a blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobRecord {
    /// No record: never referenced here (or only before this device's snapshot import).
    Unknown,
    /// Referenced by at least one version.
    Referenced,
    /// No longer referenced since the op at this position.
    Released(u64),
}

/// Why remote application stopped, persisted until the user acts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaltRecord {
    /// The failure.
    pub error: VerifyError,
    /// Stable code of the failure.
    pub code: String,
    /// Human-readable text.
    pub message: String,
}

/// Lifecycle of an outbox op.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutboxState {
    /// Waiting for its blobs to be durable on storage.
    WaitingForBlobs,
    /// Ready to seal.
    Ready,
    /// Sealed with a device counter; submitted (or about to be) with its fixed payload.
    Sealed,
}

impl OutboxState {
    const fn code(self) -> i64 {
        match self {
            Self::WaitingForBlobs => 0,
            Self::Ready => 1,
            Self::Sealed => 2,
        }
    }

    const fn from_code(c: i64) -> Self {
        match c {
            0 => Self::WaitingForBlobs,
            1 => Self::Ready,
            _ => Self::Sealed,
        }
    }
}

/// One outbox op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxRow {
    /// Authoring order.
    pub local_id: i64,
    /// Its `client_op_id`.
    pub op_id: OpId,
    /// The change.
    pub op: TreeOp,
    /// The author's view.
    pub base_seq: u64,
    /// Author's clock.
    pub authored_ms: u64,
    /// Lifecycle.
    pub state: OutboxState,
    /// Device counter, once sealed.
    pub counter: Option<u64>,
    /// Sealed payload, once sealed.
    pub payload: Option<Vec<u8>>,
    /// Its hash.
    pub payload_hash: Option<Hash32>,
    /// Acknowledged position.
    pub seq: Option<u64>,
}

/// One upload of this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadRow {
    /// The blob.
    pub blob: BlobId,
    /// 1 = segment, 2 = pack (engine-defined).
    pub kind: u8,
    /// Engine-defined description of how to produce the ciphertext.
    pub spec: Vec<u8>,
    /// Durable on storage.
    pub done: bool,
    /// SHA-256 verified on storage.
    pub sha256: Option<Hash32>,
    /// Ciphertext size, once known.
    pub size: Option<u64>,
}

/// Attribute key of a drive file's plaintext SHA-256 (`docs/format/content.md`, "Content digest
/// attribute"): value `01 ‖ version FileId[16] ‖ sha256[32]`, valid only while that version is
/// the file's head. Listed raw with [`LocalEntry::content_digest`].
pub const CONTENT_DIGEST_ATTR: &str = "tdrive.sha256";

/// A node of the local view (what the user sees), for listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEntry {
    /// Node.
    pub id: NodeId,
    /// Whether it exists in the local view (`false`: deleted or trashed away by a pending op).
    pub present: bool,
    /// File or folder.
    pub kind: NodeKind,
    /// Parent.
    pub parent: NodeId,
    /// Name.
    pub name: String,
    /// Head version.
    pub head: Option<FileId>,
    /// In the trash (own mark).
    pub trashed: bool,
    /// Size of the head version.
    pub size: Option<u64>,
    /// Files: modification time of the head version (unix ms), as recorded by its author.
    /// Folders: the display time of the folder ([`crate::TreeRead::modified`]), `None` if unknown.
    pub modified_ms: Option<u64>,
    /// For a content-conflict copy: the file it split from.
    pub conflict_of: Option<NodeId>,
    /// Files: the raw [`CONTENT_DIGEST_ATTR`] value, if the file has one (callers check that it
    /// is bound to the head version).
    pub content_digest: Option<Vec<u8>>,
    /// Files: a pending change of this device that writes the head version (a new file or a new
    /// version) still waits for its content to reach the storage. Read from the outbox when the
    /// view is listed; never stored in the overlay ([`Tx::local_replace`] ignores it).
    pub uploading: bool,
}

fn row_outbox(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawOutbox> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
    ))
}

type RawOutbox = (
    i64,
    Vec<u8>,
    Vec<u8>,
    i64,
    i64,
    i64,
    Option<i64>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<i64>,
);

fn outbox_from_raw(raw: RawOutbox) -> MetaResult<OutboxRow> {
    let (local_id, op_id, op, base_seq, authored_ms, state, counter, payload, payload_hash, seq) =
        raw;
    Ok(OutboxRow {
        local_id,
        op_id: OpId(id16(&op_id)?),
        op: decode_tree_op(&op)?,
        base_seq: to_u64(base_seq),
        authored_ms: to_u64(authored_ms),
        state: OutboxState::from_code(state),
        counter: counter.map(to_u64),
        payload,
        payload_hash: payload_hash.map(|h| h32(&h)).transpose()?,
        seq: seq.map(to_u64),
    })
}

const OUTBOX_COLUMNS: &str =
    "local_id, op_id, op, base_seq, authored_ms, state, counter, payload, payload_hash, seq";

/// Reads that work on a plain connection (outside a transaction) and inside one.
pub trait StateRead {
    /// The connection.
    fn c(&self) -> &Connection;

    /// Account and device of this profile, once initialised.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn identity(&self) -> MetaResult<Option<(AccountId, DeviceId)>> {
        let a = kv_get(self.c(), K_ACCOUNT)?;
        let d = kv_get(self.c(), K_DEVICE)?;
        match (a, d) {
            (Some(a), Some(d)) => Ok(Some((AccountId(id16(&a)?), DeviceId(id16(&d)?)))),
            _ => Ok(None),
        }
    }

    /// Highest verified and applied position.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn applied_seq(&self) -> MetaResult<u64> {
        kv_u64(self.c(), K_APPLIED)
    }

    /// `C_applied_seq`.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn chain_head(&self) -> MetaResult<Hash32> {
        kv_get(self.c(), K_CHAIN)?.map_or(Ok([0; 32]), |v| h32(&v))
    }

    /// Next own device counter to assign.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn next_counter(&self) -> MetaResult<u64> {
        Ok(kv_u64(self.c(), K_NEXT_COUNTER)?.max(1))
    }

    /// Highest head the server reported (after verification of its monotonicity).
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn server_head(&self) -> MetaResult<u64> {
        kv_u64(self.c(), K_SERVER_HEAD)
    }

    /// Ops accepted whose base could not be checked.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn unverified_bases(&self) -> MetaResult<u64> {
        kv_u64(self.c(), K_UNVERIFIED_BASES)
    }

    /// The persisted halt, if remote application stopped.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn halted(&self) -> MetaResult<Option<HaltRecord>> {
        let Some(v) = kv_get(self.c(), K_HALT)? else { return Ok(None) };
        decode_halt(&v).map(Some)
    }

    /// The outbox in authoring order.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn outbox(&self) -> MetaResult<Vec<OutboxRow>> {
        let mut st = self
            .c()
            .prepare_cached(&format!("SELECT {OUTBOX_COLUMNS} FROM outbox ORDER BY local_id"))?;
        let rows = st.query_map([], row_outbox)?.collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().map(outbox_from_raw).collect()
    }

    /// Ops in the outbox (without decoding them).
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn outbox_count(&self) -> MetaResult<usize> {
        let n: i64 =
            self.c().prepare_cached("SELECT COUNT(*) FROM outbox")?.query_row([], |r| r.get(0))?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    /// Ops still waiting for blobs that include `blob`, in authoring order (the ops an upload of
    /// `blob` may unblock): read through `op_blob_blob`, not by decoding the whole outbox.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn outbox_waiting_for(&self, blob: BlobId) -> MetaResult<Vec<OutboxRow>> {
        let mut st = self.c().prepare_cached(&format!(
            "SELECT {OUTBOX_COLUMNS} FROM outbox WHERE state = 0 AND local_id IN (SELECT local_id FROM op_blob WHERE blob = ?1) \
             ORDER BY local_id"
        ))?;
        let rows =
            st.query_map(params![blob.as_bytes()], row_outbox)?.collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().map(outbox_from_raw).collect()
    }

    /// Nodes targeted by the outbox ops that need `blob` uploaded.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn outbox_targets_of_blob(&self, blob: BlobId) -> MetaResult<Vec<NodeId>> {
        let mut st = self.c().prepare_cached(
            "SELECT DISTINCT o.target FROM op_blob b JOIN outbox o ON o.local_id = b.local_id WHERE b.blob = ?1",
        )?;
        let rows = st
            .query_map(params![blob.as_bytes()], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        rows.iter().map(|t| Ok(NodeId(id16(t)?))).collect()
    }

    /// This device's ops on one node (`TreeOp::node`) still in the outbox, in authoring order.
    /// Reads the outbox's target index: the cost is the node's own ops, not the outbox's size.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn outbox_for(&self, node: NodeId) -> MetaResult<Vec<OutboxRow>> {
        let mut st = self.c().prepare_cached(&format!(
            "SELECT {OUTBOX_COLUMNS} FROM outbox WHERE target = ?1 ORDER BY local_id"
        ))?;
        let rows =
            st.query_map(params![node.as_bytes()], row_outbox)?.collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().map(outbox_from_raw).collect()
    }

    /// Outbox ops whose encoding contains `needle` (for example an attribute key), in authoring
    /// order. A byte search over the outbox that decodes only the matches.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn outbox_containing(&self, needle: &[u8]) -> MetaResult<Vec<OutboxRow>> {
        if needle.is_empty() {
            return self.outbox();
        }
        let mut st = self.c().prepare_cached(&format!(
            "SELECT {OUTBOX_COLUMNS} FROM outbox WHERE instr(op, ?1) > 0 ORDER BY local_id"
        ))?;
        let rows = st.query_map(params![needle], row_outbox)?.collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().map(outbox_from_raw).collect()
    }

    /// Every node with an op of this device in the outbox, once, with its parent in the local
    /// view (`None` when the local view has no such node). Ops are not decoded.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn outbox_targets(&self) -> MetaResult<Vec<(NodeId, Option<NodeId>)>> {
        let mut st = self.c().prepare_cached(
            "SELECT DISTINCT o.target, CASE WHEN l.id IS NULL THEN r.parent WHEN l.present = 1 THEN l.parent END \
             FROM outbox o LEFT JOIN l_node l ON l.id = o.target LEFT JOIN r_node r ON r.id = o.target",
        )?;
        let rows = st
            .query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<Vec<u8>>>(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(t, p)| Ok((NodeId(id16(&t)?), p.map(|p| id16(&p).map(NodeId)).transpose()?)))
            .collect()
    }

    /// Nodes with an own change still waiting for content to be stored (an op in state
    /// "waiting for blobs": an upload of its version is queued, running, paused or retrying).
    /// One pass over the outbox, ops not decoded.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn outbox_waiting_targets(&self) -> MetaResult<std::collections::HashSet<NodeId>> {
        let mut st =
            self.c().prepare_cached("SELECT DISTINCT target FROM outbox WHERE state = 0")?;
        let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?.collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().map(|t| Ok(NodeId(id16(&t)?))).collect()
    }

    /// Sealed ops not confirmed yet, in counter order.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn sealed_ops(&self) -> MetaResult<Vec<OutboxRow>> {
        let mut st = self.c().prepare_cached(&format!(
            "SELECT {OUTBOX_COLUMNS} FROM outbox WHERE state = 2 ORDER BY counter"
        ))?;
        let rows = st.query_map([], row_outbox)?.collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().map(outbox_from_raw).collect()
    }

    /// Blobs an outbox op needs, with their upload state.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn op_blobs(&self, local_id: i64) -> MetaResult<Vec<UploadRow>> {
        let mut st = self.c().prepare_cached(
            "SELECT u.blob, u.kind, u.spec, u.state, u.sha256, u.size FROM op_blob o JOIN upload u ON u.blob = o.blob \
             WHERE o.local_id = ?1 ORDER BY u.blob",
        )?;
        let rows = st.query_map(params![local_id], row_upload)?.collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().map(upload_from_raw).collect()
    }

    /// Uploads not durable yet (a count).
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn pending_upload_count(&self) -> MetaResult<usize> {
        let n: i64 = self
            .c()
            .prepare_cached("SELECT COUNT(*) FROM upload WHERE state = 0")?
            .query_row([], |r| r.get(0))?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    /// Uploads not durable yet, by blob id.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn pending_uploads(&self) -> MetaResult<Vec<UploadRow>> {
        let mut st = self
            .c()
            .prepare_cached("SELECT blob, kind, spec, state, sha256, size FROM upload WHERE state = 0 ORDER BY rowid")?;
        let rows = st.query_map([], row_upload)?.collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().map(upload_from_raw).collect()
    }

    /// One upload.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn upload(&self, blob: BlobId) -> MetaResult<Option<UploadRow>> {
        let raw = self
            .c()
            .prepare_cached(
                "SELECT blob, kind, spec, state, sha256, size FROM upload WHERE blob = ?1",
            )?
            .query_row(params![blob.as_bytes()], row_upload)
            .optional()?;
        raw.map(upload_from_raw).transpose()
    }

    /// Staged entries of a pack, by offset.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn pack_entries(&self, pack: BlobId) -> MetaResult<Vec<(u64, Vec<u8>)>> {
        let mut st = self.c().prepare_cached(
            "SELECT offset, bytes FROM pack_entry WHERE pack = ?1 ORDER BY offset",
        )?;
        let rows = st
            .query_map(params![pack.as_bytes()], |r| {
                Ok((to_u64(r.get(0)?), r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// All leases: `(blob, published)`.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn leases(&self) -> MetaResult<Vec<(BlobId, bool)>> {
        let mut st = self.c().prepare_cached("SELECT blob, published FROM lease ORDER BY blob")?;
        let rows = st
            .query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)? != 0)))?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().map(|(b, p)| Ok((BlobId(id16(&b)?), p))).collect()
    }

    /// Whether a lease of `blob` has been published.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn lease_published(&self, blob: BlobId) -> MetaResult<bool> {
        let p: Option<i64> = self
            .c()
            .prepare_cached("SELECT published FROM lease WHERE blob = ?1")?
            .query_row(params![blob.as_bytes()], |r| r.get(0))
            .optional()?;
        Ok(p == Some(1))
    }

    /// Checkpoint state of a device seen on the box.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn cp_seen(&self, device: DeviceId) -> MetaResult<Option<CheckpointSeen>> {
        let raw = self
            .c()
            .prepare_cached("SELECT revision, seq, retired, leases FROM cp_seen WHERE device = ?1")?
            .query_row(params![device.as_bytes()], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })
            .optional()?;
        raw.map(|(rev, seq, ret, leases)| {
            Ok(CheckpointSeen {
                revision: to_u64(rev),
                seq: to_u64(seq),
                retired: ret != 0,
                leases: decode_blob_list(&leases)?,
            })
        })
        .transpose()
    }

    /// Devices whose checkpoints were seen.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn cp_devices(&self) -> MetaResult<Vec<DeviceId>> {
        let mut st = self.c().prepare_cached("SELECT device FROM cp_seen ORDER BY device")?;
        let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?.collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().map(|d| Ok(DeviceId(id16(&d)?))).collect()
    }

    /// Reference count of a blob in the remote tree.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn remote_blob_refs(&self, blob: BlobId) -> MetaResult<u64> {
        let refs: Option<i64> = self
            .c()
            .prepare_cached("SELECT refs FROM r_blob WHERE blob = ?1")?
            .query_row(params![blob.as_bytes()], |r| r.get(0))
            .optional()?;
        Ok(refs.map_or(0, to_u64))
    }

    /// Whether the remote tree references `blob`, released it, or never knew it.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn blob_record(&self, blob: BlobId) -> MetaResult<BlobRecord> {
        let r: Option<(i64, Option<i64>)> = self
            .c()
            .prepare_cached("SELECT refs, released FROM r_blob WHERE blob = ?1")?
            .query_row(params![blob.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        Ok(match r {
            None => BlobRecord::Unknown,
            Some((refs, _)) if refs > 0 => BlobRecord::Referenced,
            Some((_, rel)) => BlobRecord::Released(rel.map_or(0, to_u64)),
        })
    }

    /// Position of the newest snapshot this device bootstrapped from (0 if none).
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn import_seq(&self) -> MetaResult<u64> {
        kv_u64(self.c(), K_IMPORT)
    }

    /// Local view: children of `parent` (remote children not changed locally plus local
    /// overlay entries), present ones only, ordered by name.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn local_children(&self, parent: NodeId) -> MetaResult<Vec<LocalEntry>> {
        let mut out = local_query(
            self.c(),
            "r.parent = ?1",
            "l.parent = ?1",
            Some(parent.as_bytes().as_slice()),
        )?;
        sort_by_name(&mut out);
        Ok(out)
    }

    /// Local view: the children of `parent` whose name key ([`crate::name::key`]) is one of
    /// `keys`, present and without their own trash mark (the items that hold those names, as
    /// the engine's name check sees them), in no particular order. Remote children are read
    /// through the `(parent, name_key)` index, a few hundred keys per query; the overlay's
    /// children of `parent` once.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn local_children_named(&self, parent: NodeId, keys: &[String]) -> MetaResult<Vec<LocalEntry>> {
        const CHUNK: usize = 400;
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let p = rusqlite::types::Value::Blob(parent.as_bytes().to_vec());
        for chunk in keys.chunks(CHUNK) {
            let marks = (0..chunk.len()).map(|i| format!("?{}", i + 2)).collect::<Vec<_>>();
            let cond = format!(
                "r.parent = ?1 AND r.trash IS NULL AND r.name_key IN ({})",
                marks.join(", ")
            );
            let mut args = Vec::with_capacity(chunk.len() + 1);
            args.push(p.clone());
            args.extend(chunk.iter().map(|k| rusqlite::types::Value::Text(k.clone())));
            out.extend(local_query_with(self.c(), &cond, "0", &args, false)?);
        }
        let wanted: std::collections::BTreeSet<&str> = keys.iter().map(String::as_str).collect();
        out.extend(
            local_query_with(self.c(), "0", "l.parent = ?1 AND l.trashed = 0", &[p], false)?
                .into_iter()
                .filter(|e| wanted.contains(crate::name::key(&e.name).as_str())),
        );
        Ok(out)
    }

    /// Local view: one node, if it is present (also the root).
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn local_node(&self, id: NodeId) -> MetaResult<Option<LocalEntry>> {
        if id == NodeId::ROOT {
            return Ok(Some(LocalEntry {
                id,
                present: true,
                kind: NodeKind::Folder,
                parent: id,
                name: String::new(),
                head: None,
                trashed: false,
                size: None,
                modified_ms: None,
                conflict_of: None,
                content_digest: None,
                uploading: false,
            }));
        }
        Ok(local_query(self.c(), "r.id = ?1", "l.id = ?1", Some(id.as_bytes().as_slice()))?
            .into_iter()
            .next())
    }

    /// Local view: nodes with their own trash mark (the top level of the trash), by name.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn local_trash(&self) -> MetaResult<Vec<LocalEntry>> {
        let mut out = local_query(self.c(), "r.trash IS NOT NULL", "l.trashed = 1", None)?;
        sort_by_name(&mut out);
        Ok(out)
    }

    /// Local view: every present node except the root, in no particular order (one pass over
    /// the tree, for totals).
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn local_all(&self) -> MetaResult<Vec<LocalEntry>> {
        local_query(self.c(), "1", "1", None)
    }

    /// Local view: what `top` holds, for "Get Info". A folder counts everything below it
    /// (pending changes included; items with their own trash mark and everything in them left
    /// out; the photo library's reserved folder left out; the folder itself not counted); a file
    /// counts itself. `None` if `top` is not present. One indexed query per folder of the
    /// subtree; nothing outside it is read.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn local_usage(&self, top: NodeId) -> MetaResult<Option<LocalUsage>> {
        let Some(entry) = self.local_node(top)? else { return Ok(None) };
        let mut usage = LocalUsage::default();
        if entry.kind != NodeKind::Folder {
            usage.add_file(entry.size.unwrap_or(0), entry.uploading);
            return Ok(Some(usage));
        }
        let mut seen = std::collections::HashSet::from([top]);
        let mut folders = vec![top];
        let mut st = self.c().prepare_cached(USAGE_CHILDREN)?;
        while let Some(folder) = folders.pop() {
            let rows = st
                .query_map(params![folder.as_bytes()], |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, rusqlite::types::Value>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (id, kind, trashed, size, uploading) in rows {
                let id = NodeId(id16(&id)?);
                if trashed != 0 || id == crate::photo::LIBRARY_ROOT {
                    continue;
                }
                if kind == i64::from(NodeKind::Folder.code()) {
                    if seen.insert(id) {
                        usage.folders += 1;
                        folders.push(id);
                    }
                    continue;
                }
                let size = match size {
                    rusqlite::types::Value::Integer(i) => to_u64(i),
                    rusqlite::types::Value::Blob(b) => {
                        crate::op::decode_version_bytes(&b).map_or(0, |v| v.size)
                    }
                    _ => 0,
                };
                usage.add_file(size, uploading != 0);
            }
        }
        Ok(Some(usage))
    }

    /// Local view: present nodes whose name contains `query` (compared as name keys: NFC,
    /// lower case), by name, at most `limit`. Trashed nodes and nodes inside trashed folders
    /// are included; callers filter by location.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn local_search(&self, query: &str, limit: usize) -> MetaResult<Vec<LocalEntry>> {
        let key = crate::name::key(query);
        if key.is_empty() {
            return Ok(Vec::new());
        }
        let mut out =
            local_query(self.c(), "instr(r.name_key, ?1) > 0", "1", Some(key.as_bytes()))?;
        out.retain(|e| crate::name::key(&e.name).contains(&key));
        sort_by_name(&mut out);
        out.truncate(limit);
        Ok(out)
    }

    /// Remote nodes with their own trash mark set before `cutoff_ms` (retention expired).
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn expired_trash(&self, cutoff_ms: u64) -> MetaResult<Vec<NodeId>> {
        let mut st = self.c().prepare_cached(
            "SELECT id FROM r_node WHERE trash IS NOT NULL AND trash_at <= ?1 ORDER BY id",
        )?;
        let rows = st
            .query_map(params![to_i64(cutoff_ms)], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().map(|id| Ok(NodeId(id16(&id)?))).collect()
    }

    /// Whether a version is in the local content cache.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    fn cached(&self, version: FileId) -> MetaResult<bool> {
        let s: Option<i64> = self
            .c()
            .prepare_cached("SELECT state FROM cache WHERE version = ?1")?
            .query_row(params![version.as_bytes()], |r| r.get(0))
            .optional()?;
        Ok(s == Some(1))
    }
}

fn sort_by_name(out: &mut [LocalEntry]) {
    // One name key per entry, not two per comparison.
    out.sort_by_cached_key(|e| (crate::name::key(&e.name), e.id));
}

/// Totals of an item of the local view ([`StateRead::local_usage`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LocalUsage {
    /// Files (a file counts itself).
    pub files: u64,
    /// Folders below the item (the item itself not counted).
    pub folders: u64,
    /// Bytes of the files' current versions.
    pub bytes: u64,
    /// Of `files`: content of this device not on the storage yet (as [`LocalEntry::uploading`]).
    pub uploading_files: u64,
    /// Of `bytes`: the uploading files' bytes.
    pub uploading_bytes: u64,
}

impl LocalUsage {
    fn add_file(&mut self, size: u64, uploading: bool) {
        self.files += 1;
        self.bytes = self.bytes.saturating_add(size);
        if uploading {
            self.uploading_files += 1;
            self.uploading_bytes = self.uploading_bytes.saturating_add(size);
        }
    }
}

/// The children of `?1` in the local view, only what totals need: id, kind, own trash mark,
/// size (an integer for overlay rows, the encoded head version for remote ones), uploading.
/// Same rules as [`local_query`].
const USAGE_CHILDREN: &str = "\
    SELECT r.id, r.kind, r.trash IS NOT NULL, \
           (SELECT v.body FROM r_version v WHERE v.node = r.id AND v.id = r.head), 0 \
    FROM r_node r WHERE r.parent = ?1 AND r.id != zeroblob(16) \
      AND NOT EXISTS (SELECT 1 FROM l_node l WHERE l.id = r.id) \
    UNION ALL \
    SELECT l.id, l.kind, l.trashed, l.size, \
           EXISTS (SELECT 1 FROM outbox o WHERE o.target = l.id AND o.state = 0 \
               AND substr(o.op, 1, 1) IN (x'02', x'03')) \
    FROM l_node l WHERE l.parent = ?1 AND l.present = 1";

/// Remote nodes not changed locally plus present local overlay entries, filtered by the two
/// conditions (`?1` is `arg`, bound as a blob or text).
fn local_query(
    c: &Connection,
    remote_cond: &str,
    local_cond: &str,
    arg: Option<&[u8]>,
) -> MetaResult<Vec<LocalEntry>> {
    let args: Vec<rusqlite::types::Value> = match arg {
        // Name keys are compared as text; ids as blobs.
        Some(a) if remote_cond.contains("name_key") => {
            vec![rusqlite::types::Value::Text(String::from_utf8_lossy(a).into_owned())]
        }
        Some(a) => vec![rusqlite::types::Value::Blob(a.to_vec())],
        None => Vec::new(),
    };
    local_query_with(c, remote_cond, local_cond, &args, true)
}

/// [`local_query`] with any arguments (`?1` …); `cached` keeps the statement in the cache
/// (statements whose text varies with the argument count should not fill it).
fn local_query_with(
    c: &Connection,
    remote_cond: &str,
    local_cond: &str,
    args: &[rusqlite::types::Value],
    cached: bool,
) -> MetaResult<Vec<LocalEntry>> {
    let sql = format!(
        "SELECT r.id, 1, r.kind, r.parent, r.name, r.head, r.trash IS NOT NULL, \
                (SELECT v.body FROM r_version v WHERE v.node = r.id AND v.id = r.head), r.modified, \
                (SELECT c.original FROM conflict_copy c WHERE c.node = r.id), \
                CASE WHEN r.kind = 2 THEN (SELECT m.value FROM r_meta m \
                    WHERE m.node = r.id AND m.key = '{CONTENT_DIGEST_ATTR}') END, \
                0 \
         FROM r_node r WHERE {remote_cond} AND r.id != zeroblob(16) \
           AND NOT EXISTS (SELECT 1 FROM l_node l WHERE l.id = r.id) \
         UNION ALL \
         SELECT l.id, l.present, l.kind, l.parent, l.name, l.head, l.trashed, l.size, l.modified, \
                coalesce(l.conflict_of, (SELECT c.original FROM conflict_copy c WHERE c.node = l.id)), \
                l.digest, \
                EXISTS (SELECT 1 FROM outbox o WHERE o.target = l.id AND o.state = 0 \
                    AND substr(o.op, 1, 1) IN (x'02', x'03')) \
         FROM l_node l WHERE {local_cond} AND l.present = 1"
    );
    let (mut kept, mut once);
    let st: &mut rusqlite::Statement<'_> = if cached {
        kept = c.prepare_cached(&sql)?;
        &mut kept
    } else {
        once = c.prepare(&sql)?;
        &mut once
    };
    let map = |r: &rusqlite::Row<'_>| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, Vec<u8>>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, Option<Vec<u8>>>(5)?,
            r.get::<_, i64>(6)?,
            r.get::<_, rusqlite::types::Value>(7)?,
            r.get::<_, Option<i64>>(8)?,
            r.get::<_, Option<Vec<u8>>>(9)?,
            r.get::<_, Option<Vec<u8>>>(10)?,
            r.get::<_, i64>(11)?,
        ))
    };
    let rows = st
        .query_map(rusqlite::params_from_iter(args.iter()), map)?
        .collect::<Result<Vec<_>, _>>()?;
    let mut out = Vec::with_capacity(rows.len());
    for (
        id,
        present,
        kind,
        parent,
        name,
        head,
        trashed,
        size,
        modified,
        conflict,
        digest,
        uploading,
    ) in rows
    {
        let (size, modified_ms) = match size {
            rusqlite::types::Value::Integer(i) => (Some(to_u64(i)), modified.map(to_u64)),
            rusqlite::types::Value::Blob(b) => crate::op::decode_version_bytes(&b)
                .ok()
                .map_or((None, None), |v| (Some(v.size), Some(v.modified_ms))),
            _ => (None, modified.map(to_u64)),
        };
        out.push(LocalEntry {
            id: NodeId(id16(&id)?),
            present: present != 0,
            kind: NodeKind::from_code(u8::try_from(kind).unwrap_or(1)).unwrap_or(NodeKind::Folder),
            parent: NodeId(id16(&parent)?),
            name,
            head: head.map(|h| id16(&h).map(FileId)).transpose()?,
            trashed: trashed != 0,
            size,
            modified_ms,
            conflict_of: conflict.map(|c| id16(&c).map(NodeId)).transpose()?,
            content_digest: digest,
            uploading: uploading != 0,
        });
    }
    Ok(out)
}

type RawUpload = (Vec<u8>, i64, Vec<u8>, i64, Option<Vec<u8>>, Option<i64>);

fn row_upload(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawUpload> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
}

fn upload_from_raw(raw: RawUpload) -> MetaResult<UploadRow> {
    let (blob, kind, spec, state, sha, size) = raw;
    Ok(UploadRow {
        blob: BlobId(id16(&blob)?),
        kind: u8::try_from(kind).unwrap_or(0),
        spec,
        done: state == 1,
        sha256: sha.map(|s| h32(&s)).transpose()?,
        size: size.map(to_u64),
    })
}

fn encode_blob_list(list: &[BlobId]) -> Vec<u8> {
    let mut w = Writer::new();
    w.count(list.len());
    for b in list {
        w.raw(b.as_bytes());
    }
    w.finish()
}

fn decode_blob_list(bytes: &[u8]) -> MetaResult<Vec<BlobId>> {
    let mut r = Reader::new(bytes);
    let n = r.count(usize::MAX)?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(BlobId(r.array()?));
    }
    r.finish()?;
    Ok(out)
}

fn encode_halt(e: &VerifyError) -> Vec<u8> {
    // The error is persisted by its code and debug text; the typed value is rebuilt from a
    // compact encoding of its variant fields.
    let mut w = Writer::new();
    w.str(e.code());
    w.str(&format!("{e}"));
    w.str(&format!("{e:?}"));
    w.finish()
}

fn decode_halt(b: &[u8]) -> MetaResult<HaltRecord> {
    let mut r = Reader::new(b);
    let code = r.str(256)?;
    let message = r.str(4096)?;
    let debug = r.str(4096)?;
    r.finish()?;
    Ok(HaltRecord { error: halt_variant(&code, &debug), code, message })
}

/// Rebuilds the variant from its code; fields that cannot be recovered are zero. The message
/// keeps the full detail.
fn halt_variant(code: &str, _debug: &str) -> VerifyError {
    let z = DeviceId([0; 16]);
    match code {
        "gap" => VerifyError::Gap { expected: 0, got: 0 },
        "unexpected_seq" => VerifyError::UnexpectedSeq { expected: 0, got: 0 },
        "forged" => VerifyError::Forged { seq: 0 },
        "malformed" => VerifyError::Malformed { seq: 0 },
        "unsupported_schema" => VerifyError::UnsupportedSchema { seq: 0, schema: 0 },
        "account_mismatch" => VerifyError::AccountMismatch { seq: 0 },
        "device_mismatch" => VerifyError::DeviceMismatch { seq: 0 },
        "device_gap" => VerifyError::DeviceGap { seq: 0, device: z, expected: 0, got: 0 },
        "device_fork" => VerifyError::DeviceFork { seq: 0, device: z, counter: 0 },
        "replay" => VerifyError::Replay { seq: 0, device: z, counter: 0 },
        "base_invalid" => VerifyError::BaseInvalid { seq: 0 },
        "base_chain_mismatch" => VerifyError::BaseChainMismatch { seq: 0, base_seq: 0 },
        "own_op_mismatch" => VerifyError::OwnOpMismatch { seq: 0, counter: 0 },
        "local_state_rolled_back" => VerifyError::LocalStateRolledBack { counter: 0 },
        "head_rollback" => VerifyError::HeadRollback { reported: 0, verified: 0 },
        "withheld" => VerifyError::Withheld { device: z, checkpoint_seq: 0, server_head: 0 },
        "checkpoint_fork" => VerifyError::CheckpointFork { device: z, seq: 0 },
        "checkpoint_rollback" => VerifyError::CheckpointRollback { device: z },
        "checkpoint_invalid" => VerifyError::CheckpointInvalid { device: z },
        "ack_invalid" => VerifyError::AckInvalid { seq: 0 },
        "server_violation" => VerifyError::ServerViolation,
        "snapshot_unverifiable" => VerifyError::SnapshotUnverifiable { seq: 0 },
        _ => VerifyError::SnapshotInvalid { seq: 0 },
    }
}

impl StateRead for Connection {
    fn c(&self) -> &Connection {
        self
    }
}

impl StateRead for Tx<'_> {
    fn c(&self) -> &Connection {
        self.conn()
    }
}

/// [`ChainView`] over a connection.
#[derive(Debug, Clone, Copy)]
pub struct ChainOf<'a>(pub &'a Connection);

impl ChainView for ChainOf<'_> {
    fn chain_hash(&self, seq: u64) -> MetaResult<Option<Hash32>> {
        let h: Option<Vec<u8>> = self
            .0
            .prepare_cached("SELECT hash FROM chain WHERE seq = ?1")?
            .query_row(params![to_i64(seq)], |r| r.get(0))
            .optional()?;
        h.map(|h| h32(&h)).transpose()
    }

    fn chain_floor(&self) -> MetaResult<u64> {
        kv_u64(self.0, K_FLOOR)
    }

    fn device_chain(&self, device: DeviceId) -> MetaResult<Option<DeviceChain>> {
        let raw: Option<(i64, Vec<u8>)> = self
            .0
            .prepare_cached("SELECT counter, last_hash FROM device_chain WHERE device = ?1")?
            .query_row(params![device.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        raw.map(|(c, h)| Ok(DeviceChain { counter: to_u64(c), last_hash: h32(&h)? })).transpose()
    }

    fn device_op_hash(&self, device: DeviceId, counter: u64) -> MetaResult<Option<Hash32>> {
        let h: Option<Vec<u8>> = self
            .0
            .prepare_cached("SELECT hash FROM device_op WHERE device = ?1 AND counter = ?2")?
            .query_row(params![device.as_bytes(), to_i64(counter)], |r| r.get(0))
            .optional()?;
        h.map(|h| h32(&h)).transpose()
    }

    fn own_sealed(&self, counter: u64) -> MetaResult<Option<OwnSealed>> {
        let raw: Option<RawOwn> = self
            .0
            .prepare_cached(
                "SELECT op_id, payload_hash, seq FROM outbox WHERE state = 2 AND counter = ?1",
            )?
            .query_row(params![to_i64(counter)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        let Some((op, hash, seq)) = raw else { return Ok(None) };
        let Some(hash) = hash else { return Ok(None) };
        Ok(Some(OwnSealed {
            op_id: OpId(id16(&op)?),
            payload_hash: h32(&hash)?,
            acked_seq: seq.map(to_u64),
        }))
    }
}

/// What confirming an own op released.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Confirmed {
    /// The outbox row that was confirmed.
    pub local_id: Option<i64>,
}

impl Tx<'_> {
    /// Initialises a new profile (once).
    ///
    /// # Errors
    ///
    /// [`MetaError::Invalid`] if already initialised for another identity; SQLite failures.
    pub fn init_identity(&self, account: AccountId, device: DeviceId) -> MetaResult<()> {
        if let Some((a, d)) = self.identity()? {
            if a == account && d == device {
                return Ok(());
            }
            return Err(MetaError::Invalid("database belongs to another account or device".into()));
        }
        self.kv_set(K_ACCOUNT, account.as_bytes())?;
        self.kv_set(K_DEVICE, device.as_bytes())?;
        let genesis = oplog::genesis(&account);
        self.conn().execute(
            "INSERT OR REPLACE INTO chain (seq, hash) VALUES (0, ?1)",
            params![genesis.to_vec()],
        )?;
        self.kv_set(K_CHAIN, &genesis)?;
        self.kv_set_u64(K_APPLIED, 0)?;
        self.kv_set_u64(K_FLOOR, 0)?;
        self.kv_set_u64(K_NEXT_COUNTER, 1)?;
        self.kv_set(K_LAST_OWN_HASH, &[0u8; 32])?;
        Ok(())
    }

    /// `payload_hash` of this device's last sealed op (`prev_device_op_hash` of the next).
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn last_own_hash(&self) -> MetaResult<Hash32> {
        self.kv_get(K_LAST_OWN_HASH)?.map_or(Ok([0; 32]), |v| h32(&v))
    }

    /// Persists a halt.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn set_halt(&self, e: &VerifyError) -> MetaResult<()> {
        self.kv_set(K_HALT, &encode_halt(e))
    }

    /// Clears a halt (explicit user decision, after re-seeding).
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn clear_halt(&self) -> MetaResult<()> {
        self.kv_del(K_HALT)
    }

    /// Raises the recorded server head.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn note_server_head(&self, head: u64) -> MetaResult<()> {
        if head > self.server_head()? {
            self.kv_set_u64(K_SERVER_HEAD, head)?;
        }
        Ok(())
    }

    /// Records a verified op: chain hash, device chain, own-op confirmation, and the commitments
    /// of other devices' checkpoints at this position.
    ///
    /// # Errors
    ///
    /// [`MetaError::Verify`] with [`VerifyError::CheckpointFork`] if a recorded checkpoint
    /// commitment at this position differs; SQLite failures.
    pub fn record_verified(&self, v: &VerifiedOp) -> MetaResult<Confirmed> {
        let c = self.conn();
        c.prepare_cached("INSERT OR REPLACE INTO chain (seq, hash) VALUES (?1, ?2)")?
            .execute(params![to_i64(v.seq), v.chain.to_vec()])?;
        self.kv_set_u64(K_APPLIED, v.seq)?;
        self.kv_set(K_CHAIN, &v.chain)?;
        if v.base_unverified {
            self.kv_set_u64(K_UNVERIFIED_BASES, self.unverified_bases()? + 1)?;
        }
        let h = &v.record.header;
        let mut confirmed = Confirmed::default();
        if !v.duplicate {
            c.prepare_cached(
                "INSERT INTO device_chain (device, counter, last_hash) VALUES (?1, ?2, ?3) \
                 ON CONFLICT (device) DO UPDATE SET counter = ?2, last_hash = ?3",
            )?
            .execute(params![
                h.device.as_bytes(),
                to_i64(h.counter),
                v.payload_hash.to_vec()
            ])?;
            c.prepare_cached("INSERT OR REPLACE INTO device_op (device, counter, hash, seq) VALUES (?1, ?2, ?3, ?4)")?
                .execute(params![h.device.as_bytes(), to_i64(h.counter), v.payload_hash.to_vec(), to_i64(v.seq)])?;
            c.prepare_cached("DELETE FROM device_op WHERE device = ?1 AND counter < ?2")?.execute(
                params![h.device.as_bytes(), to_i64(h.counter.saturating_sub(DEVICE_OP_HISTORY))],
            )?;
            if v.own {
                let local_id: Option<i64> = c
                    .prepare_cached("SELECT local_id FROM outbox WHERE state = 2 AND counter = ?1")?
                    .query_row(params![to_i64(h.counter)], |r| r.get(0))
                    .optional()?;
                if let Some(id) = local_id {
                    self.hook("state.confirm")?;
                    self.outbox_remove(id)?;
                    confirmed.local_id = Some(id);
                }
            }
        }
        // An op the server acknowledged at this position (or below)
        // must be the one served there. A row still waiting with such an acknowledgement was
        // displaced by another op.
        let displaced: Option<i64> = c
            .prepare_cached(
                "SELECT counter FROM outbox WHERE seq IS NOT NULL AND seq <= ?1 LIMIT 1",
            )?
            .query_row(params![to_i64(v.seq)], |r| r.get(0))
            .optional()?;
        if let Some(counter) = displaced {
            return Err(MetaError::Verify(VerifyError::OwnOpMismatch {
                seq: v.seq,
                counter: to_u64(counter),
            }));
        }
        let commitments: Vec<(Vec<u8>, Vec<u8>)> = c
            .prepare_cached("SELECT device, hash FROM commitment WHERE seq = ?1")?
            .query_map(params![to_i64(v.seq)], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        for (device, hash) in commitments {
            if h32(&hash)? != v.chain {
                return Err(MetaError::Verify(VerifyError::CheckpointFork {
                    device: DeviceId(id16(&device)?),
                    seq: v.seq,
                }));
            }
        }
        c.prepare_cached("DELETE FROM commitment WHERE seq <= ?1")?
            .execute(params![to_i64(v.seq)])?;
        Ok(confirmed)
    }

    /// Appends an op to the outbox; returns its local id.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn outbox_insert(
        &self,
        op_id: OpId,
        op: &TreeOp,
        base_seq: u64,
        authored_ms: u64,
        state: OutboxState,
        blobs: &[BlobId],
    ) -> MetaResult<i64> {
        let c = self.conn();
        c.prepare_cached(
            "INSERT INTO outbox (op_id, target, op, base_seq, authored_ms, state) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?
        .execute(params![
            op_id.as_bytes(),
            op.node().as_bytes(),
            encode_tree_op(op),
            to_i64(base_seq),
            to_i64(authored_ms),
            state.code()
        ])?;
        let id = c.last_insert_rowid();
        for b in blobs {
            self.hook("state.outbox_blob")?;
            c.prepare_cached("INSERT OR IGNORE INTO op_blob (local_id, blob) VALUES (?1, ?2)")?
                .execute(params![id, b.as_bytes()])?;
        }
        Ok(id)
    }

    /// Replaces an unsealed op's body (blob hashes filled in) and state.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn outbox_update(&self, local_id: i64, op: &TreeOp, state: OutboxState) -> MetaResult<()> {
        self.conn()
            .prepare_cached("UPDATE outbox SET op = ?2, target = ?3, state = ?4 WHERE local_id = ?1 AND state != 2")?
            .execute(params![local_id, encode_tree_op(op), op.node().as_bytes(), state.code()])?;
        Ok(())
    }

    /// Seals an op: assigns the next device counter and stores the payload, advancing the own
    /// chain.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn outbox_seal(
        &self,
        local_id: i64,
        counter: u64,
        payload: &[u8],
        payload_hash: &Hash32,
    ) -> MetaResult<()> {
        self.conn()
            .prepare_cached(
                "UPDATE outbox SET state = 2, counter = ?2, payload = ?3, payload_hash = ?4 WHERE local_id = ?1",
            )?
            .execute(params![local_id, to_i64(counter), payload, payload_hash.to_vec()])?;
        self.hook("state.seal")?;
        self.kv_set_u64(K_NEXT_COUNTER, counter + 1)?;
        self.kv_set(K_LAST_OWN_HASH, payload_hash)?;
        Ok(())
    }

    /// Records the server's acknowledgement of an own op. Returns whether the op was still in
    /// the outbox (an op confirmed meanwhile is not).
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn outbox_ack(&self, counter: u64, seq: u64) -> MetaResult<bool> {
        let n = self
            .conn()
            .prepare_cached("UPDATE outbox SET seq = ?2 WHERE state = 2 AND counter = ?1")?
            .execute(params![to_i64(counter), to_i64(seq)])?;
        Ok(n > 0)
    }

    /// Position of an own op already confirmed (from the device-op history).
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn own_confirmed_seq(
        &self,
        device: DeviceId,
        counter: u64,
    ) -> MetaResult<Option<(u64, Hash32)>> {
        let raw: Option<(i64, Vec<u8>)> = self
            .conn()
            .prepare_cached("SELECT seq, hash FROM device_op WHERE device = ?1 AND counter = ?2")?
            .query_row(params![device.as_bytes(), to_i64(counter)], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        raw.map(|(s, h)| Ok((to_u64(s), h32(&h)?))).transpose()
    }

    /// Removes an op from the outbox (confirmed or abandoned) and releases the leases and
    /// uploads only it needed.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn outbox_remove(&self, local_id: i64) -> MetaResult<()> {
        let c = self.conn();
        let blobs: Vec<Vec<u8>> = c
            .prepare_cached("SELECT blob FROM op_blob WHERE local_id = ?1")?
            .query_map(params![local_id], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        c.prepare_cached("DELETE FROM op_blob WHERE local_id = ?1")?.execute(params![local_id])?;
        c.prepare_cached("DELETE FROM outbox WHERE local_id = ?1")?.execute(params![local_id])?;
        for b in blobs {
            let still: Option<i64> = c
                .prepare_cached("SELECT 1 FROM op_blob WHERE blob = ?1 LIMIT 1")?
                .query_row(params![b], |r| r.get(0))
                .optional()?;
            if still.is_none() {
                self.hook("state.release")?;
                c.prepare_cached("DELETE FROM lease WHERE blob = ?1")?.execute(params![b])?;
                c.prepare_cached("DELETE FROM upload WHERE blob = ?1")?.execute(params![b])?;
                c.prepare_cached("DELETE FROM pack_entry WHERE pack = ?1")?.execute(params![b])?;
            }
        }
        Ok(())
    }

    /// Registers a blob this device will upload.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn upload_insert(&self, blob: BlobId, kind: u8, spec: &[u8]) -> MetaResult<()> {
        self.conn()
            .prepare_cached(
                "INSERT OR IGNORE INTO upload (blob, kind, spec, state) VALUES (?1, ?2, ?3, 0)",
            )?
            .execute(params![blob.as_bytes(), kind, spec])?;
        self.conn()
            .prepare_cached("INSERT OR IGNORE INTO lease (blob, published) VALUES (?1, 0)")?
            .execute(params![blob.as_bytes()])?;
        Ok(())
    }

    /// Records a blob as durable on storage.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn upload_done(&self, blob: BlobId, sha256: &Hash32, size: u64) -> MetaResult<()> {
        self.conn()
            .prepare_cached("UPDATE upload SET state = 1, sha256 = ?2, size = ?3 WHERE blob = ?1")?
            .execute(params![blob.as_bytes(), sha256.to_vec(), to_i64(size)])?;
        self.conn()
            .prepare_cached("DELETE FROM pack_entry WHERE pack = ?1")?
            .execute(params![blob.as_bytes()])?;
        Ok(())
    }

    /// Stages an encrypted pack entry.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn pack_entry_insert(&self, pack: BlobId, offset: u64, bytes: &[u8]) -> MetaResult<()> {
        self.conn()
            .prepare_cached(
                "INSERT OR REPLACE INTO pack_entry (pack, offset, bytes) VALUES (?1, ?2, ?3)",
            )?
            .execute(params![pack.as_bytes(), to_i64(offset), bytes])?;
        Ok(())
    }

    /// Marks leases as published (they were in a checkpoint written to the box).
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn leases_published(&self, blobs: &[BlobId]) -> MetaResult<()> {
        for b in blobs {
            self.conn()
                .prepare_cached("UPDATE lease SET published = 1 WHERE blob = ?1")?
                .execute(params![b.as_bytes()])?;
        }
        Ok(())
    }

    /// Records a checkpoint seen on the box.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn cp_seen_set(
        &self,
        device: DeviceId,
        revision: u64,
        seq: u64,
        retired: bool,
        leases: &[BlobId],
    ) -> MetaResult<()> {
        self.conn()
            .prepare_cached(
                "INSERT INTO cp_seen (device, revision, seq, retired, leases) VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT (device) DO UPDATE SET revision = ?2, seq = ?3, retired = ?4, leases = ?5",
            )?
            .execute(params![device.as_bytes(), to_i64(revision), to_i64(seq), i64::from(retired), encode_blob_list(leases)])?;
        Ok(())
    }

    /// Records a chain hash another device committed to at a position this device has not
    /// reached yet.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn commitment_add(&self, device: DeviceId, seq: u64, hash: &Hash32) -> MetaResult<()> {
        self.conn()
            .prepare_cached(
                "INSERT OR REPLACE INTO commitment (device, seq, hash) VALUES (?1, ?2, ?3)",
            )?
            .execute(params![device.as_bytes(), to_i64(seq), hash.to_vec()])?;
        Ok(())
    }

    /// Records that applying the verified log created `copy` as the content-conflict copy of
    /// `original`.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn conflict_copy_add(&self, copy: NodeId, original: NodeId) -> MetaResult<()> {
        self.conn()
            .prepare_cached("INSERT OR IGNORE INTO conflict_copy (node, original) VALUES (?1, ?2)")?
            .execute(params![copy.as_bytes(), original.as_bytes()])?;
        Ok(())
    }

    /// Replaces the local view overlay.
    ///
    /// Only the differences are written (rows that left the overlay are deleted, rows that
    /// changed are updated): the overlay is recomputed whole after every local change, and the
    /// change journal's triggers (`db::changes`) must see real changes only.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn local_replace(&self, entries: &[LocalEntry]) -> MetaResult<()> {
        let c = self.conn();
        let keep: std::collections::BTreeSet<[u8; 16]> = entries.iter().map(|e| e.id.0).collect();
        let existing = c
            .prepare_cached("SELECT id FROM l_node")?
            .query_map([], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        for id in existing {
            if <[u8; 16]>::try_from(id.as_slice()).map_or(true, |k| !keep.contains(&k)) {
                c.prepare_cached("DELETE FROM l_node WHERE id = ?1")?.execute(params![id])?;
            }
        }
        for e in entries {
            c.prepare_cached(
                "INSERT INTO l_node (id, present, kind, parent, name, head, trashed, size, modified, conflict_of, digest) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
                 ON CONFLICT (id) DO UPDATE SET present = excluded.present, kind = excluded.kind, \
                 parent = excluded.parent, name = excluded.name, head = excluded.head, \
                 trashed = excluded.trashed, size = excluded.size, modified = excluded.modified, \
                 conflict_of = excluded.conflict_of, digest = excluded.digest \
                 WHERE l_node.present IS NOT excluded.present OR l_node.kind IS NOT excluded.kind \
                 OR l_node.parent IS NOT excluded.parent OR l_node.name IS NOT excluded.name \
                 OR l_node.head IS NOT excluded.head OR l_node.trashed IS NOT excluded.trashed \
                 OR l_node.size IS NOT excluded.size OR l_node.modified IS NOT excluded.modified \
                 OR l_node.conflict_of IS NOT excluded.conflict_of OR l_node.digest IS NOT excluded.digest",
            )?
            .execute(params![
                e.id.as_bytes(),
                i64::from(e.present),
                e.kind.code(),
                e.parent.as_bytes(),
                e.name,
                e.head.as_ref().map(|h| h.as_bytes().to_vec()),
                i64::from(e.trashed),
                e.size.map(to_i64),
                e.modified_ms.map(to_i64),
                e.conflict_of.as_ref().map(|n| n.as_bytes().to_vec()),
                e.content_digest,
            ])?;
        }
        Ok(())
    }

    /// Marks a version as cached (or wanted) locally.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn cache_set(
        &self,
        version: FileId,
        cached: bool,
        bytes: u64,
        now_ms: u64,
        path: Option<&str>,
    ) -> MetaResult<()> {
        self.conn()
            .prepare_cached(
                "INSERT INTO cache (version, state, bytes, last_access, pinned, path) VALUES (?1, ?2, ?3, ?4, 0, ?5) \
                 ON CONFLICT (version) DO UPDATE SET state = ?2, bytes = ?3, last_access = ?4, path = ?5",
            )?
            .execute(params![version.as_bytes(), i64::from(cached), to_i64(bytes), to_i64(now_ms), path])?;
        Ok(())
    }

    /// Exports the remote state as a snapshot.
    ///
    /// # Errors
    ///
    /// SQLite failures; [`MetaError::Invalid`] if the profile is not initialised.
    pub fn export_snapshot(&self, written_ms: u64) -> MetaResult<SnapshotData> {
        let (account, writer) =
            self.identity()?.ok_or_else(|| MetaError::Invalid("profile not initialised".into()))?;
        let tree = self.export_tree()?;
        let c = self.conn();
        let devices: Vec<(Vec<u8>, i64, Vec<u8>)> = c
            .prepare_cached("SELECT device, counter, last_hash FROM device_chain ORDER BY device")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        let devices = devices
            .into_iter()
            .map(|(d, n, h)| {
                Ok((DeviceId(id16(&d)?), DeviceChain { counter: to_u64(n), last_hash: h32(&h)? }))
            })
            .collect::<MetaResult<Vec<_>>>()?;
        let seq = self.applied_seq()?;
        let recent: Vec<(i64, Vec<u8>)> = c
            .prepare_cached("SELECT seq, hash FROM chain WHERE seq > ?1 - ?2 ORDER BY seq")?
            .query_map(params![to_i64(seq), SNAPSHOT_RECENT_CHAIN], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut recent_chain = recent
            .into_iter()
            .map(|(s, h)| Ok((to_u64(s), h32(&h)?)))
            .collect::<MetaResult<Vec<_>>>()?;
        // Attest the chain hash at every checkpoint position this device knows (dormant
        // devices' old checkpoints), so an importer can check its commitments against them.
        let view = ChainOf(c);
        for d in self.cp_devices()? {
            if let Some(cp) = self.cp_seen(d)?
                && cp.seq > 0
                && cp.seq <= seq
                && let Some(h) = view.chain_hash(cp.seq)?
            {
                recent_chain.push((cp.seq, h));
            }
        }
        recent_chain.sort_unstable();
        recent_chain.dedup();
        Ok(SnapshotData {
            account,
            seq,
            chain: self.chain_head()?,
            writer,
            written_ms,
            tree,
            devices,
            recent_chain,
        })
    }

    /// The remote tree as a [`MemTree`].
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn export_tree(&self) -> MetaResult<MemTree> {
        export_tree(self.conn())
    }
}

/// The remote tree as a [`MemTree`], read through any connection.
///
/// # Errors
///
/// SQLite failures.
pub fn export_tree(conn: &Connection) -> MetaResult<MemTree> {
    {
        let st = super::SqlTree::new(conn, None);
        let mut t = MemTree::new();
        t.nodes.clear();
        for n in st.all_nodes()? {
            t.nodes.insert(n.id, n);
        }
        for tb in st.all_tombs()? {
            t.tombs.insert(tb.id, tb);
        }
        for v in st.all_versions()? {
            for b in v.version.content.blobs() {
                *t.blob_refs.entry(b).or_insert(0) += 1;
            }
            t.versions.entry(v.node).or_default().push(v);
        }
        for (n, k, v) in st.all_meta()? {
            t.meta.entry(n).or_default().insert(k, v);
        }
        t.modified = known_times(conn)?;
        t.reindex();
        Ok(t)
    }
}

/// Pending checkpoint commitments a snapshot at `seq` jumps over are checked against what it
/// attests; one it cannot attest stops the import (never dropped unchecked).
fn check_commitments(c: &Connection, seq: u64, attested: &BTreeMap<u64, Hash32>) -> MetaResult<()> {
    let pending: Vec<(Vec<u8>, i64, Vec<u8>)> = c
        .prepare_cached("SELECT device, seq, hash FROM commitment WHERE seq <= ?1")?
        .query_map(params![to_i64(seq)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    for (d, at, hash) in pending {
        let device = DeviceId(id16(&d)?);
        match attested.get(&to_u64(at)) {
            Some(h) if *h == h32(&hash)? => {}
            Some(_) => {
                return Err(MetaError::Verify(VerifyError::CheckpointFork {
                    device,
                    seq: to_u64(at),
                }));
            }
            None => return Err(MetaError::Verify(VerifyError::SnapshotUnverifiable { seq })),
        }
    }
    Ok(())
}

/// Display times of the remote tree's nodes that have one.
fn known_times(c: &Connection) -> MetaResult<BTreeMap<NodeId, u64>> {
    let rows: Vec<(Vec<u8>, i64)> = c
        .prepare_cached("SELECT id, modified FROM r_node WHERE modified IS NOT NULL")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter().map(|(id, ms)| Ok((NodeId(id16(&id)?), to_u64(ms)))).collect()
}

impl Tx<'_> {
    /// Replaces the remote tree with `tree` (a snapshot's). Display times are not in snapshots:
    /// the ones this device knows are kept, the rest filled from the tree.
    fn replace_tree(&self, tree: &MemTree) -> MetaResult<()> {
        let known = known_times(self.conn())?;
        let mut st = self.tree();
        st.clear()?;
        self.hook("state.import")?;
        for n in tree.nodes.values() {
            st.put_node(n)?;
        }
        for (id, ms) in tree.modified.iter().chain(&known) {
            st.touch(*id, *ms)?;
        }
        for t in tree.tombs.values() {
            st.put_tomb(t)?;
        }
        for recs in tree.versions.values() {
            for v in recs {
                st.add_version(v)?;
            }
        }
        for (n, m) in &tree.meta {
            for (k, v) in m {
                st.set_meta(*n, k, Some(v))?;
            }
        }
        super::tree::backfill_modified(self.conn())?;
        Ok(())
    }

    /// Replaces the remote state and verification state with a snapshot (bootstrap, or
    /// catching up past a compacted log). Own sealed ops the snapshot already contains are
    /// confirmed.
    ///
    /// # Errors
    ///
    /// [`MetaError::Invalid`] if the snapshot is of another account; SQLite failures.
    pub fn import_snapshot(&self, s: &SnapshotData) -> MetaResult<()> {
        let (account, device) =
            self.identity()?.ok_or_else(|| MetaError::Invalid("profile not initialised".into()))?;
        if s.account != account {
            return Err(MetaError::Invalid("snapshot of another account".into()));
        }
        self.replace_tree(&s.tree)?;
        let c = self.conn();
        // Chain history is kept (it stays valid: the snapshot continues it); where both know a
        // position they must agree, or the snapshot comes from another history.
        let view = ChainOf(c);
        let attested: BTreeMap<u64, Hash32> =
            s.recent_chain.iter().copied().chain(std::iter::once((s.seq, s.chain))).collect();
        for (seq, h) in &attested {
            if let Some(mine) = view.chain_hash(*seq)?
                && mine != *h
            {
                return Err(MetaError::Verify(VerifyError::SnapshotInvalid { seq: s.seq }));
            }
        }
        // Continuity: a device that has verified history must find its own
        // chain hash at its applied position in the snapshot; otherwise the snapshot may come
        // from another branch and importing it would silently drop verified state.
        let applied = self.applied_seq()?;
        if applied > 0 && !attested.contains_key(&applied) {
            return Err(MetaError::Verify(VerifyError::SnapshotUnverifiable { seq: s.seq }));
        }
        check_commitments(c, s.seq, &attested)?;
        // The snapshot shows this device further than its own records.
        if let Some((_, mine)) = s.devices.iter().find(|(d, _)| *d == device)
            && mine.counter >= self.next_counter()?
        {
            return Err(MetaError::Verify(VerifyError::LocalStateRolledBack {
                counter: mine.counter,
            }));
        }
        c.execute("DELETE FROM device_chain", [])?;
        let mut floor = kv_u64(c, K_FLOOR)?.min(s.seq);
        for (seq, h) in &s.recent_chain {
            c.prepare_cached("INSERT OR REPLACE INTO chain (seq, hash) VALUES (?1, ?2)")?
                .execute(params![to_i64(*seq), h.to_vec()])?;
            floor = floor.min(*seq);
        }
        c.prepare_cached("INSERT OR REPLACE INTO chain (seq, hash) VALUES (?1, ?2)")?
            .execute(params![to_i64(s.seq), s.chain.to_vec()])?;
        for (d, ch) in &s.devices {
            c.prepare_cached(
                "INSERT INTO device_chain (device, counter, last_hash) VALUES (?1, ?2, ?3)",
            )?
            .execute(params![
                d.as_bytes(),
                to_i64(ch.counter),
                ch.last_hash.to_vec()
            ])?;
            c.prepare_cached("INSERT OR REPLACE INTO device_op (device, counter, hash, seq) VALUES (?1, ?2, ?3, 0)")?
                .execute(params![d.as_bytes(), to_i64(ch.counter), ch.last_hash.to_vec()])?;
        }
        self.kv_set_u64(K_APPLIED, s.seq)?;
        self.kv_set(K_CHAIN, &s.chain)?;
        self.kv_set_u64(K_FLOOR, floor)?;
        self.kv_set_u64(K_IMPORT, s.seq)?;
        c.execute("DELETE FROM commitment WHERE seq <= ?1", params![to_i64(s.seq)])?;
        // Own sealed ops the snapshot already covers are confirmed (the snapshot holds the
        // hash of this device's last op; an earlier one is confirmed by being below it).
        if let Some((_, mine)) = s.devices.iter().find(|(d, _)| *d == device) {
            for row in self.sealed_ops()? {
                let Some(counter) = row.counter else { continue };
                if counter < mine.counter
                    || (counter == mine.counter && row.payload_hash == Some(mine.last_hash))
                {
                    self.outbox_remove(row.local_id)?;
                } else if counter == mine.counter {
                    return Err(MetaError::Verify(VerifyError::OwnOpMismatch {
                        seq: s.seq,
                        counter,
                    }));
                }
            }
        }
        // An op acknowledged at a position the snapshot covers must be in it.
        let displaced: Option<i64> = c
            .prepare_cached(
                "SELECT counter FROM outbox WHERE seq IS NOT NULL AND seq <= ?1 LIMIT 1",
            )?
            .query_row(params![to_i64(s.seq)], |r| r.get(0))
            .optional()?;
        if let Some(counter) = displaced {
            return Err(MetaError::Verify(VerifyError::OwnOpMismatch {
                seq: s.seq,
                counter: to_u64(counter),
            }));
        }
        Ok(())
    }
}
