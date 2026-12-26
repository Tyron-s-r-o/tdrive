// SPDX-License-Identifier: Apache-2.0
//! Sealing operations, checkpoints and snapshots with the `tcore-format` format.
//!
//! - ops: [`tcore_format::envelope`] purpose 1, AAD = account ‖ device ‖ `client_op_id`;
//! - checkpoints `meta/heads/<device>`: envelope purpose 2 (context = device); the plaintext
//!   carries the device's verified position, its chain hash, its counter and its **blob
//!   leases** (blobs it may still reference in ops not confirmed yet — the garbage collector
//!   never deletes them);
//! - snapshots `meta/snapshot-<seq>-<object id>`: the content format under the metadata blob
//!   key of a fresh object id (`docs/format/keys.md` §2).

use tcore_crypto::rng::SecureRandom;
use tcore_crypto::{AccountId, BlobId, DeviceId, FileId, MetadataKey, ObjectId, OpId};
use tcore_format::content::{ContentParams, StreamDecryptor, StreamEncryptor};
use tcore_format::envelope::{self, ObjectContext};

use crate::codec::{CodecError, CodecResult, Reader, Writer};
use crate::error::{MetaError, MetaResult};
use crate::ids::{NodeId, Stamp};
use crate::op::{Hash32, OpRecord, decode_version, encode_version};
use crate::tree::{MemTree, Node, NodeKind, Tomb, TrashMark, VersionRec};
use crate::verify::{ChainView, DeviceChain, VerifyContext, VerifyError};

/// Seals an operation record as the server payload.
///
/// # Errors
///
/// [`MetaError::Format`] if the record is too large for one op (64 KiB sealed).
pub fn seal_op(
    key: &MetadataKey,
    op_id: OpId,
    record: &OpRecord,
    rng: &mut impl SecureRandom,
) -> MetaResult<Vec<u8>> {
    let ctx = ObjectContext::Op {
        account: record.header.account,
        device: record.header.device,
        op: op_id,
    };
    Ok(envelope::seal(key, &ctx, &record.encode(), rng)?)
}

/// Schema of checkpoints written by this build.
pub const CHECKPOINT_SCHEMA: u8 = 1;
/// Most leased blobs one checkpoint may list (it must stay below the 1 MiB object limit).
pub const MAX_LEASES: usize = 60_000;

/// A device's checkpoint on the box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// Account.
    pub account: AccountId,
    /// Writer.
    pub device: DeviceId,
    /// Incremented by every write of this device (rollback detection on the box).
    pub revision: u64,
    /// The writer's verified position.
    pub seq: u64,
    /// `C_seq`.
    pub chain: Hash32,
    /// The writer's highest sealed device counter.
    pub counter: u64,
    /// Writer's wall clock (unix ms).
    pub written_ms: u64,
    /// Blobs the writer uploaded or may upload for ops not yet confirmed at `seq`.
    pub leases: Vec<BlobId>,
    /// The device was signed out or removed: this is its final checkpoint. It stays on the box
    /// for ever (fork detection keeps using its commitment) and holds no leases.
    pub retired: bool,
}

impl Checkpoint {
    /// Canonical encoding.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(CHECKPOINT_SCHEMA);
        w.raw(self.account.as_bytes());
        w.raw(self.device.as_bytes());
        w.u64(self.revision);
        w.u64(self.seq);
        w.raw(&self.chain);
        w.u64(self.counter);
        w.u64(self.written_ms);
        w.count(self.leases.len());
        for b in &self.leases {
            w.raw(b.as_bytes());
        }
        w.bool(self.retired);
        w.finish()
    }

    /// Decodes a checkpoint.
    ///
    /// # Errors
    ///
    /// [`CodecError`] for malformed input or an unknown schema.
    pub fn decode(bytes: &[u8]) -> CodecResult<Self> {
        let mut r = Reader::new(bytes);
        let schema = r.u8()?;
        if schema != CHECKPOINT_SCHEMA {
            return Err(CodecError::UnsupportedSchema(schema));
        }
        let account = AccountId(r.array()?);
        let device = DeviceId(r.array()?);
        let revision = r.u64()?;
        let seq = r.u64()?;
        let chain = r.array()?;
        let counter = r.u64()?;
        let written_ms = r.u64()?;
        let n = r.count(MAX_LEASES)?;
        let mut leases = Vec::with_capacity(n);
        for _ in 0..n {
            leases.push(BlobId(r.array()?));
        }
        let retired = r.bool()?;
        if retired && !leases.is_empty() {
            return Err(CodecError::Invalid("a retired checkpoint holds no leases"));
        }
        r.finish()?;
        Ok(Self { account, device, revision, seq, chain, counter, written_ms, leases, retired })
    }

    /// Seals the checkpoint for `meta/heads/<device>`.
    ///
    /// # Errors
    ///
    /// [`MetaError::Format`] if too large.
    pub fn seal(&self, key: &MetadataKey, rng: &mut impl SecureRandom) -> MetaResult<Vec<u8>> {
        Ok(envelope::seal(
            key,
            &ObjectContext::Checkpoint { device: self.device },
            &self.encode(),
            rng,
        )?)
    }

    /// Opens the checkpoint found at `meta/heads/<device>` and checks that it names that
    /// device and `account`.
    ///
    /// # Errors
    ///
    /// [`VerifyError::CheckpointInvalid`] for anything wrong.
    pub fn open(
        key: &MetadataKey,
        account: AccountId,
        device: DeviceId,
        bytes: &[u8],
    ) -> Result<Self, VerifyError> {
        let invalid = VerifyError::CheckpointInvalid { device };
        let plain = envelope::open(key, &ObjectContext::Checkpoint { device }, bytes)
            .map_err(|_| invalid)?;
        let cp = Self::decode(&plain).map_err(|_| invalid)?;
        if cp.account != account || cp.device != device {
            return Err(invalid);
        }
        Ok(cp)
    }
}

/// Canonical text form of an identifier in object names on the box: 32 lower-case hex
/// digits, no separators (safe on case-insensitive file systems and in the restricted shell).
#[must_use]
pub fn id_hex(id: &[u8; 16]) -> String {
    hex(id)
}

/// Parses [`id_hex`]: exactly 32 lower-case hex digits.
#[must_use]
pub fn parse_id_hex(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 || !s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return None;
    }
    let mut id = [0u8; 16];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        id[i] = u8::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
    }
    Some(id)
}

/// Directory of the checkpoints, relative to the storage root.
pub const HEADS_DIR: &str = "meta/heads";

/// Path of one revision of a device's checkpoint, relative to the storage root:
/// `meta/heads/<device id, 32 hex>-<revision, 20 decimal digits>`.
///
/// Every revision is a new object, never an overwrite: a delayed write of an older revision
/// (a request of a crashed process, a timed-out request executed late) can then never replace
/// a newer one, which would hide leases and let garbage collection take a blob that is still
/// being uploaded. Readers take the highest revision per device; a writer deletes its own
/// older revisions once a newer one is confirmed written.
#[must_use]
pub fn checkpoint_path(device: DeviceId, revision: u64) -> String {
    format!("{HEADS_DIR}/{}-{revision:020}", id_hex(device.as_bytes()))
}

/// Parses a checkpoint file name (`<device>-<revision>`).
#[must_use]
pub fn parse_checkpoint_name(name: &str) -> Option<(DeviceId, u64)> {
    let (dev, rev) = name.split_once('-')?;
    if rev.len() != 20 || !rev.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((DeviceId(parse_id_hex(dev)?), rev.parse().ok()?))
}

/// Facts a checkpoint is checked against.
#[derive(Debug, Clone, Copy)]
pub struct CheckpointCheck {
    /// Highest revision seen before from this device (box rollback detection).
    pub high_water: Option<u64>,
    /// The latest server head this device verified as reported.
    pub server_head: u64,
    /// This device's own highest sealed counter.
    pub own_counter: u64,
    /// This device's own last written checkpoint revision.
    pub own_revision: u64,
}

/// What to remember after a checkpoint passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointOutcome {
    /// A chain hash to compare once this device reaches that position.
    pub commitment: Option<(u64, Hash32)>,
}

/// Checks another device's (or this device's own) checkpoint.
///
/// # Errors
///
/// [`VerifyError::CheckpointRollback`], [`VerifyError::LocalStateRolledBack`],
/// [`VerifyError::Withheld`], [`VerifyError::CheckpointFork`]; storage failures as
/// [`MetaError`].
pub fn check_checkpoint<V: ChainView + ?Sized>(
    view: &V,
    ctx: &VerifyContext<'_>,
    cp: &Checkpoint,
    facts: &CheckpointCheck,
) -> MetaResult<CheckpointOutcome> {
    let fail = |e: VerifyError| Err(MetaError::Verify(e));
    if facts.high_water.is_some_and(|hw| cp.revision < hw) {
        return fail(VerifyError::CheckpointRollback { device: cp.device });
    }
    if cp.device == ctx.device
        && (cp.counter > facts.own_counter
            || cp.seq > ctx.applied_seq
            || cp.revision > facts.own_revision)
    {
        return fail(VerifyError::LocalStateRolledBack { counter: cp.counter });
    }
    if cp.seq > facts.server_head {
        return fail(VerifyError::Withheld {
            device: cp.device,
            checkpoint_seq: cp.seq,
            server_head: facts.server_head,
        });
    }
    if cp.seq <= ctx.applied_seq {
        if cp.seq >= view.chain_floor()?
            && let Some(mine) = view.chain_hash(cp.seq)?
            && mine != cp.chain
        {
            return fail(VerifyError::CheckpointFork { device: cp.device, seq: cp.seq });
        }
        return Ok(CheckpointOutcome { commitment: None });
    }
    Ok(CheckpointOutcome { commitment: Some((cp.seq, cp.chain)) })
}

// ---------------------------------------------------------------------------------------------
// Snapshots

/// Schema of snapshots written by this build.
pub const SNAPSHOT_SCHEMA: u8 = 1;
const SNAPSHOT_MAGIC: &[u8; 16] = b"tdrive-snapshot\0";

/// The complete remote state at one position, plus what verification needs to continue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotData {
    /// Account.
    pub account: AccountId,
    /// Position.
    pub seq: u64,
    /// `C_seq`.
    pub chain: Hash32,
    /// Writing device.
    pub writer: DeviceId,
    /// Writer's wall clock.
    pub written_ms: u64,
    /// The tree.
    pub tree: MemTree,
    /// Device chains at `seq`.
    pub devices: Vec<(DeviceId, DeviceChain)>,
    /// Chain hashes of recent positions (lets a bootstrapped device check recent bases).
    pub recent_chain: Vec<(u64, Hash32)>,
}

fn put_stamp(w: &mut Writer, s: &Stamp) {
    w.u64(s.seq);
    w.raw(s.device.as_bytes());
    w.u64(s.counter);
}

fn get_stamp(r: &mut Reader<'_>) -> CodecResult<Stamp> {
    Ok(Stamp { seq: r.u64()?, device: DeviceId(r.array()?), counter: r.u64()? })
}

fn get_kind(r: &mut Reader<'_>) -> CodecResult<NodeKind> {
    NodeKind::from_code(r.u8()?).ok_or(CodecError::Invalid("node kind"))
}

impl SnapshotData {
    /// Canonical encoding (ordered by id, so equal states encode to equal bytes).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(SNAPSHOT_MAGIC);
        w.u8(SNAPSHOT_SCHEMA);
        w.raw(self.account.as_bytes());
        w.u64(self.seq);
        w.raw(&self.chain);
        w.raw(self.writer.as_bytes());
        w.u64(self.written_ms);
        encode_tree(&mut w, &self.tree);
        w.count(self.devices.len());
        for (d, c) in &self.devices {
            w.raw(d.as_bytes());
            w.u64(c.counter);
            w.raw(&c.last_hash);
        }
        w.count(self.recent_chain.len());
        for (s, h) in &self.recent_chain {
            w.u64(*s);
            w.raw(h);
        }
        w.finish()
    }

    /// Decodes a snapshot.
    ///
    /// # Errors
    ///
    /// [`CodecError`] for malformed input or an unknown schema.
    pub fn decode(bytes: &[u8]) -> CodecResult<Self> {
        let mut r = Reader::new(bytes);
        if &r.array::<16>()? != SNAPSHOT_MAGIC {
            return Err(CodecError::Invalid("snapshot magic"));
        }
        let schema = r.u8()?;
        if schema != SNAPSHOT_SCHEMA {
            return Err(CodecError::UnsupportedSchema(schema));
        }
        let account = AccountId(r.array()?);
        let seq = r.u64()?;
        let chain = r.array()?;
        let writer = DeviceId(r.array()?);
        let written_ms = r.u64()?;
        let tree = decode_tree(&mut r)?;
        let n = r.count(usize::MAX)?;
        let mut devices = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            devices.push((
                DeviceId(r.array()?),
                DeviceChain { counter: r.u64()?, last_hash: r.array()? },
            ));
        }
        let n = r.count(usize::MAX)?;
        let mut recent_chain = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            recent_chain.push((r.u64()?, r.array()?));
        }
        r.finish()?;
        Ok(Self { account, seq, chain, writer, written_ms, tree, devices, recent_chain })
    }
}

/// Canonical encoding of a tree state (also used to compare states in tests).
pub fn encode_tree(w: &mut Writer, t: &MemTree) {
    w.count(t.nodes.len());
    for n in t.nodes.values() {
        w.raw(n.id.as_bytes());
        w.u8(n.kind.code());
        w.raw(n.parent.as_bytes());
        w.str(&n.name);
        put_stamp(w, &n.created);
        put_stamp(w, &n.placed);
        match &n.content {
            None => w.u8(0),
            Some(s) => {
                w.u8(1);
                put_stamp(w, s);
            }
        }
        match &n.head {
            None => w.u8(0),
            Some(h) => {
                w.u8(1);
                w.raw(h.as_bytes());
            }
        }
        match &n.trash {
            None => w.u8(0),
            Some(m) => {
                w.u8(1);
                put_stamp(w, &m.stamp);
                w.u64(m.at_ms);
            }
        }
    }
    w.count(t.tombs.len());
    for tb in t.tombs.values() {
        w.raw(tb.id.as_bytes());
        w.u8(tb.kind.code());
        w.raw(tb.parent.as_bytes());
        w.str(&tb.name);
        put_stamp(w, &tb.deleted);
    }
    let versions: usize = t.versions.values().map(Vec::len).sum();
    w.count(versions);
    for recs in t.versions.values() {
        for v in recs {
            w.raw(v.node.as_bytes());
            put_stamp(w, &v.stamp);
            encode_version(w, &v.version);
        }
    }
    let metas: usize = t.meta.values().map(std::collections::BTreeMap::len).sum();
    w.count(metas);
    for (node, m) in &t.meta {
        for (k, v) in m {
            w.raw(node.as_bytes());
            w.str(k);
            w.bytes(v);
        }
    }
}

#[allow(clippy::many_single_char_names)]
fn decode_tree(r: &mut Reader<'_>) -> CodecResult<MemTree> {
    let mut t = MemTree::new();
    t.nodes.clear();
    let n = r.count(usize::MAX)?;
    for _ in 0..n {
        let id = NodeId(r.array()?);
        let kind = get_kind(r)?;
        let parent = NodeId(r.array()?);
        let name = r.str(1024)?;
        let created = get_stamp(r)?;
        let placed = get_stamp(r)?;
        let content = if r.bool()? { Some(get_stamp(r)?) } else { None };
        let head = if r.bool()? { Some(FileId(r.array()?)) } else { None };
        let trash = if r.bool()? {
            Some(TrashMark { stamp: get_stamp(r)?, at_ms: r.u64()? })
        } else {
            None
        };
        t.nodes.insert(id, Node { id, kind, parent, name, created, placed, content, head, trash });
    }
    if !t.nodes.contains_key(&NodeId::ROOT) {
        return Err(CodecError::Invalid("snapshot without root"));
    }
    let n = r.count(usize::MAX)?;
    for _ in 0..n {
        let id = NodeId(r.array()?);
        let kind = get_kind(r)?;
        let parent = NodeId(r.array()?);
        let name = r.str(1024)?;
        let deleted = get_stamp(r)?;
        t.tombs.insert(id, Tomb { id, kind, parent, name, deleted });
    }
    let n = r.count(usize::MAX)?;
    for _ in 0..n {
        let node = NodeId(r.array()?);
        let stamp = get_stamp(r)?;
        let version = decode_version(r)?;
        for b in version.content.blobs() {
            *t.blob_refs.entry(b).or_insert(0) += 1;
        }
        t.versions.entry(node).or_default().push(VersionRec { node, version, stamp });
    }
    let n = r.count(usize::MAX)?;
    for _ in 0..n {
        let node = NodeId(r.array()?);
        let k = r.str(crate::op::MAX_META_KEY)?;
        let v = r.bytes(crate::op::MAX_META_VALUE)?;
        t.meta.entry(node).or_default().insert(k, v);
    }
    t.reindex();
    Ok(t)
}

/// SHA-256 of the canonical encoding of a tree state: equal states, equal hashes.
#[must_use]
pub fn tree_hash(t: &MemTree) -> Hash32 {
    let mut w = Writer::new();
    encode_tree(&mut w, t);
    tcore_crypto::hash::sha256(&[&w.finish()])
}

/// Directory of snapshots, relative to the storage root.
pub const META_DIR: &str = "meta";

/// Path of a snapshot blob, relative to the storage root:
/// `meta/snapshot-<seq, 20 decimal digits>-<object id, 32 hex digits>`. The object id in the
/// name is what lets a device without the server derive the blob key; it is random and leaks
/// nothing.
#[must_use]
pub fn snapshot_path(seq: u64, object: ObjectId) -> String {
    format!("{META_DIR}/snapshot-{seq:020}-{}", id_hex(object.as_bytes()))
}

/// Parses a snapshot file name (`snapshot-<seq>-<object id>`).
#[must_use]
pub fn parse_snapshot_name(file_name: &str) -> Option<(u64, ObjectId)> {
    let rest = file_name.strip_prefix("snapshot-")?;
    let (seq, hex) = rest.split_once('-')?;
    if seq.len() != 20 || !seq.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((seq.parse().ok()?, ObjectId(parse_id_hex(hex)?)))
}

/// Path of a content segment blob: `blobs/<b0>/<b1>/<id>` (first two id bytes as hex).
#[must_use]
pub fn segment_blob_path(blob: BlobId) -> String {
    let h = id_hex(blob.as_bytes());
    format!("blobs/{}/{}/{h}", &h[0..2], &h[2..4])
}

/// Path of a pack blob: `packs/<b0>/<id>`.
#[must_use]
pub fn pack_blob_path(blob: BlobId) -> String {
    let h = id_hex(blob.as_bytes());
    format!("packs/{}/{h}", &h[0..2])
}

/// Encrypts a snapshot (content format; the object id is the file id).
///
/// # Errors
///
/// Format failures.
pub fn seal_snapshot(
    key: &MetadataKey,
    object: ObjectId,
    data: &SnapshotData,
    params: ContentParams,
    rng: &mut impl SecureRandom,
) -> MetaResult<Vec<u8>> {
    let mut enc = StreamEncryptor::new(key.blob_key(&object), FileId(object.0), params);
    let plain = data.encode();
    let mut out = Vec::with_capacity(plain.len() + plain.len() / 1000 + 128);
    for chunk in enc.update(&plain, rng)? {
        out.extend_from_slice(&chunk.bytes);
    }
    for chunk in enc.finish(rng)? {
        out.extend_from_slice(&chunk.bytes);
    }
    Ok(out)
}

/// Decrypts and decodes a snapshot, checking account and position.
///
/// # Errors
///
/// [`VerifyError::SnapshotInvalid`] for anything wrong.
pub fn open_snapshot(
    key: &MetadataKey,
    object: ObjectId,
    account: AccountId,
    seq: u64,
    bytes: &[u8],
) -> Result<SnapshotData, VerifyError> {
    let invalid = VerifyError::SnapshotInvalid { seq };
    let mut dec = StreamDecryptor::new(key.blob_key(&object), FileId(object.0));
    let mut plain = dec.update(bytes).map_err(|_| invalid)?;
    plain.extend(dec.finish().map_err(|_| invalid)?);
    let data = SnapshotData::decode(&plain).map_err(|_| invalid)?;
    if data.account != account || data.seq != seq {
        return Err(invalid);
    }
    Ok(data)
}

/// Raw bytes of a hash for tests and logs.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
