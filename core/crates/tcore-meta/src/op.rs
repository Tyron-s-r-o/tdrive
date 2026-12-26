// SPDX-License-Identifier: Apache-2.0
//! Operation schema v1: the plaintext inside a sealed op-log payload.
//!
//! ```text
//! record      = schema (u8 = 1) ‖ header ‖ op
//! header      = account_id[16] ‖ device_id[16] ‖ device_counter u64 ‖ prev_device_op_hash[32]
//!               ‖ base_seq u64 ‖ base_chain_hash[32] ‖ authored_at_ms u64
//! op          = tag u8 ‖ fields (see `TreeOp`)
//! ```
//!
//! The header carries what the rules of the op log require inside the AEAD. The normative
//! description of every field and rule is `docs/format/META-MODEL.md`.

use tcore_crypto::{AccountId, BlobId, CollectionId, DeviceId, FileId};
use tcore_format::content::ContentParams;

use crate::codec::{CodecError, CodecResult, Reader, Writer};
use crate::ids::NodeId;

/// Schema version written by this build.
pub const SCHEMA_V1: u8 = 1;
/// Longest name accepted in an operation, in bytes (names are cut to [`crate::name::MAX_NAME`]
/// when applied).
pub const MAX_OP_NAME: usize = 1024;
/// Longest metadata key, in bytes.
pub const MAX_META_KEY: usize = 64;
/// Longest metadata value, in bytes.
pub const MAX_META_VALUE: usize = 4096;
/// Most segments one version may list (with 256 MiB segments: 1 TiB). The sealed op limit of
/// 64 KiB allows about 1,300 segment references with their hashes (≈ 340 GiB).
pub const MAX_SEGMENTS: usize = 4096;
/// Longest wrapped file key accepted.
pub const MAX_WRAPPED_KEY: usize = 256;

/// SHA-256 digest.
pub type Hash32 = [u8; 32];

/// One content segment blob.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SegmentRef {
    /// Blob holding the segment.
    pub blob: BlobId,
    /// SHA-256 of the whole segment blob as verified on storage.
    pub sha256: Hash32,
}

/// Where a version's ciphertext lives.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Content {
    /// Content-format segments, one blob each (`docs/format/content.md`).
    Segments {
        /// Plaintext bytes per block.
        block_size: u32,
        /// Blocks per full segment.
        segment_blocks: u32,
        /// The segment blobs in order; exactly as many as the layout of `size` needs.
        segments: Vec<SegmentRef>,
    },
    /// One entry of a pack blob (`docs/format/objects.md` §1); the entry's object id is the
    /// version id.
    Packed {
        /// The pack blob.
        pack: BlobId,
        /// Offset of the entry in the pack.
        offset: u64,
        /// Length of the entry (plaintext + 48).
        length: u32,
    },
}

impl Content {
    /// Blobs this content references (a pack once, segments in order).
    #[must_use]
    pub fn blobs(&self) -> Vec<BlobId> {
        match self {
            Self::Segments { segments, .. } => segments.iter().map(|s| s.blob).collect(),
            Self::Packed { pack, .. } => vec![*pack],
        }
    }
}

/// The file key of a version, wrapped by a collection key (purpose 3 of `docs/format/keys.md`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WrappedFileKey {
    /// Collection whose key wraps the file key.
    pub collection: CollectionId,
    /// Key epoch of that collection.
    pub epoch: u32,
    /// The wrapped-key blob (82 bytes for scheme 1).
    pub wrapped: Vec<u8>,
}

/// One immutable content version of a file.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Version {
    /// Version id: the file id of the content object (fresh for every version).
    pub id: FileId,
    /// Plaintext size in bytes.
    pub size: u64,
    /// Modification time of the source (unix ms), for display.
    pub modified_ms: u64,
    /// The wrapped file key.
    pub key: WrappedFileKey,
    /// Where the ciphertext lives.
    pub content: Content,
}

/// A change to the tree. Rules: `META-MODEL.md` §4.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TreeOp {
    /// Tag 1: creates a folder.
    CreateFolder {
        /// The new node.
        node: NodeId,
        /// Parent folder.
        parent: NodeId,
        /// Name.
        name: String,
    },
    /// Tag 2: creates a file with its first version.
    CreateFile {
        /// The new node.
        node: NodeId,
        /// Parent folder.
        parent: NodeId,
        /// Name.
        name: String,
        /// First content version.
        version: Version,
    },
    /// Tag 3: new content for an existing file.
    NewVersion {
        /// The file.
        node: NodeId,
        /// The head version the author replaced; `None` if the author saw no content.
        base: Option<FileId>,
        /// The new version.
        version: Version,
    },
    /// Tag 4: renames a node in place.
    Rename {
        /// The node.
        node: NodeId,
        /// New name.
        name: String,
    },
    /// Tag 5: moves a node to another folder, optionally renaming it.
    Move {
        /// The node.
        node: NodeId,
        /// New parent folder.
        parent: NodeId,
        /// New name, if it changes too.
        name: Option<String>,
    },
    /// Tag 6: moves a node (with its subtree) to the trash.
    Trash {
        /// The node.
        node: NodeId,
    },
    /// Tag 7: takes a node out of the trash.
    Restore {
        /// The node.
        node: NodeId,
    },
    /// Tag 8: permanently deletes a node (with its subtree) that is in the trash.
    Delete {
        /// The node.
        node: NodeId,
    },
    /// Tag 9: sets or removes one metadata attribute (favourite, colour label, …).
    SetMeta {
        /// The node.
        node: NodeId,
        /// Attribute key.
        key: String,
        /// New value; `None` removes the attribute.
        value: Option<Vec<u8>>,
    },
}

impl TreeOp {
    /// The node this operation targets.
    #[must_use]
    pub const fn node(&self) -> NodeId {
        match self {
            Self::CreateFolder { node, .. }
            | Self::CreateFile { node, .. }
            | Self::NewVersion { node, .. }
            | Self::Rename { node, .. }
            | Self::Move { node, .. }
            | Self::Trash { node }
            | Self::Restore { node }
            | Self::Delete { node }
            | Self::SetMeta { node, .. } => *node,
        }
    }

    /// The version this operation adds, if any.
    #[must_use]
    pub const fn version(&self) -> Option<&Version> {
        match self {
            Self::CreateFile { version, .. } | Self::NewVersion { version, .. } => Some(version),
            _ => None,
        }
    }

    /// Short name of the operation kind (logs, tests).
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::CreateFolder { .. } => "create-folder",
            Self::CreateFile { .. } => "create-file",
            Self::NewVersion { .. } => "new-version",
            Self::Rename { .. } => "rename",
            Self::Move { .. } => "move",
            Self::Trash { .. } => "trash",
            Self::Restore { .. } => "restore",
            Self::Delete { .. } => "delete",
            Self::SetMeta { .. } => "set-meta",
        }
    }
}

/// The verification fields every operation carries.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OpHeader {
    /// Account.
    pub account: AccountId,
    /// Authoring device.
    pub device: DeviceId,
    /// Per-device counter, contiguous from 1.
    pub counter: u64,
    /// `payload_hash` of the device's previous op (zero for counter 1).
    pub prev_hash: Hash32,
    /// Highest log position the author had applied when it decided on this change.
    pub base_seq: u64,
    /// The author's chain hash `C_base_seq`.
    pub base_chain: Hash32,
    /// Author's wall clock (unix ms): display and trash retention only, never ordering.
    pub authored_ms: u64,
}

/// A complete plaintext operation record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OpRecord {
    /// Verification fields.
    pub header: OpHeader,
    /// The change.
    pub op: TreeOp,
}

fn put_node(w: &mut Writer, n: NodeId) {
    w.raw(n.as_bytes());
}

fn get_node(r: &mut Reader<'_>) -> CodecResult<NodeId> {
    Ok(NodeId(r.array()?))
}

/// Encodes a version.
pub fn encode_version(w: &mut Writer, v: &Version) {
    w.raw(v.id.as_bytes());
    w.u64(v.size);
    w.u64(v.modified_ms);
    w.raw(v.key.collection.as_bytes());
    w.u32(v.key.epoch);
    w.bytes(&v.key.wrapped);
    match &v.content {
        Content::Segments { block_size, segment_blocks, segments } => {
            w.u8(1);
            w.u32(*block_size);
            w.u32(*segment_blocks);
            w.count(segments.len());
            for s in segments {
                w.raw(s.blob.as_bytes());
                w.raw(&s.sha256);
            }
        }
        Content::Packed { pack, offset, length } => {
            w.u8(2);
            w.raw(pack.as_bytes());
            w.u64(*offset);
            w.u32(*length);
        }
    }
}

/// Decodes a version and checks that its content description is consistent with its size.
///
/// # Errors
///
/// [`CodecError`] for malformed input.
pub fn decode_version(r: &mut Reader<'_>) -> CodecResult<Version> {
    let id = FileId(r.array()?);
    let size = r.u64()?;
    let modified_ms = r.u64()?;
    let collection = CollectionId(r.array()?);
    let epoch = r.u32()?;
    let wrapped = r.bytes(MAX_WRAPPED_KEY)?;
    let content = match r.u8()? {
        1 => {
            let block_size = r.u32()?;
            let segment_blocks = r.u32()?;
            let params = ContentParams::new(block_size, segment_blocks)
                .map_err(|_| CodecError::Invalid("content parameters"))?;
            let n = r.count(MAX_SEGMENTS)?;
            let mut segments = Vec::with_capacity(n);
            for _ in 0..n {
                segments.push(SegmentRef { blob: BlobId(r.array()?), sha256: r.array()? });
            }
            let layout = params.layout(size).map_err(|_| CodecError::Invalid("file too large"))?;
            if layout.segment_count() as usize != segments.len() {
                return Err(CodecError::Invalid("segment count does not match the size"));
            }
            Content::Segments { block_size, segment_blocks, segments }
        }
        2 => {
            let pack = BlobId(r.array()?);
            let offset = r.u64()?;
            let length = r.u32()?;
            let expected = size.checked_add(tcore_format::pack::ENTRY_OVERHEAD as u64);
            if offset < tcore_format::pack::PACK_HEADER_LEN as u64
                || expected != Some(u64::from(length))
            {
                return Err(CodecError::Invalid("pack entry does not match the size"));
            }
            Content::Packed { pack, offset, length }
        }
        _ => return Err(CodecError::Invalid("content tag")),
    };
    Ok(Version {
        id,
        size,
        modified_ms,
        key: WrappedFileKey { collection, epoch, wrapped },
        content,
    })
}

/// Encodes an operation body (tag and fields).
pub fn encode_op(w: &mut Writer, op: &TreeOp) {
    match op {
        TreeOp::CreateFolder { node, parent, name } => {
            w.u8(1);
            put_node(w, *node);
            put_node(w, *parent);
            w.str(name);
        }
        TreeOp::CreateFile { node, parent, name, version } => {
            w.u8(2);
            put_node(w, *node);
            put_node(w, *parent);
            w.str(name);
            encode_version(w, version);
        }
        TreeOp::NewVersion { node, base, version } => {
            w.u8(3);
            put_node(w, *node);
            match base {
                None => w.u8(0),
                Some(b) => {
                    w.u8(1);
                    w.raw(b.as_bytes());
                }
            }
            encode_version(w, version);
        }
        TreeOp::Rename { node, name } => {
            w.u8(4);
            put_node(w, *node);
            w.str(name);
        }
        TreeOp::Move { node, parent, name } => {
            w.u8(5);
            put_node(w, *node);
            put_node(w, *parent);
            match name {
                None => w.u8(0),
                Some(n) => {
                    w.u8(1);
                    w.str(n);
                }
            }
        }
        TreeOp::Trash { node } => {
            w.u8(6);
            put_node(w, *node);
        }
        TreeOp::Restore { node } => {
            w.u8(7);
            put_node(w, *node);
        }
        TreeOp::Delete { node } => {
            w.u8(8);
            put_node(w, *node);
        }
        TreeOp::SetMeta { node, key, value } => {
            w.u8(9);
            put_node(w, *node);
            w.str(key);
            match value {
                None => w.u8(0),
                Some(v) => {
                    w.u8(1);
                    w.bytes(v);
                }
            }
        }
    }
}

/// Decodes an operation body.
///
/// # Errors
///
/// [`CodecError`] for malformed input or an unknown tag.
pub fn decode_op(r: &mut Reader<'_>) -> CodecResult<TreeOp> {
    Ok(match r.u8()? {
        1 => TreeOp::CreateFolder {
            node: get_node(r)?,
            parent: get_node(r)?,
            name: r.str(MAX_OP_NAME)?,
        },
        2 => TreeOp::CreateFile {
            node: get_node(r)?,
            parent: get_node(r)?,
            name: r.str(MAX_OP_NAME)?,
            version: decode_version(r)?,
        },
        3 => {
            let node = get_node(r)?;
            let base = if r.bool()? { Some(FileId(r.array()?)) } else { None };
            TreeOp::NewVersion { node, base, version: decode_version(r)? }
        }
        4 => TreeOp::Rename { node: get_node(r)?, name: r.str(MAX_OP_NAME)? },
        5 => {
            let node = get_node(r)?;
            let parent = get_node(r)?;
            let name = if r.bool()? { Some(r.str(MAX_OP_NAME)?) } else { None };
            TreeOp::Move { node, parent, name }
        }
        6 => TreeOp::Trash { node: get_node(r)? },
        7 => TreeOp::Restore { node: get_node(r)? },
        8 => TreeOp::Delete { node: get_node(r)? },
        9 => {
            let node = get_node(r)?;
            let key = r.str(MAX_META_KEY)?;
            let value = if r.bool()? { Some(r.bytes(MAX_META_VALUE)?) } else { None };
            TreeOp::SetMeta { node, key, value }
        }
        _ => return Err(CodecError::Invalid("operation tag")),
    })
}

impl OpRecord {
    /// The canonical encoding (the plaintext that is sealed).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(SCHEMA_V1);
        let h = &self.header;
        w.raw(h.account.as_bytes());
        w.raw(h.device.as_bytes());
        w.u64(h.counter);
        w.raw(&h.prev_hash);
        w.u64(h.base_seq);
        w.raw(&h.base_chain);
        w.u64(h.authored_ms);
        encode_op(&mut w, &self.op);
        w.finish()
    }

    /// Decodes a record.
    ///
    /// # Errors
    ///
    /// [`CodecError::UnsupportedSchema`] for a schema other than 1 (an update is needed);
    /// other [`CodecError`]s for malformed input.
    pub fn decode(bytes: &[u8]) -> CodecResult<Self> {
        let mut r = Reader::new(bytes);
        let schema = r.u8()?;
        if schema != SCHEMA_V1 {
            return Err(CodecError::UnsupportedSchema(schema));
        }
        let header = OpHeader {
            account: AccountId(r.array()?),
            device: DeviceId(r.array()?),
            counter: r.u64()?,
            prev_hash: r.array()?,
            base_seq: r.u64()?,
            base_chain: r.array()?,
            authored_ms: r.u64()?,
        };
        if header.counter == 0 {
            return Err(CodecError::Invalid("device counter starts at 1"));
        }
        let op = decode_op(&mut r)?;
        r.finish()?;
        Ok(Self { header, op })
    }
}

/// Encodes a bare operation body (outbox storage).
#[must_use]
pub fn encode_tree_op(op: &TreeOp) -> Vec<u8> {
    let mut w = Writer::new();
    encode_op(&mut w, op);
    w.finish()
}

/// Decodes a bare operation body.
///
/// # Errors
///
/// [`CodecError`] for malformed input.
pub fn decode_tree_op(bytes: &[u8]) -> CodecResult<TreeOp> {
    let mut r = Reader::new(bytes);
    let op = decode_op(&mut r)?;
    r.finish()?;
    Ok(op)
}

/// Encodes a bare version (database storage).
#[must_use]
pub fn encode_version_bytes(v: &Version) -> Vec<u8> {
    let mut w = Writer::new();
    encode_version(&mut w, v);
    w.finish()
}

/// The plaintext size of a version encoded by [`encode_version_bytes`], read from its fixed
/// header without decoding the rest (totals over many versions).
#[must_use]
pub fn version_size(bytes: &[u8]) -> Option<u64> {
    let mut r = Reader::new(bytes);
    let _id: [u8; 16] = r.array().ok()?;
    r.u64().ok()
}

/// The modification time of a version encoded by [`encode_version_bytes`], read from its fixed
/// header without decoding the rest.
#[must_use]
pub fn version_modified(bytes: &[u8]) -> Option<u64> {
    let mut r = Reader::new(bytes);
    let _id: [u8; 16] = r.array().ok()?;
    let _size = r.u64().ok()?;
    r.u64().ok()
}

/// Decodes a bare version.
///
/// # Errors
///
/// [`CodecError`] for malformed input.
pub fn decode_version_bytes(bytes: &[u8]) -> CodecResult<Version> {
    let mut r = Reader::new(bytes);
    let v = decode_version(&mut r)?;
    r.finish()?;
    Ok(v)
}
