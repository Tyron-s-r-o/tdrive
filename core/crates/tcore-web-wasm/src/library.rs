// SPDX-License-Identifier: Apache-2.0
//! The library in memory: a snapshot plus the verified op log replayed into a [`MemTree`].
//!
//! Every op is verified before it is applied ([`tcore_meta::verify::verify_next`]: AEAD under
//! the metadata key, chain hash, per-device counters and previous hashes, causal base); the
//! first op that fails stops the replay and leaves the library at the last verified position
//! (fail closed). The web device never authors ops, so the verifying device id is one no real
//! device has and `own_sealed` is never reached.

use std::collections::BTreeMap;

use tcore_crypto::{AccountId, DeviceId, MasterKey, MetadataKey, ObjectId, OpId};
use tcore_format::envelope::{self, ObjectContext};
use tcore_format::oplog;
use tcore_meta::photo::{
    ALBUMS_ROOT, AssetFacts, CaptureTime, K_ASSET, K_FAVORITE, K_HIDDEN, K_RESOURCE, K_TIME,
    LIBRARY_ROOT, ResourceInfo, ResourceRole, kind as photo_kind,
};
use tcore_meta::sealed::{SnapshotData, id_hex, open_snapshot, parse_snapshot_name, snapshot_path};
use tcore_meta::verify::{
    ChainView, DeviceChain, OwnSealed, RemoteOp, VerifyContext, VerifyError, verify_next,
};
use tcore_meta::{
    ApplyCtx, MemTree, MetaError, MetaResult, Node, NodeId, NodeKind, Stamp, TreeRead, Version,
    apply,
};

use crate::json::Json;

/// Attribute key of a file's thumbnail (`tcore-app` `THUMB_ATTR`).
pub const THUMB_ATTR: &str = "tdrive.thumb";
/// The verifying device id: no device has it (device ids are random UUID v4).
const READER: DeviceId = DeviceId([0; 16]);
/// Chain hashes kept for base checks; older bases are accepted as unverifiable, as natively.
const CHAIN_KEEP: usize = 20_000;
/// Longest op payload accepted from the frame (the server's limit is 64 KiB sealed).
const MAX_PAYLOAD: usize = envelope::MAX_OP_PAYLOAD;

/// Errors of the library.
#[derive(Debug)]
pub enum LibError {
    /// Bad input (frame, name, id).
    Input(&'static str),
    /// Verification failed (fail closed); the library stays at the last verified position.
    Verify(String),
    /// Opening or decoding failed.
    Format(String),
    /// No such item.
    NotFound,
}

impl From<MetaError> for LibError {
    fn from(e: MetaError) -> Self {
        match e {
            MetaError::Verify(v) => Self::Verify(v.to_string()),
            other => Self::Format(other.to_string()),
        }
    }
}

/// Verification state, the in-memory equivalent of the database's chain tables.
#[derive(Debug, Default)]
struct Chain {
    hashes: BTreeMap<u64, [u8; 32]>,
    floor: u64,
    devices: BTreeMap<DeviceId, DeviceChain>,
    ops: BTreeMap<(DeviceId, u64), [u8; 32]>,
}

impl ChainView for Chain {
    fn chain_hash(&self, seq: u64) -> MetaResult<Option<[u8; 32]>> {
        Ok(self.hashes.get(&seq).copied())
    }
    fn chain_floor(&self) -> MetaResult<u64> {
        Ok(self.floor)
    }
    fn device_chain(&self, d: DeviceId) -> MetaResult<Option<DeviceChain>> {
        Ok(self.devices.get(&d).copied())
    }
    fn device_op_hash(&self, d: DeviceId, c: u64) -> MetaResult<Option<[u8; 32]>> {
        Ok(self.ops.get(&(d, c)).copied())
    }
    fn own_sealed(&self, _: u64) -> MetaResult<Option<OwnSealed>> {
        Ok(None)
    }
}

/// What a replay did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Replay {
    /// Position after the replay.
    pub seq: u64,
    /// Ops applied.
    pub applied: u32,
    /// Exact duplicates chained but not applied.
    pub duplicates: u32,
}

/// The library of one account.
#[derive(Debug)]
pub struct Library {
    account: AccountId,
    key: MetadataKey,
    tree: MemTree,
    applied: u64,
    head: [u8; 32],
    chain: Chain,
    photo_order: Option<Vec<(i64, NodeId)>>,
}

/// One op of a frame from `applyOps`.
#[derive(Debug)]
pub struct FrameOp<'a> {
    /// Server position.
    pub seq: u64,
    /// Outer device id.
    pub device: DeviceId,
    /// Outer `client_op_id`.
    pub op_id: OpId,
    /// Sealed payload.
    pub payload: &'a [u8],
}

/// Parses a frame: records `seq u64 ‖ device_id[16] ‖ client_op_id[16] ‖ len u32 ‖ payload`,
/// integers big-endian, back to back.
///
/// # Errors
///
/// [`LibError::Input`] for a malformed frame.
pub fn parse_frame(mut bytes: &[u8]) -> Result<Vec<FrameOp<'_>>, LibError> {
    const BAD: LibError = LibError::Input("malformed op frame");
    let mut out = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < 8 + 16 + 16 + 4 {
            return Err(BAD);
        }
        let (head, rest) = bytes.split_at(44);
        let seq = u64::from_be_bytes(head[0..8].try_into().map_err(|_| BAD)?);
        let device = DeviceId(head[8..24].try_into().map_err(|_| BAD)?);
        let op_id = OpId(head[24..40].try_into().map_err(|_| BAD)?);
        let len = u32::from_be_bytes(head[40..44].try_into().map_err(|_| BAD)?) as usize;
        if len > MAX_PAYLOAD || rest.len() < len {
            return Err(BAD);
        }
        let (payload, rest) = rest.split_at(len);
        out.push(FrameOp { seq, device, op_id, payload });
        bytes = rest;
    }
    Ok(out)
}

/// Opens a snapshot locator registered with the server: `object_id[16] ‖ path`.
///
/// # Errors
///
/// [`LibError::Format`] if it does not open.
pub fn open_locator(
    mk: &MasterKey,
    account: AccountId,
    seq: u64,
    locator: &[u8],
) -> Result<ObjectId, LibError> {
    let plain = envelope::open(
        &mk.metadata_key(),
        &ObjectContext::SnapshotLocator { account, seq },
        locator,
    )
    .map_err(|e| LibError::Format(e.to_string()))?;
    let id: [u8; 16] = plain
        .get(..16)
        .and_then(|b| b.try_into().ok())
        .ok_or(LibError::Format("short snapshot locator".into()))?;
    Ok(ObjectId(id))
}

/// The box name of a snapshot without `meta/`.
#[must_use]
pub fn snapshot_name(seq: u64, object: ObjectId) -> String {
    let path = snapshot_path(seq, object);
    path.strip_prefix("meta/").map_or(path.clone(), str::to_owned)
}

/// Parses a node id: 32 hex digits; empty is the root.
///
/// # Errors
///
/// [`LibError::Input`].
pub fn parse_node(text: &str) -> Result<NodeId, LibError> {
    if text.is_empty() {
        return Ok(NodeId::ROOT);
    }
    tcore_meta::sealed::parse_id_hex(text).map(NodeId).ok_or(LibError::Input("node id"))
}

fn mime_of(name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "heic" | "heif" => "image/heic",
        "avif" => "image/avif",
        "svg" => "image/svg+xml",
        "tif" | "tiff" => "image/tiff",
        "dng" => "image/x-adobe-dng",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "pdf" => "application/pdf",
        "txt" | "md" | "log" | "csv" => "text/plain",
        "json" => "application/json",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

fn mime_of_uti(uti: &str) -> Option<&'static str> {
    Some(match uti {
        "public.jpeg" | "image/jpeg" => "image/jpeg",
        "public.heic" | "public.heif" | "image/heic" | "image/heif" => "image/heic",
        "public.png" | "image/png" => "image/png",
        "com.apple.quicktime-movie" | "video/quicktime" => "video/quicktime",
        "public.mpeg-4" | "video/mp4" => "video/mp4",
        "com.compuserve.gif" | "image/gif" => "image/gif",
        "org.webmproject.webp" | "image/webp" => "image/webp",
        "com.adobe.raw-image" | "com.adobe.dng" => "image/x-adobe-dng",
        _ => return None,
    })
}

impl Library {
    /// An empty library at the genesis of the account's log.
    #[must_use]
    pub fn empty(mk: &MasterKey, account: AccountId) -> Self {
        let head = oplog::genesis(&account);
        let mut chain = Chain::default();
        chain.hashes.insert(0, head);
        Self {
            account,
            key: mk.metadata_key(),
            tree: MemTree::new(),
            applied: 0,
            head,
            chain,
            photo_order: None,
        }
    }

    /// A library from a snapshot object (`meta/snapshot-<seq>-<id>`, authenticated by the key
    /// derived from the object id in its name; account and position checked).
    ///
    /// # Errors
    ///
    /// [`LibError::Input`] for a bad name, [`LibError::Verify`] for a snapshot that does not open.
    pub fn from_snapshot(
        mk: &MasterKey,
        account: AccountId,
        name: &str,
        bytes: &[u8],
    ) -> Result<Self, LibError> {
        let file = name.strip_prefix("meta/").unwrap_or(name);
        let (seq, object) = parse_snapshot_name(file).ok_or(LibError::Input("snapshot name"))?;
        let key = mk.metadata_key();
        let data = open_snapshot(&key, object, account, seq, bytes)
            .map_err(|e: VerifyError| LibError::Verify(e.to_string()))?;
        Ok(Self::from_data(key, data))
    }

    fn from_data(key: MetadataKey, s: SnapshotData) -> Self {
        let mut chain = Chain::default();
        let mut floor = s.seq;
        for (seq, h) in &s.recent_chain {
            chain.hashes.insert(*seq, *h);
            floor = floor.min(*seq);
        }
        chain.hashes.insert(s.seq, s.chain);
        chain.floor = floor;
        for (d, c) in &s.devices {
            chain.devices.insert(*d, *c);
            chain.ops.insert((*d, c.counter), c.last_hash);
        }
        Self {
            account: s.account,
            key,
            tree: s.tree,
            applied: s.seq,
            head: s.chain,
            chain,
            photo_order: None,
        }
    }

    /// Position of the last verified op.
    #[must_use]
    pub const fn seq(&self) -> u64 {
        self.applied
    }

    /// Number of live nodes.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.tree.nodes.len()
    }

    /// The tree (tests).
    #[must_use]
    pub const fn tree(&self) -> &MemTree {
        &self.tree
    }

    /// Verifies and applies ops in order. Ops at or below the current position are skipped
    /// (a page fetched twice); the first op that fails verification stops the replay with an
    /// error, after everything before it was applied.
    ///
    /// # Errors
    ///
    /// [`LibError::Verify`] (fail closed), [`LibError::Format`] for a corrupt state.
    pub fn apply_ops(&mut self, ops: &[FrameOp<'_>]) -> Result<Replay, LibError> {
        let mut report = Replay { seq: self.applied, applied: 0, duplicates: 0 };
        for op in ops {
            if op.seq <= self.applied {
                continue;
            }
            let remote = RemoteOp {
                seq: op.seq,
                device: op.device,
                op_id: op.op_id,
                payload: op.payload.to_vec(),
            };
            let ctx = VerifyContext {
                account: self.account,
                device: READER,
                key: &self.key,
                applied_seq: self.applied,
                chain: self.head,
            };
            let v = verify_next(&self.chain, &ctx, &remote)?;
            if v.duplicate {
                report.duplicates += 1;
            } else {
                let h = &v.record.header;
                let actx = ApplyCtx {
                    stamp: Stamp { seq: v.seq, device: h.device, counter: h.counter },
                    base_seq: h.base_seq,
                    authored_ms: h.authored_ms,
                    op_id: v.op_id,
                };
                apply(&mut self.tree, &actx, &v.record.op)?;
                self.chain.devices.insert(
                    h.device,
                    DeviceChain { counter: h.counter, last_hash: v.payload_hash },
                );
                self.chain.ops.insert((h.device, h.counter), v.payload_hash);
                report.applied += 1;
            }
            self.chain.hashes.insert(v.seq, v.chain);
            self.applied = v.seq;
            self.head = v.chain;
            self.photo_order = None;
            report.seq = v.seq;
        }
        while self.chain.hashes.len() > CHAIN_KEEP {
            if let Some((&first, _)) = self.chain.hashes.iter().next() {
                self.chain.hashes.remove(&first);
                self.chain.floor = self.chain.hashes.keys().next().copied().unwrap_or(self.applied);
            }
        }
        Ok(report)
    }

    /// The node, if live.
    ///
    /// # Errors
    ///
    /// [`LibError::NotFound`].
    pub fn node(&self, id: NodeId) -> Result<Node, LibError> {
        self.tree.nodes.get(&id).cloned().ok_or(LibError::NotFound)
    }

    /// Whether the node or an ancestor is in the trash.
    #[must_use]
    pub fn in_trash(&self, id: NodeId) -> bool {
        let mut cur = id;
        for _ in 0..4096 {
            let Some(n) = self.tree.nodes.get(&cur) else { return false };
            if n.trash.is_some() {
                return true;
            }
            if n.id.is_root() {
                return false;
            }
            cur = n.parent;
        }
        false
    }

    /// The head version of a file.
    #[must_use]
    pub fn head_version(&self, node: &Node) -> Option<Version> {
        let head = node.head?;
        self.tree
            .versions
            .get(&node.id)?
            .iter()
            .rev()
            .find(|v| v.version.id == head)
            .map(|v| v.version.clone())
    }

    fn meta(&self, id: NodeId) -> Option<&BTreeMap<String, Vec<u8>>> {
        self.tree.meta.get(&id)
    }

    fn has_meta(&self, id: NodeId, key: &str) -> bool {
        self.meta(id).is_some_and(|m| m.contains_key(key))
    }

    /// A metadata value.
    #[must_use]
    pub fn meta_value(&self, id: NodeId, key: &str) -> Option<&[u8]> {
        self.meta(id).and_then(|m| m.get(key)).map(Vec::as_slice)
    }

    /// Whether `id` is a photo asset.
    #[must_use]
    pub fn is_asset(&self, node: &Node) -> bool {
        node.parent == LIBRARY_ROOT
            && node.kind == NodeKind::Folder
            && self.has_meta(node.id, K_ASSET)
    }

    /// Resources of an asset with their roles, ordered by `(role, id)`.
    #[must_use]
    pub fn resources(&self, asset: NodeId) -> Vec<(ResourceRole, Node)> {
        let mut out: Vec<(ResourceRole, Node)> = self
            .tree
            .children(asset)
            .unwrap_or_default()
            .into_iter()
            .filter(|n| n.kind == NodeKind::File && n.trash.is_none())
            .map(|n| {
                let role = self
                    .meta_value(n.id, K_RESOURCE)
                    .and_then(|v| ResourceInfo::decode(v).ok())
                    .map_or(ResourceRole::Other, |i| i.role);
                (role, n)
            })
            .collect();
        out.sort_by_key(|a| (a.0, a.1.id));
        out
    }

    /// The asset's primary resource: edited, else original, else the first (tcore-app rule).
    #[must_use]
    pub fn primary_resource(&self, asset: NodeId) -> Option<Node> {
        let res = self.resources(asset);
        res.iter()
            .find(|(r, _)| *r == ResourceRole::Edited)
            .or_else(|| res.iter().find(|(r, _)| *r == ResourceRole::Original))
            .or_else(|| res.first())
            .map(|(_, n)| n.clone())
    }

    /// The resource in `role` (lowest id), if any.
    #[must_use]
    pub fn resource_in(&self, asset: NodeId, role: ResourceRole) -> Option<Node> {
        self.resources(asset).into_iter().find(|(r, _)| *r == role).map(|(_, n)| n)
    }

    /// Media type of a file: the resource's UTI if known, else from the name.
    #[must_use]
    pub fn mime(&self, node: &Node) -> &'static str {
        self.meta_value(node.id, K_RESOURCE)
            .and_then(|v| ResourceInfo::decode(v).ok())
            .and_then(|i| i.uti.as_deref().and_then(mime_of_uti))
            .unwrap_or_else(|| mime_of(&node.name))
    }

    fn entry_json(&self, j: &mut Json, n: &Node) {
        j.obj_start();
        j.key_str("id", &id_hex(&n.id.0));
        j.key_str("name", &n.name);
        match n.kind {
            NodeKind::Folder => {
                j.key_str("kind", "folder");
                j.key_null("size");
                j.key_opt_u64("mtime", self.tree.modified(n.id).ok().flatten());
                j.key_null("mime");
                j.key_bool("hasThumb", false);
            }
            NodeKind::File => {
                let v = self.head_version(n);
                j.key_str("kind", "file");
                j.key_opt_u64("size", v.as_ref().map(|v| v.size));
                j.key_opt_u64("mtime", v.as_ref().map(|v| v.modified_ms));
                j.key_str("mime", self.mime(n));
                j.key_bool("hasThumb", self.has_meta(n.id, THUMB_ATTR));
            }
        }
        j.obj_end();
    }

    /// A folder's visible children as JSON, folders first, then by name (case-insensitive).
    /// The drive root hides the photo library; trashed children are left out.
    ///
    /// # Errors
    ///
    /// [`LibError::NotFound`] for an unknown, trashed or non-folder node.
    pub fn list_folder(&self, id: NodeId) -> Result<String, LibError> {
        let node = self.node(id)?;
        if node.kind != NodeKind::Folder || self.in_trash(id) || id == LIBRARY_ROOT {
            return Err(LibError::NotFound);
        }
        let mut kids: Vec<Node> = self
            .tree
            .children(id)?
            .into_iter()
            .filter(|n| n.trash.is_none() && !(id.is_root() && n.id == LIBRARY_ROOT))
            .collect();
        kids.sort_by_cached_key(|n| (n.kind != NodeKind::Folder, n.name.to_lowercase(), n.id));
        let mut j = Json::new();
        j.arr_start();
        for n in &kids {
            self.entry_json(&mut j, n);
        }
        j.arr_end();
        Ok(j.finish())
    }

    /// Members of albums that hide their photos from the Library (`p.nolib` on the album, or on
    /// the albums root for every album). Once per timeline rebuild.
    fn library_hidden(&self) -> std::collections::BTreeSet<NodeId> {
        let on = |m: &BTreeMap<String, Vec<u8>>| {
            m.get(tcore_meta::photo::K_HIDE_FROM_LIBRARY).is_some_and(|v| v.first() == Some(&1))
        };
        let all = self.meta(ALBUMS_ROOT).is_some_and(on);
        let mut out = std::collections::BTreeSet::new();
        for (id, m) in &self.tree.meta {
            if m.get(tcore_meta::photo::K_ALBUM).and_then(|v| v.first().copied()) != Some(1)
                || !(all || on(m))
                || !self.tree.nodes.contains_key(id)
                || self.in_trash(*id)
            {
                continue;
            }
            out.extend(m.keys().filter_map(|k| tcore_meta::photo::member_of_key(k)));
        }
        out
    }

    fn photo_order(&mut self) -> &[(i64, NodeId)] {
        if self.photo_order.is_none() {
            let hidden = self.library_hidden();
            let mut order: Vec<(i64, NodeId)> = self
                .tree
                .children(LIBRARY_ROOT)
                .unwrap_or_default()
                .into_iter()
                .filter(|n| {
                    n.id != ALBUMS_ROOT
                        && n.trash.is_none()
                        && self.is_asset(n)
                        && !self.has_meta(n.id, K_HIDDEN)
                        && !hidden.contains(&n.id)
                })
                .map(|n| (self.taken_at(&n), n.id))
                .collect();
            order.sort_by(|a, b| b.cmp(a));
            self.photo_order = Some(order);
        }
        self.photo_order.as_deref().unwrap_or(&[])
    }

    fn taken_at(&self, asset: &Node) -> i64 {
        self.meta_value(asset.id, K_TIME)
            .and_then(|v| CaptureTime::decode(v).ok())
            .map(|t| t.utc_ms)
            .or_else(|| {
                self.primary_resource(asset.id)
                    .and_then(|r| self.head_version(&r))
                    .and_then(|v| i64::try_from(v.modified_ms).ok())
            })
            .unwrap_or(0)
    }

    fn asset_json(&self, j: &mut Json, id: NodeId, taken: i64) {
        let facts = self
            .meta_value(id, K_ASSET)
            .and_then(|v| AssetFacts::decode(v).ok())
            .unwrap_or_default();
        let kind = if facts.kind & photo_kind::LIVE != 0 {
            "live"
        } else if facts.kind & photo_kind::VIDEO != 0 {
            "video"
        } else {
            "photo"
        };
        let primary = self.primary_resource(id);
        j.obj_start();
        j.key_str("id", &id_hex(&id.0));
        j.key_i64("takenAt", taken);
        j.key_str("kind", kind);
        j.key_u64("width", u64::from(facts.width));
        j.key_u64("height", u64::from(facts.height));
        j.key_u64("durationMs", facts.duration_ms);
        j.key_bool("fav", self.has_meta(id, K_FAVORITE));
        j.key_bool("hasThumb", primary.as_ref().is_some_and(|p| self.has_meta(p.id, THUMB_ATTR)));
        j.obj_end();
    }

    /// The photo timeline, newest first, as JSON `{items, next, total}`; `cursor` is the index
    /// of the first item.
    pub fn photos(&mut self, cursor: usize, limit: usize) -> String {
        let order = self.photo_order().to_vec();
        let end = cursor.saturating_add(limit).min(order.len());
        let mut j = Json::new();
        j.obj_start();
        j.key("items");
        j.arr_start();
        for (taken, id) in order.get(cursor.min(order.len())..end).unwrap_or(&[]) {
            self.asset_json(&mut j, *id, *taken);
        }
        j.arr_end();
        if end < order.len() {
            j.key_u64("next", end as u64);
        } else {
            j.key_null("next");
        }
        j.key_u64("total", order.len() as u64);
        j.obj_end();
        j.finish()
    }

    /// Details of one item as JSON.
    ///
    /// # Errors
    ///
    /// [`LibError::NotFound`].
    pub fn item_info(&self, id: NodeId) -> Result<String, LibError> {
        let n = self.node(id)?;
        let mut j = Json::new();
        j.obj_start();
        j.key_str("id", &id_hex(&n.id.0));
        j.key_str("parentId", &id_hex(&n.parent.0));
        j.key_str("name", &n.name);
        j.key_bool("trashed", self.in_trash(id));
        // Ancestors below the drive root, outermost first.
        let mut path = Vec::new();
        let mut cur = n.parent;
        while !cur.is_root() && path.len() < 4096 {
            let Some(p) = self.tree.nodes.get(&cur) else { break };
            path.push((p.id, p.name.clone()));
            cur = p.parent;
        }
        j.key("path");
        j.arr_start();
        for (pid, pname) in path.iter().rev() {
            j.obj_start();
            j.key_str("id", &id_hex(&pid.0));
            j.key_str("name", pname);
            j.obj_end();
        }
        j.arr_end();
        if self.is_asset(&n) {
            let taken = self.taken_at(&n);
            j.key_str("kind", "asset");
            j.key("photo");
            self.asset_json(&mut j, id, taken);
            if let Some(t) = self.meta_value(id, K_TIME).and_then(|v| CaptureTime::decode(v).ok()) {
                j.key_opt_i64("tzOffsetMin", t.tz_offset_min.map(i64::from));
            }
            let mut variants = vec!["original", "preview"];
            if self.primary_resource(id).is_some_and(|p| self.has_meta(p.id, THUMB_ATTR)) {
                variants.push("thumb");
            }
            if self.resource_in(id, ResourceRole::LiveVideo).is_some()
                || self.resource_in(id, ResourceRole::EditedLiveVideo).is_some()
            {
                variants.push("live");
            }
            j.key("variants");
            j.arr_start();
            for v in variants {
                j.str(v);
            }
            j.arr_end();
            j.key("resources");
            j.arr_start();
            for (role, r) in self.resources(id) {
                let v = self.head_version(&r);
                j.obj_start();
                j.key_str("id", &id_hex(&r.id.0));
                j.key_u64("role", role as u64);
                j.key_str("name", &r.name);
                j.key_opt_u64("size", v.as_ref().map(|v| v.size));
                j.key_str("mime", self.mime(&r));
                j.obj_end();
            }
            j.arr_end();
        } else {
            match n.kind {
                NodeKind::Folder => {
                    j.key_str("kind", "folder");
                    j.key_opt_u64("mtime", self.tree.modified(id).ok().flatten());
                }
                NodeKind::File => {
                    let v = self.head_version(&n);
                    j.key_str("kind", "file");
                    j.key_opt_u64("size", v.as_ref().map(|v| v.size));
                    j.key_opt_u64("mtime", v.as_ref().map(|v| v.modified_ms));
                    j.key_str("mime", self.mime(&n));
                    j.key_bool("hasThumb", self.has_meta(id, THUMB_ATTR));
                    j.key("variants");
                    j.arr_start();
                    j.str("original");
                    if self.has_meta(id, THUMB_ATTR) {
                        j.str("thumb");
                    }
                    j.arr_end();
                    j.key_u64("versions", self.tree.versions.get(&id).map_or(0, Vec::len) as u64);
                }
            }
        }
        j.obj_end();
        Ok(j.finish())
    }
}
