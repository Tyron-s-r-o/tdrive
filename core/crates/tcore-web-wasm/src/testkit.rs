// SPDX-License-Identifier: Apache-2.0
//! A synthetic library written with the native crates (feature `testkit`, tests and fixture
//! tools only): sealed ops of one authoring device, a sealed snapshot, and the "box" with every
//! blob the ops reference. What the module reads back is what the apps' core writes.
#![allow(clippy::missing_panics_doc, reason = "test helpers; a panic is a failed test")]

use std::collections::BTreeMap;

use tcore_crypto::rng::SecureRandom;
use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_crypto::wrap::wrap_file_key;
use tcore_crypto::{
    AccountId, BlobId, CollectionId, CollectionKeyId, DeviceId, FileId, FileKey, MasterKey,
    ObjectId, OpId,
};
use tcore_format::content::{ContentParams, StreamEncryptor};
use tcore_format::{oplog, pack};
use tcore_meta::codec::Writer;
use tcore_meta::op::{Content, OpHeader, OpRecord, SegmentRef, TreeOp, Version, WrappedFileKey};
use tcore_meta::photo::{
    AssetFacts, CaptureTime, K_ASSET, K_RESOURCE, K_TIME, LIBRARY_NAME, LIBRARY_ROOT, ResourceInfo,
    ResourceRole, TimeSource,
};
use tcore_meta::sealed::{SnapshotData, id_hex, seal_op, seal_snapshot};
use tcore_meta::verify::DeviceChain;
use tcore_meta::{ApplyCtx, MemTree, NodeId, Stamp, apply};

/// The drive's collection.
pub const DRIVE: CollectionKeyId = CollectionKeyId { collection: CollectionId([0; 16]), epoch: 0 };

/// One sealed op as the server returns it.
#[derive(Debug, Clone)]
pub struct WireOp {
    /// Position.
    pub seq: u64,
    /// Outer device id.
    pub device: DeviceId,
    /// `client_op_id`.
    pub op_id: OpId,
    /// Sealed payload.
    pub payload: Vec<u8>,
}

/// Builds a library.
#[derive(Debug)]
pub struct Builder {
    /// Master key.
    pub mk: MasterKey,
    /// Account.
    pub account: AccountId,
    /// Authoring device.
    pub device: DeviceId,
    rng: DeterministicRandom,
    counter: u64,
    prev: [u8; 32],
    /// Chain hashes by position.
    pub chain: BTreeMap<u64, [u8; 32]>,
    /// The tree as every device computes it.
    pub tree: MemTree,
    /// Every op so far.
    pub ops: Vec<WireOp>,
    /// Blobs by `(class, name)`.
    pub objects: BTreeMap<(String, String), Vec<u8>>,
    ids: u64,
    library: bool,
}

impl Builder {
    /// A new account with a fixed key (reproducible).
    #[must_use]
    pub fn new(seed: &[u8]) -> Self {
        let mut rng = DeterministicRandom::new(seed);
        let mut b = [0u8; 32];
        rng.fill(&mut b).ok();
        let mk = MasterKey::from_bytes(b);
        let mut a = [0u8; 16];
        rng.fill(&mut a).ok();
        let account = AccountId(a);
        let mut d = [0u8; 16];
        rng.fill(&mut d).ok();
        d[0] |= 1;
        let mut chain = BTreeMap::new();
        chain.insert(0, oplog::genesis(&account));
        Self {
            mk,
            account,
            device: DeviceId(d),
            rng,
            counter: 0,
            prev: [0; 32],
            chain,
            tree: MemTree::new(),
            ops: Vec::new(),
            objects: BTreeMap::new(),
            ids: 0,
            library: false,
        }
    }

    /// Position of the last op.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.ops.len() as u64
    }

    /// A fresh id (deterministic, never zero).
    pub fn id(&mut self) -> [u8; 16] {
        self.ids += 1;
        let mut id = [0u8; 16];
        self.rng.fill(&mut id).ok();
        id[0] |= 0x80;
        id
    }

    /// Seals, chains and applies one op.
    ///
    /// # Panics
    ///
    /// If sealing or applying fails (a bug in the fixture).
    pub fn push(&mut self, op: TreeOp, authored_ms: u64) -> WireOp {
        let seq = self.seq() + 1;
        self.counter += 1;
        let op_id = OpId(self.id());
        let base_seq = seq - 1;
        let record = OpRecord {
            header: OpHeader {
                account: self.account,
                device: self.device,
                counter: self.counter,
                prev_hash: self.prev,
                base_seq,
                base_chain: self.chain[&base_seq],
                authored_ms,
            },
            op,
        };
        let payload =
            seal_op(&self.mk.metadata_key(), op_id, &record, &mut self.rng).expect("seal");
        self.prev = oplog::payload_hash(&payload);
        let c = oplog::next(&self.chain[&base_seq], seq, &op_id, &payload);
        self.chain.insert(seq, c);
        let ctx = ApplyCtx {
            stamp: Stamp { seq, device: self.device, counter: self.counter },
            base_seq,
            authored_ms,
            op_id,
        };
        apply(&mut self.tree, &ctx, &record.op).expect("apply");
        let w = WireOp { seq, device: self.device, op_id, payload };
        self.ops.push(w.clone());
        w
    }

    /// A folder.
    pub fn folder(&mut self, parent: NodeId, name: &str) -> NodeId {
        let node = NodeId(self.id());
        self.push(TreeOp::CreateFolder { node, parent, name: name.into() }, 1_700_000_000_000);
        node
    }

    /// Encrypts `plain` as a new version: packed when `packed`, else segments with `params`.
    ///
    /// # Panics
    ///
    /// On fixture bugs.
    pub fn version(
        &mut self,
        plain: &[u8],
        params: ContentParams,
        packed: bool,
        modified_ms: u64,
    ) -> Version {
        let file_id = FileId(self.id());
        let key = FileKey::generate(&mut self.rng).expect("key");
        let wrapped = wrap_file_key(&self.mk.collection_key(DRIVE), &file_id, &key, &mut self.rng)
            .expect("wrap");
        let content = if packed {
            let pack_id = BlobId(self.id());
            let entry =
                pack::seal_entry(&key, &ObjectId(file_id.0), plain, &mut self.rng).expect("entry");
            let mut blob = pack::pack_header().to_vec();
            let offset = blob.len() as u64;
            blob.extend_from_slice(&entry);
            self.objects.insert(("packs".into(), id_hex(&pack_id.0)), blob);
            Content::Packed {
                pack: pack_id,
                offset,
                length: u32::try_from(entry.len()).expect("len"),
            }
        } else {
            let mut enc =
                StreamEncryptor::new(FileKey::from_bytes(*key.expose_secret()), file_id, params);
            let mut chunks = enc.update(plain, &mut self.rng).expect("enc");
            chunks.extend(enc.finish(&mut self.rng).expect("fin"));
            let mut segs: Vec<Vec<u8>> = Vec::new();
            for c in chunks {
                if c.segment as usize >= segs.len() {
                    segs.push(Vec::new());
                }
                segs[c.segment as usize].extend_from_slice(&c.bytes);
            }
            let mut refs = Vec::new();
            for s in segs {
                let blob = BlobId(self.id());
                refs.push(SegmentRef { blob, sha256: tcore_crypto::hash::sha256(&[&s]) });
                self.objects.insert(("blobs".into(), id_hex(&blob.0)), s);
            }
            Content::Segments {
                block_size: params.block_size(),
                segment_blocks: params.segment_blocks(),
                segments: refs,
            }
        };
        Version {
            id: file_id,
            size: plain.len() as u64,
            modified_ms,
            key: WrappedFileKey { collection: DRIVE.collection, epoch: DRIVE.epoch, wrapped },
            content,
        }
    }

    /// A file with one version.
    pub fn file(
        &mut self,
        parent: NodeId,
        name: &str,
        plain: &[u8],
        params: ContentParams,
        packed: bool,
    ) -> NodeId {
        let node = NodeId(self.id());
        let version = self.version(plain, params, packed, 1_700_000_100_000);
        self.push(
            TreeOp::CreateFile { node, parent, name: name.into(), version },
            1_700_000_100_000,
        );
        node
    }

    /// Stores `image` as the thumbnail of `node` (whose head version is `version`), as tcore-app does.
    ///
    /// # Panics
    ///
    /// On fixture bugs.
    pub fn thumb(&mut self, node: NodeId, version: FileId, image: &[u8]) {
        let id = self.id();
        let key = FileKey::generate(&mut self.rng).expect("key");
        let wrapped =
            wrap_file_key(&self.mk.collection_key(DRIVE), &FileId(id), &key, &mut self.rng)
                .expect("wrap");
        let entry = pack::seal_entry(&key, &ObjectId(id), image, &mut self.rng).expect("entry");
        let mut blob = pack::pack_header().to_vec();
        blob.extend_from_slice(&entry);
        self.objects.insert(("thumbs".into(), id_hex(&id)), blob);
        let mut w = Writer::new();
        w.u8(1);
        w.raw(version.as_bytes());
        w.raw(&id);
        w.bytes(&wrapped);
        w.u32(u32::try_from(entry.len()).expect("len"));
        self.push(TreeOp::SetMeta { node, key: "tdrive.thumb".into(), value: Some(w.finish()) }, 1);
    }

    /// A photo asset with an original resource (`kind` flags of `photo::kind`).
    ///
    /// # Panics
    ///
    /// On fixture bugs.
    pub fn photo(
        &mut self,
        taken_ms: i64,
        kind: u32,
        plain: &[u8],
        packed: bool,
    ) -> (NodeId, NodeId, FileId) {
        if !self.library {
            self.push(
                TreeOp::CreateFolder {
                    node: LIBRARY_ROOT,
                    parent: NodeId::ROOT,
                    name: LIBRARY_NAME.into(),
                },
                1,
            );
            self.library = true;
        }
        let asset = NodeId(self.id());
        self.push(
            TreeOp::CreateFolder { node: asset, parent: LIBRARY_ROOT, name: id_hex(&asset.0) },
            1,
        );
        let facts = AssetFacts { kind, width: 4032, height: 3024, ..AssetFacts::default() };
        self.push(
            TreeOp::SetMeta { node: asset, key: K_ASSET.into(), value: Some(facts.encode()) },
            1,
        );
        let time =
            CaptureTime { utc_ms: taken_ms, tz_offset_min: Some(60), source: TimeSource::Embedded };
        self.push(
            TreeOp::SetMeta { node: asset, key: K_TIME.into(), value: Some(time.encode()) },
            1,
        );
        let res = NodeId(self.id());
        let version = self.version(plain, ContentParams::V1, packed, 1);
        let vid = version.id;
        self.push(
            TreeOp::CreateFile {
                node: res,
                parent: asset,
                name: format!("original-{}", id_hex(&res.0)),
                version,
            },
            1,
        );
        let info = ResourceInfo {
            role: ResourceRole::Original,
            digest: tcore_crypto::hash::sha256(&[plain]),
            upload: None,
            uti: Some("public.jpeg".into()),
        };
        self.push(
            TreeOp::SetMeta { node: res, key: K_RESOURCE.into(), value: Some(info.encode()) },
            1,
        );
        (asset, res, vid)
    }

    /// The sealed snapshot of the current state: `(name without meta/, bytes)`.
    ///
    /// # Panics
    ///
    /// On fixture bugs.
    pub fn snapshot(&mut self) -> (String, Vec<u8>) {
        let seq = self.seq();
        let object = ObjectId(self.id());
        let mut devices = Vec::new();
        if self.counter > 0 {
            devices
                .push((self.device, DeviceChain { counter: self.counter, last_hash: self.prev }));
        }
        let recent: Vec<(u64, [u8; 32])> =
            self.chain.range(seq.saturating_sub(8)..seq).map(|(s, h)| (*s, *h)).collect();
        let data = SnapshotData {
            account: self.account,
            seq,
            chain: self.chain[&seq],
            writer: self.device,
            written_ms: 1,
            tree: self.tree.clone(),
            devices,
            recent_chain: recent,
        };
        let bytes =
            seal_snapshot(&self.mk.metadata_key(), object, &data, ContentParams::V1, &mut self.rng)
                .expect("seal");
        (crate::library::snapshot_name(seq, object), bytes)
    }

    /// The ops after `seq` as an `ops_apply` frame.
    #[must_use]
    pub fn frame(&self, after: u64) -> Vec<u8> {
        let mut out = Vec::new();
        for o in self.ops.iter().filter(|o| o.seq > after) {
            out.extend_from_slice(&o.seq.to_be_bytes());
            out.extend_from_slice(o.device.as_bytes());
            out.extend_from_slice(o.op_id.as_bytes());
            out.extend_from_slice(&u32::try_from(o.payload.len()).expect("len").to_be_bytes());
            out.extend_from_slice(&o.payload);
        }
        out
    }

    /// Random bytes from the fixture's source.
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.rng.fill(&mut v).ok();
        v
    }
}
