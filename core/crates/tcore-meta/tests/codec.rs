// SPDX-License-Identifier: Apache-2.0
//! Property tests of the canonical encodings: every value round-trips, and every accepted byte
//! string re-encodes to itself (one encoding per value); arbitrary input never panics.

#![allow(
    clippy::needless_pass_by_value,
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::default_trait_access,
    clippy::too_many_lines
)]

use proptest::prelude::*;
use tcore_crypto::{AccountId, BlobId, CollectionId, DeviceId, FileId};
use tcore_meta::op::{decode_tree_op, encode_tree_op};
use tcore_meta::sealed::{Checkpoint, SnapshotData};
use tcore_meta::{
    Content, MemTree, NodeId, OpHeader, OpRecord, SegmentRef, TreeOp, Version, WrappedFileKey,
};

fn id16() -> impl Strategy<Value = [u8; 16]> {
    any::<[u8; 16]>()
}

fn name() -> impl Strategy<Value = String> {
    prop_oneof!["[a-zA-Z0-9 ._-]{0,40}", "\\PC{0,20}"]
}

fn version() -> impl Strategy<Value = Version> {
    (
        id16(),
        0u64..20_000,
        any::<u64>(),
        id16(),
        any::<u32>(),
        proptest::collection::vec(any::<u8>(), 0..100),
        any::<bool>(),
        id16(),
    )
        .prop_flat_map(|(id, size, modified_ms, coll, epoch, wrapped, packed, pack)| {
            let key = WrappedFileKey { collection: CollectionId(coll), epoch, wrapped };
            let base = (Just(id), Just(size), Just(modified_ms), Just(key));
            if packed {
                (
                    base,
                    Just(Content::Packed {
                        pack: BlobId(pack),
                        offset: 8 + size % 1000,
                        length: u32::try_from(size + 48).unwrap_or(48),
                    }),
                )
                    .boxed()
            } else {
                // 16-byte blocks, 4 per segment: the segment count follows from the size.
                let n = size.div_ceil(64).max(1) as usize;
                (
                    base,
                    proptest::collection::vec((id16(), any::<[u8; 32]>()), n..=n).prop_map(
                        |segs| Content::Segments {
                            block_size: 16,
                            segment_blocks: 4,
                            segments: segs
                                .into_iter()
                                .map(|(b, h)| SegmentRef { blob: BlobId(b), sha256: h })
                                .collect(),
                        },
                    ),
                )
                    .boxed()
            }
        })
        .prop_map(|((id, size, modified_ms, key), content)| Version {
            id: FileId(id),
            size,
            modified_ms,
            key,
            content,
        })
}

fn tree_op() -> impl Strategy<Value = TreeOp> {
    let n = || id16().prop_map(NodeId);
    prop_oneof![
        (n(), n(), name()).prop_map(|(node, parent, name)| TreeOp::CreateFolder {
            node,
            parent,
            name
        }),
        (n(), n(), name(), version()).prop_map(|(node, parent, name, version)| {
            TreeOp::CreateFile { node, parent, name, version }
        }),
        (n(), proptest::option::of(id16()), version()).prop_map(|(node, base, version)| {
            TreeOp::NewVersion { node, base: base.map(FileId), version }
        }),
        (n(), name()).prop_map(|(node, name)| TreeOp::Rename { node, name }),
        (n(), n(), proptest::option::of(name())).prop_map(|(node, parent, name)| TreeOp::Move {
            node,
            parent,
            name
        }),
        n().prop_map(|node| TreeOp::Trash { node }),
        n().prop_map(|node| TreeOp::Restore { node }),
        n().prop_map(|node| TreeOp::Delete { node }),
        (n(), "[a-z]{0,20}", proptest::option::of(proptest::collection::vec(any::<u8>(), 0..50)))
            .prop_map(|(node, key, value)| TreeOp::SetMeta { node, key, value }),
    ]
}

fn record() -> impl Strategy<Value = OpRecord> {
    (
        id16(),
        id16(),
        1u64..,
        any::<[u8; 32]>(),
        any::<u64>(),
        any::<[u8; 32]>(),
        any::<u64>(),
        tree_op(),
    )
        .prop_map(|(a, d, counter, prev_hash, base_seq, base_chain, authored_ms, op)| {
            OpRecord {
                header: OpHeader {
                    account: AccountId(a),
                    device: DeviceId(d),
                    counter,
                    prev_hash,
                    base_seq,
                    base_chain,
                    authored_ms,
                },
                op,
            }
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn records_round_trip(r in record()) {
        let bytes = r.encode();
        prop_assert_eq!(OpRecord::decode(&bytes).unwrap(), r);
    }

    #[test]
    fn tree_ops_round_trip(op in tree_op()) {
        prop_assert_eq!(decode_tree_op(&encode_tree_op(&op)).unwrap(), op);
    }

    #[test]
    fn decoding_is_canonical_and_total(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        if let Ok(r) = OpRecord::decode(&bytes) {
            prop_assert_eq!(r.encode(), bytes.clone());
        }
        if let Ok(op) = decode_tree_op(&bytes) {
            prop_assert_eq!(encode_tree_op(&op), bytes.clone());
        }
        if let Ok(cp) = Checkpoint::decode(&bytes) {
            prop_assert_eq!(cp.encode(), bytes.clone());
        }
        let _ = SnapshotData::decode(&bytes);
    }

    #[test]
    fn mutated_records_never_panic(r in record(), at in any::<usize>(), byte in any::<u8>()) {
        let mut bytes = r.encode();
        let i = at % bytes.len();
        bytes[i] = byte;
        if let Ok(d) = OpRecord::decode(&bytes) {
            prop_assert_eq!(d.encode(), bytes.clone());
        }
        bytes.truncate(i);
        let _ = OpRecord::decode(&bytes);
    }

    #[test]
    fn checkpoints_round_trip(a in id16(), d in id16(), rev in any::<u64>(), seq in any::<u64>(), chain in any::<[u8; 32]>(),
                              counter in any::<u64>(), ms in any::<u64>(), leases in proptest::collection::vec(id16(), 0..20)) {
        let cp = Checkpoint {
            account: AccountId(a), device: DeviceId(d), revision: rev, seq, chain, counter, written_ms: ms,
            leases: leases.into_iter().map(BlobId).collect(), retired: false,
        };
        prop_assert_eq!(Checkpoint::decode(&cp.encode()).unwrap(), cp);
    }
}

#[test]
fn unknown_schema_is_reported_as_such() {
    let r = OpRecord {
        header: OpHeader {
            account: AccountId([1; 16]),
            device: DeviceId([2; 16]),
            counter: 1,
            prev_hash: [0; 32],
            base_seq: 0,
            base_chain: [0; 32],
            authored_ms: 0,
        },
        op: TreeOp::Trash { node: NodeId([3; 16]) },
    };
    let mut bytes = r.encode();
    bytes[0] = 2;
    assert_eq!(OpRecord::decode(&bytes), Err(tcore_meta::codec::CodecError::UnsupportedSchema(2)));
    bytes[0] = 1;
    // schema 1 ‖ account 16 ‖ device 16 ‖ counter 8: a zero counter is invalid.
    for b in &mut bytes[33..41] {
        *b = 0;
    }
    assert!(OpRecord::decode(&bytes).is_err());
}

#[test]
fn version_content_must_match_its_size() {
    let v = Version {
        id: FileId([1; 16]),
        size: 100,
        modified_ms: 0,
        key: WrappedFileKey { collection: CollectionId([0; 16]), epoch: 0, wrapped: vec![0; 82] },
        content: Content::Segments {
            block_size: 16,
            segment_blocks: 4,
            segments: vec![SegmentRef { blob: BlobId([2; 16]), sha256: [0; 32] }],
        },
    };
    // 100 bytes in 64-byte segments needs 2 segment references.
    let bytes = tcore_meta::op::encode_version_bytes(&v);
    assert!(tcore_meta::op::decode_version_bytes(&bytes).is_err());
}

#[test]
fn snapshot_round_trip_through_encryption() {
    use tcore_crypto::rng::testing::DeterministicRandom;
    use tcore_crypto::{MasterKey, ObjectId};
    let mut tree = MemTree::new();
    tcore_meta::TreeWrite::put_node(
        &mut tree,
        &tcore_meta::Node {
            id: NodeId([5; 16]),
            kind: tcore_meta::NodeKind::Folder,
            parent: NodeId::ROOT,
            name: "x".into(),
            created: tcore_meta::Stamp::GENESIS,
            placed: tcore_meta::Stamp::GENESIS,
            content: None,
            head: None,
            trash: None,
        },
    )
    .unwrap();
    let data = SnapshotData {
        account: AccountId([1; 16]),
        seq: 42,
        chain: [9; 32],
        writer: DeviceId([2; 16]),
        written_ms: 7,
        tree,
        devices: vec![(
            DeviceId([2; 16]),
            tcore_meta::verify::DeviceChain { counter: 3, last_hash: [4; 32] },
        )],
        recent_chain: vec![(41, [8; 32]), (42, [9; 32])],
    };
    assert_eq!(SnapshotData::decode(&data.encode()).unwrap(), data);
    let key = MasterKey::from_bytes([3; 32]).metadata_key();
    let mut rng = DeterministicRandom::new(b"snap");
    let obj = ObjectId([6; 16]);
    let params = tcore_format::content::ContentParams::new(64, 4).unwrap();
    let sealed = tcore_meta::sealed::seal_snapshot(&key, obj, &data, params, &mut rng).unwrap();
    let opened =
        tcore_meta::sealed::open_snapshot(&key, obj, AccountId([1; 16]), 42, &sealed).unwrap();
    assert_eq!(opened, data);
    // Wrong account, wrong position, wrong object id, tampering: refused.
    assert!(tcore_meta::sealed::open_snapshot(&key, obj, AccountId([9; 16]), 42, &sealed).is_err());
    assert!(tcore_meta::sealed::open_snapshot(&key, obj, AccountId([1; 16]), 41, &sealed).is_err());
    assert!(
        tcore_meta::sealed::open_snapshot(&key, ObjectId([7; 16]), AccountId([1; 16]), 42, &sealed)
            .is_err()
    );
    let mut t = sealed.clone();
    let mid = t.len() / 2;
    t[mid] ^= 1;
    assert!(tcore_meta::sealed::open_snapshot(&key, obj, AccountId([1; 16]), 42, &t).is_err());
    // Names: object id and position are recoverable from the path alone.
    let path = tcore_meta::sealed::snapshot_path(42, obj);
    let name = path.rsplit('/').next().unwrap();
    assert_eq!(tcore_meta::sealed::parse_snapshot_name(name), Some((42, obj)));
    let cp = tcore_meta::sealed::checkpoint_path(DeviceId([0xab; 16]), 7);
    assert_eq!(
        tcore_meta::sealed::parse_checkpoint_name(cp.rsplit('/').next().unwrap()),
        Some((DeviceId([0xab; 16]), 7))
    );
}
