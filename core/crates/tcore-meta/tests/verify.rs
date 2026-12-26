// SPDX-License-Identifier: Apache-2.0
//! Op-log verification: one test per failure class of the client-side checks, plus the checkpoint
//! checks.

#![allow(
    clippy::needless_pass_by_value,
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::default_trait_access,
    clippy::too_many_lines
)]

use std::collections::BTreeMap;

use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_crypto::{AccountId, DeviceId, MasterKey, MetadataKey, OpId};
use tcore_format::envelope::{self, ObjectContext};
use tcore_format::oplog;
use tcore_meta::sealed::{Checkpoint, CheckpointCheck, check_checkpoint, seal_op};
use tcore_meta::verify::{
    ChainView, DeviceChain, OwnSealed, VerifyContext, check_head, verify_next,
};
use tcore_meta::{
    MetaError, MetaResult, NodeId, OpHeader, OpRecord, RemoteOp, TreeOp, VerifyError,
};

const ACCOUNT: AccountId = AccountId([1; 16]);
const ME: DeviceId = DeviceId([0xaa; 16]);
const OTHER: DeviceId = DeviceId([0xbb; 16]);

fn key() -> MetadataKey {
    MasterKey::from_bytes([9; 32]).metadata_key()
}

#[derive(Default)]
struct Chain {
    hashes: BTreeMap<u64, [u8; 32]>,
    floor: u64,
    devices: BTreeMap<DeviceId, DeviceChain>,
    ops: BTreeMap<(DeviceId, u64), [u8; 32]>,
    own: BTreeMap<u64, OwnSealed>,
    applied: u64,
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
    fn own_sealed(&self, c: u64) -> MetaResult<Option<OwnSealed>> {
        Ok(self.own.get(&c).copied())
    }
}

impl Chain {
    fn new() -> Self {
        let mut c = Self::default();
        c.hashes.insert(0, oplog::genesis(&ACCOUNT));
        c
    }

    fn head(&self) -> [u8; 32] {
        self.hashes[&self.applied]
    }

    fn ctx<'a>(&self, k: &'a MetadataKey) -> VerifyContext<'a> {
        VerifyContext {
            account: ACCOUNT,
            device: ME,
            key: k,
            applied_seq: self.applied,
            chain: self.head(),
        }
    }

    fn verify(&self, op: &RemoteOp) -> Result<tcore_meta::verify::VerifiedOp, VerifyError> {
        let k = key();
        match verify_next(self, &self.ctx(&k), op) {
            Ok(v) => Ok(v),
            Err(MetaError::Verify(e)) => Err(e),
            Err(e) => panic!("{e}"),
        }
    }

    /// Verifies and records (as the database would).
    fn accept(&mut self, op: &RemoteOp) -> tcore_meta::verify::VerifiedOp {
        let v = self.verify(op).expect("valid op");
        self.applied = v.seq;
        self.hashes.insert(v.seq, v.chain);
        if !v.duplicate {
            let h = &v.record.header;
            self.devices
                .insert(h.device, DeviceChain { counter: h.counter, last_hash: v.payload_hash });
            self.ops.insert((h.device, h.counter), v.payload_hash);
            if v.own {
                self.own.remove(&h.counter);
            }
        }
        v
    }
}

/// Builds sealed ops of one device.
struct Author {
    device: DeviceId,
    counter: u64,
    prev: [u8; 32],
    rng: DeterministicRandom,
}

impl Author {
    fn new(device: DeviceId) -> Self {
        Self { device, counter: 0, prev: [0; 32], rng: DeterministicRandom::new(device.as_bytes()) }
    }

    fn op(&mut self, seq: u64, base_seq: u64, base_chain: [u8; 32]) -> RemoteOp {
        self.counter += 1;
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&seq.to_be_bytes());
        id[8] = self.device.0[0];
        id[9] = u8::try_from(self.counter % 256).unwrap_or(0);
        let op_id = OpId(id);
        let record = OpRecord {
            header: OpHeader {
                account: ACCOUNT,
                device: self.device,
                counter: self.counter,
                prev_hash: self.prev,
                base_seq,
                base_chain,
                authored_ms: 0,
            },
            op: TreeOp::Trash { node: NodeId([7; 16]) },
        };
        let payload = seal_op(&key(), op_id, &record, &mut self.rng).expect("seal");
        self.prev = oplog::payload_hash(&payload);
        RemoteOp { seq, device: self.device, op_id, payload }
    }
}

fn honest_log(n: u64) -> (Chain, Vec<RemoteOp>) {
    let mut chain = Chain::new();
    let mut other = Author::new(OTHER);
    let mut ops = Vec::new();
    for seq in 1..=n {
        let base = seq - 1;
        let op = other.op(seq, base, chain.hashes[&base]);
        chain.accept(&op);
        ops.push(op);
    }
    (chain, ops)
}

#[test]
fn an_honest_log_verifies_and_chains() {
    let (chain, ops) = honest_log(5);
    let mut c = oplog::genesis(&ACCOUNT);
    for o in &ops {
        c = oplog::next(&c, o.seq, &o.op_id, &o.payload);
    }
    assert_eq!(chain.head(), c);
}

#[test]
fn gaps_and_unexpected_positions() {
    let (chain, _) = honest_log(3);
    let mut a = Author::new(DeviceId([0xcc; 16]));
    let op = a.op(5, 3, chain.head());
    assert_eq!(chain.verify(&op).unwrap_err(), VerifyError::Gap { expected: 4, got: 5 });
    let mut op = a.op(4, 3, chain.head());
    op.seq = 3;
    assert!(matches!(chain.verify(&op).unwrap_err(), VerifyError::UnexpectedSeq { .. }));
}

#[test]
fn tampering_and_reattribution_fail_authentication() {
    let (chain, _) = honest_log(2);
    let mut a = Author::new(DeviceId([0xcc; 16]));
    let good = a.op(3, 2, chain.head());
    let mut t = good.clone();
    let mid = t.payload.len() / 2;
    t.payload[mid] ^= 1;
    assert_eq!(chain.verify(&t).unwrap_err(), VerifyError::Forged { seq: 3 });
    let mut t = good.clone();
    t.device = DeviceId([0xdd; 16]);
    assert_eq!(chain.verify(&t).unwrap_err(), VerifyError::Forged { seq: 3 });
    let mut t = good;
    t.op_id = OpId([0xee; 16]);
    assert_eq!(chain.verify(&t).unwrap_err(), VerifyError::Forged { seq: 3 });
}

fn seal_raw(header: OpHeader, ctx_device: DeviceId, op_id: OpId) -> Vec<u8> {
    let record = OpRecord { header, op: TreeOp::Trash { node: NodeId([7; 16]) } };
    let ctx = ObjectContext::Op { account: ACCOUNT, device: ctx_device, op: op_id };
    envelope::seal(&key(), &ctx, &record.encode(), &mut DeterministicRandom::new(b"raw"))
        .expect("seal")
}

#[test]
fn inner_header_must_match() {
    let (chain, _) = honest_log(1);
    let h = OpHeader {
        account: AccountId([2; 16]),
        device: OTHER,
        counter: 2,
        prev_hash: chain.devices[&OTHER].last_hash,
        base_seq: 1,
        base_chain: chain.head(),
        authored_ms: 0,
    };
    let op_id = OpId([3; 16]);
    let op = RemoteOp { seq: 2, device: OTHER, op_id, payload: seal_raw(h.clone(), OTHER, op_id) };
    assert_eq!(chain.verify(&op).unwrap_err(), VerifyError::AccountMismatch { seq: 2 });
    let h2 = OpHeader { account: ACCOUNT, device: DeviceId([0xcc; 16]), ..h };
    let op = RemoteOp { seq: 2, device: OTHER, op_id, payload: seal_raw(h2, OTHER, op_id) };
    assert_eq!(chain.verify(&op).unwrap_err(), VerifyError::DeviceMismatch { seq: 2 });
}

#[test]
fn device_chain_detects_withholding_forks_and_replays() {
    let (mut chain, ops) = honest_log(3);
    // An exact duplicate of a known op under a new position is chained but not applied.
    let mut dup = ops[1].clone();
    dup.seq = 4;
    let v = chain.accept(&dup);
    assert!(v.duplicate);
    // A different op under an already used counter: equivocation.
    let mut fork_author = Author::new(OTHER);
    let _ = fork_author.op(1, 0, oplog::genesis(&ACCOUNT));
    let forked = fork_author.op(5, 4, chain.head()); // counter 2, different payload
    assert!(matches!(
        chain.verify(&forked).unwrap_err(),
        VerifyError::DeviceFork { counter: 2, .. }
    ));
    // A counter that skips: a withheld op.
    let mut skipper = Author::new(OTHER);
    skipper.counter = 4;
    skipper.prev = chain.devices[&OTHER].last_hash;
    let skipped = skipper.op(5, 4, chain.head()); // counter 5, expected 4
    assert!(matches!(
        chain.verify(&skipped).unwrap_err(),
        VerifyError::DeviceGap { expected: 4, got: 5, .. }
    ));
    // The right counter but a broken link to the previous op.
    let mut liar = Author::new(OTHER);
    liar.counter = 3;
    let broken = liar.op(5, 4, chain.head());
    assert!(matches!(
        chain.verify(&broken).unwrap_err(),
        VerifyError::DeviceFork { counter: 4, .. }
    ));
    // An old op whose hash this device no longer remembers: replay.
    chain.ops.remove(&(OTHER, 1));
    let mut old = ops[0].clone();
    old.seq = 5;
    assert!(matches!(chain.verify(&old).unwrap_err(), VerifyError::Replay { counter: 1, .. }));
}

#[test]
fn causal_base_is_checked() {
    let (chain, _) = honest_log(3);
    let mut a = Author::new(DeviceId([0xcc; 16]));
    let bad = a.op(4, 4, chain.head());
    assert_eq!(chain.verify(&bad).unwrap_err(), VerifyError::BaseInvalid { seq: 4 });
    let mut a = Author::new(DeviceId([0xcc; 16]));
    let forked = a.op(4, 2, [0x55; 32]);
    assert_eq!(
        chain.verify(&forked).unwrap_err(),
        VerifyError::BaseChainMismatch { seq: 4, base_seq: 2 }
    );
    // Below the chain floor (bootstrapped from a snapshot) the base cannot be checked.
    let mut c2 = Chain::new();
    c2.applied = 3;
    c2.floor = 3;
    c2.hashes.insert(3, chain.head());
    let mut a = Author::new(DeviceId([0xcc; 16]));
    let old_base = a.op(4, 1, [0x55; 32]);
    assert!(c2.verify(&old_base).expect("accepted").base_unverified);
}

#[test]
fn own_ops_must_be_what_this_device_sealed() {
    let (mut chain, _) = honest_log(2);
    let mut me = Author::new(ME);
    let mine = me.op(3, 2, chain.head());
    // Unknown own op: the local state is older than the log.
    assert!(matches!(
        chain.verify(&mine).unwrap_err(),
        VerifyError::LocalStateRolledBack { counter: 1 }
    ));
    // Sealed with another payload: mismatch.
    chain.own.insert(1, OwnSealed { op_id: mine.op_id, payload_hash: [0; 32], acked_seq: None });
    assert!(matches!(
        chain.verify(&mine).unwrap_err(),
        VerifyError::OwnOpMismatch { counter: 1, .. }
    ));
    // Acknowledged at another position: mismatch.
    chain.own.insert(
        1,
        OwnSealed {
            op_id: mine.op_id,
            payload_hash: oplog::payload_hash(&mine.payload),
            acked_seq: Some(9),
        },
    );
    assert!(matches!(chain.verify(&mine).unwrap_err(), VerifyError::OwnOpMismatch { .. }));
    chain.own.insert(
        1,
        OwnSealed {
            op_id: mine.op_id,
            payload_hash: oplog::payload_hash(&mine.payload),
            acked_seq: Some(3),
        },
    );
    assert!(chain.accept(&mine).own);
}

#[test]
fn heads_never_go_back() {
    assert!(check_head(10, 5, 10).is_ok());
    assert_eq!(check_head(9, 0, 10), Err(VerifyError::HeadRollback { reported: 9, verified: 10 }));
    assert!(check_head(10, 11, 10).is_err());
}

#[test]
fn checkpoints_detect_rollback_forks_and_freezes() {
    let (chain, _) = honest_log(5);
    let k = key();
    let ctx = chain.ctx(&k);
    let facts =
        CheckpointCheck { high_water: Some(4), server_head: 5, own_counter: 0, own_revision: 0 };
    let cp = |device, revision, seq, chain_hash| Checkpoint {
        account: ACCOUNT,
        device,
        revision,
        seq,
        chain: chain_hash,
        counter: 0,
        written_ms: 0,
        leases: Vec::new(),
        retired: false,
    };
    let check = |c: &Checkpoint, f: &CheckpointCheck| match check_checkpoint(&chain, &ctx, c, f) {
        Ok(o) => Ok(o),
        Err(MetaError::Verify(e)) => Err(e),
        Err(e) => panic!("{e}"),
    };
    assert!(check(&cp(OTHER, 5, 3, chain.hashes[&3]), &facts).expect("ok").commitment.is_none());
    assert_eq!(
        check(&cp(OTHER, 3, 3, chain.hashes[&3]), &facts).unwrap_err(),
        VerifyError::CheckpointRollback { device: OTHER }
    );
    assert_eq!(
        check(&cp(OTHER, 5, 3, [1; 32]), &facts).unwrap_err(),
        VerifyError::CheckpointFork { device: OTHER, seq: 3 }
    );
    assert!(matches!(
        check(&cp(OTHER, 5, 7, [1; 32]), &facts).unwrap_err(),
        VerifyError::Withheld { checkpoint_seq: 7, .. }
    ));
    let ahead = CheckpointCheck { server_head: 9, ..facts };
    assert_eq!(
        check(&cp(OTHER, 5, 7, [1; 32]), &ahead).expect("ok").commitment,
        Some((7, [1; 32]))
    );
    // Our own checkpoint ahead of our local state: restored from an older copy.
    let own = CheckpointCheck { high_water: None, ..facts };
    assert!(matches!(
        check(&cp(ME, 1, 3, chain.hashes[&3]), &own).unwrap_err(),
        VerifyError::LocalStateRolledBack { .. }
    ));
    let own_ok = CheckpointCheck { own_revision: 1, ..own };
    assert!(check(&cp(ME, 1, 3, chain.hashes[&3]), &own_ok).is_ok());
    // Sealed checkpoints are bound to their device and account.
    let sealed = cp(OTHER, 5, 3, chain.hashes[&3])
        .seal(&k, &mut DeterministicRandom::new(b"cp"))
        .expect("seal");
    assert!(Checkpoint::open(&k, ACCOUNT, OTHER, &sealed).is_ok());
    assert_eq!(
        Checkpoint::open(&k, ACCOUNT, ME, &sealed).unwrap_err(),
        VerifyError::CheckpointInvalid { device: ME }
    );
    assert!(Checkpoint::open(&k, AccountId([2; 16]), OTHER, &sealed).is_err());
}
