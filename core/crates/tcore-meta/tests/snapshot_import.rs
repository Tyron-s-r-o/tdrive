// SPDX-License-Identifier: Apache-2.0
//! Importing a snapshot never drops verification state it cannot
//! check. A device with verified history must find its own chain hash at its applied position in
//! the snapshot; pending checkpoint commitments the snapshot jumps over must be attested by it;
//! a snapshot that shows this device further than its own records is a rollback.

use tcore_crypto::{AccountId, DeviceId};
use tcore_meta::db::{Db, StateRead};
use tcore_meta::sealed::SnapshotData;
use tcore_meta::verify::DeviceChain;
use tcore_meta::{MetaError, VerifyError};

const ACCOUNT: AccountId = AccountId([1; 16]);
const ME: DeviceId = DeviceId([0xaa; 16]);
const OTHER: DeviceId = DeviceId([0xbb; 16]);

fn h(n: u64) -> [u8; 32] {
    let mut x = [0u8; 32];
    x[..8].copy_from_slice(&n.to_be_bytes());
    x[31] = 0x5a;
    x
}

/// A device that verified positions 1–5 and holds a commitment of OTHER at 8.
fn device() -> Db {
    let mut db = Db::open_in_memory().unwrap();
    let tx = db.transaction().unwrap();
    tx.init_identity(ACCOUNT, ME).unwrap();
    for seq in 1..=5u64 {
        tx.conn()
            .execute(
                "INSERT OR REPLACE INTO chain (seq, hash) VALUES (?1, ?2)",
                (i64::try_from(seq).unwrap(), h(seq).to_vec()),
            )
            .unwrap();
    }
    tx.kv_set_u64("applied_seq", 5).unwrap();
    tx.kv_set("chain_head", &h(5)).unwrap();
    tx.commitment_add(OTHER, 8, &h(8)).unwrap();
    tx.commit().unwrap();
    db
}

fn snapshot(db: &Db, chain: &[(u64, [u8; 32])]) -> SnapshotData {
    SnapshotData {
        account: ACCOUNT,
        seq: 10,
        chain: h(10),
        writer: OTHER,
        written_ms: 1,
        tree: tcore_meta::db::export_tree(db.conn()).unwrap(),
        devices: vec![(OTHER, DeviceChain { counter: 4, last_hash: h(99) })],
        recent_chain: chain.to_vec(),
    }
}

fn import(db: &mut Db, s: &SnapshotData) -> Result<(), MetaError> {
    let tx = db.transaction().unwrap();
    tx.import_snapshot(s)?;
    tx.commit().unwrap();
    Ok(())
}

fn commitments(db: &Db) -> i64 {
    db.conn().query_row("SELECT count(*) FROM commitment", [], |r| r.get(0)).unwrap()
}

#[test]
fn a_snapshot_must_attest_the_verified_position() {
    let mut db = device();
    // From another branch (or too far ahead): nothing about position 5.
    let s = snapshot(&db, &[(8, h(8)), (9, h(9))]);
    assert_eq!(
        import(&mut db, &s),
        Err(MetaError::Verify(VerifyError::SnapshotUnverifiable { seq: 10 }))
    );
    assert_eq!(db.conn().applied_seq().unwrap(), 5, "nothing imported");
    assert_eq!(commitments(&db), 1, "the commitment is kept");
}

#[test]
fn commitments_are_checked_never_dropped() {
    let mut db = device();
    // Disagrees with the commitment at 8: a fork.
    let s = snapshot(&db, &[(5, h(5)), (8, h(80))]);
    assert_eq!(
        import(&mut db, &s),
        Err(MetaError::Verify(VerifyError::CheckpointFork { device: OTHER, seq: 8 }))
    );
    // Says nothing about 8: cannot be checked, so it is not imported.
    let s = snapshot(&db, &[(5, h(5)), (9, h(9))]);
    assert_eq!(
        import(&mut db, &s),
        Err(MetaError::Verify(VerifyError::SnapshotUnverifiable { seq: 10 }))
    );
    assert_eq!(commitments(&db), 1);
    // Attests both: imported; the commitment is settled.
    let s = snapshot(&db, &[(5, h(5)), (8, h(8))]);
    assert_eq!(import(&mut db, &s), Ok(()));
    assert_eq!(db.conn().applied_seq().unwrap(), 10);
    assert_eq!(commitments(&db), 0);
}

#[test]
fn a_snapshot_ahead_of_this_devices_own_records_is_a_rollback() {
    let mut db = device();
    let mut s = snapshot(&db, &[(5, h(5)), (8, h(8))]);
    s.devices.push((ME, DeviceChain { counter: 3, last_hash: h(77) }));
    assert_eq!(
        import(&mut db, &s),
        Err(MetaError::Verify(VerifyError::LocalStateRolledBack { counter: 3 }))
    );
}

#[test]
fn a_fresh_device_bootstraps_but_still_checks_commitments() {
    let mut db = Db::open_in_memory().unwrap();
    let tx = db.transaction().unwrap();
    tx.init_identity(ACCOUNT, ME).unwrap();
    tx.commitment_add(OTHER, 3, &h(3)).unwrap();
    tx.commit().unwrap();
    let s = snapshot(&db, &[(9, h(9))]);
    assert_eq!(
        import(&mut db, &s),
        Err(MetaError::Verify(VerifyError::SnapshotUnverifiable { seq: 10 }))
    );
    let s = snapshot(&db, &[(3, h(3)), (9, h(9))]);
    assert_eq!(
        import(&mut db, &s),
        Ok(()),
        "nothing verified yet: the snapshot is the starting point"
    );
}
