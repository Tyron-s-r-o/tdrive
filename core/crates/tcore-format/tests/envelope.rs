// SPDX-License-Identifier: Apache-2.0
//! Sealed metadata objects (op-log operations, checkpoints, …) and the op-log chain hash.

use tcore_crypto::{AccountId, CryptoError, DeviceId, MasterKey, OpId, OsRandom, hash};
use tcore_format::FormatError;
use tcore_format::envelope::{self, MAX_OP_PAYLOAD, OVERHEAD, ObjectContext, PADDING_BUCKET};
use tcore_format::oplog;

fn op(account: u8, device: u8, op: u8) -> ObjectContext {
    ObjectContext::Op {
        account: AccountId([account; 16]),
        device: DeviceId([device; 16]),
        op: OpId([op; 16]),
    }
}

fn key() -> tcore_crypto::MetadataKey {
    MasterKey::from_bytes([3; 32]).metadata_key()
}

#[test]
fn ops_round_trip_and_are_bound_to_account_device_and_op_id() {
    let sealed = envelope::seal(&key(), &op(1, 2, 3), b"rename a to b", &mut OsRandom).unwrap();
    assert_eq!(envelope::open(&key(), &op(1, 2, 3), &sealed).unwrap(), b"rename a to b");
    for other in [op(9, 2, 3), op(1, 9, 3), op(1, 2, 9)] {
        assert_eq!(
            envelope::open(&key(), &other, &sealed).unwrap_err(),
            FormatError::Crypto(CryptoError::AuthenticationFailed)
        );
    }
    let other_key = MasterKey::from_bytes([4; 32]).metadata_key();
    assert_eq!(
        envelope::open(&other_key, &op(1, 2, 3), &sealed).unwrap_err(),
        FormatError::Crypto(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn an_object_of_one_purpose_is_refused_as_another() {
    let checkpoint = ObjectContext::Checkpoint { device: DeviceId([2; 16]) };
    let sealed = envelope::seal(&key(), &checkpoint, b"seq=10", &mut OsRandom).unwrap();
    assert_eq!(
        envelope::open(&key(), &op(1, 2, 3), &sealed).unwrap_err(),
        FormatError::WrongPurpose { expected: 0x01, found: 0x02 }
    );
}

#[test]
fn versions_bound_into_the_storage_connection() {
    let v3 = ObjectContext::StorageConnection { account: AccountId([1; 16]), version: 3 };
    let v4 = ObjectContext::StorageConnection { account: AccountId([1; 16]), version: 4 };
    let sealed = envelope::seal(&key(), &v3, b"sftp://box", &mut OsRandom).unwrap();
    assert!(envelope::open(&key(), &v3, &sealed).is_ok());
    assert_eq!(
        envelope::open(&key(), &v4, &sealed).unwrap_err(),
        FormatError::Crypto(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn plaintext_is_padded_to_buckets() {
    assert_eq!(PADDING_BUCKET, 128);
    let len =
        |n: usize| envelope::seal(&key(), &op(1, 2, 3), &vec![7; n], &mut OsRandom).unwrap().len();
    assert_eq!(len(0), OVERHEAD + 128);
    assert_eq!(len(127), OVERHEAD + 128);
    assert_eq!(len(128), OVERHEAD + 256);
    assert_eq!(len(200), len(250));
    for n in [0usize, 1, 126, 127, 128, 129, 1000] {
        assert_eq!(envelope::sealed_len(n), len(n));
        let sealed = envelope::seal(&key(), &op(1, 2, 3), &vec![0; n], &mut OsRandom).unwrap();
        assert_eq!(envelope::open(&key(), &op(1, 2, 3), &sealed).unwrap(), vec![0; n]);
    }
}

#[test]
fn op_payloads_respect_the_server_limit() {
    let max_plain = envelope::max_plaintext(&op(1, 2, 3));
    assert!(envelope::sealed_len(max_plain) <= MAX_OP_PAYLOAD);
    assert!(envelope::seal(&key(), &op(1, 2, 3), &vec![1; max_plain], &mut OsRandom).is_ok());
    assert!(matches!(
        envelope::seal(&key(), &op(1, 2, 3), &vec![1; max_plain + 1], &mut OsRandom),
        Err(FormatError::TooLarge { .. })
    ));
}

#[test]
fn tampering_truncation_and_versions_fail_closed() {
    let sealed = envelope::seal(&key(), &op(1, 2, 3), b"create x", &mut OsRandom).unwrap();
    for i in 0..sealed.len() {
        let mut bad = sealed.clone();
        bad[i] ^= 0x01;
        assert!(envelope::open(&key(), &op(1, 2, 3), &bad).is_err(), "byte {i}");
    }
    for cut in [0, 5, 8, 9, 33, sealed.len() - 1] {
        assert!(envelope::open(&key(), &op(1, 2, 3), &sealed[..cut]).is_err(), "cut {cut}");
    }
    let mut newer = sealed.clone();
    newer[4] = 2;
    assert_eq!(
        envelope::open(&key(), &op(1, 2, 3), &newer).unwrap_err(),
        FormatError::Crypto(CryptoError::UnsupportedVersion { major: 2, minor: 0 })
    );
}

#[test]
fn chain_hash_follows_server_spec_8_3() {
    let account = AccountId([0xAA; 16]);
    let c0 = oplog::genesis(&account);
    assert_eq!(c0, hash::sha256(&[b"tdrive-chain-v1", account.as_bytes()]));
    assert_ne!(c0, oplog::genesis(&AccountId([0xAB; 16])));

    let payload = b"ciphertext of op 1";
    let c1 = oplog::next(&c0, 1, &OpId([1; 16]), payload);
    let expected = hash::sha256(&[&c0, &1u64.to_le_bytes(), &[1; 16], &hash::sha256(&[payload])]);
    assert_eq!(c1, expected);
    assert_eq!(oplog::payload_hash(payload), hash::sha256(&[payload]));

    // Order, position, id and payload all matter.
    let c2 = oplog::next(&c1, 2, &OpId([2; 16]), b"op 2");
    let swapped =
        oplog::next(&oplog::next(&c0, 1, &OpId([2; 16]), b"op 2"), 2, &OpId([1; 16]), payload);
    assert_ne!(c2, swapped);
    assert_ne!(c1, oplog::next(&c0, 2, &OpId([1; 16]), payload));
    assert_ne!(c1, oplog::next(&c0, 1, &OpId([9; 16]), payload));
    assert_ne!(c1, oplog::next(&c0, 1, &OpId([1; 16]), b"other"));
}
