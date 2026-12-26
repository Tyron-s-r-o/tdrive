// SPDX-License-Identifier: Apache-2.0
//! Pack blobs: small files and thumbnails, each entry independently decryptable at
//! (pack id, offset, length).

use tcore_crypto::{CryptoError, FileKey, ObjectId, OsRandom};
use tcore_format::FormatError;
use tcore_format::pack::{
    self, ENTRY_OVERHEAD, MAX_ENTRY_PLAINTEXT, PACK_HEADER_LEN, PackBuilder, PackEntryRef,
};

fn entry_key(n: u8) -> FileKey {
    FileKey::from_bytes([n; 32])
}

fn build(entries: &[(u8, Vec<u8>)]) -> (Vec<u8>, Vec<PackEntryRef>) {
    let mut builder = PackBuilder::new();
    let mut blob = pack::pack_header().to_vec();
    let mut refs = Vec::new();
    for (n, data) in entries {
        let (entry_ref, bytes) =
            builder.append(&entry_key(*n), &ObjectId([*n; 16]), data, &mut OsRandom).unwrap();
        assert_eq!(entry_ref.offset, blob.len() as u64);
        blob.extend_from_slice(&bytes);
        refs.push(entry_ref);
    }
    assert_eq!(builder.len(), blob.len() as u64);
    (blob, refs)
}

fn sample() -> Vec<(u8, Vec<u8>)> {
    vec![(1, b"first file".to_vec()), (2, Vec::new()), (3, vec![0x5A; 4000]), (4, vec![7; 1])]
}

#[test]
fn every_entry_opens_from_its_offset_and_length_alone() {
    let entries = sample();
    let (blob, refs) = build(&entries);
    pack::check_pack_header(&blob).unwrap();
    for ((n, data), entry_ref) in entries.iter().zip(&refs) {
        assert_eq!(entry_ref.length as usize, data.len() + ENTRY_OVERHEAD);
        let bytes = entry_ref.slice(&blob).unwrap();
        assert_eq!(pack::open_entry(&entry_key(*n), &ObjectId([*n; 16]), bytes).unwrap(), *data);
    }
    // Reading in reverse order needs nothing from neighbouring entries.
    for (n, entry_ref) in entries.iter().map(|e| e.0).zip(&refs).rev() {
        assert!(
            pack::open_entry(&entry_key(n), &ObjectId([n; 16]), entry_ref.slice(&blob).unwrap())
                .is_ok()
        );
    }
}

#[test]
fn an_entry_is_bound_to_its_key_and_object_id() {
    let (blob, refs) = build(&sample());
    let bytes = refs[0].slice(&blob).unwrap();
    assert_eq!(
        pack::open_entry(&entry_key(9), &ObjectId([1; 16]), bytes).unwrap_err(),
        FormatError::Crypto(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        pack::open_entry(&entry_key(1), &ObjectId([9; 16]), bytes).unwrap_err(),
        FormatError::Crypto(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn tampered_or_misaddressed_entries_fail_closed() {
    let (blob, refs) = build(&sample());
    let r = refs[2];
    let entry = r.slice(&blob).unwrap().to_vec();
    for i in 0..entry.len() {
        let mut bad = entry.clone();
        bad[i] ^= 0x10;
        assert!(pack::open_entry(&entry_key(3), &ObjectId([3; 16]), &bad).is_err(), "byte {i}");
    }
    // Off-by-one addressing: shifted or shortened ranges never decrypt.
    for (offset, length) in
        [(r.offset + 1, r.length), (r.offset - 1, r.length), (r.offset, r.length - 1)]
    {
        let shifted = PackEntryRef { offset, length };
        let bytes = shifted.slice(&blob).unwrap();
        assert!(pack::open_entry(&entry_key(3), &ObjectId([3; 16]), bytes).is_err());
    }
    assert!(matches!(
        pack::open_entry(&entry_key(3), &ObjectId([3; 16]), &entry[..ENTRY_OVERHEAD - 1]),
        Err(FormatError::Malformed { .. })
    ));
}

#[test]
fn ranges_outside_the_pack_are_refused() {
    let (blob, _) = build(&sample());
    let len = blob.len() as u64;
    for (offset, length) in [(len, 1), (len - 10, 11), (u64::MAX, 1), (0, 4), (2, 60)] {
        let r = PackEntryRef { offset, length };
        assert!(r.slice(&blob).is_err(), "{offset} {length}");
    }
}

#[test]
fn entries_survive_compaction_by_copying_bytes() {
    let (old, refs) = build(&sample());
    // Compaction keeps entries 0 and 3 and drops the rest, copying bytes only.
    let mut new = pack::pack_header().to_vec();
    let mut moved = Vec::new();
    for &i in &[3usize, 0] {
        let bytes = refs[i].slice(&old).unwrap();
        moved.push((i, PackEntryRef { offset: new.len() as u64, length: refs[i].length }));
        new.extend_from_slice(bytes);
    }
    let entries = sample();
    for (i, r) in moved {
        let n = entries[i].0;
        assert_eq!(
            pack::open_entry(&entry_key(n), &ObjectId([n; 16]), r.slice(&new).unwrap()).unwrap(),
            entries[i].1
        );
    }
}

#[test]
fn pack_header_is_checked() {
    let header = pack::pack_header();
    assert_eq!(header.len(), PACK_HEADER_LEN);
    let mut newer = header;
    newer[4] = 2;
    assert_eq!(
        pack::check_pack_header(&newer).unwrap_err(),
        FormatError::Crypto(CryptoError::UnsupportedVersion { major: 2, minor: 0 })
    );
    let mut segment = header;
    segment[6] = 0x01;
    assert_eq!(
        pack::check_pack_header(&segment).unwrap_err(),
        FormatError::Crypto(CryptoError::WrongKind { expected: 0x02, found: 0x01 })
    );
}

#[test]
fn entry_size_is_limited() {
    let big = vec![0u8; MAX_ENTRY_PLAINTEXT + 1];
    assert_eq!(
        pack::seal_entry(&entry_key(1), &ObjectId([1; 16]), &big, &mut OsRandom).unwrap_err(),
        FormatError::TooLarge { limit: MAX_ENTRY_PLAINTEXT }
    );
    assert!(pack::seal_entry(&entry_key(1), &ObjectId([1; 16]), &big[1..], &mut OsRandom).is_ok());
}

#[test]
fn entries_are_padding_free_and_hide_nothing_but_their_length() {
    // An entry is exactly plaintext + 48 bytes; the pack has no plaintext framing, so a
    // pack's bytes do not reveal where entries start.
    let (blob, refs) = build(&sample());
    let total: u64 = refs.iter().map(|r| u64::from(r.length)).sum();
    assert_eq!(blob.len() as u64, PACK_HEADER_LEN as u64 + total);
}
