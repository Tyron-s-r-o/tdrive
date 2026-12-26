// SPDX-License-Identifier: Apache-2.0
//! Decoders of untrusted input never panic (property tests; `cargo-fuzz` is not installed in
//! this environment, so these stand in for fuzz targets), and round trips hold for arbitrary
//! keys and ids.

use proptest::prelude::*;
use tcore_crypto::wrap;
use tcore_crypto::{
    AccountId, CollectionId, CollectionKeyId, FileId, FileKey, IdentityKeyPair, Kek, MasterKey,
    ObjectHeader, OsRandom,
};

fn mutate(mut blob: Vec<u8>, edits: &[(usize, u8)], cut: usize) -> Vec<u8> {
    for &(pos, xor) in edits {
        if !blob.is_empty() {
            let i = pos % blob.len();
            blob[i] ^= xor;
        }
    }
    blob.truncate(blob.len().saturating_sub(cut));
    blob
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn header_decoder_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        let _ = ObjectHeader::decode(&bytes);
    }

    #[test]
    fn wrapped_key_decoders_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        let mk = MasterKey::from_bytes([1; 32]);
        let kek = Kek::derive(&[2; 64], &AccountId([3; 16])).unwrap();
        let ck = mk.collection_key(CollectionKeyId { collection: CollectionId([4; 16]), epoch: 0 });
        let _ = wrap::inspect(&bytes);
        prop_assert!(wrap::unwrap_master_key(&kek, &AccountId([3; 16]), &bytes).is_err());
        prop_assert!(wrap::unwrap_file_key(&ck, &FileId([5; 16]), &bytes).is_err());
        prop_assert!(wrap::open_sealed_file_key(&mk.identity(), &FileId([5; 16]), b"", &bytes).is_err());
    }

    #[test]
    fn mutated_wrapped_keys_fail_closed(
        edits in proptest::collection::vec((any::<usize>(), 1u8..=255), 1..4),
        cut in 0usize..3,
    ) {
        let mk = MasterKey::from_bytes([1; 32]);
        let identity = mk.identity();
        let fk = FileKey::from_bytes([9; 32]);
        let file = FileId([5; 16]);
        let sealed = wrap::seal_file_key(&identity.public_key(), &file, b"", &fk, &mut OsRandom).unwrap();
        let bad = mutate(sealed.clone(), &edits, cut);
        // Two edits of one byte can cancel each other out.
        prop_assume!(bad != sealed);
        prop_assert!(wrap::open_sealed_file_key(&identity, &file, b"", &bad).is_err());
    }

    #[test]
    fn wrapping_round_trips_for_arbitrary_keys(
        key in any::<[u8; 32]>(),
        master in any::<[u8; 32]>(),
        file in any::<[u8; 16]>(),
        collection in any::<[u8; 16]>(),
        epoch in any::<u32>(),
        export in proptest::collection::vec(any::<u8>(), 32..=64),
    ) {
        let account = AccountId(file);
        let mk = MasterKey::from_bytes(master);
        let kek = Kek::derive(&export, &account).unwrap();
        let blob = wrap::wrap_master_key(&kek, &account, &mk, &mut OsRandom).unwrap();
        prop_assert!(wrap::unwrap_master_key(&kek, &account, &blob).unwrap().ct_eq(&mk));

        let ck = mk.collection_key(CollectionKeyId { collection: CollectionId(collection), epoch });
        let fk = FileKey::from_bytes(key);
        let blob = wrap::wrap_file_key(&ck, &FileId(file), &fk, &mut OsRandom).unwrap();
        prop_assert!(wrap::unwrap_file_key(&ck, &FileId(file), &blob).unwrap().ct_eq(&fk));

        let identity = IdentityKeyPair::from_secret_bytes(key);
        let sealed = wrap::seal_file_key(&identity.public_key(), &FileId(file), b"", &fk, &mut OsRandom);
        // A clamped random scalar always yields a contributory public key.
        let sealed = sealed.unwrap();
        prop_assert!(wrap::open_sealed_file_key(&identity, &FileId(file), b"", &sealed).unwrap().ct_eq(&fk));
    }
}

#[cfg(feature = "recovery")]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn recovery_phrase_parser_never_panics(text in "\\PC{0,400}") {
        let _ = tcore_crypto::RecoveryPhrase::parse(&text);
    }

    #[test]
    fn recovery_phrase_parser_never_panics_on_word_soup(
        words in proptest::collection::vec("[a-z]{1,9}", 0..30),
    ) {
        let _ = tcore_crypto::RecoveryPhrase::parse(&words.join(" "));
    }

    #[test]
    fn recovery_phrase_round_trips(entropy in any::<[u8; 32]>()) {
        let phrase = tcore_crypto::RecoveryPhrase::from_entropy(entropy);
        let parsed = tcore_crypto::RecoveryPhrase::parse(&phrase.to_words()).unwrap();
        prop_assert_eq!(parsed.expose_entropy(), &entropy);
    }
}
