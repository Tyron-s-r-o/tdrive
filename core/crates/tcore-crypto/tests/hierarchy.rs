// SPDX-License-Identifier: Apache-2.0
//! The key hierarchy: derivation, wrapping, password
//! change and recovery by re-wrapping only.

use tcore_crypto::wrap::{self, WrapPurpose, WrapScheme};
use tcore_crypto::{
    AccountId, CollectionId, CollectionKeyId, CryptoError, FileId, FileKey, IdentityKeyPair,
    IdentityPublicKey, Kek, MasterKey, ObjectId, OsRandom,
};

fn account() -> AccountId {
    AccountId([0xA1; 16])
}

fn export_key(byte: u8) -> [u8; 64] {
    [byte; 64]
}

fn mk() -> MasterKey {
    MasterKey::from_bytes([0x42; 32])
}

#[test]
fn kek_is_bound_to_export_key_and_account() {
    let a = Kek::derive(&export_key(1), &account()).unwrap();
    let b = Kek::derive(&export_key(1), &account()).unwrap();
    let c = Kek::derive(&export_key(2), &account()).unwrap();
    let d = Kek::derive(&export_key(1), &AccountId([0xA2; 16])).unwrap();
    assert!(a.ct_eq(&b));
    assert!(!a.ct_eq(&c));
    assert!(!a.ct_eq(&d));
}

#[test]
fn kek_rejects_short_or_oversized_export_keys() {
    assert_eq!(
        Kek::derive(&[7; 31], &account()).unwrap_err(),
        CryptoError::InvalidExportKey { len: 31 }
    );
    assert_eq!(
        Kek::derive(&[7; 65], &account()).unwrap_err(),
        CryptoError::InvalidExportKey { len: 65 }
    );
    assert!(Kek::derive(&[7; 32], &account()).is_ok());
}

#[test]
fn master_key_round_trips_under_the_password_kek() {
    let kek = Kek::derive(&export_key(1), &account()).unwrap();
    let blob = wrap::wrap_master_key(&kek, &account(), &mk(), &mut OsRandom).unwrap();
    assert_eq!(blob.len(), wrap::SYMMETRIC_LEN);
    let info = wrap::inspect(&blob).unwrap();
    assert_eq!(info.scheme, WrapScheme::Symmetric);
    assert_eq!(info.purpose, WrapPurpose::MasterKeyByPassword);
    assert!(wrap::unwrap_master_key(&kek, &account(), &blob).unwrap().ct_eq(&mk()));
}

#[test]
fn master_key_unwrap_fails_closed() {
    let kek = Kek::derive(&export_key(1), &account()).unwrap();
    let blob = wrap::wrap_master_key(&kek, &account(), &mk(), &mut OsRandom).unwrap();

    let wrong_kek = Kek::derive(&export_key(9), &account()).unwrap();
    assert_eq!(
        wrap::unwrap_master_key(&wrong_kek, &account(), &blob).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    assert_eq!(
        wrap::unwrap_master_key(&kek, &AccountId([0; 16]), &blob).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    for i in 0..blob.len() {
        let mut bad = blob.clone();
        bad[i] ^= 0x01;
        assert!(wrap::unwrap_master_key(&kek, &account(), &bad).is_err(), "byte {i}");
    }
    assert!(matches!(
        wrap::unwrap_master_key(&kek, &account(), &blob[..blob.len() - 1]),
        Err(CryptoError::Malformed { .. })
    ));
    let mut newer = blob.clone();
    newer[4] = 2;
    assert_eq!(
        wrap::unwrap_master_key(&kek, &account(), &newer).unwrap_err(),
        CryptoError::UnsupportedVersion { major: 2, minor: 0 }
    );
}

#[test]
fn a_blob_for_one_purpose_is_refused_for_another() {
    let kek = Kek::derive(&export_key(1), &account()).unwrap();
    let blob = wrap::wrap_master_key(&kek, &account(), &mk(), &mut OsRandom).unwrap();
    let ck = mk().collection_key(CollectionKeyId { collection: CollectionId([3; 16]), epoch: 0 });
    assert_eq!(
        wrap::unwrap_file_key(&ck, &FileId([5; 16]), &blob).unwrap_err(),
        CryptoError::WrongPurpose {
            expected: WrapPurpose::FileKeyByCollection,
            found: WrapPurpose::MasterKeyByPassword,
        }
    );
}

#[test]
fn derived_keys_are_deterministic_and_domain_separated() {
    let m = mk();
    let meta = m.metadata_key();
    assert!(meta.ct_eq(&mk().metadata_key()));
    let c0 = m.collection_key(CollectionKeyId { collection: CollectionId([1; 16]), epoch: 0 });
    let c1 = m.collection_key(CollectionKeyId { collection: CollectionId([1; 16]), epoch: 1 });
    let c2 = m.collection_key(CollectionKeyId { collection: CollectionId([2; 16]), epoch: 0 });
    assert!(!c0.ct_eq(&c1));
    assert!(!c0.ct_eq(&c2));
    assert_eq!(c1.id(), CollectionKeyId { collection: CollectionId([1; 16]), epoch: 1 });
    let identity = m.identity();
    assert_eq!(identity.public_key(), mk().identity().public_key());
    let other = MasterKey::from_bytes([0x43; 32]);
    assert_ne!(identity.public_key(), other.identity().public_key());
    assert!(!m.manifest_key().ct_eq(&other.manifest_key()));
    let b1 = meta.blob_key(&ObjectId([1; 16]));
    let b2 = meta.blob_key(&ObjectId([2; 16]));
    assert!(!b1.ct_eq(&b2));
}

#[test]
fn file_key_wrap_is_bound_to_collection_epoch_and_file() {
    let id = CollectionKeyId { collection: CollectionId([3; 16]), epoch: 7 };
    let ck = mk().collection_key(id);
    let fk = FileKey::generate(&mut OsRandom).unwrap();
    let file = FileId([5; 16]);
    let blob = wrap::wrap_file_key(&ck, &file, &fk, &mut OsRandom).unwrap();
    assert_eq!(wrap::inspect(&blob).unwrap().purpose, WrapPurpose::FileKeyByCollection);
    assert!(wrap::unwrap_file_key(&ck, &file, &blob).unwrap().ct_eq(&fk));
    assert_eq!(
        wrap::unwrap_file_key(&ck, &FileId([6; 16]), &blob).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    let other_epoch = mk().collection_key(CollectionKeyId { epoch: 8, ..id });
    assert_eq!(
        wrap::unwrap_file_key(&other_epoch, &file, &blob).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
}

#[test]
fn moving_a_file_between_collections_rewraps_only_its_key() {
    let from = mk().collection_key(CollectionKeyId { collection: CollectionId([3; 16]), epoch: 0 });
    let to = mk().collection_key(CollectionKeyId { collection: CollectionId([4; 16]), epoch: 0 });
    let fk = FileKey::generate(&mut OsRandom).unwrap();
    let file = FileId([5; 16]);
    let blob = wrap::wrap_file_key(&from, &file, &fk, &mut OsRandom).unwrap();
    let opened = wrap::unwrap_file_key(&from, &file, &blob).unwrap();
    let moved = wrap::wrap_file_key(&to, &file, &opened, &mut OsRandom).unwrap();
    assert!(wrap::unwrap_file_key(&to, &file, &moved).unwrap().ct_eq(&fk));
}

#[test]
fn file_key_sealed_to_the_identity_opens_only_with_it() {
    let identity = mk().identity();
    let fk = FileKey::generate(&mut OsRandom).unwrap();
    let file = FileId([9; 16]);
    let blob = wrap::seal_file_key(&identity.public_key(), &file, b"", &fk, &mut OsRandom).unwrap();
    assert_eq!(blob.len(), wrap::SEALED_LEN);
    let info = wrap::inspect(&blob).unwrap();
    assert_eq!(info.scheme, WrapScheme::Sealed);
    assert_eq!(info.purpose, WrapPurpose::FileKeyToIdentity);
    assert!(wrap::open_sealed_file_key(&identity, &file, b"", &blob).unwrap().ct_eq(&fk));

    let stranger = IdentityKeyPair::from_secret_bytes([0x11; 32]);
    assert_eq!(
        wrap::open_sealed_file_key(&stranger, &file, b"", &blob).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    assert_eq!(
        wrap::open_sealed_file_key(&identity, &FileId([8; 16]), b"", &blob).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
}

#[test]
fn the_binding_of_a_sealed_key_is_authenticated() {
    let identity = mk().identity();
    let fk = FileKey::from_bytes([3; 32]);
    let file = FileId([9; 16]);
    let blob = wrap::seal_file_key(&identity.public_key(), &file, b"envelope", &fk, &mut OsRandom)
        .unwrap();
    assert!(wrap::open_sealed_file_key(&identity, &file, b"envelope", &blob).is_ok());
    assert_eq!(
        wrap::open_sealed_file_key(&identity, &file, b"envelopf", &blob).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
}

#[test]
fn sealing_to_a_low_order_public_key_is_refused() {
    let fk = FileKey::generate(&mut OsRandom).unwrap();
    let zero = IdentityPublicKey::from_bytes([0; 32]);
    assert_eq!(
        wrap::seal_file_key(&zero, &FileId([1; 16]), b"", &fk, &mut OsRandom).unwrap_err(),
        CryptoError::WeakPublicKey
    );
}

#[test]
fn sealing_uses_a_fresh_ephemeral_key_each_time() {
    let pk = mk().identity().public_key();
    let fk = FileKey::from_bytes([1; 32]);
    let a = wrap::seal_file_key(&pk, &FileId([1; 16]), b"", &fk, &mut OsRandom).unwrap();
    let b = wrap::seal_file_key(&pk, &FileId([1; 16]), b"", &fk, &mut OsRandom).unwrap();
    assert_ne!(a, b);
}

#[cfg(feature = "recovery")]
mod account_flows {
    use super::*;
    use tcore_crypto::{RecoveryPhrase, account, hash};

    #[test]
    fn signup_unlock_password_change_and_recovery_rewrap_the_same_master_key() {
        let signup = account::create(&export_key(1), &account(), &mut OsRandom).unwrap();
        let mk = signup.master_key;
        let bundle = signup.bundle;
        assert_eq!(bundle.public_key, mk.identity().public_key());
        assert_eq!(
            bundle.recovery_auth_hash,
            hash::sha256(&[signup.recovery_phrase.auth_key().expose_secret()])
        );

        // Login on a new device.
        let unlocked =
            account::unlock(&export_key(1), &account(), &bundle.wrapped_master_key).unwrap();
        assert!(unlocked.ct_eq(&mk));
        account::check_public_key(&unlocked, &bundle.public_key).unwrap();

        // Password change: only the wrapped master key changes.
        let rewrapped =
            account::change_password(&export_key(2), &account(), &unlocked, &mut OsRandom).unwrap();
        assert!(account::unlock(&export_key(2), &account(), &rewrapped).unwrap().ct_eq(&mk));
        assert_eq!(
            account::unlock(&export_key(1), &account(), &rewrapped).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // Recovery with the phrase typed in by hand.
        let typed = signup.recovery_phrase.to_words().to_uppercase().replace(' ', "   ");
        let phrase = RecoveryPhrase::parse(&typed).unwrap();
        assert_eq!(hash::sha256(&[phrase.auth_key().expose_secret()]), bundle.recovery_auth_hash);
        let recovered =
            account::recover(&phrase, &account(), &bundle.recovery_wrapped_master_key).unwrap();
        assert!(recovered.ct_eq(&mk));
        // Everything derived from the master key is unchanged.
        assert!(recovered.metadata_key().ct_eq(&mk.metadata_key()));

        // A new phrase after recovery wraps the same master key.
        let update =
            account::replace_recovery_phrase(&account(), &recovered, &mut OsRandom).unwrap();
        assert!(
            account::recover(&update.phrase, &account(), &update.recovery_wrapped_master_key)
                .unwrap()
                .ct_eq(&mk)
        );
        assert_eq!(
            account::recover(&phrase, &account(), &update.recovery_wrapped_master_key).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    #[test]
    fn a_substituted_public_key_is_detected() {
        let wrong = IdentityKeyPair::from_secret_bytes([0x55; 32]).public_key();
        assert_eq!(account::check_public_key(&mk(), &wrong), Err(CryptoError::PublicKeyMismatch));
    }

    #[test]
    fn phrase_parsing_normalises_and_accepts_unique_prefixes() {
        let phrase = RecoveryPhrase::from_entropy([0x7f; 32]);
        let words = phrase.to_words();
        let prefixes: Vec<String> =
            words.split(' ').map(|w| w.chars().take(4).collect::<String>()).collect();
        let parsed = RecoveryPhrase::parse(&format!("  {}\n", prefixes.join(" \t"))).unwrap();
        assert_eq!(parsed.expose_entropy(), phrase.expose_entropy());
    }

    #[test]
    fn phrase_parsing_reports_specific_errors() {
        use tcore_crypto::RecoveryPhraseError as E;
        let words = RecoveryPhrase::from_entropy([0x80; 32]).to_words().to_string();
        let mut list: Vec<&str> = words.split(' ').collect();
        assert_eq!(RecoveryPhrase::parse(&list[..23].join(" ")).unwrap_err(), E::WordCount(23));
        assert_eq!(RecoveryPhrase::parse("").unwrap_err(), E::WordCount(0));
        list[5] = "qqqq";
        assert_eq!(RecoveryPhrase::parse(&list.join(" ")).unwrap_err(), E::UnknownWord(5));
        list[5] = "ab"; // ambiguous: abandon, ability, able, about, …
        assert_eq!(RecoveryPhrase::parse(&list.join(" ")).unwrap_err(), E::UnknownWord(5));
        let mut swapped: Vec<&str> = words.split(' ').collect();
        swapped.swap(0, 1);
        assert_eq!(RecoveryPhrase::parse(&swapped.join(" ")).unwrap_err(), E::Checksum);
    }

    #[test]
    fn generated_phrases_have_24_words_and_differ() {
        let a = RecoveryPhrase::generate(&mut OsRandom).unwrap();
        let b = RecoveryPhrase::generate(&mut OsRandom).unwrap();
        assert_eq!(a.to_words().split(' ').count(), 24);
        assert_ne!(a.expose_entropy(), b.expose_entropy());
    }
}

/// The scheme–purpose consistency check of `inspect` is exercised on its own
/// (a sealed-length blob claiming a symmetric purpose), not only through the length check.
#[test]
fn a_purpose_under_the_wrong_scheme_is_refused() {
    let identity = mk().identity();
    let fk = FileKey::generate(&mut OsRandom).unwrap();
    let mut blob =
        wrap::seal_file_key(&identity.public_key(), &FileId([9; 16]), b"", &fk, &mut OsRandom)
            .unwrap();
    // Purpose byte (after the 8-byte header and the scheme byte): 0x01 = MK by password, which
    // belongs to the symmetric scheme; the blob keeps the sealed scheme and length.
    blob[9] = 0x01;
    assert!(matches!(wrap::inspect(&blob), Err(CryptoError::WrongScheme { .. })));
}
