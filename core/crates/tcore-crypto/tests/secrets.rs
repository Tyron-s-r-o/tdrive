// SPDX-License-Identifier: Apache-2.0
//! Secret hygiene: keys zeroise, never print, and compare in constant time.

use std::fmt::Debug;

use tcore_crypto::{
    AccountId, AeadKey, CollectionId, CollectionKeyId, FileKey, IdentityKeyPair, Kek, ManifestKey,
    MasterKey, MetadataKey, ObjectId,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn every_secret_type_zeroises_on_drop() {
    assert_zeroize_on_drop::<MasterKey>();
    assert_zeroize_on_drop::<Kek>();
    assert_zeroize_on_drop::<MetadataKey>();
    assert_zeroize_on_drop::<tcore_crypto::CollectionKey>();
    assert_zeroize_on_drop::<FileKey>();
    assert_zeroize_on_drop::<ManifestKey>();
    assert_zeroize_on_drop::<tcore_crypto::RecoveryWrapKey>();
    assert_zeroize_on_drop::<tcore_crypto::RecoveryAuthKey>();
    assert_zeroize_on_drop::<IdentityKeyPair>();
    assert_zeroize_on_drop::<AeadKey>();
    #[cfg(feature = "recovery")]
    assert_zeroize_on_drop::<tcore_crypto::RecoveryPhrase>();
}

#[test]
fn zeroize_clears_the_key_bytes() {
    let mut key = MasterKey::from_bytes([0x5A; 32]);
    key.zeroize();
    assert_eq!(key.expose_secret(), &[0u8; 32]);

    let mut fk = FileKey::from_bytes([0x5A; 32]);
    fk.zeroize();
    assert_eq!(fk.expose_secret(), &[0u8; 32]);
}

fn assert_redacted(value: &impl Debug, secret: &[u8]) {
    let printed = format!("{value:?} {value:#?}");
    assert!(printed.contains("redacted"), "{printed}");
    let lower_hex = hex::encode(secret);
    let upper_hex = lower_hex.to_uppercase();
    let decimal = format!("{secret:?}");
    for needle in [&lower_hex[..16], &upper_hex[..16], &decimal[1..decimal.len().min(20)]] {
        assert!(!printed.contains(needle), "{printed} leaks {needle}");
    }
}

#[test]
fn debug_output_never_contains_key_material() {
    let bytes = [0xC3u8; 32];
    let mk = MasterKey::from_bytes(bytes);
    assert_redacted(&mk, &bytes);
    assert_redacted(&FileKey::from_bytes(bytes), &bytes);
    assert_redacted(&AeadKey::from_bytes(bytes), &bytes);
    let kek = Kek::derive(&[1; 64], &AccountId([2; 16])).unwrap();
    assert_redacted(&kek, kek.expose_secret());
    let meta = mk.metadata_key();
    assert_redacted(&meta, meta.expose_secret());
    let ck = mk.collection_key(CollectionKeyId { collection: CollectionId([1; 16]), epoch: 3 });
    assert_redacted(&ck, ck.expose_secret());
    let manifest = mk.manifest_key();
    assert_redacted(&manifest, manifest.expose_secret());
    let blob = meta.blob_key(&ObjectId([4; 16]));
    assert_redacted(&blob, blob.expose_secret());
    let identity = IdentityKeyPair::from_secret_bytes(bytes);
    assert_redacted(&identity, &bytes);
    // The public half is not secret and may be printed.
    assert!(format!("{:?}", identity.public_key()).contains("IdentityPublicKey"));
}

#[cfg(feature = "recovery")]
#[test]
fn recovery_material_is_redacted() {
    let phrase = tcore_crypto::RecoveryPhrase::from_entropy([0x7f; 32]);
    let printed = format!("{phrase:?}");
    assert!(printed.contains("redacted"));
    assert!(!printed.contains("legal"));
    let wrap = phrase.wrap_key();
    assert_redacted(&wrap, wrap.expose_secret());
    let auth = phrase.auth_key();
    assert_redacted(&auth, auth.expose_secret());
}

#[test]
fn constant_time_equality() {
    let a = FileKey::from_bytes([1; 32]);
    let b = FileKey::from_bytes([1; 32]);
    let c = FileKey::from_bytes([2; 32]);
    assert!(a.ct_eq(&b));
    assert!(!a.ct_eq(&c));
    assert!(tcore_crypto::hash::ct_eq(b"abc", b"abc"));
    assert!(!tcore_crypto::hash::ct_eq(b"abc", b"abd"));
    assert!(!tcore_crypto::hash::ct_eq(b"abc", b"ab"));
}
