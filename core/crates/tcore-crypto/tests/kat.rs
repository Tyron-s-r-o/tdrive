// SPDX-License-Identifier: Apache-2.0
//! Known-answer tests against the published vectors of every primitive this crate relies on.

use tcore_crypto::{AeadKey, CryptoError, IdentityKeyPair, hash, kdf};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s.split_whitespace().collect::<String>()).expect("valid hex in test vector")
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    h(s).try_into().expect("vector has the expected length")
}

/// draft-irtf-cfrg-xchacha-03, appendix A.3.1 (`AEAD_XCHACHA20_POLY1305`).
#[test]
fn xchacha20_poly1305_draft_irtf_cfrg_xchacha_03_a_3_1() {
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip \
for the future, sunscreen would be it.";
    let aad = h("50515253c0c1c2c3c4c5c6c7");
    let key = AeadKey::from_bytes(arr(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    ));
    let nonce: [u8; 24] = arr("404142434445464748494a4b4c4d4e4f5051525354555657");
    let expected = h("bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb
        731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452
        2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9
        21f9664c97637da9768812f615c68b13b52e
        c0875924c1c7987947deafd8780acf49");

    let sealed = key.seal(&nonce, &aad, plaintext).unwrap();
    assert_eq!(sealed, expected);
    assert_eq!(key.open(&nonce, &aad, &sealed).unwrap(), plaintext);

    let mut tampered = sealed.clone();
    tampered[0] ^= 1;
    assert_eq!(key.open(&nonce, &aad, &tampered), Err(CryptoError::AuthenticationFailed));
    assert_eq!(key.open(&nonce, b"other aad", &sealed), Err(CryptoError::AuthenticationFailed));
    assert_eq!(key.open(&nonce, &aad, &sealed[..10]), Err(CryptoError::AuthenticationFailed));
}

/// RFC 5869, appendix A.1 (HKDF-SHA256, basic case).
#[test]
fn hkdf_sha256_rfc5869_a_1() {
    let ikm = [0x0b; 22];
    let salt = h("000102030405060708090a0b0c");
    let info = h("f0f1f2f3f4f5f6f7f8f9");
    let mut okm = [0u8; 42];
    // The info may be passed in parts; HKDF sees their concatenation.
    kdf::hkdf_sha256(&ikm, &salt, &[&info[..3], &info[3..]], &mut okm).unwrap();
    assert_eq!(
        okm.to_vec(),
        h("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
}

/// RFC 5869, appendix A.3 (HKDF-SHA256, empty salt and info) — the form used for every
/// derivation in the format.
#[test]
fn hkdf_sha256_rfc5869_a_3() {
    let mut okm = [0u8; 42];
    kdf::hkdf_sha256(&[0x0b; 22], &[], &[], &mut okm).unwrap();
    assert_eq!(
        okm.to_vec(),
        h("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")
    );
}

#[test]
fn hkdf_rejects_oversized_output() {
    let mut okm = vec![0u8; 255 * 32 + 1];
    assert_eq!(kdf::hkdf_sha256(b"ikm", &[], &[], &mut okm), Err(CryptoError::KdfOutputTooLong));
}

/// FIPS 180-2, appendix B.1.
#[test]
fn sha256_abc() {
    assert_eq!(
        hash::sha256(&[b"a", b"bc"]).to_vec(),
        h("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
}

/// RFC 4231, test case 2.
#[test]
fn hmac_sha256_rfc4231_case_2() {
    let tag = hash::hmac_sha256(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
    assert_eq!(tag.to_vec(), h("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    assert!(hash::hmac_sha256_verify(b"Jefe", &[b"what do ya want for nothing?"], &tag));
    let mut wrong = tag;
    wrong[31] ^= 0x80;
    assert!(!hash::hmac_sha256_verify(b"Jefe", &[b"what do ya want for nothing?"], &wrong));
    assert!(!hash::hmac_sha256_verify(b"Jefe", &[b"what do ya want for nothing?"], &tag[..31]));
}

/// RFC 7748, section 6.1.
#[test]
fn x25519_rfc7748_6_1() {
    let alice_secret: [u8; 32] =
        arr("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let alice_public = h("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let bob_secret: [u8; 32] =
        arr("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let bob_public = h("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let shared = h("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    let alice = IdentityKeyPair::from_secret_bytes(alice_secret);
    let bob = IdentityKeyPair::from_secret_bytes(bob_secret);
    assert_eq!(alice.public_key().as_bytes().to_vec(), alice_public);
    assert_eq!(bob.public_key().as_bytes().to_vec(), bob_public);
    assert_eq!(x25519_dalek::x25519(alice_secret, bob.public_key().to_bytes()).to_vec(), shared);
    assert_eq!(x25519_dalek::x25519(bob_secret, alice.public_key().to_bytes()).to_vec(), shared);
}

/// BIP39 reference vectors (trezor/python-mnemonic `vectors.json`, 256-bit entropy, English).
#[cfg(feature = "recovery")]
#[test]
fn bip39_reference_vectors() {
    use tcore_crypto::RecoveryPhrase;
    let cases = [
        (
            "0000000000000000000000000000000000000000000000000000000000000000",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon abandon abandon art",
        ),
        (
            "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
            "legal winner thank year wave sausage worth useful legal winner thank year wave \
             sausage worth useful legal winner thank year wave sausage worth title",
        ),
        (
            "8080808080808080808080808080808080808080808080808080808080808080",
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd \
             amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless",
        ),
        (
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo \
             zoo zoo vote",
        ),
        (
            "68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c",
            "hamster diagram private dutch cause delay private meat slide toddler razor book \
             happy fancy gospel tennis maple dilemma loan word shrug inflict delay length",
        ),
    ];
    for (entropy, words) in cases {
        let words = words.split_whitespace().collect::<Vec<_>>().join(" ");
        let phrase = RecoveryPhrase::from_entropy(arr(entropy));
        assert_eq!(phrase.to_words().as_str(), words);
        let parsed = RecoveryPhrase::parse(&words).unwrap();
        assert_eq!(parsed.expose_entropy().to_vec(), h(entropy));
    }
}

/// RFC 9106, section 5.3 (Argon2id). Argon2id is used only inside OPAQUE (the KSF); this pins
/// the implementation family chosen for it. See `ksf` and `NOTES.md`.
#[test]
fn argon2id_rfc9106_5_3() {
    use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .data(AssociatedData::new(&[0x04; 12]).unwrap())
        .output_len(32)
        .build()
        .unwrap();
    let secret = [0x03; 8];
    let argon =
        Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0u8; 32];
    argon.hash_password_into(&[0x01; 32], &[0x02; 16], &mut out).unwrap();
    assert_eq!(out.to_vec(), h("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"));
}
