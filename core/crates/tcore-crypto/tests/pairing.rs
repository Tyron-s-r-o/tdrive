// SPDX-License-Identifier: Apache-2.0
//! Device pairing by QR code: `docs/format/keys.md` §3.2.
//!
//! Cases 1–9 of the plan; case 10 (the `pairing` section of `docs/format/test-vectors/v1.json`)
//! is the known-answer test at the end, whose expected values are the published vector.

use tcore_crypto::kdf::label;
use tcore_crypto::pairing::{
    self, ChallengeSecret, ConfirmationCode, GRANT_PLAINTEXT_LEN, GrantFloors, GrantPlaintext,
    HelloNonce, PairingSecret, SEALED_CHALLENGE_LEN, SEALED_GRANT_LEN,
};
use tcore_crypto::{
    AccountId, CryptoError, DeviceId, IdentityKeyPair, IdentityPublicKey, LinkId, MasterKey,
    SecureRandom, hash, seal, wrap,
};

/// SHA-256 in counter mode over a seed. Reproducible, not secure.
struct TestRng(u64, &'static [u8]);

impl SecureRandom for TestRng {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), CryptoError> {
        for chunk in dest.chunks_mut(32) {
            let block = hash::sha256(&[b"pairing test rng", self.1, &self.0.to_be_bytes()]);
            self.0 += 1;
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

fn rng() -> TestRng {
    TestRng(0, b"default")
}

const ORIGIN: &str = "https://drive.example.com";

struct Fixture {
    tv: IdentityKeyPair,
    secret: PairingSecret,
    link: LinkId,
    account: AccountId,
    plaintext: GrantPlaintext,
}

fn plaintext(email: &str) -> GrantPlaintext {
    GrantPlaintext {
        account_id: AccountId([0xA1; 16]),
        master_key: MasterKey::from_bytes([0x4D; 32]),
        floors: GrantFloors {
            key_bundle_version: 3,
            storage_connection_version: 0,
            op_head: 1_234_567,
            compacted_through: 1_000_000,
        },
        approver_device_id: DeviceId([0xD1; 16]),
        issued_at: 1_766_150_000,
        email: email.to_owned().into(),
    }
}

fn fixture() -> Fixture {
    Fixture {
        tv: IdentityKeyPair::from_secret_bytes([0x71; 32]),
        secret: PairingSecret::from_bytes([0x53; 32]),
        link: LinkId([0x1C; 16]),
        account: AccountId([0xA1; 16]),
        plaintext: plaintext("owner@example.com"),
    }
}

fn sealed(f: &Fixture) -> Vec<u8> {
    pairing::seal_grant(&f.tv.public_key(), &f.secret, &f.link, ORIGIN, &f.plaintext, &mut rng())
        .unwrap()
}

fn assert_same(a: &GrantPlaintext, b: &GrantPlaintext) {
    assert_eq!(a.account_id, b.account_id);
    assert!(a.master_key.ct_eq(&b.master_key));
    assert_eq!(a.floors, b.floors);
    assert_eq!(a.approver_device_id, b.approver_device_id);
    assert_eq!(a.issued_at, b.issued_at);
    assert_eq!(a.email.as_str(), b.email.as_str());
}

fn flip(bytes: &[u8], bit: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[bit / 8] ^= 1 << (bit % 8);
    out
}

// 1. Round trip.
#[test]
fn grant_round_trips() {
    let f = fixture();
    let grant = sealed(&f);
    let opened =
        pairing::open_grant(&f.tv, &f.secret, &f.link, &f.account, ORIGIN, &grant).unwrap();
    assert_same(&opened, &f.plaintext);
}

// 2. Every bound input is checked.
#[test]
fn grant_refuses_wrong_secret_link_account_or_origin() {
    let f = fixture();
    let grant = sealed(&f);
    let open = |secret: &PairingSecret, link: &LinkId, account: &AccountId, origin: &str| {
        pairing::open_grant(&f.tv, secret, link, account, origin, &grant).map(|_| ())
    };
    let bad_secret =
        PairingSecret::from_bytes(flip(f.secret.expose_secret(), 0).try_into().unwrap());
    let bad_link = LinkId(flip(&f.link.0, 127).try_into().unwrap());
    let bad_account = AccountId(flip(&f.account.0, 3).try_into().unwrap());
    let fail = Err(CryptoError::AuthenticationFailed);
    assert_eq!(open(&bad_secret, &f.link, &f.account, ORIGIN), fail);
    assert_eq!(open(&f.secret, &bad_link, &f.account, ORIGIN), fail);
    assert_eq!(open(&f.secret, &f.link, &bad_account, ORIGIN), fail);
    assert_eq!(open(&f.secret, &f.link, &f.account, "https://drive.example.com:8443"), fail);
    assert_eq!(open(&f.secret, &f.link, &f.account, ORIGIN), Ok(()));

    let other_tv = IdentityKeyPair::from_secret_bytes([0x72; 32]);
    assert_eq!(
        pairing::open_grant(&other_tv, &f.secret, &f.link, &f.account, ORIGIN, &grant).map(|_| ()),
        fail
    );
    for bit in [0, 8 * 32, 8 * 100, 8 * SEALED_GRANT_LEN - 1] {
        assert_eq!(
            pairing::open_grant(&f.tv, &f.secret, &f.link, &f.account, ORIGIN, &flip(&grant, bit))
                .map(|_| ()),
            fail,
            "bit {bit}"
        );
    }
}

// 3. The pairing secret is in the key schedule: plain scheme-2 sealing with the same AAD fails.
#[test]
fn plain_seal_without_the_secret_does_not_open() {
    let f = fixture();
    let aad = pairing::grant_aad(&f.link, &f.account, ORIGIN);
    assert_eq!(aad.len(), 84);
    let encoded = f.plaintext.encode().unwrap();
    let forged = seal::seal(&f.tv.public_key(), &aad, &encoded[..], &mut rng()).unwrap();
    assert_eq!(forged.len(), SEALED_GRANT_LEN);
    assert_eq!(
        pairing::open_grant(&f.tv, &f.secret, &f.link, &f.account, ORIGIN, &forged).map(|_| ()),
        Err(CryptoError::AuthenticationFailed)
    );
    // And a pairing grant is not a scheme-2 message either.
    assert_eq!(seal::open(&f.tv, &aad, &sealed(&f)), Err(CryptoError::AuthenticationFailed));
}

// 4. Weak keys and wrong lengths.
#[test]
fn grant_refuses_weak_keys_and_wrong_lengths() {
    let f = fixture();
    for weak in [[0u8; 32], {
        let mut one = [0u8; 32];
        one[0] = 1;
        one
    }] {
        assert_eq!(
            pairing::seal_grant(
                &IdentityPublicKey::from_bytes(weak),
                &f.secret,
                &f.link,
                ORIGIN,
                &f.plaintext,
                &mut rng()
            ),
            Err(CryptoError::WeakPublicKey)
        );
    }
    let grant = sealed(&f);
    let open = |bytes: &[u8]| {
        pairing::open_grant(&f.tv, &f.secret, &f.link, &f.account, ORIGIN, bytes).map(|_| ())
    };
    assert!(matches!(open(&grant[..SEALED_GRANT_LEN - 1]), Err(CryptoError::Malformed { .. })));
    assert!(matches!(open(&[grant.as_slice(), &[0]].concat()), Err(CryptoError::Malformed { .. })));
    assert!(matches!(open(&[]), Err(CryptoError::Malformed { .. })));
    // A low-order ephemeral key in an otherwise well-formed grant.
    let mut low = grant;
    low[..32].fill(0);
    assert_eq!(open(&low), Err(CryptoError::WeakPublicKey));
}

// 5. Fresh ephemeral key per seal; exact length.
#[test]
fn every_seal_differs_and_is_560_bytes() {
    let f = fixture();
    let mut r = rng();
    let a =
        pairing::seal_grant(&f.tv.public_key(), &f.secret, &f.link, ORIGIN, &f.plaintext, &mut r)
            .unwrap();
    let b =
        pairing::seal_grant(&f.tv.public_key(), &f.secret, &f.link, ORIGIN, &f.plaintext, &mut r)
            .unwrap();
    assert_eq!(a.len(), SEALED_GRANT_LEN);
    assert_eq!(b.len(), 560);
    assert_ne!(a[..32], b[..32]);
    assert_ne!(a[32..], b[32..]);
}

// 6. Grant layout.
#[test]
fn grant_layout_matches_the_table() {
    let p = plaintext("a@b.c");
    let bytes = p.encode().unwrap();
    assert_eq!(bytes.len(), GRANT_PLAINTEXT_LEN);
    assert_eq!(bytes[0], 1);
    assert_eq!(bytes[1..17], [0xA1; 16]);
    assert_eq!(bytes[17..49], [0x4D; 32]);
    assert_eq!(bytes[49..57], 3u64.to_be_bytes());
    assert_eq!(bytes[57..65], 0u64.to_be_bytes());
    assert_eq!(bytes[65..73], 1_234_567u64.to_be_bytes());
    assert_eq!(bytes[73..81], 1_000_000u64.to_be_bytes());
    assert_eq!(bytes[81..97], [0xD1; 16]);
    assert_eq!(bytes[97..105], 1_766_150_000u64.to_be_bytes());
    assert_eq!(bytes[105], 5);
    assert_eq!(&bytes[106..111], b"a@b.c");
    assert!(bytes[111..].iter().all(|&b| b == 0));
}

#[test]
fn grant_email_lengths() {
    let account = AccountId([0xA1; 16]);
    for n in [0usize, 1, 254] {
        let email = "x".repeat(n);
        let bytes = plaintext(&email).encode().unwrap();
        let back = GrantPlaintext::decode(&bytes[..], &account).unwrap();
        assert_same(&back, &plaintext(&email));
    }
    // Multi-byte UTF-8 at the limit counts bytes, not characters.
    let email = "é".repeat(127);
    assert_eq!(email.len(), 254);
    assert!(plaintext(&email).encode().is_ok());
    assert!(matches!(plaintext(&"x".repeat(255)).encode(), Err(CryptoError::Malformed { .. })));
}

#[test]
fn grant_decoder_refuses_bad_plaintexts() {
    let account = AccountId([0xA1; 16]);
    let good = plaintext("owner@example.com").encode().unwrap();
    let decode = |bytes: &[u8]| GrantPlaintext::decode(bytes, &account).map(|_| ());
    let malformed = |bytes: &[u8]| matches!(decode(bytes), Err(CryptoError::Malformed { .. }));
    assert_eq!(decode(&good[..]), Ok(()));

    let mut padding = *good;
    padding[511] = 1;
    assert!(malformed(&padding));
    let mut padding = *good;
    padding[106 + 17] = 0x80; // first padding byte after the 17-byte e-mail
    assert!(malformed(&padding));

    for version in [0u8, 2, 0xFF] {
        let mut v = *good;
        v[0] = version;
        assert!(malformed(&v), "version {version}");
    }

    let mut utf8 = *good;
    utf8[106] = 0xFF;
    assert!(malformed(&utf8));

    let mut long = *good;
    long[105] = 255;
    assert!(malformed(&long));

    // A length one short of the e-mail turns its last byte into non-zero padding.
    let mut short = *good;
    short[105] = 16; // the 17th e-mail byte is now "padding" and non-zero
    assert!(malformed(&short));

    assert!(malformed(&good[..511]));
    assert!(malformed(&[good.as_slice(), &[0]].concat()));
    assert!(malformed(&[]));

    let other = AccountId([0xA2; 16]);
    assert!(matches!(
        GrantPlaintext::decode(&good[..], &other),
        Err(CryptoError::Malformed { .. })
    ));
}

// 7. Confirmation code.
fn code(f: &Fixture, nonce: &HelloNonce) -> ConfirmationCode {
    pairing::confirmation_code(&f.secret, &f.link, nonce, &f.tv.public_key(), ORIGIN)
}

#[test]
fn code_is_six_digits_with_leading_zeros() {
    let f = fixture();
    let mut found_leading_zero = false;
    for i in 0u8..=255 {
        let c = code(&f, &HelloNonce::from_bytes([i; 16]));
        let s = c.as_str();
        assert_eq!(s.len(), 6);
        assert!(s.bytes().all(|b| b.is_ascii_digit()), "{s}");
        found_leading_zero |= s.starts_with('0');
        assert!(c.matches(s));
    }
    assert!(found_leading_zero, "no code with a leading zero in 256 nonces");
}

#[test]
fn code_reduction_matches_the_spec() {
    let f = fixture();
    let nonce = HelloNonce::from_bytes([7; 16]);
    let mut okm = [0u8; 8];
    tcore_crypto::kdf::hkdf_sha256(
        f.secret.expose_secret(),
        &f.link.0,
        &[
            label::PAIR_CODE,
            nonce.as_bytes(),
            f.tv.public_key().as_bytes(),
            &hash::sha256(&[ORIGIN.as_bytes()]),
        ],
        &mut okm,
    )
    .unwrap();
    let expected = format!("{:06}", u64::from_be_bytes(okm) % 1_000_000);
    assert_eq!(code(&f, &nonce).as_str(), expected);
}

#[test]
fn code_depends_on_every_input() {
    let f = fixture();
    let nonce = HelloNonce::from_bytes([7; 16]);
    let base = code(&f, &nonce);
    let other_secret =
        PairingSecret::from_bytes(flip(f.secret.expose_secret(), 255).try_into().unwrap());
    let other_link = LinkId(flip(&f.link.0, 9).try_into().unwrap());
    let other_nonce = HelloNonce::from_bytes(flip(nonce.as_bytes(), 0).try_into().unwrap());
    let other_tv = IdentityKeyPair::from_secret_bytes([0x72; 32]).public_key();
    let variants = [
        pairing::confirmation_code(&other_secret, &f.link, &nonce, &f.tv.public_key(), ORIGIN),
        pairing::confirmation_code(&f.secret, &other_link, &nonce, &f.tv.public_key(), ORIGIN),
        pairing::confirmation_code(&f.secret, &f.link, &other_nonce, &f.tv.public_key(), ORIGIN),
        pairing::confirmation_code(&f.secret, &f.link, &nonce, &other_tv, ORIGIN),
        pairing::confirmation_code(
            &f.secret,
            &f.link,
            &nonce,
            &f.tv.public_key(),
            "https://drive.example.org",
        ),
    ];
    for (i, v) in variants.iter().enumerate() {
        // A 10⁻⁶ collision chance per variant; these fixed inputs do not collide.
        assert_ne!(v.as_str(), base.as_str(), "variant {i}");
    }
}

#[test]
fn code_comparison() {
    let f = fixture();
    let c = code(&f, &HelloNonce::from_bytes([7; 16]));
    let s = c.as_str().to_owned();
    assert!(c.matches(&s));
    let mut wrong = s.clone().into_bytes();
    wrong[5] = if wrong[5] == b'9' { b'0' } else { wrong[5] + 1 };
    assert!(!c.matches(std::str::from_utf8(&wrong).unwrap()));
    assert!(!c.matches(&s[..5]));
    assert!(!c.matches(&format!("{s}0")));
    assert!(!c.matches(""));
    assert!(!format!("{c:?}").contains(&s), "Debug must not print the code");
}

// 8. Challenge and response.
#[test]
fn challenge_opens_with_the_identity_derived_from_the_master_key() {
    let mk = MasterKey::from_bytes([0x4D; 32]);
    let identity = mk.identity();
    let link = LinkId([0x1C; 16]);
    let device = DeviceId([0xD1; 16]);
    let aad = pairing::challenge_aad(&link, &device);
    assert_eq!(aad.len(), 56);
    assert_eq!(&aad[..24], label::PAIR_CHALLENGE);

    let (c, ch) =
        pairing::seal_challenge(&identity.public_key(), &link, &device, &mut rng()).unwrap();
    assert_eq!(ch.len(), SEALED_CHALLENGE_LEN);
    // It is plain §3.1 sealing with `challenge_aad`.
    assert_eq!(seal::open(&identity, &aad, &ch).unwrap(), c.expose_secret());
    let opened = pairing::open_challenge(&identity, &link, &device, &ch).unwrap();
    assert!(opened.ct_eq(&c));

    // Bound to the link and the approver device.
    let other_link = LinkId([0x1D; 16]);
    let other_device = DeviceId([0xD2; 16]);
    assert_eq!(
        pairing::open_challenge(&identity, &other_link, &device, &ch).map(|_| ()),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(
        pairing::open_challenge(&identity, &link, &other_device, &ch).map(|_| ()),
        Err(CryptoError::AuthenticationFailed)
    );
    // Exact length.
    assert!(matches!(
        pairing::open_challenge(&identity, &link, &device, &ch[..79]),
        Err(CryptoError::Malformed { .. })
    ));
    assert!(matches!(
        pairing::open_challenge(&identity, &link, &device, &[ch.as_slice(), &[0]].concat()),
        Err(CryptoError::Malformed { .. })
    ));
}

#[test]
fn a_sealed_file_key_is_not_a_challenge() {
    // Oracle separation (the threat model A8): a purpose-0x04 blob, or its sealed body, presented
    // as a challenge fails authentication.
    let mk = MasterKey::from_bytes([0x4D; 32]);
    let identity = mk.identity();
    let file = tcore_crypto::FileId([0xF1; 16]);
    let fk = tcore_crypto::FileKey::from_bytes([0x33; 32]);
    let blob =
        wrap::seal_file_key(&identity.public_key(), &file, b"binding!", &fk, &mut rng()).unwrap();
    let body = &blob[wrap::PREFIX_LEN..];
    assert_eq!(body.len(), SEALED_CHALLENGE_LEN);
    let link = LinkId([0x1C; 16]);
    let device = DeviceId([0xD1; 16]);
    assert_eq!(
        pairing::open_challenge(&identity, &link, &device, body).map(|_| ()),
        Err(CryptoError::AuthenticationFailed)
    );
}

#[test]
fn response_binds_challenge_link_and_grant() {
    let f = fixture();
    let grant = sealed(&f);
    let c = ChallengeSecret::from_bytes([0xCC; 32]);
    let r = pairing::challenge_response(&c, &f.link, &grant);
    let expected = tcore_crypto::hash::hmac_sha256(
        &[0xCC; 32],
        &[label::PAIR_RESPONSE, &f.link.0, &hash::sha256(&[&grant])],
    );
    assert_eq!(r, expected);
    assert!(pairing::verify_challenge_response(&c, &f.link, &grant, &r));

    let other_c = ChallengeSecret::from_bytes(flip(&[0xCC; 32], 7).try_into().unwrap());
    let other_link = LinkId(flip(&f.link.0, 64).try_into().unwrap());
    let other_grant = flip(&grant, 8 * 559);
    assert_ne!(pairing::challenge_response(&other_c, &f.link, &grant), r);
    assert_ne!(pairing::challenge_response(&c, &other_link, &grant), r);
    assert_ne!(pairing::challenge_response(&c, &f.link, &other_grant), r);
    assert!(!pairing::verify_challenge_response(&other_c, &f.link, &grant, &r));
    assert!(!pairing::verify_challenge_response(&c, &other_link, &grant, &r));
    assert!(!pairing::verify_challenge_response(&c, &f.link, &other_grant, &r));
    for bit in [0, 100, 255] {
        assert!(!pairing::verify_challenge_response(&c, &f.link, &grant, &flip(&r, bit)));
    }
    assert!(!pairing::verify_challenge_response(&c, &f.link, &grant, &r[..31]));
    assert!(!pairing::verify_challenge_response(&c, &f.link, &grant, &[]));
}

// 9. Labels.
#[test]
fn pairing_labels_are_registered_and_prefix_free() {
    let pairing_labels: [&[u8]; 5] = [
        b"tdrive/v1/pair/code",
        b"tdrive/v1/pair/seal",
        b"tdrive/v1/pair/grant",
        b"tdrive/v1/pair/challenge",
        b"tdrive/v1/pair/response",
    ];
    assert_eq!(
        [
            label::PAIR_CODE,
            label::PAIR_SEAL,
            label::PAIR_GRANT,
            label::PAIR_CHALLENGE,
            label::PAIR_RESPONSE
        ],
        pairing_labels
    );
    for l in pairing_labels {
        assert!(label::ALL.contains(&l), "{:?} missing from ALL", String::from_utf8_lossy(l));
    }
    // Against every label of §2 and §3 (the wrap labels are AAD labels, kept apart in `wrap`).
    let wrap_labels = [
        wrap::label::MASTER_BY_PASSWORD,
        wrap::label::MASTER_BY_RECOVERY,
        wrap::label::FILE_BY_COLLECTION,
        wrap::label::FILE_TO_IDENTITY,
    ];
    for p in pairing_labels {
        for other in label::ALL.iter().chain(wrap_labels.iter()) {
            if *other != p {
                assert!(!other.starts_with(p) && !p.starts_with(other), "{p:?} / {other:?}");
            }
        }
    }
}

#[test]
fn secrets_are_redacted_and_zeroised() {
    const fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<PairingSecret>();
    assert_zeroize_on_drop::<ChallengeSecret>();
    assert_zeroize_on_drop::<ConfirmationCode>();
    assert_zeroize_on_drop::<GrantPlaintext>();

    let secret = PairingSecret::from_bytes([0xAB; 32]);
    assert!(!format!("{secret:?}").to_lowercase().contains("abab"));
    let c = ChallengeSecret::from_bytes([0xAB; 32]);
    assert!(!format!("{c:?}").to_lowercase().contains("abab"));
    let p = plaintext("secret-person@example.com");
    let printed = format!("{p:?}");
    assert!(!printed.contains("secret-person"), "{printed}");
    assert!(!printed.to_lowercase().contains("4d4d"), "{printed}");
}

#[test]
fn random_constructors_use_the_rng() {
    let mut r = rng();
    let a = PairingSecret::generate(&mut r).unwrap();
    let b = PairingSecret::generate(&mut r).unwrap();
    assert_ne!(a.expose_secret(), b.expose_secret());
    let n1 = HelloNonce::random(&mut r).unwrap();
    let n2 = HelloNonce::random(&mut r).unwrap();
    assert_ne!(n1.as_bytes(), n2.as_bytes());
    let tv1 = pairing::generate_tv_key_pair(&mut r).unwrap();
    let tv2 = pairing::generate_tv_key_pair(&mut r).unwrap();
    assert_ne!(tv1.public_key(), tv2.public_key());
}

// 10. Known answers: the `pairing` section of docs/format/test-vectors/v1.json, generated by
// core/crates/tcore-format/tests/vectors.rs and checked there in both directions. The values are
// repeated here so that this crate's own tests pin them.

/// Returns pre-recorded byte strings, one per `fill`, in order; a length mismatch fails.
struct Script(std::collections::VecDeque<Vec<u8>>);

impl SecureRandom for Script {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), CryptoError> {
        match self.0.pop_front() {
            Some(next) if next.len() == dest.len() => {
                dest.copy_from_slice(&next);
                Ok(())
            }
            _ => Err(CryptoError::RandomSource),
        }
    }
}

fn hx(s: &str) -> Vec<u8> {
    hex::decode(s.split_whitespace().collect::<String>()).unwrap()
}

fn ar<const N: usize>(s: &str) -> [u8; N] {
    hx(s).try_into().unwrap()
}

#[test]
#[allow(clippy::too_many_lines, reason = "one published vector, read top to bottom")]
fn published_pairing_vector() {
    let origin = "https://drive.example.com";
    let tv = IdentityKeyPair::from_secret_bytes(ar(
        "d0e1dc347dc782a17658a492925bece7c24443e01869c3ed4003ed0f9ec023b9",
    ));
    assert_eq!(
        tv.public_key().to_bytes(),
        ar::<32>("93b735735375af97a30b2c664425ce869b6cfa215b444a08fa31a9491a4c0105")
    );
    let secret = PairingSecret::from_bytes(ar(
        "1a119ba76a532946ffbdf731d6941ad8f3fa9a78825e504e6aa55da3c1f8d142",
    ));
    let link = LinkId(ar("242cac0ba7c6762c8127914da6dabc94"));
    let nonce = HelloNonce::from_bytes(ar("198566bcbcea5adcd99ce45ebb540234"));
    let account = AccountId(ar("55c65a93c8356265ddc8b42284674c7b"));
    let device = DeviceId(ar("b66da72f0ceaaec9f7459fd458554111"));
    let mk = MasterKey::from_bytes(ar(
        "21df1bb2d587bae91d7b5fbecc3bf8497e3923f36ccec8c03d18e4db9f5fdd34",
    ));

    let code = pairing::confirmation_code(&secret, &link, &nonce, &tv.public_key(), origin);
    assert_eq!(code.as_str(), "500297");

    let plaintext = GrantPlaintext {
        account_id: account,
        master_key: mk.clone(),
        floors: GrantFloors {
            key_bundle_version: 3,
            storage_connection_version: 2,
            op_head: 1_234_567,
            compacted_through: 1_000_000,
        },
        approver_device_id: device,
        issued_at: 1_766_150_000,
        email: "owner@example.com".to_owned().into(),
    };
    assert_eq!(
        plaintext.encode().unwrap()[..],
        hx("0155c65a93c8356265ddc8b42284674c7b21df1bb2d587bae91d7b5fbecc3bf8
        497e3923f36ccec8c03d18e4db9f5fdd34000000000000000300000000000000
        02000000000012d68700000000000f4240b66da72f0ceaaec9f7459fd4585541
        110000000069454f70116f776e6572406578616d706c652e636f6d0000000000
        0000000000000000000000000000000000000000000000000000000000000000
        0000000000000000000000000000000000000000000000000000000000000000
        0000000000000000000000000000000000000000000000000000000000000000
        0000000000000000000000000000000000000000000000000000000000000000
        0000000000000000000000000000000000000000000000000000000000000000
        0000000000000000000000000000000000000000000000000000000000000000
        0000000000000000000000000000000000000000000000000000000000000000
        0000000000000000000000000000000000000000000000000000000000000000
        0000000000000000000000000000000000000000000000000000000000000000
        0000000000000000000000000000000000000000000000000000000000000000
        0000000000000000000000000000000000000000000000000000000000000000
        0000000000000000000000000000000000000000000000000000000000000000")[..]
    );
    assert_eq!(
        pairing::grant_aad(&link, &account, origin).to_vec(),
        hx("7464726976652f76312f706169722f6772616e74242cac0ba7c6762c8127914d
        a6dabc9455c65a93c8356265ddc8b42284674c7b45a5f06cf3e0ff68e5447b2d
        1fc85b69e7c3728b2d28ea4433be936d67264c39")
    );
    let grant_eph = hx("c3dcf0b781ec4c03fd46351b63d8ef2e2d18de14139f1ea72c74729f93a99ace");
    let expected_grant = hx("fc2fa4dbae0e0fbea648c9b6b32291bb411e1ad3b0aa19b3b1592757350f2324
        e7dba653c9bd219d3e2ec031774da70abda00eeb7df5fb0e09868ebd73faa24c
        608410f34a7b8916d692c342309ae1e21da6e5152bebab4640546275db5c5ffc
        81715e1070df7f8d376b09bfded57e8544e76f8f5aa776d1f5bb59d04cb16f76
        f2c4ac683c35e5bb3846ec70208d66943583a87920ebe99f538b88798a1e4687
        e7b191abea79cfe0c61f0729ad2a3d65b7d0f176f84890154baa7a2b47d46b39
        4f36ec3b154f6625c56584fe9e2e171156e2435dbd7fe391aa5820fd93b391c4
        76df917e673c7c78790229afff612f5e1102ca2913fae5730eeed9c940324421
        c5f4f00d0170769e4b7bc0d2202936d76af10bd163d3edd5b599e3ee9535a581
        5a8e24434e460b757e059aab55e907a645da04396137f3637b60825eae197c8c
        55c2477c8be1152fc96eaebe39d515702f10ff87ce51a736b1a7dd8d46c5cf9a
        31964dc72474fc1c52fcf984c48064e4d2981f7d25f81be0ee93fcc8e8329f1f
        2ccf7ba9308f6909b855624abdf172066d15a002990fa8e5695ab304d338fa60
        9635dc474a387ac42a227ec657f55b857522ca6696441ef29b9acf4a11deb1b7
        c21a9cca8a6c78cf45122a692bb8faa8551077db0e5ae15b78dd617a4b5d96a3
        75d6057bb661fc2b1a6676ad7867e7ea8b8cd3d70dae077da08eefc3f00ea354
        6d4e688332f0738b491158a20837198b31803c05fa743e87276c3fe20acb7d86
        eb66938233b4dba7e7b236cc4bbb66e8");
    let grant = pairing::seal_grant(
        &tv.public_key(),
        &secret,
        &link,
        origin,
        &plaintext,
        &mut Script([grant_eph].into()),
    )
    .unwrap();
    assert_eq!(grant, expected_grant);
    let opened = pairing::open_grant(&tv, &secret, &link, &account, origin, &grant).unwrap();
    assert_same(&opened, &plaintext);

    assert_eq!(
        mk.identity().public_key().to_bytes(),
        ar::<32>("83ca451356b77a110200bc67d729c8e7bc36eeab48bf595f520edaf0d4b7ba03")
    );
    let c = hx("110ed5540d45e60c02a1cec19f6ccf94151150c7be140e2dcee181a5616e4e79");
    let challenge_eph = hx("92e5e8b878d653dd68e06ade7a7ace7b2ccee688bc96ff10e78c434e30608d47");
    let (cs, challenge) = pairing::seal_challenge(
        &mk.identity().public_key(),
        &link,
        &device,
        &mut Script([c.clone(), challenge_eph].into()),
    )
    .unwrap();
    assert_eq!(cs.expose_secret().to_vec(), c);
    assert_eq!(
        pairing::challenge_aad(&link, &device).to_vec(),
        hx("7464726976652f76312f706169722f6368616c6c656e6765242cac0ba7c6762c
        8127914da6dabc94b66da72f0ceaaec9f7459fd458554111")
    );
    assert_eq!(
        challenge,
        hx("1226c5903c1c48e47c75397eeb9f05efd473cf4c759a00dd467db358ba90f30d
        7d82222f343b32d0152a65b0ccfa6a56fcd1d565cc83aaf8993023c4bd3b42b3
        7d1138e07485bbe88acbf4a934f8c6e2")
    );
    let opened = pairing::open_challenge(&mk.identity(), &link, &device, &challenge).unwrap();
    assert!(opened.ct_eq(&cs));
    let response = pairing::challenge_response(&opened, &link, &grant);
    assert_eq!(
        response.to_vec(),
        hx("16cf5d63930c99f8b06b846a0c6f93750644a9f01fcdc076190853b21e1841de")
    );
    assert!(pairing::verify_challenge_response(&cs, &link, &grant, &response));
}

proptest::proptest! {
    // Decoders of untrusted input never panic and fail closed.
    #[test]
    fn pairing_decoders_never_panic(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..600)) {
        let f = fixture();
        let _ = GrantPlaintext::decode(&bytes, &f.account);
        proptest::prop_assert!(
            pairing::open_grant(&f.tv, &f.secret, &f.link, &f.account, ORIGIN, &bytes).is_err()
        );
        proptest::prop_assert!(
            pairing::open_challenge(&f.tv, &f.link, &DeviceId([1; 16]), &bytes).is_err()
        );
        let c = ChallengeSecret::from_bytes([2; 32]);
        proptest::prop_assert!(!pairing::verify_challenge_response(&c, &f.link, &bytes, &bytes));
    }

    #[test]
    fn mutated_grants_fail_closed(at in 0usize..SEALED_GRANT_LEN, x in 1u8..=255) {
        let f = fixture();
        let mut grant = sealed(&f);
        grant[at] ^= x;
        proptest::prop_assert!(
            pairing::open_grant(&f.tv, &f.secret, &f.link, &f.account, ORIGIN, &grant).is_err()
        );
    }
}
