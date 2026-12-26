// SPDX-License-Identifier: Apache-2.0
//! "Seal on arrival": the upload gateway encrypts a plaintext stream to the account's public
//! key; the client opens the envelope, re-wraps the file key and reads the content.

use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_crypto::wrap;
use tcore_crypto::{
    CollectionId, CollectionKeyId, CryptoError, IdentityKeyPair, MasterKey, ObjectHeader,
    ObjectKind, OsRandom,
};
use tcore_format::FormatError;
use tcore_format::content::{CiphertextChunk, ContentParams, StreamDecryptor};
use tcore_format::upload::{self, ENVELOPE_LEN, SealedUpload};

fn account() -> MasterKey {
    MasterKey::from_bytes([0x77; 32])
}

fn photo(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from((i * 31 + 7) % 256).unwrap()).collect()
}

fn store(segments: &mut Vec<Vec<u8>>, chunks: Vec<CiphertextChunk>) {
    for c in chunks {
        let s = usize::try_from(c.segment).unwrap();
        if segments.len() <= s {
            segments.resize(s + 1, Vec::new());
        }
        assert_eq!(segments[s].len() as u64, c.offset);
        segments[s].extend_from_slice(&c.bytes);
    }
}

/// What the gateway does: receive the body in arbitrary pieces, report the offset.
fn gateway(data: &[u8], params: ContentParams, pieces: usize) -> (Vec<u8>, Vec<Vec<u8>>) {
    let public = account().identity().public_key();
    let mut rng = DeterministicRandom::new(b"gateway");
    let mut upload = SealedUpload::start(&public, params, &mut rng).unwrap();
    let mut segments = Vec::new();
    let mut sent = 0usize;
    for part in data.chunks(pieces) {
        store(&mut segments, upload.update(part, &mut rng).unwrap());
        sent += part.len();
        assert_eq!(upload.plaintext_accepted(), sent as u64);
        assert!(upload.buffered_len() <= params.block_size() as usize);
    }
    let envelope = upload.envelope().to_vec();
    store(&mut segments, upload.finish(&mut rng).unwrap());
    (envelope, segments)
}

#[test]
fn client_opens_what_the_gateway_sealed() {
    let params = ContentParams::new(64, 4).unwrap();
    for len in [0usize, 1, 63, 64, 65, 255, 256, 257, 1000] {
        let data = photo(len);
        let (envelope, segments) = gateway(&data, params, 37);
        assert_eq!(envelope.len(), ENVELOPE_LEN);
        let identity = account().identity();
        let (file_id, file_key) = upload::open_envelope(&identity, &envelope).unwrap();
        assert_eq!(upload::envelope_file_id(&envelope).unwrap(), file_id);
        let mut dec = StreamDecryptor::new(file_key, file_id);
        let mut out = dec.update(&segments.concat()).unwrap();
        out.extend(dec.finish().unwrap());
        assert_eq!(out, data, "len {len}");
    }
}

#[test]
fn adoption_rewraps_the_file_key_without_touching_the_content() {
    let data = photo(500);
    let (envelope, segments) = gateway(&data, ContentParams::new(64, 4).unwrap(), 100);
    let mk = account();
    let (file_id, file_key) = upload::open_envelope(&mk.identity(), &envelope).unwrap();
    let album = mk.collection_key(CollectionKeyId { collection: CollectionId([5; 16]), epoch: 0 });
    let wrapped = wrap::wrap_file_key(&album, &file_id, &file_key, &mut OsRandom).unwrap();
    // Later, on any device: unwrap under the album and read the same blobs.
    let again = wrap::unwrap_file_key(&album, &file_id, &wrapped).unwrap();
    let mut dec = StreamDecryptor::with_plaintext_len(again, file_id, data.len() as u64);
    let mut out = dec.update(&segments.concat()).unwrap();
    out.extend(dec.finish().unwrap());
    assert_eq!(out, data);
}

#[test]
fn only_the_account_identity_opens_the_envelope() {
    let (envelope, _) = gateway(&photo(10), ContentParams::new(64, 4).unwrap(), 10);
    let stranger = IdentityKeyPair::from_secret_bytes([1; 32]);
    assert_eq!(
        upload::open_envelope(&stranger, &envelope).unwrap_err(),
        FormatError::Crypto(CryptoError::AuthenticationFailed)
    );
    // Changing the recorded file id breaks the sealed key's authentication.
    let mut moved = envelope.clone();
    moved[8] ^= 1;
    assert_eq!(
        upload::open_envelope(&account().identity(), &moved).unwrap_err(),
        FormatError::Crypto(CryptoError::AuthenticationFailed)
    );
    for i in 0..envelope.len() {
        let mut bad = envelope.clone();
        bad[i] ^= 0x40;
        assert!(upload::open_envelope(&account().identity(), &bad).is_err(), "byte {i}");
    }
    assert!(upload::open_envelope(&account().identity(), &envelope[..ENVELOPE_LEN - 1]).is_err());
    let header = ObjectHeader::decode(&envelope).unwrap();
    assert_eq!(header.kind, ObjectKind::UploadEnvelope);
}

#[test]
fn each_upload_gets_its_own_file_id_and_key() {
    let public = account().identity().public_key();
    let a = SealedUpload::start(&public, ContentParams::V1, &mut OsRandom).unwrap();
    let b = SealedUpload::start(&public, ContentParams::V1, &mut OsRandom).unwrap();
    assert_ne!(a.file_id(), b.file_id());
    assert_ne!(a.envelope(), b.envelope());
}

#[test]
fn a_low_order_account_key_is_refused() {
    let bogus = tcore_crypto::IdentityPublicKey::from_bytes([0; 32]);
    assert_eq!(
        SealedUpload::start(&bogus, ContentParams::V1, &mut OsRandom).unwrap_err(),
        FormatError::Crypto(CryptoError::WeakPublicKey)
    );
}

#[test]
fn debug_output_hides_the_file_key() {
    let public = account().identity().public_key();
    let upload = SealedUpload::start(&public, ContentParams::V1, &mut OsRandom).unwrap();
    let printed = format!("{upload:?}");
    assert!(printed.contains("SealedUpload"));
    assert!(!printed.to_lowercase().contains("key: ["));
}
