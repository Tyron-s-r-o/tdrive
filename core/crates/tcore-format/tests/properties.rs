// SPDX-License-Identifier: Apache-2.0
//! Property tests: the offset mapping, round trips for arbitrary sizes and chunkings, and
//! "decoders never panic" for every decoder of untrusted input (`cargo-fuzz` is not
//! installed in this environment; these stand in for fuzz targets).

use proptest::prelude::*;
use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_crypto::{AccountId, DeviceId, FileId, FileKey, MasterKey, ObjectId, OpId};
use tcore_format::content::{
    ContentParams, HEADER_LEN, SegmentCipher, SegmentHeader, StreamDecryptor, StreamEncryptor,
    TAG_LEN,
};
use tcore_format::envelope::{self, ObjectContext};
use tcore_format::{pack, upload};

fn params() -> impl Strategy<Value = ContentParams> {
    (4u32..=10, 1u32..=8).prop_map(|(log, blocks)| ContentParams::new(1 << log, blocks).unwrap())
}

fn encrypt(params: ContentParams, data: &[u8], pieces: &[usize]) -> Vec<Vec<u8>> {
    let mut rng = DeterministicRandom::new(b"prop");
    let mut enc = StreamEncryptor::new(FileKey::from_bytes([1; 32]), FileId([2; 16]), params);
    let mut segments: Vec<Vec<u8>> = Vec::new();
    let mut rest = data;
    let mut i = 0;
    let mut chunks = Vec::new();
    while !rest.is_empty() {
        let n = pieces[i % pieces.len()].clamp(1, rest.len());
        chunks.extend(enc.update(&rest[..n], &mut rng).unwrap());
        rest = &rest[n..];
        i += 1;
    }
    chunks.extend(enc.finish(&mut rng).unwrap());
    for c in chunks {
        let s = c.segment as usize;
        if segments.len() <= s {
            segments.resize(s + 1, Vec::new());
        }
        segments[s].extend_from_slice(&c.bytes);
    }
    segments
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// `locate ∘ plaintext_offset` = id, and the mapping agrees with the layout.
    #[test]
    fn offset_mapping_is_consistent(p in params(), offset in 0u64..1_000_000) {
        let pos = p.locate(offset).unwrap();
        prop_assert_eq!(p.plaintext_offset(pos.segment, pos.ciphertext_offset), Some(offset));
        prop_assert!(pos.offset_in_block < p.block_size());
        prop_assert!(pos.block < p.segment_blocks());
        prop_assert_eq!(
            pos.block_ciphertext_offset,
            HEADER_LEN as u64 + u64::from(pos.block) * p.block_stride()
        );
        let layout = p.layout(offset + 1).unwrap();
        let range = layout.block_ciphertext_range(pos.segment, pos.block).unwrap();
        prop_assert_eq!(range.start, pos.block_ciphertext_offset);
        prop_assert!(pos.ciphertext_offset < range.end - TAG_LEN as u64);
    }

    /// Every ciphertext byte maps to at most one plaintext byte, and header and tag bytes to
    /// none.
    #[test]
    fn inverse_mapping_skips_header_and_tags(p in params(), segment in 0u32..5, ct in 0u64..20_000) {
        if let Some(offset) = p.plaintext_offset(segment, ct) {
            let pos = p.locate(offset).unwrap();
            prop_assert_eq!((pos.segment, pos.ciphertext_offset), (segment, ct));
        } else {
            let in_header = ct < HEADER_LEN as u64;
            let body = ct.saturating_sub(HEADER_LEN as u64);
            let in_tag = !in_header && body % p.block_stride() >= u64::from(p.block_size());
            let beyond = !in_header && body / p.block_stride() >= u64::from(p.segment_blocks());
            prop_assert!(in_header || in_tag || beyond);
        }
    }

    /// The size formula agrees with the layout, segment by segment.
    #[test]
    fn layout_sums_to_the_formula(p in params(), len in 0u64..200_000) {
        let layout = p.layout(len).unwrap();
        let mut total = 0u64;
        let mut plain = 0u64;
        for s in 0..layout.segment_count() {
            total += layout.segment_ciphertext_len(s).unwrap();
            plain += layout.segment_plaintext_len(s).unwrap();
            let blocks = layout.segment_block_count(s).unwrap();
            prop_assert!(blocks >= 1 && blocks <= p.segment_blocks());
            if s + 1 < layout.segment_count() {
                prop_assert_eq!(blocks, p.segment_blocks());
            }
        }
        prop_assert_eq!(plain, len);
        prop_assert_eq!(total, p.ciphertext_len(len).unwrap());
    }

    /// Round trip for arbitrary sizes, parameters and input/output chunking.
    #[test]
    fn stream_round_trip(
        p in params(),
        data in proptest::collection::vec(any::<u8>(), 0..3000),
        pieces in proptest::collection::vec(1usize..700, 1..5),
        read in 1usize..900,
        known in any::<bool>(),
    ) {
        let segments = encrypt(p, &data, &pieces);
        prop_assert_eq!(
            segments.iter().map(Vec::len).sum::<usize>() as u64,
            p.ciphertext_len(data.len() as u64).unwrap()
        );
        let key = FileKey::from_bytes([1; 32]);
        let mut dec = if known {
            StreamDecryptor::with_plaintext_len(key, FileId([2; 16]), data.len() as u64)
        } else {
            StreamDecryptor::new(key, FileId([2; 16]))
        };
        let mut out = Vec::new();
        for part in segments.concat().chunks(read) {
            out.extend(dec.update(part).unwrap());
        }
        out.extend(dec.finish().unwrap());
        prop_assert_eq!(out, data);
    }

    /// Arbitrary bytes into every content decoder: errors, never panics.
    #[test]
    fn content_decoders_never_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..400),
        split in 0usize..400,
        known in proptest::option::of(0u64..1000),
    ) {
        let _ = SegmentHeader::decode(&bytes);
        let key = FileKey::from_bytes([1; 32]);
        let mut dec = match known {
            Some(len) => StreamDecryptor::with_plaintext_len(key, FileId([2; 16]), len),
            None => StreamDecryptor::new(key, FileId([2; 16])),
        };
        let split = split.min(bytes.len());
        let result = dec
            .update(&bytes[..split])
            .and_then(|mut a| dec.update(&bytes[split..]).map(|b| { a.extend(b); a }));
        if result.is_ok() {
            let _ = dec.finish();
        }
    }

    /// A valid header followed by garbage, and mutated valid streams.
    #[test]
    fn mutated_streams_fail_closed(
        len in 0usize..300,
        edits in proptest::collection::vec((any::<usize>(), 1u8..=255), 1..4),
    ) {
        let p = ContentParams::new(16, 4).unwrap();
        let data: Vec<u8> = (0..len).map(|i| u8::try_from(i % 256).unwrap()).collect();
        let original = encrypt(p, &data, &[50]).concat();
        let mut stream = original.clone();
        for (pos, xor) in edits {
            let i = pos % stream.len();
            stream[i] ^= xor;
        }
        // Two edits of one byte can cancel out.
        prop_assume!(stream != original);
        let mut dec = StreamDecryptor::new(FileKey::from_bytes([1; 32]), FileId([2; 16]));
        let result = dec.update(&stream).and_then(|mut out| dec.finish().map(|tail| { out.extend(tail); out }));
        prop_assert!(result.is_err());
    }

    #[test]
    fn block_opener_never_panics(
        ct in proptest::collection::vec(any::<u8>(), 0..80),
        block in any::<u32>(),
        last in any::<bool>(),
    ) {
        let header = SegmentHeader::new(ContentParams::new(32, 4).unwrap(), 0, &mut DeterministicRandom::new(b"h")).unwrap();
        let cipher = SegmentCipher::new(&FileKey::from_bytes([1; 32]), &FileId([2; 16]), &header).unwrap();
        prop_assert!(cipher.open_block(block, last, &ct).is_err());
        prop_assert!(cipher.open_block_detect_last(block, &ct).is_err());
    }

    #[test]
    fn object_decoders_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        let mk = MasterKey::from_bytes([3; 32]);
        let op = ObjectContext::Op { account: AccountId([1; 16]), device: DeviceId([2; 16]), op: OpId([3; 16]) };
        prop_assert!(envelope::open(&mk.metadata_key(), &op, &bytes).is_err());
        prop_assert!(pack::open_entry(&FileKey::from_bytes([4; 32]), &ObjectId([5; 16]), &bytes).is_err());
        let _ = pack::check_pack_header(&bytes);
        let _ = upload::envelope_file_id(&bytes);
        prop_assert!(upload::open_envelope(&mk.identity(), &bytes).is_err());
    }

    #[test]
    fn pack_round_trip(data in proptest::collection::vec(any::<u8>(), 0..2000), id in any::<[u8; 16]>()) {
        let key = FileKey::from_bytes([6; 32]);
        let entry = pack::seal_entry(&key, &ObjectId(id), &data, &mut DeterministicRandom::new(&id)).unwrap();
        prop_assert_eq!(entry.len(), data.len() + pack::ENTRY_OVERHEAD);
        prop_assert_eq!(pack::open_entry(&key, &ObjectId(id), &entry).unwrap(), data);
    }

    #[test]
    fn envelope_round_trip(data in proptest::collection::vec(any::<u8>(), 0..1000), seq in any::<u64>()) {
        let key = MasterKey::from_bytes([3; 32]).metadata_key();
        let ctx = ObjectContext::SnapshotLocator { account: AccountId([1; 16]), seq };
        let sealed = envelope::seal(&key, &ctx, &data, &mut DeterministicRandom::new(b"e")).unwrap();
        prop_assert_eq!(sealed.len(), envelope::sealed_len(data.len()));
        prop_assert_eq!(envelope::open(&key, &ctx, &sealed).unwrap(), data);
    }
}

#[cfg(feature = "manifest")]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn manifest_decoder_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let key = MasterKey::from_bytes([9; 32]).manifest_key();
        let _ = tcore_format::manifest::decode(&key, &bytes);
    }

    #[test]
    fn manifest_decoder_never_panics_on_json_like_text(
        text in r#"\{"manifest":\{[ -~]{0,120}\},"mac":"[A-Za-z0-9_-]{0,50}"\}"#,
    ) {
        let key = MasterKey::from_bytes([9; 32]).manifest_key();
        prop_assert!(tcore_format::manifest::decode(&key, text.as_bytes()).is_err());
    }
}
