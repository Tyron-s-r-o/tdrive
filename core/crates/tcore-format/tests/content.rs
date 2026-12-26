// SPDX-License-Identifier: Apache-2.0
//! File content: segments of AEAD blocks. Round trips at every boundary, every tamper case,
//! random access, resume and the size formula.

use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_crypto::{CryptoError, FileId, FileKey, OsRandom};
use tcore_format::FormatError;
use tcore_format::content::{
    CiphertextChunk, ContentLayout, ContentParams, HEADER_LEN, SegmentCipher, SegmentHeader,
    StreamDecryptor, StreamEncryptor, TAG_LEN,
};

/// 16-byte blocks, 4 blocks per segment: a segment holds 64 plaintext bytes.
fn small() -> ContentParams {
    ContentParams::new(16, 4).unwrap()
}

fn key() -> FileKey {
    FileKey::from_bytes([0x11; 32])
}

fn file() -> FileId {
    FileId([0x22; 16])
}

fn plaintext(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i * 7 % 251).unwrap()).collect()
}

/// Applies encryptor output to an in-memory set of segment blobs (what the storage layer
/// does with offsets).
fn apply(segments: &mut Vec<Vec<u8>>, chunks: Vec<CiphertextChunk>) {
    for chunk in chunks {
        let s = usize::try_from(chunk.segment).unwrap();
        if segments.len() <= s {
            segments.resize(s + 1, Vec::new());
        }
        let blob = &mut segments[s];
        let offset = usize::try_from(chunk.offset).unwrap();
        assert_eq!(blob.len(), offset, "chunks arrive in offset order");
        blob.extend_from_slice(&chunk.bytes);
    }
}

fn encrypt(params: ContentParams, data: &[u8], piece: usize) -> Vec<Vec<u8>> {
    let mut rng = DeterministicRandom::new(b"content");
    let mut enc = StreamEncryptor::new(key(), file(), params);
    let mut segments = Vec::new();
    for part in data.chunks(piece.max(1)) {
        let out = enc.update(part, &mut rng).unwrap();
        apply(&mut segments, out);
    }
    assert_eq!(enc.plaintext_accepted(), data.len() as u64);
    apply(&mut segments, enc.finish(&mut rng).unwrap());
    segments
}

fn decrypt_stream(
    segments: &[Vec<u8>],
    piece: usize,
    known_len: Option<u64>,
) -> Result<Vec<u8>, FormatError> {
    let mut dec = match known_len {
        Some(len) => StreamDecryptor::with_plaintext_len(key(), file(), len),
        None => StreamDecryptor::new(key(), file()),
    };
    let stream: Vec<u8> = segments.concat();
    let mut out = Vec::new();
    for part in stream.chunks(piece.max(1)) {
        out.extend(dec.update(part)?);
    }
    out.extend(dec.finish()?);
    Ok(out)
}

fn decrypt_random_access(segments: &[Vec<u8>], len: u64) -> Vec<u8> {
    let layout = small().layout(len).unwrap();
    let mut out = Vec::new();
    for s in 0..layout.segment_count() {
        let blob = &segments[usize::try_from(s).unwrap()];
        assert_eq!(blob.len() as u64, layout.segment_ciphertext_len(s).unwrap());
        let header = SegmentHeader::decode(blob).unwrap();
        let cipher = SegmentCipher::new(&key(), &file(), &header).unwrap();
        for b in 0..layout.segment_block_count(s).unwrap() {
            let range = layout.block_ciphertext_range(s, b).unwrap();
            let ct =
                &blob[usize::try_from(range.start).unwrap()..usize::try_from(range.end).unwrap()];
            out.extend(cipher.open_block_in_layout(&layout, b, ct).unwrap());
        }
    }
    out
}

const BOUNDARIES: &[usize] = &[0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 200];

#[test]
fn round_trips_at_every_boundary_and_chunking() {
    for &len in BOUNDARIES {
        let data = plaintext(len);
        for piece in [1, 5, 16, 17, 64, 1000] {
            let segments = encrypt(small(), &data, piece);
            let layout = small().layout(len as u64).unwrap();
            assert_eq!(segments.len() as u64, u64::from(layout.segment_count()), "len {len}");
            let total: u64 = segments.iter().map(|s| s.len() as u64).sum();
            assert_eq!(total, small().ciphertext_len(len as u64).unwrap(), "len {len}");
            assert_eq!(total, layout.ciphertext_len());
            for dpiece in [1, 7, 32, 4096] {
                assert_eq!(decrypt_stream(&segments, dpiece, None).unwrap(), data, "len {len}");
                assert_eq!(
                    decrypt_stream(&segments, dpiece, Some(len as u64)).unwrap(),
                    data,
                    "len {len}"
                );
            }
            assert_eq!(decrypt_random_access(&segments, len as u64), data, "len {len}");
        }
    }
}

#[test]
fn ciphertext_size_formula() {
    let p = small();
    // k = max(1, ceil(n / S)) segments, max(1, ceil(n / B)) blocks:
    // size = k * 52 + n + 16 * blocks
    for n in 0u64..300 {
        let k = n.div_ceil(64).max(1);
        let blocks = n.div_ceil(16).max(1);
        assert_eq!(p.ciphertext_len(n).unwrap(), k * 52 + n + 16 * blocks, "n = {n}");
    }
    assert_eq!(HEADER_LEN, 52);
    assert_eq!(TAG_LEN, 16);
    let v1 = ContentParams::V1;
    assert_eq!(v1.segment_size(), 256 << 20);
    assert_eq!(v1.ciphertext_len(0), Some(52 + 16));
    assert_eq!(v1.full_segment_ciphertext_len(), 52 + (256 << 20) + 256 * 16);
    assert_eq!(v1.ciphertext_len(256 << 20), Some(52 + (256 << 20) + 256 * 16));
    assert_eq!(v1.ciphertext_len((256 << 20) + 1), Some(2 * 52 + (256 << 20) + 1 + 257 * 16));
    // 10 GiB = 40 segments of 256 MiB, 10240 blocks.
    assert_eq!(v1.ciphertext_len(10 << 30), Some(40 * 52 + (10 << 30) + 10240 * 16));
}

#[test]
fn encryption_is_deterministic_given_the_salts() {
    let data = plaintext(150);
    assert_eq!(encrypt(small(), &data, 3), encrypt(small(), &data, 50));
}

#[test]
fn every_segment_has_a_fresh_salt() {
    let segments = encrypt(small(), &plaintext(200), 64);
    let salts: Vec<[u8; 32]> =
        segments.iter().map(|s| SegmentHeader::decode(s).unwrap().salt()).collect();
    for (i, a) in salts.iter().enumerate() {
        for b in &salts[i + 1..] {
            assert_ne!(a, b);
        }
    }
}

// ---- tampering: every case fails closed with a specific error ----

fn blocks_of(segment: &[u8]) -> Vec<Vec<u8>> {
    segment[HEADER_LEN..].chunks(16 + TAG_LEN).map(<[u8]>::to_vec).collect()
}

fn rebuild(header: &[u8], blocks: &[Vec<u8>]) -> Vec<u8> {
    let mut out = header[..HEADER_LEN].to_vec();
    for b in blocks {
        out.extend_from_slice(b);
    }
    out
}

#[test]
fn a_flipped_bit_anywhere_is_detected() {
    let segments = encrypt(small(), &plaintext(100), 100);
    for s in 0..segments.len() {
        for i in 0..segments[s].len() {
            let mut bad = segments.clone();
            bad[s][i] ^= 0x04;
            assert!(decrypt_stream(&bad, 9, None).is_err(), "segment {s} byte {i}");
            assert!(decrypt_stream(&bad, 9, Some(100)).is_err(), "segment {s} byte {i}");
        }
    }
}

#[test]
fn reordered_blocks_are_detected() {
    let mut segments = encrypt(small(), &plaintext(64), 64);
    let mut blocks = blocks_of(&segments[0]);
    blocks.swap(1, 2);
    segments[0] = rebuild(&segments[0], &blocks);
    assert_eq!(
        decrypt_stream(&segments, 64, None).unwrap_err(),
        FormatError::BlockAuthenticationFailed { segment: 0, block: 1 }
    );
}

#[test]
fn a_duplicated_block_is_detected() {
    let mut segments = encrypt(small(), &plaintext(64), 64);
    let mut blocks = blocks_of(&segments[0]);
    blocks[2] = blocks[1].clone();
    segments[0] = rebuild(&segments[0], &blocks);
    assert_eq!(
        decrypt_stream(&segments, 64, None).unwrap_err(),
        FormatError::BlockAuthenticationFailed { segment: 0, block: 2 }
    );
}

#[test]
fn truncation_at_a_block_boundary_is_detected() {
    // 3 segments; drop the final segment entirely.
    let segments = encrypt(small(), &plaintext(150), 150);
    assert_eq!(segments.len(), 3);
    assert_eq!(decrypt_stream(&segments[..2], 10, None).unwrap_err(), FormatError::Truncated);
    assert_eq!(decrypt_stream(&segments[..2], 10, Some(150)).unwrap_err(), FormatError::Truncated);
    // Drop the last block of a one-segment file.
    let segments = encrypt(small(), &plaintext(48), 48);
    let blocks = blocks_of(&segments[0]);
    let cut = vec![rebuild(&segments[0], &blocks[..2])];
    assert_eq!(decrypt_stream(&cut, 10, None).unwrap_err(), FormatError::Truncated);
    assert_eq!(decrypt_stream(&cut, 10, Some(48)).unwrap_err(), FormatError::Truncated);
}

#[test]
fn truncation_inside_a_block_or_header_is_detected() {
    let segments = encrypt(small(), &plaintext(40), 40);
    let full = segments[0].clone();
    for cut in [1, 10, HEADER_LEN - 1, HEADER_LEN, HEADER_LEN + 5, full.len() - 1] {
        let short = vec![full[..cut].to_vec()];
        let err = decrypt_stream(&short, 7, None).unwrap_err();
        assert!(
            matches!(err, FormatError::Truncated | FormatError::BlockAuthenticationFailed { .. }),
            "cut {cut}: {err:?}"
        );
        assert_eq!(decrypt_stream(&short, 7, Some(40)).unwrap_err(), FormatError::Truncated);
    }
    assert_eq!(decrypt_stream(&[], 7, None).unwrap_err(), FormatError::Truncated);
}

#[test]
fn extension_after_the_final_block_is_detected() {
    // Final block full (48 = 3 blocks): an appended copy of a block is trailing data.
    let segments = encrypt(small(), &plaintext(48), 48);
    let blocks = blocks_of(&segments[0]);
    let mut extended = segments.clone();
    extended[0].extend_from_slice(&blocks[0]);
    assert_eq!(decrypt_stream(&extended, 5, None).unwrap_err(), FormatError::TrailingData);
    assert_eq!(decrypt_stream(&extended, 5, Some(48)).unwrap_err(), FormatError::TrailingData);
    // Final block partial: with the length known it is trailing data, without it the final
    // block no longer authenticates.
    let segments = encrypt(small(), &plaintext(40), 40);
    let mut extended = segments.clone();
    extended[0].push(0);
    assert_eq!(decrypt_stream(&extended, 5, Some(40)).unwrap_err(), FormatError::TrailingData);
    assert!(matches!(
        decrypt_stream(&extended, 5, None).unwrap_err(),
        FormatError::BlockAuthenticationFailed { segment: 0, block: 2 }
    ));
    // An extra segment after the final one.
    let mut extra = encrypt(small(), &plaintext(64), 64);
    let more = encrypt(small(), &plaintext(10), 10);
    extra.push(more[0].clone());
    assert_eq!(decrypt_stream(&extra, 5, None).unwrap_err(), FormatError::TrailingData);
}

#[test]
fn a_block_from_another_file_or_key_is_detected() {
    let mine = encrypt(small(), &plaintext(64), 64);
    // Same key, other file id: the AAD differs.
    let mut dec = StreamDecryptor::new(key(), FileId([0x33; 16]));
    let err = dec.update(&mine[0]).and_then(|_| dec.finish()).unwrap_err();
    assert_eq!(err, FormatError::BlockAuthenticationFailed { segment: 0, block: 0 });
    // Other key.
    let mut dec = StreamDecryptor::new(FileKey::from_bytes([0x99; 32]), file());
    let err = dec.update(&mine[0]).and_then(|_| dec.finish()).unwrap_err();
    assert_eq!(err, FormatError::BlockAuthenticationFailed { segment: 0, block: 0 });

    // Splice block 1 of another file (same key and id, other salt) into this one.
    let theirs = {
        let mut rng = DeterministicRandom::new(b"another upload");
        let mut enc = StreamEncryptor::new(key(), file(), small());
        let mut segments = Vec::new();
        apply(&mut segments, enc.update(&plaintext(64), &mut rng).unwrap());
        apply(&mut segments, enc.finish(&mut rng).unwrap());
        segments
    };
    let mut spliced = mine.clone();
    let mut blocks = blocks_of(&mine[0]);
    blocks[1] = blocks_of(&theirs[0])[1].clone();
    spliced[0] = rebuild(&mine[0], &blocks);
    assert_eq!(
        decrypt_stream(&spliced, 64, None).unwrap_err(),
        FormatError::BlockAuthenticationFailed { segment: 0, block: 1 }
    );
}

#[test]
fn a_rolled_back_segment_is_detected() {
    // Segment 1 replaced by segment 1 of an earlier upload of the same file id and key.
    let new = encrypt(small(), &plaintext(150), 150);
    let old = {
        let mut rng = DeterministicRandom::new(b"earlier version");
        let mut enc = StreamEncryptor::new(key(), file(), small());
        let mut segments = Vec::new();
        let mut data = plaintext(150);
        data[70] ^= 1;
        apply(&mut segments, enc.update(&data, &mut rng).unwrap());
        apply(&mut segments, enc.finish(&mut rng).unwrap());
        segments
    };
    let mut mixed = new.clone();
    // A whole old segment is internally consistent, so the reader must have the segment's
    // header pinned: random access with the header the metadata recorded catches it.
    mixed[1].clone_from(&old[1]);
    let pinned = SegmentHeader::decode(&new[1]).unwrap();
    let cipher = SegmentCipher::new(&key(), &file(), &pinned).unwrap();
    let layout = small().layout(150).unwrap();
    let range = layout.block_ciphertext_range(1, 0).unwrap();
    let block =
        &mixed[1][usize::try_from(range.start).unwrap()..usize::try_from(range.end).unwrap()];
    assert_eq!(
        cipher.open_block_in_layout(&layout, 0, block).unwrap_err(),
        FormatError::BlockAuthenticationFailed { segment: 1, block: 0 }
    );
    // Mixing headers and blocks of the two uploads fails in streaming as well.
    let mut frankenstein = new.clone();
    frankenstein[1] = rebuild(&new[1], &blocks_of(&old[1]));
    assert_eq!(
        decrypt_stream(&frankenstein, 13, None).unwrap_err(),
        FormatError::BlockAuthenticationFailed { segment: 1, block: 0 }
    );
}

#[test]
fn swapped_or_duplicated_segments_are_detected() {
    let segments = encrypt(small(), &plaintext(150), 150);
    let swapped = vec![segments[1].clone(), segments[0].clone(), segments[2].clone()];
    assert_eq!(
        decrypt_stream(&swapped, 20, None).unwrap_err(),
        FormatError::SegmentIndexMismatch { expected: 0, found: 1 }
    );
    let duplicated = vec![segments[0].clone(), segments[0].clone(), segments[2].clone()];
    assert_eq!(
        decrypt_stream(&duplicated, 20, None).unwrap_err(),
        FormatError::SegmentIndexMismatch { expected: 1, found: 0 }
    );
}

#[test]
fn header_tampering_is_refused_before_or_by_the_aead() {
    let segments = encrypt(small(), &plaintext(20), 20);
    let mut newer_major = segments.clone();
    newer_major[0][4] = 2;
    assert_eq!(
        decrypt_stream(&newer_major, 20, None).unwrap_err(),
        FormatError::Crypto(CryptoError::UnsupportedVersion { major: 2, minor: 0 })
    );
    // A newer minor is parsed, but the header is authenticated.
    let mut newer_minor = segments.clone();
    newer_minor[0][5] = 1;
    assert_eq!(
        decrypt_stream(&newer_minor, 20, None).unwrap_err(),
        FormatError::BlockAuthenticationFailed { segment: 0, block: 0 }
    );
    let mut flags = segments.clone();
    flags[0][7] = 0x80;
    assert_eq!(
        decrypt_stream(&flags, 20, None).unwrap_err(),
        FormatError::Crypto(CryptoError::UnsupportedFlags(0x80))
    );
    let mut kind = segments.clone();
    kind[0][6] = 0x02;
    assert_eq!(
        decrypt_stream(&kind, 20, None).unwrap_err(),
        FormatError::Crypto(CryptoError::WrongKind { expected: 0x01, found: 0x02 })
    );
    // Changing the block size field is caught by validation or by the AEAD.
    let mut params = segments.clone();
    params[0][11] = 32; // block size 16 → 32
    assert!(decrypt_stream(&params, 20, None).is_err());
    let mut bad_params = segments.clone();
    bad_params[0][11] = 17; // not a power of two
    assert!(matches!(
        decrypt_stream(&bad_params, 20, None).unwrap_err(),
        FormatError::InvalidParams { .. }
    ));
}

#[test]
fn segments_with_different_params_are_refused() {
    // Segment 0 of a (16 × 4) file followed by segment 1 of a (16 × 8) file.
    let a = encrypt(small(), &plaintext(100), 100);
    let b = encrypt(ContentParams::new(16, 8).unwrap(), &plaintext(200), 200);
    let mixed = vec![a[0].clone(), b[1].clone()];
    assert_eq!(decrypt_stream(&mixed, 20, None).unwrap_err(), FormatError::ParamsMismatch);
}

// ---- block-level API: random access and resume ----

#[test]
fn any_block_decrypts_independently() {
    let data = plaintext(200);
    let segments = encrypt(small(), &data, 200);
    let layout = small().layout(200).unwrap();
    for offset in [0u64, 1, 15, 16, 63, 64, 65, 127, 128, 199] {
        let pos = small().locate(offset).unwrap();
        let blob = &segments[usize::try_from(pos.segment).unwrap()];
        let header = SegmentHeader::decode(blob).unwrap();
        let cipher = SegmentCipher::new(&key(), &file(), &header).unwrap();
        let range = layout.block_ciphertext_range(pos.segment, pos.block).unwrap();
        assert_eq!(range.start, pos.block_ciphertext_offset);
        let ct = &blob[usize::try_from(range.start).unwrap()..usize::try_from(range.end).unwrap()];
        let block = cipher.open_block_in_layout(&layout, pos.block, ct).unwrap();
        assert_eq!(block[pos.offset_in_block as usize], data[usize::try_from(offset).unwrap()]);
        // Without the length, the last flag can be discovered.
        let (same, last) = cipher.open_block_detect_last(pos.block, ct).unwrap();
        assert_eq!(same, block);
        assert_eq!(last, layout.is_last_block(pos.segment, pos.block));
    }
}

#[test]
fn encrypting_block_n_needs_no_state_from_block_n_minus_1() {
    let data = plaintext(64);
    let streamed = encrypt(small(), &data, 64);
    let header = SegmentHeader::decode(&streamed[0]).unwrap();
    let cipher = SegmentCipher::new(&key(), &file(), &header).unwrap();
    // Blocks encrypted in reverse order, each on its own, give the same bytes.
    let mut blob = vec![0u8; streamed[0].len()];
    blob[..HEADER_LEN].copy_from_slice(&header.encode());
    let layout = small().layout(64).unwrap();
    for b in (0..4u32).rev() {
        let start = usize::try_from(u64::from(b) * 16).unwrap();
        let ct = cipher.seal_block(b, b == 3, &data[start..start + 16]).unwrap();
        let range = layout.block_ciphertext_range(0, b).unwrap();
        blob[usize::try_from(range.start).unwrap()..usize::try_from(range.end).unwrap()]
            .copy_from_slice(&ct);
    }
    assert_eq!(blob, streamed[0]);
}

#[test]
fn resume_point_cuts_back_to_the_last_whole_block() {
    let p = small();
    let stride = 16 + TAG_LEN as u64;
    let header = HEADER_LEN as u64;
    assert_eq!(p.resume_point(0).keep_len, 0);
    assert!(!p.resume_point(header - 1).header_complete);
    assert_eq!(p.resume_point(header - 1).keep_len, 0);
    let r = p.resume_point(header);
    assert!(r.header_complete);
    assert_eq!((r.keep_len, r.next_block), (header, 0));
    let r = p.resume_point(header + stride + 5);
    assert_eq!((r.keep_len, r.next_block), (header + stride, 1));
    // The box may hold more than a full segment never: cap at the segment.
    let r = p.resume_point(header + 10 * stride);
    assert_eq!((r.keep_len, r.next_block), (header + 4 * stride, 4));
}

#[test]
fn an_interrupted_stream_resumes_from_the_stored_header() {
    let data = plaintext(150);
    let reference = encrypt(small(), &data, 150);
    // The writer stored segment 0 completely and segment 1 up to 1.5 blocks, then died.
    let stored_len = HEADER_LEN as u64 + 32 + 10;
    let point = small().resume_point(stored_len);
    assert_eq!(point.next_block, 1);
    let stored_header = SegmentHeader::decode(&reference[1]).unwrap();
    let mut rng = DeterministicRandom::new(b"after restart");
    let mut enc = StreamEncryptor::resume(key(), file(), &stored_header, point.next_block).unwrap();
    assert_eq!(enc.plaintext_accepted(), 64 + 16);
    let mut segments = vec![
        reference[0].clone(),
        reference[1][..usize::try_from(point.keep_len).unwrap()].to_vec(),
    ];
    apply(&mut segments, enc.update(&data[80..], &mut rng).unwrap());
    apply(&mut segments, enc.finish(&mut rng).unwrap());
    // Same bytes for the resumed segment; the next segment gets its own salt.
    assert_eq!(segments[1], reference[1]);
    assert_eq!(decrypt_stream(&segments, 33, Some(150)).unwrap(), data);
}

#[test]
fn block_api_validates_its_inputs() {
    let header = SegmentHeader::new(small(), 0, &mut OsRandom).unwrap();
    let cipher = SegmentCipher::new(&key(), &file(), &header).unwrap();
    assert!(matches!(cipher.seal_block(4, true, &[0; 16]), Err(FormatError::InvalidBlock { .. })));
    assert!(matches!(cipher.seal_block(0, false, &[0; 15]), Err(FormatError::InvalidBlock { .. })));
    assert!(matches!(cipher.seal_block(0, true, &[0; 17]), Err(FormatError::InvalidBlock { .. })));
    assert!(matches!(cipher.seal_block(1, true, &[]), Err(FormatError::InvalidBlock { .. })));
    assert!(cipher.seal_block(0, true, &[]).is_ok());
    assert!(matches!(cipher.open_block(0, true, &[0; 15]), Err(FormatError::InvalidBlock { .. })));
    assert!(matches!(
        cipher.open_block(0, true, &[0; 16 + TAG_LEN + 1]),
        Err(FormatError::InvalidBlock { .. })
    ));
}

#[test]
fn params_are_validated() {
    for (b, n) in [(0, 4), (8, 4), (17, 4), (1 << 21, 1), (16, 0), (1 << 20, 4097)] {
        assert!(
            matches!(ContentParams::new(b, n), Err(FormatError::InvalidParams { .. })),
            "{b} {n}"
        );
    }
    assert_eq!(ContentParams::new(1 << 20, 256).unwrap(), ContentParams::V1);
    assert!(ContentParams::new(1 << 20, 4096).is_ok());
}

#[test]
fn layout_reports_segments_and_blocks() {
    let l: ContentLayout = small().layout(150).unwrap();
    assert_eq!(l.segment_count(), 3);
    assert_eq!(l.segment_plaintext_len(0), Some(64));
    assert_eq!(l.segment_plaintext_len(2), Some(22));
    assert_eq!(l.segment_plaintext_len(3), None);
    assert_eq!(l.segment_block_count(2), Some(2));
    assert_eq!(l.block_plaintext_len(2, 1), Some(6));
    assert_eq!(l.block_plaintext_len(2, 2), None);
    assert!(l.is_last_block(2, 1));
    assert!(!l.is_last_block(1, 3));
    let empty = small().layout(0).unwrap();
    assert_eq!(empty.segment_count(), 1);
    assert_eq!(empty.segment_block_count(0), Some(1));
    assert_eq!(empty.block_plaintext_len(0, 0), Some(0));
    assert_eq!(empty.block_ciphertext_range(0, 0), Some(52..68));
}

/// Real sizes: 1 MiB blocks, 256 MiB segments. Encrypting a whole segment would take
/// minutes in a debug build, so the segment boundary is crossed with the block API and the
/// stream is exercised over three real blocks.
#[test]
fn real_sizes() {
    let v1 = ContentParams::V1;
    let mib = 1usize << 20;
    let data = plaintext(2 * mib + 1);
    let segments = encrypt(v1, &data, 300_000);
    assert_eq!(segments.len(), 1);
    assert_eq!(segments[0].len() as u64, v1.ciphertext_len(data.len() as u64).unwrap());
    let mut dec = StreamDecryptor::with_plaintext_len(key(), file(), data.len() as u64);
    let mut out = dec.update(&segments[0]).unwrap();
    out.extend(dec.finish().unwrap());
    assert_eq!(out, data);

    // Segment boundary: a file of 256 MiB + 1 byte has blocks 0..=255 in segment 0 and one
    // byte in segment 1. Encrypt the two blocks around the boundary with the block API.
    let len = (256u64 << 20) + 1;
    let layout = v1.layout(len).unwrap();
    assert_eq!(layout.segment_count(), 2);
    assert_eq!(layout.segment_ciphertext_len(0), Some(v1.full_segment_ciphertext_len()));
    assert_eq!(layout.segment_ciphertext_len(1), Some(52 + 1 + 16));
    let h0 = SegmentHeader::new(v1, 0, &mut OsRandom).unwrap();
    let h1 = SegmentHeader::new(v1, 1, &mut OsRandom).unwrap();
    let c0 = SegmentCipher::new(&key(), &file(), &h0).unwrap();
    let c1 = SegmentCipher::new(&key(), &file(), &h1).unwrap();
    let last_of_0 = c0.seal_block(255, false, &data[..mib]).unwrap();
    let first_of_1 = c1.seal_block(0, true, &[0xAB]).unwrap();
    assert_eq!(c0.open_block_in_layout(&layout, 255, &last_of_0).unwrap(), &data[..mib]);
    assert_eq!(c1.open_block_in_layout(&layout, 0, &first_of_1).unwrap(), vec![0xAB]);
    let pos = v1.locate(256 << 20).unwrap();
    assert_eq!((pos.segment, pos.block, pos.offset_in_block), (1, 0, 0));
    let pos = v1.locate((256 << 20) - 1).unwrap();
    assert_eq!((pos.segment, pos.block, pos.offset_in_block), (0, 255, (1 << 20) - 1));
    assert_eq!(pos.block_ciphertext_offset, 52 + 255 * ((1 << 20) + 16));
}

/// The full real-size path through one segment boundary. Run with
/// `cargo test -p tcore-format --release -- --ignored real_size_segment_boundary_stream`.
#[test]
#[ignore = "encrypts 257 MiB; slow in debug builds"]
fn real_size_segment_boundary_stream() {
    let v1 = ContentParams::V1;
    let len = (256usize << 20) + (1 << 20) + 1;
    let data = plaintext(len);
    let segments = encrypt(v1, &data, 4 << 20);
    assert_eq!(segments.len(), 2);
    assert_eq!(segments[0].len() as u64, v1.full_segment_ciphertext_len());
    let mut dec = StreamDecryptor::new(key(), file());
    let mut out = Vec::with_capacity(len);
    for part in segments.concat().chunks(3 << 20) {
        out.extend(dec.update(part).unwrap());
    }
    out.extend(dec.finish().unwrap());
    assert_eq!(out, data);
}

#[test]
fn chunks_report_segment_and_file_completion() {
    let mut rng = DeterministicRandom::new(b"flags");
    let mut enc = StreamEncryptor::new(key(), file(), small());
    let mut chunks = enc.update(&plaintext(130), &mut rng).unwrap();
    chunks.extend(enc.finish(&mut rng).unwrap());
    let done: Vec<(u32, bool, bool)> =
        chunks.iter().map(|c| (c.segment, c.segment_complete, c.file_complete)).collect();
    assert_eq!(done.iter().filter(|d| d.1).count(), 3);
    assert_eq!(done.last(), Some(&(2, true, true)));
    assert_eq!(done.iter().filter(|d| d.2).count(), 1);
}

/// A random-access reader that names the segment it wants refuses a header
/// of another segment (a provider swapping two segment blobs of one file).
#[test]
fn random_access_binds_the_expected_segment() {
    let h0 = SegmentHeader::new(small(), 0, &mut OsRandom).unwrap();
    let h1 = SegmentHeader::new(small(), 1, &mut OsRandom).unwrap();
    assert!(SegmentCipher::for_segment(&key(), &file(), &h0, 0).is_ok());
    assert!(matches!(
        SegmentCipher::for_segment(&key(), &file(), &h1, 0),
        Err(FormatError::Malformed { .. })
    ));
}
