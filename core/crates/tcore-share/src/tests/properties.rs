//! Property tests: no panic on any input; range plans agree with `ContentParams::locate`.

use proptest::prelude::*;
use tcore_format::content::ContentParams;

use super::*;
use crate::manifest::{ManifestReader, open_plaintext};
use crate::object::range_plan;
use crate::record::ShareRecord;
use crate::{Link, ShareId};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn link_parser_never_panics(s in ".{0,200}") {
        let _ = Link::parse(&s);
    }

    #[test]
    fn mutated_links_never_panic(pos in 0usize..120, c in any::<char>()) {
        let f = Fixture::new();
        let link = format!("https://share.example/p/{}#{}", f.signing.share_id(), f.secret.to_fragment().as_str());
        let mut chars: Vec<char> = link.chars().collect();
        let pos = pos.min(chars.len());
        chars.insert(pos, c);
        let text: String = chars.into_iter().collect();
        if let Ok(parsed) = Link::parse(&text) {
            // Only harmless insertions (in the host or the ignored query) can still parse.
            prop_assert_eq!(parsed.id, f.signing.share_id());
        }
    }

    #[test]
    fn json_parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let _ = crate::json::parse(&bytes, 8);
    }

    #[test]
    fn mutated_manifest_json_never_panics(pos in 0usize..2000, b in any::<u8>()) {
        let f = Fixture::new();
        let mut json = photos_manifest(&f).to_json().unwrap().into_bytes();
        let pos = pos % json.len();
        json[pos] = b;
        let _ = Manifest::from_json(&json, &f.signing.share_id(), 1);
    }

    #[test]
    fn manifest_reader_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..5000)) {
        let f = Fixture::new();
        let mut r = ManifestReader::new(&f.keys, f.name());
        if r.push(&bytes).is_ok() {
            let _ = r.finish();
        }
        let _ = open_plaintext(&f.signing.share_id(), &f.name(), &bytes);
    }

    #[test]
    fn record_decoder_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        let _ = ShareRecord::decode(&bytes, &ShareId([0; 16]));
    }

    #[test]
    fn range_plan_matches_locate(
        log_b in 4u32..8,
        n in 1u32..6,
        size in 0u64..2000,
        a in 0u64..2000,
        b in 0u64..2000,
    ) {
        let params = ContentParams::new(1 << log_b, n).unwrap();
        let layout = params.layout(size).unwrap();
        let (start, end) = (a.min(b).min(size), a.max(b).min(size));
        let plan = range_plan(&layout, start, end).unwrap();
        let total: u64 = plan.iter().map(|r| u64::from(r.take)).sum();
        prop_assert_eq!(total, end - start);
        let mut next = start;
        for r in &plan {
            let pos = params.locate(r.plaintext_offset).unwrap();
            prop_assert_eq!((pos.segment, pos.block, pos.offset_in_block), (r.segment, r.block, 0));
            prop_assert_eq!(Some(r.ciphertext.clone()), layout.block_ciphertext_range(r.segment, r.block));
            prop_assert_eq!(r.plaintext_offset + u64::from(r.skip), next);
            prop_assert!(r.take > 0);
            next += u64::from(r.take);
        }
        prop_assert_eq!(next, end);
    }
}
// SPDX-License-Identifier: Apache-2.0
