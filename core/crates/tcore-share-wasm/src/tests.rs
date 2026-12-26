//! The test vectors through the module's operations, as the Node test runs them through the
//! wasm build.

#![allow(
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::many_single_char_names,
    clippy::format_collect,
    clippy::too_many_lines
)]

use base64ct::{Base64, Encoding};
use serde_json::Value;

use crate::api::{BAD_ARGUMENT, State};

fn vectors() -> Value {
    let path =
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../../docs/format/test-vectors/shares-v1.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn b(v: &Value) -> Vec<u8> {
    Base64::decode_vec(v.as_str().unwrap()).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn code(v: &Value, name: &str) -> i32 {
    v["error_codes"][name].as_i64().unwrap() as i32
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn vectors_through_the_api() {
    let v = vectors();
    let mut st = State::new();
    for l in v["links"]["valid"].as_array().unwrap() {
        let n = st.link_parse(s(&l["link"]).as_bytes(), false);
        assert!(n > 0);
        let parsed: Value = serde_json::from_slice(st.result()).unwrap();
        assert_eq!(parsed["share_id"], l["share_id"]);
        assert_eq!(parsed["host"], l["host"]);
        assert!(
            !String::from_utf8_lossy(st.result()).contains(&l["secret"].as_str().unwrap()[..8])
        );
    }
    for l in v["links"]["invalid"].as_array().unwrap() {
        assert_eq!(
            st.link_parse(s(&l["link"]).as_bytes(), false),
            code(&v, s(&l["error"])),
            "{}",
            l["detail"]
        );
        assert!(st.last_error() > 0);
    }
    for m in v["manifests"].as_array().unwrap() {
        let h = st.keys_new(s(&m["link"]).as_bytes(), false);
        assert!(h > 0);
        assert!(st.manifest_open(h, s(&m["name"]).as_bytes(), &b(&m["ciphertext_b64"])) > 0);
        assert_eq!(st.result(), s(&m["json"]).as_bytes());
        // In pieces.
        assert_eq!(st.manifest_begin(h, s(&m["name"]).as_bytes()), 0);
        for piece in b(&m["ciphertext_b64"]).chunks(999) {
            assert_eq!(st.manifest_push(h, piece), 0);
        }
        assert!(st.manifest_finish(h) > 0);
        assert_eq!(st.result(), s(&m["json"]).as_bytes());
        for c in m["thumb_checks"].as_array().unwrap() {
            let n = st.thumb_open(h, c["item"].as_i64().unwrap() as i32, &b(&c["entry_b64"]));
            match c["error"].as_str() {
                None => assert_eq!(hex(st.result()), s(&c["plaintext"])),
                Some(e) => assert_eq!(n, code(&v, e)),
            }
        }
        assert_eq!(st.handle_free(h), 0);
        assert_eq!(st.handle_free(h), BAD_ARGUMENT);
    }
    let h = st.keys_new(s(&v["manifests"][0]["link"]).as_bytes(), false);
    assert_eq!(st.access_token(h), 43);
    assert_eq!(st.result(), s(&v["share"]["access_token"]).as_bytes());
    st.handle_free(h);
    for r in v["manifest_refusals"].as_array().unwrap() {
        let h = st.keys_new(s(&r["link"]).as_bytes(), false);
        let mut bytes = b(&r["ciphertext_b64"]);
        if let Some(n) = r["extend_with_zeros_to"].as_u64() {
            bytes.resize(n as usize, 0);
        }
        assert_eq!(
            st.manifest_open(h, s(&r["name"]).as_bytes(), &bytes),
            code(&v, s(&r["error"])),
            "{}",
            r["case"]
        );
        assert!(st.result().is_empty());
        st.handle_free(h);
    }
    let o = &v["object"];
    let oh = st.object_new(s(&o["entry_json"]).as_bytes());
    assert!(oh > 0);
    let segments: Vec<Vec<u8>> = o["segments_b64"].as_array().unwrap().iter().map(b).collect();
    let mut plain = Vec::new();
    for (k, seg) in segments.iter().enumerate() {
        assert_eq!(st.segment_verify(oh, k as i32, seg), 0);
        assert_eq!(st.segment_check(oh, k as i32, &seg[..52]), 0);
        assert!(st.segment_open(oh, k as i32, seg) > 0);
        plain.extend_from_slice(st.result());
    }
    assert_eq!(hex(&plain), s(&o["plaintext"]));
    for p in o["range_plans"].as_array().unwrap() {
        st.range_plan(oh, p["start"].as_f64().unwrap(), p["end"].as_f64().unwrap());
        let reads: Value = serde_json::from_slice(st.result()).unwrap();
        assert_eq!(reads, p["reads"]);
        for r in reads.as_array().unwrap() {
            let seg = &segments[r["segment"].as_u64().unwrap() as usize];
            let ct = &seg[r["ciphertext_start"].as_u64().unwrap() as usize
                ..r["ciphertext_end"].as_u64().unwrap() as usize];
            assert!(
                st.block_decrypt(
                    oh,
                    r["segment"].as_i64().unwrap() as i32,
                    &seg[..52],
                    r["block"].as_i64().unwrap() as i32,
                    ct
                ) > 0
            );
        }
    }
    assert_eq!(st.range_plan(oh, 0.5, 1.0), BAD_ARGUMENT);
    assert_eq!(st.range_plan(oh, -1.0, 1.0), BAD_ARGUMENT);
    for r in o["refusals"].as_array().unwrap() {
        let k = r["segment"].as_i64().unwrap() as i32;
        let n = if s(&r["op"]) == "verify_segment" {
            st.segment_verify(oh, k, &b(&r["bytes_b64"]))
        } else {
            st.block_decrypt(
                oh,
                k,
                &b(&r["header_b64"]),
                r["block"].as_i64().unwrap() as i32,
                &b(&r["bytes_b64"]),
            )
        };
        assert_eq!(n, code(&v, s(&r["error"])), "{}", r["case"]);
    }
    // Object handles from the opened manifest.
    let m = &v["manifests"][0];
    let h = st.keys_new(s(&m["link"]).as_bytes(), false);
    st.manifest_open(h, s(&m["name"]).as_bytes(), &b(&m["ciphertext_b64"]));
    let oh2 = st.object_open(h, s(&o["object_id"]).as_bytes());
    assert!(oh2 > 0);
    assert_eq!(st.segment_verify(oh2, 0, &segments[0]), 0);
    assert_eq!(st.object_open(h, b"00000000000000000000000000000000"), BAD_ARGUMENT);
    assert_eq!(
        st.segment_verify(h, 0, &segments[0]),
        BAD_ARGUMENT,
        "share handle is not an object"
    );
    assert_eq!(st.access_token(oh2), BAD_ARGUMENT);
    assert_eq!(st.inline_mime(b"image/jpeg"), 1);
    assert_eq!(st.inline_mime(b"text/html"), 0);
    assert!(st.sanitize_name("a\u{202e}b:c".as_bytes()) > 0);
    assert_eq!(st.result(), b"a_b_c");
    st.clear_result();
    assert!(st.result().is_empty());
}

#[test]
fn alloc_and_free() {
    use crate::ffi;
    let p = ffi::alloc(64);
    assert!(!p.is_null());
    // SAFETY: `p` was returned by `alloc(64)` and is freed once.
    #[allow(unsafe_code)]
    unsafe {
        ffi::free(p, 64);
    }
    assert!(ffi::alloc(0).is_null());
}
// SPDX-License-Identifier: Apache-2.0
