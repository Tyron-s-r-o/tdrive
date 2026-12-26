//! Test vectors for independent implementations and for the wasm module:
//! `docs/format/test-vectors/shares-v1.json` (`shares.md` §10).
//!
//! `generated_vectors_match_the_checked_in_file` regenerates every vector from fixed inputs and
//! compares it with the checked-in file; regenerate after an intended change with
//!
//! ```sh
//! TDRIVE_UPDATE_VECTORS=1 cargo test -p tcore-share vectors
//! ```
//!
//! `checked_in_vectors_verify` reads the file and checks it the way an independent reader
//! would (the Node test `server/share-viewer/wasm/test/vectors.test.mjs` does the same with the
//! wasm module).

use std::path::PathBuf;

use base64ct::{Base64, Encoding};
use serde_json::{Value, json};
use tcore_crypto::{AccountId, MasterKey, ObjectId};
use tcore_format::content::{ContentParams, StreamEncryptor};

use super::security::sample_record;
use super::*;
use crate::manifest::{MAX_CIPHERTEXT, ThumbRef, manifest_plaintext, open_manifest, seal_manifest};
use crate::object::BlockRead;
use crate::record::ShareRecord;
use crate::thumbs::open_thumb;
use crate::{Link, ShareError, ShareId, b64};

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../docs/format/test-vectors/shares-v1.json")
}

fn x(bytes: &[u8]) -> Value {
    Value::String(hex::encode(bytes))
}

fn b(bytes: &[u8]) -> Value {
    Value::String(Base64::encode_string(bytes))
}

fn unb(v: &Value) -> Vec<u8> {
    Base64::decode_vec(v.as_str().unwrap()).unwrap()
}

fn unx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

const ZERO_ID: &str = "AAAAAAAAAAAAAAAAAAAAAA";

fn zero_secret() -> String {
    "A".repeat(43)
}

/// Valid links: text, kind, host.
pub(crate) fn link_valid() -> Vec<(String, Kind, String)> {
    let f = Fixture::new();
    let id = f.signing.share_id().to_base64();
    let s = f.secret.to_fragment();
    let s = s.as_str();
    let z = zero_secret();
    vec![
        (format!("https://share.tydrive.eu/p/{id}#{s}"), Kind::Photos, "share.tydrive.eu".into()),
        (format!("https://share.tydrive.eu/f/{id}#{s}"), Kind::Files, "share.tydrive.eu".into()),
        (format!("https://share.tydrive.eu/p/{id}/#{s}"), Kind::Photos, "share.tydrive.eu".into()),
        (
            format!("https://share.tydrive.eu/p/{id}?utm_source=chat&x=1#{s}"),
            Kind::Photos,
            "share.tydrive.eu".into(),
        ),
        (format!("https://share.tydrive.eu/f/{id}/?a#{s}"), Kind::Files, "share.tydrive.eu".into()),
        (
            format!("HTTPS://Share.Example:8443/p/{ZERO_ID}#{z}"),
            Kind::Photos,
            "share.example:8443".into(),
        ),
        (
            format!("  https://xn--bcher-kva.example/f/{ZERO_ID}#{z}\n"),
            Kind::Files,
            "xn--bcher-kva.example".into(),
        ),
    ]
}

/// Invalid links: text, error name, detail.
pub(crate) fn link_invalid() -> Vec<(String, &'static str, &'static str)> {
    let z = zero_secret();
    let h = "https://share.example";
    let z42 = &z[..42];
    vec![
        (
            format!("{h}/p/AAAAAAAAAAAAAAAAAAAAAB#{z}"),
            "link",
            "non-canonical last character of the id",
        ),
        (format!("{h}/p/{ZERO_ID}#{z42}B"), "link", "non-canonical last character of the secret"),
        (format!("{h}/p/{ZERO_ID}==#{z}"), "link", "padding in the id"),
        (format!("{h}/p/{ZERO_ID}#{z42}="), "link", "padding character in the secret"),
        (format!("{h}/p/{}#{z}", &ZERO_ID[..21]), "link", "21-character id"),
        (format!("{h}/p/{ZERO_ID}A#{z}"), "link", "23-character id"),
        (format!("{h}/p/{ZERO_ID}#{z}A"), "newer_version", "44-character fragment"),
        (format!("{h}/p/{ZERO_ID}#{z42}"), "newer_version", "42-character fragment"),
        (format!("{h}/x/{ZERO_ID}#{z}"), "link", "unknown letter"),
        (format!("{h}/P/{ZERO_ID}#{z}"), "link", "upper-case letter"),
        (format!("http://share.example/p/{ZERO_ID}#{z}"), "link", "http"),
        (format!("{h}/p/{ZERO_ID}"), "link", "no fragment"),
        (format!("{h}/p/{ZERO_ID}#"), "link", "empty fragment"),
        (
            format!("https://share.exam\u{202e}ple/p/{ZERO_ID}#{z}"),
            "link",
            "bidi override in the host",
        ),
        (format!("{h}/p/AAAAAAAAAAA\u{200b}AAAAAAAAAAA#{z}"), "link", "zero-width space in the id"),
        (format!("{h}/p/{ZERO_ID}#{}\u{2066}", &z[..43]), "link", "isolate after the secret"),
        (format!("{h}/p/{ZERO_ID} #{z}"), "link", "space"),
        (format!("https://share.example@evil.example/p/{ZERO_ID}#{z}"), "link", "user info"),
        (format!("{h}/p/{ZERO_ID}/extra#{z}"), "link", "extra path segment"),
        (format!("{h}/p/{ZERO_ID}//#{z}"), "link", "two trailing slashes"),
        (format!("https:///p/{ZERO_ID}#{z}"), "link", "empty host"),
        (format!("{h}/p/AAAAAAAAAAAAAAAAAAAA+A#{z}"), "link", "standard-alphabet character"),
        (format!("{h}:0/p/{ZERO_ID}#{z}"), "link", "port 0"),
        (String::new(), "link", "empty"),
    ]
}

/// `s += L` (little endian, 32 bytes): a non-canonical `S` that verifies under a lax verifier.
pub(crate) fn add_l(s: &mut [u8]) {
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut carry = 0u16;
    for (a, l) in s.iter_mut().zip(L) {
        let sum = u16::from(*a) + u16::from(l) + carry;
        *a = sum as u8;
        carry = sum >> 8;
    }
}

/// Public keys that must be refused: the identity (small order), the all-zero encoding (order
/// 4) and the non-canonical encoding of the identity (y = p + 1).
pub(crate) fn weak_public_keys() -> Vec<[u8; 32]> {
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut p_plus_1 = [0xffu8; 32];
    p_plus_1[0] = 0xee;
    p_plus_1[31] = 0x7f;
    vec![identity, [0u8; 32], p_plus_1]
}

pub(crate) struct Refusal {
    pub case: &'static str,
    pub link: String,
    pub name: ManifestName,
    pub ciphertext: Vec<u8>,
    /// For the over-limit case: the vector stores the base ciphertext and the length to
    /// extend it to with zero bytes.
    pub extend_to: Option<u64>,
    pub error: &'static str,
}

fn link_for(id: &ShareId, secret: &ShareSecret, letter: char) -> String {
    format!("https://share.example/{letter}/{}#{}", id.to_base64(), secret.to_fragment().as_str())
}

fn replace(json: &str, from: &str, to: &str) -> String {
    assert!(json.contains(from), "{from} not in {json}");
    json.replacen(from, to, 1)
}

/// The manifest refusals of §10 and the folder rules of §6.3.1.
pub(crate) fn manifest_refusals(f: &Fixture) -> Vec<Refusal> {
    let id = f.signing.share_id();
    let link_p = link_for(&id, &f.secret, 'p');
    let link_f = link_for(&id, &f.secret, 'f');
    let photos = photos_manifest(f).to_json().unwrap();
    let folder = folder_manifest(f).to_json().unwrap();
    let mut out = Vec::new();
    let mut json_case = |case: &'static str, json: String, link: &str, error: &'static str| {
        out.push(Refusal {
            case,
            link: link.to_owned(),
            name: f.name(),
            ciphertext: f.seal_raw(json.as_bytes(), case),
            extend_to: None,
            error,
        });
    };

    // Strict JSON (§6.5).
    json_case("unknown_v", replace(&photos, r#"{"v":1,"#, r#"{"v":2,"#), &link_p, "newer_version");
    let other = ShareId(arr(&input("other share id", 16)));
    json_case(
        "wrong_share_id",
        replace(&photos, &id.to_base64(), &other.to_base64()),
        &link_p,
        "invalid",
    );
    json_case(
        "rev_differs_from_name",
        replace(&photos, r#""rev":1,"#, r#""rev":2,"#),
        &link_p,
        "invalid",
    );
    json_case("integer_1_0", replace(&photos, r#""rev":1,"#, r#""rev":1.0,"#), &link_p, "json");
    json_case(
        "negative_zero",
        replace(&photos, r#""created":1765500000"#, r#""created":-0"#),
        &link_p,
        "json",
    );
    json_case(
        "integer_exponent",
        replace(&photos, r#""created":1765500000"#, r#""created":1765500e3"#),
        &link_p,
        "json",
    );
    json_case(
        "integer_above_2_53",
        replace(&photos, r#""created":1765500000"#, r#""created":9007199254740992"#),
        &link_p,
        "json",
    );
    json_case("byte_order_mark", format!("\u{feff}{photos}"), &link_p, "json");
    json_case(
        "nesting_deeper_than_8",
        replace(&photos, r#"{"v":1,"#, r#"{"x":[[[[[[[[0]]]]]]]],"v":1,"#),
        &link_p,
        "json",
    );
    json_case(
        "lone_surrogate",
        replace(&photos, r#""title":"Summer 2026""#, r#""title":"\ud800""#),
        &link_p,
        "json",
    );
    json_case(
        "invalid_escape",
        replace(&photos, r#""title":"Summer 2026""#, r#""title":"\x41""#),
        &link_p,
        "json",
    );
    json_case("trailing_data", format!("{photos} {{}}"), &link_p, "json");
    let small = small_object();
    let key = small.id.to_hex();
    let start = photos.find(&format!("\"{key}\":")).unwrap();
    let entry_end = photos[start..].find("]}").unwrap() + start + 2;
    let entry = &photos[start..entry_end];
    json_case(
        "duplicate_key_in_objects",
        replace(&photos, entry, &format!("{entry},{entry}")),
        &link_p,
        "json",
    );
    let escaped = format!("\"\\u{:04x}{}", u32::from(key.as_bytes()[0]), &entry[2..]);
    json_case(
        "duplicate_key_in_objects_escaped",
        replace(&photos, entry, &format!("{entry},{escaped}")),
        &link_p,
        "json",
    );
    json_case(
        "duplicate_key_in_item",
        replace(&photos, r#"{"type":"photo","#, r#"{"type":"photo","type":"photo","#),
        &link_p,
        "json",
    );

    // Limits and cross-references (§6.2–§6.4).
    let dangling = hex::encode(input("dangling", 16));
    let (video, _) = fake_entry("video", Role::Rendition, 1, "x/y");
    json_case(
        "dangling_object_id",
        replace(
            &photos,
            &format!(r#""web":"{}""#, video.to_hex()),
            &format!(r#""web":"{dangling}""#),
        ),
        &link_p,
        "invalid",
    );
    json_case(
        "role_mismatch",
        replace(
            &photos,
            &format!(r#""{key}":{{"role":"rendition""#),
            &format!(r#""{key}":{{"role":"original""#),
        ),
        &link_p,
        "invalid",
    );
    json_case(
        "item_type_not_in_kind",
        replace(&folder, r#""kind":"files""#, r#""kind":"photos""#),
        &link_f,
        "invalid",
    );
    json_case(
        "thumb_offset_in_header",
        replace(&photos, r#""offset":8,"#, r#""offset":7,"#),
        &link_p,
        "invalid",
    );
    json_case(
        "title_over_200_bytes",
        replace(&photos, r#""title":"Summer 2026""#, &format!(r#""title":"{}""#, "é".repeat(101))),
        &link_p,
        "invalid",
    );
    json_case(
        "mime_with_parameters",
        replace(&photos, r#""mime":"video/mp4","#, r#""mime":"video/mp4;codecs=avc1","#),
        &link_p,
        "invalid",
    );
    json_case(
        "segment_count_mismatch",
        replace(
            &photos,
            r#""segments":[{"#,
            &format!(r#""segments":[{{"sha256":"{0}","salt":"{0}"}},{{"#, "0".repeat(64)),
        ),
        &link_p,
        "invalid",
    );

    // Folders (§6.3.1).
    json_case(
        "folder_in_photos",
        replace(
            &photos,
            r#""items":["#,
            r#""items":[{"type":"folder","name":"Album","parent":null},"#,
        ),
        &link_p,
        "invalid",
    );
    json_case(
        "folder_cycle",
        replace(
            &folder,
            r#"{"type":"folder","name":"Docs","parent":null}"#,
            r#"{"type":"folder","name":"Docs","parent":2}"#,
        ),
        &link_f,
        "invalid",
    );
    json_case(
        "dangling_parent",
        replace(&folder, r#""name":"b.pdf","parent":2,"#, r#""name":"b.pdf","parent":99,"#),
        &link_f,
        "invalid",
    );
    json_case(
        "parent_is_a_file",
        replace(&folder, r#""name":"b.pdf","parent":2,"#, r#""name":"b.pdf","parent":1,"#),
        &link_f,
        "invalid",
    );
    json_case(
        "duplicate_name_in_folder",
        replace(&folder, r#""name":"Sub","parent":0"#, r#""name":"A.TXT","parent":0"#),
        &link_f,
        "invalid",
    );
    json_case(
        "folder_with_media",
        replace(
            &folder,
            r#""name":"Empty","parent":null}"#,
            &format!(r#""name":"Empty","parent":null,"web":"{}"}}"#, small.id.to_hex()),
        ),
        &link_f,
        "invalid",
    );
    json_case(
        "dot_dot_name",
        replace(&folder, r#""name":"Empty""#, r#""name":"..""#),
        &link_f,
        "invalid",
    );
    json_case(
        "slash_in_name",
        replace(&folder, r#""name":"Empty""#, r#""name":"a/b""#),
        &link_f,
        "invalid",
    );
    let deep: String = (0..=crate::manifest::MAX_FOLDER_DEPTH)
        .map(|i| {
            let parent = if i == 0 { "null".to_owned() } else { (i - 1).to_string() };
            format!(r#"{{"type":"folder","name":"d{i}","parent":{parent}}},"#)
        })
        .collect();
    let deep_json = replace(&folder, r#""items":["#, &format!(r#""items":[{deep}"#))
        .replace(
            r#""parent":0,"#,
            &format!(r#""parent":{},"#, crate::manifest::MAX_FOLDER_DEPTH + 1),
        )
        .replace(
            r#""parent":2,"#,
            &format!(r#""parent":{},"#, crate::manifest::MAX_FOLDER_DEPTH + 3),
        );
    json_case("folders_nested_33_deep", deep_json, &link_f, "invalid");

    // Signature and public key (§3).
    let plaintext = manifest_plaintext(&f.signing, &f.object_id, photos.as_bytes()).unwrap();
    let encrypt = |keys: &ShareKeys, p: &[u8], seed: &str| {
        crate::manifest::encrypt_manifest_plaintext(keys, &f.object_id, p, &mut rng(seed)).unwrap()
    };
    let mut sig_case =
        |case: &'static str, link: String, p: &[u8], keys: &ShareKeys, error: &'static str| {
            out.push(Refusal {
                case,
                link,
                name: f.name(),
                ciphertext: encrypt(keys, p, case),
                extend_to: None,
                error,
            });
        };
    let other_key = ShareSigningKey::from_seed(arr(&input("other signing seed", 32)));
    let forged = manifest_plaintext(&other_key, &f.object_id, photos.as_bytes()).unwrap();
    sig_case(
        "public_key_not_matching_share_id",
        link_p.clone(),
        &forged,
        &f.keys,
        "share_id_mismatch",
    );
    let mut p = plaintext.clone();
    p[10] ^= 1;
    sig_case("bad_signature", link_p.clone(), &p, &f.keys, "bad_signature");
    let mut p = plaintext.clone();
    add_l(&mut p[32..64]);
    sig_case("non_canonical_signature", link_p.clone(), &p, &f.keys, "bad_signature");
    let p = manifest_plaintext(
        &f.signing,
        &ObjectId(arr(&input("another object id", 16))),
        photos.as_bytes(),
    )
    .unwrap();
    sig_case("signature_for_another_object_id", link_p.clone(), &p, &f.keys, "bad_signature");
    let mut p = plaintext.clone();
    p[200] ^= 0x20;
    sig_case("json_changed_after_signing", link_p.clone(), &p, &f.keys, "bad_signature");
    for (case, weak) in
        ["weak_public_key_identity", "weak_public_key_zero", "non_canonical_public_key"]
            .into_iter()
            .zip(weak_public_keys())
    {
        let weak_id = ShareId::for_public_key(&weak);
        let json = photos.replace(&id.to_base64(), &weak_id.to_base64());
        let mut p = plaintext[..64].to_vec();
        p.extend_from_slice(&weak);
        p.extend_from_slice(json.as_bytes());
        p.push(0x80);
        p.resize(p.len().div_ceil(4096) * 4096, 0);
        let keys = ShareKeys::new(&f.secret, weak_id);
        sig_case(case, link_for(&weak_id, &f.secret, 'p'), &p, &keys, "weak_public_key");
    }

    // Padding and size (§6.1).
    let mut p = plaintext.to_vec();
    p.extend_from_slice(&[0u8; 4096]);
    sig_case("more_than_4095_padding_zeros", link_p.clone(), &p, &f.keys, "invalid");
    let mut p = plaintext.to_vec();
    let marker = p.iter().rposition(|&b| b != 0).unwrap();
    p[marker] = b'}';
    sig_case("padding_without_0x80", link_p.clone(), &p, &f.keys, "invalid");
    let base = f.seal_raw(photos.as_bytes(), "base");
    out.push(Refusal {
        case: "ciphertext_over_4_mib",
        link: link_p.clone(),
        name: f.name(),
        ciphertext: base.clone(),
        extend_to: Some(MAX_CIPHERTEXT + 1),
        error: "too_large",
    });
    out.push(Refusal {
        case: "truncated",
        link: link_p.clone(),
        name: f.name(),
        ciphertext: base[..base.len() - 1].to_vec(),
        extend_to: None,
        error: "format",
    });
    let mut longer = base.clone();
    longer.push(0);
    out.push(Refusal {
        case: "extended",
        link: link_p.clone(),
        name: f.name(),
        ciphertext: longer,
        extend_to: None,
        error: "format",
    });
    let mut enc = StreamEncryptor::new(
        f.keys.manifest_key(&f.object_id),
        tcore_crypto::FileId(f.object_id.0),
        ContentParams::new(1 << 16, 256).unwrap(),
    );
    let mut r = rng("params");
    let mut other_params = Vec::new();
    for c in enc.update(&plaintext, &mut r).unwrap().into_iter().chain(enc.finish(&mut r).unwrap())
    {
        other_params.extend_from_slice(&c.bytes);
    }
    out.push(Refusal {
        case: "other_content_parameters",
        link: link_p.clone(),
        name: f.name(),
        ciphertext: other_params,
        extend_to: None,
        error: "invalid",
    });
    out.push(Refusal {
        case: "other_manifest_name",
        link: link_p,
        name: ManifestName::first(ObjectId(arr(&input("another object id", 16)))),
        ciphertext: base,
        extend_to: None,
        error: "format",
    });
    out
}

const RANGES: [(u64, u64); 6] = [(0, 100), (15, 17), (63, 65), (99, 100), (37, 90), (64, 64)];

fn read_json(r: &BlockRead) -> Value {
    json!({
        "segment": r.segment, "block": r.block,
        "ciphertext_start": r.ciphertext.start, "ciphertext_end": r.ciphertext.end,
        "plaintext_offset": r.plaintext_offset, "skip": r.skip, "take": r.take,
    })
}

fn thumb_json(t: &ThumbRef) -> Value {
    json!({ "pack": t.pack, "offset": t.offset, "length": t.length, "sha256": x(&t.sha256) })
}

fn error_codes() -> Value {
    let all = [
        ShareError::NewerVersion,
        ShareError::Link(crate::LinkError::Path),
        ShareError::Format(tcore_format::FormatError::Truncated),
        ShareError::ShareIdMismatch,
        ShareError::WeakPublicKey,
        ShareError::BadSignature,
        ShareError::HashMismatch { what: "" },
        ShareError::SegmentMismatch { what: "" },
        ShareError::Json { what: "" },
        ShareError::Invalid { what: "" },
        ShareError::TooLarge { what: "" },
    ];
    Value::Object(all.iter().map(|e| (e.name().to_owned(), json!(e.code()))).collect())
}

fn manifest_vector(f: &Fixture, case: &str, letter: char, m: &Manifest, checks: Value) -> Value {
    let sealed =
        seal_manifest(&f.signing, &f.secret, &f.name(), m, &mut rng(&format!("{case} salt")))
            .unwrap();
    let plaintext = manifest_plaintext(&f.signing, &f.object_id, sealed.json.as_bytes()).unwrap();
    json!({
        "case": case,
        "link": link_for(&f.signing.share_id(), &f.secret, letter),
        "name": f.name().to_name(),
        "json": sealed.json.as_str(),
        "signature": x(&plaintext[..64]),
        "public_key": x(&plaintext[64..96]),
        "plaintext_b64": b(&plaintext),
        "segment_salt": x(&sealed.bytes[20..52]),
        "ciphertext_b64": b(&sealed.bytes),
        "thumb_checks": checks,
    })
}

/// Builds every vector (deterministic).
pub(crate) fn build() -> Value {
    let f = Fixture::new();
    let id = f.signing.share_id();
    let (pack, thumbs, jpegs) = thumb_pack(&f);
    let entry = |i: usize| {
        let t = thumbs[i].thumb;
        pack[t.offset as usize..(t.offset + u64::from(t.length)) as usize].to_vec()
    };

    let links = json!({
        "valid": link_valid().into_iter().map(|(text, kind, host)| {
            let l = Link::parse(&text).unwrap();
            json!({ "link": text, "kind": kind.as_str(), "host": host, "share_id": l.id.to_base64(),
                    "share_id_hex": l.id.to_hex(), "secret": x(l.secret().expose_secret()) })
        }).collect::<Vec<_>>(),
        "invalid": link_invalid().into_iter().map(|(text, error, detail)| {
            json!({ "link": text, "error": error, "detail": detail })
        }).collect::<Vec<_>>(),
    });

    let share = json!({
        "secret": x(f.secret.expose_secret()),
        "fragment": f.secret.to_fragment().as_str(),
        "signing_seed": x(f.signing.expose_seed()),
        "public_key": x(&f.signing.public_key()),
        "share_id": id.to_base64(),
        "share_id_hex": id.to_hex(),
        "manifest_object_id": x(f.object_id.as_bytes()),
        "manifest_name": f.name().to_name(),
        "access_token": f.keys.access_token().to_base64().as_str(),
        "access_hash": x(&f.keys.access_token().hash()),
        "manifest_key": x(f.keys.manifest_key(&f.object_id).expose_secret()),
        "thumb_key_0": x(f.keys.thumb_key(&f.object_id, 0).expose_secret()),
        "thumb_key_999": x(f.keys.thumb_key(&f.object_id, 999).expose_secret()),
    });

    let mut swapped = photos_manifest(&f);
    swapped.items[1].thumb = Some(thumbs[0].thumb);
    let manifests = json!([
        manifest_vector(
            &f,
            "photos",
            'p',
            &photos_manifest(&f),
            json!([
                { "item": 0, "entry_b64": b(&entry(0)), "plaintext": x(&jpegs[0]), "error": null },
                { "item": 1, "entry_b64": b(&entry(1)), "plaintext": x(&jpegs[1]), "error": null },
                { "item": 0, "entry_b64": b(&entry(1)), "plaintext": null, "error": "hash_mismatch" },
            ])
        ),
        manifest_vector(&f, "folder", 'f', &folder_manifest(&f), json!([])),
        manifest_vector(&f, "single_file", 'f', &single_file_manifest(&f), json!([])),
        manifest_vector(
            &f,
            "thumb_of_item_0_named_by_item_1",
            'p',
            &swapped,
            json!([
                { "item": 1, "entry_b64": b(&entry(0)), "plaintext": null, "error": "format" },
            ])
        ),
    ]);

    let refusals: Vec<Value> = manifest_refusals(&f)
        .into_iter()
        .map(|r| {
            let mut v = json!({ "case": r.case, "link": r.link, "name": r.name.to_name(),
                                "ciphertext_b64": b(&r.ciphertext), "error": r.error });
            if let Some(n) = r.extend_to {
                v["extend_with_zeros_to"] = json!(n);
            }
            v
        })
        .collect();

    let o = small_object();
    let full = photos_manifest(&f).to_json().unwrap();
    let root = crate::json::parse(full.as_bytes(), 8).unwrap();
    let start = full.find(&format!("\"{}\":", o.id.to_hex())).unwrap() + 35;
    let end = full[start..].find("]}").unwrap() + start + 2;
    let entry_json = &full[start..end];
    assert!(root.get("objects").unwrap().get(&o.id.to_hex()).is_some());
    let mut other_salt = StreamEncryptor::new(o.entry.key.clone(), o.entry.file_id, o.entry.params);
    let mut r = rng("another salt");
    let mut seg1_other: Vec<u8> = Vec::new();
    for c in other_salt
        .update(&o.plaintext, &mut r)
        .unwrap()
        .into_iter()
        .chain(other_salt.finish(&mut r).unwrap())
    {
        if c.segment == 1 {
            seg1_other.extend_from_slice(&c.bytes);
        }
    }
    let s0 = &o.segments[0];
    let mut s0_longer = s0.clone();
    s0_longer.push(0);
    let object = json!({
        "object_id": o.id.to_hex(),
        "entry_json": entry_json,
        "plaintext": x(&o.plaintext),
        "segments_b64": o.segments.iter().map(|s| b(s)).collect::<Vec<_>>(),
        "range_plans": RANGES.iter().map(|&(s, e)| {
            json!({ "start": s, "end": e, "reads": o.entry.range_plan(s, e).unwrap().iter().map(read_json).collect::<Vec<_>>() })
        }).collect::<Vec<_>>(),
        "refusals": [
            { "case": "segment_with_another_salt", "op": "verify_segment", "segment": 1, "bytes_b64": b(&seg1_other), "error": "segment_mismatch" },
            { "case": "block_under_another_salt", "op": "decrypt_block", "segment": 1, "block": 0,
              "header_b64": b(&seg1_other[..52]), "bytes_b64": b(&seg1_other[52..84]), "error": "segment_mismatch" },
            { "case": "segment_0_as_segment_1", "op": "verify_segment", "segment": 1, "bytes_b64": b(s0), "error": "hash_mismatch" },
            { "case": "header_of_segment_0_for_segment_1", "op": "decrypt_block", "segment": 1, "block": 0,
              "header_b64": b(&s0[..52]), "bytes_b64": b(&o.segments[1][52..84]), "error": "segment_mismatch" },
            { "case": "truncated_segment", "op": "verify_segment", "segment": 0, "bytes_b64": b(&s0[..s0.len() - 1]), "error": "hash_mismatch" },
            { "case": "extended_segment", "op": "verify_segment", "segment": 0, "bytes_b64": b(&s0_longer), "error": "hash_mismatch" },
            { "case": "block_of_segment_0_at_block_1", "op": "decrypt_block", "segment": 0, "block": 1,
              "header_b64": b(&s0[..52]), "bytes_b64": b(&s0[52..84]), "error": "format" },
        ],
    });

    let thumbnail_pack = json!({
        "pack_b64": b(&pack),
        "entries": thumbs.iter().enumerate().map(|(i, a)| {
            json!({ "item": i, "thumb": thumb_json(&a.thumb), "entry_salt": x(&entry(i)[..32]), "plaintext": x(&jpegs[i]) })
        }).collect::<Vec<_>>(),
        "refusals": [
            { "case": "entry_0_opened_as_item_1", "item": 1, "thumb": thumb_json(&thumbs[0].thumb), "entry_b64": b(&entry(0)), "error": "format" },
            { "case": "hash_differs", "item": 0, "thumb": thumb_json(&ThumbRef { sha256: [0; 32], ..thumbs[0].thumb }), "entry_b64": b(&entry(0)), "error": "hash_mismatch" },
        ],
    });

    let mk = MasterKey::from_bytes(arr(&input("master key", 32)));
    let account = AccountId(arr(&input("account id", 16)));
    let rec = sample_record(&f);
    let sealed = rec.seal(&mk.metadata_key(), &account, 1, &mut rng("record nonce")).unwrap();
    let record = json!({
        "master_key": x(mk.expose_secret()),
        "metadata_key": x(mk.metadata_key().expose_secret()),
        "account_id": x(account.as_bytes()),
        "share_id_hex": id.to_hex(),
        "record_version": 1,
        "plaintext": x(&rec.encode().unwrap()),
        "nonce": x(&sealed[9..33]),
        "sealed": x(&sealed),
        "refusals": [
            { "case": "another_share_id", "share_id_hex": hex::encode(input("other share id", 16)), "record_version": 1, "error": "format" },
            { "case": "another_version", "share_id_hex": id.to_hex(), "record_version": 2, "error": "format" },
        ],
    });

    json!({
        "description": "Share-link test vectors, docs/format/shares.md (format revision 6, with the folder items of §6.3.1). Generated by core/crates/tcore-share (src/tests/vectors.rs). Binary values: hex unless the key ends in _b64 (standard base64 with padding). Errors are the names of ShareError::name; error_codes maps them to the wasm module's return codes.",
        "error_codes": error_codes(),
        "links": links,
        "share": share,
        "manifests": manifests,
        "manifest_refusals": refusals,
        "object": object,
        "thumbnail_pack": thumbnail_pack,
        "record": record,
    })
}

#[test]
fn generated_vectors_match_the_checked_in_file() {
    let generated = build();
    let path = vectors_path();
    if std::env::var_os("TDRIVE_UPDATE_VECTORS").is_some() {
        let mut text = serde_json::to_string_pretty(&generated).unwrap();
        text.push('\n');
        std::fs::write(&path, text).unwrap();
    }
    let file: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(file, generated, "regenerate with TDRIVE_UPDATE_VECTORS=1");
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

#[test]
fn checked_in_vectors_verify() {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(vectors_path()).unwrap()).unwrap();
    for case in v["links"]["valid"].as_array().unwrap() {
        let l = Link::parse(s(&case["link"])).unwrap();
        assert_eq!(l.host, s(&case["host"]));
        assert_eq!(l.kind.as_str(), s(&case["kind"]));
        assert_eq!(l.id.to_hex(), s(&case["share_id_hex"]));
        assert_eq!(hex::encode(l.secret().expose_secret()), s(&case["secret"]));
    }
    for case in v["links"]["invalid"].as_array().unwrap() {
        let e = ShareError::Link(Link::parse(s(&case["link"])).unwrap_err());
        assert_eq!(e.name(), s(&case["error"]), "{}", case["detail"]);
    }
    let share = &v["share"];
    let secret = ShareSecret::from_bytes(arr(&unx(&share["secret"])));
    let signing = ShareSigningKey::from_seed(arr(&unx(&share["signing_seed"])));
    assert_eq!(hex::encode(signing.public_key()), s(&share["public_key"]));
    let id = ShareId::from_base64(s(&share["share_id"])).unwrap();
    assert_eq!(signing.share_id(), id);
    let keys = ShareKeys::new(&secret, id);
    let oid = ObjectId(arr(&unx(&share["manifest_object_id"])));
    assert_eq!(keys.access_token().to_base64().as_str(), s(&share["access_token"]));
    assert_eq!(hex::encode(keys.access_token().hash()), s(&share["access_hash"]));
    assert_eq!(hex::encode(keys.manifest_key(&oid).expose_secret()), s(&share["manifest_key"]));
    assert_eq!(hex::encode(keys.thumb_key(&oid, 0).expose_secret()), s(&share["thumb_key_0"]));
    assert_eq!(hex::encode(keys.thumb_key(&oid, 999).expose_secret()), s(&share["thumb_key_999"]));

    for m in v["manifests"].as_array().unwrap() {
        let link = Link::parse(s(&m["link"])).unwrap();
        let name = ManifestName::parse(s(&m["name"])).unwrap();
        let opened = open_manifest(&link.keys(), name, &unb(&m["ciphertext_b64"])).unwrap();
        assert_eq!(opened.json.as_slice(), s(&m["json"]).as_bytes());
        assert_eq!(hex::encode(opened.public_key), s(&m["public_key"]));
        for c in m["thumb_checks"].as_array().unwrap() {
            let item = c["item"].as_u64().unwrap() as usize;
            let t = opened.manifest.items[item].thumb.unwrap();
            let got =
                open_thumb(&link.keys(), &name.object_id, item as u32, &t, &unb(&c["entry_b64"]));
            match c["error"].as_str() {
                None => assert_eq!(hex::encode(&*got.unwrap()), s(&c["plaintext"])),
                Some(e) => assert_eq!(got.unwrap_err().name(), e),
            }
        }
    }
    for r in v["manifest_refusals"].as_array().unwrap() {
        let link = Link::parse(s(&r["link"])).unwrap();
        let name = ManifestName::parse(s(&r["name"])).unwrap();
        let mut bytes = unb(&r["ciphertext_b64"]);
        if let Some(n) = r["extend_with_zeros_to"].as_u64() {
            bytes.resize(n as usize, 0);
        }
        let e = open_manifest(&link.keys(), name, &bytes).unwrap_err();
        assert_eq!(e.name(), s(&r["error"]), "{}: {e:?}", r["case"]);
    }

    let o = &v["object"];
    let entry = crate::manifest::parse_object_entry(s(&o["entry_json"]).as_bytes()).unwrap();
    let segments: Vec<Vec<u8>> = o["segments_b64"].as_array().unwrap().iter().map(unb).collect();
    let mut plain = Vec::new();
    for (k, seg) in segments.iter().enumerate() {
        plain.extend_from_slice(&entry.decrypt_segment(k as u32, seg).unwrap());
    }
    assert_eq!(hex::encode(&plain), s(&o["plaintext"]));
    for p in o["range_plans"].as_array().unwrap() {
        let reads =
            entry.range_plan(p["start"].as_u64().unwrap(), p["end"].as_u64().unwrap()).unwrap();
        assert_eq!(Value::Array(reads.iter().map(read_json).collect()), p["reads"]);
    }
    for r in o["refusals"].as_array().unwrap() {
        let k = r["segment"].as_u64().unwrap() as u32;
        let e = match s(&r["op"]) {
            "verify_segment" => entry.verify_segment(k, &unb(&r["bytes_b64"])).map(|_| ()),
            _ => entry
                .decrypt_block(
                    k,
                    &unb(&r["header_b64"]),
                    r["block"].as_u64().unwrap() as u32,
                    &unb(&r["bytes_b64"]),
                )
                .map(|_| ()),
        };
        assert_eq!(e.unwrap_err().name(), s(&r["error"]), "{}", r["case"]);
    }

    let t = &v["thumbnail_pack"];
    let pack = unb(&t["pack_b64"]);
    let thumb_of = |j: &Value| ThumbRef {
        pack: j["pack"].as_u64().unwrap() as u32,
        offset: j["offset"].as_u64().unwrap(),
        length: j["length"].as_u64().unwrap() as u32,
        sha256: arr(&unx(&j["sha256"])),
    };
    for e in t["entries"].as_array().unwrap() {
        let th = thumb_of(&e["thumb"]);
        let bytes = &pack[th.offset as usize..(th.offset + u64::from(th.length)) as usize];
        let got = open_thumb(&keys, &oid, e["item"].as_u64().unwrap() as u32, &th, bytes).unwrap();
        assert_eq!(hex::encode(&*got), s(&e["plaintext"]));
    }
    for r in t["refusals"].as_array().unwrap() {
        let got = open_thumb(
            &keys,
            &oid,
            r["item"].as_u64().unwrap() as u32,
            &thumb_of(&r["thumb"]),
            &unb(&r["entry_b64"]),
        );
        assert_eq!(got.unwrap_err().name(), s(&r["error"]));
    }

    let rec = &v["record"];
    let mk = MasterKey::from_bytes(arr(&unx(&rec["master_key"])));
    let account = AccountId(arr(&unx(&rec["account_id"])));
    let sealed = unx(&rec["sealed"]);
    let opened = ShareRecord::open(&mk.metadata_key(), &account, &id, 1, &sealed).unwrap();
    assert_eq!(hex::encode(&*opened.encode().unwrap()), s(&rec["plaintext"]));
    for r in rec["refusals"].as_array().unwrap() {
        let other = ShareId(arr(&unx(&r["share_id_hex"])));
        let e = ShareRecord::open(
            &mk.metadata_key(),
            &account,
            &other,
            r["record_version"].as_u64().unwrap(),
            &sealed,
        );
        assert_eq!(e.unwrap_err().name(), s(&r["error"]));
    }
    let _ = b64::hex(&[]);
}
// SPDX-License-Identifier: Apache-2.0
