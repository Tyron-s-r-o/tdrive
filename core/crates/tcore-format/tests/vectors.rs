// SPDX-License-Identifier: Apache-2.0
//! Test vectors for independent implementations: `docs/format/test-vectors/v1.json`.
//!
//! `generated_vectors_match_the_checked_in_file` regenerates every vector from fixed inputs
//! and compares it with the checked-in file; regenerate after an intended format change with
//!
//! ```sh
//! TDRIVE_UPDATE_VECTORS=1 cargo test -p tcore-format --test vectors
//! ```
//!
//! `checked_in_vectors_verify` reads the file and checks it in the other direction, the way
//! an independent implementation would: derive, unwrap, decrypt, recompute.

#![cfg(feature = "manifest")]
// Short names mirror the JSON sections (`v`, `k`, `w`, …).
#![allow(clippy::many_single_char_names)]

use std::path::PathBuf;

use serde_json::{Value, json};
use tcore_crypto::rng::testing::ScriptedRandom;
use tcore_crypto::{
    AccountId, CollectionId, CollectionKeyId, DeviceId, FileId, FileKey, IdentityKeyPair, Kek,
    LinkId, MasterKey, ObjectId, OpId, RecoveryPhrase, StorageId, hash, kdf, wrap,
};
use tcore_format::content::{
    CiphertextChunk, ContentParams, SegmentHeader, StreamDecryptor, StreamEncryptor,
};
use tcore_format::envelope::{self, ObjectContext};
use tcore_format::manifest::{self, Manifest};
use tcore_format::{oplog, pack, upload};

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../docs/format/test-vectors/v1.json")
}

/// Deterministic "random" input `n` bytes long, named so the file documents it.
fn input(name: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0u32;
    while out.len() < n {
        out.extend_from_slice(&hash::sha256(&[
            b"tdrive test vector ",
            name.as_bytes(),
            &i.to_be_bytes(),
        ]));
        i += 1;
    }
    out.truncate(n);
    out
}

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().unwrap()
}

fn x(bytes: &[u8]) -> Value {
    Value::String(hex::encode(bytes))
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

fn assemble(chunks: Vec<CiphertextChunk>) -> Vec<Vec<u8>> {
    let mut segments: Vec<Vec<u8>> = Vec::new();
    for c in chunks {
        let s = c.segment as usize;
        if segments.len() <= s {
            segments.resize(s + 1, Vec::new());
        }
        segments[s].extend_from_slice(&c.bytes);
    }
    segments
}

fn keys() -> Value {
    let export_key = input("export_key", 64);
    let account = AccountId(arr(&input("account_id", 16)));
    let kek = Kek::derive(&export_key, &account).unwrap();
    let entropy: [u8; 32] = arr(&input("recovery entropy", 32));
    let phrase = RecoveryPhrase::from_entropy(entropy);
    let mk = MasterKey::from_bytes(arr(&input("master_key", 32)));
    let identity_secret = {
        let mut out = [0u8; 32];
        kdf::hkdf_sha256(mk.expose_secret(), &[], &[kdf::label::IDENTITY_X25519], &mut out)
            .unwrap();
        out
    };
    let collection =
        CollectionKeyId { collection: CollectionId(arr(&input("collection_id", 16))), epoch: 7 };
    let blob_id = ObjectId(arr(&input("metadata blob id", 16)));
    let meta = mk.metadata_key();
    let mut object_key = [0u8; 32];
    kdf::hkdf_sha256(meta.expose_secret(), &[], &[kdf::label::OBJECT], &mut object_key).unwrap();
    json!({
        "comment": "HKDF-SHA256, empty salt; info = label || context. See keys.md.",
        "labels": kdf::label::ALL.iter().map(|l| String::from_utf8_lossy(l).into_owned()).collect::<Vec<_>>(),
        "kek": { "export_key": x(&export_key), "account_id": x(account.as_bytes()), "kek": x(kek.expose_secret()) },
        "recovery": {
            "entropy": x(&entropy),
            "words": phrase.to_words().as_str(),
            "recovery_wrap_key": x(phrase.wrap_key().expose_secret()),
            "recovery_auth_key": x(phrase.auth_key().expose_secret()),
            "recovery_auth_hash": x(&phrase.auth_key().server_hash()),
        },
        "master": {
            "master_key": x(mk.expose_secret()),
            "metadata_key": x(meta.expose_secret()),
            "object_key": x(&object_key),
            "identity_secret": x(&identity_secret),
            "identity_public": x(mk.identity().public_key().as_bytes()),
            "manifest_key": x(mk.manifest_key().expose_secret()),
            "collection": {
                "collection_id": x(collection.collection.as_bytes()),
                "epoch": collection.epoch,
                "key": x(mk.collection_key(collection).expose_secret()),
            },
            "metadata_blob": { "object_id": x(blob_id.as_bytes()), "key": x(meta.blob_key(&blob_id).expose_secret()) },
        },
    })
}

fn wrapped_keys() -> Value {
    let account = AccountId(arr(&input("account_id", 16)));
    let kek = Kek::derive(&input("export_key", 64), &account).unwrap();
    let mk = MasterKey::from_bytes(arr(&input("master_key", 32)));
    let phrase = RecoveryPhrase::from_entropy(arr(&input("recovery entropy", 32)));
    let n1 = input("nonce master-by-password", 24);
    let n2 = input("nonce master-by-recovery", 24);
    let n3 = input("nonce file-by-collection", 24);
    let eph = input("ephemeral secret file-to-identity", 32);
    let by_password =
        wrap::wrap_master_key(&kek, &account, &mk, &mut ScriptedRandom::new([&n1])).unwrap();
    let by_recovery = wrap::wrap_master_key_for_recovery(
        &phrase.wrap_key(),
        &account,
        &mk,
        &mut ScriptedRandom::new([&n2]),
    )
    .unwrap();
    let collection = mk.collection_key(CollectionKeyId {
        collection: CollectionId(arr(&input("collection_id", 16))),
        epoch: 7,
    });
    let file = FileId(arr(&input("file_id", 16)));
    let file_key = FileKey::from_bytes(arr(&input("file_key", 32)));
    let by_collection =
        wrap::wrap_file_key(&collection, &file, &file_key, &mut ScriptedRandom::new([&n3]))
            .unwrap();
    let identity = mk.identity();
    let binding = b"binding".as_slice();
    let sealed = wrap::seal_file_key(
        &identity.public_key(),
        &file,
        binding,
        &file_key,
        &mut ScriptedRandom::new([&eph]),
    )
    .unwrap();
    json!([
        { "purpose": 1, "name": "master key by password KEK", "wrapping_key": x(kek.expose_secret()),
          "account_id": x(account.as_bytes()), "key": x(mk.expose_secret()), "nonce": x(&n1), "blob": x(&by_password) },
        { "purpose": 2, "name": "master key by recovery key", "wrapping_key": x(phrase.wrap_key().expose_secret()),
          "account_id": x(account.as_bytes()), "key": x(mk.expose_secret()), "nonce": x(&n2), "blob": x(&by_recovery) },
        { "purpose": 3, "name": "file key by collection key", "wrapping_key": x(collection.expose_secret()),
          "collection_id": x(collection.id().collection.as_bytes()), "epoch": collection.id().epoch,
          "file_id": x(file.as_bytes()), "key": x(file_key.expose_secret()), "nonce": x(&n3), "blob": x(&by_collection) },
        { "purpose": 4, "name": "file key sealed to identity", "recipient_secret": x(&{
              let mut out = [0u8; 32];
              kdf::hkdf_sha256(mk.expose_secret(), &[], &[kdf::label::IDENTITY_X25519], &mut out).unwrap();
              out
          }),
          "recipient_public": x(identity.public_key().as_bytes()), "ephemeral_secret": x(&eph),
          "ephemeral_public": x(IdentityKeyPair::from_secret_bytes(arr(&eph)).public_key().as_bytes()),
          "file_id": x(file.as_bytes()), "binding": x(binding), "key": x(file_key.expose_secret()), "blob": x(&sealed) },
    ])
}

fn content_vector(name: &str, params: ContentParams, len: usize, full_bytes: bool) -> Value {
    let key = FileKey::from_bytes(arr(&input("content file_key", 32)));
    let file = FileId(arr(&input("content file_id", 16)));
    let layout = params.layout(len as u64).unwrap();
    let salts: Vec<Vec<u8>> =
        (0..layout.segment_count()).map(|s| input(&format!("{name} salt {s}"), 32)).collect();
    let mut rng = ScriptedRandom::new(&salts);
    let data = pattern(len);
    let mut enc = StreamEncryptor::new(key.clone(), file, params);
    let mut chunks = enc.update(&data, &mut rng).unwrap();
    chunks.extend(enc.finish(&mut rng).unwrap());
    assert_eq!(rng.remaining(), 0);
    let segments = assemble(chunks);
    let derived: Vec<Value> = segments
        .iter()
        .map(|s| {
            let header = SegmentHeader::decode(s).unwrap();
            let mut okm = [0u8; 48];
            kdf::hkdf_sha256(
                key.expose_secret(),
                &header.salt(),
                &[kdf::label::CONTENT, file.as_bytes(), &header.segment_index().to_be_bytes()],
                &mut okm,
            )
            .unwrap();
            json!({ "segment_key": x(&okm[..32]), "nonce_prefix": x(&okm[32..]) })
        })
        .collect();
    let mut v = json!({
        "name": name,
        "block_size": params.block_size(),
        "segment_blocks": params.segment_blocks(),
        "file_key": x(key.expose_secret()),
        "file_id": x(file.as_bytes()),
        "plaintext_len": len,
        "plaintext": "byte i = i mod 251",
        "salts": salts.iter().map(|s| x(s)).collect::<Vec<_>>(),
        "derived": derived,
        "ciphertext_len": params.ciphertext_len(len as u64).unwrap(),
        "segment_sha256": segments.iter().map(|s| x(&hash::sha256(&[s]))).collect::<Vec<_>>(),
    });
    if full_bytes {
        v["segments"] = Value::Array(segments.iter().map(|s| x(s)).collect());
    }
    v
}

fn content() -> Value {
    let small = ContentParams::new(16, 4).unwrap();
    let mut out: Vec<Value> = [0usize, 1, 16, 17, 64, 65, 150]
        .iter()
        .map(|&n| content_vector(&format!("small {n}"), small, n, true))
        .collect();
    out.push(content_vector("v1 two blocks + 1", ContentParams::V1, (2 << 20) + 1, false));
    Value::Array(out)
}

fn offsets() -> Value {
    let mut out = Vec::new();
    for (params, offsets) in [
        (ContentParams::new(16, 4).unwrap(), vec![0u64, 15, 16, 63, 64, 100]),
        (
            ContentParams::V1,
            vec![0, (1 << 20) - 1, 1 << 20, (256 << 20) - 1, 256 << 20, (10 << 30) + 12345],
        ),
    ] {
        for o in offsets {
            let p = params.locate(o).unwrap();
            out.push(json!({
                "block_size": params.block_size(), "segment_blocks": params.segment_blocks(),
                "plaintext_offset": o, "segment": p.segment, "block": p.block,
                "offset_in_block": p.offset_in_block, "block_ciphertext_offset": p.block_ciphertext_offset,
                "ciphertext_offset": p.ciphertext_offset,
            }));
        }
    }
    for n in [0u64, 1, 1 << 20, (1 << 20) + 1, 256 << 20, (256 << 20) + 1, 10 << 30] {
        out.push(json!({ "block_size": 1 << 20, "segment_blocks": 256, "plaintext_len": n,
                         "ciphertext_len": ContentParams::V1.ciphertext_len(n).unwrap() }));
    }
    Value::Array(out)
}

fn packs() -> Value {
    let mut builder = pack::PackBuilder::new();
    let mut blob = pack::pack_header().to_vec();
    let mut entries = Vec::new();
    for (i, data) in [b"small file".to_vec(), Vec::new(), pattern(300)].into_iter().enumerate() {
        let key = FileKey::from_bytes(arr(&input(&format!("pack entry key {i}"), 32)));
        let id = ObjectId(arr(&input(&format!("pack entry id {i}"), 16)));
        let salt = input(&format!("pack entry salt {i}"), 32);
        let (r, bytes) =
            builder.append(&key, &id, &data, &mut ScriptedRandom::new([&salt])).unwrap();
        blob.extend_from_slice(&bytes);
        entries.push(json!({ "key": x(key.expose_secret()), "object_id": x(id.as_bytes()), "salt": x(&salt),
                             "plaintext": x(&data), "offset": r.offset, "length": r.length, "entry": x(&bytes) }));
    }
    json!({ "entries": entries, "pack": x(&blob) })
}

fn sealed_objects() -> Value {
    let mk = MasterKey::from_bytes(arr(&input("master_key", 32)));
    let key = mk.metadata_key();
    let account = AccountId(arr(&input("account_id", 16)));
    let device = DeviceId(arr(&input("device_id", 16)));
    let op = OpId(arr(&input("client_op_id", 16)));
    let cases = [
        ("op", ObjectContext::Op { account, device, op }, b"{\"rename\":\"a.txt\"}".to_vec()),
        ("checkpoint", ObjectContext::Checkpoint { device }, b"seq=42".to_vec()),
        (
            "storage-connection",
            ObjectContext::StorageConnection { account, version: 3 },
            pattern(130),
        ),
        (
            "device-name",
            ObjectContext::DeviceName { account, device },
            "Alex\u{2019}s iPhone".as_bytes().to_vec(),
        ),
        (
            "snapshot-locator",
            ObjectContext::SnapshotLocator { account, seq: 10_000 },
            b"meta/snapshot-10000".to_vec(),
        ),
    ];
    Value::Array(
        cases
            .into_iter()
            .map(|(name, ctx, data)| {
                let nonce = input(&format!("object nonce {name}"), 24);
                let sealed = envelope::seal(&key, &ctx, &data, &mut ScriptedRandom::new([&nonce])).unwrap();
                json!({ "name": name, "purpose": ctx.purpose(), "metadata_key": x(key.expose_secret()),
                        "account_id": x(account.as_bytes()), "device_id": x(device.as_bytes()),
                        "client_op_id": x(op.as_bytes()), "version": 3, "seq": 10_000, "nonce": x(&nonce),
                        "plaintext": x(&data), "sealed": x(&sealed) })
            })
            .collect(),
    )
}

fn chain() -> Value {
    let account = AccountId(arr(&input("account_id", 16)));
    let mut c = oplog::genesis(&account);
    let mut ops = Vec::new();
    for seq in 1u64..=3 {
        let id = OpId(arr(&input(&format!("chain op {seq}"), 16)));
        let payload = input(&format!("chain payload {seq}"), 40);
        c = oplog::next(&c, seq, &id, &payload);
        ops.push(json!({ "seq": seq, "client_op_id": x(id.as_bytes()), "payload": x(&payload),
                         "payload_hash": x(&oplog::payload_hash(&payload)), "chain_hash": x(&c) }));
    }
    json!({ "account_id": x(account.as_bytes()), "genesis": x(&oplog::genesis(&account)), "ops": ops })
}

fn upload_vector() -> Value {
    let mk = MasterKey::from_bytes(arr(&input("master_key", 32)));
    let file_id_draw = input("upload file_id draw", 16);
    let file_key = input("upload file_key", 32);
    let eph = input("upload ephemeral secret", 32);
    let salt = input("upload salt 0", 32);
    let mut rng = ScriptedRandom::new([&file_id_draw, &file_key, &eph, &salt]);
    let params = ContentParams::new(64, 4).unwrap();
    let mut up =
        upload::SealedUpload::start(&mk.identity().public_key(), params, &mut rng).unwrap();
    let data = pattern(100);
    let mut chunks = up.update(&data, &mut rng).unwrap();
    let env = up.envelope().to_vec();
    let file_id = up.file_id();
    chunks.extend(up.finish(&mut rng).unwrap());
    let segments = assemble(chunks);
    json!({
        "comment": "random draws in order: file_id (16, then UUIDv4 bits set), file_key (32), ephemeral secret (32), segment salts (32 each)",
        "identity_public": x(mk.identity().public_key().as_bytes()),
        "master_key": x(&input("master_key", 32)),
        "draws": [x(&file_id_draw), x(&file_key), x(&eph), x(&salt)],
        "file_id": x(file_id.as_bytes()),
        "block_size": 64, "segment_blocks": 4, "plaintext": x(&data),
        "envelope": x(&env),
        "segments": segments.iter().map(|s| x(s)).collect::<Vec<_>>(),
    })
}

fn manifest_vector() -> Value {
    let mk = MasterKey::from_bytes(arr(&input("master_key", 32)));
    let m = Manifest::new(StorageId(arr(&input("storage_id", 16))), 1_765_000_000);
    let bytes = manifest::encode(&mk.manifest_key(), &m).unwrap();
    json!({ "master_key": x(mk.expose_secret()), "manifest_key": x(mk.manifest_key().expose_secret()),
            "format_json": String::from_utf8(bytes).unwrap() })
}

fn pairing_vector() -> Value {
    use tcore_crypto::pairing::{self, GrantFloors, GrantPlaintext, HelloNonce, PairingSecret};
    let origin = "https://drive.example.com";
    let tv_secret = input("pairing tv secret", 32);
    let tv = IdentityKeyPair::from_secret_bytes(arr(&tv_secret));
    let secret = PairingSecret::from_bytes(arr(&input("pairing secret", 32)));
    let link = LinkId(arr(&input("pairing link_id", 16)));
    let nonce = HelloNonce::from_bytes(arr(&input("pairing hello_nonce", 16)));
    let account = AccountId(arr(&input("pairing account_id", 16)));
    let device = DeviceId(arr(&input("pairing approver device_id", 16)));
    let mk = MasterKey::from_bytes(arr(&input("master_key", 32)));
    let floors = GrantFloors {
        key_bundle_version: 3,
        storage_connection_version: 2,
        op_head: 1_234_567,
        compacted_through: 1_000_000,
    };
    let plaintext = GrantPlaintext {
        account_id: account,
        master_key: mk.clone(),
        floors,
        approver_device_id: device,
        issued_at: 1_766_150_000,
        email: "owner@example.com".to_owned().into(),
    };
    let origin_hash = hash::sha256(&[origin.as_bytes()]);
    let mut code_okm = [0u8; 8];
    kdf::hkdf_sha256(
        secret.expose_secret(),
        link.as_bytes(),
        &[kdf::label::PAIR_CODE, nonce.as_bytes(), tv.public_key().as_bytes(), &origin_hash],
        &mut code_okm,
    )
    .unwrap();
    let code = pairing::confirmation_code(&secret, &link, &nonce, &tv.public_key(), origin);
    let grant_eph = input("pairing grant ephemeral secret", 32);
    let grant = pairing::seal_grant(
        &tv.public_key(),
        &secret,
        &link,
        origin,
        &plaintext,
        &mut ScriptedRandom::new([&grant_eph]),
    )
    .unwrap();
    let c = input("pairing challenge c", 32);
    let challenge_eph = input("pairing challenge ephemeral secret", 32);
    let (cs, challenge) = pairing::seal_challenge(
        &mk.identity().public_key(),
        &link,
        &device,
        &mut ScriptedRandom::new([&c, &challenge_eph]),
    )
    .unwrap();
    json!({
        "comment": "keys.md 3.2. Random draws: grant = one ephemeral secret (32); challenge = c (32), then one ephemeral secret (32). server_origin enters as SHA-256 of its ASCII bytes.",
        "server_origin": origin,
        "server_origin_sha256": x(&origin_hash),
        "tv_secret": x(&tv_secret),
        "tv_public": x(tv.public_key().as_bytes()),
        "pairing_secret": x(secret.expose_secret()),
        "link_id": x(link.as_bytes()),
        "hello_nonce": x(nonce.as_bytes()),
        "code_okm": x(&code_okm),
        "code": code.as_str(),
        "grant_plaintext": {
            "account_id": x(account.as_bytes()),
            "master_key": x(mk.expose_secret()),
            "key_bundle_version": floors.key_bundle_version,
            "storage_connection_version": floors.storage_connection_version,
            "op_head": floors.op_head,
            "compacted_through": floors.compacted_through,
            "approver_device_id": x(device.as_bytes()),
            "issued_at": plaintext.issued_at,
            "email": plaintext.email.as_str(),
            "encoded": x(&plaintext.encode().unwrap()[..]),
        },
        "grant_ephemeral_secret": x(&grant_eph),
        "grant_aad": x(&pairing::grant_aad(&link, &account, origin)),
        "grant": x(&grant),
        "identity_public": x(mk.identity().public_key().as_bytes()),
        "challenge_c": x(cs.expose_secret()),
        "challenge_ephemeral_secret": x(&challenge_eph),
        "challenge_aad": x(&pairing::challenge_aad(&link, &device)),
        "challenge": x(&challenge),
        "response": x(&pairing::challenge_response(&cs, &link, &grant)),
    })
}

fn generate() -> Value {
    json!({
        "format": "tdrive",
        "version": { "major": 1, "minor": 0 },
        "encoding": "byte strings are lower-case hex; inputs are fixed, so every value is reproducible",
        "generated_by": "core/crates/tcore-format/tests/vectors.rs",
        "identifier_encoding": {
            "comment": "identifiers enter every KDF, AAD and hash input as their 16 raw bytes (RFC 9562 order), never as text",
            "text": "01234567-89ab-cdef-1032-547698badcfe",
            "bytes": x(&"01234567-89ab-cdef-1032-547698badcfe".parse::<FileId>().unwrap().0),
        },
        "keys": keys(),
        "wrapped_keys": wrapped_keys(),
        "content": content(),
        "offsets": offsets(),
        "pack": packs(),
        "sealed_objects": sealed_objects(),
        "chain": chain(),
        "upload": upload_vector(),
        "manifest": manifest_vector(),
        "pairing": pairing_vector(),
    })
}

#[test]
fn generated_vectors_match_the_checked_in_file() {
    let generated = serde_json::to_string_pretty(&generate()).unwrap() + "\n";
    let path = vectors_path();
    if std::env::var_os("TDRIVE_UPDATE_VECTORS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &generated).unwrap();
    }
    let checked_in =
        std::fs::read_to_string(&path).expect("docs/format/test-vectors/v1.json exists");
    assert!(checked_in == generated, "test vectors drifted; see the module docs to regenerate");
}

fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn checked_in_vectors_verify() {
    if std::env::var_os("TDRIVE_UPDATE_VECTORS").is_some() {
        return; // the file is being rewritten by the other test
    }
    let v: Value = serde_json::from_str(&std::fs::read_to_string(vectors_path()).unwrap()).unwrap();

    // Keys.
    let k = &v["keys"];
    let account = AccountId(arr(&h(&k["kek"]["account_id"])));
    let kek = Kek::derive(&h(&k["kek"]["export_key"]), &account).unwrap();
    assert_eq!(kek.expose_secret().to_vec(), h(&k["kek"]["kek"]));
    let phrase = RecoveryPhrase::parse(k["recovery"]["words"].as_str().unwrap()).unwrap();
    assert_eq!(phrase.expose_entropy().to_vec(), h(&k["recovery"]["entropy"]));
    assert_eq!(phrase.auth_key().server_hash().to_vec(), h(&k["recovery"]["recovery_auth_hash"]));
    let mk = MasterKey::from_bytes(arr(&h(&k["master"]["master_key"])));
    assert_eq!(mk.identity().public_key().as_bytes().to_vec(), h(&k["master"]["identity_public"]));

    // Wrapped keys open with the recorded wrapping keys and contexts.
    let w = &v["wrapped_keys"];
    assert!(wrap::unwrap_master_key(&kek, &account, &h(&w[0]["blob"])).unwrap().ct_eq(&mk));
    assert!(
        wrap::unwrap_master_key_for_recovery(&phrase.wrap_key(), &account, &h(&w[1]["blob"]))
            .unwrap()
            .ct_eq(&mk)
    );
    let ck = mk.collection_key(CollectionKeyId {
        collection: CollectionId(arr(&h(&w[2]["collection_id"]))),
        epoch: u32::try_from(w[2]["epoch"].as_u64().unwrap()).unwrap(),
    });
    let file = FileId(arr(&h(&w[2]["file_id"])));
    assert_eq!(
        wrap::unwrap_file_key(&ck, &file, &h(&w[2]["blob"])).unwrap().expose_secret().to_vec(),
        h(&w[2]["key"])
    );
    let opened =
        wrap::open_sealed_file_key(&mk.identity(), &file, &h(&w[3]["binding"]), &h(&w[3]["blob"]))
            .unwrap();
    assert_eq!(opened.expose_secret().to_vec(), h(&w[3]["key"]));

    // Content decrypts to the pattern.
    for c in v["content"].as_array().unwrap() {
        let Some(segments) = c["segments"].as_array() else { continue };
        let stream: Vec<u8> = segments.iter().flat_map(h).collect();
        let key = FileKey::from_bytes(arr(&h(&c["file_key"])));
        let len = c["plaintext_len"].as_u64().unwrap();
        let mut dec = StreamDecryptor::with_plaintext_len(key, FileId(arr(&h(&c["file_id"]))), len);
        let mut out = dec.update(&stream).unwrap();
        out.extend(dec.finish().unwrap());
        assert_eq!(out, pattern(usize::try_from(len).unwrap()));
    }

    // Pack entries open from their offset and length.
    let p = &v["pack"];
    let blob = h(&p["pack"]);
    for e in p["entries"].as_array().unwrap() {
        let r = pack::PackEntryRef {
            offset: e["offset"].as_u64().unwrap(),
            length: u32::try_from(e["length"].as_u64().unwrap()).unwrap(),
        };
        let key = FileKey::from_bytes(arr(&h(&e["key"])));
        let id = ObjectId(arr(&h(&e["object_id"])));
        assert_eq!(
            pack::open_entry(&key, &id, r.slice(&blob).unwrap()).unwrap(),
            h(&e["plaintext"])
        );
    }

    // Sealed metadata objects.
    let meta = mk.metadata_key();
    for o in v["sealed_objects"].as_array().unwrap() {
        let account = AccountId(arr(&h(&o["account_id"])));
        let device = DeviceId(arr(&h(&o["device_id"])));
        let ctx = match o["name"].as_str().unwrap() {
            "op" => ObjectContext::Op { account, device, op: OpId(arr(&h(&o["client_op_id"]))) },
            "checkpoint" => ObjectContext::Checkpoint { device },
            "storage-connection" => ObjectContext::StorageConnection {
                account,
                version: o["version"].as_u64().unwrap(),
            },
            "device-name" => ObjectContext::DeviceName { account, device },
            _ => ObjectContext::SnapshotLocator { account, seq: o["seq"].as_u64().unwrap() },
        };
        assert_eq!(envelope::open(&meta, &ctx, &h(&o["sealed"])).unwrap(), h(&o["plaintext"]));
    }

    // Chain.
    let ch = &v["chain"];
    let mut c = oplog::genesis(&AccountId(arr(&h(&ch["account_id"]))));
    for op in ch["ops"].as_array().unwrap() {
        c = oplog::next(
            &c,
            op["seq"].as_u64().unwrap(),
            &OpId(arr(&h(&op["client_op_id"]))),
            &h(&op["payload"]),
        );
        assert_eq!(c.to_vec(), h(&op["chain_hash"]));
    }

    // Upload envelope opens with the identity derived from the master key.
    let u = &v["upload"];
    let umk = MasterKey::from_bytes(arr(&h(&u["master_key"])));
    let (file_id, file_key) = upload::open_envelope(&umk.identity(), &h(&u["envelope"])).unwrap();
    assert_eq!(file_id.as_bytes().to_vec(), h(&u["file_id"]));
    let mut dec = StreamDecryptor::new(file_key, file_id);
    let stream: Vec<u8> = u["segments"].as_array().unwrap().iter().flat_map(h).collect();
    let mut out = dec.update(&stream).unwrap();
    out.extend(dec.finish().unwrap());
    assert_eq!(out, h(&u["plaintext"]));

    // Manifest.
    let m = &v["manifest"];
    let key = MasterKey::from_bytes(arr(&h(&m["master_key"]))).manifest_key();
    assert!(manifest::decode(&key, m["format_json"].as_str().unwrap().as_bytes()).is_ok());
}

#[test]
fn checked_in_pairing_vector_verifies() {
    if std::env::var_os("TDRIVE_UPDATE_VECTORS").is_some() {
        return; // the file is being rewritten by the other test
    }
    let v: Value = serde_json::from_str(&std::fs::read_to_string(vectors_path()).unwrap()).unwrap();
    // Pairing (keys.md §3.2): the TV opens the grant, the phone the challenge; code and response
    // recompute.
    let p = &v["pairing"];
    let origin = p["server_origin"].as_str().unwrap();
    let tv = IdentityKeyPair::from_secret_bytes(arr(&h(&p["tv_secret"])));
    assert_eq!(tv.public_key().as_bytes().to_vec(), h(&p["tv_public"]));
    let secret =
        tcore_crypto::pairing::PairingSecret::from_slice(&h(&p["pairing_secret"])).unwrap();
    let link = LinkId(arr(&h(&p["link_id"])));
    let nonce = tcore_crypto::pairing::HelloNonce::from_slice(&h(&p["hello_nonce"])).unwrap();
    let code =
        tcore_crypto::pairing::confirmation_code(&secret, &link, &nonce, &tv.public_key(), origin);
    assert_eq!(code.as_str(), p["code"].as_str().unwrap());
    let gp = &p["grant_plaintext"];
    let account = AccountId(arr(&h(&gp["account_id"])));
    let grant = h(&p["grant"]);
    let opened =
        tcore_crypto::pairing::open_grant(&tv, &secret, &link, &account, origin, &grant).unwrap();
    assert_eq!(opened.encode().unwrap().to_vec(), h(&gp["encoded"]));
    assert_eq!(opened.master_key.expose_secret().to_vec(), h(&gp["master_key"]));
    assert_eq!(opened.floors.compacted_through, gp["compacted_through"].as_u64().unwrap());
    assert_eq!(opened.email.as_str(), gp["email"].as_str().unwrap());
    let identity = opened.master_key.identity();
    assert_eq!(identity.public_key().as_bytes().to_vec(), h(&p["identity_public"]));
    let device = DeviceId(arr(&h(&gp["approver_device_id"])));
    let c = tcore_crypto::pairing::open_challenge(&identity, &link, &device, &h(&p["challenge"]))
        .unwrap();
    assert_eq!(c.expose_secret().to_vec(), h(&p["challenge_c"]));
    assert!(tcore_crypto::pairing::verify_challenge_response(
        &c,
        &link,
        &grant,
        &h(&p["response"])
    ));
}
