// SPDX-License-Identifier: Apache-2.0
//! `meta/format.json`: authenticated with an MK-derived key, version negotiation and
//! downgrade (rollback) protection.

#![cfg(feature = "manifest")]

use tcore_crypto::{MasterKey, StorageId};
use tcore_format::manifest::{
    self, Compatibility, FormatVersion, HighWater, MAX_MANIFEST_LEN, Manifest, ManifestError,
};

fn key() -> tcore_crypto::ManifestKey {
    MasterKey::from_bytes([9; 32]).manifest_key()
}

fn storage() -> StorageId {
    StorageId([0x5D; 16])
}

fn current() -> Manifest {
    Manifest::new(storage(), 1_765_000_000)
}

#[test]
fn round_trip() {
    let bytes = manifest::encode(&key(), &current()).unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(
        text.starts_with(r#"{"manifest":{"format":"tdrive","version":{"major":1,"minor":0}"#),
        "{text}"
    );
    let decoded = manifest::decode(&key(), &bytes).unwrap();
    assert_eq!(decoded, current());
    assert_eq!(decoded.content_params().unwrap(), tcore_format::content::ContentParams::V1);
    assert_eq!(decoded.pack_threshold, 128 * 1024);
}

#[test]
fn any_change_or_wrong_key_breaks_the_mac() {
    let bytes = manifest::encode(&key(), &current()).unwrap();
    let other = MasterKey::from_bytes([8; 32]).manifest_key();
    assert_eq!(manifest::decode(&other, &bytes).unwrap_err(), ManifestError::BadMac);
    let text = String::from_utf8(bytes.clone()).unwrap();
    for (from, to) in [
        (r#""minor":0"#, r#""minor":1"#),
        (r#""revision":1"#, r#""revision":2"#),
        (r#""block_size":1048576"#, r#""block_size":65536"#),
        (r#""format":"tdrive""#, r#""format":"tdrivf""#),
        ("{\"format\"", "{ \"format\""),
    ] {
        assert!(text.contains(from), "{from}");
        let changed = text.replacen(from, to, 1);
        assert_eq!(
            manifest::decode(&key(), changed.as_bytes()).unwrap_err(),
            ManifestError::BadMac,
            "{from}"
        );
    }
}

#[test]
fn malformed_input_is_refused() {
    for bad in [
        &b""[..],
        b"null",
        b"{}",
        b"[1,2,3]",
        br#"{"manifest":{},"mac":"AAAA"}"#,
        br#"{"manifest":{"format":"tdrive"}}"#,
        br#"{"manifest":{"format":"tdrive"},"mac":"!!"}"#,
        b"\xff\xfe",
    ] {
        let err = manifest::decode(&key(), bad).unwrap_err();
        assert!(matches!(err, ManifestError::Malformed(_) | ManifestError::BadMac), "{err:?}");
    }
    let huge = vec![b' '; MAX_MANIFEST_LEN + 1];
    assert_eq!(manifest::decode(&key(), &huge).unwrap_err(), ManifestError::TooLarge);
}

#[test]
fn authentic_but_invalid_content_is_refused() {
    let mut m = current();
    m.format = "other".into();
    let bytes = manifest::encode(&key(), &m).unwrap();
    assert!(matches!(manifest::decode(&key(), &bytes).unwrap_err(), ManifestError::Malformed(_)));
    let mut m = current();
    m.content.block_size = 3;
    let bytes = manifest::encode(&key(), &m).unwrap();
    assert!(matches!(manifest::decode(&key(), &bytes).unwrap_err(), ManifestError::Malformed(_)));
}

fn with_version(major: u8, minor: u8, revision: u64) -> Manifest {
    let mut m = current();
    m.version = FormatVersion { major, minor };
    m.revision = revision;
    m
}

#[test]
fn version_negotiation() {
    let (c, hw) = manifest::negotiate(&current(), None).unwrap();
    assert_eq!(c, Compatibility::Full);
    assert_eq!(
        hw,
        HighWater {
            storage_id: storage(),
            version: FormatVersion { major: 1, minor: 0 },
            revision: 1
        }
    );

    let (c, _) = manifest::negotiate(&with_version(1, 3, 1), None).unwrap();
    assert_eq!(c, Compatibility::NewerMinor { minor: 3 });
    assert!(!c.may_rewrite_manifest());
    assert!(c.may_write());

    assert_eq!(
        manifest::negotiate(&with_version(2, 0, 1), None).unwrap_err(),
        ManifestError::NewerMajor { major: 2 }
    );
    assert_eq!(
        manifest::negotiate(&with_version(0, 9, 1), None).unwrap_err(),
        ManifestError::OlderMajor { major: 0 }
    );
}

#[test]
fn rollback_to_an_older_manifest_is_detected() {
    let (_, hw) = manifest::negotiate(&with_version(1, 2, 7), None).unwrap();
    // Older revision of the same version.
    assert_eq!(
        manifest::negotiate(&with_version(1, 2, 6), Some(&hw)).unwrap_err(),
        ManifestError::Rollback { seen: hw }
    );
    // Older version, even with a higher revision.
    assert_eq!(
        manifest::negotiate(&with_version(1, 1, 99), Some(&hw)).unwrap_err(),
        ManifestError::Rollback { seen: hw }
    );
    // Same or newer is fine, and the high-water mark only moves up.
    let (_, same) = manifest::negotiate(&with_version(1, 2, 7), Some(&hw)).unwrap();
    assert_eq!(same, hw);
    let (_, up) = manifest::negotiate(&with_version(1, 2, 8), Some(&hw)).unwrap();
    assert_eq!(up.revision, 8);
}

#[test]
fn a_manifest_of_another_storage_root_is_refused() {
    let (_, hw) = manifest::negotiate(&current(), None).unwrap();
    let mut other = current();
    other.storage_id = StorageId([1; 16]);
    assert_eq!(manifest::negotiate(&other, Some(&hw)).unwrap_err(), ManifestError::StorageMismatch);
}

#[test]
fn a_rewrite_bumps_the_revision() {
    let next = current().next_revision();
    assert_eq!(next.revision, 2);
    assert_eq!(next.storage_id, storage());
}

#[test]
fn high_water_mark_serialises_for_the_local_database() {
    let (_, hw) = manifest::negotiate(&current(), None).unwrap();
    let json = serde_json::to_string(&hw).unwrap();
    assert_eq!(serde_json::from_str::<HighWater>(&json).unwrap(), hw);
}
