//! Folder shares (`shares.md` §6.3.1): one mechanism for photos and files; a `files` share is
//! one file, several files, or a folder tree.

use super::*;
use crate::ShareError;
use crate::manifest::MAX_FOLDER_DEPTH;

fn err(m: &Manifest) -> ShareError {
    m.validate().unwrap_err()
}

#[test]
fn folder_and_single_file_manifests_are_valid() {
    let f = Fixture::new();
    folder_manifest(&f).validate().unwrap();
    single_file_manifest(&f).validate().unwrap();
    let json = folder_manifest(&f).to_json().unwrap();
    assert!(json.contains(r#"{"type":"folder","name":"Docs","parent":null}"#), "{json}");
    assert!(json.contains(r#""type":"file","name":"a.txt","parent":0,"#));
    let back = Manifest::from_json(json.as_bytes(), &f.signing.share_id(), 1).unwrap();
    assert_eq!(back.items, folder_manifest(&f).items);
    // Photos manifests carry no `parent` field.
    assert!(!photos_manifest(&f).to_json().unwrap().contains("parent"));
}

#[test]
fn parents_must_be_earlier_folders() {
    let f = Fixture::new();
    let mut m = folder_manifest(&f);
    m.items[1].parent = Some(1);
    assert_eq!(err(&m), ShareError::Invalid { what: "parent is not an earlier item" });
    let mut m = folder_manifest(&f);
    m.items[0].parent = Some(2); // cycle: Docs in Sub, Sub in Docs
    assert_eq!(err(&m), ShareError::Invalid { what: "parent is not an earlier item" });
    let mut m = folder_manifest(&f);
    m.items[3].parent = Some(99);
    assert_eq!(err(&m), ShareError::Invalid { what: "parent is not an earlier item" });
    let mut m = folder_manifest(&f);
    m.items[3].parent = Some(1); // a.txt is a file
    assert_eq!(err(&m), ShareError::Invalid { what: "parent is not a folder" });
}

#[test]
fn names_are_unique_per_folder() {
    let f = Fixture::new();
    let mut m = folder_manifest(&f);
    m.items[2].name = Some("A.TXT".into()); // folder named like a file in the same folder
    assert_eq!(err(&m), ShareError::Invalid { what: "duplicate name in one folder" });
    let mut m = folder_manifest(&f);
    m.items[3].name = Some("a.txt".into()); // same name, other folder: fine
    m.validate().unwrap();
    let mut m = folder_manifest(&f);
    m.items[5].name = Some("..".into());
    assert_eq!(err(&m), ShareError::Invalid { what: "item name" });
    let mut m = folder_manifest(&f);
    m.items[5].name = None;
    assert_eq!(err(&m), ShareError::Invalid { what: "item fields do not fit its type" });
}

#[test]
fn folders_only_in_files_manifests() {
    let f = Fixture::new();
    let mut m = photos_manifest(&f);
    m.items.insert(0, folder_item("Album", None));
    assert_eq!(err(&m), ShareError::Invalid { what: "item type does not fit the manifest kind" });
    let mut m = photos_manifest(&f);
    m.items[1].parent = Some(0);
    assert_eq!(err(&m), ShareError::Invalid { what: "parent in a photos manifest" });
}

#[test]
fn folder_depth_is_bounded() {
    let f = Fixture::new();
    let (o, e) = fake_entry("deep", Role::Original, 1, "text/plain");
    let build = |depth: usize| {
        let mut items: Vec<Item> = (0..depth)
            .map(|i| folder_item(&format!("d{i}"), i.checked_sub(1).map(|p| p as u32)))
            .collect();
        items.push(file_item("x", Some(depth as u32 - 1), o));
        Manifest {
            share_id: f.signing.share_id(),
            rev: 1,
            kind: Kind::Files,
            title: None,
            created: 0,
            items,
            objects: [(o, e.clone())].into_iter().collect(),
        }
    };
    build(MAX_FOLDER_DEPTH).validate().unwrap();
    assert_eq!(
        err(&build(MAX_FOLDER_DEPTH + 1)),
        ShareError::Invalid { what: "folders nested too deep" }
    );
}

#[test]
fn folder_items_carry_no_media() {
    let f = Fixture::new();
    let mut m = folder_manifest(&f);
    m.items[0].original = m.items[1].original;
    assert!(m.validate().is_err());
    let mut m = folder_manifest(&f);
    m.items[0].w = 1;
    assert!(m.validate().is_err());
    // In JSON: a folder with a media field set is refused, absent fields are fine.
    let json = folder_manifest(&f).to_json().unwrap();
    let bad = json.replacen(
        r#""name":"Docs","parent":null}"#,
        r#""name":"Docs","parent":null,"web":"00"}"#,
        1,
    );
    assert!(Manifest::from_json(bad.as_bytes(), &f.signing.share_id(), 1).is_err());
    // A file item in a files manifest must state its parent.
    let bad = json.replacen(r#""name":"readme.txt","parent":null,"#, r#""name":"readme.txt","#, 1);
    assert_ne!(bad, json);
    assert!(Manifest::from_json(bad.as_bytes(), &f.signing.share_id(), 1).is_err());
}

#[test]
fn unknown_items_in_folders() {
    let f = Fixture::new();
    let mut m = folder_manifest(&f);
    let mut unknown = Item::new(ItemType::Unknown("symlink".into()));
    unknown.parent = Some(0);
    m.items.push(unknown);
    m.validate().unwrap();
    m.items.last_mut().unwrap().parent = Some(1);
    assert!(m.validate().is_err());
}
// SPDX-License-Identifier: Apache-2.0
