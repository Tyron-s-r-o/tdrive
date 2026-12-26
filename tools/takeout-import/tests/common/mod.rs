// SPDX-License-Identifier: Apache-2.0
#![allow(dead_code)]

use serde_json::Value;
use std::collections::BTreeSet;
use takeout_import::fixture::{Fixture, Parts};
use takeout_import::plan::{Attention, Item, Plan};
use takeout_import::source::Archive;
use takeout_import::{ScanOutput, Scanner, State};

pub fn scan_sources(sources: Vec<Box<dyn Archive>>, prev: Option<&State>) -> ScanOutput {
    Scanner::default().scan_simple(sources, prev).expect("scan")
}

pub fn scan(f: &Fixture, parts: &Parts) -> ScanOutput {
    scan_sources(f.zip_sources(parts, "20240101T000000Z"), None)
}

pub fn plan(f: &Fixture, parts: &Parts) -> Plan {
    scan(f, parts).plan
}

pub fn find<'a>(p: &'a Plan, name: &str) -> Vec<&'a Item> {
    p.items.iter().filter(|i| i.original_name == name).collect()
}

pub fn one<'a>(p: &'a Plan, name: &str) -> &'a Item {
    let v = find(p, name);
    assert_eq!(v.len(), 1, "expected exactly one item named {name}, got {}", v.len());
    v[0]
}

pub fn by_file<'a>(p: &'a Plan, path_suffix: &str) -> &'a Item {
    let v: Vec<_> = p
        .items
        .iter()
        .filter(|i| i.components.iter().any(|c| c.file.path.ends_with(path_suffix)))
        .collect();
    assert_eq!(v.len(), 1, "expected one item with file {path_suffix}, got {}", v.len());
    v[0]
}

pub fn attention_for<'a>(p: &'a Plan, path_suffix: &str) -> Vec<&'a Attention> {
    p.attention.iter().filter(|a| a.files.iter().any(|f| f.path.ends_with(path_suffix))).collect()
}

/// The plan with everything that depends on how the export was cut into
/// archives removed, and lists put in a canonical order.
pub fn normalised(p: &Plan) -> Value {
    let mut v = serde_json::to_value(p).unwrap();
    let o = v.as_object_mut().unwrap();
    for k in ["sources", "part_groups", "generator"] {
        o.remove(k);
    }
    o["stats"].as_object_mut().unwrap().remove("sources");
    fn strip(v: &mut Value) {
        match v {
            Value::Object(m) => {
                if m.contains_key("archive") && m.contains_key("path") {
                    m.remove("archive");
                }
                m.values_mut().for_each(strip);
            }
            Value::Array(a) => a.iter_mut().for_each(strip),
            _ => {}
        }
    }
    strip(&mut v);
    if let Some(a) = v["attention"].as_array_mut() {
        a.sort_by_key(|x| x.to_string());
    }
    // Copies and sidecar references are ordered by (path, archive); equal paths
    // in different archives never occur in generated fixtures.
    v
}

/// All media paths of a fixture that live in the Photos folder.
pub fn media_paths(f: &Fixture) -> BTreeSet<String> {
    use takeout_import::names::{FileClass, classify_ext, split_ext};
    let prefix = format!("Takeout/{}/", f.root);
    f.files
        .iter()
        .filter(|x| x.path.starts_with(&prefix))
        .filter(|x| {
            let name = x.path.rsplit('/').next().unwrap();
            matches!(
                classify_ext(&split_ext(name).1.to_lowercase()),
                FileClass::Image | FileClass::Video | FileClass::Motion
            )
        })
        .map(|x| x.path.clone())
        .collect()
}

/// Paths the plan accounts for: components, their copies, and attention files.
pub fn accounted_paths(p: &Plan) -> BTreeSet<String> {
    let mut s = BTreeSet::new();
    for it in p.items.iter().chain(p.updates.iter().map(|u| &u.item)) {
        for c in &it.components {
            s.insert(c.file.path.clone());
            for cp in &c.copies {
                s.insert(cp.file.path.clone());
            }
        }
    }
    for a in &p.attention {
        for f in &a.files {
            s.insert(f.path.clone());
        }
    }
    s
}

pub fn assert_nothing_dropped(f: &Fixture, p: &Plan) {
    let want = media_paths(f);
    let have = accounted_paths(p);
    let missing: Vec<_> = want.difference(&have).collect();
    assert!(missing.is_empty(), "media files silently dropped: {missing:?}");
}
