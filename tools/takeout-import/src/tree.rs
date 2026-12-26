// SPDX-License-Identifier: Apache-2.0
//! The logical tree: all entries of all archives, with the `Takeout/<product>/`
//! prefix removed, grouped by logical directory.

use crate::locale::Locale;
use crate::names::{FileClass, classify_ext, junk_reason, nfc_lower, split_ext};
use crate::source::normalize_path;
use std::collections::HashMap;
use unicode_normalization::UnicodeNormalization;

/// One file of one archive. Directories are never stored.
#[derive(Debug)]
pub(crate) struct Entry {
    pub archive: u16,
    pub handle: u64,
    /// Path as stored in the archive.
    pub path: Box<str>,
    /// Logical directory id.
    pub dir: u32,
    pub size: u64,
    pub mtime: Option<i64>,
    pub mtime_instant: bool,
    pub crc32: Option<u32>,
    pub encrypted: bool,
    pub class: FileClass,
    /// Product key (lower-case) below `Takeout/`, empty if there is none.
    pub product: u32,
}

impl Entry {
    pub fn file_name(&self) -> &str {
        let p: &str = &self.path;
        p.rsplit('/').next().unwrap_or(p)
    }
}

/// Why a file was set aside before matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Skipped {
    pub archive: u16,
    pub path: String,
    pub reason: String,
}

#[derive(Default)]
pub(crate) struct Tree {
    pub entries: Vec<Entry>,
    pub dir_names: Vec<String>,
    dir_ids: HashMap<String, u32>,
    pub products: Vec<String>,
    product_ids: HashMap<String, u32>,
    /// Files outside any photos folder, junk, unsafe paths, symlinks.
    pub skipped: Vec<Skipped>,
    /// Counters for "ignored" reasons (deterministic order).
    pub ignored: std::collections::BTreeMap<String, u64>,
    pub files_seen: u64,
}

impl Tree {
    pub fn new() -> Tree {
        let mut t = Tree::default();
        t.intern_product(""); // id 0 = no product
        t
    }

    fn intern_dir(&mut self, name: String) -> u32 {
        if let Some(i) = self.dir_ids.get(&name) {
            return *i;
        }
        let i = self.dir_names.len() as u32;
        self.dir_names.push(name.clone());
        self.dir_ids.insert(name, i);
        i
    }

    fn intern_product(&mut self, name: &str) -> u32 {
        if let Some(i) = self.product_ids.get(name) {
            return *i;
        }
        let i = self.products.len() as u32;
        self.products.push(name.to_string());
        self.product_ids.insert(name.to_string(), i);
        i
    }

    pub fn ignore(&mut self, reason: &str) {
        *self.ignored.entry(reason.to_string()).or_default() += 1;
    }

    /// Add a raw entry of archive `archive` (index into the sorted archive list).
    pub fn add(&mut self, archive: u16, raw: &crate::source::RawEntry, locale: &Locale) {
        if raw.is_dir {
            return;
        }
        self.files_seen += 1;
        if raw.is_symlink {
            self.ignore("symlink");
            return;
        }
        let norm = match normalize_path(&raw.path) {
            Ok(n) => n,
            Err(why) => {
                self.skipped.push(Skipped {
                    archive,
                    path: raw.path.clone(),
                    reason: format!("unsafe path: {why}"),
                });
                return;
            }
        };
        // Split the product prefix.
        let comps: Vec<&str> = norm.split('/').collect();
        let c0 = nfc_lower(comps[0]);
        let (product, skip_comps): (String, usize) = if c0 == "takeout" {
            if comps.len() < 3 {
                self.ignore("takeout-root-file");
                return;
            }
            (nfc_lower(comps[1]), 2)
        } else if locale.photos_roots.contains(&c0) && comps.len() >= 2 {
            (c0, 1)
        } else {
            (String::new(), 0)
        };
        let rest_off: usize = comps[..skip_comps].iter().map(|c| c.len() + 1).sum();
        let rest = &norm[rest_off..];
        let (dir_part, name) = match rest.rsplit_once('/') {
            Some((d, n)) => (d, n),
            None => ("", rest),
        };
        let dir_components: Vec<&str> = dir_part.split('/').filter(|c| !c.is_empty()).collect();
        if let Some(reason) = junk_reason(name, &dir_components) {
            self.ignore(reason);
            return;
        }
        let (_, ext) = split_ext(name);
        let class = classify_ext(&ext.to_lowercase());
        let dir_nfc: String = dir_part.nfc().collect();
        let dir = self.intern_dir(dir_nfc);
        let product = self.intern_product(&product);
        self.entries.push(Entry {
            archive,
            handle: raw.handle,
            path: raw.path.clone().into_boxed_str(),
            dir,
            size: raw.size,
            mtime: raw.mtime,
            mtime_instant: raw.mtime_is_instant,
            crc32: raw.crc32,
            encrypted: raw.encrypted,
            class,
            product,
        });
    }

    /// Decide which products are Photos and drop the rest (counting them).
    /// Returns warnings.
    pub fn select_photos_products(&mut self, locale: &Locale) -> Vec<(String, String)> {
        let mut warnings = Vec::new();
        let mut used = vec![false; self.products.len()];
        for e in &self.entries {
            used[e.product as usize] = true;
        }
        let named: Vec<u32> =
            (1..self.products.len() as u32).filter(|i| used[*i as usize]).collect();
        let known: Vec<u32> = named
            .iter()
            .copied()
            .filter(|i| locale.photos_roots.contains(&self.products[*i as usize]))
            .collect();
        let mut keep: Vec<bool> = vec![false; self.products.len()];
        keep[0] = true;
        if !known.is_empty() {
            for k in &known {
                keep[*k as usize] = true;
            }
        } else if named.len() == 1 {
            keep[named[0] as usize] = true;
            warnings.push((
                "assumed_photos_folder".into(),
                format!("folder '{}' is not a known Google Photos folder name; assumed to hold the photos (it is the only product folder)", self.products[named[0] as usize]),
            ));
        } else if named.len() > 1 {
            for n in &named {
                keep[*n as usize] = true;
            }
            warnings.push((
                "no_photos_folder_recognised".into(),
                format!("none of {} product folders is a known Google Photos folder; all were treated as photo folders", named.len()),
            ));
        }
        let before = self.entries.len();
        let mut dropped = 0u64;
        self.entries.retain(|e| {
            let k = keep[e.product as usize];
            if !k {
                dropped += 1;
            }
            k
        });
        debug_assert!(self.entries.len() + dropped as usize == before);
        if dropped > 0 {
            *self.ignored.entry("other-takeout-product".into()).or_default() += dropped;
        }
        warnings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::RawEntry;

    fn raw(path: &str) -> RawEntry {
        RawEntry {
            path: path.into(),
            size: 1,
            mtime: None,
            mtime_is_instant: false,
            crc32: None,
            handle: 0,
            is_dir: false,
            is_symlink: false,
            encrypted: false,
        }
    }

    #[test]
    fn strips_prefix() {
        let loc = Locale::default();
        let mut t = Tree::new();
        t.add(0, &raw("Takeout/Google Photos/Photos from 2020/a.jpg"), &loc);
        t.add(0, &raw("Takeout/Google Fotos/Photos from 2020/b.jpg"), &loc);
        t.add(0, &raw("Google Photos/Album/c.jpg"), &loc);
        t.add(0, &raw("Takeout/archive_browser.html"), &loc);
        t.add(0, &raw("Takeout/YouTube/x.mp4"), &loc);
        t.add(0, &raw("Takeout/Google Photos/.DS_Store"), &loc);
        t.add(0, &raw("Takeout/Google Photos/../evil.jpg"), &loc);
        let w = t.select_photos_products(&loc);
        assert!(w.is_empty());
        let names: Vec<_> =
            t.entries.iter().map(|e| (&t.dir_names[e.dir as usize], e.file_name())).collect();
        assert_eq!(names.len(), 3);
        assert_eq!(names[0], (&"Photos from 2020".to_string(), "a.jpg"));
        assert_eq!(t.ignored["other-takeout-product"], 1);
        assert_eq!(t.ignored["takeout-root-file"], 1);
        assert_eq!(t.skipped.len(), 1);
    }

    #[test]
    fn single_unknown_product_is_assumed() {
        let loc = Locale::default();
        let mut t = Tree::new();
        t.add(0, &raw("Takeout/Fotografie/a.jpg"), &loc);
        let w = t.select_photos_products(&loc);
        assert_eq!(w[0].0, "assumed_photos_folder");
        assert_eq!(t.entries.len(), 1);
    }
}
