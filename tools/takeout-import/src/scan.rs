// SPDX-License-Identifier: Apache-2.0
//! The scan pipeline: list, sweep (hash + parse), match, resolve, diff.

use crate::error::{Error, Result};
use crate::hooks::{EmbeddedReader, Fingerprinter, MediaContext, NoHooks, Progress, ScanHooks};
use crate::locale::Locale;
use crate::matching::JsonResult;
use crate::names::{FileClass, MediaName, nfc_lower};
use crate::plan::*;
use crate::resolve::{Facts, resolve};
use crate::sidecar::{MAX_JSON_BYTES, parse_json};
use crate::source::{Archive, analyse_parts};
use crate::state::{Extras, HashIndex, HashRecord, STATE_FORMAT_VERSION, State, hex, known_item};
use crate::tree::Tree;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;

/// Options of a scan.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Name tables.
    pub locale: Locale,
    /// Accept a cached hash from another archive when path, size and CRC-32
    /// match (a newer export of the same library). Off by default because
    /// CRC-32 is not collision resistant.
    pub reuse_hashes_across_archives: bool,
    /// Hand new hashes to [`ScanHooks::checkpoint`] every this many files.
    pub checkpoint_every: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            locale: Locale::default(),
            reuse_hashes_across_archives: false,
            checkpoint_every: 1000,
        }
    }
}

/// Result of a scan: the plan and the state to keep for the next run.
#[derive(Debug, Clone)]
pub struct ScanOutput {
    /// What to import.
    pub plan: Plan,
    /// Store this and pass it to the next scan.
    pub state: State,
}

/// Scans Takeout exports.
#[derive(Default)]
pub struct Scanner<'a> {
    /// Options.
    pub options: ScanOptions,
    /// Optional embedded-metadata reader (not implemented in this crate).
    pub embedded: Option<&'a dyn EmbeddedReader>,
    /// Optional fingerprinter (not implemented in this crate).
    pub fingerprinter: Option<&'a dyn Fingerprinter>,
}

const BUF: usize = 128 * 1024;

impl Scanner<'_> {
    /// Scan with default hooks.
    pub fn scan_simple(
        &self,
        archives: Vec<Box<dyn Archive>>,
        previous: Option<&State>,
    ) -> Result<ScanOutput> {
        self.scan(archives, previous, &mut NoHooks)
    }

    /// Scan `archives` (any order) and produce a plan. With `previous`, only
    /// items not in the state appear in `plan.items`.
    pub fn scan(
        &self,
        mut archives: Vec<Box<dyn Archive>>,
        previous: Option<&State>,
        hooks: &mut dyn ScanHooks,
    ) -> Result<ScanOutput> {
        let locale = &self.options.locale;
        archives.sort_by(|a, b| a.id().cmp(b.id()));
        for w in archives.windows(2) {
            if w[0].id() == w[1].id() {
                return Err(Error::InvalidInput(format!("duplicate source id '{}'", w[0].id())));
            }
        }
        if archives.len() > u16::MAX as usize {
            return Err(Error::InvalidInput("too many sources".into()));
        }
        let ids: Vec<std::sync::Arc<str>> =
            archives.iter().map(|a| std::sync::Arc::from(a.id())).collect();

        // ---- 1. list -------------------------------------------------------------------------
        let mut tree = Tree::new();
        let mut sources: Vec<SourceReport> = Vec::new();
        let mut attention: Vec<Attention> = Vec::new();
        let total = archives.len();
        for (n, a) in archives.iter_mut().enumerate() {
            hooks.progress(Progress::Listing { n: n + 1, total });
            let mut count = 0u64;
            let res = a.list(&mut |raw| {
                count += 1;
                tree.add(n as u16, &raw, locale);
            });
            a.release();
            let (complete, error) = match res {
                Ok(()) => (true, None),
                Err(e) => (false, Some(e.to_string())),
            };
            if let Some(e) = &error {
                attention.push(Attention {
                    category: AttentionCategory::MissingArchivePart,
                    files: vec![FileRef { archive: ids[n].clone(), path: String::new() }],
                    item: None,
                    detail: format!("archive is unreadable or incomplete: {e}"),
                });
            }
            sources.push(SourceReport { id: ids[n].to_string(), entries: count, complete, error });
        }
        let part_groups = analyse_parts(&ids.iter().map(|s| &**s).collect::<Vec<_>>());
        for g in part_groups.iter().filter(|g| !g.missing.is_empty()) {
            attention.push(Attention {
                category: AttentionCategory::MissingArchivePart,
                files: Vec::new(),
                item: None,
                detail: format!(
                    "export '{}' is missing part(s) {}; present: {}. Media and sidecars that were in those parts will show up as orphans or as media without metadata",
                    g.prefix,
                    g.missing.iter().map(|n| format!("{n:03}")).collect::<Vec<_>>().join(", "),
                    g.present.iter().map(|n| format!("{n:03}")).collect::<Vec<_>>().join(", ")
                ),
            });
        }
        let mut warnings: Vec<Warning> = tree
            .select_photos_products(locale)
            .into_iter()
            .map(|(code, detail)| Warning { code, detail })
            .collect();
        for s in &tree.skipped {
            attention.push(Attention {
                category: AttentionCategory::UnreadableEntry,
                files: vec![FileRef {
                    archive: ids[s.archive as usize].clone(),
                    path: s.path.clone(),
                }],
                item: None,
                detail: s.reason.clone(),
            });
        }
        // Deterministic entry numbering: independent of listing order and of how
        // the export was cut into archives (path first, archive only breaks ties).
        tree.entries
            .sort_by(|a, b| (&a.path, a.archive, a.handle).cmp(&(&b.path, b.archive, b.handle)));

        // ---- 2. sweep: hash media, parse JSON -------------------------------------------------
        hooks.progress(Progress::Reading { done: 0, total: 0 });
        let n_entries = tree.entries.len();
        let mut facts = Facts {
            json: HashMap::new(),
            hash: vec![None; n_entries],
            errors: HashMap::new(),
            embedded: HashMap::new(),
            fingerprints: HashMap::new(),
        };
        let mut per_archive: Vec<Vec<u32>> = vec![Vec::new(); archives.len()];
        let mut ignored: BTreeMap<String, u64> = tree.ignored.clone();
        let mut media_files = 0u64;
        for (i, e) in tree.entries.iter().enumerate() {
            match e.class {
                FileClass::Json => {
                    if locale.ignored_json_files.contains(&nfc_lower(e.file_name())) {
                        *ignored.entry("known-non-photo-json".into()).or_default() += 1;
                        continue;
                    }
                    per_archive[e.archive as usize].push(i as u32);
                }
                FileClass::Image | FileClass::Video | FileClass::Motion => {
                    media_files += 1;
                    per_archive[e.archive as usize].push(i as u32);
                }
                _ => {}
            }
        }
        for v in &mut per_archive {
            v.sort_by_key(|&i| tree.entries[i as usize].handle);
        }
        let total_files: u64 = per_archive.iter().map(|v| v.len() as u64).sum();
        let index = previous.map(|p| HashIndex::new(&p.hashes)).unwrap_or_default();
        let hooks_active = self.embedded.is_some() || self.fingerprinter.is_some();
        let head_n = self.embedded.map(|e| e.head_bytes()).unwrap_or(0);
        let mut records: Vec<HashRecord> = Vec::new();
        let mut pending: Vec<HashRecord> = Vec::new();
        let (mut done, mut reused, mut computed) = (0u64, 0u64, 0u64);
        let mut buf = vec![0u8; BUF];
        let mut head = Vec::new();
        for (ai, list) in per_archive.iter().enumerate() {
            if list.is_empty() {
                continue;
            }
            for &idx in list {
                if hooks.should_stop() {
                    hooks.checkpoint(&pending);
                    archives[ai].release();
                    return Err(Error::Interrupted);
                }
                let e = &tree.entries[idx as usize];
                done += 1;
                if done % 2000 == 0 {
                    hooks.progress(Progress::Reading { done, total: total_files });
                }
                if e.class == FileClass::Json {
                    let r = read_json(
                        archives[ai].as_mut(),
                        &e.path,
                        e.handle,
                        e.size,
                        &nfc_lower(e.file_name()),
                        locale,
                    );
                    facts.json.insert(idx, r);
                    continue;
                }
                // Media.
                if e.size == 0 {
                    facts.errors.insert(idx, "zero-length file".into());
                    continue;
                }
                if e.encrypted {
                    facts.errors.insert(idx, "entry is encrypted".into());
                    continue;
                }
                let aid = &ids[ai];
                if let Some(rec) = index.get(
                    aid,
                    &e.path,
                    e.size,
                    e.crc32,
                    e.mtime,
                    self.options.reuse_hashes_across_archives,
                ) && (!hooks_active || rec.extras.is_some())
                    && let Some(h) = unhex(&rec.sha256)
                {
                    reused += 1;
                    facts.hash[idx as usize] = Some(h);
                    if let Some(x) = &rec.extras {
                        if let Some(em) = &x.embedded {
                            facts.embedded.insert(idx, em.clone());
                        }
                        if let Some(fp) = &x.fingerprint {
                            facts.fingerprints.insert(idx, fp.clone());
                        }
                    }
                    records.push(HashRecord {
                        archive: aid.to_string(),
                        path: e.path.to_string(),
                        ..rec.clone()
                    });
                    continue;
                }
                let name = MediaName::parse(e.file_name(), locale);
                let ctx = MediaContext {
                    name: e.file_name(),
                    ext_lower: &name.ext_lower,
                    class: e.class,
                    size: e.size,
                };
                let kind =
                    if e.class == FileClass::Image { MediaKind::Photo } else { MediaKind::Video };
                let sink = self.fingerprinter.and_then(|f| f.start(kind, &ctx));
                head.clear();
                match hash_entry(
                    archives[ai].as_mut(),
                    &HashJob { path: &e.path, handle: e.handle, expected: e.size, head_n },
                    &mut head,
                    sink,
                    &mut buf,
                ) {
                    Ok((h, fp)) => {
                        computed += 1;
                        facts.hash[idx as usize] = Some(h);
                        let emb = self.embedded.and_then(|r| r.read(&ctx, &head));
                        if let Some(em) = &emb {
                            facts.embedded.insert(idx, em.clone());
                        }
                        if let Some(fp) = &fp {
                            facts.fingerprints.insert(idx, fp.clone());
                        }
                        let rec = HashRecord {
                            archive: aid.to_string(),
                            path: e.path.to_string(),
                            size: e.size,
                            crc32: e.crc32,
                            mtime: if e.crc32.is_none() { e.mtime } else { None },
                            sha256: hex(&h),
                            extras: hooks_active
                                .then_some(Extras { embedded: emb, fingerprint: fp }),
                        };
                        pending.push(rec.clone());
                        records.push(rec);
                        if pending.len() >= self.options.checkpoint_every {
                            hooks.checkpoint(&pending);
                            pending.clear();
                        }
                    }
                    Err(msg) => {
                        facts.errors.insert(idx, msg);
                    }
                }
            }
            archives[ai].release();
        }
        if !pending.is_empty() {
            hooks.checkpoint(&pending);
        }
        let mut unreadable: Vec<(&u32, &String)> = facts.errors.iter().collect();
        unreadable.sort();
        for (idx, msg) in unreadable {
            let e = &tree.entries[*idx as usize];
            attention.push(Attention {
                category: AttentionCategory::UnreadableEntry,
                files: vec![FileRef {
                    archive: ids[e.archive as usize].clone(),
                    path: e.path.to_string(),
                }],
                item: None,
                detail: msg.clone(),
            });
        }

        // ---- 3. match + resolve ---------------------------------------------------------------------------------
        hooks.progress(Progress::Resolving);
        let r = resolve(&tree, &ids, &facts, locale);
        attention.extend(r.attention);
        warnings.extend(r.warnings);
        warnings.sort();
        attention.sort();

        // ---- 4. statistics -------------------------------------------------------------------------------------------
        let mut stats = Stats {
            sources: total as u64,
            files_seen: tree.files_seen,
            media_files,
            sidecars_matched: r.sidecars_matched,
            ignored_files: ignored.values().sum(),
            items_found: r.items.len() as u64,
            albums: r.albums.len() as u64,
            hashes_reused: reused,
            hashes_computed: computed,
            ..Default::default()
        };
        for it in &r.items {
            if it.components.iter().any(|c| c.role == Role::MotionVideo) {
                stats.live_photo_pairs_merged += 1;
            }
            stats.edited_copies_merged +=
                it.components.iter().filter(|c| c.role == Role::Edited).count() as u64;
            for c in &it.components {
                stats.bytes += c.size;
                for cp in &c.copies {
                    match cp.disposition {
                        CopyDisposition::Duplicate => stats.duplicates_skipped += 1,
                        CopyDisposition::AlbumCopy => stats.album_copies_merged += 1,
                    }
                }
            }
            if !it.attention.is_empty() {
                stats.items_needing_attention += 1;
            }
        }

        // ---- 5. incremental diff -----------------------------------------------------------------------------------------
        let known = previous.map(|p| &p.items);
        let mut state = State {
            format_version: STATE_FORMAT_VERSION,
            hashes: Vec::new(),
            items: known.cloned().unwrap_or_default(),
        };
        let mut new_items = Vec::new();
        let mut updates = Vec::new();
        for it in r.items {
            let k = known_item(&it);
            match known.and_then(|m| m.get(&it.id)) {
                None => new_items.push(it.clone()),
                Some(old) => {
                    let metadata_changed = old.digest != k.digest;
                    let old_albums: HashSet<&str> = old.albums.iter().map(String::as_str).collect();
                    let albums_added: Vec<String> = k
                        .albums
                        .iter()
                        .filter(|a| !old_albums.contains(a.as_str()))
                        .cloned()
                        .collect();
                    if metadata_changed || !albums_added.is_empty() {
                        stats.items_updated += 1;
                        updates.push(ItemUpdate {
                            id: it.id.clone(),
                            albums_added,
                            metadata_changed,
                            item: it.clone(),
                        });
                    } else {
                        stats.items_unchanged += 1;
                    }
                }
            }
            state.items.insert(it.id, k);
        }
        stats.items_new = new_items.len() as u64;
        // Item ids in attention entries of already-known items stay: the app
        // decides; but loose-file attention is always reported.
        stats.attention_entries = attention.len() as u64;

        let mut seen = HashSet::new();
        records.retain(|r| seen.insert((r.archive.clone(), r.path.clone())));
        records.sort_by(|a, b| (&a.archive, &a.path).cmp(&(&b.archive, &b.path)));
        state.hashes = records;

        let plan = Plan {
            format_version: PLAN_FORMAT_VERSION,
            generator: format!("takeout-import {}", env!("CARGO_PKG_VERSION")),
            sources,
            part_groups,
            stats,
            albums: r.albums,
            items: new_items,
            updates,
            attention,
            warnings,
            ignored,
        };
        Ok(ScanOutput { plan, state })
    }
}

/// Add attention entries for inputs that were skipped before scanning
/// (for example `.tgz` archives) and refresh the counter.
pub fn add_unsupported_inputs(plan: &mut Plan, skipped: &[(String, String)]) {
    for (path, why) in skipped {
        plan.attention.push(Attention {
            category: AttentionCategory::UnsupportedFileType,
            files: vec![FileRef {
                archive: std::sync::Arc::from(path.as_str()),
                path: String::new(),
            }],
            item: None,
            detail: format!("input skipped: {why}"),
        });
    }
    plan.attention.sort();
    plan.stats.attention_entries = plan.attention.len() as u64;
}

fn read_json(
    a: &mut dyn Archive,
    path: &str,
    handle: u64,
    size: u64,
    name_key: &str,
    locale: &Locale,
) -> JsonResult {
    if size == 0 {
        return JsonResult::Failed("empty file".into());
    }
    if size > MAX_JSON_BYTES {
        return JsonResult::Failed(format!(
            "JSON file of {size} bytes is larger than the {MAX_JSON_BYTES} byte limit"
        ));
    }
    let mut buf = Vec::with_capacity(size.min(1 << 20) as usize);
    let res = a
        .open(path, handle)
        .map_err(|e| e.to_string())
        .and_then(|r| r.take(MAX_JSON_BYTES + 1).read_to_end(&mut buf).map_err(|e| e.to_string()));
    if let Err(e) = res {
        return JsonResult::Failed(e);
    }
    if buf.len() as u64 > MAX_JSON_BYTES {
        return JsonResult::Failed("JSON file larger than limit".into());
    }
    match parse_json(&buf, locale.album_metadata_files.iter().any(|n| n == name_key)) {
        Ok(k) => JsonResult::Parsed(k),
        Err(e) => JsonResult::Failed(e),
    }
}

type HashOut = ([u8; 32], Option<Fingerprint>);

struct HashJob<'a> {
    path: &'a str,
    handle: u64,
    expected: u64,
    head_n: usize,
}

fn hash_entry(
    a: &mut dyn Archive,
    job: &HashJob<'_>,
    head: &mut Vec<u8>,
    mut sink: Option<Box<dyn crate::hooks::FingerprintSink>>,
    buf: &mut [u8],
) -> std::result::Result<HashOut, String> {
    let HashJob { path, handle, expected, head_n } = *job;
    let mut r = a.open(path, handle).map_err(|e| e.to_string())?;
    let mut h = Sha256::new();
    let mut total = 0u64;
    loop {
        let n = r.read(buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        if let Some(s) = sink.as_mut() {
            s.update(&buf[..n]);
        }
        if head.len() < head_n {
            let take = (head_n - head.len()).min(n);
            head.extend_from_slice(&buf[..take]);
        }
        total += n as u64;
        // Any archive, also one that is not a ZIP: no more than it declared.
        if total > expected {
            break;
        }
    }
    if total != expected {
        return Err(format!(
            "read {total} bytes but the archive declares {expected} (truncated or modified while scanning)"
        ));
    }
    let fp = sink
        .and_then(|s| s.finish())
        .map(|(algorithm, bytes)| Fingerprint { algorithm, hex: hex(&bytes) });
    Ok((h.finalize().into(), fp))
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}
