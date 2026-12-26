// SPDX-License-Identifier: Apache-2.0
//! Merging local items into library items, metadata resolution and the
//! attention list.

use crate::datetime::{NameDate, date_from_file_name, epoch_secs, format_rfc3339};
use crate::hooks::EmbeddedMetadata;
use crate::locale::Locale;
use crate::matching::{DirOutcome, JsonResult, LocalItem, match_dir};
use crate::names::{FileClass, alnum_key, nfc_lower, split_ext};
use crate::plan::*;
use crate::sidecar::{JsonKind, SidecarData};
use crate::state::hex;
use crate::tree::Tree;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Everything the sweep learned about the entries.
pub(crate) struct Facts {
    pub json: HashMap<u32, JsonResult>,
    pub hash: Vec<Option<[u8; 32]>>,
    pub errors: HashMap<u32, String>,
    pub embedded: HashMap<u32, EmbeddedMetadata>,
    pub fingerprints: HashMap<u32, Fingerprint>,
}

pub(crate) struct Resolved {
    pub items: Vec<Item>,
    pub albums: Vec<Album>,
    pub attention: Vec<Attention>,
    pub warnings: Vec<Warning>,
    pub sidecars_matched: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DirKind {
    Root,
    Year(i32),
    Album,
    Trash,
    Archive,
    Locked,
}

struct DirInfo {
    name: String,
    kind: DirKind,
    album_meta: Option<crate::sidecar::AlbumMeta>,
}

impl DirInfo {
    fn priority(&self) -> u8 {
        match self.kind {
            DirKind::Year(_) => 0,
            DirKind::Root => 1,
            DirKind::Album => 2,
            DirKind::Archive => 3,
            DirKind::Trash => 4,
            DirKind::Locked => 5,
        }
    }
    fn folder_kind(&self) -> FolderKind {
        match self.kind {
            DirKind::Year(y) => FolderKind::Year { year: y },
            DirKind::Root => FolderKind::Root,
            DirKind::Album => FolderKind::Album { album: self.name.clone() },
            DirKind::Trash => FolderKind::Trash,
            DirKind::Archive => FolderKind::Archive,
            DirKind::Locked => FolderKind::Locked,
        }
    }
}

fn classify_dir(name: &str, has_meta: bool, locale: &Locale) -> DirKind {
    if name.is_empty() {
        return DirKind::Root;
    }
    let first = nfc_lower(name.split('/').next().unwrap_or(name));
    let single = !name.contains('/');
    if has_meta {
        return DirKind::Album;
    }
    if single && let Some(y) = locale.year_folder(&first) {
        return DirKind::Year(y);
    }
    if locale.trash_folders.contains(&first) {
        DirKind::Trash
    } else if locale.archive_folders.contains(&first) {
        DirKind::Archive
    } else if locale.locked_folders.contains(&first) {
        DirKind::Locked
    } else {
        DirKind::Album
    }
}

struct Comp {
    role: Role,
    idx: u32,
    hash: [u8; 32],
}

struct Prepared {
    local: LocalItem,
    comps: Vec<Comp>,
    unreadable_primary: bool,
}

pub(crate) fn resolve(
    tree: &Tree,
    archive_ids: &[std::sync::Arc<str>],
    facts: &Facts,
    locale: &Locale,
) -> Resolved {
    let entries = &tree.entries;
    let fref = |idx: u32| -> FileRef {
        let e = &entries[idx as usize];
        FileRef { archive: archive_ids[e.archive as usize].clone(), path: e.path.to_string() }
    };
    let mut attention: Vec<Attention> = Vec::new();
    let mut warnings: Vec<Warning> = Vec::new();

    // ---- group entries by directory (sorted by name for determinism) ------
    let mut by_dir: HashMap<u32, Vec<u32>> = HashMap::new();
    for (i, e) in entries.iter().enumerate() {
        by_dir.entry(e.dir).or_default().push(i as u32);
    }
    let mut dir_order: Vec<u32> = by_dir.keys().copied().collect();
    dir_order.sort_by(|a, b| tree.dir_names[*a as usize].cmp(&tree.dir_names[*b as usize]));

    let mut dirs: HashMap<u32, DirInfo> = HashMap::new();
    let mut outcomes: Vec<(u32, DirOutcome)> = Vec::new();
    for &d in &dir_order {
        let ids = &by_dir[&d];
        let mut out = match_dir(entries, ids, &facts.json, locale);
        // Album metadata: named files first, then JSON of album shape.
        let mut meta = None;
        let mut leftover = Vec::new();
        for &j in out.album_meta.iter().chain(out.orphan_json.iter()) {
            if let Some(JsonResult::Parsed(JsonKind::Album(a))) = facts.json.get(&j) {
                if meta.is_none() {
                    meta = Some(a.clone());
                } else {
                    leftover.push(j);
                }
            }
        }
        // Named album files that failed to parse are unreadable entries.
        for &j in &out.album_meta {
            if let Some(JsonResult::Failed(e)) = facts.json.get(&j) {
                attention.push(Attention {
                    category: AttentionCategory::UnreadableEntry,
                    files: vec![fref(j)],
                    item: None,
                    detail: format!("album metadata file is not valid JSON: {e}"),
                });
            }
        }
        for j in leftover {
            out.orphan_json.retain(|x| *x != j);
        }
        let name = tree.dir_names[d as usize].clone();
        let kind = classify_dir(&name, meta.is_some(), locale);
        if kind == DirKind::Album
            && meta.is_none()
            && let Some(last) = name.split('/').next_back()
            && locale.looks_like_year_folder(&nfc_lower(last))
        {
            warnings.push(Warning {
                code: "unrecognised_year_folder".into(),
                detail: format!("folder '{name}' looks like a localised year folder but is not in the template table; treated as an album"),
            });
        }
        dirs.insert(d, DirInfo { name, kind, album_meta: meta });
        outcomes.push((d, out));
    }

    // ---- loose files ------------------------------------------------------------------
    let mut sidecars_matched = 0u64;
    let mut prepared: Vec<Prepared> = Vec::new();
    let mut orphan_sidecars: Vec<(u32, u32)> = Vec::new(); // (dir, json entry)
    for (d, out) in outcomes {
        for &u in &out.unsupported {
            attention.push(Attention {
                category: AttentionCategory::UnsupportedFileType,
                files: vec![fref(u)],
                item: None,
                detail: format!(
                    "file type '{}' is not a supported media type",
                    split_ext(entries[u as usize].file_name()).1
                ),
            });
        }
        for (j, medias) in &out.ambiguous {
            let mut files = vec![fref(*j)];
            files.extend(medias.iter().map(|m| fref(*m)));
            attention.push(Attention {
                category: AttentionCategory::AmbiguousSidecar,
                files,
                item: None,
                detail: "sidecar fits several media files and could not be assigned by title"
                    .into(),
            });
        }
        for &j in &out.orphan_json {
            match facts.json.get(&j) {
                Some(JsonResult::Parsed(JsonKind::Sidecar(_))) => orphan_sidecars.push((d, j)),
                Some(JsonResult::Parsed(JsonKind::Unknown)) => attention.push(Attention {
                    category: AttentionCategory::UnsupportedFileType,
                    files: vec![fref(j)],
                    item: None,
                    detail: "JSON file of unknown shape (neither sidecar nor album metadata)"
                        .into(),
                }),
                Some(JsonResult::Failed(e)) => attention.push(Attention {
                    category: AttentionCategory::UnreadableEntry,
                    files: vec![fref(j)],
                    item: None,
                    detail: format!("JSON is not valid: {e}"),
                }),
                _ => {}
            }
        }
        for li in out.items {
            // Which components are readable?
            let hash_of = |idx: u32| facts.hash[idx as usize];
            let mut comps = Vec::new();
            let mut unreadable_primary = false;
            match hash_of(li.primary) {
                Some(h) => comps.push(Comp { role: Role::Original, idx: li.primary, hash: h }),
                None => unreadable_primary = true,
            }
            for &e in &li.edited {
                if let Some(h) = hash_of(e) {
                    comps.push(Comp { role: Role::Edited, idx: e, hash: h });
                }
            }
            if let Some(m) = li.motion
                && let Some(h) = hash_of(m)
            {
                comps.push(Comp { role: Role::MotionVideo, idx: m, hash: h });
            }
            if comps.is_empty() {
                continue;
            }
            prepared.push(Prepared { local: li, comps, unreadable_primary });
        }
    }

    // ---- group by content of the leading component ----------------------------------------------
    let mut groups: BTreeMap<[u8; 32], Vec<usize>> = BTreeMap::new();
    for (i, p) in prepared.iter().enumerate() {
        groups.entry(p.comps[0].hash).or_default().push(i);
    }
    let mut items: Vec<Item> = Vec::new();
    // For album-by-sidecar lookup: (title key, taken) -> item positions.
    let mut title_index: HashMap<(String, i64), Vec<usize>> = HashMap::new();
    let mut memberships_extra: Vec<(usize, Membership)> = Vec::new();
    let mut item_attention: Vec<Attention> = Vec::new();

    for (lead_hash, mut members) in groups {
        members.sort_by_key(|&i| {
            let l = &prepared[i].local;
            let di = &dirs[&l.dir];
            (di.priority(), di.name.clone(), l.primary)
        });
        let canon = &prepared[members[0]];
        let id = {
            let mut h = Sha256::new();
            h.update(b"tphotos.takeout.item.v1\0");
            h.update(lead_hash);
            hex(&h.finalize())
        };

        // Components, copies, memberships.
        let mut components: Vec<Component> = Vec::new();
        let mut seen: HashMap<[u8; 32], usize> = HashMap::new();
        let mut slots: Vec<HashSet<String>> = Vec::new();
        let mut memberships: BTreeMap<String, MembershipVia> = BTreeMap::new();
        let (mut trashed_dir, mut archived_dir, mut locked_dir) = (false, false, false);
        let mut dup_member: HashSet<usize> = HashSet::new();
        for &m in &members {
            let p = &prepared[m];
            let di = &dirs[&p.local.dir];
            match di.kind {
                DirKind::Trash => trashed_dir = true,
                DirKind::Archive => archived_dir = true,
                DirKind::Locked => locked_dir = true,
                DirKind::Album => {
                    memberships.entry(di.name.clone()).or_insert(MembershipVia::Copy);
                }
                _ => {}
            }
            let slot = match di.kind {
                DirKind::Album => format!("album:{}", di.name),
                _ => "base".to_string(),
            };
            for c in &p.comps {
                let e = &entries[c.idx as usize];
                if let Some(&ci) = seen.get(&c.hash) {
                    let disposition = if slots[ci].insert(slot.clone()) {
                        CopyDisposition::AlbumCopy
                    } else {
                        CopyDisposition::Duplicate
                    };
                    if disposition == CopyDisposition::Duplicate && c.idx == p.comps[0].idx {
                        dup_member.insert(m);
                    }
                    components[ci].copies.push(CopyRef {
                        file: fref(c.idx),
                        folder: di.folder_kind(),
                        disposition,
                    });
                } else {
                    seen.insert(c.hash, components.len());
                    let mut s = HashSet::new();
                    s.insert(slot.clone());
                    slots.push(s);
                    let sidecar = if p.comps[0].idx == c.idx {
                        p.local.sidecar.as_ref().map(|sm| SidecarRef {
                            file: fref(sm.entry),
                            rank: sm.rank,
                            borrowed: sm.borrowed,
                        })
                    } else {
                        None
                    };
                    components.push(Component {
                        role: c.role,
                        file: fref(c.idx),
                        name: e.file_name().to_string(),
                        size: e.size,
                        sha256: hex(&c.hash),
                        copies: Vec::new(),
                        fingerprint: facts.fingerprints.get(&c.idx).cloned(),
                        sidecar,
                    });
                }
            }
        }
        for c in &mut components {
            c.copies.sort_by(|a, b| {
                (&a.file.path, &a.file.archive).cmp(&(&b.file.path, &b.file.archive))
            });
        }
        // Order: original, edits (by name), motion.
        components.sort_by(|a, b| {
            (a.role, &a.file.path, &a.file.archive).cmp(&(b.role, &b.file.path, &b.file.archive))
        });

        // Sidecar data of all copies, canonical first. Copies that are separate
        // uploads of identical bytes (duplicates) only fill gaps; they are not
        // compared with the canonical copy, because they are different items.
        let mut datas: Vec<(&SidecarData, u32)> = Vec::new();
        let mut dup_datas: Vec<(&SidecarData, u32)> = Vec::new();
        let mut any_sidecar = false;
        let mut codes: Vec<AttentionCode> = Vec::new();
        let mut local_att: Vec<(AttentionCategory, Vec<FileRef>, String)> = Vec::new();
        for &m in &members {
            let l = &prepared[m].local;
            if let Some(sm) = &l.sidecar {
                any_sidecar = true;
                match facts.json.get(&sm.entry) {
                    Some(JsonResult::Parsed(JsonKind::Sidecar(d))) => {
                        if dup_member.contains(&m) {
                            dup_datas.push((d, sm.entry))
                        } else {
                            datas.push((d, sm.entry))
                        }
                    }
                    Some(JsonResult::Failed(e)) => {
                        codes.push(AttentionCode::SidecarUnreadable);
                        local_att.push((
                            AttentionCategory::UnreadableEntry,
                            vec![fref(sm.entry)],
                            format!("sidecar is not valid JSON: {e}"),
                        ));
                    }
                    _ => {}
                }
            }
        }
        let fallback: Vec<(&SidecarData, u32)> =
            datas.iter().chain(dup_datas.iter()).copied().collect();
        let primary = fallback.first().map(|d| d.0);

        // Dates.
        let canon_entry = &entries[canon.comps[0].idx as usize];
        let embedded = members
            .iter()
            .flat_map(|&m| prepared[m].comps.iter())
            .find_map(|c| facts.embedded.get(&c.idx));
        let name_date: Option<NameDate> = members
            .iter()
            .flat_map(|&m| prepared[m].comps.iter().take(1))
            .find_map(|c| date_from_file_name(split_ext(entries[c.idx as usize].file_name()).0))
            .or_else(|| {
                primary
                    .and_then(|d| d.title.as_deref())
                    .and_then(|t| date_from_file_name(split_ext(t).0))
            });
        let year = members.iter().find_map(|&m| match dirs[&prepared[m].local.dir].kind {
            DirKind::Year(y) => Some(y),
            _ => None,
        });
        let sidecar_taken = fallback.iter().find_map(|d| d.0.taken);
        let (capture, date_conflicts) = resolve_capture(&TimeInputs {
            sidecar_taken,
            embedded,
            filename: name_date,
            sidecar_created: fallback.iter().find_map(|d| d.0.created),
            folder_year: year,
            mtime: canon_entry.mtime.map(|t| (t, canon_entry.mtime_instant)),
        });
        // Sidecar/sidecar disagreement between copies.
        let mut conflicts = date_conflicts;
        let takens: Vec<i64> = datas.iter().filter_map(|d| d.0.taken).collect();
        if let (Some(first), true) =
            (takens.first(), takens.iter().any(|t| (t - takens[0]).abs() > 1))
        {
            conflicts.push(format!("copies carry different photoTakenTime values (first {first})"));
        }
        let mut meta_conflicts = Vec::new();
        let descs: Vec<&str> = datas.iter().filter_map(|d| d.0.description.as_deref()).collect();
        if descs.iter().any(|d| *d != descs[0]) {
            meta_conflicts.push("description differs between copies".to_string());
        }

        let location = primary
            .and_then(|d| d.geo.as_ref())
            .or_else(|| fallback.iter().find_map(|d| d.0.geo.as_ref()))
            .map(|(g, s)| Location { geo: g.clone(), source: (*s).into() })
            .or_else(|| {
                embedded
                    .and_then(|e| e.geo.clone())
                    .map(|g| Location { geo: g, source: LocationSource::Embedded })
            });

        let canon_name = entries[canon.comps[0].idx as usize].file_name().to_string();
        let kind = match entries[canon.comps[0].idx as usize].class {
            FileClass::Image => MediaKind::Photo,
            _ => MediaKind::Video,
        };
        let lower = canon_name.to_lowercase();
        let likely_motion = kind == MediaKind::Photo
            && (lower.starts_with("mvimg_")
                || lower.contains(".mp.")
                || embedded.and_then(|e| e.has_embedded_motion) == Some(true));

        // Attention.
        if !any_sidecar {
            codes.push(AttentionCode::NoMetadata);
            local_att.push((
                AttentionCategory::MediaWithoutMetadata,
                vec![fref(canon.comps[0].idx)],
                "no sidecar found; date and flags come from fallbacks".into(),
            ));
        }
        if members.iter().any(|&m| !prepared[m].local.ambiguous.is_empty()) && !any_sidecar {
            codes.push(AttentionCode::AmbiguousSidecar);
        }
        if members.iter().any(|&m| prepared[m].local.unpaired_half) {
            codes.push(AttentionCode::UnmatchedLivePhotoHalf);
            local_att.push((
                AttentionCategory::UnmatchedLivePhotoHalf,
                vec![fref(canon.comps[0].idx)],
                "motion video without its still image".into(),
            ));
        } else if kind == MediaKind::Video
            && canon.local.sidecar.as_ref().is_some_and(|s| s.borrowed)
        {
            codes.push(AttentionCode::UnmatchedLivePhotoHalf);
            local_att.push((
                AttentionCategory::UnmatchedLivePhotoHalf,
                vec![fref(canon.comps[0].idx)],
                "video uses the sidecar of a still image that is not in the export".into(),
            ));
        }
        if members.iter().any(|&m| prepared[m].unreadable_primary) {
            codes.push(AttentionCode::UnreadableComponent);
        }
        if !conflicts.is_empty() {
            codes.push(AttentionCode::ConflictingDates);
            local_att.push((
                AttentionCategory::ConflictingDates,
                vec![fref(canon.comps[0].idx)],
                conflicts.join("; "),
            ));
        }
        if !meta_conflicts.is_empty() {
            codes.push(AttentionCode::ConflictingMetadata);
            local_att.push((
                AttentionCategory::ConflictingMetadata,
                vec![fref(canon.comps[0].idx)],
                meta_conflicts.join("; "),
            ));
        }
        codes.sort();
        codes.dedup();
        for (category, files, detail) in local_att {
            item_attention.push(Attention { category, files, item: Some(id.clone()), detail });
        }

        let pos = items.len();
        if let Some(d) = primary
            && let (Some(t), Some(tk)) = (&d.title, d.taken)
        {
            title_index.entry((alnum_key(t), tk)).or_default().push(pos);
        }

        items.push(Item {
            id,
            kind,
            original_name: primary.and_then(|d| d.title.clone()).unwrap_or(canon_name),
            capture,
            location,
            description: primary
                .and_then(|d| d.description.clone())
                .or_else(|| fallback.iter().find_map(|d| d.0.description.clone())),
            favorite: primary.is_some_and(|d| d.favorited),
            archived: primary.is_some_and(|d| d.archived) || archived_dir,
            trashed: primary.is_some_and(|d| d.trashed) || trashed_dir,
            locked: locked_dir,
            people: primary.map(|d| d.people.clone()).unwrap_or_default(),
            origin: primary.map(|d| d.origin.clone()).unwrap_or_default(),
            likely_motion_photo: likely_motion,
            albums: memberships.into_iter().map(|(album, via)| Membership { album, via }).collect(),
            components,
            attention: codes,
        });
        sidecars_matched += members.iter().filter(|&&m| prepared[m].local.sidecar.is_some()).count()
            as u64
            + members.iter().map(|&m| prepared[m].local.redundant.len() as u64).sum::<u64>();
    }

    // ---- orphan sidecars: album references or true orphans ------------------------
    for (d, j) in orphan_sidecars {
        let di = &dirs[&d];
        let data = match facts.json.get(&j) {
            Some(JsonResult::Parsed(JsonKind::Sidecar(s))) => s,
            _ => continue,
        };
        let mut referenced = false;
        if di.kind == DirKind::Album
            && let (Some(t), Some(tk)) = (&data.title, data.taken)
            && let Some(c) = title_index.get(&(alnum_key(t), tk))
            && c.len() == 1
        {
            memberships_extra.push((
                c[0],
                Membership { album: di.name.clone(), via: MembershipVia::SidecarReference },
            ));
            referenced = true;
        }
        if !referenced {
            attention.push(Attention {
                category: AttentionCategory::OrphanSidecar,
                files: vec![fref(j)],
                item: None,
                detail: format!(
                    "sidecar{} has no media file{}",
                    data.title.as_deref().map(|t| format!(" for '{t}'")).unwrap_or_default(),
                    if di.kind == DirKind::Album {
                        " (album folder: no matching item in the export)"
                    } else {
                        ""
                    }
                ),
            });
        }
    }
    for (pos, m) in memberships_extra {
        if !items[pos].albums.iter().any(|x| x.album == m.album) {
            items[pos].albums.push(m);
            items[pos].albums.sort_by(|a, b| a.album.cmp(&b.album));
        }
    }

    // ---- albums -----------------------------------------------------------------------------------------
    let mut counts: HashMap<&str, u64> = HashMap::new();
    for it in &items {
        for m in &it.albums {
            *counts.entry(m.album.as_str()).or_default() += 1;
        }
    }
    let mut albums: Vec<Album> = Vec::new();
    for di in dirs.values().filter(|d| d.kind == DirKind::Album) {
        let n = counts.get(di.name.as_str()).copied().unwrap_or(0);
        if n == 0 && di.album_meta.is_none() {
            continue;
        }
        let folder = di.name.rsplit('/').next().unwrap_or(&di.name).to_string();
        let m = di.album_meta.as_ref();
        albums.push(Album {
            id: di.name.clone(),
            title: m.and_then(|m| m.title.clone()).unwrap_or(folder),
            description: m.and_then(|m| m.description.clone()),
            date: m.and_then(|m| m.date),
            access: m.and_then(|m| m.access.clone()),
            has_metadata: m.is_some_and(|m| m.title.is_some()),
            item_count: n,
        });
    }
    albums.sort_by(|a, b| a.id.cmp(&b.id));

    items.sort_by(|a, b| {
        let ka = a.capture.as_ref().map(|c| c.utc);
        let kb = b.capture.as_ref().map(|c| c.utc);
        // None sorts last.
        match (ka, kb) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        }
        .then_with(|| a.original_name.cmp(&b.original_name))
        .then_with(|| a.id.cmp(&b.id))
    });
    attention.extend(item_attention);
    attention.sort();
    warnings.sort();
    Resolved { items, albums, attention, warnings, sidecars_matched }
}

struct TimeInputs<'a> {
    sidecar_taken: Option<i64>,
    embedded: Option<&'a EmbeddedMetadata>,
    filename: Option<NameDate>,
    sidecar_created: Option<i64>,
    folder_year: Option<i32>,
    mtime: Option<(i64, bool)>,
}

/// Seconds a sidecar time and an embedded time may differ before it is a conflict.
pub const DATE_CONFLICT_THRESHOLD_SECS: i64 = 24 * 3600;
const YEAR_FOLDER_SLACK_SECS: i64 = 26 * 3600;

struct Cand {
    source: TimeSource,
    utc: i64,
    offset: Option<i32>,
    floating: bool,
    confidence: Confidence,
}

fn resolve_capture(i: &TimeInputs<'_>) -> (Option<Capture>, Vec<String>) {
    let mut cands: Vec<Cand> = Vec::new();
    if let Some(t) = i.sidecar_taken {
        cands.push(Cand {
            source: TimeSource::SidecarTaken,
            utc: t,
            offset: None,
            floating: false,
            confidence: Confidence::High,
        });
    }
    let mut embedded_utc = None;
    if let Some(w) = i.embedded.and_then(|e| e.wall_secs.map(|w| (w, e.utc_offset_secs))) {
        let c = match w.1 {
            Some(o) => Cand {
                source: TimeSource::Embedded,
                utc: w.0 - i64::from(o),
                offset: Some(o),
                floating: false,
                confidence: Confidence::High,
            },
            None => Cand {
                source: TimeSource::Embedded,
                utc: w.0,
                offset: None,
                floating: true,
                confidence: Confidence::Medium,
            },
        };
        embedded_utc = Some((c.utc, c.offset));
        cands.push(c);
    }
    if let Some(n) = i.filename {
        cands.push(Cand {
            source: TimeSource::FilenamePattern,
            utc: n.wall_secs,
            offset: None,
            floating: true,
            confidence: if n.has_time { Confidence::Medium } else { Confidence::Low },
        });
    }
    if let Some(t) = i.sidecar_created {
        cands.push(Cand {
            source: TimeSource::SidecarCreation,
            utc: t,
            offset: None,
            floating: false,
            confidence: Confidence::Low,
        });
    }
    if let Some(y) = i.folder_year {
        cands.push(Cand {
            source: TimeSource::FolderYear,
            utc: epoch_secs(i64::from(y), 1, 1, 0, 0, 0),
            offset: None,
            floating: true,
            confidence: Confidence::Low,
        });
    }
    if let Some((t, instant)) = i.mtime
        && (631_152_000..4_102_444_800).contains(&t)
    {
        cands.push(Cand {
            source: TimeSource::ArchiveTimestamp,
            utc: t,
            offset: None,
            floating: !instant,
            confidence: Confidence::Low,
        });
    }
    if cands.is_empty() {
        return (None, Vec::new());
    }
    let mut conflicts = Vec::new();
    let mut win = cands.remove(0);
    if win.source == TimeSource::SidecarTaken
        && let Some((eu, eo)) = embedded_utc
    {
        let d = (win.utc - eu).abs();
        if let Some(o) = eo
            && d <= 2
        {
            win.offset = Some(o); // zone adopted from embedded metadata
        }
        if d > DATE_CONFLICT_THRESHOLD_SECS {
            conflicts.push(format!(
                "photoTakenTime and embedded capture time differ by {} hours",
                d / 3600
            ));
        }
    }
    if matches!(win.source, TimeSource::SidecarTaken | TimeSource::Embedded)
        && let Some(y) = i.folder_year
    {
        let lo = epoch_secs(i64::from(y), 1, 1, 0, 0, 0) - YEAR_FOLDER_SLACK_SECS;
        let hi = epoch_secs(i64::from(y) + 1, 1, 1, 0, 0, 0) + YEAR_FOLDER_SLACK_SECS;
        if win.utc < lo || win.utc >= hi {
            conflicts.push(format!(
                "capture time is outside the 'Photos from {y}' folder it was found in"
            ));
        }
    }
    let mut confidence = win.confidence;
    if !conflicts.is_empty() && confidence == Confidence::High {
        confidence = Confidence::Medium;
    }
    let alternatives: Vec<AlternativeTime> = cands
        .iter()
        .filter(|c| c.utc != win.utc)
        .map(|c| AlternativeTime { source: c.source, utc: c.utc })
        .collect();
    (
        Some(Capture {
            utc: win.utc,
            utc_offset_secs: win.offset,
            floating: win.floating,
            rfc3339: format_rfc3339(win.utc, win.offset, win.floating),
            source: win.source,
            confidence,
            alternatives,
        }),
        conflicts,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inp() -> TimeInputs<'static> {
        TimeInputs {
            sidecar_taken: None,
            embedded: None,
            filename: None,
            sidecar_created: None,
            folder_year: None,
            mtime: None,
        }
    }

    #[test]
    fn precedence_order() {
        let mut i = inp();
        i.mtime = Some((1_600_000_000, true));
        assert_eq!(resolve_capture(&i).0.unwrap().source, TimeSource::ArchiveTimestamp);
        i.folder_year = Some(2020);
        assert_eq!(resolve_capture(&i).0.unwrap().source, TimeSource::FolderYear);
        i.sidecar_created = Some(1_500_000_000);
        assert_eq!(resolve_capture(&i).0.unwrap().source, TimeSource::SidecarCreation);
        i.filename = Some(NameDate { wall_secs: 1_400_000_000, has_time: true });
        let c = resolve_capture(&i).0.unwrap();
        assert_eq!(
            (c.source, c.floating, c.confidence),
            (TimeSource::FilenamePattern, true, Confidence::Medium)
        );
        let e = EmbeddedMetadata {
            wall_secs: Some(1_300_000_000),
            utc_offset_secs: Some(3600),
            ..Default::default()
        };
        i.embedded = Some(&e);
        let c = resolve_capture(&i).0.unwrap();
        assert_eq!(
            (c.source, c.utc, c.utc_offset_secs),
            (TimeSource::Embedded, 1_300_000_000 - 3600, Some(3600))
        );
        i.sidecar_taken = Some(1_200_000_000);
        let c = resolve_capture(&i).0.unwrap();
        assert_eq!(c.source, TimeSource::SidecarTaken);
        assert_eq!(c.alternatives.len(), 5);
    }

    #[test]
    fn embedded_offset_adopted_and_conflict() {
        let e = EmbeddedMetadata {
            wall_secs: Some(1_300_003_600),
            utc_offset_secs: Some(3600),
            ..Default::default()
        };
        let mut i = inp();
        i.embedded = Some(&e);
        i.sidecar_taken = Some(1_300_000_000);
        let (c, conf) = resolve_capture(&i);
        let c = c.unwrap();
        assert_eq!((c.utc_offset_secs, c.floating, conf.len()), (Some(3600), false, 0));
        assert_eq!(c.rfc3339, "2011-03-13T08:06:40+01:00");
        i.sidecar_taken = Some(1_300_000_000 + 3 * 86_400);
        let (c, conf) = resolve_capture(&i);
        assert_eq!(conf.len(), 1);
        assert_eq!(c.unwrap().confidence, Confidence::Medium);
    }

    #[test]
    fn zero_dos_time_rejected() {
        let mut i = inp();
        i.mtime = Some((315_532_800, false)); // 1980-01-01
        assert!(resolve_capture(&i).0.is_none());
    }

    #[test]
    fn year_folder_mismatch() {
        let mut i = inp();
        i.sidecar_taken = Some(epoch_secs(2019, 6, 1, 0, 0, 0));
        i.folder_year = Some(2020);
        assert_eq!(resolve_capture(&i).1.len(), 1);
        i.sidecar_taken = Some(epoch_secs(2019, 12, 31, 23, 0, 0));
        assert_eq!(resolve_capture(&i).1.len(), 0, "within slack");
    }
}
