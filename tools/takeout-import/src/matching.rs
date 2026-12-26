// SPDX-License-Identifier: Apache-2.0
//! Per-directory matching: pairs sidecars with media, groups edited copies
//! with originals and Live/Motion Photo halves with their stills.
//!
//! Works on names and (for disambiguation only) the `title` inside sidecars.
//! The input is every entry of one *logical* directory, so a sidecar in one
//! archive part and its media in another meet here.

use crate::locale::Locale;
use crate::names::{
    BORROW_EXTS, FileClass, LIVE_STILL_EXTS, LIVE_VIDEO_EXTS, MediaName, SidecarRank, alnum_key,
    nfc_lower, sidecar_file_key, sidecar_stems,
};
use crate::sidecar::JsonKind;
use crate::tree::Entry;
use std::collections::{BTreeMap, HashMap};

/// Outcome of parsing one JSON entry.
#[derive(Debug, Clone)]
pub(crate) enum JsonResult {
    Parsed(JsonKind),
    Failed(String),
}

#[derive(Debug, Clone)]
pub(crate) struct SidecarMatch {
    pub entry: u32,
    pub rank: SidecarRank,
    pub borrowed: bool,
}

/// One item as found in one directory (before cross-directory merging).
#[derive(Debug, Clone)]
pub(crate) struct LocalItem {
    pub dir: u32,
    pub primary: u32,
    pub edited: Vec<u32>,
    pub motion: Option<u32>,
    pub sidecar: Option<SidecarMatch>,
    /// Further sidecars that belong to this item (duplicates / components' own).
    pub redundant: Vec<u32>,
    /// Sidecars that fit this media but also others.
    pub ambiguous: Vec<u32>,
    /// A video/motion half that has no still in this directory.
    pub unpaired_half: bool,
}

#[derive(Debug, Default)]
pub(crate) struct DirOutcome {
    pub items: Vec<LocalItem>,
    pub orphan_json: Vec<u32>,
    pub album_meta: Vec<u32>,
    pub ambiguous: Vec<(u32, Vec<u32>)>,
    pub unsupported: Vec<u32>,
    pub ignored_json: Vec<u32>,
}

struct M {
    idx: u32,
    name: MediaName,
    class: FileClass,
    key: String,
    name_wo: String,
}

struct J {
    idx: u32,
    key: String,
    counter: Option<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Primary,
    Edit(usize),
    Motion(usize),
}

struct Claim {
    j: usize,
    m: usize,
    rank: SidecarRank,
    borrowed: bool,
}

pub(crate) fn match_dir(
    entries: &[Entry],
    ids: &[u32],
    json: &HashMap<u32, JsonResult>,
    locale: &Locale,
) -> DirOutcome {
    let mut out = DirOutcome::default();
    let mut media: Vec<M> = Vec::new();
    let mut jsons: Vec<J> = Vec::new();
    for &i in ids {
        let e = &entries[i as usize];
        let fname = e.file_name();
        match e.class {
            FileClass::Json => {
                let nk = nfc_lower(fname);
                if locale.ignored_json_files.contains(&nk) {
                    out.ignored_json.push(i);
                } else if locale.album_metadata_files.contains(&nk) {
                    out.album_meta.push(i);
                } else if let Some((key, counter)) = sidecar_file_key(fname) {
                    jsons.push(J { idx: i, key, counter });
                }
            }
            FileClass::Image | FileClass::Video | FileClass::Motion => {
                let name = MediaName::parse(fname, locale);
                let key = name.base_key();
                let name_wo = name.name_without_counter();
                media.push(M { idx: i, name, class: e.class, key, name_wo });
            }
            _ => out.unsupported.push(i),
        }
    }
    // `ids` is sorted by entry index, which is sorted by (archive, path):
    // media/jsons are therefore in a deterministic order already.
    let n = media.len();

    // ---- roles: edits and live pairs --------------------------------------
    let mut role = vec![Role::Primary; n];
    let mut originals: HashMap<(&str, Option<u32>), Vec<usize>> = HashMap::new();
    for (p, m) in media.iter().enumerate() {
        if m.name.edit_of.is_none() {
            originals.entry((m.key.as_str(), m.name.counter)).or_default().push(p);
        }
    }
    for p in 0..n {
        if let Some(eo) = &media[p].name.edit_of
            && let Some(c) = originals.get(&(eo.base_key.as_str(), eo.counter))
        {
            let best = c.iter().copied().min_by_key(|&c| {
                (
                    media[c].name.ext_lower != media[p].name.ext_lower,
                    media[c].class != FileClass::Image,
                    c,
                )
            });
            if let Some(b) = best {
                role[p] = Role::Edit(b);
            }
        }
    }
    // Live pairs: exactly one still and one video with the same stem+counter.
    type Group = (Vec<usize>, Vec<usize>); // (stills, videos)
    let mut groups: BTreeMap<(&str, Option<u32>), Group> = BTreeMap::new();
    for (p, m) in media.iter().enumerate() {
        if role[p] != Role::Primary || m.name.edit_of.is_some() {
            continue;
        }
        let g = groups.entry((m.key.as_str(), m.name.counter)).or_default();
        if m.class == FileClass::Image && LIVE_STILL_EXTS.contains(&m.name.ext_lower.as_str()) {
            g.0.push(p);
        } else if m.class == FileClass::Video
            && LIVE_VIDEO_EXTS.contains(&m.name.ext_lower.as_str())
        {
            g.1.push(p);
        }
    }
    for (stills, videos) in groups.values() {
        if stills.len() == 1 && videos.len() == 1 {
            role[videos[0]] = Role::Motion(stills[0]);
        }
    }
    // Pixel: `X.MP` (motion) next to `X.MP.jpg` (still).
    let mut still_by_base: HashMap<(&str, Option<u32>), Vec<usize>> = HashMap::new();
    for (p, m) in media.iter().enumerate() {
        if role[p] == Role::Primary && m.class == FileClass::Image {
            still_by_base.entry((m.key.as_str(), m.name.counter)).or_default().push(p);
        }
    }
    let motion_keys: Vec<(usize, String)> = media
        .iter()
        .enumerate()
        .filter(|(p, m)| role[*p] == Role::Primary && m.class == FileClass::Motion)
        .map(|(p, m)| (p, nfc_lower(&m.name_wo)))
        .collect();
    for (p, k) in motion_keys {
        if let Some(c) = still_by_base.get(&(k.as_str(), media[p].name.counter))
            && c.len() == 1
            && !media.iter().enumerate().any(|(q, _)| role[q] == Role::Motion(c[0]))
        {
            role[p] = Role::Motion(c[0]);
        }
    }

    // ---- sidecar matching ---------------------------------------------------
    let mut index: HashMap<&str, Vec<usize>> = HashMap::new();
    for (j, s) in jsons.iter().enumerate() {
        index.entry(s.key.as_str()).or_default().push(j);
    }
    let mut consumed = vec![false; jsons.len()];
    let mut assigned: Vec<Option<SidecarMatch>> = vec![None; n];
    let mut redundant: Vec<Vec<u32>> = vec![Vec::new(); n];
    let mut ambiguous_for: Vec<Vec<u32>> = vec![Vec::new(); n];

    let own_claims = |m: usize, consumed: &[bool]| -> Vec<Claim> {
        let mm = &media[m];
        let mut v = Vec::new();
        for (key, rank) in sidecar_stems(&mm.name_wo, &mm.name.base, mm.name.counter) {
            if let Some(js) = index.get(key.as_str()) {
                for &j in js {
                    if !consumed[j] {
                        v.push(Claim { j, m, rank, borrowed: false });
                    }
                }
            }
        }
        v
    };

    // Names of the media itself.
    let mut claims: Vec<Claim> = Vec::new();
    for (p, r) in role.iter().enumerate() {
        if *r == Role::Primary {
            claims.extend(own_claims(p, &consumed));
        }
    }
    resolve_claims(
        claims,
        &media,
        &jsons,
        json,
        &mut consumed,
        &mut assigned,
        &mut redundant,
        &mut ambiguous_for,
        &mut out,
    );

    // Title fallback (copes with unknown truncation rules, and with
    // sidecars whose `(n)` counter has no counterpart in the media name).
    for strict in [true, false] {
        let mut by_title: HashMap<(String, Option<u32>), Vec<usize>> = HashMap::new();
        for (j, s) in jsons.iter().enumerate() {
            if consumed[j] {
                continue;
            }
            if let Some(JsonResult::Parsed(JsonKind::Sidecar(d))) = json.get(&s.idx)
                && let Some(t) = &d.title
            {
                by_title
                    .entry((alnum_key(t), if strict { s.counter } else { None }))
                    .or_default()
                    .push(j);
            }
        }
        let mut claims = Vec::new();
        for p in 0..n {
            if role[p] == Role::Primary
                && assigned[p].is_none()
                && let Some(js) = by_title.get(&(
                    alnum_key(&media[p].name_wo),
                    if strict { media[p].name.counter } else { None },
                ))
            {
                for &j in js {
                    claims.push(Claim { j, m: p, rank: SidecarRank::Title, borrowed: false });
                }
            }
        }
        resolve_claims(
            claims,
            &media,
            &jsons,
            json,
            &mut consumed,
            &mut assigned,
            &mut redundant,
            &mut ambiguous_for,
            &mut out,
        );
    }

    // Borrow the sidecar of a missing still / original.
    {
        let mut claims = Vec::new();
        for p in 0..n {
            if role[p] != Role::Primary || assigned[p].is_some() {
                continue;
            }
            let m = &media[p];
            let (base, counter): (String, Option<u32>) = if let Some(eo) = &m.name.edit_of {
                (eo.base_key.clone(), eo.counter)
            } else if m.class == FileClass::Motion {
                (m.name_wo.clone(), m.name.counter)
            } else if m.class == FileClass::Video {
                (m.name.base.clone(), m.name.counter)
            } else {
                continue;
            };
            let mut exts: Vec<&str> = BORROW_EXTS.to_vec();
            if m.name.edit_of.is_some() && !exts.contains(&m.name.ext_lower.as_str()) {
                exts.push(m.name.ext_lower.as_str());
            }
            for ext in exts {
                let wo = format!("{base}.{ext}");
                for (key, rank) in sidecar_stems(&wo, &base, counter) {
                    if rank == SidecarRank::NoExtension {
                        continue;
                    }
                    if let Some(js) = index.get(key.as_str()) {
                        for &j in js {
                            if !consumed[j] {
                                claims.push(Claim { j, m: p, rank, borrowed: true });
                            }
                        }
                    }
                }
            }
        }
        resolve_claims(
            claims,
            &media,
            &jsons,
            json,
            &mut consumed,
            &mut assigned,
            &mut redundant,
            &mut ambiguous_for,
            &mut out,
        );
    }

    // A paired video that has a sidecar of its own. If its time
    // differs from the still's, it is not the still's motion half.
    for v in 0..n {
        let Role::Motion(s) = role[v] else { continue };
        let own = own_claims(v, &consumed);
        let Some(best) = own.iter().min_by_key(|c| (c.rank, c.j)) else { continue };
        let taken = |j: usize| match json.get(&jsons[j].idx) {
            Some(JsonResult::Parsed(JsonKind::Sidecar(d))) => d.taken,
            _ => None,
        };
        let still_taken = assigned[s].as_ref().and_then(|a| match json.get(&a.entry) {
            Some(JsonResult::Parsed(JsonKind::Sidecar(d))) => d.taken,
            _ => None,
        });
        let split = matches!((taken(best.j), still_taken), (Some(a), Some(b)) if (a - b).abs() > 2);
        let (bj, brank) = (best.j, best.rank);
        for c in &own {
            consumed[c.j] = true;
        }
        if split {
            role[v] = Role::Primary;
            assigned[v] = Some(SidecarMatch { entry: jsons[bj].idx, rank: brank, borrowed: false });
            for c in own.iter().filter(|c| c.j != bj) {
                redundant[v].push(jsons[c.j].idx);
            }
        } else {
            // The still has no sidecar of its own: the video's one describes the item.
            let mut rest =
                own.iter().filter(|c| c.j != bj).map(|c| jsons[c.j].idx).collect::<Vec<_>>();
            if assigned[s].is_none() {
                assigned[s] =
                    Some(SidecarMatch { entry: jsons[bj].idx, rank: brank, borrowed: false });
            } else {
                rest.push(jsons[bj].idx);
            }
            redundant[s].extend(rest);
        }
    }

    // Edits and motion halves may have sidecars of their own. They are
    // spare copies of the item's metadata, or its only metadata.
    for (p, r) in role.iter().enumerate() {
        let owner = match *r {
            Role::Edit(o) | Role::Motion(o) => o,
            Role::Primary => continue,
        };
        let mut own = own_claims(p, &consumed);
        own.sort_by_key(|c| (c.rank, c.j));
        for c in own {
            if consumed[c.j] {
                continue;
            }
            consumed[c.j] = true;
            if assigned[owner].is_none() {
                assigned[owner] =
                    Some(SidecarMatch { entry: jsons[c.j].idx, rank: c.rank, borrowed: false });
            } else {
                redundant[owner].push(jsons[c.j].idx);
            }
        }
    }

    for (j, s) in jsons.iter().enumerate() {
        if !consumed[j] {
            out.orphan_json.push(s.idx);
        }
    }

    // ---- local items ------------------------------------------------------------
    let dir = entries[ids.first().copied().unwrap_or(0) as usize].dir;
    for p in 0..n {
        if role[p] != Role::Primary {
            continue;
        }
        let edited: Vec<u32> =
            (0..n).filter(|&q| role[q] == Role::Edit(p)).map(|q| media[q].idx).collect();
        let motion = (0..n).find(|&q| role[q] == Role::Motion(p)).map(|q| media[q].idx);
        let mut red = std::mem::take(&mut redundant[p]);
        red.sort_unstable();
        red.dedup();
        let unpaired = matches!(media[p].class, FileClass::Motion);
        out.items.push(LocalItem {
            dir,
            primary: media[p].idx,
            edited,
            motion,
            sidecar: assigned[p].take(),
            redundant: red,
            ambiguous: std::mem::take(&mut ambiguous_for[p]),
            unpaired_half: unpaired,
        });
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn resolve_claims(
    claims: Vec<Claim>,
    media: &[M],
    jsons: &[J],
    json: &HashMap<u32, JsonResult>,
    consumed: &mut [bool],
    assigned: &mut [Option<SidecarMatch>],
    redundant: &mut [Vec<u32>],
    ambiguous_for: &mut [Vec<u32>],
    out: &mut DirOutcome,
) {
    let mut by_json: BTreeMap<usize, Vec<Claim>> = BTreeMap::new();
    for c in claims {
        by_json.entry(c.j).or_default().push(c);
    }
    let mut survivors: BTreeMap<usize, Vec<Claim>> = BTreeMap::new(); // by media
    for (j, mut cl) in by_json {
        let mut medias: Vec<usize> = cl.iter().map(|c| c.m).collect();
        medias.sort_unstable();
        medias.dedup();
        if medias.len() > 1 {
            let title = match json.get(&jsons[j].idx) {
                Some(JsonResult::Parsed(JsonKind::Sidecar(d))) => d.title.as_deref().map(alnum_key),
                _ => None,
            };
            let winners: Vec<usize> = match &title {
                Some(t) => {
                    medias.iter().copied().filter(|&m| alnum_key(&media[m].name_wo) == *t).collect()
                }
                None => Vec::new(),
            };
            if winners.len() == 1 {
                cl.retain(|c| c.m == winners[0]);
            } else {
                consumed[j] = true;
                let ids: Vec<u32> = medias.iter().map(|&m| media[m].idx).collect();
                for &m in &medias {
                    ambiguous_for[m].push(jsons[j].idx);
                }
                out.ambiguous.push((jsons[j].idx, ids));
                continue;
            }
        }
        for c in cl {
            survivors.entry(c.m).or_default().push(c);
        }
    }
    for (m, mut cl) in survivors {
        cl.sort_by_key(|c| (c.rank, c.j));
        let best = &cl[0];
        assigned[m] = Some(SidecarMatch {
            entry: jsons[best.j].idx,
            rank: best.rank,
            borrowed: best.borrowed,
        });
        for c in &cl {
            consumed[c.j] = true;
            if c.j != best.j {
                redundant[m].push(jsons[c.j].idx);
            }
        }
    }
}
