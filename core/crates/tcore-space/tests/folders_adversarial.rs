// SPDX-License-Identifier: Apache-2.0
//! Shared folders: adversarial tests written independently of the code, on the
//! verifier alone — what a malicious member, a member with its own client, or a server that
//! accepts anything can put into a folder's log, and what every device makes of it.
#![allow(
    clippy::many_single_char_names,
    clippy::too_many_lines,
    clippy::format_collect,
    clippy::format_push_string,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::missing_panics_doc
)]

use std::collections::BTreeSet;
use std::time::Instant;

use tcore_crypto::rng::SecureRandom;
use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_crypto::{FileKey, IdentityKeyPair, MasterKey};
use tcore_space::body::{
    EditBody, FileEntry, FileRole, InfoBody, ItemManifest, ItemRefBody, Perm, SegmentEntry,
    SpaceKind,
};
use tcore_space::entry::{Entry, Kind};
use tcore_space::identity::AccountSigningKey;
use tcore_space::state::tree::{MAX_DEPTH, valid_name};
use tcore_space::state::{Applied, Pins, SpaceState};
use tcore_space::{ItemId, SpaceError, SpaceId, names};

const SPACE: SpaceId = [0x40; 16];

struct Who {
    sk: AccountSigningKey,
    id: IdentityKeyPair,
    pins: Pins,
    dev: [u8; 16],
}

fn who(seed: u8) -> Who {
    let mk = MasterKey::from_bytes([seed; 32]);
    let sk = AccountSigningKey::derive(&mk, [seed; 16]);
    Who { sk, id: mk.identity(), pins: Pins::new(), dev: [seed ^ 0xff; 16] }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn id_of(n: u32) -> ItemId {
    let mut id = [0u8; 16];
    id[..4].copy_from_slice(&n.to_be_bytes());
    id[15] = 1;
    id
}

/// One folder seen by the owner and by every member; entries reach all of them, as the server
/// distributes them.
struct World {
    owner: Who,
    o: SpaceState,
    members: Vec<(Who, SpaceState)>,
    log: Vec<Entry>,
    r: DeterministicRandom,
}

impl World {
    fn new(seed: &[u8], perms: &[Option<Perm>], limit: u64) -> Self {
        let mut r = DeterministicRandom::new(seed);
        let mut owner = who(1);
        let (mut o, genesis) =
            SpaceState::genesis_of(SPACE, SpaceKind::Folder, &owner.sk, owner.dev, &mut r).unwrap();
        o.apply(&genesis, &owner.id, &mut owner.pins).unwrap();
        let mut w = Self { owner, o, members: vec![], log: vec![genesis], r };
        let info = InfoBody { title: "F".into(), contribution_limit: limit, owner_ref: None };
        let e = w.o.encrypted(Kind::SetInfo, &w.owner.sk, w.owner.dev, &info, &mut w.r).unwrap();
        w.put(e).unwrap();
        for (i, p) in perms.iter().enumerate() {
            w.join(u8::try_from(i).unwrap() + 2, *p);
        }
        w
    }

    /// A new member (seed) joins now: its device replays the whole log.
    fn join(&mut self, seed: u8, perm: Option<Perm>) -> usize {
        let mut m = who(seed);
        let add = self
            .o
            .add_member_with(&self.owner.sk, self.owner.dev, &m.sk.card(), None, perm, &mut self.r)
            .unwrap();
        let mut s = SpaceState::new(
            SPACE,
            self.owner.sk.account(),
            self.owner.sk.public_key(),
            m.sk.account(),
        );
        s.expect_kind(Some(SpaceKind::Folder));
        s.apply_all(&self.log, &m.id, &mut m.pins).unwrap();
        self.members.push((m, s));
        self.put(add).unwrap();
        self.members.len()
    }

    /// Applies `e` on every device; all must decide the same.
    fn put(&mut self, e: Entry) -> Result<Applied, SpaceError> {
        let got = self.o.apply(&e, &self.owner.id, &mut self.owner.pins);
        for (m, s) in &mut self.members {
            if s.removed() {
                continue;
            }
            let mine = s.apply(&e, &m.id, &mut m.pins);
            assert_eq!(
                mine.as_ref().map(|a| matches!(a, Applied::Done)).ok(),
                got.as_ref().map(|a| matches!(a, Applied::Done)).ok(),
                "every device decides the same about {:?} at {}",
                e.header.kind,
                e.header.seq
            );
        }
        if got.is_ok() {
            self.log.push(e);
        }
        got
    }

    fn key(&self, who: usize) -> (&AccountSigningKey, [u8; 16], &SpaceState) {
        if who == 0 {
            (&self.owner.sk, self.owner.dev, &self.o)
        } else {
            let (m, s) = &self.members[who - 1];
            (&m.sk, m.dev, s)
        }
    }

    fn by(&mut self, who: usize, kind: Kind, value: &impl serde::Serialize) -> Entry {
        self.try_by(who, kind, value).unwrap()
    }

    /// `None` from a member that was removed: its device has no current key to write with.
    fn try_by(&mut self, who: usize, kind: Kind, value: &impl serde::Serialize) -> Option<Entry> {
        let mut r = self.r.clone();
        let mut skip = [0u8; 8];
        self.r.fill(&mut skip).unwrap();
        let (sk, dev, s) = self.key(who);
        match s.encrypted(kind, sk, dev, value, &mut r) {
            Ok(e) => Some(e),
            Err(e) => {
                assert!(who > 0 && s.removed(), "{e:?}");
                None
            }
        }
    }

    fn file(&mut self, who: usize, item: ItemId, fid: [u8; 16], size: u64) -> FileEntry {
        let key = FileKey::from_bytes([fid[0]; 32]);
        let (kv, wrapped) = self.o.wrap_file_key(&item, &fid, &key, &mut self.r).unwrap();
        let name = if who == 0 { names::segment(&fid, 0) } else { names::inbox_segment(&fid, 0) };
        FileEntry {
            role: FileRole::Original,
            file_id: fid,
            size,
            mime: None,
            block_size: 1 << 20,
            segment_blocks: 8,
            segments: vec![SegmentEntry { name, sha256: [7; 32], size }],
            kv,
            key: wrapped,
        }
    }

    fn dir(&mut self, who: usize, item: ItemId, parent: Option<ItemId>, name: &str) -> Applied {
        let m = ItemManifest {
            item,
            kind: "dir".into(),
            name: Some(name.into()),
            parent: parent.map(|p| hex(&p)),
            ..ItemManifest::default()
        };
        let e = self.by(who, Kind::AddItem, &m);
        self.put(e).unwrap()
    }

    fn add(
        &mut self,
        who: usize,
        item: ItemId,
        fid: [u8; 16],
        parent: Option<ItemId>,
        name: &str,
        size: u64,
    ) -> Applied {
        let f = self.file(who, item, fid, size);
        let m = ItemManifest {
            item,
            kind: "file".into(),
            name: Some(name.into()),
            parent: parent.map(|p| hex(&p)),
            files: vec![f],
            modified_ms: Some(1),
            ..ItemManifest::default()
        };
        let e = self.by(who, Kind::AddItem, &m);
        self.put(e).unwrap()
    }

    fn edit(&mut self, who: usize, body: &EditBody) -> Applied {
        let e = self.by(who, Kind::EditItem, body);
        self.put(e).unwrap()
    }

    fn op(&mut self, who: usize, kind: Kind, item: ItemId) -> Result<Applied, SpaceError> {
        let e = self.by(who, kind, &ItemRefBody { item });
        self.put(e)
    }

    fn names(&self, parent: Option<ItemId>) -> Vec<String> {
        let mut v: Vec<String> =
            self.o.children(parent.as_ref()).into_iter().map(|(_, n)| n).collect();
        v.sort();
        v
    }
}

fn done(a: &Applied) -> bool {
    matches!(a, Applied::Done)
}

fn ignored(a: &Applied) -> bool {
    matches!(a, Applied::Ignored(_))
}

/// What a device shows: every folder's listing with display names, the trash, every item's
/// versions and feed position, the tombstones.
fn view(s: &SpaceState) -> String {
    let mut out = String::new();
    let mut parents: Vec<Option<ItemId>> = vec![None];
    parents.extend(s.items().keys().copied().map(Some));
    for p in parents {
        let mut list = s.children(p.as_ref());
        list.sort();
        if !list.is_empty() {
            out.push_str(&format!("{:?} -> {list:?}\n", p.map(|p| hex(&p[..4]))));
        }
    }
    for (id, it) in s.items() {
        out.push_str(&format!(
            "{} {:?} {:?} t={} placed={} changed={} cur={:?} hist={:?} by={}\n",
            hex(&id[..4]),
            it.manifest.name,
            it.manifest.parent,
            it.trashed,
            it.placed_seq,
            it.changed_seq,
            it.manifest.files.iter().map(|f| hex(&f.file_id[..4])).collect::<Vec<_>>(),
            it.history.iter().map(|f| hex(&f.file_id[..4])).collect::<Vec<_>>(),
            hex(&it.version_by[..2]),
        ));
    }
    out.push_str(&format!("tomb={:?}\n", s.tombstones()));
    out.push_str(&format!("limit used={}\n", s.contributed_bytes()));
    for since in [0, s.head_seq() / 2, s.head_seq().saturating_sub(3)] {
        let (mut u, mut d) = s.changes_since(since);
        u.sort_unstable();
        d.sort_unstable();
        out.push_str(&format!("since {since}: {} updated, {} deleted\n", u.len(), d.len()));
    }
    out
}

/// The invariants of the tree, whatever was written.
fn check_tree(s: &SpaceState) {
    for (id, it) in s.items() {
        let name = it.manifest.name.as_deref().unwrap_or("");
        assert!(valid_name(name), "an invalid name is in the tree: {name:?}");
        assert!(!s.tombstones().contains_key(id), "a purged item is back");
        let mut depth = 1;
        let mut cur = s.parent_of(id);
        let mut seen = BTreeSet::from([*id]);
        while let Some(p) = cur {
            let parent = s.items().get(&p).expect("a parent that does not exist");
            assert_eq!(parent.manifest.kind, "dir", "a file is a parent");
            assert!(seen.insert(p), "a cycle");
            depth += 1;
            cur = s.parent_of(&p);
        }
        assert!(depth <= MAX_DEPTH, "deeper than the limit: {depth}");
        match it.manifest.kind.as_str() {
            "dir" => assert!(it.manifest.files.is_empty() && it.history.is_empty()),
            "file" => {
                assert_eq!(it.manifest.files.len(), 1);
                assert_eq!(it.manifest.files[0].role, FileRole::Original);
            }
            other => panic!("kind {other}"),
        }
    }
    // What is listed: names that are unique in their folder (case-insensitively) and usable.
    let mut parents: Vec<Option<ItemId>> = vec![None];
    parents.extend(s.items().keys().copied().map(Some));
    for p in parents {
        let mut seen = BTreeSet::new();
        for (_, n) in s.children(p.as_ref()) {
            assert!(!n.is_empty() && !n.contains(['/', '\0']) && n != "." && n != "..", "{n:?}");
            assert!(seen.insert(n.to_lowercase()), "two items shown as {n:?}");
        }
    }
}

struct Dice(DeterministicRandom);

impl Dice {
    fn n(&mut self, max: u32) -> u32 {
        let mut b = [0u8; 4];
        self.0.fill(&mut b).unwrap();
        u32::from_be_bytes(b) % max.max(1)
    }
}

const NAMES: &[&str] = &[
    "a.txt",
    "A.TXT",
    "a (2).txt",
    "Docs",
    "docs",
    "report.final.pdf",
    ".env",
    "ž ř é.pdf",
    "x",
    // Not names: none of these may ever be in the tree.
    "",
    ".",
    "..",
    "../../library/blob",
    "a/b",
    "nul\0byte",
];

/// Random histories by the owner, two editors, a reader and whoever is added or removed on the
/// way — valid and invalid entries alike, as a server that checks nothing would store them.
/// Every device reaches the same tree; so does a member who joins at the end and opens the
/// whole history at once, and a device that restarts from its snapshot. The tree's invariants
/// hold after every entry.
#[test]
fn adversarial_random_histories_reach_one_tree_on_every_device() {
    for seed in 0u8..6 {
        let mut w = World::new(
            &[b'f', seed],
            &[Some(Perm::Edit), None, Some(Perm::Read)],
            if seed % 2 == 0 { 1 << 40 } else { 5_000 },
        );
        let mut dice = Dice(DeterministicRandom::new(&[b'd', seed]));
        let mut next_item = 1u32;
        let mut known: Vec<ItemId> = Vec::new();
        let mut applied = 0;
        let mut why: std::collections::BTreeMap<String, u32> = std::collections::BTreeMap::new();
        for step in 0..900 {
            let who = dice.n(4) as usize; // owner, two editors, the reader
            // What the next entry is about: mostly an item that exists (trashed ones too), a
            // folder when a parent is wanted; now and then one that was purged, was refused
            // or never existed.
            let live: Vec<ItemId> = w.o.items().keys().copied().collect();
            let dirs: Vec<ItemId> =
                w.o.items()
                    .iter()
                    .filter(|(_, it)| it.manifest.kind == "dir")
                    .map(|(id, _)| *id)
                    .collect();
            let pick = |dice: &mut Dice, known: &[ItemId]| -> ItemId {
                match dice.n(14) {
                    0 => id_of(900_000 + dice.n(5)),
                    1 if !known.is_empty() => known[dice.n(known.len() as u32) as usize],
                    _ if !live.is_empty() => live[dice.n(live.len() as u32) as usize],
                    _ => id_of(900_000),
                }
            };
            let parent = |dice: &mut Dice, known: &[ItemId]| -> Option<ItemId> {
                match dice.n(8) {
                    0 | 1 => None,
                    2 => Some(pick(dice, known)),
                    _ if !dirs.is_empty() => Some(dirs[dice.n(dirs.len() as u32) as usize]),
                    _ => None,
                }
            };
            // Mostly names (the first nine), now and then something that is not one.
            let name = if dice.n(8) == 0 {
                NAMES[9 + dice.n(NAMES.len() as u32 - 9) as usize].to_owned()
            } else {
                NAMES[dice.n(9) as usize].to_owned()
            };
            if step % 97 == 96 && w.members.len() < 10 {
                // The newest extra member is removed (a new key), another joins; late in the
                // history one of the writers goes too.
                let m = if step > 600 && !w.members[1].1.removed() { 2 } else { w.members.len() };
                let (subject, gone) = {
                    let (who, s) = &w.members[m - 1];
                    (who.sk.account(), s.removed())
                };
                if !gone && m != 1 {
                    let e = w.o.rotate(&w.owner.sk, w.owner.dev, Some(subject), &mut w.r).unwrap();
                    w.put(e).unwrap();
                }
                let seed = 20 + w.members.len() as u8;
                w.join(seed, Some(if dice.n(2) == 0 { Perm::Read } else { Perm::Edit }));
                continue;
            }
            let outcome = match dice.n(12) {
                0 | 1 => {
                    let id = id_of(next_item);
                    next_item += 1;
                    known.push(id);
                    let m = ItemManifest {
                        item: id,
                        kind: "dir".into(),
                        name: Some(name),
                        parent: parent(&mut dice, &known).map(|p| hex(&p)),
                        ..ItemManifest::default()
                    };
                    let Some(e) = w.try_by(who, Kind::AddItem, &m) else { continue };
                    w.put(e)
                }
                2..=4 => {
                    let id =
                        if dice.n(15) == 0 { pick(&mut dice, &known) } else { id_of(next_item) };
                    next_item += 1;
                    known.push(id);
                    let fid = id_of(500_000 + next_item);
                    let f = w.file(who, id, fid, u64::from(dice.n(900)));
                    let m = ItemManifest {
                        item: id,
                        kind: "file".into(),
                        name: Some(name),
                        parent: parent(&mut dice, &known).map(|p| hex(&p)),
                        files: vec![f],
                        ..ItemManifest::default()
                    };
                    let Some(e) = w.try_by(who, Kind::AddItem, &m) else { continue };
                    w.put(e)
                }
                5 => {
                    let body = EditBody {
                        item: pick(&mut dice, &known),
                        name: Some(name),
                        ..EditBody::default()
                    };
                    let Some(e) = w.try_by(who, Kind::EditItem, &body) else { continue };
                    w.put(e)
                }
                6 | 7 => {
                    // A move: anywhere, also into itself and below itself.
                    let item = pick(&mut dice, &known);
                    let to = parent(&mut dice, &known).map(|p| hex(&p)).unwrap_or_default();
                    let body = EditBody { item, parent: Some(to), ..EditBody::default() };
                    let Some(e) = w.try_by(who, Kind::EditItem, &body) else { continue };
                    w.put(e)
                }
                8 => {
                    // A new version from the current base, a stale one or none.
                    let item = pick(&mut dice, &known);
                    let current =
                        w.o.items()
                            .get(&item)
                            .and_then(|i| i.manifest.files.first())
                            .map(|f| hex(&f.file_id));
                    let base = match dice.n(4) {
                        0 => None,
                        1 => Some(hex(&id_of(777))),
                        _ => current,
                    };
                    next_item += 1;
                    let fid = id_of(500_000 + next_item);
                    let f = w.file(who, item, fid, u64::from(dice.n(900)));
                    let body = EditBody { item, files: vec![f], base, ..EditBody::default() };
                    let Some(e) = w.try_by(who, Kind::EditItem, &body) else { continue };
                    w.put(e)
                }
                9 => {
                    let r = ItemRefBody { item: pick(&mut dice, &known) };
                    let Some(e) = w.try_by(who, Kind::TrashItem, &r) else { continue };
                    w.put(e)
                }
                10 => w.op(0, Kind::RestoreItem, pick(&mut dice, &known)),
                11 if dice.n(4) == 0 => w.op(0, Kind::PurgeItem, pick(&mut dice, &known)),
                11 => {
                    // The owner changes somebody's permission.
                    let m = 1 + dice.n(3) as usize;
                    let (subject, gone) = {
                        let (who, s) = &w.members[m - 1];
                        (who.sk.account(), s.removed())
                    };
                    if gone {
                        continue;
                    }
                    let perm = if dice.n(4) == 0 { Perm::Read } else { Perm::Edit };
                    let e = w.o.set_permission(&w.owner.sk, w.owner.dev, subject, perm).unwrap();
                    w.put(e)
                }
                _ => continue,
            };
            // From a removed member (its state no longer follows) the builder's entry is
            // refused; everything else a member may write is accepted or ignored, never an error
            // that would stop the folder.
            match outcome {
                Ok(Applied::Done) => applied += 1,
                Ok(Applied::Ignored(e)) => *why.entry(format!("{e:?}")).or_insert(0u32) += 1,
                Ok(Applied::Deferred) => panic!("deferred on a device that holds the key"),
                Err(e) => {
                    let author_gone = who > 0 && w.members[who - 1].1.removed();
                    assert!(author_gone, "step {step}: a member's entry stops the log: {e:?}");
                }
            }
            check_tree(&w.o);
        }
        eprintln!(
            "seed {seed}: {applied} entries took effect, {} ignored, {} items, {} purged",
            why.values().sum::<u32>(),
            w.o.items().len(),
            w.o.tombstones().len()
        );
        assert!(applied > 200, "seed {seed}: only {applied} entries took effect");
        let owner_view = view(&w.o);
        for (i, (_, s)) in w.members.iter().enumerate() {
            if !s.removed() {
                assert_eq!(view(s), owner_view, "seed {seed}: member {i} sees another tree");
            }
        }
        // A member who joins now opens the whole history at once (every entry deferred until
        // its grants arrive) and must see the same.
        let late = w.join(99, Some(Perm::Read));
        assert_eq!(view(&w.members[late - 1].1), view(&w.o), "seed {seed}: the late joiner");
        // A restart from the snapshot.
        let again = SpaceState::from_snapshot(&w.o.to_snapshot()).unwrap();
        assert_eq!(view(&again), view(&w.o), "seed {seed}: the snapshot");
        check_tree(&again);
    }
}

/// Names a member with its own client may try: path traversal, separators, NUL, over-long and
/// look-alike Unicode. None that could leave the folder reaches the tree; the look-alikes that
/// are legal stay apart or are told apart, and what is shown is always a usable name.
#[test]
fn adversarial_hostile_names_never_reach_the_tree_or_the_listing() {
    let mut w = World::new(b"names", &[Some(Perm::Edit)], 1 << 30);
    assert!(done(&w.dir(0, id_of(1), None, "Docs")));
    let long_ok = "x".repeat(255);
    let long_bad = "x".repeat(256);
    let multi = "é".repeat(128); // 256 bytes in 128 characters
    let bad = [
        "",
        ".",
        "..",
        "/",
        "a/b",
        "/etc/passwd",
        "../x",
        "..//",
        "x/..",
        "a\0",
        "\0",
        "a/",
        long_bad.as_str(),
        multi.as_str(),
    ];
    let mut n = 100;
    for name in bad {
        for parent in [None, Some(id_of(1))] {
            n += 1;
            assert!(ignored(&w.dir(1, id_of(n), parent, name)), "dir {name:?}");
            n += 1;
            assert!(ignored(&w.add(1, id_of(n), id_of(n + 5000), parent, name, 1)), "{name:?}");
        }
    }
    assert!(done(&w.add(1, id_of(2), id_of(5002), Some(id_of(1)), "ok.txt", 1)));
    for name in bad {
        let body = EditBody { item: id_of(2), name: Some(name.into()), ..EditBody::default() };
        assert!(ignored(&w.edit(1, &body)), "rename to {name:?}");
    }
    assert_eq!(w.names(Some(id_of(1))), ["ok.txt"]);
    // Ids as parents: only 32 hex of a folder that exists.
    let (not_hex, too_long, a_file, missing) =
        ("g".repeat(32), "0".repeat(33), hex(&id_of(2)), hex(&id_of(7)));
    for parent in
        ["..", "/", "00", not_hex.as_str(), too_long.as_str(), a_file.as_str(), missing.as_str()]
    {
        let m = ItemManifest {
            item: id_of(900),
            kind: "file".into(),
            name: Some("p.txt".into()),
            parent: Some(parent.to_owned()),
            files: vec![w.file(1, id_of(900), id_of(901), 1)],
            ..ItemManifest::default()
        };
        let e = w.by(1, Kind::AddItem, &m);
        assert!(ignored(&w.put(e).unwrap()), "parent {parent:?}");
        let body =
            EditBody { item: id_of(2), parent: Some(parent.to_owned()), ..EditBody::default() };
        assert!(ignored(&w.edit(1, &body)), "move to {parent:?}");
    }
    // Legal look-alikes: a 255-byte name, case variants, composed and decomposed accents,
    // a right-to-left override, a trailing dot and space, a backslash, a colon.
    let nfc = "caf\u{e9}.txt";
    let nfd = "cafe\u{301}.txt";
    let tricky = [
        long_ok.as_str(),
        "Readme.MD",
        "README.md",
        nfc,
        nfd,
        "evil\u{202e}txt.exe",
        "dot.",
        "space ",
        "back\\slash",
        "co:lon",
        "CON",
        "~",
        "-rf",
        "*",
    ];
    for (i, name) in tricky.iter().enumerate() {
        let i = u32::try_from(i).unwrap();
        assert!(done(&w.add(1, id_of(300 + i), id_of(6000 + i), None, name, 1)), "{name:?}");
    }
    check_tree(&w.o);
    let listed = w.names(None);
    assert_eq!(listed.len(), 1 + tricky.len());
    // The two case variants are told apart by a number, the same on every device.
    assert!(
        listed.contains(&"Readme.MD".to_owned()) && listed.contains(&"README (2).md".to_owned())
    );
    assert_eq!(w.members[0].1.children(None).len(), listed.len());
    // A number never makes a name longer than a name may be: two items with one 255-byte name.
    assert!(done(&w.add(1, id_of(400), id_of(6400), None, &long_ok, 1)));
    for n in w.names(None) {
        assert!(n.len() <= 255, "a shown name of {} bytes", n.len());
    }
}

/// A member's manifest may name only its own uploads' place (the inbox), one original per file,
/// with the space's current key version. Nothing else — the owner's objects (hard links of the
/// drive), the head, another folder — takes effect, as an add or as a new version.
#[test]
fn adversarial_member_manifests_cannot_name_the_owners_objects() {
    let mut w = World::new(b"objects", &[Some(Perm::Edit)], 1 << 30);
    let owner_fid = id_of(7001);
    assert!(done(&w.add(0, id_of(1), owner_fid, None, "owners.bin", 500)));
    let owner_object = names::segment(&owner_fid, 0);
    let other_space = format!("../{}/{}", hex(&[0x41; 16]), names::segment(&owner_fid, 0));
    let inbox_up = format!("inbox/../{}", names::segment(&owner_fid, 0));
    for (i, name) in [
        owner_object.as_str(),
        names::HEAD,
        other_space.as_str(),
        inbox_up.as_str(),
        "inbox/head",
        "/etc/passwd",
        "",
    ]
    .iter()
    .enumerate()
    {
        let i = u32::try_from(i).unwrap();
        let mut f = w.file(1, id_of(10 + i), id_of(7100 + i), 5);
        f.segments[0].name = (*name).to_owned();
        let m = ItemManifest {
            item: id_of(10 + i),
            kind: "file".into(),
            name: Some(format!("steal{i}.bin")),
            files: vec![f.clone()],
            ..ItemManifest::default()
        };
        let e = w.by(1, Kind::AddItem, &m);
        assert!(ignored(&w.put(e).unwrap()), "add naming {name:?}");
        // As a "new version" of the owner's file.
        let mut f2 = w.file(1, id_of(1), id_of(7200 + i), 5);
        f2.segments[0].name = (*name).to_owned();
        let body = EditBody {
            item: id_of(1),
            files: vec![f2],
            base: Some(hex(&owner_fid)),
            ..EditBody::default()
        };
        assert!(ignored(&w.edit(1, &body)), "version naming {name:?}");
    }
    // Other roles, two files, no segments, another key version.
    let good = w.file(1, id_of(50), id_of(7300), 5);
    let variants: Vec<Vec<FileEntry>> = vec![
        vec![FileEntry { role: FileRole::Thumb, ..good.clone() }],
        vec![good.clone(), good.clone()],
        vec![FileEntry { segments: vec![], ..good.clone() }],
        vec![FileEntry { kv: 7, ..good.clone() }],
        vec![],
    ];
    for (i, files) in variants.into_iter().enumerate() {
        let m = ItemManifest {
            item: id_of(50),
            kind: "file".into(),
            name: Some("v.bin".into()),
            files,
            ..ItemManifest::default()
        };
        let e = w.by(1, Kind::AddItem, &m);
        assert!(ignored(&w.put(e).unwrap()), "files variant {i}");
    }
    // A folder with content, an unknown kind, a photo, a contributor.
    for (kind, from) in [("dir", None), ("photo", None), ("", None), ("file", Some(hex(&[9; 16])))]
    {
        let m = ItemManifest {
            item: id_of(60),
            kind: kind.into(),
            name: Some("k".into()),
            files: vec![good.clone()],
            from,
            ..ItemManifest::default()
        };
        let e = w.by(1, Kind::AddItem, &m);
        assert!(ignored(&w.put(e).unwrap()), "kind {kind:?}");
    }
    let it = &w.o.items()[&id_of(1)];
    assert_eq!(it.manifest.files[0].file_id, owner_fid, "the owner's file is what it was");
    assert!(it.history.is_empty());
    assert_eq!(w.o.items().len(), 1);
    assert_eq!(w.o.contributed_bytes(), 0);
}

/// What a lying or careless server lets into the log changes nothing: a read-only member's
/// writes, owner-only kinds signed by a member, an approval replayed later or built with other
/// keys, entries of another folder.
#[test]
fn adversarial_a_server_that_accepts_anything_grants_nothing() {
    let mut w = World::new(b"server", &[Some(Perm::Read), Some(Perm::Edit)], 1 << 30);
    assert!(done(&w.add(0, id_of(1), id_of(8001), None, "a.txt", 10)));
    // The server "grants edit": it stores the reader's writes. Every device ignores them.
    assert!(ignored(&w.add(1, id_of(2), id_of(8002), None, "mine.txt", 10)));
    assert!(ignored(&w.op(1, Kind::TrashItem, id_of(1)).unwrap()));
    let body = EditBody { item: id_of(1), name: Some("b.txt".into()), ..EditBody::default() };
    assert!(ignored(&w.edit(1, &body)));
    assert_eq!(w.names(None), ["a.txt"]);
    assert_eq!(w.members[0].1.my_perm(), Perm::Read, "the member's own device knows it too");

    // Owner-only kinds signed by a member: refused by every device (the log stops there for a
    // device served such an entry; it never becomes state).
    let reader = w.members[0].0.sk.account();
    let (ed, ed_state) = (&w.members[1].0, &w.members[1].1);
    let mut r = DeterministicRandom::new(b"x");
    let forged: Vec<Entry> = [
        ed_state.set_permission(&ed.sk, ed.dev, reader, Perm::Edit),
        ed_state.set_permission(&ed.sk, ed.dev, ed.sk.account(), Perm::Edit),
        ed_state.encrypted(
            Kind::RestoreItem,
            &ed.sk,
            ed.dev,
            &ItemRefBody { item: id_of(1) },
            &mut r,
        ),
        ed_state.encrypted(
            Kind::PurgeItem,
            &ed.sk,
            ed.dev,
            &ItemRefBody { item: id_of(1) },
            &mut r,
        ),
        ed_state.encrypted(
            Kind::SetInfo,
            &ed.sk,
            ed.dev,
            &InfoBody { title: "mine".into(), contribution_limit: u64::MAX, owner_ref: None },
            &mut r,
        ),
        ed_state.close(&ed.sk, ed.dev),
        ed_state.rotate(&ed.sk, ed.dev, Some(reader), &mut r),
    ]
    .into_iter()
    .filter_map(Result::ok)
    .collect();
    assert!(forged.len() >= 5, "{} forged entries", forged.len());
    let before = view(&w.o);
    for e in forged {
        let kind = e.header.kind;
        assert!(
            matches!(w.o.check(&e, &w.owner.id, &w.owner.pins), Err(SpaceError::NotAllowed { .. })),
            "{kind:?} by a member"
        );
        let (m, s) = &w.members[0];
        assert!(s.check(&e, &m.id, &m.pins).is_err(), "{kind:?} on a member's device");
    }
    assert_eq!(view(&w.o), before);
    assert_eq!(w.o.info().contribution_limit, 1 << 30);

    // The owner's real upgrade of the reader, then a downgrade. The server replays the upgrade
    // entry afterwards (same bytes): its position is taken, it cannot apply again.
    let up = w.o.set_permission(&w.owner.sk, w.owner.dev, reader, Perm::Edit).unwrap();
    w.put(up.clone()).unwrap();
    assert!(done(&w.add(1, id_of(3), id_of(8003), None, "now.txt", 10)));
    let down = w.o.set_permission(&w.owner.sk, w.owner.dev, reader, Perm::Read).unwrap();
    w.put(down).unwrap();
    assert!(matches!(
        w.o.check(&up, &w.owner.id, &w.owner.pins),
        Err(SpaceError::BrokenChain { .. })
    ));
    assert!(ignored(&w.add(1, id_of(4), id_of(8004), None, "later.txt", 10)));

    // A replayed approval: the reader is removed; its old AddMember (the owner's signature is
    // genuine) is served again. Refused; and no entry of the removed member is accepted.
    let old_add = w.log.iter().find(|e| e.header.kind == Kind::AddMember).unwrap().clone();
    let rm = w.o.rotate(&w.owner.sk, w.owner.dev, Some(reader), &mut w.r).unwrap();
    w.put(rm).unwrap();
    assert!(matches!(
        w.o.check(&old_add, &w.owner.id, &w.owner.pins),
        Err(SpaceError::BrokenChain { .. })
    ));
    let m = &w.members[0].0;
    let (seq, prev) = w.o.head().unwrap();
    for kind in [Kind::TrashItem, Kind::AddItem, Kind::Leave] {
        let header = tcore_space::entry::Header {
            kind,
            space: SPACE,
            seq: seq + 1,
            key_version: w.o.key_version(),
            author: m.sk.account(),
            device: m.dev,
            subject: if kind == Kind::Leave { m.sk.account() } else { [0; 16] },
            prev_hash: prev,
        };
        let e = Entry::sign(header, vec![0x55; 80], &m.sk).unwrap();
        assert!(
            matches!(w.o.check(&e, &w.owner.id, &w.owner.pins), Err(SpaceError::NotAllowed { .. })),
            "{kind:?} by a removed member"
        );
    }

    // Key substitution at approval: an AddMember for the reader's account with another key
    // (the server swapped the card the owner was shown). Every device that knew the reader
    // refuses it as a key change.
    let impostor = AccountSigningKey::derive(&MasterKey::from_bytes([0xee; 32]), reader);
    let add = w.o.add_member_with(
        &w.owner.sk,
        w.owner.dev,
        &impostor.card(),
        None,
        Some(Perm::Edit),
        &mut w.r,
    );
    match add {
        Ok(add) => {
            assert!(matches!(
                w.o.check(&add, &w.owner.id, &w.owner.pins),
                Err(SpaceError::KeyChanged { .. })
            ));
            let (m, s) = &w.members[1];
            assert!(matches!(s.check(&add, &m.id, &m.pins), Err(SpaceError::KeyChanged { .. })));
        }
        Err(e) => assert!(matches!(e, SpaceError::KeyChanged { .. }), "{e:?}"),
    }

    // An entry of another folder of the same owner, same position.
    let mut other_owner = who(1);
    let (mut other, g) = SpaceState::genesis_of(
        [0x41; 16],
        SpaceKind::Folder,
        &other_owner.sk,
        other_owner.dev,
        &mut w.r,
    )
    .unwrap();
    other.apply(&g, &other_owner.id, &mut other_owner.pins).unwrap();
    let foreign = other
        .encrypted(
            Kind::SetInfo,
            &other_owner.sk,
            other_owner.dev,
            &InfoBody { title: "x".into(), contribution_limit: 0, owner_ref: None },
            &mut w.r,
        )
        .unwrap();
    assert!(matches!(
        w.o.check(&foreign, &w.owner.id, &w.owner.pins),
        Err(SpaceError::BrokenChain { .. })
    ));
}

/// Three devices write a new version of one file from the same base. The first one wins; the
/// two others have no effect anywhere (their writers then store a conflict copy: the app's
/// part, tested end to end). The file's history holds every version that was ever current.
#[test]
fn adversarial_three_writers_from_one_base_one_wins_and_history_is_whole() {
    let mut w = World::new(b"three", &[Some(Perm::Edit), Some(Perm::Edit)], 1 << 30);
    assert!(done(&w.add(0, id_of(1), id_of(9000), None, "doc.txt", 10)));
    let base = hex(&id_of(9000));
    // All three build on the same head and base.
    let mut entries = Vec::new();
    for who in 0..3usize {
        let fid = id_of(9001 + u32::try_from(who).unwrap());
        let f = w.file(who, id_of(1), fid, 20);
        let body = EditBody {
            item: id_of(1),
            files: vec![f],
            base: Some(base.clone()),
            ..EditBody::default()
        };
        entries.push((who, body));
    }
    // The server takes them one after another (each writer re-signs on the new head).
    let mut outcomes = Vec::new();
    for (who, body) in &entries {
        outcomes.push(w.edit(*who, body));
    }
    assert!(done(&outcomes[0]));
    assert!(matches!(
        &outcomes[1],
        Applied::Ignored(SpaceError::NotAllowed { what: "stale base" })
    ));
    assert!(matches!(
        &outcomes[2],
        Applied::Ignored(SpaceError::NotAllowed { what: "stale base" })
    ));
    let it = &w.o.items()[&id_of(1)];
    assert_eq!(it.manifest.files[0].file_id, id_of(9001));
    assert_eq!(it.history.len(), 1);
    assert_eq!(it.history[0].file_id, id_of(9000));
    // Their conflict copies, as honest clients write them: all three contents are in the tree.
    for (k, who) in [(0u32, 1usize), (1, 2)] {
        let name = format!("doc (conflict – m{who}).txt");
        assert!(done(&w.add(who, id_of(20 + k), id_of(9002 + k), None, &name, 20)));
    }
    let all: BTreeSet<[u8; 16]> =
        w.o.items()
            .values()
            .flat_map(|i| i.manifest.files.iter().chain(&i.history))
            .map(|f| f.file_id)
            .collect();
    for fid in 9000..=9003 {
        assert!(all.contains(&id_of(fid)), "version {fid} is gone");
    }
    // A base that names an old version, the item's id, or nothing: no effect.
    for base in [Some(hex(&id_of(9000))), Some(hex(&id_of(1))), Some(String::new()), None] {
        let f = w.file(1, id_of(1), id_of(9100), 5);
        let body =
            EditBody { item: id_of(1), files: vec![f], base: base.clone(), ..EditBody::default() };
        assert!(ignored(&w.edit(1, &body)), "base {base:?}");
    }
    // A base without content is not a way to touch the item.
    let body = EditBody { item: id_of(1), base: Some(hex(&id_of(9001))), ..EditBody::default() };
    assert!(ignored(&w.edit(1, &body)));
}

/// Moves: into itself, into a child, a grandchild, across a rename, two members moving two
/// folders into each other "at the same time" (the log orders them: the second has no effect),
/// and depth through a move of a whole subtree.
#[test]
fn adversarial_moves_never_make_a_cycle_or_a_tree_too_deep() {
    let mut w = World::new(b"moves", &[Some(Perm::Edit), Some(Perm::Edit)], 1 << 30);
    let (a, b, c) = (id_of(1), id_of(2), id_of(3));
    assert!(done(&w.dir(0, a, None, "A")));
    assert!(done(&w.dir(0, b, Some(a), "B")));
    assert!(done(&w.dir(0, c, Some(b), "C")));
    let mv = |item: ItemId, to: Option<ItemId>| EditBody {
        item,
        parent: Some(to.map(|p| hex(&p)).unwrap_or_default()),
        ..EditBody::default()
    };
    for (item, to) in [(a, a), (a, b), (a, c), (b, c), (b, b)] {
        assert!(ignored(&w.edit(1, &mv(item, Some(to)))), "a cycle was made");
    }
    // Two folders side by side, each moved into the other from the same head.
    let (x, y) = (id_of(10), id_of(11));
    assert!(done(&w.dir(0, x, None, "X")));
    assert!(done(&w.dir(0, y, None, "Y")));
    let first = w.by(1, Kind::EditItem, &mv(x, Some(y)));
    let second_body = mv(y, Some(x));
    assert!(done(&w.put(first).unwrap()));
    assert!(ignored(&w.edit(2, &second_body)), "X in Y and Y in X");
    check_tree(&w.o);
    // A chain as deep as allowed; moving a subtree below it would exceed the limit.
    let mut parent = None;
    for d in 0..MAX_DEPTH {
        let id = id_of(1000 + u32::try_from(d).unwrap());
        assert!(done(&w.dir(0, id, parent, "d")), "depth {d}");
        parent = Some(id);
    }
    let deepest = parent.unwrap();
    assert!(ignored(&w.dir(1, id_of(2000), Some(deepest), "one more")));
    assert!(ignored(&w.edit(1, &mv(a, Some(id_of(1000 + 61))))), "A/B/C below depth 62");
    assert!(done(&w.edit(1, &mv(c, Some(id_of(1000 + 62))))), "a leaf at depth 64");
    check_tree(&w.o);
    // Trash a folder, try to use it and what is below it as a target.
    assert!(done(&w.op(1, Kind::TrashItem, a).unwrap()));
    assert!(ignored(&w.edit(1, &mv(x, Some(a)))));
    assert!(ignored(&w.edit(1, &mv(x, Some(b)))));
    assert!(ignored(&w.dir(1, id_of(2001), Some(b), "in trash")));
    // What is below a trashed folder cannot be trashed again or edited (and none of it is an
    // error that stops the log).
    assert!(ignored(&w.op(1, Kind::TrashItem, b).unwrap()));
    check_tree(&w.o);
}

/// The members' limit counts what manifests claim, whoever claims it; the verifier never
/// overflows on a member's numbers and the owner's own files are free.
#[test]
fn adversarial_the_limit_holds_for_adds_versions_history_and_trash() {
    let mut w = World::new(b"limit", &[Some(Perm::Edit), Some(Perm::Edit)], 1000);
    assert!(done(&w.add(0, id_of(1), id_of(3000), None, "owners.bin", 1 << 40)));
    assert!(done(&w.add(1, id_of(2), id_of(3001), None, "m1.bin", 600)));
    assert!(ignored(&w.add(2, id_of(3), id_of(3002), None, "m2.bin", 401)), "600 + 401 > 1000");
    assert!(done(&w.add(2, id_of(3), id_of(3002), None, "m2.bin", 400)));
    // A new version of the owner's file by a member counts; so do versions kept in history.
    let f = w.file(1, id_of(1), id_of(3003), 1);
    let body = EditBody {
        item: id_of(1),
        files: vec![f],
        base: Some(hex(&id_of(3000))),
        ..EditBody::default()
    };
    assert!(ignored(&w.edit(1, &body)), "the limit is full");
    // Trash does not free it; purge does.
    assert!(done(&w.op(1, Kind::TrashItem, id_of(2)).unwrap()));
    assert!(ignored(&w.add(1, id_of(4), id_of(3004), None, "again.bin", 10)));
    assert!(done(&w.op(0, Kind::PurgeItem, id_of(2)).unwrap()));
    assert!(done(&w.add(1, id_of(4), id_of(3004), None, "again.bin", 600)));
    // Numbers that would overflow.
    let mut f = w.file(1, id_of(5), id_of(3005), 1);
    f.segments = vec![
        SegmentEntry {
            name: names::inbox_segment(&id_of(3005), 0),
            sha256: [0; 32],
            size: u64::MAX,
        },
        SegmentEntry {
            name: names::inbox_segment(&id_of(3005), 1),
            sha256: [0; 32],
            size: u64::MAX,
        },
    ];
    let m = ItemManifest {
        item: id_of(5),
        kind: "file".into(),
        name: Some("huge.bin".into()),
        files: vec![f],
        ..ItemManifest::default()
    };
    let e = w.by(1, Kind::AddItem, &m);
    assert!(ignored(&w.put(e).unwrap()));
    assert_eq!(w.o.contributed_bytes(), 1000);
}

fn replay_secs(files: u32, dirs: u32) -> (f64, usize) {
    let mut w = World::new(b"big", &[], 1 << 40);
    for d in 0..dirs {
        assert!(done(&w.dir(0, id_of(1_000_000 + d), None, &format!("dir{d}"))));
    }
    for i in 0..files {
        let parent = (dirs > 0).then(|| id_of(1_000_000 + i % dirs));
        let name = format!("file-{i}.txt");
        assert!(done(&w.add(0, id_of(i), id_of(2_000_000 + i), parent, &name, 10)));
    }
    // A device that opens the whole log (a new device of the owner, a cache that was dropped).
    let mut fresh =
        SpaceState::new(SPACE, w.owner.sk.account(), w.owner.sk.public_key(), w.owner.sk.account());
    let mut pins = Pins::new();
    let t = Instant::now();
    fresh.apply_all(&w.log, &w.owner.id, &mut pins).unwrap();
    let secs = t.elapsed().as_secs_f64();
    (secs, fresh.items().len())
}

/// Opening a folder's log must not get quadratically slower with the number of files: twice the files, about twice the time.
#[test]
fn adversarial_a_big_flat_folder_replays_in_linear_time() {
    let _warm = replay_secs(200, 0);
    let (small, n1) = replay_secs(1500, 0);
    let (large, n2) = replay_secs(6000, 0);
    assert_eq!((n1, n2), (1500, 6000));
    let ratio = large / small;
    eprintln!("flat folder: 1500 files {small:.3} s, 6000 files {large:.3} s, ratio {ratio:.1}");
    assert!(ratio < 8.0, "4x the files took {ratio:.1}x the time ({small:.3} s -> {large:.3} s)");
}

/// The same for a writer: checking its own entry before sending it must not copy the folder.
#[test]
fn adversarial_checking_one_entry_does_not_cost_the_whole_folder() {
    let cost = |files: u32| -> f64 {
        let mut w = World::new(b"check", &[], 1 << 40);
        for i in 0..files {
            assert!(done(&w.add(0, id_of(i), id_of(2_000_000 + i), None, &format!("f{i}"), 10)));
        }
        let m = ItemManifest {
            item: id_of(9_000_000),
            kind: "dir".into(),
            name: Some("new".into()),
            ..ItemManifest::default()
        };
        let e = w.by(0, Kind::AddItem, &m);
        let t = Instant::now();
        for _ in 0..20 {
            assert!(done(&w.o.check(&e, &w.owner.id, &w.owner.pins).unwrap()));
        }
        t.elapsed().as_secs_f64() / 20.0
    };
    let small = cost(500);
    let large = cost(8000);
    eprintln!(
        "check of one entry: 500 files {:.2} ms, 8000 files {:.2} ms",
        small * 1e3,
        large * 1e3
    );
    // Sharing a folder of n files checks n entries: a check plans the
    // entry on the state as it is, without a copy, so it costs about the same in any folder.
    assert!(large < 1.0, "one check of an entry took {large:.2} s in a folder of 8000 files");
    assert!(
        large < small * 4.0 + 0.002,
        "16x the files made one check {:.1}x dearer ({:.2} ms -> {:.2} ms)",
        large / small,
        small * 1e3,
        large * 1e3
    );
}

/// Benchmark (M8, fixed): a new device opening a folder of 20,000 files (one folder and spread
/// over 200) replays its whole log in linear time. Measured 0.6 s in a release build and about
/// 7 s in a debug build on an M-series Mac (before the fix: 4 s release for 20,000, 21 s for
/// 40,000). Generous bounds: eight times the files may take at most 16x the time (quadratic is
/// 64x). The bound in seconds only stops a hopeless run: a small CI runner takes 180 s in a
/// debug build.
#[test]
fn adversarial_benchmark_twenty_thousand_files_replay_linearly() {
    let _warm = replay_secs(200, 0);
    let (small, _) = replay_secs(2_500, 0);
    let (flat, n) = replay_secs(20_000, 0);
    let (spread, m) = replay_secs(20_000, 200);
    assert_eq!((n, m), (20_000, 20_200));
    let ratio = flat / small;
    eprintln!(
        "replay: 2,500 files {small:.2} s; 20,000 files {flat:.2} s in one folder, {spread:.2} s \
         in 200 folders; ratio {ratio:.1}"
    );
    assert!(ratio < 16.0, "8x the files took {ratio:.1}x the time ({small:.2} s -> {flat:.2} s)");
    assert!(flat < 600.0 && spread < 600.0, "20,000 files: {flat:.1} s / {spread:.1} s");
}

/// A measurement, not a check: `cargo test --release -p tcore-space
/// --test folders_adversarial -- --ignored --nocapture adversarial_measure`.
#[test]
#[ignore = "a measurement: run it in a release build"]
fn adversarial_measure_big_folders() {
    for files in [5_000u32, 20_000, 40_000] {
        let (flat, _) = replay_secs(files, 0);
        let (spread, _) = replay_secs(files, 200);
        eprintln!("{files} files: one folder {flat:.2} s, 200 folders {spread:.2} s");
    }
}
