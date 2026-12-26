// SPDX-License-Identifier: Apache-2.0
//! Shared folders (`docs/format/shared-folders.md`): the folder kind, permissions, the
//! tree rules, versions with a base, the limit and the change feed — through the public API, as a
//! member's or a malicious server's code would use it.
#![allow(clippy::many_single_char_names, clippy::too_many_lines, clippy::format_collect)]

use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_crypto::{FileKey, IdentityKeyPair, MasterKey};
use tcore_space::body::{
    EditBody, FileEntry, FileRole, InfoBody, ItemManifest, ItemRefBody, Perm, SegmentEntry,
    SpaceKind,
};
use tcore_space::entry::{Entry, Kind};
use tcore_space::identity::AccountSigningKey;
use tcore_space::invite::{InviteLink, InviteSecret};
use tcore_space::state::tree::MAX_DEPTH;
use tcore_space::state::{Applied, Pins, SpaceState};
use tcore_space::{SpaceError, SpaceId, names};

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

fn rng() -> DeterministicRandom {
    DeterministicRandom::new(b"tcore-space folder tests")
}

const SPACE: SpaceId = [0x6b; 16];

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Every device's view of one shared folder, kept in step by [`World::put`].
struct World {
    owner: Who,
    o: SpaceState,
    members: Vec<(Who, SpaceState)>,
    log: Vec<Entry>,
    r: DeterministicRandom,
}

impl World {
    /// Owner creates a folder with `limit`, adds members with the given permissions.
    fn new(perms: &[Option<Perm>], limit: u64) -> Self {
        let mut r = rng();
        let mut owner = who(1);
        let (mut o, genesis) =
            SpaceState::genesis_of(SPACE, SpaceKind::Folder, &owner.sk, owner.dev, &mut r).unwrap();
        o.apply(&genesis, &owner.id, &mut owner.pins).unwrap();
        assert_eq!(o.kind(), SpaceKind::Folder);
        let mut w = Self { owner, o, members: vec![], log: vec![genesis], r };
        let info = InfoBody { title: "Projekt".into(), contribution_limit: limit, owner_ref: None };
        let e = w.o.encrypted(Kind::SetInfo, &w.owner.sk, w.owner.dev, &info, &mut w.r).unwrap();
        w.put(e).unwrap();
        for (i, p) in perms.iter().enumerate() {
            let m = who(u8::try_from(i).unwrap() + 2);
            let secret = InviteSecret::generate(&mut w.r).unwrap();
            let link = InviteLink {
                origin: "https://tydrive.eu".into(),
                space: SPACE,
                secret,
                owner: w.owner.sk.account(),
                owner_key: w.owner.sk.public_key(),
            };
            let url = link.to_url_of(SpaceKind::Folder);
            assert!(url.contains("/s/"));
            let (parsed, kind) = InviteLink::parse_any(&url).unwrap();
            assert_eq!(kind, SpaceKind::Folder);
            assert!(InviteLink::parse(&url).is_err(), "an album client refuses a folder link");
            let card = link.secret.verify_join(&parsed.join_request(&m.sk.card())).unwrap();
            let add =
                w.o.add_member_with(&w.owner.sk, w.owner.dev, &card, None, *p, &mut w.r).unwrap();
            let mut state = SpaceState::new(SPACE, parsed.owner, parsed.owner_key, m.sk.account());
            state.expect_kind(Some(kind));
            let mut m = m;
            state.apply_all(&w.log, &m.id, &mut m.pins).unwrap();
            w.members.push((m, state));
            w.put(add).unwrap();
        }
        w
    }

    /// Applies an entry on every device (as the server would distribute it); returns the
    /// owner's outcome and checks every member got the same.
    fn put(&mut self, e: Entry) -> Result<Applied, SpaceError> {
        let got = self.o.apply(&e, &self.owner.id, &mut self.owner.pins);
        for (m, s) in &mut self.members {
            let mine = s.apply(&e, &m.id, &mut m.pins);
            if !s.removed() || got.is_err() {
                assert_eq!(
                    mine.as_ref().map(|a| matches!(a, Applied::Done)).ok(),
                    got.as_ref().map(|a| matches!(a, Applied::Done)).ok(),
                    "every device decides the same"
                );
            }
        }
        if got.is_ok() {
            self.log.push(e);
        }
        got
    }

    fn by(&mut self, who: usize, kind: Kind, value: &impl serde::Serialize) -> Entry {
        if who == 0 {
            self.o.encrypted(kind, &self.owner.sk, self.owner.dev, value, &mut self.r).unwrap()
        } else {
            let (m, s) = &self.members[who - 1];
            s.encrypted(kind, &m.sk, m.dev, value, &mut self.r).unwrap()
        }
    }

    fn file(&mut self, who: usize, item: [u8; 16], fid: [u8; 16], size: u64) -> FileEntry {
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

    fn add_dir(&mut self, who: usize, item: u8, parent: Option<u8>, name: &str) -> Applied {
        let m = ItemManifest {
            item: [item; 16],
            kind: "dir".into(),
            name: Some(name.into()),
            parent: parent.map(|p| hex(&[p; 16])),
            ..ItemManifest::default()
        };
        let e = self.by(who, Kind::AddItem, &m);
        self.put(e).unwrap()
    }

    fn add_file(
        &mut self,
        who: usize,
        item: u8,
        parent: Option<u8>,
        name: &str,
        size: u64,
    ) -> Applied {
        let f = self.file(who, [item; 16], [item ^ 0x80; 16], size);
        let m = ItemManifest {
            item: [item; 16],
            kind: "file".into(),
            name: Some(name.into()),
            parent: parent.map(|p| hex(&[p; 16])),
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

    fn item_op(&mut self, who: usize, kind: Kind, item: u8) -> Result<Applied, SpaceError> {
        let e = self.by(who, kind, &ItemRefBody { item: [item; 16] });
        self.put(e)
    }

    fn set_perm(&mut self, member: usize, perm: Perm) -> Result<Applied, SpaceError> {
        let subject = self.members[member - 1].0.sk.account();
        let e = self.o.set_permission(&self.owner.sk, self.owner.dev, subject, perm).unwrap();
        self.put(e)
    }

    fn names(&self, parent: Option<u8>) -> Vec<String> {
        let p = parent.map(|p| [p; 16]);
        let mut v: Vec<String> = self.o.children(p.as_ref()).into_iter().map(|(_, n)| n).collect();
        v.sort();
        v
    }
}

fn ignored(a: &Applied) -> bool {
    matches!(a, Applied::Ignored(_))
}

#[test]
fn read_only_members_cannot_write_even_if_the_server_lets_them() {
    let mut w = World::new(&[Some(Perm::Read), None], 1 << 30);
    assert_eq!(w.o.perm_of(&w.members[0].0.sk.account()), Perm::Read);
    assert_eq!(w.members[0].1.my_perm(), Perm::Read);
    assert_eq!(w.members[1].1.my_perm(), Perm::Edit);
    assert!(matches!(w.add_dir(0, 1, None, "Docs"), Applied::Done));
    assert!(matches!(w.add_file(2, 2, Some(1), "a.txt", 100), Applied::Done));
    // The read-only member's entries are in the chain but change nothing anywhere.
    let before = w.o.items().len();
    assert!(ignored(&w.add_dir(1, 3, None, "Mine")));
    assert!(ignored(&w.add_file(1, 4, None, "x.bin", 10)));
    let rename = EditBody { item: [2; 16], name: Some("b.txt".into()), ..EditBody::default() };
    assert!(ignored(&w.edit(1, &rename)));
    assert!(ignored(&w.item_op(1, Kind::TrashItem, 2).unwrap()));
    assert_eq!(w.o.items().len(), before);
    assert_eq!(w.names(Some(1)), ["a.txt"]);
    assert!(!w.o.items()[&[2; 16]].trashed);
}

#[test]
fn set_permission_is_owner_only_folder_only_and_takes_effect_at_its_position() {
    let mut w = World::new(&[None, None], 1 << 30);
    assert!(matches!(w.add_file(1, 1, None, "one.txt", 10), Applied::Done));
    assert!(matches!(w.set_perm(1, Perm::Read).unwrap(), Applied::Done));
    assert_eq!(w.o.perm_of(&w.members[0].0.sk.account()), Perm::Read);
    assert!(ignored(&w.add_file(1, 2, None, "two.txt", 10)));
    assert!(matches!(w.set_perm(1, Perm::Edit).unwrap(), Applied::Done));
    assert!(matches!(w.add_file(1, 3, None, "three.txt", 10), Applied::Done));
    assert_eq!(w.names(None), ["one.txt", "three.txt"]);

    // A member's SetPermission (for itself or another) is refused outright.
    let (m, s) = &w.members[1];
    let other = w.members[0].0.sk.account();
    let mut forged = s.set_permission(&m.sk, m.dev, other, Perm::Read).unwrap();
    assert!(matches!(
        w.o.check(&forged, &w.owner.id, &w.owner.pins),
        Err(SpaceError::NotAllowed { .. })
    ));
    forged = s.set_permission(&m.sk, m.dev, m.sk.account(), Perm::Edit).unwrap();
    assert!(w.o.check(&forged, &w.owner.id, &w.owner.pins).is_err());
    // Not for the owner, not for a stranger.
    let e = w.o.set_permission(&w.owner.sk, w.owner.dev, w.owner.sk.account(), Perm::Read).unwrap();
    assert!(w.o.check(&e, &w.owner.id, &w.owner.pins).is_err());
    let e = w.o.set_permission(&w.owner.sk, w.owner.dev, [0x99; 16], Perm::Read).unwrap();
    assert!(w.o.check(&e, &w.owner.id, &w.owner.pins).is_err());

    // A member who joins later replays the log and reaches the same tree: the item added while
    // the writer had `edit` stays, the one written while it was `read` stays ignored, although
    // the newcomer opens every entry only after its own grant arrives (deferred).
    let mut r = rng();
    let newcomer = who(9);
    let secret = InviteSecret::generate(&mut r).unwrap();
    let card = secret.verify_join(&tcore_space::invite::JoinRequest {
        space: SPACE,
        card: newcomer.sk.card().encode().to_vec(),
        mac: secret.join_mac(&SPACE, &newcomer.sk.card()),
    });
    let add = w.o.add_member(&w.owner.sk, w.owner.dev, &card.unwrap(), None, &mut r).unwrap();
    w.put(add).unwrap();
    let mut late = SpaceState::new(
        SPACE,
        w.owner.sk.account(),
        w.owner.sk.public_key(),
        newcomer.sk.account(),
    );
    late.expect_kind(Some(SpaceKind::Folder));
    let mut pins = Pins::new();
    late.apply_all(&w.log, &newcomer.id, &mut pins).unwrap();
    let mut seen: Vec<String> = late.children(None).into_iter().map(|(_, n)| n).collect();
    seen.sort();
    assert_eq!(seen, ["one.txt", "three.txt"]);
    assert_eq!(late.to_snapshot(), {
        let mut again = SpaceState::from_snapshot(&late.to_snapshot()).unwrap();
        again.set_head_floor(0);
        again.to_snapshot()
    });
}

#[test]
fn set_permission_in_an_album_is_invalid_and_album_members_cannot_carry_one() {
    let mut r = rng();
    let mut owner = who(1);
    let member = who(2);
    let (mut o, genesis) = SpaceState::genesis(SPACE, &owner.sk, owner.dev, &mut r).unwrap();
    o.apply(&genesis, &owner.id, &mut owner.pins).unwrap();
    assert_eq!(o.kind(), SpaceKind::Album);
    let card = member.sk.card();
    let with_perm = o.add_member_with(&owner.sk, owner.dev, &card, None, Some(Perm::Read), &mut r);
    assert!(matches!(
        o.check(&with_perm.unwrap(), &owner.id, &owner.pins),
        Err(SpaceError::Invalid { .. })
    ));
    let add = o.add_member(&owner.sk, owner.dev, &card, None, &mut r).unwrap();
    o.apply(&add, &owner.id, &mut owner.pins).unwrap();
    let set = o.set_permission(&owner.sk, owner.dev, card.account, Perm::Read).unwrap();
    assert!(matches!(o.check(&set, &owner.id, &owner.pins), Err(SpaceError::Invalid { .. })));
}

#[test]
fn a_genesis_of_another_kind_than_the_link_announced_is_refused() {
    let mut r = rng();
    let mut owner = who(1);
    let (mut o, folder) =
        SpaceState::genesis_of(SPACE, SpaceKind::Folder, &owner.sk, owner.dev, &mut r).unwrap();
    o.apply(&folder, &owner.id, &mut owner.pins).unwrap();
    let (_, album) = SpaceState::genesis(SPACE, &owner.sk, owner.dev, &mut r).unwrap();
    let m = who(2);
    for (expected, genesis, ok) in [
        (SpaceKind::Album, &folder, false),
        (SpaceKind::Folder, &album, false),
        (SpaceKind::Folder, &folder, true),
        (SpaceKind::Album, &album, true),
    ] {
        let mut s =
            SpaceState::new(SPACE, owner.sk.account(), owner.sk.public_key(), m.sk.account());
        s.expect_kind(Some(expected));
        let got = s.apply(genesis, &m.id, &mut Pins::new());
        assert_eq!(got.is_ok(), ok, "{expected:?}");
        if !ok {
            assert!(matches!(got, Err(SpaceError::Invalid { what: "space kind" })));
        }
    }
}

#[test]
fn security_families_hold_for_folders() {
    let mut w = World::new(&[None], 1 << 30);
    assert!(matches!(w.add_file(1, 1, None, "a.txt", 10), Applied::Done));
    // Forged entry (bad signature): refused, nothing changes.
    let mut e = w.by(1, Kind::TrashItem, &ItemRefBody { item: [1; 16] });
    e.signature[0] ^= 1;
    assert!(w.o.check(&e, &w.owner.id, &w.owner.pins).is_err());
    // Owner-only kinds from a member: refused.
    for kind in [Kind::RestoreItem, Kind::PurgeItem, Kind::SetInfo] {
        let e = w.by(1, kind, &ItemRefBody { item: [1; 16] });
        assert!(matches!(
            w.o.check(&e, &w.owner.id, &w.owner.pins),
            Err(SpaceError::NotAllowed { .. })
        ));
    }
    // Key substitution at the join: a card the invite's MAC does not cover is refused.
    let mut r = rng();
    let secret = InviteSecret::generate(&mut r).unwrap();
    let honest = who(5);
    let evil = who(6);
    let req = tcore_space::invite::JoinRequest {
        space: SPACE,
        card: evil.sk.card().encode().to_vec(),
        mac: secret.join_mac(&SPACE, &honest.sk.card()),
    };
    assert!(matches!(secret.verify_join(&req), Err(SpaceError::BadInvite)));
    // Rollback: a server head behind the verified one.
    let (seq, hash) = w.o.head().unwrap();
    assert!(matches!(w.o.check_server_head(Some(seq - 1), Some(hash)), Err(SpaceError::Rollback)));
    // A removed member can write nothing.
    let removed = w.members[0].0.sk.account();
    let rm = w.o.rotate(&w.owner.sk, w.owner.dev, Some(removed), &mut w.r).unwrap();
    let stale = w.by(1, Kind::TrashItem, &ItemRefBody { item: [1; 16] });
    w.put(rm).unwrap();
    assert!(matches!(
        w.o.check(&stale, &w.owner.id, &w.owner.pins),
        Err(SpaceError::BrokenChain { .. } | SpaceError::NotAllowed { .. })
    ));
    let (m, s) = &w.members[0];
    assert!(s.removed());
    let late = s.leave(&m.sk, m.dev).unwrap();
    assert!(matches!(
        w.o.check(&late, &w.owner.id, &w.owner.pins),
        Err(SpaceError::NotAllowed { .. })
    ));
}

#[test]
fn tree_rules_cycles_parents_names_depth() {
    let mut w = World::new(&[None], 1 << 30);
    assert!(matches!(w.add_dir(0, 1, None, "A"), Applied::Done));
    assert!(matches!(w.add_dir(1, 2, Some(1), "B"), Applied::Done));
    assert!(matches!(w.add_file(1, 3, Some(2), "f.txt", 10), Applied::Done));
    // Cycle: A into its own child B, B into itself.
    let mv = |item: u8, to: &str| EditBody {
        item: [item; 16],
        parent: Some(to.into()),
        ..EditBody::default()
    };
    assert!(ignored(&w.edit(1, &mv(1, &hex(&[2; 16])))));
    assert!(ignored(&w.edit(1, &mv(2, &hex(&[2; 16])))));
    // Into a file, a missing item, a bad id.
    assert!(ignored(&w.edit(1, &mv(2, &hex(&[3; 16])))));
    assert!(ignored(&w.edit(1, &mv(3, &hex(&[0x55; 16])))));
    assert!(ignored(&w.edit(1, &mv(3, "not hex"))));
    // Into a trashed folder (and into a folder below a trashed one).
    assert!(matches!(w.add_dir(1, 4, None, "Old"), Applied::Done));
    assert!(matches!(w.add_dir(1, 5, Some(4), "Inner"), Applied::Done));
    assert!(matches!(w.item_op(1, Kind::TrashItem, 4).unwrap(), Applied::Done));
    assert!(ignored(&w.edit(1, &mv(3, &hex(&[4; 16])))));
    assert!(ignored(&w.edit(1, &mv(3, &hex(&[5; 16])))));
    assert!(ignored(&w.add_file(1, 6, Some(5), "x", 1)));
    assert!(w.o.is_hidden(&[5; 16]));
    // A valid move to the root and a rename.
    assert!(matches!(w.edit(1, &mv(3, "")), Applied::Done));
    assert_eq!(w.o.parent_of(&[3; 16]), None);
    // Names.
    for bad in ["", ".", "..", "a/b", "a\0b", &"n".repeat(256)] {
        let e = EditBody { item: [3; 16], name: Some(bad.into()), ..EditBody::default() };
        assert!(ignored(&w.edit(1, &e)), "{bad:?}");
        assert!(ignored(&w.add_dir(1, 0x70, None, bad)), "{bad:?}");
    }
    // Item kinds and contents.
    let f = w.file(1, [0x71; 16], [0x72; 16], 1);
    for (kind, files) in [("dir", vec![f.clone()]), ("file", vec![]), ("photo", vec![f.clone()])] {
        let m = ItemManifest {
            item: [0x71; 16],
            kind: kind.into(),
            name: Some("k".into()),
            files: files.clone(),
            ..ItemManifest::default()
        };
        let e = w.by(1, Kind::AddItem, &m);
        assert!(ignored(&w.put(e).unwrap()), "{kind}");
    }
    let mut thumb = f.clone();
    thumb.role = FileRole::Thumb;
    let m = ItemManifest {
        item: [0x71; 16],
        kind: "file".into(),
        name: Some("k".into()),
        files: vec![f, thumb],
        ..ItemManifest::default()
    };
    let e = w.by(1, Kind::AddItem, &m);
    assert!(ignored(&w.put(e).unwrap()));
    // Depth: a chain of MAX_DEPTH folders, the next level is refused; a move that would push a
    // subtree past it too.
    let mut parent = None;
    for d in 0..MAX_DEPTH {
        let id = 0x80 + u8::try_from(d).unwrap();
        assert!(matches!(w.add_dir(0, id, parent, "d"), Applied::Done), "depth {d}");
        parent = Some(id);
    }
    assert!(ignored(&w.add_dir(0, 0x7f, parent, "deeper")));
    assert!(ignored(&w.edit(1, &mv(1, &hex(&[0x80 + 62; 16])))), "A has a child: too deep");
    assert!(matches!(w.edit(1, &mv(3, &hex(&[0x80 + 62; 16]))), Applied::Done));
}

#[test]
fn name_collisions_are_shown_apart_the_same_way_everywhere() {
    let mut w = World::new(&[None, None], 1 << 30);
    assert!(matches!(w.add_file(1, 1, None, "a.txt", 10), Applied::Done));
    assert!(matches!(w.add_file(2, 2, None, "A.TXT", 10), Applied::Done));
    assert!(matches!(w.add_file(2, 3, None, "a (2).txt", 10), Applied::Done));
    assert!(matches!(w.add_dir(0, 4, None, "a.txt"), Applied::Done));
    let shown = w.o.children(None);
    for (_, s) in &w.members {
        assert_eq!(s.children(None), shown);
    }
    let name = |w: &World, i: u8| w.o.display_name(&[i; 16]).unwrap();
    assert_eq!(name(&w, 1), "a.txt");
    assert_eq!(name(&w, 2), "A (3).TXT", "(2) is another item's real name");
    assert_eq!(name(&w, 3), "a (2).txt", "a real name keeps itself");
    assert_eq!(name(&w, 4), "a.txt (2)", "a folder gets the number at the end");
    // Renaming the first away gives the name to the next one.
    let e = EditBody { item: [1; 16], name: Some("z.txt".into()), ..EditBody::default() };
    let before = w.o.items()[&[2; 16]].changed_seq;
    assert!(matches!(w.edit(1, &e), Applied::Done));
    assert_eq!(name(&w, 2), "A.TXT");
    assert!(w.o.items()[&[2; 16]].changed_seq > before, "its shown name changed: in the feed");
}

#[test]
fn a_stale_base_has_no_effect_and_versions_go_to_history() {
    let mut w = World::new(&[None, None], 1 << 30);
    assert!(matches!(w.add_file(1, 1, None, "doc.txt", 100), Applied::Done));
    let v1 = hex(&[1 ^ 0x80; 16]);
    let new_version = |w: &mut World, who: usize, fid: u8, base: Option<String>| {
        let f = w.file(who, [1; 16], [fid; 16], 120);
        EditBody {
            item: [1; 16],
            files: vec![f],
            base,
            modified_ms: Some(2),
            ..EditBody::default()
        }
    };
    // Both members start from v1; the first one wins, the second one's base is stale.
    let a = new_version(&mut w, 1, 0x21, Some(v1.clone()));
    let b = new_version(&mut w, 2, 0x22, Some(v1.clone()));
    assert!(matches!(w.edit(1, &a), Applied::Done));
    assert!(matches!(
        w.edit(2, &b),
        Applied::Ignored(SpaceError::NotAllowed { what: "stale base" })
    ));
    // Without a base: ignored too.
    let c = new_version(&mut w, 2, 0x23, None);
    assert!(ignored(&w.edit(2, &c)));
    let it = &w.o.items()[&[1; 16]];
    assert_eq!(it.manifest.files[0].file_id, [0x21; 16]);
    assert_eq!(it.history.len(), 1);
    assert_eq!(it.history[0].file_id, [1 ^ 0x80; 16]);
    assert_eq!(it.manifest.modified_ms, Some(2));
    // A version of a folder is invalid.
    assert!(matches!(w.add_dir(0, 2, None, "D"), Applied::Done));
    let f = w.file(0, [2; 16], [0x24; 16], 1);
    let e = EditBody {
        item: [2; 16],
        files: vec![f],
        base: Some(String::new()),
        ..EditBody::default()
    };
    assert!(ignored(&w.edit(0, &e)));
}

#[test]
fn history_and_trash_count_against_the_limit() {
    let mut w = World::new(&[None], 1000);
    assert!(matches!(w.add_file(1, 1, None, "a", 400), Applied::Done));
    let base = hex(&[1 ^ 0x80; 16]);
    let f = w.file(1, [1; 16], [0x31; 16], 400);
    let e = EditBody { item: [1; 16], files: vec![f], base: Some(base), ..EditBody::default() };
    assert!(matches!(w.edit(1, &e), Applied::Done));
    assert_eq!(w.o.contributed_bytes(), 800, "the old version still counts");
    assert!(matches!(w.item_op(1, Kind::TrashItem, 1).unwrap(), Applied::Done));
    assert_eq!(w.o.contributed_bytes(), 800, "trashed items still count");
    assert!(matches!(
        w.add_file(1, 2, None, "b", 300),
        Applied::Ignored(SpaceError::NotAllowed { .. })
    ));
}

#[test]
fn trash_restore_purge_of_a_folder_and_the_change_feed() {
    let mut w = World::new(&[None], 1 << 30);
    assert!(matches!(w.add_dir(0, 1, None, "A"), Applied::Done));
    assert!(matches!(w.add_dir(1, 2, Some(1), "B"), Applied::Done));
    assert!(matches!(w.add_file(1, 3, Some(2), "f", 1), Applied::Done));
    let anchor = w.o.head_seq();
    let (up, del) = w.o.changes_since(0);
    assert_eq!(up.len(), 3);
    assert!(del.is_empty());
    assert_eq!(w.o.changes_since(anchor), (vec![], vec![]));
    // Trash A: A, B and f leave the feed's view.
    assert!(matches!(w.item_op(1, Kind::TrashItem, 1).unwrap(), Applied::Done));
    let (up, mut del) = w.o.changes_since(anchor);
    del.sort_unstable();
    assert!(up.is_empty());
    assert_eq!(del, [[1; 16], [2; 16], [3; 16]]);
    assert!(w.o.children(None).is_empty());
    assert_eq!(w.o.trashed(), [[1; 16]]);
    // The member cannot restore; the owner can, and everything comes back.
    assert!(w.item_op(1, Kind::RestoreItem, 1).is_err());
    let anchor = w.o.head_seq();
    assert!(matches!(w.item_op(0, Kind::RestoreItem, 1).unwrap(), Applied::Done));
    let (mut up, del) = w.o.changes_since(anchor);
    up.sort_unstable();
    assert_eq!(up, [[1; 16], [2; 16], [3; 16]]);
    assert!(del.is_empty());
    // A trashed child whose folder went to the trash afterwards comes back at the root.
    assert!(matches!(w.item_op(1, Kind::TrashItem, 3).unwrap(), Applied::Done));
    assert!(matches!(w.item_op(1, Kind::TrashItem, 1).unwrap(), Applied::Done));
    assert!(matches!(w.item_op(0, Kind::RestoreItem, 3).unwrap(), Applied::Done));
    assert_eq!(w.o.parent_of(&[3; 16]), None);
    assert_eq!(w.names(None), ["f"]);
    // Purge A: A and B are gone for good, with tombstones in the feed; ids cannot come back.
    let anchor = w.o.head_seq();
    assert_eq!(w.o.subtree(&[1; 16]).len(), 2);
    assert!(matches!(w.item_op(0, Kind::PurgeItem, 1).unwrap(), Applied::Done));
    assert!(!w.o.items().contains_key(&[2; 16]));
    let (_, mut del) = w.o.changes_since(anchor);
    del.sort_unstable();
    assert_eq!(del, [[1; 16], [2; 16]]);
    assert!(ignored(&w.add_dir(0, 2, None, "again")));
    // The snapshot keeps all of it.
    let back = SpaceState::from_snapshot(&w.o.to_snapshot()).unwrap();
    assert_eq!(back.changes_since(anchor), w.o.changes_since(anchor));
    assert_eq!(back.kind(), SpaceKind::Folder);
}
