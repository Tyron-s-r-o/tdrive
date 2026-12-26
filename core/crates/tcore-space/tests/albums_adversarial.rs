// SPDX-License-Identifier: Apache-2.0
//! Adversarial tests of the shared-album verifier (written independently of the code), through the
//! crate's public API only, as a member's or a server's own code would use it.
//!
//! - a malicious member: entries the server lets through (right chain position, own signature)
//!   must never stop the album for everyone — wrong key versions, forged manifests, sizes that
//!   overflow, owner-only kinds, approving itself or an accomplice;
//! - a malicious server: replaying an old approval, forks and rollbacks after a restart (the
//!   stored log is the floor), old signed heads, grants and file keys moved between members,
//!   albums, items and versions;
//! - robustness: mutated and huge inputs never panic and never change the state on error; a
//!   long log replays in linear time.
#![allow(clippy::many_single_char_names, clippy::too_many_lines, clippy::cast_possible_truncation)]

use std::panic::{AssertUnwindSafe, catch_unwind};

use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_crypto::{FileKey, IdentityKeyPair, MasterKey};
use tcore_space::body::{
    self, EditBody, FileEntry, FileRole, Grant, InfoBody, ItemManifest, ItemRefBody, MemberBody,
    RotateBody, SegmentEntry,
};
use tcore_space::entry::{Entry, Header, Kind, SignedHead};
use tcore_space::identity::{AccountSigningKey, IdentityCard};
use tcore_space::invite::{InviteLink, InviteSecret};
use tcore_space::state::{Applied, Pins, SpaceState};
use tcore_space::{SpaceError, SpaceId, names};

struct Who {
    mk: MasterKey,
    sk: AccountSigningKey,
    id: IdentityKeyPair,
    pins: Pins,
    dev: [u8; 16],
}

fn who(seed: u8) -> Who {
    let mk = MasterKey::from_bytes([seed; 32]);
    let sk = AccountSigningKey::derive(&mk, [seed; 16]);
    let id = mk.identity();
    Who { mk, sk, id, pins: Pins::new(), dev: [seed ^ 0xff; 16] }
}

fn rng() -> DeterministicRandom {
    DeterministicRandom::new(b"albums adversarial")
}

const SPACE: SpaceId = [0x5a; 16];
const ALL_KINDS: [Kind; 12] = [
    Kind::Genesis,
    Kind::AddMember,
    Kind::RemoveMember,
    Kind::Rotate,
    Kind::Leave,
    Kind::Close,
    Kind::SetInfo,
    Kind::AddItem,
    Kind::EditItem,
    Kind::TrashItem,
    Kind::RestoreItem,
    Kind::PurgeItem,
];

/// An album of `owner` with `limit` bytes of contributions; the log so far.
fn album(owner: &mut Who, limit: u64, r: &mut DeterministicRandom) -> (SpaceState, Vec<Entry>) {
    let (mut o, genesis) = SpaceState::genesis(SPACE, &owner.sk, owner.dev, r).unwrap();
    o.apply(&genesis, &owner.id, &mut owner.pins).unwrap();
    let info = o
        .encrypted(
            Kind::SetInfo,
            &owner.sk,
            owner.dev,
            &InfoBody { title: "Album".into(), contribution_limit: limit, owner_ref: None },
            r,
        )
        .unwrap();
    o.apply(&info, &owner.id, &mut owner.pins).unwrap();
    (o, vec![genesis, info])
}

/// The owner adds `member`; returns the member's verified state.
fn add(
    o: &mut SpaceState,
    log: &mut Vec<Entry>,
    owner: &mut Who,
    member: &mut Who,
    r: &mut DeterministicRandom,
) -> SpaceState {
    let e = o.add_member(&owner.sk, owner.dev, &member.sk.card(), None, r).unwrap();
    o.apply(&e, &owner.id, &mut owner.pins).unwrap();
    log.push(e);
    let mut m =
        SpaceState::new(SPACE, owner.sk.account(), owner.sk.public_key(), member.sk.account());
    m.apply_all(log, &member.id, &mut member.pins).unwrap();
    m
}

fn file(
    state: &SpaceState,
    item: &[u8; 16],
    fid: [u8; 16],
    name: String,
    size: u64,
    r: &mut DeterministicRandom,
) -> FileEntry {
    let key = FileKey::generate(r).unwrap();
    let (kv, wrapped) = state.wrap_file_key(item, &fid, &key, r).unwrap();
    FileEntry {
        role: FileRole::Original,
        file_id: fid,
        size,
        mime: Some("image/jpeg".into()),
        block_size: 1 << 20,
        segment_blocks: 8,
        segments: vec![SegmentEntry { name, sha256: [1; 32], size }],
        kv,
        key: wrapped,
    }
}

fn manifest(item: [u8; 16], files: Vec<FileEntry>) -> ItemManifest {
    ItemManifest {
        item,
        kind: "photo".into(),
        taken_ms: Some(1_700_000_000_000),
        loc: None,
        caption: None,
        name: None,
        width: None,
        height: None,
        files,
        from: None,
        ..ItemManifest::default()
    }
}

/// What a device shows of an album: enough to tell whether anything changed.
fn fingerprint(s: &SpaceState) -> String {
    format!(
        "{:?} v{} closed={} removed={} members={:?} items={:?} info={:?} ignored={} deferred={}",
        s.head(),
        s.key_version(),
        s.closed(),
        s.removed(),
        s.members().iter().map(|(a, m)| (a[0], m.active)).collect::<Vec<_>>(),
        s.items()
            .iter()
            .map(|(i, it)| (i[0], it.trashed, it.manifest.files.len(), it.history.len()))
            .collect::<Vec<_>>(),
        s.info(),
        s.ignored(),
        s.deferred(),
    )
}

/// A header on the head of `state`, as a member that writes its own bytes would build it.
fn header_on(state: &SpaceState, kind: Kind, author: &Who, subject: [u8; 16], v: u32) -> Header {
    Header {
        kind,
        space: state.space(),
        seq: state.next_seq(),
        key_version: v,
        author: author.sk.account(),
        device: author.dev,
        subject,
        prev_hash: state.head().map_or([0; 32], |(_, h)| h),
    }
}

/// An encrypted entry with a free key version in the header, encrypted under the key of
/// `encrypt_v` (which the author holds).
fn raw_encrypted<T: serde::Serialize>(
    state: &SpaceState,
    kind: Kind,
    author: &Who,
    header_v: u32,
    encrypt_v: u32,
    value: &T,
    r: &mut DeterministicRandom,
) -> Entry {
    let h = header_on(state, kind, author, [0; 16], header_v);
    let key = state.key(encrypt_v).expect("the author holds this version");
    let ct = body::encrypt(&h, key, &body::to_json(value).unwrap(), r).unwrap();
    Entry::sign(h, ct, &author.sk).unwrap()
}

// ---------------------------------------------------------------------------------------------
// A malicious member
// ---------------------------------------------------------------------------------------------

/// The server checks an entry's chain position, its author and the signature, but it does not
/// know the album's key version. A member can therefore get an entry with any key version into
/// the log. That entry must be skipped like every other invalid member entry
/// (`Applied::Ignored`), never refused: a refused entry in the middle of the chain stops the
/// album on every device for good — the owner could then neither remove that member nor close
/// the album.
#[test]
fn adversarial_member_entry_with_a_wrong_key_version_cannot_stop_the_album() {
    let mut r = rng();
    let (mut owner, mut member) = (who(1), who(2));
    let (mut o, mut log) = album(&mut owner, 1 << 20, &mut r);
    let mut m = add(&mut o, &mut log, &mut owner, &mut member, &mut r);
    let item = [7; 16];
    let f = file(&m, &item, [8; 16], names::inbox_segment(&[8; 16], 0), 100, &mut r);

    for (kind, wrong) in [
        (Kind::AddItem, 5u32),
        (Kind::AddItem, u32::MAX),
        (Kind::EditItem, 1),
        (Kind::TrashItem, 9),
    ] {
        let e = match kind {
            Kind::AddItem => {
                raw_encrypted(&m, kind, &member, wrong, 0, &manifest(item, vec![f.clone()]), &mut r)
            }
            Kind::EditItem => raw_encrypted(
                &m,
                kind,
                &member,
                wrong,
                0,
                &EditBody {
                    item,
                    caption: Some("x".into()),
                    taken_ms: None,
                    loc: None,
                    files: vec![],
                    ..EditBody::default()
                },
                &mut r,
            ),
            _ => raw_encrypted(&m, kind, &member, wrong, 0, &ItemRefBody { item }, &mut r),
        };
        // Every device takes it into the chain without effect and goes on.
        for (state, id, pins) in
            [(&mut o, &owner.id, &mut owner.pins), (&mut m, &member.id, &mut member.pins)]
        {
            let before = state.items().len();
            let applied = state.apply(&e, id, pins);
            assert!(
                matches!(applied, Ok(Applied::Ignored(_))),
                "{kind:?} with key version {wrong}: {applied:?}"
            );
            assert_eq!(state.items().len(), before);
        }
    }
    // The owner still writes, and can remove that member.
    let ok = o
        .encrypted(
            Kind::AddItem,
            &owner.sk,
            owner.dev,
            &manifest(
                [9; 16],
                vec![file(&o, &[9; 16], [3; 16], names::segment(&[3; 16], 0), 10, &mut r)],
            ),
            &mut r,
        )
        .unwrap();
    assert_eq!(o.apply(&ok, &owner.id, &mut owner.pins), Ok(Applied::Done));
    assert_eq!(m.apply(&ok, &member.id, &mut member.pins), Ok(Applied::Done));
    let rm = o.rotate(&owner.sk, owner.dev, Some(member.sk.account()), &mut r).unwrap();
    o.apply(&rm, &owner.id, &mut owner.pins).unwrap();
    assert!(!o.members()[&member.sk.account()].active);
}

/// The same for a leave: the server takes the member out as soon as it accepts the entry, so
/// the devices must accept it whatever key version its header carries.
#[test]
fn adversarial_leave_with_any_key_version_is_a_leave() {
    for v in [0u32, 1, 77, u32::MAX] {
        let mut r = rng();
        let (mut owner, mut member) = (who(1), who(2));
        let (mut o, mut log) = album(&mut owner, 0, &mut r);
        let m = add(&mut o, &mut log, &mut owner, &mut member, &mut r);
        let h = header_on(&m, Kind::Leave, &member, member.sk.account(), v);
        let leave = Entry::sign(h, b"{}".to_vec(), &member.sk).unwrap();
        assert_eq!(o.apply(&leave, &owner.id, &mut owner.pins), Ok(Applied::Done), "version {v}");
        assert!(!o.members()[&member.sk.account()].active);
        assert!(o.needs_rotation());
        // The owner rotates and the album goes on.
        let rot = o.rotate(&owner.sk, owner.dev, None, &mut r).unwrap();
        o.apply(&rot, &owner.id, &mut owner.pins).unwrap();
        assert_eq!(o.key_version(), 1);
    }
}

/// Whatever a member can sign on the right chain position (the only things the server checks
/// for it: album, sequence, previous hash, author, device, signature, not an owner-only kind,
/// no subject on item kinds): the verifier never returns an error for it. An error would be a
/// permanent stop for every device.
#[test]
fn adversarial_nothing_a_member_can_get_past_the_server_stops_the_verifier() {
    let mut r = rng();
    let (mut owner, mut member) = (who(1), who(2));
    let (mut o, mut log) = album(&mut owner, 1 << 20, &mut r);
    let mut m = add(&mut o, &mut log, &mut owner, &mut member, &mut r);
    let item = [7; 16];
    let good = file(&m, &item, [8; 16], names::inbox_segment(&[8; 16], 0), 100, &mut r);
    let mut bodies: Vec<Vec<u8>> = vec![
        vec![],
        vec![0; 39],
        vec![0; 40],
        vec![0xff; 4096],
        b"{}".to_vec(),
        b"null".to_vec(),
        "[".repeat(100_000).into_bytes(),
        vec![b'9'; 200_000],
    ];
    // Well-encrypted bodies of every shape, valid or not.
    let h = header_on(&m, Kind::AddItem, &member, [0; 16], 0);
    let key = m.key(0).unwrap().clone();
    for json in [
        body::to_json(&manifest(item, vec![good.clone()])).unwrap(),
        b"{\"item\":\"zz\"}".to_vec(),
        b"{\"item\":1e999}".to_vec(),
        "{\"a\":".repeat(5_000).into_bytes(),
        vec![b' '; 200_000],
    ] {
        bodies.push(body::encrypt(&h, &key, &json, &mut r).unwrap());
    }
    let mut accepted = 0;
    for kind in [Kind::AddItem, Kind::EditItem, Kind::TrashItem] {
        for v in [0u32, 1, u32::MAX] {
            for b in &bodies {
                let h = header_on(&m, kind, &member, [0; 16], v);
                let e = Entry::sign(h, b.clone(), &member.sk).unwrap();
                let wire = Entry::decode(&e.encode()).unwrap();
                let got = catch_unwind(AssertUnwindSafe(|| {
                    let a = o.apply(&wire, &owner.id, &mut owner.pins);
                    let b = m.apply(&wire, &member.id, &mut member.pins);
                    (a, b)
                }))
                .expect("no panic");
                assert!(got.0.is_ok() && got.1.is_ok(), "{kind:?} v{v} len {}: {got:?}", b.len());
                assert_eq!(o.head(), m.head());
                accepted += 1;
            }
        }
    }
    assert!(accepted > 100);
    // Both devices still agree on the album and it still works.
    assert_eq!(fingerprint(&o).split("members").nth(1), fingerprint(&m).split("members").nth(1));
    let rm = o.rotate(&owner.sk, owner.dev, Some(member.sk.account()), &mut r).unwrap();
    assert!(o.apply(&rm, &owner.id, &mut owner.pins).is_ok());
}

/// Owner-only kinds signed by a member (a server that lets them through): every device refuses
/// them and nothing changes. This is how a member would approve itself or an accomplice, close
/// the album, rotate the key to itself or purge the owner's photos.
#[test]
fn adversarial_member_cannot_write_owner_kinds_or_approve_anyone() {
    let mut r = rng();
    let (mut owner, mut member, mut friend) = (who(1), who(2), who(3));
    let (mut o, mut log) = album(&mut owner, 1 << 20, &mut r);
    let m = add(&mut o, &mut log, &mut owner, &mut member, &mut r);
    let before = fingerprint(&o);
    let key0 = m.key(0).unwrap().clone();

    // Approving an accomplice: the member seals the album key it holds to the accomplice.
    let card = friend.sk.card();
    let grant =
        Grant::seal(&SPACE, 0, &key0, card.account, &card.x25519, &member.sk.public_key(), &mut r)
            .unwrap();
    let add_body = body::to_json(&MemberBody {
        card: card.encode().to_vec(),
        grants: vec![grant],
        label: None,
        ..MemberBody::default()
    })
    .unwrap();
    let forged_add = Entry::sign(
        header_on(&m, Kind::AddMember, &member, card.account, 0),
        add_body.clone(),
        &member.sk,
    )
    .unwrap();
    assert_eq!(
        o.apply(&forged_add, &owner.id, &mut owner.pins),
        Err(SpaceError::NotAllowed { what: "owner only" })
    );
    // The accomplice, reading the same log, does not take it either.
    let mut f = SpaceState::new(SPACE, owner.sk.account(), owner.sk.public_key(), card.account);
    f.apply_all(&log, &friend.id, &mut friend.pins).unwrap();
    assert!(f.apply(&forged_add, &friend.id, &mut friend.pins).is_err());
    assert!(f.key(0).is_none(), "no album key for the accomplice");

    // The same entry claiming the owner as author, signed by the member: a bad signature.
    let mut h = header_on(&m, Kind::AddMember, &member, card.account, 0);
    h.author = owner.sk.account();
    let mut as_owner = forged_add.clone();
    as_owner.header = h;
    assert_eq!(o.apply(&as_owner, &owner.id, &mut owner.pins), Err(SpaceError::BadSignature));

    // Every other owner-only kind.
    for kind in ALL_KINDS {
        if !kind.owner_only() || kind == Kind::AddMember {
            continue;
        }
        let v = u32::from(matches!(kind, Kind::RemoveMember | Kind::Rotate));
        let subject = if kind == Kind::RemoveMember { owner.sk.account() } else { [0; 16] };
        let h = header_on(&m, kind, &member, subject, v);
        let b = if kind.encrypted() {
            body::encrypt(&h, &key0, b"{\"item\":\"07070707070707070707070707070707\"}", &mut r)
                .unwrap()
        } else {
            body::to_json(&RotateBody { grants: vec![] }).unwrap()
        };
        let e = Entry::sign(h, b, &member.sk).unwrap();
        let got = o.apply(&e, &owner.id, &mut owner.pins);
        assert!(got.is_err(), "{kind:?}: {got:?}");
    }
    assert_eq!(fingerprint(&o), before, "nothing changed");
}

/// A member's manifest is a claim: names outside the inbox, the signed head, another key
/// version, an owner's attribution, sizes that overflow the limit arithmetic — all without
/// effect and without a panic.
#[test]
fn adversarial_forged_member_manifests_have_no_effect() {
    let mut r = rng();
    let (mut owner, mut member) = (who(1), who(2));
    let (mut o, mut log) = album(&mut owner, 10_000, &mut r);
    let m = add(&mut o, &mut log, &mut owner, &mut member, &mut r);
    // The owner's photo, to aim at.
    let own_item = [0x11; 16];
    let own_name = names::segment(&[0x22; 16], 0);
    let own = o
        .encrypted(
            Kind::AddItem,
            &owner.sk,
            owner.dev,
            &manifest(
                own_item,
                vec![file(&o, &own_item, [0x22; 16], own_name.clone(), 500, &mut r)],
            ),
            &mut r,
        )
        .unwrap();
    o.apply(&own, &owner.id, &mut owner.pins).unwrap();
    let mut m = m;
    m.apply(&own, &member.id, &mut member.pins).unwrap();

    let item = [7; 16];
    let fid = [8; 16];
    let inbox = names::inbox_segment(&fid, 0);
    let with = |name: &str, size: u64, m: &SpaceState, r: &mut DeterministicRandom| {
        file(m, &item, fid, name.to_owned(), size, r)
    };
    let mut cases: Vec<(&str, ItemManifest)> = Vec::new();
    for name in [
        own_name.as_str(),
        "head",
        "inbox/head",
        "../blobs/aa/bb",
        "inbox/../c-22222222222222222222222222222222.s0",
        "/etc/passwd",
        "inbox/c-08080808080808080808080808080808.s0/../../x",
        "inbox/c-08080808080808080808080808080808.s00",
        "inbox/C-08080808080808080808080808080808.s0",
        "inbox/c-08080808080808080808080808080808.s0\0",
        "",
    ] {
        cases.push(("object name", manifest(item, vec![with(name, 100, &m, &mut r)])));
    }
    let mut other_version = with(&inbox, 100, &m, &mut r);
    other_version.kv = 3;
    cases.push(("key version of the file", manifest(item, vec![other_version])));
    let mut no_segments = with(&inbox, 100, &m, &mut r);
    no_segments.segments.clear();
    cases.push(("no segments", manifest(item, vec![no_segments])));
    let mut attributed = manifest(item, vec![with(&inbox, 100, &m, &mut r)]);
    attributed.from = Some("11".repeat(16));
    cases.push(("attribution", attributed));
    cases.push(("over the limit", manifest(item, vec![with(&inbox, 10_001, &m, &mut r)])));
    cases.push(("the owner's item id", manifest(own_item, vec![with(&inbox, 100, &m, &mut r)])));
    // Two segments whose sizes overflow u64 when added.
    let mut wraps = with(&inbox, u64::MAX, &m, &mut r);
    wraps.segments.push(SegmentEntry {
        name: names::inbox_segment(&fid, 1),
        sha256: [2; 32],
        size: u64::MAX,
    });
    cases.push(("sizes that overflow", manifest(item, vec![wraps])));

    for (what, mf) in cases {
        let e = m.encrypted(Kind::AddItem, &member.sk, member.dev, &mf, &mut r).unwrap();
        let got = catch_unwind(AssertUnwindSafe(|| o.apply(&e, &owner.id, &mut owner.pins)))
            .unwrap_or_else(|_| panic!("{what}: the verifier panicked"));
        assert!(matches!(got, Ok(Applied::Ignored(_))), "{what}: {got:?}");
        m.apply(&e, &member.id, &mut member.pins).unwrap();
        assert_eq!(o.items().len(), 1, "{what}");
        assert_eq!(o.contributed_bytes(), 0, "{what}");
    }
    // An edit cannot point the owner's photo at the owner's own folder, another version or
    // past the limit either; the owner's file stays.
    for (what, f) in [
        ("album folder", with(&own_name, 10, &m, &mut r)),
        ("over the limit", with(&inbox, 10_001, &m, &mut r)),
    ] {
        let edit = EditBody {
            item: own_item,
            caption: None,
            taken_ms: None,
            loc: None,
            files: vec![f],
            ..EditBody::default()
        };
        let e = m.encrypted(Kind::EditItem, &member.sk, member.dev, &edit, &mut r).unwrap();
        let got = o.apply(&e, &owner.id, &mut owner.pins);
        assert!(matches!(got, Ok(Applied::Ignored(_))), "{what}: {got:?}");
        m.apply(&e, &member.id, &mut member.pins).unwrap();
        assert_eq!(o.items()[&own_item].manifest.files[0].segments[0].name, own_name);
    }
    // Purge and restore are the owner's.
    for kind in [Kind::PurgeItem, Kind::RestoreItem, Kind::SetInfo] {
        let e = raw_encrypted(&m, kind, &member, 0, 0, &ItemRefBody { item: own_item }, &mut r);
        assert!(o.apply(&e, &owner.id, &mut owner.pins).is_err(), "{kind:?}");
    }
    assert!(o.items().contains_key(&own_item));
}

/// A member who left or was removed signs nothing any more, even if the server lets it.
#[test]
fn adversarial_left_and_removed_members_cannot_write_or_read_new_keys() {
    let mut r = rng();
    let (mut owner, mut leaver, mut removed) = (who(1), who(2), who(3));
    let (mut o, mut log) = album(&mut owner, 1 << 20, &mut r);
    let mut l = add(&mut o, &mut log, &mut owner, &mut leaver, &mut r);
    let mut x = add(&mut o, &mut log, &mut owner, &mut removed, &mut r);
    l.apply(log.last().unwrap(), &leaver.id, &mut leaver.pins).unwrap();

    let leave = l.leave(&leaver.sk, leaver.dev).unwrap();
    o.apply(&leave, &owner.id, &mut owner.pins).unwrap();
    l.apply(&leave, &leaver.id, &mut leaver.pins).unwrap();
    x.apply(&leave, &removed.id, &mut removed.pins).unwrap();
    assert!(l.removed());
    // The leaver writes on: not a member.
    let again =
        raw_encrypted(&l, Kind::TrashItem, &leaver, 0, 0, &ItemRefBody { item: [1; 16] }, &mut r);
    assert_eq!(
        o.apply(&again, &owner.id, &mut owner.pins),
        Err(SpaceError::NotAllowed { what: "author is not a member" })
    );
    // A second leave, or leaving for someone else, is refused.
    let h = header_on(&o, Kind::Leave, &leaver, leaver.sk.account(), 0);
    let twice = Entry::sign(h, b"{}".to_vec(), &leaver.sk).unwrap();
    assert!(o.apply(&twice, &owner.id, &mut owner.pins).is_err());
    let h = header_on(&o, Kind::Leave, &removed, owner.sk.account(), 0);
    let for_owner = Entry::sign(h, b"{}".to_vec(), &removed.sk).unwrap();
    assert!(o.apply(&for_owner, &owner.id, &mut owner.pins).is_err());

    // The owner removes the other member: a new key version neither of them gets.
    let rm = o.rotate(&owner.sk, owner.dev, Some(removed.sk.account()), &mut r).unwrap();
    o.apply(&rm, &owner.id, &mut owner.pins).unwrap();
    x.apply(&rm, &removed.id, &mut removed.pins).unwrap();
    l.apply(&rm, &leaver.id, &mut leaver.pins).unwrap();
    assert_eq!(o.key_version(), 1);
    assert!(x.removed() && x.key(1).is_none() && l.key(1).is_none());
    let grants: RotateBody = body::from_json(&rm.body).unwrap();
    assert_eq!(grants.grants.len(), 1, "only the owner is left");
    for g in &grants.grants {
        assert!(g.open(&SPACE, &removed.id, &owner.sk.public_key()).is_err());
        assert!(g.open(&SPACE, &leaver.id, &owner.sk.public_key()).is_err());
    }
    // A new item is unreadable to both.
    let item = [9; 16];
    let e = o
        .encrypted(
            Kind::AddItem,
            &owner.sk,
            owner.dev,
            &manifest(
                item,
                vec![file(&o, &item, [4; 16], names::segment(&[4; 16], 0), 10, &mut r)],
            ),
            &mut r,
        )
        .unwrap();
    o.apply(&e, &owner.id, &mut owner.pins).unwrap();
    for (s, id, pins) in
        [(&mut x, &removed.id, &mut removed.pins), (&mut l, &leaver.id, &mut leaver.pins)]
    {
        assert_eq!(s.apply(&e, id, pins), Ok(Applied::Deferred));
        assert!(!s.items().contains_key(&item));
    }
    // And a removed member's entry is refused by everyone.
    let late = Entry::sign(
        header_on(&o, Kind::Leave, &removed, removed.sk.account(), 1),
        b"{}".to_vec(),
        &removed.sk,
    )
    .unwrap();
    assert!(o.apply(&late, &owner.id, &mut owner.pins).is_err());
}

// ---------------------------------------------------------------------------------------------
// A malicious server
// ---------------------------------------------------------------------------------------------

/// The owner removed a member. The server replays the owner's old approval of that member (a
/// validly signed entry) at the head, in the same album or in another album of the owner: it
/// does not chain, so nobody takes it and the album key stays where it is.
#[test]
fn adversarial_replaying_an_old_approval_is_refused() {
    let mut r = rng();
    let (mut owner, mut member, mut third) = (who(1), who(2), who(3));
    let (mut o, mut log) = album(&mut owner, 0, &mut r);
    let _ = add(&mut o, &mut log, &mut owner, &mut member, &mut r);
    let old_approval = log.last().unwrap().clone();
    let mut t = add(&mut o, &mut log, &mut owner, &mut third, &mut r);
    let rm = o.rotate(&owner.sk, owner.dev, Some(member.sk.account()), &mut r).unwrap();
    o.apply(&rm, &owner.id, &mut owner.pins).unwrap();
    t.apply(&rm, &third.id, &mut third.pins).unwrap();
    let before = fingerprint(&t);

    // As it is.
    assert!(matches!(
        t.apply(&old_approval, &third.id, &mut third.pins),
        Err(SpaceError::BrokenChain { .. })
    ));
    // Moved to the head (the signature covers the position).
    let mut moved = old_approval.clone();
    moved.header.seq = t.next_seq();
    moved.header.prev_hash = t.head().unwrap().1;
    assert_eq!(t.apply(&moved, &third.id, &mut third.pins), Err(SpaceError::BadSignature));
    // With the new key version in the header.
    moved.header.key_version = 1;
    assert_eq!(t.apply(&moved, &third.id, &mut third.pins), Err(SpaceError::BadSignature));
    assert_eq!(fingerprint(&t), before);
    assert!(!t.members()[&member.sk.account()].active);

    // In another album of the same owner at the same position.
    let other: SpaceId = [0x77; 16];
    let (mut o2, g2) = SpaceState::genesis(other, &owner.sk, owner.dev, &mut r).unwrap();
    o2.apply(&g2, &owner.id, &mut owner.pins).unwrap();
    assert!(matches!(
        o2.apply(&old_approval, &owner.id, &mut owner.pins),
        Err(SpaceError::BrokenChain { what: "another album" })
    ));
    // The grant inside it does not open for another album, version, account or owner key.
    let b: MemberBody = body::from_json(&old_approval.body).unwrap();
    let g = &b.grants[0];
    assert!(g.open(&SPACE, &member.id, &owner.sk.public_key()).is_ok());
    assert!(g.open(&other, &member.id, &owner.sk.public_key()).is_err());
    assert!(g.open(&SPACE, &member.id, &third.sk.public_key()).is_err());
    assert!(g.open(&SPACE, &third.id, &owner.sk.public_key()).is_err());
    let mut v1 = g.clone();
    v1.v = 1;
    assert!(v1.open(&SPACE, &member.id, &owner.sk.public_key()).is_err());
    let mut for_third = g.clone();
    for_third.account = third.sk.account();
    assert!(for_third.open(&SPACE, &member.id, &owner.sk.public_key()).is_err());
}

/// What a device stored survives a restart: the state rebuilt from the stored bytes refuses a
/// fork (another entry at a position it has), a shorter log, a reordered one, and a server that
/// answers "nothing new" with a head below or beside its own.
#[test]
fn adversarial_fork_and_rollback_after_a_restart_are_refused() {
    let mut r = rng();
    let (mut owner, mut member) = (who(1), who(2));
    let (mut o, mut log) = album(&mut owner, 1 << 20, &mut r);
    let m = add(&mut o, &mut log, &mut owner, &mut member, &mut r);
    // Two futures from the same head: the owner's device writes A, then (as if the server had
    // hidden A from another of its devices) B at the same position.
    let item_a = [0xa; 16];
    let item_b = [0xb; 16];
    let a = o
        .encrypted(
            Kind::AddItem,
            &owner.sk,
            owner.dev,
            &manifest(
                item_a,
                vec![file(&o, &item_a, [1; 16], names::segment(&[1; 16], 0), 1, &mut r)],
            ),
            &mut r,
        )
        .unwrap();
    let b = o
        .encrypted(
            Kind::AddItem,
            &owner.sk,
            owner.dev,
            &manifest(
                item_b,
                vec![file(&o, &item_b, [2; 16], names::segment(&[2; 16], 0), 1, &mut r)],
            ),
            &mut r,
        )
        .unwrap();
    let mut on_a = o.clone();
    on_a.apply(&a, &owner.id, &mut owner.pins).unwrap();
    let a2 = on_a.close(&owner.sk, owner.dev).unwrap();

    // The member verified the A branch and stored it; the app restarts.
    let mut stored: Vec<Vec<u8>> = log.iter().map(Entry::encode).collect();
    stored.push(a.encode());
    drop(m);
    let restart = |pins: &mut Pins| {
        let mut s =
            SpaceState::new(SPACE, owner.sk.account(), owner.sk.public_key(), member.sk.account());
        for bytes in &stored {
            s.apply(&Entry::decode(bytes).unwrap(), &member.id, pins).unwrap();
        }
        s
    };
    let mut m = restart(&mut member.pins);
    assert!(m.items().contains_key(&item_a));
    let before = fingerprint(&m);

    // The fork: B where A is, then anything built on B.
    assert!(matches!(
        m.apply(&b, &member.id, &mut member.pins),
        Err(SpaceError::BrokenChain { .. })
    ));
    let mut on_b = o.clone();
    on_b.apply(&b, &owner.id, &mut owner.pins).unwrap();
    let b2 = on_b.close(&owner.sk, owner.dev).unwrap();
    assert!(matches!(
        m.apply(&b2, &member.id, &mut member.pins),
        Err(SpaceError::BrokenChain { what: "previous hash" })
    ));
    // Replays and gaps.
    assert!(m.apply(&a, &member.id, &mut member.pins).is_err());
    assert!(m.apply(&log[0], &member.id, &mut member.pins).is_err());
    let gap = {
        let mut far = on_a.clone();
        far.apply(&a2, &owner.id, &mut owner.pins).unwrap();
        a2.clone()
    };
    let mut skipping = restart(&mut member.pins);
    // (the entry after next: built on a head this device does not have)
    let mut ahead = gap.clone();
    ahead.header.seq += 1;
    assert!(skipping.apply(&ahead, &member.id, &mut member.pins).is_err());
    assert_eq!(fingerprint(&m), before);

    // "Nothing new", with a head that is not this device's.
    let (seq, hash) = m.head().unwrap();
    assert_eq!(m.check_server_head(Some(seq), Some(hash)), Ok(()));
    assert_eq!(m.check_server_head(Some(seq + 1), Some([9; 32])), Ok(()), "ahead: fetch on");
    for (s, h) in [
        (Some(seq - 1), Some(log.last().unwrap().hash())),
        (Some(seq), Some(b.hash())),
        (Some(0), Some(log[0].hash())),
        (None, None),
        (Some(seq), None),
    ] {
        assert_eq!(m.check_server_head(s, h), Err(SpaceError::Rollback), "{s:?}");
    }
}

/// The owner's signed head: an old one after a newer was accepted, one of the other branch, one
/// signed by a member, one for another album. The floor survives a restart when the device
/// stores it (`set_head_floor`).
#[test]
fn adversarial_signed_heads_cannot_be_replayed_or_forged() {
    let mut r = rng();
    let (mut owner, mut member) = (who(1), who(2));
    let (mut o, mut log) = album(&mut owner, 0, &mut r);
    let mut m = add(&mut o, &mut log, &mut owner, &mut member, &mut r);
    let (seq, hash) = m.head().unwrap();
    let old = SignedHead::sign(SPACE, seq - 1, log[log.len() - 2].hash(), 1_000, &owner.sk);
    let new = SignedHead::sign(SPACE, seq, hash, 2_000, &owner.sk);
    assert_eq!(m.check_signed_head(&old), Ok(false));
    assert_eq!(m.check_signed_head(&new), Ok(false));
    assert_eq!(m.check_signed_head(&old), Err(SpaceError::Rollback), "an older head again");
    // After a restart with the stored floor.
    let mut again =
        SpaceState::new(SPACE, owner.sk.account(), owner.sk.public_key(), member.sk.account());
    again.apply_all(&log, &member.id, &mut member.pins).unwrap();
    again.set_head_floor(m.head_floor());
    assert_eq!(again.check_signed_head(&old), Err(SpaceError::Rollback));
    assert_eq!(again.check_signed_head(&new), Ok(false));
    // A head naming an entry the server did not deliver: the device is behind (withheld).
    let ahead = SignedHead::sign(SPACE, seq + 3, [5; 32], 3_000, &owner.sk);
    assert_eq!(again.check_signed_head(&ahead), Ok(true));
    // A head beside the log.
    let beside = SignedHead::sign(SPACE, seq, [6; 32], 4_000, &owner.sk);
    assert_eq!(again.check_signed_head(&beside), Err(SpaceError::Rollback));
    // Signed by a member, or for another album, or with a changed field.
    let by_member = SignedHead::sign(SPACE, seq, hash, 5_000, &member.sk);
    assert_eq!(again.check_signed_head(&by_member), Err(SpaceError::BadSignature));
    let other = SignedHead::sign([1; 16], seq, hash, 5_000, &owner.sk);
    assert!(again.check_signed_head(&other).is_err());
    let mut bumped = new;
    bumped.issued_ms = 9_000;
    assert_eq!(again.check_signed_head(&bumped), Err(SpaceError::BadSignature));
    let mut bytes = new.encode();
    for i in 0..bytes.len() {
        bytes[i] ^= 1;
        let h = SignedHead::decode(&bytes).unwrap();
        assert!(again.check_signed_head(&h).is_err(), "byte {i}");
        bytes[i] ^= 1;
    }
    assert!(SignedHead::decode(&bytes[1..]).is_err());
}

/// Substituting keys when someone joins: a card with the server's keys for the member's
/// account fails the join MAC without the invite secret; an invite of another album of the same
/// owner does not vouch for this album; the owner's key in the link is what the member trusts.
#[test]
fn adversarial_keys_cannot_be_substituted_at_join_or_approval() {
    let mut r = rng();
    let (owner, member, server) = (who(1), who(2), who(9));
    let secret = InviteSecret::generate(&mut r).unwrap();
    let link = InviteLink {
        origin: "https://tydrive.eu".into(),
        space: SPACE,
        secret: secret.clone(),
        owner: owner.sk.account(),
        owner_key: owner.sk.public_key(),
    };
    let honest = link.join_request(&member.sk.card());
    assert_eq!(secret.verify_join(&honest).unwrap().account, member.sk.account());

    // The server's own keys under the member's account id (a card it can sign itself).
    let fake = AccountSigningKey::derive(&server.mk, member.sk.account()).card();
    assert_eq!(fake.account, member.sk.account());
    assert!(IdentityCard::decode(&fake.encode()).is_ok(), "self-signed cards always verify");
    let mut swapped = honest.clone();
    swapped.card = fake.encode().to_vec();
    assert_eq!(secret.verify_join(&swapped), Err(SpaceError::BadInvite));
    // Only half of the card replaced (the member's signing key, the server's X25519 key).
    let mut half = member.sk.card().encode();
    half[16..48].copy_from_slice(&fake.encode()[16..48]);
    let mut swapped = honest.clone();
    swapped.card = half.to_vec();
    assert!(secret.verify_join(&swapped).is_err());
    // A request made for another album with that album's invite, presented for this one.
    let other_space: SpaceId = [0x33; 16];
    let other_secret = InviteSecret::generate(&mut r).unwrap();
    let other_link =
        InviteLink { space: other_space, secret: other_secret.clone(), ..link.clone() };
    let mut cross = other_link.join_request(&fake);
    assert!(other_secret.verify_join(&cross).is_ok(), "valid where it was made");
    cross.space = SPACE;
    assert_eq!(other_secret.verify_join(&cross), Err(SpaceError::BadInvite));
    assert_eq!(secret.verify_join(&cross), Err(SpaceError::BadInvite));
    // The token the server sees gives it neither the MAC key nor the secret.
    let token = secret.token(&SPACE);
    let guess = InviteSecret::from_bytes(token);
    let forged = InviteLink { secret: guess, ..link.clone() }.join_request(&fake);
    assert_eq!(secret.verify_join(&forged), Err(SpaceError::BadInvite));

    // The other side: a genesis by the server's key for the owner's account is a key change
    // for the member who pinned the owner's key from the link.
    let imposter = AccountSigningKey::derive(&server.mk, owner.sk.account());
    let (_, fake_genesis) = SpaceState::genesis(SPACE, &imposter, [0; 16], &mut r).unwrap();
    let mut pins = Pins::new();
    let mut m = SpaceState::new(SPACE, link.owner, link.owner_key, member.sk.account());
    assert_eq!(
        m.apply(&fake_genesis, &member.id, &mut pins),
        Err(SpaceError::KeyChanged { account: owner.sk.account() })
    );
    assert!(m.head().is_none());
}

/// A wrapped file key is bound to its album, key version, item and file: the server cannot
/// make one item open with another's key by moving manifests' parts around.
#[test]
fn adversarial_file_keys_do_not_move_between_items_files_or_albums() {
    let mut r = rng();
    let mut owner = who(1);
    let (o, _) = album(&mut owner, 0, &mut r);
    let (item, fid) = ([1; 16], [2; 16]);
    let f = file(&o, &item, fid, names::segment(&fid, 0), 10, &mut r);
    assert!(o.file_key(&item, &f).is_ok());
    assert!(o.file_key(&[9; 16], &f).is_err(), "another item");
    let mut other_file = f.clone();
    other_file.file_id = [3; 16];
    assert!(o.file_key(&item, &other_file).is_err(), "another file id");
    let mut other_v = f.clone();
    other_v.kv = 1;
    assert!(matches!(o.file_key(&item, &other_v), Err(SpaceError::MissingKey { version: 1 })));
    let mut owner2 = who(1);
    let (mut o2, g) = SpaceState::genesis([0x66; 16], &owner2.sk, owner2.dev, &mut r).unwrap();
    o2.apply(&g, &owner2.id, &mut owner2.pins).unwrap();
    assert!(o2.file_key(&item, &f).is_err(), "another album");
}

// ---------------------------------------------------------------------------------------------
// Robustness
// ---------------------------------------------------------------------------------------------

/// Every single-bit change and every truncation of valid entries, cards, heads and pins:
/// decoding and applying never panic, and a refused entry changes nothing.
#[test]
fn adversarial_mutated_input_never_panics_and_never_half_applies() {
    let mut r = rng();
    let (mut owner, mut member) = (who(1), who(2));
    let (mut o, mut log) = album(&mut owner, 1 << 20, &mut r);
    let m = add(&mut o, &mut log, &mut owner, &mut member, &mut r);
    let item = [7; 16];
    let next = m
        .encrypted(
            Kind::AddItem,
            &member.sk,
            member.dev,
            &manifest(
                item,
                vec![file(&m, &item, [8; 16], names::inbox_segment(&[8; 16], 0), 10, &mut r)],
            ),
            &mut r,
        )
        .unwrap();
    let rot = o.rotate(&owner.sk, owner.dev, Some(member.sk.account()), &mut r).unwrap();
    let before = fingerprint(&o);
    let mut refused = 0u32;
    for good in [next.encode(), rot.encode()] {
        for i in 0..good.len() * 8 {
            let mut bytes = good.clone();
            bytes[i / 8] ^= 1 << (i % 8);
            let mut s = o.clone();
            let mut pins = owner.pins.clone();
            let got = catch_unwind(AssertUnwindSafe(|| {
                Entry::decode(&bytes).and_then(|e| s.apply(&e, &owner.id, &mut pins))
            }))
            .unwrap_or_else(|_| panic!("panic at bit {i}"));
            if got.is_err() {
                refused += 1;
                assert_eq!(fingerprint(&s), before, "bit {i} changed the state");
                assert_eq!(pins, owner.pins, "bit {i} changed the pins");
            } else {
                // Only a member's body can be damaged without an error: it is then ignored.
                assert!(matches!(got, Ok(Applied::Ignored(_))), "bit {i}: {got:?}");
                assert_eq!(s.items().len(), o.items().len());
            }
        }
        for cut in 0..good.len() {
            assert!(Entry::decode(&good[..cut]).is_err());
        }
        let mut longer = good.clone();
        longer.push(0);
        assert!(Entry::decode(&longer).is_err());
    }
    assert!(refused > 1000);

    let card = member.sk.card().encode();
    for i in 0..card.len() * 8 {
        let mut c = card;
        c[i / 8] ^= 1 << (i % 8);
        assert!(IdentityCard::decode(&c).is_err(), "card bit {i}");
    }
    assert!(IdentityCard::decode(&card[..143]).is_err());
    let pins = owner.pins.encode();
    assert_eq!(Pins::decode(&pins).unwrap(), owner.pins);
    assert!(Pins::decode(&pins[..pins.len() - 1]).is_err());
    let mut bad = pins.clone();
    bad[20] ^= 1;
    assert!(Pins::decode(&bad).is_err());
    for text in [
        "",
        "https://",
        "https://h/a/",
        "https://h/a/#",
        "https://h/a/AAAA#....",
        "http://evil.example/a/WlpaWlpaWlpaWlpaWlpaWg#x.y.z",
        "https://user@h/a/WlpaWlpaWlpaWlpaWlpaWg#a.b.c",
        &"https://h/a/".repeat(10_000),
        &format!("https://h/a/{}#{}", "A".repeat(100_000), ".".repeat(100_000)),
    ] {
        assert!(InviteLink::parse(text).is_err());
    }
}

/// Bodies as large as the format allows, deeply nested or with a hundred thousand elements:
/// refused or ignored in bounded time, no stack overflow.
#[test]
fn adversarial_huge_and_nested_bodies_are_bounded() {
    let mut r = rng();
    let (mut owner, mut member) = (who(1), who(2));
    let (mut o, mut log) = album(&mut owner, 1 << 20, &mut r);
    let m = add(&mut o, &mut log, &mut owner, &mut member, &mut r);
    let started = std::time::Instant::now();
    // Over the format's limit: never built, never decoded.
    let h = header_on(&m, Kind::AddItem, &member, [0; 16], 0);
    assert!(Entry::sign(h, vec![0; 256 * 1024 + 1], &member.sk).is_err());
    let mut wire = Entry::sign(h, vec![0; 16], &member.sk).unwrap().encode();
    wire[114..118].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(Entry::decode(&wire).is_err(), "a length field of 4 GiB allocates nothing");
    let key = m.key(0).unwrap().clone();
    let segment = "{\"name\":\"inbox/c-08080808080808080808080808080808.s0\",\"sha256\":\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\",\"size\":1}";
    let many = format!(
        "{{\"item\":\"07070707070707070707070707070707\",\"kind\":\"photo\",\"files\":[{{\"role\":\"original\",\"file_id\":\"08080808080808080808080808080808\",\"size\":1,\"block_size\":1,\"segment_blocks\":1,\"kv\":0,\"key\":\"AA\",\"segments\":[{}]}}]}}",
        vec![segment; 1_500].join(",")
    );
    for json in [
        "[".repeat(250_000),
        "{\"item\":".repeat(30_000),
        format!("{{\"item\":\"{}\"}}", "0".repeat(250_000)),
        format!("{{\"title\":\"{}\"}}", "\\u0000".repeat(40_000)),
        many,
    ] {
        assert!(json.len() < 256 * 1024 - 40);
        let ct = body::encrypt(&h, &key, json.as_bytes(), &mut r).unwrap();
        let e = Entry::sign(h, ct, &member.sk).unwrap();
        let mut s = o.clone();
        let got = s.apply(&e, &owner.id, &mut owner.pins.clone());
        assert!(matches!(got, Ok(Applied::Ignored(_) | Applied::Done)), "{got:?}");
    }
    // A clear body (membership kinds are the owner's; a member's leave carries no body).
    for json in ["[".repeat(250_000), "{\"grants\":".repeat(20_000)] {
        let h = header_on(&o, Kind::Rotate, &owner, [0; 16], 1);
        let e = Entry::sign(h, json.into_bytes(), &owner.sk).unwrap();
        assert!(o.clone().apply(&e, &owner.id, &mut owner.pins.clone()).is_err());
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
}

/// Replaying a long log is what every call of the apps does first (the list, each thumbnail).
/// Its cost must grow with the log, not with its square: 3,000 photos replay in well under the
/// time 600 take five times over… measured as a ratio so that slow machines do not matter.
#[test]
fn adversarial_replay_time_grows_linearly_with_the_log() {
    fn build(n: usize) -> (Vec<Entry>, Who) {
        let mut r = rng();
        let mut owner = who(1);
        let (mut o, mut log) = album(&mut owner, 0, &mut r);
        for i in 0..n {
            let mut item = [0u8; 16];
            item[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let mut fid = item;
            fid[15] = 1;
            let mut thumb = file(&o, &item, item, names::segment(&item, 0), 20_000, &mut r);
            thumb.role = FileRole::Thumb;
            let mf = manifest(
                item,
                vec![file(&o, &item, fid, names::segment(&fid, 0), 3 << 20, &mut r), thumb],
            );
            let e = o.encrypted(Kind::AddItem, &owner.sk, owner.dev, &mf, &mut r).unwrap();
            o.apply(&e, &owner.id, &mut owner.pins).unwrap();
            log.push(e);
        }
        (log, owner)
    }
    fn replay(log: &[Entry], owner: &Who) -> std::time::Duration {
        let started = std::time::Instant::now();
        let mut s =
            SpaceState::new(SPACE, owner.sk.account(), owner.sk.public_key(), owner.sk.account());
        let mut pins = Pins::new();
        s.apply_all(log, &owner.id, &mut pins).unwrap();
        assert_eq!(s.items().len(), log.len() - 2);
        started.elapsed()
    }
    let (small, owner) = build(600);
    let (large, _) = build(3_000);
    let t_small = replay(&small, &owner).max(replay(&small, &owner));
    let t_large = replay(&large, &owner).min(replay(&large, &owner));
    eprintln!("replay: 600 items {t_small:?}, 3000 items {t_large:?}");
    // Linear: 5×. Quadratic: 25×. The bound sits between with room for noise.
    assert!(
        t_large < t_small * 8,
        "replaying 3,000 items took {t_large:?}, 600 items {t_small:?}: more than linear"
    );
}

/// A new member's device holds every earlier entry back until its grants arrive, then opens
/// them in order. With a long history that must not take quadratic time either.
#[test]
fn adversarial_a_new_member_opens_a_long_history_in_linear_time() {
    fn joined(n: usize) -> std::time::Duration {
        let mut r = rng();
        let (mut owner, mut member) = (who(1), who(2));
        let (mut o, mut log) = album(&mut owner, 0, &mut r);
        for i in 0..n {
            let mut item = [0u8; 16];
            item[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let mf =
                manifest(item, vec![file(&o, &item, item, names::segment(&item, 0), 1, &mut r)]);
            let e = o.encrypted(Kind::AddItem, &owner.sk, owner.dev, &mf, &mut r).unwrap();
            o.apply(&e, &owner.id, &mut owner.pins).unwrap();
            log.push(e);
        }
        let e = o.add_member(&owner.sk, owner.dev, &member.sk.card(), None, &mut r).unwrap();
        log.push(e);
        let started = std::time::Instant::now();
        let mut m =
            SpaceState::new(SPACE, owner.sk.account(), owner.sk.public_key(), member.sk.account());
        m.apply_all(&log, &member.id, &mut member.pins).unwrap();
        assert_eq!((m.items().len(), m.deferred()), (n, 0));
        started.elapsed()
    }
    let t_small = joined(600).max(joined(600));
    let t_large = joined(3_000).min(joined(3_000));
    eprintln!("join: 600 items {t_small:?}, 3000 items {t_large:?}");
    assert!(t_large < t_small * 8, "joining at 3,000 items {t_large:?}, at 600 {t_small:?}");
}

/// The verifier applies an encrypted entry in place. Every way such an entry can be invalid on
/// the current state must leave the items and the album info exactly as they were — also when
/// the entry carries valid parts (a caption, files) next to the invalid one.
#[test]
fn adversarial_ignored_entries_change_nothing_at_all() {
    let mut r = rng();
    let (mut owner, mut member) = (who(1), who(2));
    let (mut o, mut log) = album(&mut owner, 5_000, &mut r);
    let mut m = add(&mut o, &mut log, &mut owner, &mut member, &mut r);
    let (kept, trashed, gone) = ([1; 16], [2; 16], [3; 16]);
    let mut both = |e: Entry, o: &mut SpaceState, m: &mut SpaceState| {
        o.apply(&e, &owner.id, &mut owner.pins).unwrap();
        m.apply(&e, &member.id, &mut member.pins).unwrap();
    };
    for (i, item) in [kept, trashed, gone].into_iter().enumerate() {
        let fid = [0x40 + i as u8; 16];
        let mf = manifest(item, vec![file(&o, &item, fid, names::segment(&fid, 0), 100, &mut r)]);
        let e = o.encrypted(Kind::AddItem, &owner.sk, owner.dev, &mf, &mut r).unwrap();
        both(e, &mut o, &mut m);
    }
    let e = o
        .encrypted(Kind::TrashItem, &owner.sk, owner.dev, &ItemRefBody { item: trashed }, &mut r)
        .unwrap();
    both(e, &mut o, &mut m);
    let e = o
        .encrypted(Kind::PurgeItem, &owner.sk, owner.dev, &ItemRefBody { item: gone }, &mut r)
        .unwrap();
    both(e, &mut o, &mut m);
    let deep = |s: &SpaceState| format!("{:?} {:?} {}", s.items(), s.info(), s.contributed_bytes());
    let before = deep(&o);

    let fid = [0x50; 16];
    let inbox = |m: &SpaceState, size: u64, r: &mut DeterministicRandom, item: &[u8; 16]| {
        file(m, item, fid, names::inbox_segment(&fid, 0), size, r)
    };
    let edit = |item, files| EditBody {
        item,
        caption: Some("changed".into()),
        taken_ms: Some(1),
        loc: Some(body::Location { lat: 1.0, lon: 2.0 }),
        files,
        ..EditBody::default()
    };
    let mut invalid: Vec<(&str, Entry)> = Vec::new();
    let mut push = |what, kind, value: &dyn erased::Json, r: &mut DeterministicRandom| {
        let h = header_on(&m, kind, &member, [0; 16], 0);
        let ct = body::encrypt(&h, m.key(0).unwrap(), &value.json(), r).unwrap();
        invalid.push((what, Entry::sign(h, ct, &member.sk).unwrap()));
    };
    push("edit of a purged item", Kind::EditItem, &edit(gone, vec![]), &mut r);
    push("edit of an unknown item", Kind::EditItem, &edit([9; 16], vec![]), &mut r);
    push(
        "edit of a trashed item",
        Kind::EditItem,
        &edit(trashed, vec![inbox(&m, 10, &mut r, &trashed)]),
        &mut r,
    );
    push(
        "edit over the limit",
        Kind::EditItem,
        &edit(kept, vec![inbox(&m, 5_001, &mut r, &kept)]),
        &mut r,
    );
    let mut outside = inbox(&m, 10, &mut r, &kept);
    outside.segments[0].name = names::segment(&[0x40; 16], 0);
    push("edit with a file outside the inbox", Kind::EditItem, &edit(kept, vec![outside]), &mut r);
    push("trash of a trashed item", Kind::TrashItem, &ItemRefBody { item: trashed }, &mut r);
    push("trash of a purged item", Kind::TrashItem, &ItemRefBody { item: gone }, &mut r);
    push(
        "add of an existing item",
        Kind::AddItem,
        &manifest(kept, vec![inbox(&m, 10, &mut r, &kept)]),
        &mut r,
    );
    push(
        "add over the limit",
        Kind::AddItem,
        &manifest([8; 16], vec![inbox(&m, 5_001, &mut r, &[8; 16])]),
        &mut r,
    );
    push("add with the wrong body", Kind::AddItem, &ItemRefBody { item: kept }, &mut r);
    push(
        "edit with the wrong body",
        Kind::EditItem,
        &InfoBody { title: "x".into(), contribution_limit: 1 << 40, owner_ref: None },
        &mut r,
    );

    for (what, e) in invalid {
        // Each on its own copy of the state, at the same position.
        let mut s = o.clone();
        let got = s.apply(&e, &owner.id, &mut owner.pins.clone());
        assert!(matches!(got, Ok(Applied::Ignored(_))), "{what}: {got:?}");
        assert_eq!(deep(&s), before, "{what} changed the album");
        assert_eq!(s.ignored(), o.ignored() + 1);
    }
    // The owner's own invalid entries too (restore of an item that is not in the trash, info
    // that does not parse).
    for (what, kind, json) in [
        (
            "restore of a live item",
            Kind::RestoreItem,
            body::to_json(&ItemRefBody { item: kept }).unwrap(),
        ),
        (
            "purge of a purged item",
            Kind::PurgeItem,
            body::to_json(&ItemRefBody { item: gone }).unwrap(),
        ),
        ("info without a title", Kind::SetInfo, b"{\"contribution_limit\":1}".to_vec()),
    ] {
        let h = header_on(&o, kind, &owner, [0; 16], 0);
        let ct = body::encrypt(&h, o.key(0).unwrap(), &json, &mut r).unwrap();
        let e = Entry::sign(h, ct, &owner.sk).unwrap();
        let mut s = o.clone();
        let got = s.apply(&e, &owner.id, &mut owner.pins.clone());
        assert!(matches!(got, Ok(Applied::Ignored(_))), "{what}: {got:?}");
        assert_eq!(deep(&s), before, "{what} changed the album");
    }
}

mod erased {
    /// A body of any type as JSON bytes.
    pub trait Json {
        fn json(&self) -> Vec<u8>;
    }
    impl<T: serde::Serialize> Json for T {
        fn json(&self) -> Vec<u8> {
            tcore_space::body::to_json(self).unwrap()
        }
    }
}

/// A device keeps the verified state between calls and across starts (sealed by the
/// app). A state restored from its snapshot must be the same state: the same view, the same
/// keys (it opens later entries and wraps file keys), the same deferred entries, the same
/// chain position — and garbage is refused, never a panic.
#[test]
fn a_state_restored_from_its_snapshot_is_the_same_state() {
    let mut r = rng();
    let (mut owner, mut member) = (who(1), who(2));
    let (mut o, mut log) = album(&mut owner, 1 << 30, &mut r);
    for i in 0..20u8 {
        let item = [i + 1; 16];
        let mf = manifest(item, vec![file(&o, &item, item, names::segment(&item, 0), 10, &mut r)]);
        let e = o.encrypted(Kind::AddItem, &owner.sk, owner.dev, &mf, &mut r).unwrap();
        o.apply(&e, &owner.id, &mut owner.pins).unwrap();
        log.push(e);
    }
    let trash = o
        .encrypted(Kind::TrashItem, &owner.sk, owner.dev, &ItemRefBody { item: [3; 16] }, &mut r)
        .unwrap();
    o.apply(&trash, &owner.id, &mut owner.pins).unwrap();
    log.push(trash);
    let m = add(&mut o, &mut log, &mut owner, &mut member, &mut r);
    // Owner, and a member whose earlier entries were deferred and then opened.
    for s in [&o, &m] {
        let back = SpaceState::from_snapshot(&s.to_snapshot()).unwrap();
        assert_eq!(fingerprint(&back), fingerprint(s));
        assert_eq!(back.to_snapshot(), s.to_snapshot());
        assert_eq!(back.head_floor(), s.head_floor());
    }
    // Both go on identically: an entry written after the snapshot applies on the restored one.
    let mut restored = SpaceState::from_snapshot(&m.to_snapshot()).unwrap();
    let mut live = m.clone();
    let item = [0x77; 16];
    let mf = manifest(item, vec![file(&o, &item, item, names::segment(&item, 0), 10, &mut r)]);
    let e = o.encrypted(Kind::AddItem, &owner.sk, owner.dev, &mf, &mut r).unwrap();
    let (mut p1, mut p2) = (member.pins.clone(), member.pins.clone());
    assert_eq!(live.apply(&e, &member.id, &mut p1).unwrap(), Applied::Done);
    assert_eq!(restored.apply(&e, &member.id, &mut p2).unwrap(), Applied::Done);
    assert_eq!(fingerprint(&live), fingerprint(&restored));
    let f = &restored.items()[&item].manifest.files[0];
    assert!(restored.file_key(&item, f).is_ok(), "the restored state holds the album key");
    // An entry that does not follow the snapshot's head is refused as before.
    assert!(restored.apply(&e, &member.id, &mut p2).is_err());
    // Garbage and cut snapshots are errors.
    let snap = o.to_snapshot();
    for bad in [&b""[..], b"{}", b"null", &snap[..snap.len() / 2], &snap[1..]] {
        assert!(SpaceState::from_snapshot(bad).is_err());
    }
    // Another version, older (without what this one keeps) or newer: replayed from the log.
    let snap = String::from_utf8(snap).unwrap();
    for other in ["\"v\":2", "\"v\":4"] {
        let tampered = snap.replacen("\"v\":3", other, 1);
        assert_ne!(tampered, snap);
        assert!(SpaceState::from_snapshot(tampered.as_bytes()).is_err());
    }
}
