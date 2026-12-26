// SPDX-License-Identifier: Apache-2.0
//! Security tests of the shared-album format (§5 R1–R5).
#![allow(clippy::many_single_char_names, clippy::float_cmp, clippy::too_many_lines)]

use tcore_crypto::rng::testing::DeterministicRandom;
use tcore_crypto::{FileKey, IdentityKeyPair, MasterKey};

use crate::body::{
    EditBody, FileEntry, FileRole, InfoBody, ItemManifest, ItemRefBody, SegmentEntry,
};
use crate::entry::{Entry, Kind, SignedHead};
use crate::identity::{AccountSigningKey, IdentityCard, label, safety_code};
use crate::invite::{InviteLink, InviteSecret};
use crate::names;
use crate::state::{Applied, Pins, SpaceState};
use crate::{SpaceError, SpaceId};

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
    DeterministicRandom::new(b"tcore-space tests")
}

const SPACE: SpaceId = [0x5a; 16];

/// Owner creates the album, sets a contribution limit, invites `member` through the link.
fn setup(
    owner: &mut Who,
    member: &mut Who,
    r: &mut DeterministicRandom,
) -> (SpaceState, SpaceState, Vec<Entry>) {
    let (mut o, genesis) = SpaceState::genesis(SPACE, &owner.sk, owner.dev, r).unwrap();
    o.apply(&genesis, &owner.id, &mut owner.pins).unwrap();
    let info = o
        .encrypted(
            Kind::SetInfo,
            &owner.sk,
            owner.dev,
            &InfoBody { title: "Thajsko".into(), contribution_limit: 1 << 20, owner_ref: None },
            r,
        )
        .unwrap();
    o.apply(&info, &owner.id, &mut owner.pins).unwrap();
    // Invite out of band; member joins with its card and the MAC.
    let secret = InviteSecret::generate(r).unwrap();
    let link = InviteLink {
        origin: "https://tydrive.eu".into(),
        space: SPACE,
        secret,
        owner: owner.sk.account(),
        owner_key: owner.sk.public_key(),
    };
    let parsed = InviteLink::parse(&link.to_url()).unwrap();
    let join = parsed.join_request(&member.sk.card());
    let card = link.secret.verify_join(&join).unwrap();
    let add = o.add_member(&owner.sk, owner.dev, &card, Some("kolega".into()), r).unwrap();
    o.apply(&add, &owner.id, &mut owner.pins).unwrap();
    let mut m = SpaceState::new(SPACE, parsed.owner, parsed.owner_key, member.sk.account());
    let log = vec![genesis, info, add];
    m.apply_all(&log, &member.id, &mut member.pins).unwrap();
    (o, m, log)
}

fn file(
    state: &SpaceState,
    item: &[u8; 16],
    fid: [u8; 16],
    key: &FileKey,
    inbox: bool,
    r: &mut DeterministicRandom,
) -> FileEntry {
    let (kv, wrapped) = state.wrap_file_key(item, &fid, key, r).unwrap();
    let name = if inbox { names::inbox_segment(&fid, 0) } else { names::segment(&fid, 0) };
    FileEntry {
        role: FileRole::Original,
        file_id: fid,
        size: 1000,
        mime: Some("image/jpeg".into()),
        block_size: 65536,
        segment_blocks: 64,
        segments: vec![SegmentEntry { name, sha256: [1; 32], size: 1048 }],
        kv,
        key: wrapped,
    }
}

fn manifest(item: [u8; 16], files: Vec<FileEntry>) -> ItemManifest {
    ItemManifest {
        item,
        kind: "photo".into(),
        taken_ms: Some(1_700_000_000_000),
        loc: Some(crate::body::Location { lat: 13.7, lon: 100.5 }),
        caption: None,
        name: Some("IMG_1.JPG".into()),
        width: None,
        height: None,
        files,
        from: None,
        ..ItemManifest::default()
    }
}

#[test]
fn labels_are_prefix_free() {
    for (i, a) in label::ALL.iter().enumerate() {
        for (j, b) in label::ALL.iter().enumerate() {
            assert!(i == j || !b.starts_with(a), "{a:?} / {b:?}");
        }
    }
    for a in label::ALL {
        for b in tcore_crypto::kdf::label::ALL {
            assert!(!a.starts_with(b) && !b.starts_with(a));
        }
    }
}

#[test]
fn signing_key_is_stable_and_card_verifies() {
    let a = who(1);
    let again = AccountSigningKey::derive(&MasterKey::from_bytes([1; 32]), [1; 16]);
    assert_eq!(a.sk.public_key(), again.public_key());
    let card = a.sk.card();
    assert_eq!(IdentityCard::decode(&card.encode()).unwrap(), card);
    let mut bad = card.encode();
    bad[20] ^= 1; // another X25519 key under the same signature
    assert!(IdentityCard::decode(&bad).is_err());
    let b = who(2).sk.card();
    let code = safety_code(&card, &b);
    assert_eq!(code.len(), 60);
    assert_eq!(code, safety_code(&b, &card));
    let _ = a.mk;
}

#[test]
fn owner_and_member_share_the_album_and_items_round_trip() {
    let (mut owner, mut member, mut r) = (who(1), who(2), rng());
    let (mut o, mut m, _) = setup(&mut owner, &mut member, &mut r);
    assert_eq!(m.info().title, "Thajsko");
    assert_eq!(o.key(0).unwrap().expose_secret(), m.key(0).unwrap().expose_secret());
    let item = [7; 16];
    let fk = FileKey::from_bytes([9; 32]);
    let add = o
        .encrypted(
            Kind::AddItem,
            &owner.sk,
            owner.dev,
            &manifest(item, vec![file(&o, &item, [3; 16], &fk, false, &mut r)]),
            &mut r,
        )
        .unwrap();
    o.apply(&add, &owner.id, &mut owner.pins).unwrap();
    m.apply(&add, &member.id, &mut member.pins).unwrap();
    let f = &m.items()[&item].manifest.files[0];
    assert!(m.file_key(&item, f).unwrap().ct_eq(&fk));
    assert_eq!(m.items()[&item].manifest.loc.unwrap().lat, 13.7);
    assert_eq!(o.head(), m.head());
}

#[test]
fn server_substituting_the_members_key_is_refused() {
    let (owner, member, mut r) = (who(1), who(2), rng());
    let evil = who(66);
    let secret = InviteSecret::generate(&mut r).unwrap();
    let link = InviteLink {
        origin: "https://x.eu".into(),
        space: SPACE,
        secret,
        owner: [1; 16],
        owner_key: owner.sk.public_key(),
    };
    let mut join = link.join_request(&member.sk.card());
    // The server replaces the card with its own (same account id) and keeps the MAC.
    let mut evil_card = evil.sk.card();
    evil_card.account = member.sk.account();
    join.card = evil_card.encode().to_vec();
    assert!(link.secret.verify_join(&join).is_err());
    // Or a valid card of its own account, MAC computed without the secret.
    let mut join2 = link.join_request(&evil.sk.card());
    join2.mac[0] ^= 1;
    assert_eq!(link.secret.verify_join(&join2), Err(SpaceError::BadInvite));
}

#[test]
fn server_substituting_the_owner_is_refused_by_the_member() {
    let (mut owner, mut member, mut r) = (who(1), who(2), rng());
    let (_, _, log) = setup(&mut owner, &mut member, &mut r);
    // A server-made album with its own "owner" key, presented to a member that pinned the real one.
    let mut evil = who(66);
    evil.sk = AccountSigningKey::derive(&MasterKey::from_bytes([66; 32]), [1; 16]);
    let (_, fake) = SpaceState::genesis(SPACE, &evil.sk, evil.dev, &mut r).unwrap();
    let mut m = SpaceState::new(SPACE, [1; 16], owner.sk.public_key(), [2; 16]);
    // Refused as a key change (a hard stop whose safety code a person compares).
    assert_eq!(
        m.apply(&fake, &member.id, &mut Pins::new()),
        Err(SpaceError::KeyChanged { account: [1; 16] })
    );
    // A genesis signed by nobody's card is still a bad signature.
    let mut broken = fake.clone();
    broken.signature[0] ^= 1;
    assert_eq!(m.apply(&broken, &member.id, &mut Pins::new()), Err(SpaceError::BadSignature));
    drop(log);
}

#[test]
fn changed_key_of_a_known_account_is_a_hard_stop() {
    let (mut owner, mut member, mut r) = (who(1), who(2), rng());
    let (o, _, _) = setup(&mut owner, &mut member, &mut r);
    // A second album: the "same" member account shows up with other keys (re-keyed by a server).
    let (mut o2, g2) = SpaceState::genesis([0x77; 16], &owner.sk, owner.dev, &mut r).unwrap();
    o2.apply(&g2, &owner.id, &mut owner.pins).unwrap();
    let other =
        AccountSigningKey::derive(&MasterKey::from_bytes([99; 32]), member.sk.account()).card();
    assert_eq!(
        owner.pins.check_only(&other),
        Err(SpaceError::KeyChanged { account: member.sk.account() })
    );
    let add = o2.add_member(&owner.sk, owner.dev, &other, None, &mut r).unwrap();
    assert_eq!(
        o2.apply(&add, &owner.id, &mut owner.pins),
        Err(SpaceError::KeyChanged { account: member.sk.account() })
    );
    drop(o);
}

#[test]
fn forged_entry_and_member_writing_owner_kinds_are_rejected() {
    let (mut owner, mut member, mut r) = (who(1), who(2), rng());
    let (o, mut m, _) = setup(&mut owner, &mut member, &mut r);
    let item = [7; 16];
    let fk = FileKey::from_bytes([9; 32]);
    let mut add = o
        .encrypted(
            Kind::AddItem,
            &owner.sk,
            owner.dev,
            &manifest(item, vec![file(&o, &item, [3; 16], &fk, false, &mut r)]),
            &mut r,
        )
        .unwrap();
    add.signature[5] ^= 1;
    assert_eq!(m.apply(&add, &member.id, &mut member.pins), Err(SpaceError::BadSignature));
    add.signature[5] ^= 1;
    add.body[30] ^= 1; // tampered ciphertext under a valid-looking header
    assert_eq!(m.apply(&add, &member.id, &mut member.pins), Err(SpaceError::BadSignature));
    // A member claiming to be the owner (author field) is caught by the signature.
    let mut forged =
        m.encrypted(Kind::SetInfo, &member.sk, member.dev, &InfoBody::default(), &mut r).unwrap();
    forged.header.author = owner.sk.account();
    assert_eq!(m.apply(&forged, &member.id, &mut member.pins), Err(SpaceError::BadSignature));
    // A member signing an owner-only kind as itself.
    let set =
        m.encrypted(Kind::SetInfo, &member.sk, member.dev, &InfoBody::default(), &mut r).unwrap();
    assert!(matches!(
        m.apply(&set, &member.id, &mut member.pins),
        Err(SpaceError::NotAllowed { .. })
    ));
    let rm = m.rotate(&member.sk, member.dev, Some(owner.sk.account()), &mut r).unwrap();
    assert!(m.apply(&rm, &member.id, &mut member.pins).is_err());
}

#[test]
fn rollback_replay_and_reorder_are_detected() {
    let (mut owner, mut member, mut r) = (who(1), who(2), rng());
    let (mut o, m, log) = setup(&mut owner, &mut member, &mut r);
    // Replay of an old entry at the head.
    let mut m2 = SpaceState::new(SPACE, [1; 16], owner.sk.public_key(), [2; 16]);
    m2.apply_all(&log, &member.id, &mut member.pins.clone()).unwrap();
    assert!(matches!(
        m2.apply(&log[1], &member.id, &mut member.pins),
        Err(SpaceError::BrokenChain { .. })
    ));
    // Reordered: skipping an entry.
    let mut m3 = SpaceState::new(SPACE, [1; 16], owner.sk.public_key(), [2; 16]);
    m3.apply(&log[0], &member.id, &mut member.pins.clone()).unwrap();
    assert!(matches!(
        m3.apply(&log[2], &member.id, &mut member.pins.clone()),
        Err(SpaceError::BrokenChain { .. })
    ));
    // Server reports a shorter or forked head.
    let (seq, hash) = m.head().unwrap();
    assert!(m.check_server_head(Some(seq), Some(hash)).is_ok());
    assert_eq!(m.check_server_head(Some(seq - 1), Some(log[1].hash())), Err(SpaceError::Rollback));
    assert_eq!(m.check_server_head(Some(seq), Some([0; 32])), Err(SpaceError::Rollback));
    assert_eq!(m.check_server_head(None, None), Err(SpaceError::Rollback));
    // Signed heads: newer head ahead → behind; an older signed head after a newer one → rollback.
    let h1 = SignedHead::sign(SPACE, seq, hash, 1000, &owner.sk);
    let mut m4 = SpaceState::new(SPACE, [1; 16], owner.sk.public_key(), [2; 16]);
    m4.apply_all(&log, &member.id, &mut member.pins.clone()).unwrap();
    assert_eq!(m4.check_signed_head(&h1), Ok(false));
    let e = o
        .encrypted(Kind::TrashItem, &owner.sk, owner.dev, &ItemRefBody { item: [0; 16] }, &mut r)
        .unwrap();
    let _ = &mut o;
    let h2 = SignedHead::sign(SPACE, seq + 1, e.hash(), 2000, &owner.sk);
    assert_eq!(m4.check_signed_head(&h2), Ok(true));
    assert_eq!(m4.check_signed_head(&h1), Err(SpaceError::Rollback));
    let forged = SignedHead::sign(SPACE, seq, [3; 32], 3000, &owner.sk);
    assert_eq!(m4.check_signed_head(&forged), Err(SpaceError::Rollback));
    let by_member = SignedHead::sign(SPACE, seq, hash, 4000, &member.sk);
    assert_eq!(m4.check_signed_head(&by_member), Err(SpaceError::BadSignature));
    // An entry of another album cannot be spliced in.
    let (_, other_genesis) = SpaceState::genesis([0x01; 16], &owner.sk, owner.dev, &mut r).unwrap();
    let mut m5 = SpaceState::new(SPACE, [1; 16], owner.sk.public_key(), [2; 16]);
    assert!(matches!(
        m5.apply(&other_genesis, &member.id, &mut Pins::new()),
        Err(SpaceError::BrokenChain { .. })
    ));
}

#[test]
fn removed_member_cannot_read_new_items_or_write() {
    let (mut owner, mut member, mut r) = (who(1), who(2), rng());
    let (mut o, mut m, _) = setup(&mut owner, &mut member, &mut r);
    let rm = o.rotate(&owner.sk, owner.dev, Some(member.sk.account()), &mut r).unwrap();
    o.apply(&rm, &owner.id, &mut owner.pins).unwrap();
    m.apply(&rm, &member.id, &mut member.pins).unwrap();
    assert!(m.removed());
    assert_eq!(o.key_version(), 1);
    assert!(m.key(1).is_none(), "the removed member never gets the new key");
    // New item under version 1.
    let item = [8; 16];
    let fk = FileKey::from_bytes([4; 32]);
    let add = o
        .encrypted(
            Kind::AddItem,
            &owner.sk,
            owner.dev,
            &manifest(item, vec![file(&o, &item, [5; 16], &fk, false, &mut r)]),
            &mut r,
        )
        .unwrap();
    o.apply(&add, &owner.id, &mut owner.pins).unwrap();
    assert_eq!(m.apply(&add, &member.id, &mut member.pins), Ok(Applied::Deferred));
    assert!(m.items().is_empty());
    // Even holding the bytes, it cannot unwrap the file key: the wrap is under key version 1.
    let f = &o.items()[&item].manifest.files[0];
    assert_eq!(m.file_key(&item, f).err(), Some(SpaceError::MissingKey { version: 1 }));
    // And its own entries are refused by everyone.
    let mut stale = SpaceState::new(SPACE, [1; 16], owner.sk.public_key(), [2; 16]);
    let _ = &mut stale;
    let write =
        o.encrypted(Kind::TrashItem, &owner.sk, owner.dev, &ItemRefBody { item }, &mut r).unwrap();
    let mut forged = write.clone();
    forged.header.author = member.sk.account();
    let forged = Entry::sign(forged.header, forged.body, &member.sk).unwrap();
    assert!(matches!(
        o.apply(&forged, &owner.id, &mut owner.pins),
        Err(SpaceError::NotAllowed { .. })
    ));
}

#[test]
fn owner_delete_propagates_and_members_trash_only() {
    let (mut owner, mut member, mut r) = (who(1), who(2), rng());
    let (mut o, mut m, _) = setup(&mut owner, &mut member, &mut r);
    let item = [7; 16];
    let fk = FileKey::from_bytes([9; 32]);
    let add = o
        .encrypted(
            Kind::AddItem,
            &owner.sk,
            owner.dev,
            &manifest(item, vec![file(&o, &item, [3; 16], &fk, false, &mut r)]),
            &mut r,
        )
        .unwrap();
    for (s, w) in [(&mut o, &mut owner), (&mut m, &mut member)] {
        s.apply(&add, &w.id, &mut w.pins).unwrap();
    }
    // Member deletes → album trash; cannot purge; owner restores.
    let trash = m
        .encrypted(Kind::TrashItem, &member.sk, member.dev, &ItemRefBody { item }, &mut r)
        .unwrap();
    o.apply(&trash, &owner.id, &mut owner.pins).unwrap();
    m.apply(&trash, &member.id, &mut member.pins).unwrap();
    assert!(m.items()[&item].trashed);
    let purge_by_member = m
        .encrypted(Kind::PurgeItem, &member.sk, member.dev, &ItemRefBody { item }, &mut r)
        .unwrap();
    assert!(matches!(
        o.apply(&purge_by_member, &owner.id, &mut owner.pins),
        Err(SpaceError::NotAllowed { .. })
    ));
    let restore = o
        .encrypted(Kind::RestoreItem, &owner.sk, owner.dev, &ItemRefBody { item }, &mut r)
        .unwrap();
    for (s, w) in [(&mut o, &mut owner), (&mut m, &mut member)] {
        s.apply(&restore, &w.id, &mut w.pins).unwrap();
    }
    assert!(!m.items()[&item].trashed);
    // Owner deletes the photo → gone for the member.
    let purge =
        o.encrypted(Kind::PurgeItem, &owner.sk, owner.dev, &ItemRefBody { item }, &mut r).unwrap();
    for (s, w) in [(&mut o, &mut owner), (&mut m, &mut member)] {
        s.apply(&purge, &w.id, &mut w.pins).unwrap();
    }
    assert!(m.items().is_empty());
    // Owner closes the album (account deleted) → nothing more.
    let close = o.close(&owner.sk, owner.dev).unwrap();
    m.apply(&close, &member.id, &mut member.pins).unwrap();
    assert!(m.closed());
}

#[test]
fn contributions_go_to_the_inbox_within_the_limit_and_edits_keep_history() {
    let (mut owner, mut member, mut r) = (who(1), who(2), rng());
    let (mut o, mut m, _) = setup(&mut owner, &mut member, &mut r);
    let item = [7; 16];
    let fk = FileKey::from_bytes([9; 32]);
    // A member may not point at the owner's hard-linked folder.
    let bad = m
        .encrypted(
            Kind::AddItem,
            &member.sk,
            member.dev,
            &manifest(item, vec![file(&m, &item, [3; 16], &fk, false, &mut r)]),
            &mut r,
        )
        .unwrap();
    assert!(matches!(
        m.check(&bad, &member.id, &member.pins),
        Ok(Applied::Ignored(SpaceError::NotAllowed { .. }))
    ));
    // Applied anyway (the server cannot read it): ignored on every device, the chain goes on.
    for (s, w) in [(&mut o, &mut owner), (&mut m, &mut member)] {
        assert!(matches!(s.apply(&bad, &w.id, &mut w.pins), Ok(Applied::Ignored(_))));
    }
    assert!(o.items().is_empty());
    let good = m
        .encrypted(
            Kind::AddItem,
            &member.sk,
            member.dev,
            &manifest(item, vec![file(&m, &item, [3; 16], &fk, true, &mut r)]),
            &mut r,
        )
        .unwrap();
    for (s, w) in [(&mut o, &mut owner), (&mut m, &mut member)] {
        assert_eq!(s.apply(&good, &w.id, &mut w.pins), Ok(Applied::Done));
    }
    assert_eq!(o.items()[&item].added_by, member.sk.account());
    assert_eq!(o.contributed_bytes(), 1048);
    // Over the limit (1 MiB): refused.
    let mut big = file(&m, &[8; 16], [4; 16], &fk, true, &mut r);
    big.segments[0].size = 2 << 20;
    let over = m
        .encrypted(Kind::AddItem, &member.sk, member.dev, &manifest([8; 16], vec![big]), &mut r)
        .unwrap();
    assert_eq!(
        o.check(&over, &owner.id, &owner.pins),
        Ok(Applied::Ignored(SpaceError::NotAllowed { what: "contribution limit" }))
    );
    // An edit of the owner's photo by the member: new version in the inbox, original kept.
    let oitem = [9; 16];
    let oadd = o
        .encrypted(
            Kind::AddItem,
            &owner.sk,
            owner.dev,
            &manifest(oitem, vec![file(&o, &oitem, [5; 16], &fk, false, &mut r)]),
            &mut r,
        )
        .unwrap();
    for (s, w) in [(&mut o, &mut owner), (&mut m, &mut member)] {
        s.apply(&oadd, &w.id, &mut w.pins).unwrap();
    }
    let edit = EditBody {
        item: oitem,
        caption: Some("pláž".into()),
        taken_ms: None,
        loc: None,
        files: vec![file(&m, &oitem, [6; 16], &fk, true, &mut r)],
        ..EditBody::default()
    };
    let e = m.encrypted(Kind::EditItem, &member.sk, member.dev, &edit, &mut r).unwrap();
    o.apply(&e, &owner.id, &mut owner.pins).unwrap();
    let it = &o.items()[&oitem];
    assert_eq!(it.history.len(), 1);
    assert_eq!(it.history[0].file_id, [5; 16]);
    assert_eq!(it.manifest.caption.as_deref(), Some("pláž"));
}

#[test]
fn concurrent_appends_conflict_on_the_chain() {
    let (mut owner, mut member, mut r) = (who(1), who(2), rng());
    let (mut o, mut m, _) = setup(&mut owner, &mut member, &mut r);
    let item = [7; 16];
    let fk = FileKey::from_bytes([9; 32]);
    let add = o
        .encrypted(
            Kind::AddItem,
            &owner.sk,
            owner.dev,
            &manifest(item, vec![file(&o, &item, [3; 16], &fk, false, &mut r)]),
            &mut r,
        )
        .unwrap();
    for (s, w) in [(&mut o, &mut owner), (&mut m, &mut member)] {
        s.apply(&add, &w.id, &mut w.pins).unwrap();
    }
    // Both write on the same head: the second one no longer continues the chain.
    let a =
        o.encrypted(Kind::PurgeItem, &owner.sk, owner.dev, &ItemRefBody { item }, &mut r).unwrap();
    let b = m
        .encrypted(
            Kind::EditItem,
            &member.sk,
            member.dev,
            &EditBody {
                item,
                caption: Some("x".into()),
                taken_ms: None,
                loc: None,
                files: vec![],
                ..EditBody::default()
            },
            &mut r,
        )
        .unwrap();
    o.apply(&a, &owner.id, &mut owner.pins).unwrap();
    assert!(matches!(o.apply(&b, &owner.id, &mut owner.pins), Err(SpaceError::BrokenChain { .. })));
    // The member rebuilds on the new head: the edit of a purged item is invalid, deterministically.
    m.apply(&a, &member.id, &mut member.pins).unwrap();
    let b2 = m
        .encrypted(
            Kind::EditItem,
            &member.sk,
            member.dev,
            &EditBody {
                item,
                caption: Some("x".into()),
                taken_ms: None,
                loc: None,
                files: vec![],
                ..EditBody::default()
            },
            &mut r,
        )
        .unwrap();
    assert!(matches!(o.apply(&b2, &owner.id, &mut owner.pins), Ok(Applied::Ignored(_))));
    assert!(matches!(m.apply(&b2, &member.id, &mut member.pins), Ok(Applied::Ignored(_))));
    assert_eq!(o.head(), m.head());
}

#[test]
fn invite_link_round_trip_and_rejects() {
    let mut r = rng();
    let link = InviteLink {
        origin: "https://tydrive.eu".into(),
        space: SPACE,
        secret: InviteSecret::generate(&mut r).unwrap(),
        owner: [1; 16],
        owner_key: who(1).sk.public_key(),
    };
    let url = link.to_url();
    let p = InviteLink::parse(&format!("  {}\n", url.as_str())).unwrap();
    assert_eq!(p.space, SPACE);
    assert_eq!(p.owner_key, link.owner_key);
    assert_eq!(p.secret.token_hash(&SPACE), link.secret.token_hash(&SPACE));
    assert_ne!(p.secret.token(&SPACE), *p.secret.expose_secret());
    let local = url.replace("https://tydrive.eu", "http://127.0.0.1:8080");
    assert_eq!(InviteLink::parse(&local).unwrap().origin, "http://127.0.0.1:8080");
    for bad in [
        "http://x/a/x#y",
        &url.replace("https://", "http://"),
        "https://x/p/AAAA#b",
        &url.replace('#', "#A"),
        &format!("{}.x", url.as_str()),
    ] {
        assert!(InviteLink::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn a_leave_asks_for_a_rotation_and_the_leaver_cannot_read_later_items() {
    let (mut owner, mut member) = (who(1), who(2));
    let mut r = rng();
    let (mut o, mut m, _) = setup(&mut owner, &mut member, &mut r);
    assert!(!o.needs_rotation());
    let leave = m.leave(&member.sk, member.dev).unwrap();
    o.apply(&leave, &owner.id, &mut owner.pins).unwrap();
    m.apply(&leave, &member.id, &mut member.pins).unwrap();
    assert!(o.needs_rotation(), "a leave without a rotation must be noticed");
    let rot = o.rotate(&owner.sk, owner.dev, None, &mut r).unwrap();
    o.apply(&rot, &owner.id, &mut owner.pins).unwrap();
    assert!(!o.needs_rotation());
    // The rotation grants only the owner: the leaver gets no new key.
    m.apply(&rot, &member.id, &mut member.pins).unwrap();
    assert!(o.key(1).is_some() && m.key(1).is_none());
}

#[test]
fn only_the_owner_names_a_contributor() {
    let (mut owner, mut member) = (who(1), who(2));
    let mut r = rng();
    let (mut o, mut m, _) = setup(&mut owner, &mut member, &mut r);
    let item = [0x31; 16];
    let mut man = manifest(
        item,
        vec![file(&m, &item, [0x41; 16], &FileKey::from_bytes([3; 32]), true, &mut r)],
    );
    man.from = Some("ab".repeat(16));
    let e = m.encrypted(Kind::AddItem, &member.sk, member.dev, &man, &mut r).unwrap();
    assert!(matches!(o.apply(&e, &owner.id, &mut owner.pins).unwrap(), Applied::Ignored(_)));
    m.apply(&e, &member.id, &mut member.pins).unwrap();
    // The owner's adopted item may carry it.
    let item2 = [0x32; 16];
    let mut own = manifest(
        item2,
        vec![file(&o, &item2, [0x42; 16], &FileKey::from_bytes([4; 32]), false, &mut r)],
    );
    own.from = Some(crate::text::hex(&member.sk.account()));
    let e = o.encrypted(Kind::AddItem, &owner.sk, owner.dev, &own, &mut r).unwrap();
    assert_eq!(o.apply(&e, &owner.id, &mut owner.pins).unwrap(), Applied::Done);
    assert_eq!(o.items()[&item2].manifest.from, own.from);
}
