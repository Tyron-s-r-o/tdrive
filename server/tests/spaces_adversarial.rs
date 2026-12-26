// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared albums on the server, adversarial tests written independently of the code.
//!
//! A malicious member with its own client against the real handlers and a throwaway local
//! `sshd` as the owner's box:
//!
//! - whatever the server accepts from a member replays on every device (an accepted entry that
//!   the verifier refuses would stop the album for good); owner-only kinds, other authors,
//!   devices and albums, approving itself are refused;
//! - a member that left or was removed, a viewer device and a stranger get nothing from any
//!   endpoint; expired invites cannot be used or approved; a removed member needs a new Allow;
//! - names and ids in every endpoint stay inside the album: nothing outside the inbox folder
//!   is created, changed or read, existing objects (also hard links of library files) are never
//!   overwritten, the owner's limit holds under parallel uploads;
//! - two devices of the owner allowing the same request at once: one entry, one member;
//! - malformed and oversized requests are client errors, never a 500.
//!
//! Tests skip with a message when the local `sshd` cannot start.

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::items_after_statements
)]

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use common::sshd::{LocalSshd, SshdOptions};
use common::*;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tcore_crypto::MasterKey;
use tcore_crypto::rng::OsRandom;
use tcore_space::body::{self, EditBody, InfoBody, ItemRefBody, MemberBody, RotateBody};
use tcore_space::entry::{Entry, Header, Kind, SignedHead};
use tcore_space::identity::AccountSigningKey;
use tcore_space::invite::{InviteLink, InviteSecret};
use tcore_space::names;
use tcore_space::state::{Pins, SpaceState};
use tdrive_server::Config;

const DIR: &str = "tdrive/acct/v1/spaces";

struct Person {
    user: User,
    sk: AccountSigningKey,
    mk: MasterKey,
    device: [u8; 16],
    pins: Pins,
}

impl Person {
    async fn new(server: &TestServer, name: &str) -> Self {
        let user = User::signup(
            server,
            &format!("{name}-{}@example.org", &uuid()[..8]),
            "space test passphrase",
        )
        .await;
        let account = tdrive_server::crypto::parse_uuid(&user.first.account_id).unwrap();
        let device = tdrive_server::crypto::parse_uuid(&user.first.device_id).unwrap();
        let mk = MasterKey::from_bytes(random());
        let sk = AccountSigningKey::derive(&mk, account);
        Self { user, sk, mk, device, pins: Pins::new() }
    }
    fn token(&self) -> &str {
        &self.user.first.token
    }
    fn account(&self) -> [u8; 16] {
        self.sk.account()
    }
}

fn base(c: &mut Config) {
    relaxed(c);
    c.shares.enabled = true;
    c.shares.public_url = Some("http://localhost:8723".into());
    c.shares.storage_allow_loopback = true;
    c.shares.sftp_connect_timeout_secs = 5;
}

fn start_sshd() -> Option<LocalSshd> {
    match LocalSshd::start_with(SshdOptions { sftp_in_root: true, ..SshdOptions::default() }) {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("SKIPPED: the local sshd cannot start here ({e})");
            None
        }
    }
}

fn sid(space: &[u8; 16]) -> String {
    b64(space)
}

async fn append_as(server: &TestServer, token: &str, space: &[u8; 16], e: &Entry) -> Resp {
    server
        .api()
        .post(
            &format!("/v1/spaces/{}/log", sid(space)),
            json!({"entry": b64(&e.encode())}),
            Some(token),
        )
        .await
}

async fn append(server: &TestServer, who: &Person, space: &[u8; 16], e: &Entry) -> Resp {
    append_as(server, who.token(), space, e).await
}

async fn whole_log(server: &TestServer, token: &str, space: &[u8; 16]) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    loop {
        let after = out.last().map_or(-1, |e| i64::try_from(e.header.seq).unwrap());
        let r = server
            .api()
            .get(&format!("/v1/spaces/{}/log?after={after}", sid(space)), Some(token))
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        let page: Vec<Entry> = r.body["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| Entry::decode(&unb64(e.as_str().unwrap())).unwrap())
            .collect();
        if page.is_empty() {
            return out;
        }
        out.extend(page);
    }
}

async fn raw(
    server: &TestServer,
    method: Method,
    path: &str,
    token: &str,
    body: Option<Vec<u8>>,
) -> (StatusCode, Vec<u8>) {
    let mut req = reqwest::Client::new()
        .request(method, format!("{}{path}", server.base))
        .header("tdrive-client", "macos/1.0.0")
        .bearer_auth(token);
    if let Some(b) = body {
        req = req.body(b);
    }
    let resp = req.send().await.unwrap();
    (resp.status(), resp.bytes().await.unwrap().to_vec())
}

async fn enable_box_key(server: &TestServer, sshd: &LocalSshd, owner: &Person) {
    let api = server.api();
    let ticket = reauth(server, owner.token(), &owner.user.password).await;
    let r = api
        .post(
            "/v1/spaces/box-key",
            json!({"reauth_ticket": ticket, "host": "127.0.0.1", "port": sshd.port, "username": sshd.user,
                   "spaces_dir": DIR, "host_key_fingerprint": sshd.host_fingerprint}),
            Some(owner.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    sshd.authorize(r.body["ssh_public_key"].as_str().unwrap());
    let probe: [u8; 32] = random();
    let name = format!("probe-{}", tdrive_server::crypto::hex(&random::<16>()));
    let dir = sshd.root.join(DIR);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(&name), probe).unwrap();
    let r = api
        .post(
            "/v1/spaces/box-key/verify",
            json!({"probe_name": name, "probe_sha256": b64(&sha256(&probe))}),
            Some(owner.token()),
        )
        .await;
    assert_eq!(r.body["ok"], true, "{:?}", r.body);
    std::fs::remove_file(dir.join(&name)).unwrap();
}

/// An album with the owner's box key and one member.
struct Album {
    owner: Person,
    member: Person,
    o: SpaceState,
    m: SpaceState,
    space: [u8; 16],
    secret: InviteSecret,
    invite: [u8; 16],
}

impl Album {
    fn link(&self) -> InviteLink {
        InviteLink {
            origin: "https://x.eu".into(),
            space: self.space,
            secret: self.secret.clone(),
            owner: self.owner.account(),
            owner_key: self.owner.sk.public_key(),
        }
    }
}

async fn ask_to_join(server: &TestServer, link: &InviteLink, who: &Person) -> Resp {
    let join = link.join_request(&who.sk.card());
    server
        .api()
        .post(
            "/v1/spaces/join",
            json!({"space_id": sid(&link.space), "token": b64(&link.secret.token(&link.space)),
                   "card": b64(&join.card), "mac": b64(&join.mac)}),
            Some(who.token()),
        )
        .await
}

async fn album_with_member(server: &TestServer, sshd: &LocalSshd, limit: i64) -> Album {
    let api = server.api();
    let mut owner = Person::new(server, "owner").await;
    let member = Person::new(server, "member").await;
    enable_box_key(server, sshd, &owner).await;
    let mut rng = OsRandom;
    let space: [u8; 16] = random();
    let (mut o, genesis) = SpaceState::genesis(space, &owner.sk, owner.device, &mut rng).unwrap();
    let r =
        api.post("/v1/spaces", json!({"entry": b64(&genesis.encode())}), Some(owner.token())).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    o.apply(&genesis, &owner.mk.identity(), &mut owner.pins).unwrap();
    let info = o
        .encrypted(
            Kind::SetInfo,
            &owner.sk,
            owner.device,
            &InfoBody {
                title: "A".into(),
                contribution_limit: u64::try_from(limit).unwrap(),
                owner_ref: None,
            },
            &mut rng,
        )
        .unwrap();
    assert_eq!(append(server, &owner, &space, &info).await.status, StatusCode::OK);
    o.apply(&info, &owner.mk.identity(), &mut owner.pins).unwrap();
    let r = api
        .send(
            Method::PATCH,
            &format!("/v1/spaces/{}", sid(&space)),
            Some(json!({"contribution_limit": limit})),
            Some(owner.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let secret = InviteSecret::generate(&mut rng).unwrap();
    let invite: [u8; 16] = random();
    let r = api
        .post(
            &format!("/v1/spaces/{}/invites", sid(&space)),
            json!({"invite_id": b64(&invite), "token_hash": b64(&secret.token_hash(&space)),
                   "expires_at": server.state.now() + 86_400}),
            Some(owner.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let m = SpaceState::new(space, owner.account(), owner.sk.public_key(), member.account());
    let mut a = Album { owner, member, o, m, space, secret, invite };
    assert_eq!(ask_to_join(server, &a.link(), &a.member).await.status, StatusCode::OK);
    let add =
        a.o.add_member(&a.owner.sk, a.owner.device, &a.member.sk.card(), None, &mut rng).unwrap();
    assert_eq!(append(server, &a.owner, &space, &add).await.status, StatusCode::OK);
    a.o.apply(&add, &a.owner.mk.identity(), &mut a.owner.pins).unwrap();
    let log = whole_log(server, a.member.token(), &space).await;
    a.m.apply_all(&log, &a.member.mk.identity(), &mut a.member.pins).unwrap();
    a
}

/// A header on the server's head, as a member writing its own bytes builds it.
fn header_on(state: &SpaceState, kind: Kind, who: &Person, subject: [u8; 16], v: u32) -> Header {
    Header {
        kind,
        space: state.space(),
        seq: state.next_seq(),
        key_version: v,
        author: who.account(),
        device: who.device,
        subject,
        prev_hash: state.head().map_or([0; 32], |(_, h)| h),
    }
}

/// Every file below `dir` with its size and hash.
fn tree(dir: &Path) -> BTreeMap<PathBuf, (u64, [u8; 32])> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let meta = std::fs::symlink_metadata(&p).unwrap();
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                let bytes = std::fs::read(&p).unwrap();
                out.insert(p, (bytes.len() as u64, sha256(&bytes)));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------

/// The server checks only what it can see of a member's entry (album, position, author, device,
/// signature, kind). Whatever it then accepts must replay on every device: an accepted entry
/// that the verifier refuses is a permanent stop of the album — the owner could then neither
/// remove that member nor close the album. Everything else a member tries is refused here.
#[tokio::test]
async fn adversarial_whatever_the_server_accepts_from_a_member_replays_on_every_device() {
    let Some(sshd) = start_sshd() else { return };
    let server = TestServer::start_with(base).await;
    let mut a = album_with_member(&server, &sshd, 1 << 20).await;
    let mut rng = OsRandom;
    let space = a.space;
    let (owner_id, member_id) = (a.owner.mk.identity(), a.member.mk.identity());
    let key0 = a.m.key(0).unwrap().clone();

    // --- refused outright ---------------------------------------------------------------------
    let stranger = Person::new(&server, "stranger").await;
    let accomplice = Person::new(&server, "accomplice").await;
    let item = [7u8; 16];
    let small = body::to_json(&ItemRefBody { item }).unwrap();
    let enc = |h: &Header, rng: &mut OsRandom| body::encrypt(h, &key0, &small, rng).unwrap();
    // Owner-only kinds, among them approving an accomplice (the album key the member holds,
    // sealed to the accomplice) and removing the owner.
    assert_eq!(ask_to_join(&server, &a.link(), &accomplice).await.status, StatusCode::OK);
    let card = accomplice.sk.card();
    let grant = body::Grant::seal(
        &space,
        0,
        &key0,
        card.account,
        &card.x25519,
        &a.member.sk.public_key(),
        &mut rng,
    )
    .unwrap();
    let approve = body::to_json(&MemberBody {
        card: card.encode().to_vec(),
        grants: vec![grant],
        label: None,
        ..MemberBody::default()
    })
    .unwrap();
    let rotate = body::to_json(&RotateBody { grants: vec![] }).unwrap();
    for (kind, subject, v, clear) in [
        (Kind::AddMember, card.account, 0, Some(approve.clone())),
        (Kind::AddMember, a.member.account(), 0, Some(approve)),
        (Kind::RemoveMember, a.owner.account(), 1, Some(rotate.clone())),
        (Kind::Rotate, [0; 16], 1, Some(rotate)),
        (Kind::Close, [0; 16], 0, Some(b"{}".to_vec())),
        (Kind::Genesis, a.member.account(), 0, Some(b"{}".to_vec())),
        (Kind::SetInfo, [0; 16], 0, None),
        (Kind::RestoreItem, [0; 16], 0, None),
        (Kind::PurgeItem, [0; 16], 0, None),
    ] {
        let h = header_on(&a.m, kind, &a.member, subject, v);
        let b = clear.unwrap_or_else(|| enc(&h, &mut rng));
        let e = Entry::sign(h, b, &a.member.sk).unwrap();
        let r = append(&server, &a.member, &space, &e).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{kind:?}: {:?}", r.body);
    }
    // Another author, device or album in the header; a subject on an item entry; a leave for
    // someone else; a signature by another key; the owner's signature replayed by the member.
    let good = header_on(&a.m, Kind::TrashItem, &a.member, [0; 16], 0);
    let mut other_device = good;
    other_device.device = [9; 16];
    let mut other_album = good;
    other_album.space = [8; 16];
    let mut with_subject = good;
    with_subject.subject = a.owner.account();
    for (what, h) in [("device", other_device), ("album", other_album), ("subject", with_subject)] {
        let e = Entry::sign(h, enc(&h, &mut rng), &a.member.sk).unwrap();
        let r = append(&server, &a.member, &space, &e).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{what}: {:?}", r.body);
    }
    let as_owner = header_on(&a.o, Kind::Close, &a.owner, [0; 16], 0);
    let e = Entry::sign(as_owner, b"{}".to_vec(), &a.owner.sk).unwrap();
    let r = append(&server, &a.member, &space, &e).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "the owner's entry sent by the member");
    let h = header_on(&a.m, Kind::Leave, &a.member, a.owner.account(), 0);
    let e = Entry::sign(h, b"{}".to_vec(), &a.member.sk).unwrap();
    assert_eq!(
        append(&server, &a.member, &space, &e).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let forger = AccountSigningKey::derive(&MasterKey::from_bytes(random()), a.member.account());
    let e = Entry::sign(good, enc(&good, &mut rng), &forger).unwrap();
    assert_eq!(
        append(&server, &a.member, &space, &e).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let mut flipped = Entry::sign(good, enc(&good, &mut rng), &a.member.sk).unwrap();
    flipped.body[30] ^= 1;
    assert_eq!(
        append(&server, &a.member, &space, &flipped).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    // A stranger and the accomplice (asked, never allowed) cannot write or read at all.
    for p in [&stranger, &accomplice] {
        let h = header_on(&a.m, Kind::TrashItem, p, [0; 16], 0);
        let e = Entry::sign(h, enc(&h, &mut rng), &p.sk).unwrap();
        assert_eq!(append(&server, p, &space, &e).await.status, StatusCode::NOT_FOUND);
        let r = server.api().get(&format!("/v1/spaces/{}/log", sid(&space)), Some(p.token())).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
    }
    assert_eq!(whole_log(&server, a.owner.token(), &space).await.len(), 3, "nothing was appended");

    // --- accepted: must replay ----------------------------------------------------------------
    let mut bodies: Vec<Vec<u8>> = vec![
        vec![],
        vec![0; 40],
        vec![0xff; 2048],
        b"{}".to_vec(),
        "[".repeat(100_000).into_bytes(),
    ];
    for json in [small.clone(), b"{\"item\":7}".to_vec(), "{\"a\":".repeat(2_000).into_bytes()] {
        let h = header_on(&a.m, Kind::AddItem, &a.member, [0; 16], 0);
        bodies.push(body::encrypt(&h, &key0, &json, &mut rng).unwrap());
    }
    let mut accepted = 0;
    for kind in [Kind::AddItem, Kind::EditItem, Kind::TrashItem] {
        for v in [0u32, 1, 7, u32::MAX] {
            for b in &bodies {
                let h = header_on(&a.m, kind, &a.member, [0; 16], v);
                let e = Entry::sign(h, b.clone(), &a.member.sk).unwrap();
                let r = append(&server, &a.member, &space, &e).await;
                if r.status != StatusCode::OK {
                    assert!(r.status.is_client_error(), "{kind:?} v{v}: {} {:?}", r.status, r.body);
                    continue;
                }
                accepted += 1;
                let on_owner = a.o.apply(&e, &owner_id, &mut a.owner.pins);
                let on_member = a.m.apply(&e, &member_id, &mut a.member.pins);
                assert!(
                    on_owner.is_ok() && on_member.is_ok(),
                    "the server accepted {kind:?} with key version {v} ({} body bytes) but the \
                     devices refuse it: {on_owner:?} / {on_member:?}",
                    b.len()
                );
            }
        }
    }
    assert!(accepted > 0);
    // A fresh device of the owner replays the server's log from the start.
    let log = whole_log(&server, a.owner.token(), &space).await;
    let mut fresh =
        SpaceState::new(space, a.owner.account(), a.owner.sk.public_key(), a.owner.account());
    fresh.apply_all(&log, &owner_id, &mut Pins::new()).unwrap();
    assert_eq!(fresh.head(), a.o.head());

    // A leave with a key version of the member's choosing: the server takes the member out, so
    // the devices must take the entry too. Then the owner still rotates and writes.
    let h = header_on(&a.m, Kind::Leave, &a.member, a.member.account(), 41);
    let leave = Entry::sign(h, b"{}".to_vec(), &a.member.sk).unwrap();
    let r = append(&server, &a.member, &space, &leave).await;
    if r.status == StatusCode::OK {
        let got = a.o.apply(&leave, &owner_id, &mut a.owner.pins);
        assert!(got.is_ok(), "the server accepted a leave the devices refuse: {got:?}");
        let r = server
            .api()
            .get(&format!("/v1/spaces/{}/log", sid(&space)), Some(a.member.token()))
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "left: no more reads");
    } else {
        assert!(r.status.is_client_error());
        let rm =
            a.o.rotate(&a.owner.sk, a.owner.device, Some(a.member.account()), &mut rng).unwrap();
        assert_eq!(append(&server, &a.owner, &space, &rm).await.status, StatusCode::OK);
        a.o.apply(&rm, &owner_id, &mut a.owner.pins).unwrap();
    }
    if a.o.needs_rotation() {
        let rot = a.o.rotate(&a.owner.sk, a.owner.device, None, &mut rng).unwrap();
        assert_eq!(append(&server, &a.owner, &space, &rot).await.status, StatusCode::OK);
        a.o.apply(&rot, &owner_id, &mut a.owner.pins).unwrap();
    }
    let close = a.o.close(&a.owner.sk, a.owner.device).unwrap();
    assert_eq!(append(&server, &a.owner, &space, &close).await.status, StatusCode::OK);
    let _ = (
        a.invite,
        EditBody {
            item,
            caption: None,
            taken_ms: None,
            loc: None,
            files: vec![],
            ..EditBody::default()
        },
    );
}

/// After a leave or a removal every endpoint answers as for a stranger; so does a paired viewer
/// device of a member. An expired invite can neither be used nor approved, and a removed
/// member's old link only makes a new request that waits for the owner again.
#[tokio::test]
async fn adversarial_left_removed_expired_and_viewer_get_nothing() {
    let Some(sshd) = start_sshd() else { return };
    let server = TestServer::start_with(base).await;
    let mut a = album_with_member(&server, &sshd, 1 << 20).await;
    let api = server.api();
    let mut rng = OsRandom;
    let space = a.space;
    let owner_id = a.owner.mk.identity();
    let s = sid(&space);
    // Something to read.
    let seg = names::segment(&random(), 0);
    let put = format!("/v1/spaces/{s}/inbox/{seg}");
    let (st, _) = raw(&server, Method::PUT, &put, a.member.token(), Some(vec![3; 100])).await;
    assert_eq!(st, StatusCode::CREATED);
    let get = format!("/v1/spaces/{s}/o/inbox/{seg}");
    assert_eq!(raw(&server, Method::GET, &get, a.member.token(), None).await.0, StatusCode::OK);

    let nothing_for = |token: String, what: &'static str| {
        let (server, s, get, put) = (&server, s.clone(), get.clone(), put.clone());
        async move {
            let api = server.api();
            for path in [
                format!("/v1/spaces/{s}/log"),
                format!("/v1/spaces/{s}/members"),
                format!("/v1/spaces/{s}/invites"),
                format!("/v1/spaces/{s}/joins"),
            ] {
                let r = api.get(&path, Some(&token)).await;
                assert_eq!(r.status, StatusCode::NOT_FOUND, "{what}: GET {path}");
            }
            let (st, _) = raw(server, Method::GET, &get, &token, None).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{what}: object read");
            let again = format!("{put}1");
            let (st, _) = raw(server, Method::PUT, &again, &token, Some(vec![1; 10])).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{what}: inbox write");
            let (st, _) = raw(server, Method::DELETE, &put, &token, None).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{what}: inbox delete");
            for (m, path, body) in [
                (Method::PATCH, format!("/v1/spaces/{s}"), json!({"contribution_limit": 1})),
                (Method::PUT, format!("/v1/spaces/{s}/head"), json!({"head": b64(&[0; 128])})),
                (Method::DELETE, format!("/v1/spaces/{s}"), Value::Null),
                (
                    Method::POST,
                    format!("/v1/spaces/{s}/invites"),
                    json!({"invite_id": b64(&random::<16>()), "token_hash": b64(&random::<32>()),
                           "expires_at": server.state.now() + 60}),
                ),
            ] {
                let body = (!body.is_null()).then_some(body);
                let r = api.send(m.clone(), &path, body, Some(&token)).await;
                assert_eq!(r.status, StatusCode::NOT_FOUND, "{what}: {m} {path}");
            }
            let r = api.get("/v1/spaces", Some(&token)).await;
            let listed = r.body["spaces"].as_array().map_or(0, Vec::len);
            assert_eq!(listed, 0, "{what}: the album is not listed");
        }
    };

    // A viewer device (a paired TV or browser) of the member: these routes do not exist for it.
    let viewer = a.member.user.login_viewer(&server, "other").await;
    for path in [format!("/v1/spaces/{s}/log"), "/v1/spaces".to_owned(), get.clone()] {
        let r = api.get(&path, Some(&viewer.token)).await;
        assert!(
            r.status == StatusCode::FORBIDDEN || r.status == StatusCode::NOT_FOUND,
            "a viewer device reads {path}: {}",
            r.status
        );
    }

    // A second member who will be removed.
    let mut second = Person::new(&server, "second").await;
    assert_eq!(ask_to_join(&server, &a.link(), &second).await.status, StatusCode::OK);
    let add =
        a.o.add_member(&a.owner.sk, a.owner.device, &second.sk.card(), None, &mut rng).unwrap();
    assert_eq!(append(&server, &a.owner, &space, &add).await.status, StatusCode::OK);
    a.o.apply(&add, &owner_id, &mut a.owner.pins).unwrap();
    a.m.apply(&add, &a.member.mk.identity(), &mut a.member.pins).unwrap();
    let mut m2 =
        SpaceState::new(space, a.owner.account(), a.owner.sk.public_key(), second.account());
    m2.apply_all(
        &whole_log(&server, second.token(), &space).await,
        &second.mk.identity(),
        &mut second.pins,
    )
    .unwrap();

    // The member leaves.
    let leave = a.m.leave(&a.member.sk, a.member.device).unwrap();
    assert_eq!(append(&server, &a.member, &space, &leave).await.status, StatusCode::OK);
    a.o.apply(&leave, &owner_id, &mut a.owner.pins).unwrap();
    m2.apply(&leave, &second.mk.identity(), &mut second.pins).unwrap();
    nothing_for(a.member.token().to_owned(), "left").await;
    // Its next entry (built on the right head) is refused too.
    let h = header_on(&a.o, Kind::TrashItem, &a.member, [0; 16], 0);
    let ct = body::encrypt(&h, a.m.key(0).unwrap(), b"{}", &mut rng).unwrap();
    let e = Entry::sign(h, ct, &a.member.sk).unwrap();
    assert_eq!(append(&server, &a.member, &space, &e).await.status, StatusCode::NOT_FOUND);

    // The owner removes the second member: refused from the next request on.
    let rm = a.o.rotate(&a.owner.sk, a.owner.device, Some(second.account()), &mut rng).unwrap();
    assert_eq!(append(&server, &a.owner, &space, &rm).await.status, StatusCode::OK);
    a.o.apply(&rm, &owner_id, &mut a.owner.pins).unwrap();
    nothing_for(second.token().to_owned(), "removed").await;

    // The removed member's old link still works as a link: it makes a request, nothing more.
    assert_eq!(ask_to_join(&server, &a.link(), &second).await.status, StatusCode::OK);
    nothing_for(second.token().to_owned(), "removed, asked again").await;
    let r = api.get(&format!("/v1/spaces/{s}/joins"), Some(a.owner.token())).await;
    assert_eq!(r.body["joins"].as_array().unwrap().len(), 1);

    // The invite expires: the waiting request is no longer listed and cannot be approved; the
    // link cannot be used.
    server.clock.advance(86_400 + 1);
    let r = api.get(&format!("/v1/spaces/{s}/joins"), Some(a.owner.token())).await;
    assert_eq!(r.body["joins"], json!([]), "requests of an expired invite");
    let r = api.get("/v1/spaces/joins", Some(a.owner.token())).await;
    assert_eq!(r.body["joins"], json!([]));
    let add =
        a.o.add_member(&a.owner.sk, a.owner.device, &second.sk.card(), None, &mut rng).unwrap();
    let r = append(&server, &a.owner, &space, &add).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "approving after the invite expired");
    let late = Person::new(&server, "late").await;
    assert_eq!(ask_to_join(&server, &a.link(), &late).await.status, StatusCode::NOT_FOUND);
    nothing_for(second.token().to_owned(), "after expiry").await;
    let members = api.get(&format!("/v1/spaces/{s}/members"), Some(a.owner.token())).await;
    assert_eq!(members.body["members"].as_array().unwrap().len(), 1, "only the owner is left");
}

/// Names and ids from a member (or anyone) never leave the album's two folders: no request
/// creates, changes or reads a file elsewhere on the box, none overwrites an existing object —
/// in particular not a library file reachable through a hard link — and none is a server error.
#[tokio::test]
async fn adversarial_names_and_ids_stay_inside_the_album_and_nothing_is_overwritten() {
    let Some(sshd) = start_sshd() else { return };
    let server = TestServer::start_with(base).await;
    let a = album_with_member(&server, &sshd, 1 << 20).await;
    let s = sid(&a.space);
    let hex = tdrive_server::crypto::hex(&a.space);
    let spaces = sshd.root.join(DIR);
    let folder = spaces.join(&hex);
    let inbox = spaces.join("inbox").join(&hex);
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::create_dir_all(&inbox).unwrap();
    // The owner's library and a photo of it shared by hard link.
    let lib = sshd.root.join("tdrive/acct/v1/blobs/ab");
    std::fs::create_dir_all(&lib).unwrap();
    let fid: [u8; 16] = random();
    let shared_name = names::segment(&fid, 0);
    std::fs::write(lib.join("library-blob"), b"the owner's original").unwrap();
    std::fs::write(lib.join("private-blob"), b"never shared").unwrap();
    std::fs::hard_link(lib.join("library-blob"), folder.join(&shared_name)).unwrap();
    std::fs::write(sshd.root.join("tdrive/acct/v1/secret.txt"), b"account data").unwrap();
    // Another album of the same owner with an object, and a hard link of the library file
    // inside this album's inbox under a contribution name (as if planted).
    let other = spaces.join("11".repeat(16));
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join(&shared_name), b"another album").unwrap();
    let planted = names::segment(&random(), 0);
    std::fs::hard_link(lib.join("library-blob"), inbox.join(&planted)).unwrap();
    let before = tree(&sshd.root);

    let member = a.member.token();
    let owner = a.owner.token();
    // What the member may read: the shared photo, bytes unchanged.
    let (st, got) =
        raw(&server, Method::GET, &format!("/v1/spaces/{s}/o/{shared_name}"), member, None).await;
    assert_eq!((st, got.as_slice()), (StatusCode::OK, &b"the owner's original"[..]));

    let hostile = [
        "..",
        "../x",
        "..%2Fx",
        "%2e%2e%2f%2e%2e%2fsecret.txt",
        "..%2F..%2Fblobs%2Fab%2Fprivate-blob",
        "../../blobs/ab/private-blob",
        "inbox/../../blobs/ab/private-blob",
        "inbox%2F..%2F..%2Fblobs%2Fab%2Fprivate-blob",
        "/etc/passwd",
        "%2Fetc%2Fpasswd",
        "inbox",
        "inbox/",
        "inbox/head",
        "head/..",
        ".",
        "./head",
        "head%00",
        "head%0a",
        "c-00000000000000000000000000000000.s0%00.jpg",
        "c-00000000000000000000000000000000.s0/..",
        "c-00000000000000000000000000000000.s0%2F..%2F..%2Fsecret.txt",
        "c-00000000000000000000000000000000.s00",
        "c-00000000000000000000000000000000.s-1",
        "c-00000000000000000000000000000000.s1234567",
        "C-00000000000000000000000000000000.S0",
        "c-0000000000000000000000000000000.s0",
        "c-0000000000000000000000000000000g.s0",
        "c-%EF%BC%90000000000000000000000000000000.s0",
        "probe-00000000000000000000000000000000",
        ".ssh/authorized_keys",
        ".ssh%2Fauthorized_keys",
        "~",
        "%7E%2F.ssh%2Fauthorized_keys",
        "1111111111111111111111111111111111111111111111111111111111111111/head",
        "..%5C..%5Csecret.txt",
        "%c0%ae%c0%ae/secret.txt",
        "inbox/inbox/c-00000000000000000000000000000000.s0",
        "inbox//c-00000000000000000000000000000000.s0",
        "//c-00000000000000000000000000000000.s0",
    ];
    let other_album = format!("../{}/{shared_name}", "11".repeat(16));
    let other_album_enc = format!("..%2F{}%2F{shared_name}", "11".repeat(16));
    let mut names_to_try: Vec<&str> = hostile.to_vec();
    names_to_try.push(&other_album);
    names_to_try.push(&other_album_enc);
    for name in &names_to_try {
        for token in [member, owner] {
            let (st, got) =
                raw(&server, Method::GET, &format!("/v1/spaces/{s}/o/{name}"), token, None).await;
            assert!(
                st.is_client_error() || st.is_redirection(),
                "GET o/{name}: {st} {:?}",
                String::from_utf8_lossy(&got)
            );
            let leaked = [&b"never shared"[..], b"account data", b"another album"]
                .iter()
                .any(|secret| got.windows(secret.len()).any(|w| w == *secret));
            assert!(!leaked, "GET o/{name} returned a file outside the album");
            let (st, _) = raw(
                &server,
                Method::PUT,
                &format!("/v1/spaces/{s}/inbox/{name}"),
                token,
                Some(b"overwritten by a member".to_vec()),
            )
            .await;
            assert!(st.is_client_error() || st.is_redirection(), "PUT inbox/{name}: {st}");
            let (st, _) =
                raw(&server, Method::DELETE, &format!("/v1/spaces/{s}/inbox/{name}"), token, None)
                    .await;
            assert!(st.is_client_error() || st.is_redirection(), "DELETE inbox/{name}: {st}");
        }
    }
    // The shared photo's name and the planted hard link: existing names are never written,
    // whoever asks; the library file behind them keeps its bytes.
    for name in [&shared_name, &planted] {
        for _ in 0..2 {
            let (st, _) = raw(
                &server,
                Method::PUT,
                &format!("/v1/spaces/{s}/inbox/{name}"),
                member,
                Some(b"overwritten by a member".to_vec()),
            )
            .await;
            if name == &planted {
                assert_eq!(st, StatusCode::CONFLICT, "an existing inbox name");
            }
        }
    }
    assert_eq!(std::fs::read(lib.join("library-blob")).unwrap(), b"the owner's original");
    // The contribution named like the shared photo landed in the inbox as a file of its own.
    let landed = inbox.join(&shared_name);
    assert_eq!(std::fs::read(&landed).unwrap(), b"overwritten by a member");
    assert_eq!(std::fs::read(folder.join(&shared_name)).unwrap(), b"the owner's original");

    // Ids: not base64, another length, another album, traversal in the id.
    for id in [
        "..",
        "%2e%2e",
        "AAAA",
        "inbox",
        &"A".repeat(23),
        &"A".repeat(4096),
        &b64(&[0x11; 16]),
        &b64(&random::<16>()),
        "..%2F..%2Fv1%2Faccount",
        &format!("{s}%2F..%2F{s}"),
        &format!("{s}="),
        &format!("{s}%00"),
    ] {
        for (m, tail) in [
            (Method::GET, "/log"),
            (Method::GET, "/members"),
            (Method::GET, "/invites"),
            (Method::GET, "/joins"),
            (Method::GET, "/o/head"),
            (Method::PUT, "/inbox/c-00000000000000000000000000000000.s0"),
            (Method::DELETE, "/inbox/c-00000000000000000000000000000000.s0"),
            (Method::DELETE, "/invites/AAAAAAAAAAAAAAAAAAAAAA"),
            (Method::DELETE, "/joins/AAAAAAAAAAAAAAAAAAAAAA"),
            (Method::DELETE, ""),
        ] {
            for token in [member, owner] {
                let body = (m == Method::PUT).then(|| vec![1u8; 4]);
                let (st, _) =
                    raw(&server, m.clone(), &format!("/v1/spaces/{id}{tail}"), token, body).await;
                assert!(
                    st.is_client_error() || st.is_redirection(),
                    "{m} /v1/spaces/{}{tail}: {st}",
                    &id[..id.len().min(40)]
                );
            }
        }
    }
    // Invite and account ids of the owner's routes.
    for id in ["..", "%2e%2e%2f", "AAAA", &"A".repeat(4096), &b64(&random::<16>())] {
        for tail in ["invites", "joins"] {
            let (st, _) =
                raw(&server, Method::DELETE, &format!("/v1/spaces/{s}/{tail}/{id}"), owner, None)
                    .await;
            assert!(st.is_client_error() || st == StatusCode::NO_CONTENT, "{tail}/{id}: {st}");
        }
    }

    // Nothing on the box changed except the one contribution in the album's inbox.
    let mut after = tree(&sshd.root);
    assert_eq!(after.remove(&landed).map(|(n, _)| n), Some(23));
    let changed: Vec<_> = after
        .iter()
        .filter(|(p, v)| before.get(*p) != Some(*v))
        .map(|(p, _)| p.clone())
        .chain(before.keys().filter(|p| !after.contains_key(*p)).cloned())
        .collect();
    assert!(changed.is_empty(), "files outside the album inbox changed: {changed:?}");
    // And the album is still there for its member.
    let r = server.api().get(&format!("/v1/spaces/{s}/log"), Some(member)).await;
    assert_eq!(r.status, StatusCode::OK);
}

/// The owner's limit holds when a member uploads in parallel, with lies and after it is
/// lowered; only the owner changes it; one object is at most 16 MiB.
#[tokio::test]
async fn adversarial_the_contribution_limit_cannot_be_bypassed() {
    let Some(sshd) = start_sshd() else { return };
    let server = TestServer::start_with(base).await;
    let a = album_with_member(&server, &sshd, 1_000).await;
    let s = sid(&a.space);
    let inbox = sshd.root.join(DIR).join("inbox").join(tdrive_server::crypto::hex(&a.space));
    let used = || async {
        let (u,): (i64,) = sqlx::query_as("SELECT contributed_bytes FROM spaces WHERE id = ?")
            .bind(&a.space[..])
            .fetch_one(&server.state.db)
            .await
            .unwrap();
        u
    };
    let on_box = || tree(&inbox).values().map(|(n, _)| *n).sum::<u64>();

    // Twelve uploads of 300 bytes at once against a limit of 1,000: at most three land.
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let (base, token) = (server.base.clone(), a.member.token().to_owned());
        let url = format!("{base}/v1/spaces/{s}/inbox/{}", names::segment(&random(), 0));
        tasks.push(tokio::spawn(async move {
            reqwest::Client::new()
                .put(url)
                .header("tdrive-client", "macos/1.0.0")
                .bearer_auth(token)
                .body(vec![7u8; 300])
                .send()
                .await
                .unwrap()
                .status()
        }));
    }
    let mut created = 0;
    for t in tasks {
        let st = t.await.unwrap();
        if st == StatusCode::CREATED {
            created += 1;
        } else {
            assert!(
                st == StatusCode::INSUFFICIENT_STORAGE || st == StatusCode::TOO_MANY_REQUESTS,
                "{st}"
            );
        }
    }
    assert!((1..=3).contains(&created), "{created} uploads of 300 bytes within 1,000");
    assert_eq!(used().await, created * 300);
    assert_eq!(
        on_box(),
        u64::try_from(created).unwrap() * 300,
        "what is counted is what is stored"
    );
    assert!(on_box() <= 1_000);

    // The same name again, an empty object, a declared length that lies, an object over 16 MiB.
    let name = names::segment(&random(), 0);
    let put = format!("/v1/spaces/{s}/inbox/{name}");
    let room = 1_000 - used().await;
    let fits = vec![1u8; usize::try_from(room).unwrap().min(50)];
    let (st, _) = raw(&server, Method::PUT, &put, a.member.token(), Some(fits.clone())).await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = raw(&server, Method::PUT, &put, a.member.token(), Some(vec![2; 1])).await;
    assert_eq!(st, StatusCode::CONFLICT, "no overwrite");
    assert_eq!(std::fs::read(inbox.join(&name)).unwrap(), fits);
    let other = format!("/v1/spaces/{s}/inbox/{}", names::segment(&random(), 0));
    let (st, _) = raw(&server, Method::PUT, &other, a.member.token(), Some(vec![])).await;
    assert!(st.is_client_error(), "empty object: {st}");
    let (st, _) =
        raw(&server, Method::PUT, &other, a.member.token(), Some(vec![0; 16 * 1024 * 1024 + 1]))
            .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    let before = used().await;
    let (st, _) = raw(&server, Method::PUT, &other, a.member.token(), Some(vec![0; 2_000])).await;
    assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(used().await, before, "a refused upload reserves nothing");
    assert!(!inbox.join(other.rsplit('/').next().unwrap()).exists());

    // Only the owner sets the limit; lowering it below what is used stops further uploads.
    let r = server
        .api()
        .send(
            Method::PATCH,
            &format!("/v1/spaces/{s}"),
            Some(json!({"contribution_limit": 1_i64 << 40})),
            Some(a.member.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    for bad in [json!(-1), json!(i64::MAX), json!("1000"), json!(1.5), Value::Null] {
        let r = server
            .api()
            .send(
                Method::PATCH,
                &format!("/v1/spaces/{s}"),
                Some(json!({"contribution_limit": bad})),
                Some(a.owner.token()),
            )
            .await;
        assert!(r.status.is_client_error(), "limit {bad}: {}", r.status);
    }
    let r = server
        .api()
        .send(
            Method::PATCH,
            &format!("/v1/spaces/{s}"),
            Some(json!({"contribution_limit": 10})),
            Some(a.owner.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let (st, _) = raw(&server, Method::PUT, &other, a.member.token(), Some(vec![0; 1])).await;
    assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE);
    // The owner's own objects in the inbox are not the members' bytes.
    let (st, _) = raw(&server, Method::PUT, &other, a.owner.token(), Some(vec![0; 500])).await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(used().await, before);
    // A member cannot release bytes by deleting; the owner's delete releases exactly them.
    let (st, _) = raw(&server, Method::DELETE, &put, a.member.token(), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = raw(&server, Method::DELETE, &put, a.owner.token(), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(used().await, before - i64::try_from(fits.len()).unwrap());
    let (st, _) = raw(&server, Method::DELETE, &put, a.owner.token(), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT, "deleting twice releases nothing more");
    assert_eq!(used().await, before - i64::try_from(fits.len()).unwrap());
}

/// Two devices of the owner allow the same request at the same moment, one of them a device
/// that did not create the invite: exactly one entry is appended, the other device sees a
/// conflict and then that the request is gone; the member is in once.
#[tokio::test]
async fn adversarial_two_devices_of_the_owner_allow_the_same_request_at_once() {
    let Some(sshd) = start_sshd() else { return };
    let server = TestServer::start_with(base).await;
    let mut a = album_with_member(&server, &sshd, 0).await;
    let api = server.api();
    let mut rng = OsRandom;
    let space = a.space;
    let s = sid(&space);
    let owner_id = a.owner.mk.identity();
    // The owner's second device: its own session and device id, the same account keys.
    let second = a.owner.user.login(&server, "ios").await;
    let second_device = tdrive_server::crypto::parse_uuid(&second.device_id).unwrap();
    assert_ne!(second_device, a.owner.device);
    // It created no invite, yet it sees the request with everything needed to check it.
    let newcomer = Person::new(&server, "newcomer").await;
    assert_eq!(ask_to_join(&server, &a.link(), &newcomer).await.status, StatusCode::OK);
    let r = api.get(&format!("/v1/spaces/{s}/joins"), Some(&second.token)).await;
    let pending = &r.body["joins"][0];
    assert_eq!(unb64(pending["card"].as_str().unwrap()), newcomer.sk.card().encode());
    assert_eq!(unb64(pending["invite_id"].as_str().unwrap()), a.invite);

    let first_add =
        a.o.add_member(&a.owner.sk, a.owner.device, &newcomer.sk.card(), None, &mut rng).unwrap();
    let second_add =
        a.o.add_member(&a.owner.sk, second_device, &newcomer.sk.card(), None, &mut rng).unwrap();
    let (r1, r2) = tokio::join!(
        append_as(&server, a.owner.token(), &space, &first_add),
        append_as(&server, &second.token, &space, &second_add)
    );
    let mut statuses = [r1.status, r2.status];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT], "{:?} {:?}", r1.body, r2.body);
    let (won, lost_token, lost_device) = if r1.status == StatusCode::OK {
        (first_add, second.token.clone(), second_device)
    } else {
        (second_add, a.owner.token().to_owned(), a.owner.device)
    };
    let conflict = if r1.status == StatusCode::OK { &r2 } else { &r1 };
    assert_eq!(conflict.code(), "log_conflict");
    assert_eq!(
        conflict.body["error"]["head_seq"].as_u64().or(conflict.body["head_seq"].as_u64()),
        Some(won.header.seq)
    );
    a.o.apply(&won, &owner_id, &mut a.owner.pins).unwrap();
    // The losing device rebuilds on the new head: its own verifier already says "a member",
    // and the server has no request left to approve.
    assert!(a.o.add_member(&a.owner.sk, lost_device, &newcomer.sk.card(), None, &mut rng).is_ok());
    let h = Header {
        kind: Kind::AddMember,
        space,
        seq: a.o.next_seq(),
        key_version: 0,
        author: a.owner.account(),
        device: lost_device,
        subject: newcomer.account(),
        prev_hash: a.o.head().unwrap().1,
    };
    let again = Entry::sign(h, won.body.clone(), &a.owner.sk).unwrap();
    assert!(a.o.check(&again, &owner_id, &a.owner.pins).is_err(), "already a member");
    let r = append_as(&server, &lost_token, &space, &again).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{:?}", r.body);
    let (rows,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM space_members WHERE space_id = ? AND account_id = ? AND removed_at IS NULL",
    )
    .bind(&space[..])
    .bind(&newcomer.account()[..])
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert_eq!(rows, 1);
    let log = whole_log(&server, newcomer.token(), &space).await;
    assert_eq!(log.iter().filter(|e| e.header.kind == Kind::AddMember).count(), 2);
    let mut n =
        SpaceState::new(space, a.owner.account(), a.owner.sk.public_key(), newcomer.account());
    n.apply_all(&log, &newcomer.mk.identity(), &mut Pins::new()).unwrap();
    assert!(n.key(0).is_some());

    // Signed heads from both devices: the newer wins, an older or a forged one is refused.
    let (seq, hash) = a.o.head().unwrap();
    let put = |token: String, head: SignedHead| {
        let api = server.api();
        let s = s.clone();
        async move {
            api.put(
                &format!("/v1/spaces/{s}/head"),
                json!({"head": b64(&head.encode())}),
                Some(&token),
            )
            .await
            .status
        }
    };
    assert_eq!(
        put(second.token.clone(), SignedHead::sign(space, seq, hash, 2_000, &a.owner.sk)).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        put(
            a.owner.token().to_owned(),
            SignedHead::sign(space, seq - 1, log[log.len() - 2].hash(), 1_000, &a.owner.sk)
        )
        .await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        put(a.owner.token().to_owned(), SignedHead::sign(space, seq, [1; 32], 3_000, &a.owner.sk))
            .await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        put(a.owner.token().to_owned(), SignedHead::sign(space, seq + 5, hash, 3_000, &a.owner.sk))
            .await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        put(a.owner.token().to_owned(), SignedHead::sign(space, seq, hash, 3_000, &newcomer.sk))
            .await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        put(newcomer.token().to_owned(), SignedHead::sign(space, seq, hash, 3_000, &newcomer.sk))
            .await,
        StatusCode::FORBIDDEN
    );
}

/// Malformed and oversized requests to every album endpoint are client errors.
#[tokio::test]
async fn adversarial_malformed_requests_are_client_errors() {
    let Some(sshd) = start_sshd() else { return };
    let server = TestServer::start_with(base).await;
    let a = album_with_member(&server, &sshd, 1 << 20).await;
    let s = sid(&a.space);
    let (owner, member) = (a.owner.token(), a.member.token());
    let big = "A".repeat(400 * 1024);
    let valid = b64(&a.m.leave(&a.member.sk, a.member.device).unwrap().encode());
    let truncated = &valid[..valid.len() - 8];
    let mut bodies: Vec<Vec<u8>> = vec![
        vec![],
        b"{".to_vec(),
        b"null".to_vec(),
        b"[]".to_vec(),
        b"{}".to_vec(),
        "[".repeat(200_000).into_bytes(),
        vec![0xff; 1024],
    ];
    for v in [
        json!({"entry": 7}),
        json!({"entry": ""}),
        json!({"entry": "!!!"}),
        json!({"entry": big}),
        json!({"entry": truncated}),
        json!({"entry": format!("{valid}AAAA")}),
        json!({"entry": b64(&[0u8; 182])}),
        json!({"entry": b64(b"TDSE")}),
        json!({"head": ""}),
        json!({"head": b64(&[0u8; 127])}),
        json!({"head": b64(&[0u8; 128])}),
        json!({"head": big}),
        json!({"space_id": s, "token": "", "card": "", "mac": ""}),
        json!({"space_id": s, "token": b64(&[1; 32]), "card": b64(&[0; 144]), "mac": b64(&[0; 32])}),
        json!({"space_id": s, "token": b64(&[1; 32]), "card": big, "mac": b64(&[0; 32])}),
        json!({"space_id": 5, "token": [], "card": {}, "mac": null}),
        json!({"invite_id": b64(&[1; 16]), "token_hash": b64(&[1; 32]), "expires_at": i64::MAX}),
        json!({"invite_id": b64(&[1; 16]), "token_hash": b64(&[1; 32]), "expires_at": -5}),
        json!({"invite_id": b64(&[1; 16]), "token_hash": b64(&[1; 31]), "expires_at": 1}),
        json!({"invite_id": b64(&[1; 16]), "token_hash": b64(&[1; 32]), "expires_at": server.state.now() + 60, "sealed_secret": big}),
        json!({"contribution_limit": "x"}),
        json!({"reauth_ticket": "x", "host": "..", "username": "../x", "spaces_dir": "../../spaces", "host_key_fingerprint": "x"}),
        json!({"spaces_dir": "../spaces"}),
        json!({"probe_name": "../../x", "probe_sha256": "x"}),
    ] {
        bodies.push(serde_json::to_vec(&v).unwrap());
    }
    let routes: Vec<(Method, String)> = vec![
        (Method::POST, "/v1/spaces".into()),
        (Method::POST, "/v1/spaces/join".into()),
        (Method::POST, format!("/v1/spaces/{s}/log")),
        (Method::PUT, format!("/v1/spaces/{s}/head")),
        (Method::POST, format!("/v1/spaces/{s}/invites")),
        (Method::PATCH, format!("/v1/spaces/{s}")),
        (Method::POST, "/v1/spaces/box-key".into()),
        (Method::POST, "/v1/spaces/box-key/verify".into()),
        (Method::POST, "/v1/spaces/box-key/managed".into()),
    ];
    let client = reqwest::Client::new();
    let mut sent = 0;
    for (m, path) in &routes {
        for b in &bodies {
            for token in [owner, member] {
                let resp = client
                    .request(m.clone(), format!("{}{path}", server.base))
                    .header("tdrive-client", "macos/1.0.0")
                    .header("content-type", "application/json")
                    .bearer_auth(token)
                    .body(b.clone())
                    .send()
                    .await
                    .unwrap();
                let st = resp.status();
                assert!(
                    st.is_client_error(),
                    "{m} {path} with {} body bytes ({:?}…): {st}",
                    b.len(),
                    String::from_utf8_lossy(&b[..b.len().min(60)])
                );
                sent += 1;
            }
        }
    }
    assert!(sent > 400);
    // Query strings of the log.
    for q in [
        "after=abc",
        "after=",
        "after=-9223372036854775808",
        "after=9223372036854775807",
        "after=1e9",
        "after=1&after=2",
        "after=%00",
    ] {
        let (st, _) =
            raw(&server, Method::GET, &format!("/v1/spaces/{s}/log?{q}"), member, None).await;
        assert!(st.is_client_error() || st == StatusCode::OK, "log?{q}: {st}");
    }
    // Ranges of an object read.
    let name = names::segment(&random(), 0);
    let (st, _) = raw(
        &server,
        Method::PUT,
        &format!("/v1/spaces/{s}/inbox/{name}"),
        member,
        Some(vec![5; 64]),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    for range in [
        "bytes=0-",
        "bytes=10-5",
        "bytes=-0",
        "bytes=99999999999999999999-",
        "bytes=0-0,5-9",
        "lines=1-2",
        "bytes=",
        "bytes=64-",
    ] {
        let resp = client
            .get(format!("{}/v1/spaces/{s}/o/inbox/{name}", server.base))
            .header("tdrive-client", "macos/1.0.0")
            .header("range", range)
            .bearer_auth(member)
            .send()
            .await
            .unwrap();
        let st = resp.status();
        let n = resp.bytes().await.unwrap().len();
        assert!(!st.is_server_error() && n <= 64 + 200, "range {range}: {st}, {n} bytes");
    }
    // The album is untouched by all of it.
    let log = whole_log(&server, owner, &a.space).await;
    assert_eq!(log.len(), 3);
}

/// The owner's own client adds an account that is a member already. Every device
/// refuses that entry ("already a member"), so in the chain it would stop the album; the server
/// now refuses it too, also when a join request with the same card is waiting.
#[tokio::test]
async fn an_add_of_an_active_member_is_refused_by_the_server() {
    let Some(sshd) = start_sshd() else { return };
    let server = TestServer::start_with(base).await;
    let mut rng = OsRandom;
    let a = album_with_member(&server, &sshd, 1 << 20).await;
    let space = a.space;
    // A waiting request with the member's card (as a second request would leave it).
    sqlx::query(
        "INSERT INTO space_joins (space_id, account_id, invite_id, card, mac, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&space[..])
    .bind(&a.member.account()[..])
    .bind(&a.invite[..])
    .bind(&a.member.sk.card().encode()[..])
    .bind(&[0u8; 32][..])
    .bind(server.state.now())
    .execute(&server.state.db)
    .await
    .unwrap();
    let key0 = a.o.key(0).unwrap().clone();
    let card = a.member.sk.card();
    let grant = body::Grant::seal(
        &space,
        0,
        &key0,
        card.account,
        &card.x25519,
        &a.owner.sk.public_key(),
        &mut rng,
    )
    .unwrap();
    let again = body::to_json(&MemberBody {
        card: card.encode().to_vec(),
        grants: vec![grant],
        label: None,
        ..MemberBody::default()
    })
    .unwrap();
    let h = header_on(&a.o, Kind::AddMember, &a.owner, a.member.account(), 0);
    let e = Entry::sign(h, again, &a.owner.sk).unwrap();
    // The devices would refuse it.
    assert!(a.o.clone().apply(&e, &a.owner.mk.identity(), &mut a.owner.pins.clone()).is_err());
    let r = append(&server, &a.owner, &space, &e).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{:?}", r.body);
    assert_eq!(whole_log(&server, a.member.token(), &space).await.len(), 3, "nothing appended");
}
