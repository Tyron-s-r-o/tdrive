// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared albums on the server: album box key, genesis, invites and
//! join requests, the signed log (compare-and-swap, owner-only kinds, forged signatures), object
//! reads from the owner's box (hard links, bytes unchanged), contributions within the owner's
//! limit, immediate revocation, owner account deletion. Against a throwaway local `sshd`; tests
//! skip with a message when it cannot start.

#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::items_after_statements
)]

mod common;

use common::sshd::{LocalSshd, SshdOptions};
use common::*;
use reqwest::StatusCode;
use serde_json::json;
use tcore_crypto::rng::OsRandom;
use tcore_crypto::{FileKey, MasterKey};
use tcore_space::body::{FileEntry, FileRole, InfoBody, ItemManifest, ItemRefBody, SegmentEntry};
use tcore_space::entry::{Entry, Kind, SignedHead};
use tcore_space::identity::{AccountSigningKey, IdentityCard};
use tcore_space::invite::{InviteLink, InviteSecret, JoinRequest};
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
}

fn base(c: &mut Config) {
    relaxed(c);
    c.shares.enabled = true;
    c.shares.public_url = Some("http://localhost:8723".into());
    c.shares.storage_allow_loopback = true;
    c.shares.sftp_connect_timeout_secs = 5;
}

fn sid(space: &[u8; 16]) -> String {
    b64(space)
}

async fn append(server: &TestServer, who: &Person, space: &[u8; 16], e: &Entry) -> Resp {
    server
        .api()
        .post(
            &format!("/v1/spaces/{}/log", sid(space)),
            json!({"entry": b64(&e.encode())}),
            Some(who.token()),
        )
        .await
}

async fn fetch_log(server: &TestServer, who: &Person, space: &[u8; 16]) -> Resp {
    server.api().get(&format!("/v1/spaces/{}/log", sid(space)), Some(who.token())).await
}

fn entries(r: &Resp) -> Vec<Entry> {
    r.body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| Entry::decode(&unb64(e.as_str().unwrap())).unwrap())
        .collect()
}

async fn raw(
    server: &TestServer,
    method: reqwest::Method,
    path: &str,
    token: &str,
    body: Option<Vec<u8>>,
    range: Option<&str>,
) -> (StatusCode, Vec<u8>) {
    let mut req = reqwest::Client::new()
        .request(method, format!("{}{path}", server.base))
        .header("tdrive-client", "macos/1.0.0")
        .bearer_auth(token);
    if let Some(b) = body {
        req = req.body(b);
    }
    if let Some(r) = range {
        req = req.header("range", r);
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
    let line = r.body["ssh_public_key"].as_str().unwrap();
    assert!(line.contains(" tdrive-album-box "), "{line}");
    sshd.authorize(line);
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

#[tokio::test]
async fn shared_album_end_to_end_on_the_server() {
    let sshd =
        match LocalSshd::start_with(SshdOptions { sftp_in_root: true, ..SshdOptions::default() }) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("SKIPPED: the local sshd cannot start here ({e})");
                return;
            }
        };
    let server = TestServer::start_with(base).await;
    let api = server.api();
    let mut owner = Person::new(&server, "owner").await;
    let mut member = Person::new(&server, "member").await;
    let stranger = Person::new(&server, "stranger").await;
    enable_box_key(&server, &sshd, &owner).await;
    let mut rng = OsRandom;
    let owner_id = owner.mk.identity();
    let member_id = member.mk.identity();

    // --- genesis + info -----------------------------------------------------------------------
    let space: [u8; 16] = random();
    let (mut o, genesis) = SpaceState::genesis(space, &owner.sk, owner.device, &mut rng).unwrap();
    // A genesis naming another device than the session's is refused.
    let (_, wrong_dev) = SpaceState::genesis(space, &owner.sk, [9; 16], &mut rng).unwrap();
    let r = api
        .post("/v1/spaces", json!({"entry": b64(&wrong_dev.encode())}), Some(owner.token()))
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{:?}", r.body);
    let r =
        api.post("/v1/spaces", json!({"entry": b64(&genesis.encode())}), Some(owner.token())).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    o.apply(&genesis, &owner_id, &mut owner.pins).unwrap();
    let info = o
        .encrypted(
            Kind::SetInfo,
            &owner.sk,
            owner.device,
            &InfoBody { title: "Thajsko 2025".into(), contribution_limit: 4096, owner_ref: None },
            &mut rng,
        )
        .unwrap();
    assert_eq!(append(&server, &owner, &space, &info).await.status, StatusCode::OK);
    o.apply(&info, &owner_id, &mut owner.pins).unwrap();
    let r = api
        .send(
            reqwest::Method::PATCH,
            &format!("/v1/spaces/{}", sid(&space)),
            Some(json!({"contribution_limit": 4096})),
            Some(owner.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);

    // --- invite + join ------------------------------------------------------------------------
    let secret = InviteSecret::generate(&mut rng).unwrap();
    let invite_id: [u8; 16] = random();
    let r = api
        .post(
            &format!("/v1/spaces/{}/invites", sid(&space)),
            json!({"invite_id": b64(&random::<16>()), "token_hash": b64(&random::<32>()),
                   "expires_at": server.state.now() + 8 * 86_400}),
            Some(owner.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "invites last at most 7 days");
    // A client clock up to 5 minutes ahead of the server's still gets its 7-day invite; 10 minutes does not.
    for (ahead, ok) in [(4 * 60, true), (10 * 60, false)] {
        let skewed: [u8; 16] = random();
        let r = api
            .post(
                &format!("/v1/spaces/{}/invites", sid(&space)),
                json!({"invite_id": b64(&skewed), "token_hash": b64(&random::<32>()),
                       "expires_at": server.state.now() + 7 * 86_400 + ahead}),
                Some(owner.token()),
            )
            .await;
        let want = if ok { StatusCode::CREATED } else { StatusCode::BAD_REQUEST };
        assert_eq!(r.status, want, "7-day invite with the clock {ahead} s ahead: {:?}", r.body);
        if ok {
            // Out of the way of the invite the rest of the test follows.
            let r = api
                .send(
                    reqwest::Method::DELETE,
                    &format!("/v1/spaces/{}/invites/{}", sid(&space), b64(&skewed)),
                    None,
                    Some(owner.token()),
                )
                .await;
            assert_eq!(r.status, StatusCode::NO_CONTENT);
        }
    }
    let r = api
        .post(
            &format!("/v1/spaces/{}/invites", sid(&space)),
            json!({"invite_id": b64(&invite_id), "token_hash": b64(&secret.token_hash(&space)),
                   "expires_at": server.state.now() + 86_400, "sealed_secret": b64(&[5; 72])}),
            Some(owner.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    // The server stores only the hash of the token, never the secret or the token.
    let stored: Vec<(Vec<u8>,)> = sqlx::query_as("SELECT token_hash FROM space_invites")
        .fetch_all(&server.state.db)
        .await
        .unwrap();
    assert_eq!(stored[0].0, secret.token_hash(&space));
    let link = InviteLink {
        origin: "https://x.eu".into(),
        space,
        secret: secret.clone(),
        owner: owner.sk.account(),
        owner_key: owner.sk.public_key(),
    };
    let join = link.join_request(&member.sk.card());
    let join_body = |req: &JoinRequest, token: [u8; 32]| json!({"space_id": sid(&space), "token": b64(&token), "card": b64(&req.card), "mac": b64(&req.mac)});
    // Wrong token: 404. A card of another account: 400.
    let r = api.post("/v1/spaces/join", join_body(&join, random()), Some(member.token())).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = api
        .post("/v1/spaces/join", join_body(&join, secret.token(&space)), Some(stranger.token()))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = api
        .post("/v1/spaces/join", join_body(&join, secret.token(&space)), Some(member.token()))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    // Not a member yet: nothing readable.
    assert_eq!(fetch_log(&server, &member, &space).await.status, StatusCode::NOT_FOUND);

    // Owner's device: pending joins (with the invite's sealed secret for any of the owner's
    // devices), MAC check with the secret, AddMember only after Allow.
    let r = api.get(&format!("/v1/spaces/{}/joins", sid(&space)), Some(owner.token())).await;
    let pending = &r.body["joins"][0];
    assert_eq!(unb64(pending["sealed_secret"].as_str().unwrap()), vec![5; 72]);
    let all = api.get("/v1/spaces/joins", Some(owner.token())).await;
    assert_eq!(all.body["joins"].as_array().unwrap().len(), 1, "{:?}", all.body);
    assert_eq!(api.get("/v1/spaces/joins", Some(member.token())).await.body["joins"], json!([]));
    let r = api.get(&format!("/v1/spaces/{}/invites", sid(&space)), Some(owner.token())).await;
    assert_eq!(r.body["invites"][0]["pending"], 1, "{:?}", r.body);
    assert!(r.body["invites"][0].get("token_hash").is_none());
    let req = JoinRequest {
        space,
        card: unb64(pending["card"].as_str().unwrap()),
        mac: unb64(pending["mac"].as_str().unwrap()).try_into().unwrap(),
    };
    let card = secret.verify_join(&req).unwrap();
    assert!(card.same_keys(&member.sk.card()));
    // An AddMember for an account that never asked to join is refused by the server.
    let add_stranger =
        o.add_member(&owner.sk, owner.device, &stranger.sk.card(), None, &mut rng).unwrap();
    assert_eq!(
        append(&server, &owner, &space, &add_stranger).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let add =
        o.add_member(&owner.sk, owner.device, &card, Some("member".into()), &mut rng).unwrap();
    let r = append(&server, &owner, &space, &add).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    o.apply(&add, &owner_id, &mut owner.pins).unwrap();

    // Member replays the log from the server and pins the owner from the link.
    let mut m = SpaceState::new(space, link.owner, link.owner_key, member.sk.account());
    let r = fetch_log(&server, &member, &space).await;
    m.apply_all(&entries(&r), &member_id, &mut member.pins).unwrap();
    assert_eq!(m.info().title, "Thajsko 2025");
    let head = (r.body["head_seq"].as_u64().unwrap(), unb64(r.body["head_hash"].as_str().unwrap()));
    m.check_server_head(Some(head.0), Some(head.1.clone().try_into().unwrap())).unwrap();

    // --- owner adds a library photo: hard link, bytes unchanged ---------------------------------
    let blob = sshd.root.join("tdrive/acct/v1/blobs/ab/cd/library-blob");
    std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
    let ciphertext: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&blob, &ciphertext).unwrap();
    let before = sha256(&std::fs::read(&blob).unwrap());
    let item: [u8; 16] = random();
    let fid: [u8; 16] = random();
    let folder = sshd.root.join(DIR).join(tdrive_server::crypto::hex(&space));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::hard_link(&blob, folder.join(names::segment(&fid, 0))).unwrap();
    let fk = FileKey::from_bytes(random());
    let (kv, wrapped) = o.wrap_file_key(&item, &fid, &fk, &mut rng).unwrap();
    let manifest = ItemManifest {
        item,
        kind: "photo".into(),
        taken_ms: None,
        loc: None,
        caption: None,
        name: None,
        width: None,
        height: None,
        files: vec![FileEntry {
            role: FileRole::Original,
            file_id: fid,
            size: 2900,
            mime: None,
            block_size: 65536,
            segment_blocks: 64,
            segments: vec![SegmentEntry {
                name: names::segment(&fid, 0),
                sha256: before,
                size: 3000,
            }],
            kv,
            key: wrapped,
        }],
        from: None,
        ..ItemManifest::default()
    };
    let add_item =
        o.encrypted(Kind::AddItem, &owner.sk, owner.device, &manifest, &mut rng).unwrap();
    assert_eq!(append(&server, &owner, &space, &add_item).await.status, StatusCode::OK);
    o.apply(&add_item, &owner_id, &mut owner.pins).unwrap();
    let r = api
        .get(
            &format!("/v1/spaces/{}/log?after={}", sid(&space), m.head().unwrap().0),
            Some(member.token()),
        )
        .await;
    m.apply_all(&entries(&r), &member_id, &mut member.pins).unwrap();
    let got = &m.items()[&item].manifest.files[0];
    assert!(m.file_key(&item, got).unwrap().ct_eq(&fk));
    let path = format!("/v1/spaces/{}/o/{}", sid(&space), names::segment(&fid, 0));
    let (status, bytes) =
        raw(&server, reqwest::Method::GET, &path, member.token(), None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sha256(&bytes), got.segments[0].sha256, "member gets exactly the pinned ciphertext");
    let (status, part) =
        raw(&server, reqwest::Method::GET, &path, member.token(), None, Some("bytes=10-19")).await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(part, ciphertext[10..20]);
    assert_eq!(sha256(&std::fs::read(&blob).unwrap()), before, "library blob not re-encrypted");
    use std::os::unix::fs::MetadataExt as _;
    assert_eq!(
        std::fs::metadata(&blob).unwrap().ino(),
        std::fs::metadata(folder.join(names::segment(&fid, 0))).unwrap().ino()
    );
    // Names outside the grammar, and strangers: 404.
    for bad in ["../../blobs/ab/cd/library-blob", "probe-00", "c-00.s0"] {
        let (s, _) = raw(
            &server,
            reqwest::Method::GET,
            &format!("/v1/spaces/{}/o/{bad}", sid(&space)),
            member.token(),
            None,
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{bad}");
    }
    let (s, _) = raw(&server, reqwest::Method::GET, &path, stranger.token(), None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // --- contributions: inbox only, limit, no overwrite -----------------------------------------
    let cfid: [u8; 16] = random();
    let inbox = |f: &[u8; 16]| format!("/v1/spaces/{}/inbox/{}", sid(&space), names::segment(f, 0));
    let (s, _) = raw(
        &server,
        reqwest::Method::PUT,
        &inbox(&cfid),
        member.token(),
        Some(vec![7; 3000]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    // Contributions live outside the album folder (no hard links of library files there).
    let inbox_dir = sshd.root.join(DIR).join("inbox").join(tdrive_server::crypto::hex(&space));
    assert_eq!(std::fs::read(inbox_dir.join(names::segment(&cfid, 0))).unwrap(), vec![7; 3000]);
    assert!(!folder.join("inbox").exists());
    // Readable through the server by its logical name.
    let (s, b) = raw(
        &server,
        reqwest::Method::GET,
        &format!("/v1/spaces/{}/o/inbox/{}", sid(&space), names::segment(&cfid, 0)),
        member.token(),
        None,
        None,
    )
    .await;
    assert_eq!((s, b.len()), (StatusCode::OK, 3000));
    let (s, _) =
        raw(&server, reqwest::Method::PUT, &inbox(&cfid), member.token(), Some(vec![8; 10]), None)
            .await;
    assert_eq!(s, StatusCode::CONFLICT, "no overwrite");
    let (s, _) = raw(
        &server,
        reqwest::Method::PUT,
        &inbox(&random()),
        member.token(),
        Some(vec![8; 2000]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::INSUFFICIENT_STORAGE, "over the owner's limit");
    let (s, _) = raw(
        &server,
        reqwest::Method::PUT,
        &format!("/v1/spaces/{}/inbox/x", sid(&space)),
        member.token(),
        Some(vec![1]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = raw(
        &server,
        reqwest::Method::PUT,
        &inbox(&random()),
        stranger.token(),
        Some(vec![1]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(
        sha256(&std::fs::read(&blob).unwrap()),
        before,
        "library blob untouched by contributions"
    );

    // --- forged / misplaced entries ---------------------------------------------------------------
    let set = m
        .encrypted(Kind::SetInfo, &member.sk, member.device, &InfoBody::default(), &mut rng)
        .unwrap();
    assert_eq!(
        append(&server, &member, &space, &set).await.status,
        StatusCode::FORBIDDEN,
        "owner-only kind"
    );
    let mut forged = m
        .encrypted(Kind::TrashItem, &member.sk, member.device, &ItemRefBody { item }, &mut rng)
        .unwrap();
    forged.signature[0] ^= 1;
    assert_eq!(
        append(&server, &member, &space, &forged).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let mut as_owner = m
        .encrypted(Kind::TrashItem, &member.sk, member.device, &ItemRefBody { item }, &mut rng)
        .unwrap();
    as_owner.header.author = owner.sk.account();
    assert_eq!(
        append(&server, &member, &space, &as_owner).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    // Concurrent writers: the second entry on the same head is a conflict.
    let a = m
        .encrypted(Kind::TrashItem, &member.sk, member.device, &ItemRefBody { item }, &mut rng)
        .unwrap();
    let b = o
        .encrypted(Kind::PurgeItem, &owner.sk, owner.device, &ItemRefBody { item }, &mut rng)
        .unwrap();
    assert_eq!(append(&server, &member, &space, &a).await.status, StatusCode::OK);
    let r = append(&server, &owner, &space, &b).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "log_conflict"));
    o.apply(&a, &owner_id, &mut owner.pins).unwrap();
    m.apply(&a, &member_id, &mut member.pins).unwrap();
    assert!(o.items()[&item].trashed);

    // Signed head.
    let (seq, hash) = o.head().unwrap();
    let head = SignedHead::sign(space, seq, hash, 1_000, &owner.sk);
    let r = api
        .put(
            &format!("/v1/spaces/{}/head", sid(&space)),
            json!({"head": b64(&head.encode())}),
            Some(owner.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let bad = SignedHead::sign(space, seq, [1; 32], 2_000, &owner.sk);
    let r = api
        .put(
            &format!("/v1/spaces/{}/head", sid(&space)),
            json!({"head": b64(&bad.encode())}),
            Some(owner.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = fetch_log(&server, &member, &space).await;
    let served = SignedHead::decode(&unb64(r.body["signed_head"].as_str().unwrap())).unwrap();
    assert_eq!(m.check_signed_head(&served), Ok(false));

    // Members list shows the e-mails to members.
    let r = api.get(&format!("/v1/spaces/{}/members", sid(&space)), Some(member.token())).await;
    assert_eq!(r.body["members"].as_array().unwrap().len(), 2);

    // --- removal: immediate ----------------------------------------------------------------------
    let rm = o.rotate(&owner.sk, owner.device, Some(member.sk.account()), &mut rng).unwrap();
    assert_eq!(append(&server, &owner, &space, &rm).await.status, StatusCode::OK);
    o.apply(&rm, &owner_id, &mut owner.pins).unwrap();
    let (s, _) = raw(&server, reqwest::Method::GET, &path, member.token(), None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "removed member: no bytes");
    assert_eq!(fetch_log(&server, &member, &space).await.status, StatusCode::NOT_FOUND);
    let (s, _) =
        raw(&server, reqwest::Method::PUT, &inbox(&random()), member.token(), Some(vec![1]), None)
            .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let late = m
        .encrypted(Kind::TrashItem, &member.sk, member.device, &ItemRefBody { item }, &mut rng)
        .unwrap();
    assert_eq!(append(&server, &member, &space, &late).await.status, StatusCode::NOT_FOUND);
    assert!(o.key(1).is_some() && m.key(1).is_none());

    // --- owner deletes the account: album gone for everyone -------------------------------------
    let ticket = reauth(&server, owner.token(), &owner.user.password).await;
    let r = api
        .send(
            reqwest::Method::DELETE,
            "/v1/account",
            Some(json!({"reauth_ticket": ticket})),
            Some(owner.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let (n,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM spaces").fetch_one(&server.state.db).await.unwrap();
    assert_eq!(n, 0);
    let r = api.get("/v1/spaces", Some(member.token())).await;
    assert_eq!(r.body["spaces"].as_array().unwrap().len(), 0);
    let _ = IdentityCard::decode(&member.sk.card().encode()).unwrap();
}

/// An album with the owner's box key and one member, for the hardening tests.
struct Album {
    owner: Person,
    member: Person,
    o: SpaceState,
    m: SpaceState,
    space: [u8; 16],
    invite: [u8; 16],
}

async fn album_with_member(server: &TestServer, sshd: &LocalSshd) -> Album {
    let api = server.api();
    let mut owner = Person::new(server, "owner").await;
    let mut member = Person::new(server, "member").await;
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
            &InfoBody { title: "A".into(), contribution_limit: 1 << 30, owner_ref: None },
            &mut rng,
        )
        .unwrap();
    assert_eq!(append(server, &owner, &space, &info).await.status, StatusCode::OK);
    o.apply(&info, &owner.mk.identity(), &mut owner.pins).unwrap();
    api.send(
        reqwest::Method::PATCH,
        &format!("/v1/spaces/{}", sid(&space)),
        Some(json!({"contribution_limit": 1_i64 << 30})),
        Some(owner.token()),
    )
    .await;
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
    let link = InviteLink {
        origin: "https://x.eu".into(),
        space,
        secret: secret.clone(),
        owner: owner.sk.account(),
        owner_key: owner.sk.public_key(),
    };
    let join = link.join_request(&member.sk.card());
    let r = api
        .post(
            "/v1/spaces/join",
            json!({"space_id": sid(&space), "token": b64(&secret.token(&space)),
                   "card": b64(&join.card), "mac": b64(&join.mac)}),
            Some(member.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let add = o.add_member(&owner.sk, owner.device, &member.sk.card(), None, &mut rng).unwrap();
    assert_eq!(append(server, &owner, &space, &add).await.status, StatusCode::OK);
    o.apply(&add, &owner.mk.identity(), &mut owner.pins).unwrap();
    let mut m = SpaceState::new(space, link.owner, link.owner_key, member.sk.account());
    let r = fetch_log(server, &member, &space).await;
    m.apply_all(&entries(&r), &member.mk.identity(), &mut member.pins).unwrap();
    Album { owner, member, o, m, space, invite }
}

/// Limits and clean-up on the server: log pages bounded by bytes and read in
/// one snapshot, members' entry and log byte limits, removing a member whose account was deleted,
/// revoked invites, the owner's inbox delete, and path tricks on the box.
#[tokio::test]
async fn shared_album_hardening_on_the_server() {
    let sshd =
        match LocalSshd::start_with(SshdOptions { sftp_in_root: true, ..SshdOptions::default() }) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("SKIPPED: the local sshd cannot start here ({e})");
                return;
            }
        };
    let server = TestServer::start_with(base).await;
    let api = server.api();
    let mut a = album_with_member(&server, &sshd).await;
    let mut rng = OsRandom;
    let space = a.space;
    let owner_id = a.owner.mk.identity();

    // --- F2: a page stops at 24 MiB of entries (always ≥ 1), clients fetch on ----------------
    let big = "x".repeat(250 * 1024);
    let first_big = a.o.head().unwrap().0;
    for _ in 0..110 {
        let e =
            a.o.encrypted(
                Kind::SetInfo,
                &a.owner.sk,
                a.owner.device,
                &InfoBody { title: big.clone(), contribution_limit: 1 << 30, owner_ref: None },
                &mut rng,
            )
            .unwrap();
        let r = append(&server, &a.owner, &space, &e).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        a.o.apply(&e, &owner_id, &mut a.owner.pins).unwrap();
    }
    let mut after = first_big;
    let mut pages = 0;
    loop {
        let r = server
            .api()
            .get(&format!("/v1/spaces/{}/log?after={after}", sid(&space)), Some(a.member.token()))
            .await;
        assert_eq!(r.status, StatusCode::OK);
        let list = entries(&r);
        let bytes: usize = list.iter().map(|e| e.encode().len()).sum();
        assert!(!list.is_empty());
        assert!(list.len() == 1 || bytes <= 24 * 1024 * 1024, "page of {bytes} bytes");
        a.m.apply_all(&list, &a.member.mk.identity(), &mut a.member.pins).unwrap();
        after = a.m.head().unwrap().0;
        pages += 1;
        if after >= r.body["head_seq"].as_u64().unwrap() {
            break;
        }
    }
    assert!(pages >= 2, "110 × 250 KiB must take more than one page");
    assert_eq!(a.m.head(), a.o.head());

    // --- F2 / M2: entries, head and signed head come from one snapshot ------------------------
    // While the owner appends and signs heads, every page a member reads is consistent: a page
    // that is not cut ends at the head it reports, and the signed head never names an entry
    // beyond it.
    let writer = {
        let server_base = server.base.clone();
        let token = a.owner.token().to_owned();
        let sk = AccountSigningKey::derive(&a.owner.mk, a.owner.sk.account());
        let device = a.owner.device;
        let mut o = a.o.clone();
        let mut pins = a.owner.pins.clone();
        let id = a.owner.mk.identity();
        tokio::spawn(async move {
            let client = reqwest::Client::new();
            let mut rng = OsRandom;
            for i in 0..40u64 {
                let e = o
                    .encrypted(
                        Kind::SetInfo,
                        &sk,
                        device,
                        &InfoBody {
                            title: format!("t{i}"),
                            contribution_limit: 1 << 30,
                            owner_ref: None,
                        },
                        &mut rng,
                    )
                    .unwrap();
                let r = client
                    .post(format!("{server_base}/v1/spaces/{}/log", b64(&space)))
                    .header("tdrive-client", "macos/1.0.0")
                    .bearer_auth(&token)
                    .json(&json!({"entry": b64(&e.encode())}))
                    .send()
                    .await
                    .unwrap();
                assert!(r.status().is_success());
                o.apply(&e, &id, &mut pins).unwrap();
                let (seq, hash) = o.head().unwrap();
                let head = SignedHead::sign(space, seq, hash, 10_000 + i, &sk);
                let _ = client
                    .put(format!("{server_base}/v1/spaces/{}/head", b64(&space)))
                    .header("tdrive-client", "macos/1.0.0")
                    .bearer_auth(&token)
                    .json(&json!({"head": b64(&head.encode())}))
                    .send()
                    .await
                    .unwrap();
            }
            o
        })
    };
    let mut checks = 0;
    while !writer.is_finished() {
        let mine = a.m.head().unwrap().0;
        let r = fetch_log_after(&server, &a.member, &space, mine).await;
        let list = entries(&r);
        let head_seq = r.body["head_seq"].as_u64().unwrap();
        if let Some(last) = list.last() {
            assert_eq!(last.header.seq, head_seq, "an uncut page ends at the reported head");
        } else {
            assert_eq!(mine, head_seq);
        }
        if let Some(h) = r.body["signed_head"].as_str() {
            let h = SignedHead::decode(&unb64(h)).unwrap();
            assert!(h.seq <= head_seq, "signed head ahead of the entries");
        }
        a.m.apply_all(&list, &a.member.mk.identity(), &mut a.member.pins).unwrap();
        checks += 1;
    }
    a.o = writer.await.unwrap();
    assert!(checks > 0);

    // --- M3: members write small entries; the album has a byte budget -------------------------
    let fat =
        a.m.encrypted(
            Kind::EditItem,
            &a.member.sk,
            a.member.device,
            &tcore_space::body::EditBody {
                item: [1; 16],
                caption: Some("y".repeat(200 * 1024)),
                taken_ms: None,
                loc: None,
                files: vec![],
                ..tcore_space::body::EditBody::default()
            },
            &mut rng,
        )
        .unwrap();
    let r = append(&server, &a.member, &space, &fat).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "{:?}", r.body);
    let (album_bytes,): (i64,) = sqlx::query_as("SELECT log_bytes FROM spaces WHERE id = ?")
        .bind(&space[..])
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert!(album_bytes > 110 * 250 * 1024, "log bytes are counted");
    sqlx::query("UPDATE spaces SET log_bytes = ? WHERE id = ?")
        .bind(512_i64 * 1024 * 1024)
        .bind(&space[..])
        .execute(&server.state.db)
        .await
        .unwrap();
    let small =
        a.m.encrypted(
            Kind::TrashItem,
            &a.member.sk,
            a.member.device,
            &ItemRefBody { item: [1; 16] },
            &mut rng,
        )
        .unwrap();
    let r = append(&server, &a.member, &space, &small).await;
    assert_eq!(r.status, StatusCode::INSUFFICIENT_STORAGE, "{:?}", r.body);
    sqlx::query("UPDATE spaces SET log_bytes = 0 WHERE id = ?")
        .bind(&space[..])
        .execute(&server.state.db)
        .await
        .unwrap();

    // --- H2: the owner's inbox delete releases the bytes; path tricks fail ---------------------
    let seg = names::segment(&random(), 0);
    let put = format!("/v1/spaces/{}/inbox/{seg}", sid(&space));
    let (s, _) =
        raw(&server, reqwest::Method::PUT, &put, a.member.token(), Some(vec![3; 500]), None).await;
    assert_eq!(s, StatusCode::CREATED);
    let used = |db: sqlx::SqlitePool| async move {
        let (u,): (i64,) =
            sqlx::query_as("SELECT contributed_bytes FROM spaces").fetch_one(&db).await.unwrap();
        u
    };
    assert_eq!(used(server.state.db.clone()).await, 500);
    let (s, _) = raw(&server, reqwest::Method::DELETE, &put, a.member.token(), None, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "only the owner deletes contributions");
    let (s, _) = raw(&server, reqwest::Method::DELETE, &put, a.owner.token(), None, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(used(server.state.db.clone()).await, 0);
    let inbox_dir = sshd.root.join(DIR).join("inbox").join(tdrive_server::crypto::hex(&space));
    assert!(!inbox_dir.join(&seg).exists());
    // A symlink planted as the album folder (pointing at the library) is never followed.
    let lib = sshd.root.join("tdrive/acct/v1/blobs/zz");
    std::fs::create_dir_all(&lib).unwrap();
    let secret_name = names::segment(&[0xee; 16], 0);
    std::fs::write(lib.join(&secret_name), b"library bytes").unwrap();
    let folder = sshd.root.join(DIR).join(tdrive_server::crypto::hex(&space));
    let _ = std::fs::remove_dir_all(&folder);
    std::os::unix::fs::symlink(&lib, &folder).unwrap();
    let (s, _) = raw(
        &server,
        reqwest::Method::GET,
        &format!("/v1/spaces/{}/o/{secret_name}", sid(&space)),
        a.member.token(),
        None,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "symlinked album folder");
    std::fs::remove_file(&folder).unwrap();
    // A symlink as the inbox folder: writes refused, nothing lands in the target.
    let _ = std::fs::remove_dir_all(&inbox_dir);
    std::os::unix::fs::symlink(&lib, &inbox_dir).unwrap();
    let seg2 = names::segment(&random(), 0);
    let (s, _) = raw(
        &server,
        reqwest::Method::PUT,
        &format!("/v1/spaces/{}/inbox/{seg2}", sid(&space)),
        a.member.token(),
        Some(vec![4; 10]),
        None,
    )
    .await;
    assert_ne!(s, StatusCode::CREATED, "symlinked inbox folder");
    assert!(!lib.join(&seg2).exists());
    std::fs::remove_file(&inbox_dir).unwrap();
    // Encoded traversal in the name is refused before the box is touched.
    for bad in ["..%2F..%2Fx", "c-%2E%2E.s0", "inbox%2F..%2Fhead", ".ssh%2Fauthorized_keys"] {
        let (s, _) = raw(
            &server,
            reqwest::Method::GET,
            &format!("/v1/spaces/{}/o/{bad}", sid(&space)),
            a.member.token(),
            None,
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{bad}");
    }

    // --- H1: a revoked invite drops its requests; AddMember is then refused -------------------
    let late = Person::new(&server, "late").await;
    let secret = InviteSecret::generate(&mut rng).unwrap();
    let inv2: [u8; 16] = random();
    api.post(
        &format!("/v1/spaces/{}/invites", sid(&space)),
        json!({"invite_id": b64(&inv2), "token_hash": b64(&secret.token_hash(&space)),
               "expires_at": server.state.now() + 3600}),
        Some(a.owner.token()),
    )
    .await;
    let link = InviteLink {
        origin: "https://x.eu".into(),
        space,
        secret: secret.clone(),
        owner: a.owner.sk.account(),
        owner_key: a.owner.sk.public_key(),
    };
    let j = link.join_request(&late.sk.card());
    let r = api
        .post(
            "/v1/spaces/join",
            json!({"space_id": sid(&space), "token": b64(&secret.token(&space)),
                   "card": b64(&j.card), "mac": b64(&j.mac)}),
            Some(late.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = api
        .send(
            reqwest::Method::DELETE,
            &format!("/v1/spaces/{}/invites/{}", sid(&space), b64(&inv2)),
            None,
            Some(a.owner.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = api.get(&format!("/v1/spaces/{}/joins", sid(&space)), Some(a.owner.token())).await;
    assert_eq!(r.body["joins"], json!([]), "requests of a revoked link are gone");
    let (head, _) = a.o.head().unwrap();
    let mut o_now =
        SpaceState::new(space, a.owner.sk.account(), a.owner.sk.public_key(), a.owner.sk.account());
    let r = fetch_log(&server, &a.owner, &space).await;
    let mut pins = Pins::new();
    let mut all = entries(&r);
    let mut after = all.last().unwrap().header.seq;
    loop {
        let r = fetch_log_after(&server, &a.owner, &space, after).await;
        let more = entries(&r);
        if more.is_empty() {
            break;
        }
        after = more.last().unwrap().header.seq;
        all.extend(more);
    }
    o_now.apply_all(&all, &owner_id, &mut pins).unwrap();
    assert!(o_now.head().unwrap().0 >= head);
    let add =
        o_now.add_member(&a.owner.sk, a.owner.device, &late.sk.card(), None, &mut rng).unwrap();
    assert_eq!(
        append(&server, &a.owner, &space, &add).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let _ = a.invite;

    // --- M6: a member whose account was deleted can be removed ---------------------------------
    let ticket = reauth(&server, a.member.token(), &a.member.user.password).await;
    let r = api
        .send(
            reqwest::Method::DELETE,
            "/v1/account",
            Some(json!({"reauth_ticket": ticket})),
            Some(a.member.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let rm =
        o_now.rotate(&a.owner.sk, a.owner.device, Some(a.member.sk.account()), &mut rng).unwrap();
    let r = append(&server, &a.owner, &space, &rm).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    // …but not an account that exists and was never a member.
    o_now.apply(&rm, &owner_id, &mut pins).unwrap();
    let r = api.get(&format!("/v1/spaces/{}/members", sid(&space)), Some(a.owner.token())).await;
    assert_eq!(r.body["members"].as_array().unwrap().len(), 1);
}

async fn fetch_log_after(server: &TestServer, who: &Person, space: &[u8; 16], after: u64) -> Resp {
    server
        .api()
        .get(&format!("/v1/spaces/{}/log?after={after}", sid(space)), Some(who.token()))
        .await
}

/// Contributions no item names (an upload whose announcement failed, a member that
/// uploads and never announces) used to be counted against the members' limit forever. The
/// owner lists the album inbox — name, size, uploader, age — and deletes what no item names;
/// that releases the bytes. Only the owner may list; members and strangers learn nothing.
#[tokio::test]
async fn the_owner_lists_the_inbox_and_releases_orphaned_contributions() {
    let sshd =
        match LocalSshd::start_with(SshdOptions { sftp_in_root: true, ..SshdOptions::default() }) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("SKIPPED: the local sshd cannot start here ({e})");
                return;
            }
        };
    let server = TestServer::start_with(base).await;
    let api = server.api();
    let a = album_with_member(&server, &sshd).await;
    let space = a.space;
    let listing = format!("/v1/spaces/{}/inbox", sid(&space));
    let r = api.get(&listing, Some(a.owner.token())).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["objects"].as_array().unwrap().len(), 0);
    // Two segments uploaded, never announced.
    let (s1, s2) = (names::segment(&random(), 0), names::segment(&random(), 0));
    for (seg, len) in [(&s1, 700_usize), (&s2, 300)] {
        let (s, _) = raw(
            &server,
            reqwest::Method::PUT,
            &format!("/v1/spaces/{}/inbox/{seg}", sid(&space)),
            a.member.token(),
            Some(vec![5; len]),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
    }
    server.clock.advance(3 * 86_400);
    let r = api.get(&listing, Some(a.owner.token())).await;
    assert_eq!(r.status, StatusCode::OK);
    let objects = r.body["objects"].as_array().unwrap().clone();
    assert_eq!(objects.len(), 2, "{objects:?}");
    for o in &objects {
        assert_eq!(o["uploader_id"], b64(&a.member.sk.account()));
        assert!(o["age_secs"].as_i64().unwrap() >= 3 * 86_400, "{o:?}");
        assert!(o["name"].as_str().unwrap().starts_with("inbox/c-"), "{o:?}");
    }
    let total: i64 = objects.iter().map(|o| o["size"].as_i64().unwrap()).sum();
    assert_eq!(total, 1000);
    let used = |db: sqlx::SqlitePool| async move {
        let (u,): (i64,) = sqlx::query_as("SELECT contributed_bytes FROM spaces WHERE id = ?")
            .bind(&space[..])
            .fetch_one(&db)
            .await
            .unwrap();
        u
    };
    assert_eq!(used(server.state.db.clone()).await, 1000, "counted while they wait");
    // Members and strangers cannot list.
    assert_eq!(api.get(&listing, Some(a.member.token())).await.status, StatusCode::FORBIDDEN);
    let stranger = Person::new(&server, "stranger").await;
    assert_eq!(api.get(&listing, Some(stranger.token())).await.status, StatusCode::NOT_FOUND);
    // The owner's device deletes both (no item names them): the limit is free again, the box
    // folder empty, the listing empty.
    for seg in [&s1, &s2] {
        let (s, _) = raw(
            &server,
            reqwest::Method::DELETE,
            &format!("/v1/spaces/{}/inbox/{seg}", sid(&space)),
            a.owner.token(),
            None,
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }
    assert_eq!(used(server.state.db.clone()).await, 0, "released");
    let inbox_dir = sshd.root.join(DIR).join("inbox").join(tdrive_server::crypto::hex(&space));
    assert!(!inbox_dir.join(&s1).exists() && !inbox_dir.join(&s2).exists());
    let r = api.get(&listing, Some(a.owner.token())).await;
    assert_eq!(r.body["objects"].as_array().unwrap().len(), 0);
}
