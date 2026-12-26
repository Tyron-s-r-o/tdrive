// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared folders on the server: the space kind
//! from the genesis body, per-member permissions (`AddMember.perm`, owner-only `SetPermission`),
//! read-only members refused on item entries and inbox writes, the member's own inbox listing
//! for resumed uploads, streamed segment uploads with the reservation released on failure,
//! ranged reads, the owner's managed quota, removal, and path tricks through every endpoint.
//! Against a throwaway local `sshd`; tests skip with a message when it cannot start.
//!
//! Entries are built by hand (header + body + signature with the account key): the server sees
//! only the clear header, membership bodies and signatures, so these tests do not depend on the
//! client's verifier.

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
use tcore_space::body::{MemberBody, Perm, SpaceKind};
use tcore_space::entry::{Entry, Header, Kind};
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

async fn raw(
    server: &TestServer,
    method: Method,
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

fn error_of(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v["code"].as_str().map(str::to_owned))
        .unwrap_or_default()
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

/// A space as the test sees it: the owner's client state (for keys and grants only) and the
/// server's head, tracked here.
struct Space {
    id: [u8; 16],
    o: SpaceState,
    seq: u64,
    hash: [u8; 32],
    key_version: u32,
    secret: InviteSecret,
}

impl Space {
    fn header(&self, kind: Kind, who: &Person, subject: [u8; 16]) -> Header {
        Header {
            kind,
            space: self.id,
            seq: self.seq + 1,
            key_version: self.key_version,
            author: who.account(),
            device: who.device,
            subject,
            prev_hash: self.hash,
        }
    }
    fn entry(&self, kind: Kind, who: &Person, subject: [u8; 16], body: Vec<u8>) -> Entry {
        Entry::sign(self.header(kind, who, subject), body, &who.sk).unwrap()
    }
    fn accepted(&mut self, e: &Entry) {
        self.seq = e.header.seq;
        self.hash = e.hash();
    }
    fn link(&self, owner: &Person) -> InviteLink {
        InviteLink {
            origin: "https://x.eu".into(),
            space: self.id,
            secret: self.secret.clone(),
            owner: owner.account(),
            owner_key: owner.sk.public_key(),
        }
    }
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

/// Appends and expects `200`, then moves the tracked head.
async fn append_ok(server: &TestServer, who: &Person, s: &mut Space, e: &Entry) {
    let r = append(server, who, &s.id, e).await;
    assert_eq!(r.status, StatusCode::OK, "{:?} {:?}", e.header.kind, r.body);
    s.accepted(e);
}

/// Creates a space of `kind` (`None`: an album without the field) with a limit and an invite.
async fn create_space(
    server: &TestServer,
    owner: &mut Person,
    kind: Option<SpaceKind>,
    limit: i64,
) -> Space {
    let api = server.api();
    let mut rng = OsRandom;
    let id: [u8; 16] = random();
    let (mut o, genesis) = SpaceState::genesis(id, &owner.sk, owner.device, &mut rng).unwrap();
    // The owner's client state learns the space key from the plain genesis (same grant).
    o.apply(&genesis, &owner.mk.identity(), &mut owner.pins).unwrap();
    let mut body: MemberBody = serde_json::from_slice(&genesis.body).unwrap();
    body.space_kind = kind;
    let genesis =
        Entry::sign(genesis.header, serde_json::to_vec(&body).unwrap(), &owner.sk).unwrap();
    let r =
        api.post("/v1/spaces", json!({"entry": b64(&genesis.encode())}), Some(owner.token())).await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let r = api
        .send(
            Method::PATCH,
            &format!("/v1/spaces/{}", sid(&id)),
            Some(json!({"contribution_limit": limit})),
            Some(owner.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let secret = InviteSecret::generate(&mut rng).unwrap();
    let r = api
        .post(
            &format!("/v1/spaces/{}/invites", sid(&id)),
            json!({"invite_id": b64(&random::<16>()), "token_hash": b64(&secret.token_hash(&id)),
                   "expires_at": server.state.now() + 86_400}),
            Some(owner.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    Space { id, o, seq: 0, hash: genesis.hash(), key_version: 0, secret }
}

async fn ask_to_join(server: &TestServer, s: &Space, owner: &Person, who: &Person) {
    let link = s.link(owner);
    let join = link.join_request(&who.sk.card());
    let r = server
        .api()
        .post(
            "/v1/spaces/join",
            json!({"space_id": sid(&s.id), "token": b64(&s.secret.token(&s.id)),
                   "card": b64(&join.card), "mac": b64(&join.mac)}),
            Some(who.token()),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

/// The owner's `AddMember` for `who` with `perm` in the body (`None`: the field is absent).
fn add_member(s: &Space, owner: &Person, who: &Person, perm: Option<Perm>) -> Entry {
    let mut rng = OsRandom;
    let plain = s.o.add_member(&owner.sk, owner.device, &who.sk.card(), None, &mut rng).unwrap();
    let mut body: MemberBody = serde_json::from_slice(&plain.body).unwrap();
    body.perm = perm;
    s.entry(Kind::AddMember, owner, who.account(), serde_json::to_vec(&body).unwrap())
}

async fn join_with(
    server: &TestServer,
    s: &mut Space,
    owner: &Person,
    who: &Person,
    perm: Option<Perm>,
) {
    ask_to_join(server, s, owner, who).await;
    let add = add_member(s, owner, who, perm);
    append_ok(server, owner, s, &add).await;
}

fn set_perm(s: &Space, owner: &Person, subject: [u8; 16], perm: &str) -> Entry {
    s.entry(Kind::SetPermission, owner, subject, format!("{{\"perm\":\"{perm}\"}}").into_bytes())
}

/// An item entry's bytes as a member writes them (encrypted body; opaque to the server).
fn item(s: &Space, kind: Kind, who: &Person) -> Entry {
    s.entry(kind, who, [0; 16], random::<96>().to_vec())
}

async fn members_of(
    server: &TestServer,
    token: &str,
    space: &[u8; 16],
) -> BTreeMap<String, String> {
    let r = server.api().get(&format!("/v1/spaces/{}/members", sid(space)), Some(token)).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    r.body["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["account_id"].as_str().unwrap().to_owned(),
                m["permission"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

async fn put(
    server: &TestServer,
    token: &str,
    space: &[u8; 16],
    name: &str,
    bytes: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    raw(
        server,
        Method::PUT,
        &format!("/v1/spaces/{}/inbox/{name}", sid(space)),
        token,
        Some(bytes),
        None,
    )
    .await
}

async fn inbox_names(
    server: &TestServer,
    token: &str,
    space: &[u8; 16],
) -> (StatusCode, Vec<(String, i64)>) {
    let r = server.api().get(&format!("/v1/spaces/{}/inbox", sid(space)), Some(token)).await;
    let list = r.body["objects"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|o| (o["name"].as_str().unwrap().to_owned(), o["size"].as_i64().unwrap()))
                .collect()
        })
        .unwrap_or_default();
    (r.status, list)
}

async fn contributed(server: &TestServer, space: &[u8; 16]) -> i64 {
    let (n,): (i64,) = sqlx::query_as("SELECT contributed_bytes FROM spaces WHERE id = ?")
        .bind(&space[..])
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    n
}

/// Every file below `dir` with its size and hash (symlinks as their target text).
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
            } else if meta.file_type().is_symlink() {
                let t = std::fs::read_link(&p).unwrap();
                let t = t.to_string_lossy().into_owned().into_bytes();
                out.insert(p, (u64::MAX, sha256(&t)));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------

/// Kind from the genesis, permissions from `AddMember` and `SetPermission`, read-only members
/// refused on item entries and inbox writes at once, `SetPermission` only by the owner, only in
/// folders, never about the owner or a non-member.
#[tokio::test]
async fn folder_kind_and_permissions_on_the_server() {
    let Some(sshd) = start_sshd() else { return };
    let server = TestServer::start_with(base).await;
    let api = server.api();
    let mut owner = Person::new(&server, "owner").await;
    let reader = Person::new(&server, "reader").await;
    let editor = Person::new(&server, "editor").await;
    let stranger = Person::new(&server, "stranger").await;
    enable_box_key(&server, &sshd, &owner).await;

    // Kind from the genesis body.
    let mut f = create_space(&server, &mut owner, Some(SpaceKind::Folder), 1 << 30).await;
    let mut album = create_space(&server, &mut owner, None, 1 << 30).await;
    let explicit_album = create_space(&server, &mut owner, Some(SpaceKind::Album), 1 << 30).await;
    for (s, kind) in [(&f, "folder"), (&album, "album"), (&explicit_album, "album")] {
        let (k,): (String,) = sqlx::query_as("SELECT kind FROM spaces WHERE id = ?")
            .bind(&s.id[..])
            .fetch_one(&server.state.db)
            .await
            .unwrap();
        assert_eq!(k, kind);
    }
    let r = api.get("/v1/spaces", Some(owner.token())).await;
    let listed: BTreeMap<String, (String, String)> = r.body["spaces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["space_id"].as_str().unwrap().to_owned(),
                (
                    s["kind"].as_str().unwrap().to_owned(),
                    s["permission"].as_str().unwrap().to_owned(),
                ),
            )
        })
        .collect();
    assert_eq!(listed[&sid(&f.id)], ("folder".to_owned(), "edit".to_owned()));
    assert_eq!(listed[&sid(&album.id)], ("album".to_owned(), "edit".to_owned()));

    // A genesis with a permission is refused.
    {
        let mut rng = OsRandom;
        let id: [u8; 16] = random();
        let (_, g) = SpaceState::genesis(id, &owner.sk, owner.device, &mut rng).unwrap();
        let mut b: MemberBody = serde_json::from_slice(&g.body).unwrap();
        b.space_kind = Some(SpaceKind::Folder);
        b.perm = Some(Perm::Read);
        let g = Entry::sign(g.header, serde_json::to_vec(&b).unwrap(), &owner.sk).unwrap();
        let r =
            api.post("/v1/spaces", json!({"entry": b64(&g.encode())}), Some(owner.token())).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{:?}", r.body);
    }

    // AddMember stores perm: absent = edit.
    join_with(&server, &mut f, &owner, &reader, Some(Perm::Read)).await;
    join_with(&server, &mut f, &owner, &editor, None).await;
    let m = members_of(&server, reader.token(), &f.id).await;
    assert_eq!(m[&b64(&reader.account())], "read");
    assert_eq!(m[&b64(&editor.account())], "edit");
    assert_eq!(m[&b64(&owner.account())], "edit");
    let r = api.get(&format!("/v1/spaces/{}/members", sid(&f.id)), Some(reader.token())).await;
    assert_eq!(r.body["kind"], "folder");
    let r = api.get("/v1/spaces", Some(reader.token())).await;
    assert_eq!(r.body["spaces"][0]["kind"], "folder");
    assert_eq!(r.body["spaces"][0]["permission"], "read");

    // The reader: item entries and inbox writes refused; reads allowed.
    let seg = names::segment(&random(), 0);
    for kind in [Kind::AddItem, Kind::EditItem, Kind::TrashItem] {
        let r = append(&server, &reader, &f.id, &item(&f, kind, &reader)).await;
        assert_eq!((r.status, r.body["code"].as_str()), (StatusCode::FORBIDDEN, Some("read_only")));
    }
    let (st, body) = put(&server, reader.token(), &f.id, &seg, vec![7; 1000]).await;
    assert_eq!((st, error_of(&body).as_str()), (StatusCode::FORBIDDEN, "read_only"));
    assert_eq!(contributed(&server, &f.id).await, 0);
    let r = api.get(&format!("/v1/spaces/{}/log", sid(&f.id)), Some(reader.token())).await;
    assert_eq!(r.status, StatusCode::OK);
    // The editor writes.
    let e = item(&f, Kind::AddItem, &editor);
    append_ok(&server, &editor, &mut f, &e).await;

    // Owner-only kinds from members, SetPermission about itself included.
    for who in [&reader, &editor] {
        for e in [
            set_perm(&f, who, who.account(), "edit"),
            item(&f, Kind::RestoreItem, who),
            item(&f, Kind::PurgeItem, who),
            item(&f, Kind::SetInfo, who),
        ] {
            let r = append(&server, who, &f.id, &e).await;
            assert_eq!(
                (r.status, r.body["code"].as_str()),
                (StatusCode::FORBIDDEN, Some("owner_only"))
            );
        }
    }
    // SetPermission about the owner, a stranger, with a bad body or no subject.
    for e in [
        set_perm(&f, &owner, owner.account(), "read"),
        set_perm(&f, &owner, stranger.account(), "read"),
        set_perm(&f, &owner, [0; 16], "read"),
        set_perm(&f, &owner, reader.account(), "admin"),
        f.entry(Kind::SetPermission, &owner, reader.account(), b"{}".to_vec()),
        f.entry(Kind::SetPermission, &owner, reader.account(), b"not json".to_vec()),
    ] {
        let r = append(&server, &owner, &f.id, &e).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{:?}", r.body);
    }

    // Upgrade: allowed at once.
    let e = set_perm(&f, &owner, reader.account(), "edit");
    append_ok(&server, &owner, &mut f, &e).await;
    assert_eq!(members_of(&server, owner.token(), &f.id).await[&b64(&reader.account())], "edit");
    let e = item(&f, Kind::AddItem, &reader);
    append_ok(&server, &reader, &mut f, &e).await;
    let (st, body) = put(&server, reader.token(), &f.id, &seg, vec![7; 1000]).await;
    assert_eq!(st, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    // Downgrade: refused at once (also EditItem / TrashItem).
    let e = set_perm(&f, &owner, reader.account(), "read");
    append_ok(&server, &owner, &mut f, &e).await;
    for kind in [Kind::EditItem, Kind::TrashItem, Kind::AddItem] {
        let r = append(&server, &reader, &f.id, &item(&f, kind, &reader)).await;
        assert_eq!(r.body["code"], "read_only");
    }
    let (st, _) =
        put(&server, reader.token(), &f.id, &names::segment(&random(), 1), vec![7; 10]).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // A read-only member may still leave; then it is gone.
    let leave = f.entry(Kind::Leave, &reader, reader.account(), b"{}".to_vec());
    append_ok(&server, &reader, &mut f, &leave).await;
    let r = api.get(&format!("/v1/spaces/{}/log", sid(&f.id)), Some(reader.token())).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // SetPermission about a member that left.
    let r = append(&server, &owner, &f.id, &set_perm(&f, &owner, reader.account(), "edit")).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    // A re-invite takes the permission of the new AddMember.
    join_with(&server, &mut f, &owner, &reader, Some(Perm::Read)).await;
    assert_eq!(members_of(&server, owner.token(), &f.id).await[&b64(&reader.account())], "read");
    // AddMember never names a kind.
    {
        ask_to_join(&server, &f, &owner, &stranger).await;
        let plain = add_member(&f, &owner, &stranger, None);
        let mut b: MemberBody = serde_json::from_slice(&plain.body).unwrap();
        b.space_kind = Some(SpaceKind::Folder);
        let e =
            f.entry(Kind::AddMember, &owner, stranger.account(), serde_json::to_vec(&b).unwrap());
        let r = append(&server, &owner, &f.id, &e).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    // Albums: unchanged. No SetPermission, no perm in AddMember, members always edit.
    ask_to_join(&server, &album, &owner, &reader).await;
    let r =
        append(&server, &owner, &album.id, &add_member(&album, &owner, &reader, Some(Perm::Read)))
            .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r =
        append(&server, &owner, &album.id, &add_member(&album, &owner, &reader, Some(Perm::Edit)))
            .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    join_with(&server, &mut album, &owner, &reader, None).await;
    let r = append(&server, &owner, &album.id, &set_perm(&album, &owner, reader.account(), "read"))
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        members_of(&server, owner.token(), &album.id).await[&b64(&reader.account())],
        "edit"
    );
    let e = item(&album, Kind::AddItem, &reader);
    append_ok(&server, &reader, &mut album, &e).await;
    let r = api.get(&format!("/v1/spaces/{}/members", sid(&album.id)), Some(reader.token())).await;
    assert_eq!(r.body["kind"], "album");
}

/// A member sees only its own uploads; a multi-segment file resumes (present segments skipped,
/// an existing name 409, the limit counted once); a segment of 8 MiB + overhead streams in and
/// reads back in ranges; over 16 MiB and over the limit nothing is reserved; a failed box write
/// releases the reservation; the owner's managed quota holds for members' bytes.
#[tokio::test]
async fn member_inbox_resume_large_segments_limit_and_quota() {
    let Some(sshd) = start_sshd() else { return };
    let server = TestServer::start_with(base).await;
    let api = server.api();
    let mut owner = Person::new(&server, "owner").await;
    let a = Person::new(&server, "a").await;
    let b = Person::new(&server, "b").await;
    enable_box_key(&server, &sshd, &owner).await;
    const SEG: usize = 8 * 1024 * 1024 + 4096;
    let limit = i64::try_from(4 * SEG).unwrap();
    let mut f = create_space(&server, &mut owner, Some(SpaceKind::Folder), limit).await;
    join_with(&server, &mut f, &owner, &a, None).await;
    join_with(&server, &mut f, &owner, &b, Some(Perm::Edit)).await;

    // A file of three segments: the first two go up, then the upload "breaks".
    let fid: [u8; 16] = random();
    let segs: Vec<Vec<u8>> = (0..3u8)
        .map(|k| {
            let mut v = vec![0u8; SEG];
            for (i, x) in v.iter_mut().enumerate() {
                *x = (i as u8).wrapping_mul(31).wrapping_add(k);
            }
            v
        })
        .collect();
    for k in 0..2 {
        let (st, body) =
            put(&server, a.token(), &f.id, &names::segment(&fid, k), segs[k as usize].clone())
                .await;
        assert_eq!(st, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    }
    let b_seg = names::segment(&random(), 0);
    assert_eq!(put(&server, b.token(), &f.id, &b_seg, vec![1; 100]).await.0, StatusCode::CREATED);
    let used = contributed(&server, &f.id).await;
    assert_eq!(used, i64::try_from(2 * SEG).unwrap() + 100);

    // Listings: each member only its own, the owner everything.
    let (st, mine) = inbox_names(&server, a.token(), &f.id).await;
    assert_eq!(st, StatusCode::OK);
    let mut expect: Vec<(String, i64)> =
        (0..2).map(|k| (names::inbox_segment(&fid, k), i64::try_from(SEG).unwrap())).collect();
    expect.sort();
    assert_eq!(mine, expect);
    let (_, theirs) = inbox_names(&server, b.token(), &f.id).await;
    assert_eq!(theirs, vec![(format!("inbox/{b_seg}"), 100)]);
    let (_, all) = inbox_names(&server, owner.token(), &f.id).await;
    assert_eq!(all.len(), 3);
    let r = api.get(&format!("/v1/spaces/{}/inbox", sid(&f.id)), Some(b.token())).await;
    let text = r.body.to_string();
    assert!(!text.contains(&tdrive_server::crypto::hex(&fid)), "a member saw another's names");
    // Paging by name for members.
    let r = api
        .get(
            &format!("/v1/spaces/{}/inbox?after={}", sid(&f.id), names::segment(&fid, 0)),
            Some(a.token()),
        )
        .await;
    assert_eq!(r.body["objects"].as_array().unwrap().len(), 1);
    assert_eq!(r.body["objects"][0]["name"], names::inbox_segment(&fid, 1));
    for bad in ["..", "..%2F..%2Fx", "inbox%2Fc-00", "%00", &"c".repeat(5000)] {
        let r =
            api.get(&format!("/v1/spaces/{}/inbox?after={bad}", sid(&f.id)), Some(a.token())).await;
        assert!(r.status.is_client_error(), "after={bad}: {}", r.status);
    }

    // Resume: skip what is listed, upload the rest; an existing name stays 409 and the limit
    // counts each segment once.
    let present: Vec<String> = mine.iter().map(|(n, _)| n.clone()).collect();
    for k in 0..3u32 {
        if present.contains(&names::inbox_segment(&fid, k)) {
            continue;
        }
        let (st, _) =
            put(&server, a.token(), &f.id, &names::segment(&fid, k), segs[k as usize].clone())
                .await;
        assert_eq!(st, StatusCode::CREATED);
    }
    let (st, body) =
        put(&server, a.token(), &f.id, &names::segment(&fid, 1), segs[1].clone()).await;
    assert_eq!((st, error_of(&body).as_str()), (StatusCode::CONFLICT, "object_exists"));
    // Another member cannot take (or overwrite) a's name either.
    let (st, _) = put(&server, b.token(), &f.id, &names::segment(&fid, 0), vec![9; 10]).await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(contributed(&server, &f.id).await, i64::try_from(3 * SEG).unwrap() + 100);
    let inbox = sshd.root.join(DIR).join("inbox").join(tdrive_server::crypto::hex(&f.id));
    for k in 0..3u32 {
        assert_eq!(std::fs::read(inbox.join(names::segment(&fid, k))).unwrap(), segs[k as usize]);
    }

    // Ranged reads of a large segment (a resumed download), by another member.
    let path = format!("/v1/spaces/{}/o/{}", sid(&f.id), names::inbox_segment(&fid, 2));
    let (st, got) =
        raw(&server, Method::GET, &path, b.token(), None, Some("bytes=1000-2999")).await;
    assert_eq!(st, StatusCode::PARTIAL_CONTENT);
    assert_eq!(got, segs[2][1000..3000]);
    let tail = format!("bytes={}-", SEG - 10);
    let (st, got) = raw(&server, Method::GET, &path, b.token(), None, Some(&tail)).await;
    assert_eq!((st, got.as_slice()), (StatusCode::PARTIAL_CONTENT, &segs[2][SEG - 10..]));
    let (st, got) = raw(&server, Method::GET, &path, b.token(), None, None).await;
    assert_eq!((st, got.len()), (StatusCode::OK, SEG));

    // Over 16 MiB: refused while streaming, nothing reserved.
    let before = contributed(&server, &f.id).await;
    let big = names::segment(&random(), 0);
    let (st, _) = put(&server, a.token(), &f.id, &big, vec![0; 16 * 1024 * 1024 + 1]).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    let (st, _) = put(&server, a.token(), &f.id, &big, Vec::new()).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(contributed(&server, &f.id).await, before);
    assert!(!inbox.join(&big).exists());
    // Over the limit: 507, nothing reserved.
    let (st, body) = put(&server, a.token(), &f.id, &big, vec![0; SEG]).await;
    assert_eq!(
        (st, error_of(&body).as_str()),
        (StatusCode::INSUFFICIENT_STORAGE, "contribution_limit_reached")
    );
    assert_eq!(contributed(&server, &f.id).await, before);
    let (_, mine) = inbox_names(&server, a.token(), &f.id).await;
    assert_eq!(mine.len(), 3);

    // A box write that fails releases the reservation: the space's inbox folder is a file.
    let mut g = create_space(&server, &mut owner, Some(SpaceKind::Folder), 1 << 30).await;
    join_with(&server, &mut g, &owner, &a, None).await;
    let g_inbox = sshd.root.join(DIR).join("inbox").join(tdrive_server::crypto::hex(&g.id));
    std::fs::create_dir_all(g_inbox.parent().unwrap()).unwrap();
    std::fs::write(&g_inbox, b"not a folder").unwrap();
    let name = names::segment(&random(), 0);
    let (st, _) = put(&server, a.token(), &g.id, &name, vec![5; 4096]).await;
    assert!(st.is_server_error() || st.is_client_error(), "{st}");
    assert_ne!(st, StatusCode::CREATED);
    assert_eq!(contributed(&server, &g.id).await, 0);
    assert!(inbox_names(&server, a.token(), &g.id).await.1.is_empty());
    assert_eq!(std::fs::read(&g_inbox).unwrap(), b"not a folder");
    std::fs::remove_file(&g_inbox).unwrap();
    // Afterwards the same name goes up (the failed attempt left nothing).
    let (st, _) = put(&server, a.token(), &g.id, &name, vec![5; 4096]).await;
    assert_eq!(st, StatusCode::CREATED);

    // Tyron storage: the owner's managed quota holds for members' contributions.
    let now = server.state.now();
    let quota: i64 = 1 << 30;
    sqlx::query(
        "INSERT INTO managed_slots (id, label, state, quota_bytes, storage_box_id, home_directory, \
         account_id, claimed_at, used_bytes, measured_at, created_at, updated_at) \
         VALUES (?, 'test', 'claimed', ?, 1, '/home/x', ?, ?, ?, ?, ?, ?)",
    )
    .bind(&random::<16>()[..])
    .bind(quota)
    .bind(&owner.account()[..])
    .bind(now)
    .bind(quota - 6000)
    .bind(now - 5)
    .bind(now)
    .bind(now)
    .execute(&server.state.db)
    .await
    .unwrap();
    // Own box: the slot is not where the space lives; nothing changes.
    assert_eq!(
        put(&server, a.token(), &g.id, &names::segment(&random(), 0), vec![1; 7000]).await.0,
        StatusCode::CREATED
    );
    sqlx::query("UPDATE space_box_keys SET mode = 'managed_slot' WHERE account_id = ?")
        .bind(&owner.account()[..])
        .execute(&server.state.db)
        .await
        .unwrap();
    // Measured long ago: every contribution so far counts on top of the measurement; leave
    // 6000 bytes.
    let (written,): (i64,) = sqlx::query_as(
        "SELECT coalesce(sum(i.size), 0) FROM space_inbox i JOIN spaces s ON s.id = i.space_id \
         WHERE s.owner_id = ?",
    )
    .bind(&owner.account()[..])
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    sqlx::query("UPDATE managed_slots SET measured_at = ?, used_bytes = ? WHERE account_id = ?")
        .bind(now - 1000)
        .bind(quota - 6000 - written)
        .bind(&owner.account()[..])
        .execute(&server.state.db)
        .await
        .unwrap();
    let (st, body) =
        put(&server, a.token(), &g.id, &names::segment(&random(), 0), vec![1; 4000]).await;
    assert_eq!(st, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
    // 6000 left at measurement, 4000 written since: 2000 left.
    let (st, body) =
        put(&server, a.token(), &g.id, &names::segment(&random(), 0), vec![1; 2001]).await;
    assert_eq!(
        (st, error_of(&body).as_str()),
        (StatusCode::INSUFFICIENT_STORAGE, "owner_storage_full")
    );
    let (st, _) =
        put(&server, a.token(), &g.id, &names::segment(&random(), 0), vec![1; 2000]).await;
    assert_eq!(st, StatusCode::CREATED);
    // The owner's own writes are not members' contributions (its app checks its own quota).
    let (st, _) =
        put(&server, owner.token(), &g.id, &names::segment(&random(), 0), vec![1; 3000]).await;
    assert_eq!(st, StatusCode::CREATED);
    // A read-only slot takes nothing.
    sqlx::query("UPDATE managed_slots SET readonly = 1, used_bytes = 0 WHERE account_id = ?")
        .bind(&owner.account()[..])
        .execute(&server.state.db)
        .await
        .unwrap();
    let (st, _) = put(&server, a.token(), &g.id, &names::segment(&random(), 0), vec![1; 10]).await;
    assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE);
}

/// A removed member is refused at once by every endpoint; names and ids through every spaces
/// endpoint (the changed ones included) stay inside the folder; symlinks and hard links planted
/// in the folder or inbox are never followed for writing or overwritten.
#[tokio::test]
async fn removal_and_paths_in_a_shared_folder() {
    let Some(sshd) = start_sshd() else { return };
    let server = TestServer::start_with(base).await;
    let api = server.api();
    let mut owner = Person::new(&server, "owner").await;
    let editor = Person::new(&server, "editor").await;
    let reader = Person::new(&server, "reader").await;
    let gone = Person::new(&server, "gone").await;
    enable_box_key(&server, &sshd, &owner).await;
    let mut f = create_space(&server, &mut owner, Some(SpaceKind::Folder), 1 << 30).await;
    join_with(&server, &mut f, &owner, &editor, None).await;
    join_with(&server, &mut f, &owner, &reader, Some(Perm::Read)).await;
    join_with(&server, &mut f, &owner, &gone, None).await;
    let s = sid(&f.id);
    let hex = tdrive_server::crypto::hex(&f.id);
    let spaces = sshd.root.join(DIR);
    let folder = spaces.join(&hex);
    let inbox = spaces.join("inbox").join(&hex);
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::create_dir_all(&inbox).unwrap();

    // `gone` uploads one segment, then the owner removes it: refused at once everywhere.
    let gone_seg = names::segment(&random(), 0);
    assert_eq!(
        put(&server, gone.token(), &f.id, &gone_seg, vec![3; 64]).await.0,
        StatusCode::CREATED
    );
    let mut rng = OsRandom;
    let plain = f.o.rotate(&owner.sk, owner.device, Some(gone.account()), &mut rng).unwrap();
    f.key_version += 1;
    let remove = f.entry(Kind::RemoveMember, &owner, gone.account(), plain.body);
    append_ok(&server, &owner, &mut f, &remove).await;
    let t = gone.token();
    assert_eq!(
        api.get(&format!("/v1/spaces/{s}/log"), Some(t)).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        api.get(&format!("/v1/spaces/{s}/members"), Some(t)).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        api.get(&format!("/v1/spaces/{s}/inbox"), Some(t)).await.status,
        StatusCode::NOT_FOUND
    );
    let (st, _) =
        raw(&server, Method::GET, &format!("/v1/spaces/{s}/o/inbox/{gone_seg}"), t, None, None)
            .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(
        put(&server, t, &f.id, &names::segment(&random(), 0), vec![1; 8]).await.0,
        StatusCode::NOT_FOUND
    );
    let r = append(&server, &gone, &f.id, &item(&f, Kind::AddItem, &gone)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = api.get("/v1/spaces", Some(t)).await;
    assert!(r.body["spaces"].as_array().unwrap().is_empty());

    // Planted things: the owner's library, a hard link of it shared into the folder, symlinks to
    // it in the folder and the inbox under valid names, a hard link in the inbox.
    let lib = sshd.root.join("tdrive/acct/v1/blobs/ab");
    std::fs::create_dir_all(&lib).unwrap();
    std::fs::write(lib.join("library-blob"), b"the owner's original").unwrap();
    std::fs::write(lib.join("private-blob"), b"never shared").unwrap();
    let shared = names::segment(&random(), 0);
    std::fs::hard_link(lib.join("library-blob"), folder.join(&shared)).unwrap();
    let sym_folder = names::segment(&random(), 0);
    std::os::unix::fs::symlink(lib.join("private-blob"), folder.join(&sym_folder)).unwrap();
    let sym_inbox = names::segment(&random(), 0);
    std::os::unix::fs::symlink(lib.join("private-blob"), inbox.join(&sym_inbox)).unwrap();
    let hard_inbox = names::segment(&random(), 0);
    std::fs::hard_link(lib.join("library-blob"), inbox.join(&hard_inbox)).unwrap();
    let before = tree(&sshd.root);

    let (st, got) = raw(
        &server,
        Method::GET,
        &format!("/v1/spaces/{s}/o/{shared}"),
        reader.token(),
        None,
        None,
    )
    .await;
    assert_eq!((st, got.as_slice()), (StatusCode::OK, &b"the owner's original"[..]));
    for name in [sym_folder.clone(), format!("inbox/{sym_inbox}")] {
        let (st, got) = raw(
            &server,
            Method::GET,
            &format!("/v1/spaces/{s}/o/{name}"),
            editor.token(),
            None,
            None,
        )
        .await;
        assert!(st.is_client_error(), "symlink {name}: {st}");
        assert!(!got.windows(12).any(|w| w == b"never shared"));
    }

    let long = format!("c-{}.s0", "0".repeat(5000));
    let hostile = [
        "..",
        "../x",
        "..%2Fx",
        "%2e%2e%2f%2e%2e%2fsecret.txt",
        "../../blobs/ab/private-blob",
        "..%2F..%2Fblobs%2Fab%2Fprivate-blob",
        "inbox%2F..%2F..%2Fblobs%2Fab%2Fprivate-blob",
        "/etc/passwd",
        "%2Fetc%2Fpasswd",
        "inbox",
        "inbox/",
        ".",
        "head%00",
        "c-00000000000000000000000000000000.s0%00",
        "c-00000000000000000000000000000000.s0%00.jpg",
        "c-00000000000000000000000000000000.s0%2F..%2F..%2Fsecret.txt",
        "c-00000000000000000000000000000000.s1234567",
        "C-00000000000000000000000000000000.S0",
        "..%5C..%5Csecret.txt",
        "%c0%ae%c0%ae/secret.txt",
        "inbox//c-00000000000000000000000000000000.s0",
        &long,
        &"a".repeat(20_000),
    ];
    for name in hostile {
        for token in [editor.token(), reader.token(), owner.token()] {
            let (st, got) =
                raw(&server, Method::GET, &format!("/v1/spaces/{s}/o/{name}"), token, None, None)
                    .await;
            assert!(
                st.is_client_error() || st.is_redirection(),
                "GET o/{}: {st}",
                &name[..name.len().min(40)]
            );
            assert!(!got.windows(12).any(|w| w == b"never shared"));
            let (st, _) = put(&server, token, &f.id, name, b"overwritten".to_vec()).await;
            assert!(
                st.is_client_error() || st.is_redirection(),
                "PUT {}: {st}",
                &name[..name.len().min(40)]
            );
            let (st, _) = raw(
                &server,
                Method::DELETE,
                &format!("/v1/spaces/{s}/inbox/{name}"),
                token,
                None,
                None,
            )
            .await;
            assert!(
                st.is_client_error() || st.is_redirection(),
                "DELETE {}: {st}",
                &name[..name.len().min(40)]
            );
            let r = api.get(&format!("/v1/spaces/{s}/inbox?after={name}"), Some(token)).await;
            assert!(r.status != StatusCode::INTERNAL_SERVER_ERROR, "GET inbox?after: {}", r.status);
        }
    }
    // Planted symlink / hard link names in the inbox: never written through, whoever asks.
    for name in [&sym_inbox, &hard_inbox] {
        for token in [editor.token(), owner.token()] {
            let (st, _) = put(&server, token, &f.id, name, b"overwritten".to_vec()).await;
            assert!(st.is_client_error() || st.is_server_error(), "PUT {name}: {st}");
            assert_ne!(st, StatusCode::CREATED);
        }
        let (st, _) = put(&server, reader.token(), &f.id, name, b"overwritten".to_vec()).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    // Ids through every endpoint, the changed ones included.
    for id in ["..", "%2e%2e", "AAAA", &"A".repeat(4096), &b64(&random::<16>()), &format!("{s}%00")]
    {
        for (m, tail) in [
            (Method::GET, "/log"),
            (Method::GET, "/members"),
            (Method::GET, "/inbox"),
            (Method::GET, "/o/head"),
            (Method::PUT, "/inbox/c-00000000000000000000000000000000.s0"),
            (Method::DELETE, "/inbox/c-00000000000000000000000000000000.s0"),
        ] {
            for token in [editor.token(), reader.token(), owner.token()] {
                let body = (m == Method::PUT).then(|| vec![1u8; 4]);
                let (st, _) =
                    raw(&server, m.clone(), &format!("/v1/spaces/{id}{tail}"), token, body, None)
                        .await;
                assert!(st.is_client_error(), "{m} {}{tail}: {st}", &id[..id.len().min(40)]);
            }
        }
    }
    // Nothing on the box changed, the library file kept its bytes.
    assert_eq!(std::fs::read(lib.join("library-blob")).unwrap(), b"the owner's original");
    assert_eq!(std::fs::read(lib.join("private-blob")).unwrap(), b"never shared");
    let after = tree(&sshd.root);
    let changed: Vec<_> = after
        .iter()
        .filter(|(p, v)| before.get(*p) != Some(*v))
        .map(|(p, _)| p.clone())
        .chain(before.keys().filter(|p| !after.contains_key(*p)).cloned())
        .collect();
    assert!(changed.is_empty(), "files changed: {changed:?}");
    // The folder still works for its members.
    let e = item(&f, Kind::AddItem, &editor);
    append_ok(&server, &editor, &mut f, &e).await;
}

/// The share listener serves the static folder-invite page at `/s/<id>` (the secret stays in
/// the fragment); `/f/<id>` stays the file share viewer.
#[tokio::test]
async fn the_folder_invite_page_is_served() {
    let server = TestServer::start_with(base).await;
    let addr = server.share_addr.unwrap();
    let r = reqwest::get(format!("http://{addr}/s/PlwpqHamaT3csS6VKi80Vw")).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()["cache-control"], "no-store");
    let text = r.text().await.unwrap();
    assert!(text.contains("Shared folder") && text.contains("tDrive"), "{text}");
}
