// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared folders on the server: adversarial tests written independently of the code.
//! What `shared_folders.rs` already
//! proves (names, symlinks, read-only refusals, resume, quota arithmetic) is not repeated; these
//! are the races and the lifecycle around it:
//!
//! - chunked uploads in parallel, by one member and by two, never overrun the members' limit and
//!   never store one name twice;
//! - a member with `edit` is never an owner, on any endpoint;
//! - a share that was stopped (space deleted) or whose owner's account is gone takes no stale
//!   write and serves nothing, whatever the member still holds;
//! - a member that left is out at once and its rights do not come back with a replayed entry.
//!
//! The helpers are those of `shared_folders.rs` (a test file is its own crate).
#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::cast_possible_wrap,
    clippy::cast_possible_truncation,
    clippy::items_after_statements,
    dead_code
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

// ---------------------------------------------------------------------------------------------

async fn inbox_rows(server: &TestServer, space: &[u8; 16]) -> Vec<(String, i64)> {
    sqlx::query_as("SELECT name, size FROM space_inbox WHERE space_id = ? ORDER BY name")
        .bind(&space[..])
        .fetch_all(&server.state.db)
        .await
        .unwrap()
}

fn files_in(dir: &Path) -> BTreeMap<String, u64> {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| {
                    (e.file_name().to_string_lossy().into_owned(), e.metadata().unwrap().len())
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A large file is many segments, and a client sends several at once. Two members with their
/// own clients send as many as they can in parallel, more than the limit allows: what is stored
/// and what is counted never exceeds the limit, the count is exactly what is stored, and one
/// name is never stored twice (two members racing for one name: one wins).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn adversarial_parallel_chunk_uploads_never_overrun_the_limit() {
    let Some(sshd) = start_sshd() else { return };
    let server = TestServer::start_with(base).await;
    let mut owner = Person::new(&server, "owner").await;
    let a = Person::new(&server, "a").await;
    let b = Person::new(&server, "b").await;
    enable_box_key(&server, &sshd, &owner).await;
    const SEG: usize = 512 * 1024;
    // Room for five and a half segments.
    let limit = i64::try_from(5 * SEG + SEG / 2).unwrap();
    let mut f = create_space(&server, &mut owner, Some(SpaceKind::Folder), limit).await;
    join_with(&server, &mut f, &owner, &a, None).await;
    join_with(&server, &mut f, &owner, &b, Some(Perm::Edit)).await;
    let inbox = sshd.root.join(DIR).join("inbox").join(tdrive_server::crypto::hex(&f.id));

    let fid_a: [u8; 16] = random();
    let fid_b: [u8; 16] = random();
    let shared: [u8; 16] = random();
    let mut tasks = tokio::task::JoinSet::new();
    for k in 0..8u32 {
        for (who, fid) in [(&a, fid_a), (&b, fid_b)] {
            let (base, token, space) = (server.base.clone(), who.token().to_owned(), f.id);
            tasks.spawn(async move {
                let r = reqwest::Client::new()
                    .put(format!(
                        "{base}/v1/spaces/{}/inbox/{}",
                        sid(&space),
                        names::segment(&fid, k)
                    ))
                    .header("tdrive-client", "macos/1.0.0")
                    .bearer_auth(token)
                    .body(vec![k as u8; SEG])
                    .send()
                    .await
                    .unwrap();
                (names::segment(&fid, k), r.status())
            });
        }
    }
    // Both members race for the same name, several times each.
    for _ in 0..3 {
        for who in [&a, &b] {
            let (base, token, space) = (server.base.clone(), who.token().to_owned(), f.id);
            tasks.spawn(async move {
                let r = reqwest::Client::new()
                    .put(format!(
                        "{base}/v1/spaces/{}/inbox/{}",
                        sid(&space),
                        names::segment(&shared, 0)
                    ))
                    .header("tdrive-client", "macos/1.0.0")
                    .bearer_auth(token)
                    .body(vec![0xee; 1000])
                    .send()
                    .await
                    .unwrap();
                (names::segment(&shared, 0), r.status())
            });
        }
    }
    let mut created = Vec::new();
    let mut other: BTreeMap<u16, usize> = BTreeMap::new();
    while let Some(r) = tasks.join_next().await {
        let (name, status) = r.unwrap();
        if status == StatusCode::CREATED {
            created.push(name);
        } else {
            *other.entry(status.as_u16()).or_default() += 1;
        }
    }
    for status in other.keys() {
        assert!(
            [409, 429, 507].contains(status),
            "an upload ended with {status} (expected created, exists, busy or full): {other:?}"
        );
    }
    let same = created.iter().filter(|n| **n == names::segment(&shared, 0)).count();
    assert!(same <= 1, "one name was stored {same} times");
    let rows = inbox_rows(&server, &f.id).await;
    let counted = contributed(&server, &f.id).await;
    let sum: i64 = rows.iter().map(|(_, s)| *s).sum();
    assert_eq!(counted, sum, "the count is what is stored: {rows:?}");
    assert!(counted <= limit, "members stored {counted} bytes with a limit of {limit}");
    assert_eq!(rows.len(), created.len(), "rows {rows:?}, created {created:?}, refused {other:?}");
    // On the box: exactly those objects, with those sizes; nothing left of a refused upload.
    let on_box = files_in(&inbox);
    let expect: BTreeMap<String, u64> = rows
        .iter()
        .map(|(n, s)| (n.trim_start_matches("inbox/").to_owned(), u64::try_from(*s).unwrap()))
        .collect();
    assert_eq!(on_box, expect);
    assert!(created.len() >= 5, "the limit had room for five segments: {created:?} {other:?}");
    // No temporary upload file is left behind (other tests of this file upload at the same
    // time: theirs are gone within moments too).
    let leftovers = || -> Vec<PathBuf> {
        std::fs::read_dir(std::env::temp_dir())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("tdrive-space-"))
            .filter(|e| {
                e.metadata()
                    .and_then(|m| m.modified())
                    .is_ok_and(|t| t.elapsed().is_ok_and(|d| d.as_secs() < 120))
            })
            .map(|e| e.path())
            .collect()
    };
    let mut left = leftovers();
    for _ in 0..40 {
        if left.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        left = leftovers();
    }
    assert!(left.is_empty(), "upload temp files left: {left:?}");
}

/// A member with `edit` may add, edit and trash items and upload — nothing more. Every
/// owner-only endpoint refuses it and changes nothing; so does a second genesis for the id.
#[tokio::test]
async fn adversarial_an_edit_member_is_never_the_owner() {
    let Some(sshd) = start_sshd() else { return };
    let server = TestServer::start_with(base).await;
    let api = server.api();
    let mut owner = Person::new(&server, "owner").await;
    let mut editor = Person::new(&server, "editor").await;
    let other = Person::new(&server, "other").await;
    let wants_in = Person::new(&server, "wants-in").await;
    enable_box_key(&server, &sshd, &owner).await;
    let mut f = create_space(&server, &mut owner, Some(SpaceKind::Folder), 1 << 20).await;
    join_with(&server, &mut f, &owner, &editor, Some(Perm::Edit)).await;
    join_with(&server, &mut f, &owner, &other, Some(Perm::Edit)).await;
    ask_to_join(&server, &f, &owner, &wants_in).await;
    let s = sid(&f.id);
    let t = editor.token();
    let others_seg = names::segment(&random(), 0);
    assert_eq!(
        put(&server, other.token(), &f.id, &others_seg, vec![1; 500]).await.0,
        StatusCode::CREATED
    );
    let own_seg = names::segment(&random(), 0);
    assert_eq!(put(&server, t, &f.id, &own_seg, vec![2; 500]).await.0, StatusCode::CREATED);

    let invite = json!({"invite_id": b64(&random::<16>()), "token_hash": b64(&random::<32>()),
                        "expires_at": server.state.now() + 3600});
    let head = json!({"head": b64(&[0u8; 128])});
    let calls: Vec<(Method, String, Option<Value>)> = vec![
        (
            Method::PATCH,
            format!("/v1/spaces/{s}"),
            Some(json!({"contribution_limit": 1_000_000_000_000_i64})),
        ),
        (Method::DELETE, format!("/v1/spaces/{s}"), None),
        (Method::PUT, format!("/v1/spaces/{s}/head"), Some(head)),
        (Method::POST, format!("/v1/spaces/{s}/invites"), Some(invite)),
        (Method::GET, format!("/v1/spaces/{s}/invites"), None),
        (Method::GET, format!("/v1/spaces/{s}/joins"), None),
        (Method::DELETE, format!("/v1/spaces/{s}/joins/{}", b64(&wants_in.account())), None),
        (Method::DELETE, format!("/v1/spaces/{s}/inbox/{others_seg}"), None),
        (Method::DELETE, format!("/v1/spaces/{s}/inbox/{own_seg}"), None),
    ];
    for (method, path, body) in calls {
        let r = api.send(method.clone(), &path, body, Some(t)).await;
        assert!(
            r.status == StatusCode::FORBIDDEN || r.status == StatusCode::NOT_FOUND,
            "{method} {path}: {} {:?}",
            r.status,
            r.body
        );
    }
    // The member sees no join request of the folder in its own list of requests to approve.
    let r = api.get("/v1/spaces/joins", Some(t)).await;
    assert!(r.status == StatusCode::OK, "{:?}", r.body);
    assert!(!r.body.to_string().contains(&b64(&wants_in.account())), "{:?}", r.body);
    // The owner's view is unchanged.
    let (limit,): (i64,) = sqlx::query_as("SELECT contribution_limit FROM spaces WHERE id = ?")
        .bind(&f.id[..])
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(limit, 1 << 20);
    assert_eq!(inbox_rows(&server, &f.id).await.len(), 2);
    let r = api.get(&format!("/v1/spaces/{s}/joins"), Some(owner.token())).await;
    assert_eq!(r.body["joins"].as_array().map(Vec::len), Some(1), "{:?}", r.body);
    // Owner-only kinds, each signed correctly by the member on the right head.
    for kind in [
        Kind::AddMember,
        Kind::RemoveMember,
        Kind::Rotate,
        Kind::Close,
        Kind::SetInfo,
        Kind::SetPermission,
        Kind::RestoreItem,
        Kind::PurgeItem,
    ] {
        let subject = if kind.membership() && kind != Kind::Rotate && kind != Kind::Close {
            other.account()
        } else {
            [0; 16]
        };
        let e = f.entry(kind, &editor, subject, b"{\"perm\":\"read\",\"grants\":[]}".to_vec());
        let r = append(&server, &editor, &f.id, &e).await;
        assert_eq!(
            (r.status, r.code()),
            (StatusCode::FORBIDDEN, "owner_only"),
            "{kind:?}: {:?}",
            r.body
        );
    }
    // A second genesis for this id, by the member: the folder stays the owner's.
    let mut rng = OsRandom;
    let (_, genesis) =
        SpaceState::genesis_of(f.id, SpaceKind::Folder, &editor.sk, editor.device, &mut rng)
            .unwrap();
    let r = api.post("/v1/spaces", json!({"entry": b64(&genesis.encode())}), Some(t)).await;
    assert!(r.status.is_client_error(), "{} {:?}", r.status, r.body);
    let (owner_id,): (Vec<u8>,) = sqlx::query_as("SELECT owner_id FROM spaces WHERE id = ?")
        .bind(&f.id[..])
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(owner_id, owner.account());
    let _ = &mut editor.pins;
    // And it still works as a member.
    let e = item(&f, Kind::AddItem, &editor);
    append_ok(&server, &editor, &mut f, &e).await;
}

/// `PUT` of 256 KiB over a plain socket: the first half at once, the second half when `gate`
/// fires. Returns the status (0 when the server closed the connection without one).
async fn slow_put(
    base: String,
    path: String,
    token: String,
    gate: tokio::sync::oneshot::Receiver<()>,
) -> u16 {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    const TOTAL: usize = 256 * 1024;
    let host = base.trim_start_matches("http://").to_owned();
    let mut s = tokio::net::TcpStream::connect(&host).await.unwrap();
    let head = format!(
        "PUT {path} HTTP/1.1\r\nhost: {host}\r\ntdrive-client: macos/1.0.0\r\n\
         authorization: Bearer {token}\r\ncontent-length: {TOTAL}\r\nconnection: close\r\n\r\n"
    );
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(&vec![7u8; TOTAL / 2]).await.unwrap();
    s.flush().await.unwrap();
    let _ = gate.await;
    // The server may have answered and closed already; then these writes fail, which is fine.
    let _ = s.write_all(&vec![7u8; TOTAL / 2]).await;
    let _ = s.flush().await;
    let mut answer = Vec::new();
    let _ =
        tokio::time::timeout(std::time::Duration::from_secs(20), s.read_to_end(&mut answer)).await;
    String::from_utf8_lossy(&answer).split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0)
}

/// The owner stops sharing (the space is deleted) while a member's client still holds
/// everything: its token, the head it built on, a half-sent file. Nothing it sends afterwards
/// is taken, nothing is served, and its upload that was in flight leaves no reservation. The
/// same after the owner's account is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_a_stopped_share_takes_no_stale_write_and_serves_nothing() {
    let Some(sshd) = start_sshd() else { return };
    let server = TestServer::start_with(base).await;
    let api = server.api();
    let mut owner = Person::new(&server, "owner").await;
    let member = Person::new(&server, "member").await;
    enable_box_key(&server, &sshd, &owner).await;
    for by_account_deletion in [false, true] {
        let mut f = create_space(&server, &mut owner, Some(SpaceKind::Folder), 1 << 30).await;
        join_with(&server, &mut f, &owner, &member, Some(Perm::Edit)).await;
        let s = sid(&f.id);
        let t = member.token();
        let fid: [u8; 16] = random();
        assert_eq!(
            put(&server, t, &f.id, &names::segment(&fid, 0), vec![1; 4096]).await.0,
            StatusCode::CREATED
        );
        // An entry the member built before the stop, valid on the head it knew.
        let stale = item(&f, Kind::AddItem, &member);
        // An upload in flight while the space goes: half of the body is sent before the stop,
        // the rest after it.
        let (go, gate) = tokio::sync::oneshot::channel::<()>();
        let slow = tokio::spawn(slow_put(
            server.base.clone(),
            format!("/v1/spaces/{}/inbox/{}", sid(&f.id), names::segment(&fid, 1)),
            t.to_owned(),
            gate,
        ));
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        if by_account_deletion {
            let ticket = reauth(&server, owner.token(), &owner.user.password).await;
            let r = api
                .send(
                    Method::DELETE,
                    "/v1/account",
                    Some(json!({"reauth_ticket": ticket})),
                    Some(owner.token()),
                )
                .await;
            assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
        } else {
            let close = f.entry(Kind::Close, &owner, [0; 16], Vec::new());
            let r = append(&server, &owner, &f.id, &close).await;
            assert!(
                r.status == StatusCode::OK || r.status == StatusCode::UNPROCESSABLE_ENTITY,
                "{:?}",
                r.body
            );
            let r = api
                .send(Method::DELETE, &format!("/v1/spaces/{s}"), None, Some(owner.token()))
                .await;
            assert_eq!(r.status, StatusCode::NO_CONTENT);
        }
        go.send(()).unwrap();
        let in_flight = slow.await.unwrap();
        assert_ne!(in_flight, 201, "an upload that ended after the stop was stored");
        assert!(in_flight == 404 || in_flight == 0, "the in-flight upload ended with {in_flight}");
        // The stale write, on every route.
        let r = append(&server, &member, &f.id, &stale).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "stale append: {:?}", r.body);
        let (st, _) = put(&server, t, &f.id, &names::segment(&fid, 2), vec![1; 100]).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "stale upload");
        for path in [
            format!("/v1/spaces/{s}/log"),
            format!("/v1/spaces/{s}/members"),
            format!("/v1/spaces/{s}/inbox"),
            format!("/v1/spaces/{s}/o/inbox/{}", names::segment(&fid, 0)),
            format!("/v1/spaces/{s}/o/head"),
        ] {
            let r = api.get(&path, Some(t)).await;
            assert_eq!(r.status, StatusCode::NOT_FOUND, "GET {path}: {:?}", r.body);
        }
        let r = api.get("/v1/spaces", Some(t)).await;
        assert!(!r.body.to_string().contains(&s), "the space is still listed: {:?}", r.body);
        // Nothing of it is left in the server's tables.
        for (table, sql) in [
            ("spaces", "SELECT count(*) FROM spaces WHERE id = ?"),
            ("space_members", "SELECT count(*) FROM space_members WHERE space_id = ?"),
            ("space_log", "SELECT count(*) FROM space_log WHERE space_id = ?"),
            ("space_inbox", "SELECT count(*) FROM space_inbox WHERE space_id = ?"),
            ("space_invites", "SELECT count(*) FROM space_invites WHERE space_id = ?"),
            ("space_joins", "SELECT count(*) FROM space_joins WHERE space_id = ?"),
        ] {
            let (n,): (i64,) =
                sqlx::query_as(sql).bind(&f.id[..]).fetch_one(&server.state.db).await.unwrap();
            assert_eq!(n, 0, "{table} still holds rows of the deleted space");
        }
        if by_account_deletion {
            break;
        }
    }
}

/// A member leaves: it is out at once (reads, uploads, listings, appends), the entry cannot be
/// used again, another member cannot "leave" for it, and its uploads stay counted until the
/// owner deals with them (they are named by items the others still read).
#[tokio::test]
async fn adversarial_a_member_that_left_is_out_and_cannot_be_left_for() {
    let Some(sshd) = start_sshd() else { return };
    let server = TestServer::start_with(base).await;
    let api = server.api();
    let mut owner = Person::new(&server, "owner").await;
    let leaver = Person::new(&server, "leaver").await;
    let stays = Person::new(&server, "stays").await;
    enable_box_key(&server, &sshd, &owner).await;
    let mut f = create_space(&server, &mut owner, Some(SpaceKind::Folder), 1 << 20).await;
    join_with(&server, &mut f, &owner, &leaver, Some(Perm::Edit)).await;
    join_with(&server, &mut f, &owner, &stays, Some(Perm::Edit)).await;
    let s = sid(&f.id);
    let seg = names::segment(&random(), 0);
    assert_eq!(
        put(&server, leaver.token(), &f.id, &seg, vec![9; 700]).await.0,
        StatusCode::CREATED
    );
    // Somebody else's Leave for the leaver: refused.
    let forged = f.entry(Kind::Leave, &stays, leaver.account(), Vec::new());
    let r = append(&server, &stays, &f.id, &forged).await;
    assert!(r.status.is_client_error(), "{} {:?}", r.status, r.body);
    assert_eq!(members_of(&server, owner.token(), &f.id).await.len(), 3);
    // The real one.
    let leave = f.entry(Kind::Leave, &leaver, leaver.account(), Vec::new());
    append_ok(&server, &leaver, &mut f, &leave).await;
    let t = leaver.token();
    for (method, path) in [
        (Method::GET, format!("/v1/spaces/{s}/log")),
        (Method::GET, format!("/v1/spaces/{s}/members")),
        (Method::GET, format!("/v1/spaces/{s}/inbox")),
        (Method::GET, format!("/v1/spaces/{s}/o/inbox/{seg}")),
    ] {
        let r = api.send(method, &path, None, Some(t)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(
        put(&server, t, &f.id, &names::segment(&random(), 0), vec![1; 10]).await.0,
        StatusCode::NOT_FOUND
    );
    let e = item(&f, Kind::AddItem, &leaver);
    assert_eq!(append(&server, &leaver, &f.id, &e).await.status, StatusCode::NOT_FOUND);
    // Its upload is still there for the others and still counted.
    let (st, got) = raw(
        &server,
        Method::GET,
        &format!("/v1/spaces/{s}/o/inbox/{seg}"),
        stays.token(),
        None,
        None,
    )
    .await;
    assert_eq!((st, got.len()), (StatusCode::OK, 700));
    assert_eq!(contributed(&server, &f.id).await, 700);
    // The folder goes on: the owner starts a new key for those who stay.
    let mut rng = OsRandom;
    let plain = f.o.rotate(&owner.sk, owner.device, None, &mut rng).unwrap();
    f.key_version += 1;
    let rotate = f.entry(Kind::Rotate, &owner, [0; 16], plain.body);
    append_ok(&server, &owner, &mut f, &rotate).await;
    let e = item(&f, Kind::AddItem, &stays);
    append_ok(&server, &stays, &mut f, &e).await;
}

/// In a shared folder the members' files stay in the inbox for good, so there are soon more
/// than a thousand of them. The owner's device must be able to see every one (it releases the
/// uploads nobody announced): `?after=` pages through all of them by name. Without `after` the
/// answer is the oldest thousand, as before. A member still sees only its own.
#[tokio::test]
async fn adversarial_the_owner_can_list_every_upload_not_only_the_oldest_thousand() {
    let Some(sshd) = start_sshd() else { return };
    let server = TestServer::start_with(base).await;
    let api = server.api();
    let mut owner = Person::new(&server, "owner").await;
    let member = Person::new(&server, "member").await;
    let other = Person::new(&server, "other").await;
    enable_box_key(&server, &sshd, &owner).await;
    let mut f = create_space(&server, &mut owner, Some(SpaceKind::Folder), 1 << 40).await;
    join_with(&server, &mut f, &owner, &member, Some(Perm::Edit)).await;
    join_with(&server, &mut f, &owner, &other, Some(Perm::Edit)).await;
    let s = sid(&f.id);
    // 2,300 uploads as the server records them (rows; the bytes are not needed for a listing):
    // the oldest 1,100 by one member, then one more by the other, then the rest.
    let now = server.state.now();
    let mut all = Vec::new();
    let late: [u8; 16] = [0xff; 16];
    for i in 0..2300u32 {
        let mut fid = [0u8; 16];
        fid[..4].copy_from_slice(&(i.wrapping_mul(2_654_435_761)).to_be_bytes());
        let (name, who) = if i == 1100 {
            (names::inbox_segment(&late, 0), &other)
        } else {
            (names::inbox_segment(&fid, i % 7), &member)
        };
        sqlx::query(
            "INSERT INTO space_inbox (space_id, name, uploader_id, size, created_at) VALUES (?, ?, ?, 10, ?)",
        )
        .bind(&f.id[..])
        .bind(&name)
        .bind(&who.account()[..])
        .bind(now - 100_000 + i64::from(i))
        .execute(&server.state.db)
        .await
        .unwrap();
        all.push(name);
    }
    all.sort();
    let page = |after: Option<String>, token: String| {
        let (api, s) = (server.api(), s.clone());
        async move {
            let path = match after {
                Some(a) => format!("/v1/spaces/{s}/inbox?after={a}"),
                None => format!("/v1/spaces/{s}/inbox"),
            };
            let r = api.get(&path, Some(&token)).await;
            assert_eq!(r.status, StatusCode::OK, "{path}: {:?}", r.body);
            r.body["objects"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| o["name"].as_str().unwrap().to_owned())
                .collect::<Vec<String>>()
        }
    };
    // As before: the oldest thousand; the late upload is not among them.
    let legacy = page(None, owner.token().to_owned()).await;
    assert_eq!(legacy.len(), 1000);
    assert!(!legacy.contains(&names::inbox_segment(&late, 0)));
    // By name, page after page: everything, each once, in order.
    let mut seen = Vec::new();
    let mut after = String::new();
    for _ in 0..10 {
        let got = page(Some(after.clone()), owner.token().to_owned()).await;
        let Some(last) = got.last().cloned() else { break };
        assert!(got.len() <= 1000);
        seen.extend(got);
        after = last.trim_start_matches("inbox/").to_owned();
    }
    assert_eq!(seen, all, "the owner's pages are every upload, in name order");
    assert!(seen.contains(&names::inbox_segment(&late, 0)));
    // A member: only its own, with or without `after`.
    let mine = page(None, other.token().to_owned()).await;
    assert_eq!(mine, vec![names::inbox_segment(&late, 0)]);
    // `after` must be a segment name (or empty, for the owner).
    for bad in ["..", "inbox/x", "c-zz.s0", "%2e%2e%2f", "'; DROP TABLE space_inbox;--"] {
        let r = api.get(&format!("/v1/spaces/{s}/inbox?after={bad}"), Some(owner.token())).await;
        assert!(r.status.is_client_error(), "after={bad}: {}", r.status);
    }
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM space_inbox WHERE space_id = ?")
        .bind(&f.id[..])
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(n, 2300);
}
