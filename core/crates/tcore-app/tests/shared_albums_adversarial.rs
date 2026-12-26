// SPDX-License-Identifier: Apache-2.0
//! Shared albums, adversarial end-to-end tests (written independently of the code): real accounts
//! against the real `tdrive-server` and a local `sshd` as the owner's box.
//!
//! - a member's contribution cannot pull a photo of the owner's private library into the album
//!   (its claimed capture time and shape are untrusted), neither at adoption nor later when the
//!   owner's own photo of that moment arrives;
//! - a server that rolls the log back, withholds entries the owner signed or lies about
//!   membership is noticed, also after the app restarted; the owner can still delete an album
//!   that is blocked;
//! - objects swapped between albums or changed on the box never reach a member as a photo;
//! - lifecycle: an invite approved on another device of the owner, two devices of the owner
//!   allowing at once, a member whose account is deleted, the owner deleting the album or the
//!   account.
//!
//! A "malicious server" is the real server with its database edited behind its back, or the real
//! server behind a proxy that rewrites its answers ([`evil::Proxy`]).
#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::type_complexity,
    clippy::format_push_string,
    reason = "linear end-to-end scenarios and a small test proxy"
)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use tcore_app::{AppError, AssetDraft, ContributionInput, Profile, SharedAlbumStatus};
use tcore_meta::NodeId;
use tcore_meta::photo::{CaptureTime, ResourceRole, TimeSource, kind};
use tcore_space::entry::{Entry, Kind};
use tcore_store::testing::LocalSshd;

const PW: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(90);
const T0: i64 = 1_700_000_000_000;

fn home(sshd: &LocalSshd) -> String {
    std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned()
}

fn draft(source: &str, t: i64) -> AssetDraft {
    AssetDraft {
        source_key: Some(source.to_owned()),
        role: Some(ResourceRole::Original),
        capture: Some(CaptureTime {
            utc_ms: t,
            tz_offset_min: Some(60),
            source: TimeSource::Embedded,
        }),
        kind: kind::PHOTO,
        width: 4032,
        height: 3024,
        duration_ms: 0,
        favorite: false,
        uti: Some("public.jpeg".into()),
        hidden: false,
    }
}

async fn until<F, Fut>(timeout: Duration, mut f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if f().await {
            return true;
        }
        if tokio::time::Instant::now() > deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// An owner with a library album of `shared` photos shared as an album, and one member in it.
struct World {
    sshd: LocalSshd,
    server: TestServer,
    /// In front of the server for the side chosen with [`Via`]; passes everything until told.
    proxy: evil::Proxy,
    a: Device,
    a_mail: String,
    b: Device,
    b_mail: String,
    b_account: String,
    /// Shared album id (32 hex).
    id: String,
    /// The owner's library album.
    album: NodeId,
    /// The library photos in the album.
    ids: Vec<NodeId>,
    /// Their plaintext.
    plain: Vec<Vec<u8>>,
    work: PathBuf,
}

async fn import(p: &Profile, work: &Path, name: &str, bytes: &[u8], t: i64) -> NodeId {
    let f = work.join(name);
    std::fs::write(&f, bytes).unwrap();
    p.import_photo_resource(&f, draft(&format!("dev:{name}"), t)).await.unwrap().0
}

/// Whose requests go through the tampering proxy ([`evil::Proxy`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Via {
    Nobody,
    Owner,
    Member,
}

async fn world(tag: &str, shared: usize, limit: u64) -> Option<World> {
    world_with(tag, shared, limit, Via::Nobody).await
}

async fn world_with(tag: &str, shared: usize, limit: u64, via: Via) -> Option<World> {
    let sshd = sshd_in_root()?;
    let server = TestServer::start().await;
    let proxy = evil::Proxy::start(server.port).await;
    let url = |who: Via| if via == who { proxy.url() } else { server.url() };
    let a = device(&url(Via::Owner), &format!("{tag}-owner"), false).await;
    let a_mail = email();
    sign_up(&server, &a, &a_mail, PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;
    let work = scratch(&format!("{tag}-work"));
    let mut ids = Vec::new();
    let mut plain = Vec::new();
    for i in 0..shared {
        // One segmented photo, the rest small (packed).
        let n = if i == 0 { 20_000 } else { 1_500 + i * 10 };
        let bytes = content(n, u8::try_from(i).unwrap() + 3, b"PLAIN-SHARED");
        let t = T0 + i64::try_from(i).unwrap() * 60_000;
        ids.push(import(&a.profile, &work, &format!("s{i}.jpg"), &bytes, t).await);
        plain.push(bytes);
    }
    let album = a.profile.create_photo_album(None, "Trip", false, None).await.unwrap();
    a.profile.add_to_photo_album(album, &ids, None).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    a.profile.set_up_shared_album_storage_for_tests(Some(PW.into()), &home(&sshd)).await.unwrap();
    let id = a.profile.share_photo_album(album, "Trip", limit).await.unwrap();
    let b = device(&url(Via::Member), &format!("{tag}-member"), false).await;
    let b_mail = email();
    sign_up(&server, &b, &b_mail, PW).await;
    let b_account = join(&a.profile, &b.profile, &id).await;
    Some(World {
        sshd,
        server,
        proxy,
        a,
        a_mail,
        b,
        b_mail,
        b_account,
        id,
        album,
        ids,
        plain,
        work,
    })
}

/// `member` joins album `id` with a fresh invite and the owner allows it; returns its account.
async fn join(owner: &Profile, member: &Profile, id: &str) -> String {
    let invite = owner.create_shared_album_invite(id, 1).await.unwrap();
    member.accept_shared_album_invite(&invite.url).await.unwrap();
    let reqs = owner.shared_album_join_requests().await.unwrap();
    let before: Vec<String> =
        owner.shared_album_members(id).await.unwrap().into_iter().map(|m| m.account).collect();
    let r = reqs.iter().find(|r| r.album_id == id && !before.contains(&r.account)).unwrap();
    owner.allow_shared_album_join(id, &r.account, false).await.unwrap();
    assert!(
        member
            .shared_albums()
            .await
            .unwrap()
            .iter()
            .any(|s| s.id == id && s.status == SharedAlbumStatus::Active),
        "the member is in"
    );
    r.account.clone()
}

fn junk(work: &Path, name: &str, seed: u8) -> PathBuf {
    let p = work.join(name);
    std::fs::write(&p, content(300, seed, b"JUNK")).unwrap();
    p
}

fn contribution(path: &Path, taken_ms: i64, width: u32, height: u32) -> ContributionInput {
    ContributionInput {
        path: path.to_string_lossy().into_owned(),
        mime: "image/jpeg".into(),
        thumbnail: None,
        taken_ms: Some(taken_ms),
        lat: None,
        lon: None,
        width: Some(width),
        height: Some(height),
        name: Some("x.jpg".into()),
    }
}

/// What the member can download from the album, as plaintext.
async fn member_downloads(w: &World, tag: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for it in w.b.profile.shared_album_items(&w.id).await.unwrap_or_default() {
        let dest = w.work.join(format!("{tag}-{}", it.id));
        if w.b.profile.save_shared_album_item(&w.id, &it.id, dest.to_str().unwrap()).await.is_ok() {
            out.push(std::fs::read(&dest).unwrap());
        }
    }
    out
}

/// A member's manifest claims a capture time and a shape. The owner's device adopts
/// contributions by itself, so those claims must never select a photo of the owner's library:
/// within two seconds and with the usual 4:3 shape the "same photo" rule would otherwise put the
/// owner's private photo of that moment into the shared album — for every member to download —
/// or, in the other direction, hide it behind the member's file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_contribution_metadata_cannot_pull_private_photos_into_the_album() {
    let Some(w) = world("adv-leak", 1, 1 << 20).await else { return };
    let (a, b) = (&w.a.profile, &w.b.profile);

    // Two private photos of the owner, never put in the album.
    let private_1 = content(6_000, 71, b"PLAIN-PRIVATE-ONE");
    let private_2 = content(7_000, 72, b"PLAIN-PRIVATE-TWO");
    let (t1, t2) = (T0 + 3_600_000, T0 + 7_200_000);
    let p1 = import(a, &w.work, "private1.jpg", &private_1, t1).await;
    let p2 = import(a, &w.work, "private2.jpg", &private_2, t2).await;
    a.wait_idle(WAIT).await;

    // The member guesses the moments (one second off) with a small 4:3 file and a huge one.
    let small = junk(&w.work, "guess-small.jpg", 1);
    let huge = junk(&w.work, "guess-huge.jpg", 2);
    let inputs = vec![
        contribution(&small, t1 + 1_000, 400, 300),
        contribution(&huge, t2 - 1_000, 40_320, 30_240),
    ];
    assert_eq!(b.add_to_shared_album(&w.id, inputs).await.unwrap(), 2);

    // The owner's devices adopt both by themselves.
    let adopted = until(Duration::from_secs(120), || async {
        let _ = a.shared_albums_upkeep().await;
        a.wait_idle(Duration::from_secs(10)).await;
        a.photo_album_members(w.album).unwrap().len() >= 3
            && b.shared_album_items(&w.id).await.unwrap_or_default().len() == 3
    })
    .await;
    assert!(adopted, "both contributions adopted: {:?}", b.shared_album_items(&w.id).await);
    a.wait_idle(WAIT).await;

    let in_album = a.photo_album_members(w.album).unwrap();
    let got = member_downloads(&w, "leak").await;
    eprintln!(
        "private photos in the shared library album: {} {}; downloaded by the member: {} {}; hidden: {} {}",
        in_album.contains(&p1),
        in_album.contains(&p2),
        got.contains(&private_1),
        got.contains(&private_2),
        a.photo_asset(p1).unwrap().hidden,
        a.photo_asset(p2).unwrap().hidden,
    );
    assert!(!got.contains(&private_1), "the member downloaded the owner's private photo");
    assert!(!got.contains(&private_2), "the member downloaded the owner's private photo");
    assert!(!in_album.contains(&p1), "a private photo was put in the shared library album");
    assert!(!in_album.contains(&p2), "a private photo was put in the shared library album");
    for (p, what) in [(p1, "first"), (p2, "second")] {
        let d = a.photo_asset(p).unwrap();
        assert!(!d.hidden, "the owner's {what} private photo was hidden behind a contribution");
        assert!(d.albums.is_empty(), "the owner's {what} private photo is in {:?}", d.albums);
    }

    // The other direction: the member plants a contribution for a moment the owner has no
    // photo of yet; when the owner's own photo of that moment arrives (the phone's backup), it
    // must stay private and visible.
    let t3 = T0 + 10_800_000;
    let trap = junk(&w.work, "trap.jpg", 3);
    assert_eq!(
        b.add_to_shared_album(&w.id, vec![contribution(&trap, t3, 400, 300)]).await.unwrap(),
        1
    );
    let adopted = until(Duration::from_secs(120), || async {
        let _ = a.shared_albums_upkeep().await;
        a.wait_idle(Duration::from_secs(10)).await;
        a.photo_album_members(w.album).unwrap().len() >= 4
    })
    .await;
    assert!(adopted, "the planted contribution was adopted");
    let private_3 = content(8_000, 73, b"PLAIN-PRIVATE-THREE");
    let p3 = import(a, &w.work, "private3.jpg", &private_3, t3 + 500).await;
    a.wait_idle(WAIT).await;
    for _ in 0..3 {
        let _ = a.shared_albums_upkeep().await;
        a.wait_idle(Duration::from_secs(10)).await;
    }
    let d = a.photo_asset(p3).unwrap();
    assert!(!d.hidden, "the owner's new photo was hidden behind a planted contribution");
    assert!(d.albums.is_empty(), "the owner's new photo was put in {:?}", d.albums);
    assert!(!a.photo_album_members(w.album).unwrap().contains(&p3));
    let got = member_downloads(&w, "trap").await;
    assert!(!got.contains(&private_3), "the member downloaded the owner's new private photo");
    // The shared photo itself is still there.
    assert!(got.contains(&w.plain[0]));
    let _ = (&w.sshd, &w.server, &w.a_mail, &w.b_mail, &w.b_account, &w.ids);
}

// ---------------------------------------------------------------------------------------------
// A malicious server: the real one with its database edited behind its back
// ---------------------------------------------------------------------------------------------

fn unhex16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn db(server: &TestServer) -> rusqlite::Connection {
    let c = rusqlite::Connection::open(server.database()).unwrap();
    c.busy_timeout(Duration::from_secs(20)).unwrap();
    c
}

/// What the server holds of an album's log.
#[derive(Clone)]
struct ServerLog {
    head_seq: i64,
    head_hash: Vec<u8>,
    signed_head: Option<Vec<u8>>,
    rows: Vec<(i64, Vec<u8>, i64, Vec<u8>, i64)>,
}

fn server_log(server: &TestServer, id: &str) -> ServerLog {
    let c = db(server);
    let space = unhex16(id);
    let (head_seq, head_hash, signed_head) = c
        .query_row(
            "SELECT head_seq, head_hash, signed_head FROM spaces WHERE id = ?1",
            [&space[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    let mut q = c
        .prepare("SELECT seq, author_id, kind, entry, created_at FROM space_log WHERE space_id = ?1 ORDER BY seq")
        .unwrap();
    let rows = q
        .query_map([&space[..]], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    ServerLog { head_seq, head_hash, signed_head, rows }
}

/// Makes the server serve `log` as the album's log.
fn serve(server: &TestServer, id: &str, log: &ServerLog) {
    let mut c = db(server);
    let space = unhex16(id);
    let tx = c.transaction().unwrap();
    tx.execute("DELETE FROM space_log WHERE space_id = ?1", [&space[..]]).unwrap();
    for (seq, author, kind, entry, at) in &log.rows {
        tx.execute(
            "INSERT INTO space_log (space_id, seq, author_id, kind, entry, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![&space[..], seq, author, kind, entry, at],
        )
        .unwrap();
    }
    tx.execute(
        "UPDATE spaces SET head_seq = ?2, head_hash = ?3, signed_head = ?4 WHERE id = ?1",
        rusqlite::params![&space[..], log.head_seq, log.head_hash, log.signed_head],
    )
    .unwrap();
    tx.commit().unwrap();
}

fn kinds_of(log: &ServerLog) -> Vec<Kind> {
    log.rows.iter().map(|r| Entry::decode(&r.3).unwrap().header.kind).collect()
}

fn status_of(list: &[tcore_app::SharedAlbum], id: &str) -> SharedAlbumStatus {
    list.iter().find(|s| s.id == id).map_or(SharedAlbumStatus::Closed, |s| s.status.clone())
}

/// The app is closed and opened again (the same directory and keychain).
async fn restart(d: Device, server: &TestServer) -> Device {
    d.profile.shutdown().await;
    let Device { profile, dir, secrets } = d;
    drop(profile);
    let profile =
        Profile::open(&dir, config(&server.url(), false), Arc::clone(&secrets)).await.unwrap();
    profile.wait_idle(WAIT).await;
    Device { profile, dir, secrets }
}

/// The owner puts one more library photo in the album and publishes it; returns its bytes.
async fn publish_one_more(w: &World, name: &str, seed: u8, t: i64) -> Vec<u8> {
    let a = &w.a.profile;
    let before = a.shared_album_items(&w.id).await.unwrap().len();
    let bytes = content(2_000, seed, b"PLAIN-MORE");
    let asset = import(a, &w.work, name, &bytes, t).await;
    a.add_to_photo_album(w.album, &[asset], None).await.unwrap();
    a.wait_idle(WAIT).await;
    let published = until(Duration::from_secs(120), || async {
        let _ = a.shared_albums_upkeep().await;
        a.shared_album_items(&w.id).await.unwrap_or_default().len() == before + 1
    })
    .await;
    assert!(published, "{name} published");
    bytes
}

/// The server restores an older state of the log (also the older signed head), hides entries
/// the owner signed, or says the member is no longer in the album. The member's device notices
/// the first two — also after the app restarted, because it keeps what it verified — and stops
/// the album until a person looks; the lie about membership costs nothing but the access. The
/// owner can always delete its album, blocked or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_a_server_that_rolls_back_withholds_or_lies_is_noticed_after_a_restart() {
    let Some(mut w) = world("adv-server", 2, 0).await else { return };
    let id = w.id.clone();
    let old = server_log(&w.server, &id);
    publish_one_more(&w, "third.jpg", 81, T0 + 900_000).await;
    assert_eq!(w.b.profile.shared_album_items(&id).await.unwrap().len(), 3);
    let new = server_log(&w.server, &id);
    assert!(new.head_seq > old.head_seq && new.signed_head != old.signed_head);

    // --- rollback, after the member's app restarted -------------------------------------------
    w.b = restart(w.b, &w.server).await;
    serve(&w.server, &id, &old);
    let seen = w.b.profile.shared_albums().await.unwrap();
    let SharedAlbumStatus::Blocked { reason } = status_of(&seen, &id) else {
        panic!("a rolled-back log was accepted: {seen:?}");
    };
    assert!(reason.contains("rolled back"), "{reason}");
    // What it verified stays; nothing is written while blocked.
    assert_eq!(w.b.profile.shared_album_items(&id).await.unwrap().len(), 3);
    let any = w.b.profile.shared_album_items(&id).await.unwrap()[0].id.clone();
    assert!(matches!(
        w.b.profile.set_shared_album_caption(&id, &any, "x").await,
        Err(AppError::Rejected(_))
    ));
    assert_eq!(server_log(&w.server, &id).rows.len(), old.rows.len(), "nothing was appended");
    // Another restart, the honest log again: still stopped until a person clears it.
    w.b = restart(w.b, &w.server).await;
    serve(&w.server, &id, &new);
    let seen = w.b.profile.shared_albums().await.unwrap();
    assert!(matches!(status_of(&seen, &id), SharedAlbumStatus::Blocked { .. }), "{seen:?}");
    w.b.profile.unblock_shared_album(&id, None).unwrap();
    let seen = w.b.profile.shared_albums().await.unwrap();
    assert_eq!(status_of(&seen, &id), SharedAlbumStatus::Active);

    // --- withholding: the owner's newest signed head, without the entries it names ------------
    publish_one_more(&w, "fourth.jpg", 82, T0 + 960_000).await;
    let newest = server_log(&w.server, &id);
    serve(&w.server, &id, &ServerLog { signed_head: newest.signed_head.clone(), ..new.clone() });
    let seen = w.b.profile.shared_albums().await.unwrap();
    let SharedAlbumStatus::Blocked { reason } = status_of(&seen, &id) else {
        panic!("withheld entries went unnoticed: {seen:?}");
    };
    assert!(reason.contains("withholds"), "{reason}");
    serve(&w.server, &id, &newest);
    w.b.profile.unblock_shared_album(&id, None).unwrap();
    assert_eq!(w.b.profile.shared_album_items(&id).await.unwrap().len(), 4);

    // --- an old signed head with the full log: older than one this device accepted ------------
    serve(&w.server, &id, &ServerLog { signed_head: old.signed_head.clone(), ..newest.clone() });
    let seen = w.b.profile.shared_albums().await.unwrap();
    assert!(matches!(status_of(&seen, &id), SharedAlbumStatus::Blocked { .. }), "{seen:?}");
    serve(&w.server, &id, &newest);
    w.b.profile.unblock_shared_album(&id, None).unwrap();

    // --- a lie about membership: no access, nothing else ---------------------------------------
    let (space, account) = (unhex16(&id), unhex16(&w.b_account));
    let set_removed = |at: Option<i64>| {
        db(&w.server)
            .execute(
                "UPDATE space_members SET removed_at = ?3 WHERE space_id = ?1 AND account_id = ?2",
                rusqlite::params![&space[..], &account[..], at],
            )
            .unwrap()
    };
    assert_eq!(set_removed(Some(1)), 1);
    let seen = w.b.profile.shared_albums().await.unwrap();
    assert_eq!(status_of(&seen, &id), SharedAlbumStatus::Removed);
    let dest = w.work.join("while-removed");
    let item = w.b.profile.shared_album_items(&id).await.unwrap_or_default();
    if let Some(it) = item.first() {
        assert!(
            w.b.profile.save_shared_album_item(&id, &it.id, dest.to_str().unwrap()).await.is_err()
        );
    }
    set_removed(None);
    let seen = w.b.profile.shared_albums().await.unwrap();
    assert_eq!(status_of(&seen, &id), SharedAlbumStatus::Active, "served again: {seen:?}");
    assert_eq!(member_downloads(&w, "back").await.len(), 4);

    // --- the owner's device is stopped by a rollback too, and can still delete its album ------
    serve(&w.server, &id, &old);
    let seen = w.a.profile.shared_albums().await.unwrap();
    assert!(matches!(status_of(&seen, &id), SharedAlbumStatus::Blocked { .. }), "{seen:?}");
    let folder = Path::new(&home(&w.sshd)).join("drive").join("spaces").join(&id);
    assert!(folder.is_dir());
    w.a.profile.delete_shared_album(&id).await.expect("the owner deletes a blocked album");
    assert!(!folder.exists(), "the album folder is gone from the box");
    let left: i64 = db(&w.server)
        .query_row("SELECT count(*) FROM spaces WHERE id = ?1", [&space[..]], |r| r.get(0))
        .unwrap();
    assert_eq!(left, 0, "deleted on the server");
    let seen = w.b.profile.shared_albums().await.unwrap();
    assert!(
        !matches!(status_of(&seen, &id), SharedAlbumStatus::Active | SharedAlbumStatus::Pending),
        "{seen:?}"
    );
    let dest = w.work.join("after-delete");
    let items = w.b.profile.shared_album_items(&id).await.unwrap_or_default();
    for it in items {
        assert!(
            w.b.profile.save_shared_album_item(&id, &it.id, dest.to_str().unwrap()).await.is_err(),
            "a deleted album still serves photos"
        );
    }
    // The library is untouched.
    assert_eq!(w.a.profile.photo_album_members(w.album).unwrap().len(), 4);
}

fn album_objects(w: &World, id: &str) -> Vec<PathBuf> {
    let dir = Path::new(&home(&w.sshd)).join("drive").join("spaces").join(id);
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("c-")))
        .collect();
    v.sort();
    v
}

/// Objects moved between items or albums, cut short or changed on the way: the member's app
/// checks every segment against the hash in the signed manifest before it keeps a byte, so a
/// wrong object is an error and never a photo — and no partial file is left behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_objects_swapped_or_changed_on_the_box_never_become_photos() {
    let Some(w) = world("adv-objects", 3, 1 << 20).await else { return };
    let (a, b) = (&w.a.profile, &w.b.profile);
    let id = &w.id;
    let items = b.shared_album_items(id).await.unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(member_downloads(&w, "honest").await.len(), 3);

    // Every object of the album replaced by its neighbour (each name gets another's bytes).
    let objects = album_objects(&w, id);
    assert!(objects.len() >= 3, "{objects:?}");
    let bytes: Vec<Vec<u8>> = objects.iter().map(|p| std::fs::read(p).unwrap()).collect();
    let put = |shift: usize, edit: &dyn Fn(&mut Vec<u8>)| {
        for (i, p) in objects.iter().enumerate() {
            let mut b = bytes[(i + shift) % bytes.len()].clone();
            edit(&mut b);
            // A new file, never a write through the hard link into the library.
            std::fs::remove_file(p).unwrap();
            std::fs::write(p, b).unwrap();
        }
    };
    put(1, &|_| {});
    all_fail(&w, &items, "rotated").await;
    put(0, &|b| {
        let mid = b.len() / 2;
        b[mid] ^= 1;
    });
    all_fail(&w, &items, "one bit").await;
    put(0, &|b| {
        let n = b.len() - 1;
        b.truncate(n);
    });
    all_fail(&w, &items, "cut").await;
    put(0, &|b| b.clear());
    all_fail(&w, &items, "empty").await;
    put(0, &|b| b.fill(0));
    all_fail(&w, &items, "zeros").await;
    put(0, &|_| {});
    assert_eq!(member_downloads(&w, "restored").await.len(), 3);

    // A second album of the same owner with the same photos: its re-encrypted objects are not
    // this album's, whatever they are named.
    let id2 = a.share_photo_album(w.album, "Second", 1 << 20).await.unwrap();
    join_again(a, b, &id2).await;
    let other = album_objects(&w, &id2);
    assert!(!other.is_empty());
    for (i, p) in objects.iter().enumerate() {
        let from = &other[i % other.len()];
        let theirs = std::fs::read(from).unwrap();
        if theirs == bytes[i] {
            continue; // the same library segment linked into both albums
        }
        std::fs::remove_file(p).unwrap();
        std::fs::write(p, theirs).unwrap();
    }
    let mut failed = 0;
    for it in &items {
        let dest = w.work.join(format!("other-album-{}", it.id));
        if b.save_shared_album_item(id, &it.id, dest.to_str().unwrap()).await.is_err() {
            failed += 1;
            assert!(!dest.exists());
        } else {
            assert!(w.plain.contains(&std::fs::read(&dest).unwrap()), "only the true photo");
        }
    }
    assert!(failed >= 2, "re-encrypted objects of another album were accepted");
    put(0, &|_| {});

    // Contributions swapped between the two albums' inboxes (the owner's devices are off, so
    // nothing adopts them meanwhile).
    a.shutdown().await;
    let mine_1 = junk(&w.work, "to-first.jpg", 21);
    let mine_2 = junk(&w.work, "to-second.jpg", 22);
    b.add_to_shared_album(id, vec![contribution(&mine_1, T0 + 5_000_000, 40, 30)]).await.unwrap();
    b.add_to_shared_album(&id2, vec![contribution(&mine_2, T0 + 6_000_000, 40, 30)]).await.unwrap();
    let inbox = |album: &str| {
        let dir = Path::new(&home(&w.sshd)).join("drive").join("spaces").join("inbox").join(album);
        let mut v: Vec<PathBuf> =
            std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path()).collect();
        v.sort();
        v
    };
    let (in_1, in_2) = (inbox(id), inbox(&id2));
    assert_eq!((in_1.len(), in_2.len()), (1, 1));
    assert!(mine(&w, id).await.0 && mine(&w, &id2).await.0, "readable before the swap");
    let (c1, c2) = (std::fs::read(&in_1[0]).unwrap(), std::fs::read(&in_2[0]).unwrap());
    std::fs::write(&in_1[0], &c2).unwrap();
    std::fs::write(&in_2[0], &c1).unwrap();
    for album in [id.as_str(), id2.as_str()] {
        let (ok, dest) = mine(&w, album).await;
        assert!(!ok, "a contribution of the other album was accepted in {album}");
        assert!(!dest.exists());
    }
    // …and under each other's names too (the object moved with its name).
    std::fs::write(&in_1[0], &c1).unwrap();
    std::fs::write(&in_2[0], &c2).unwrap();
    std::fs::copy(&in_2[0], in_1[0].with_file_name(in_2[0].file_name().unwrap())).unwrap();
    assert!(mine(&w, id).await.0, "the true object still reads");
    let _ = (&w.b_account, &w.ids, &w.a_mail, &w.b_mail);
}

/// Saving any of `items` fails and leaves no file.
async fn all_fail(w: &World, items: &[tcore_app::SharedAlbumItem], tag: &str) {
    for it in items {
        let dest = w.work.join(format!("{tag}-{}", it.id));
        let r = w.b.profile.save_shared_album_item(&w.id, &it.id, dest.to_str().unwrap()).await;
        assert!(r.is_err(), "{tag}: item {} was saved", it.id);
        assert!(!dest.exists(), "{tag}: a partial file was left");
    }
}

/// Saves the member's own contribution in `album`; whether it worked and where to.
async fn mine(w: &World, album: &str) -> (bool, PathBuf) {
    let items = w.b.profile.shared_album_items(album).await.unwrap();
    let it = items.iter().find(|i| i.mine).expect("the contribution").clone();
    let dest = w.work.join(format!("contribution-{album}"));
    let _ = std::fs::remove_file(&dest);
    let r = w.b.profile.save_shared_album_item(album, &it.id, dest.to_str().unwrap()).await;
    (r.is_ok(), dest)
}

/// `member` asks to join `id` with a fresh invite and the owner allows it (already known to the
/// owner from another album).
async fn join_again(owner: &Profile, member: &Profile, id: &str) {
    let invite = owner.create_shared_album_invite(id, 1).await.unwrap();
    member.accept_shared_album_invite(&invite.url).await.unwrap();
    let reqs = owner.shared_album_join_requests().await.unwrap();
    let r = reqs.iter().find(|r| r.album_id == id).expect("a request");
    owner.allow_shared_album_join(id, &r.account, false).await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------------------------

/// The owner's second device: it approves a request made with an invite of the first device;
/// both devices allow another request at the same moment; and when it comes back after being
/// off while the album grew, its old view of the library must not purge the newer photos for
/// everyone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_the_owners_other_device_approves_and_never_purges_from_a_stale_library() {
    let Some(w) = world("adv-devices", 2, 0).await else { return };
    let id = w.id.clone();
    let a = &w.a.profile;
    let a2 = device(&w.server.url(), "adv-devices-owner2", false).await;
    a2.profile.sign_in(&w.a_mail, PW.into(), "Mac 2").await.unwrap();
    a2.profile.wait_idle(WAIT).await;
    let seen = a2.profile.shared_albums().await.unwrap();
    assert_eq!(status_of(&seen, &id), SharedAlbumStatus::Active);
    assert_eq!(a2.profile.shared_album_items(&id).await.unwrap().len(), 2);

    // An invite of the first device; the request is allowed on the second.
    let invite = a.create_shared_album_invite(&id, 1).await.unwrap();
    let c = device(&w.server.url(), "adv-devices-c", false).await;
    sign_up(&w.server, &c, &email(), PW).await;
    c.profile.accept_shared_album_invite(&invite.url).await.unwrap();
    let reqs = a2.profile.shared_album_join_requests().await.unwrap();
    assert_eq!(reqs.len(), 1, "the second device sees and can check the request: {reqs:?}");
    assert!(!reqs[0].safety_code.is_empty());
    a2.profile.allow_shared_album_join(&id, &reqs[0].account, false).await.unwrap();
    let seen = c.profile.shared_albums().await.unwrap();
    assert_eq!(status_of(&seen, &id), SharedAlbumStatus::Active);
    assert_eq!(c.profile.shared_album_items(&id).await.unwrap().len(), 2);

    // Both devices allow the next request at once.
    let d = device(&w.server.url(), "adv-devices-d", false).await;
    sign_up(&w.server, &d, &email(), PW).await;
    d.profile.accept_shared_album_invite(&invite.url).await.unwrap();
    let d_account = a.shared_album_join_requests().await.unwrap()[0].account.clone();
    let (r1, r2) = tokio::join!(
        a.allow_shared_album_join(&id, &d_account, false),
        a2.profile.allow_shared_album_join(&id, &d_account, false)
    );
    assert!(r1.is_ok() || r2.is_ok(), "{r1:?} {r2:?}");
    let log = server_log(&w.server, &id);
    let adds = log
        .rows
        .iter()
        .map(|r| Entry::decode(&r.3).unwrap().header)
        .filter(|h| h.kind == Kind::AddMember && h.subject == unhex16(&d_account))
        .count();
    assert_eq!(adds, 1, "one approval in the log");
    for p in [a, &a2.profile, &c.profile, &d.profile, &w.b.profile] {
        let seen = p.shared_albums().await.unwrap();
        assert_eq!(status_of(&seen, &id), SharedAlbumStatus::Active, "{seen:?}");
        assert_eq!(p.shared_album_members(&id).await.unwrap().len(), 4);
    }

    // The second device goes off; the album grows on the first.
    a2.profile.shutdown().await;
    let Device { profile, dir, secrets } = a2;
    drop(profile);
    publish_one_more(&w, "later-1.jpg", 91, T0 + 2_000_000).await;
    publish_one_more(&w, "later-2.jpg", 92, T0 + 2_060_000).await;
    assert_eq!(w.b.profile.shared_album_items(&id).await.unwrap().len(), 4);
    // It comes back and looks at the shared albums before its library has caught up.
    let back =
        Profile::open(&dir, config(&w.server.url(), false), Arc::clone(&secrets)).await.unwrap();
    for _ in 0..3 {
        let _ = back.shared_albums_upkeep().await;
        let _ = back.shared_albums().await;
    }
    back.wait_idle(WAIT).await;
    let _ = back.shared_albums_upkeep().await;
    a.wait_idle(WAIT).await;
    let _ = a.shared_albums_upkeep().await;
    let kinds = kinds_of(&server_log(&w.server, &id));
    let purges = kinds.iter().filter(|k| **k == Kind::PurgeItem).count();
    assert_eq!(purges, 0, "a device with an old view of the library purged photos: {kinds:?}");
    assert_eq!(w.b.profile.shared_album_items(&id).await.unwrap().len(), 4);
    assert_eq!(back.shared_album_items(&id).await.unwrap().len(), 4);
}

/// A device of the owner that cannot bring its library up to date (it was off while the album
/// grew, and the sync of the library has not come through yet) still reaches the shared-album
/// endpoints. Its old view of the library album lacks the newer photos; publishing "what the
/// library album holds" from that view would purge them for every member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_an_owner_device_with_a_stale_library_purges_nothing() {
    let Some(w) = world("adv-stale", 2, 0).await else { return };
    let id = w.id.clone();
    // The owner's second device, through the proxy.
    let a2 = device(&w.proxy.url(), "adv-stale-owner2", false).await;
    a2.profile.sign_in(&w.a_mail, PW.into(), "Mac 2").await.unwrap();
    a2.profile.wait_idle(WAIT).await;
    // A new device learns of the album from the list, as in the apps.
    let seen = a2.profile.shared_albums().await.unwrap();
    assert_eq!(status_of(&seen, &id), SharedAlbumStatus::Active);
    assert_eq!(a2.profile.shared_album_items(&id).await.unwrap().len(), 2);
    assert_eq!(a2.profile.photo_album_members(w.album).unwrap().len(), 2);
    a2.profile.shutdown().await;
    let Device { profile, dir, secrets } = a2;
    drop(profile);

    // Meanwhile the album grows on the first device.
    publish_one_more(&w, "later-1.jpg", 91, T0 + 2_000_000).await;
    publish_one_more(&w, "later-2.jpg", 92, T0 + 2_060_000).await;
    assert_eq!(w.b.profile.shared_album_items(&id).await.unwrap().len(), 4);

    // The second device comes back; the library's changes do not reach it (yet).
    w.proxy.refuse_realtime(true);
    w.proxy.set(|_, path, _, _| {
        if path.starts_with("/v1/ops") {
            evil::Action::Reply(503, b"{}".to_vec())
        } else {
            evil::Action::Pass
        }
    });
    let back =
        Profile::open(&dir, config(&w.proxy.url(), false), Arc::clone(&secrets)).await.unwrap();
    for _ in 0..4 {
        let _ = back.shared_albums_upkeep().await;
        let _ = back.shared_albums().await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(
        back.photo_album_members(w.album).map_or(2, |m| m.len()),
        2,
        "its library is behind"
    );
    let kinds = kinds_of(&server_log(&w.server, &id));
    let purges = kinds.iter().filter(|k| **k == Kind::PurgeItem).count();
    assert_eq!(purges, 0, "a device with an old view of the library purged photos for everyone");
    assert_eq!(w.b.profile.shared_album_items(&id).await.unwrap().len(), 4);
    assert_eq!(member_downloads(&w, "stale").await.len(), 4);

    // Once its library is up to date it takes part again: a photo taken out of the album on
    // the first device is purged, also when it is the second device that runs the upkeep.
    w.proxy.clear();
    w.proxy.refuse_realtime(false);
    back.wait_idle(WAIT).await;
    assert_eq!(back.photo_album_members(w.album).unwrap().len(), 4);
    w.a.profile.remove_from_photo_album(w.album, &[w.ids[1]]).await.unwrap();
    w.a.profile.wait_idle(WAIT).await;
    w.a.profile.shutdown().await;
    let taken_out = until(Duration::from_secs(120), || async {
        back.wait_idle(Duration::from_secs(10)).await;
        let _ = back.shared_albums_upkeep().await;
        w.b.profile.shared_album_items(&id).await.unwrap_or_default().len() == 3
    })
    .await;
    assert!(taken_out, "an up-to-date second device purges what was taken out of the album");
}

/// Accounts and albums that go away: a member deletes its account (the owner's device removes
/// it and rotates the key); the owner removes a photo from the album, deletes the album, then
/// its account — each time the members lose exactly that, at once on the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_deleted_accounts_photos_and_albums_are_gone_for_members() {
    let Some(w) = world("adv-life", 2, 0).await else { return };
    let id = w.id.clone();
    let (a, b) = (&w.a.profile, &w.b.profile);
    let space = unhex16(&id);

    // A second member deletes its account.
    let c = device(&w.server.url(), "adv-life-c", false).await;
    sign_up(&w.server, &c, &email(), PW).await;
    let c_account = join(a, &c.profile, &id).await;
    assert_eq!(a.shared_album_members(&id).await.unwrap().len(), 3);
    let version_before = key_version(&w.server, &id);
    c.profile.delete_account(PW.into()).await.unwrap();
    let removed = until(Duration::from_secs(120), || async {
        let _ = a.shared_albums_upkeep().await;
        let log = server_log(&w.server, &id);
        log.rows
            .iter()
            .map(|r| Entry::decode(&r.3).unwrap().header)
            .any(|h| h.kind == Kind::RemoveMember && h.subject == unhex16(&c_account))
    })
    .await;
    assert!(removed, "the owner's device removes a member whose account is gone");
    assert_eq!(key_version(&w.server, &id), version_before + 1, "a new key version");
    let members = a.shared_album_members(&id).await.unwrap();
    assert!(members.iter().all(|m| m.account != c_account), "{members:?}");
    assert_eq!(b.shared_album_members(&id).await.unwrap().len(), 2);
    // The album still works for the others.
    publish_one_more(&w, "after-removal.jpg", 61, T0 + 3_000_000).await;
    assert_eq!(member_downloads(&w, "after-removal").await.len(), 3);

    // The owner takes a photo out of the library album (not deleting it): gone for the member,
    // its link gone from the album folder, the library file still there.
    let folder = Path::new(&home(&w.sshd)).join("drive").join("spaces").join(&id);
    let objects_before = std::fs::read_dir(&folder).unwrap().count();
    a.remove_from_photo_album(w.album, &[w.ids[0]]).await.unwrap();
    a.wait_idle(WAIT).await;
    let gone = until(Duration::from_secs(120), || async {
        let _ = a.shared_albums_upkeep().await;
        b.shared_album_items(&id).await.unwrap_or_default().len() == 2
    })
    .await;
    assert!(gone, "removed from the album: purged for the member");
    assert!(!member_downloads(&w, "after-take-out").await.contains(&w.plain[0]));
    assert!(
        std::fs::read_dir(&folder).unwrap().count() < objects_before,
        "its objects are deleted"
    );
    assert!(!a.photo_asset(w.ids[0]).unwrap().trashed, "the library photo stays");

    // The owner deletes the album.
    let items = b.shared_album_items(&id).await.unwrap();
    a.delete_shared_album(&id).await.unwrap();
    assert!(!folder.exists());
    assert!(!folder.parent().unwrap().join("inbox").join(&id).exists());
    let rows: i64 = db(&w.server)
        .query_row(
            "SELECT (SELECT count(*) FROM space_log WHERE space_id = ?1) + (SELECT count(*) FROM space_members \
             WHERE space_id = ?1) + (SELECT count(*) FROM space_invites WHERE space_id = ?1)",
            [&space[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rows, 0, "log, members and invites are deleted with the album");
    let seen = b.shared_albums().await.unwrap();
    assert!(
        matches!(status_of(&seen, &id), SharedAlbumStatus::Closed | SharedAlbumStatus::Removed),
        "{seen:?}"
    );
    for it in &items {
        let dest = w.work.join("after-album-delete");
        assert!(b.save_shared_album_item(&id, &it.id, dest.to_str().unwrap()).await.is_err());
        assert!(b.shared_album_thumbnail(&id, &it.id).await.map_or(true, |t| t.is_none()));
    }
    b.forget_shared_album(&id).unwrap();
    assert!(b.shared_albums().await.unwrap().iter().all(|s| s.id != id));

    // A new album, then the owner deletes the account: nothing of it is left on the server.
    let id2 = a.share_photo_album(w.album, "Again", 0).await.unwrap();
    join_again(a, b, &id2).await;
    assert_eq!(status_of(&b.shared_albums().await.unwrap(), &id2), SharedAlbumStatus::Active);
    a.delete_account(PW.into()).await.unwrap();
    let left: i64 = db(&w.server)
        .query_row(
            "SELECT (SELECT count(*) FROM spaces) + (SELECT count(*) FROM space_log) + (SELECT count(*) FROM \
             space_members) + (SELECT count(*) FROM space_box_keys) + (SELECT count(*) FROM space_inbox) + \
             (SELECT count(*) FROM space_joins) + (SELECT count(*) FROM space_invites)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(left, 0, "the owner's account is deleted: no album rows are left");
    let seen = b.shared_albums().await.unwrap();
    assert!(
        matches!(status_of(&seen, &id2), SharedAlbumStatus::Closed | SharedAlbumStatus::Removed),
        "{seen:?}"
    );
    let dest = w.work.join("after-account-delete");
    for it in b.shared_album_items(&id2).await.unwrap_or_default() {
        assert!(b.save_shared_album_item(&id2, &it.id, dest.to_str().unwrap()).await.is_err());
    }
}

/// The album's key version as the log's header says (rotations and removals so far).
fn key_version(server: &TestServer, id: &str) -> usize {
    kinds_of(&server_log(server, id))
        .iter()
        .filter(|k| matches!(k, Kind::RemoveMember | Kind::Rotate))
        .count()
}

// ---------------------------------------------------------------------------------------------
// Concurrency on one device
// ---------------------------------------------------------------------------------------------

fn stored_log_len(p: &Profile, id: &str) -> usize {
    let bytes = std::fs::read(p.directory().join("spaces").join(format!("{id}.log"))).unwrap();
    let (mut n, mut rest) = (0, bytes.as_slice());
    while rest.len() >= 4 {
        let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        rest = &rest[4 + len..];
        n += 1;
    }
    n
}

/// A screen that loads the album list, the items and the members at once, the background
/// upkeep of the owner's device, several captions edited in a row: calls of one device overlap.
/// Each fetches the new entries and stores them — once. A log stored twice no longer replays
/// ("broken shared log: sequence") and the album, and with it the whole list, fails on that
/// device from then on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_overlapping_calls_on_one_device_store_every_entry_once() {
    let Some(w) = world("adv-overlap", 1, 0).await else { return };
    let id = w.id.clone();
    let (a, b) = (&w.a.profile, &w.b.profile);
    for round in 0..3u8 {
        // New entries on the server that the member has not fetched.
        for i in 0..3u8 {
            let n = round * 3 + i;
            publish_one_more(
                &w,
                &format!("more-{n}.jpg"),
                100 + n,
                T0 + 4_000_000 + i64::from(n) * 60_000,
            )
            .await;
        }
        // The member's screen: list, items and members at once, several times over.
        let items = (0..6).map(|_| b.shared_album_items(&id));
        let lists = (0..3).map(|_| b.shared_albums());
        let members = (0..3).map(|_| b.shared_album_members(&id));
        let (i, l, m) = tokio::join!(
            futures::future::join_all(items),
            futures::future::join_all(lists),
            futures::future::join_all(members)
        );
        assert!(i.iter().all(Result::is_ok), "{:?}", i.iter().find(|r| r.is_err()));
        assert!(l.iter().all(Result::is_ok) && m.iter().all(Result::is_ok));
        let on_server = server_log(&w.server, &id).rows.len();
        assert_eq!(stored_log_len(b, &id), on_server, "the member's stored log, round {round}");
        let now = b.shared_album_items(&id).await.expect("the album still opens");
        assert_eq!(now.len(), 1 + usize::from(round + 1) * 3);
        // Writes at once: six captions from the member, the owner's list and upkeep beside.
        let texts: Vec<String> =
            (0..now.len().min(6)).map(|k| format!("caption {round}-{k}")).collect();
        let captions =
            now.iter().zip(&texts).map(|(it, t)| b.set_shared_album_caption(&id, &it.id, t));
        let (c, _, _, _) = tokio::join!(
            futures::future::join_all(captions),
            a.shared_albums(),
            a.shared_albums_upkeep(),
            a.shared_album_items(&id)
        );
        assert!(c.iter().all(Result::is_ok), "{:?}", c.iter().find(|r| r.is_err()));
        let _ = a.shared_albums().await.expect("the owner's list still opens");
        let on_server = server_log(&w.server, &id).rows.len();
        assert_eq!(stored_log_len(b, &id), on_server, "the member's stored log after writing");
        assert_eq!(stored_log_len(a, &id), on_server, "the owner's stored log");
        assert_eq!(status_of(&b.shared_albums().await.unwrap(), &id), SharedAlbumStatus::Active);
    }
}

/// Every member's app loads an item's thumbnail whole into memory when it shows the album, and
/// what a thumbnail is comes from the manifest of whoever added the item. A member with its own
/// client must not be able to make that 20 MiB (or a gigabyte, within the owner's limit): the
/// others' apps would run out of memory each time they open the album.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_a_thumbnail_is_never_more_than_a_thumbnail() {
    let Some(w) = world("adv-thumb", 1, 64 << 20).await else { return };
    let id = w.id.clone();
    let b = &w.b.profile;
    // Nobody adopts (and replaces) the contributions meanwhile.
    w.a.profile.shutdown().await;
    let photo = junk(&w.work, "with-thumb.jpg", 31);
    let with_thumb = |bytes: Vec<u8>| {
        let mut c = contribution(&photo, T0 + 8_000_000, 40, 30);
        c.thumbnail = Some(bytes);
        c
    };
    // The app's own way in says no before it sends anything.
    let over = with_thumb(vec![0x5a; (1 << 20) + 1]);
    assert!(matches!(b.add_to_shared_album(&id, vec![over]).await, Err(AppError::InvalidInput(_))));
    assert!(b.shared_album_items(&id).await.unwrap().iter().all(|i| !i.mine), "nothing was added");
    // At the limit it works.
    let largest = content(1 << 20, 4, b"THUMB");
    assert_eq!(b.add_to_shared_album(&id, vec![with_thumb(largest.clone())]).await.unwrap(), 1);
    let ok_item = b.shared_album_items(&id).await.unwrap().into_iter().find(|i| i.mine).unwrap();
    assert_eq!(b.shared_album_thumbnail(&id, &ok_item.id).await.unwrap(), Some(largest));

    // A member with its own client: a 20 MiB "thumbnail".
    let huge = content(20 << 20, 9, b"NOT-A-THUMB");
    assert_eq!(
        b.add_to_shared_album_unchecked_for_tests(&id, vec![with_thumb(huge)]).await.unwrap(),
        1
    );
    let items = b.shared_album_items(&id).await.unwrap();
    let forged = items.iter().find(|i| i.mine && i.id != ok_item.id).expect("the forged item");
    let started = std::time::Instant::now();
    let got = b.shared_album_thumbnail(&id, &forged.id).await;
    assert!(
        matches!(got, Err(AppError::Integrity(_))),
        "a 20 MiB thumbnail was loaded: {:?}",
        got.map(|t| t.map(|b| b.len()))
    );
    assert!(started.elapsed() < Duration::from_secs(5), "refused before any download");
    // The photo itself is still there.
    let dest = w.work.join("with-thumb-saved");
    b.save_shared_album_item(&id, &forged.id, dest.to_str().unwrap()).await.unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), std::fs::read(&photo).unwrap());
}

// ---------------------------------------------------------------------------------------------
// A server that answers what it likes: the real one behind a proxy that rewrites its answers
// ---------------------------------------------------------------------------------------------

fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = u32::from(c[0]) << 16
            | u32::from(*c.get(1).unwrap_or(&0)) << 8
            | u32::from(*c.get(2).unwrap_or(&0));
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= c.len() {
                out.push(A[(n >> shift & 63) as usize] as char);
            }
        }
    }
    out
}

/// The owner allows someone into album S. The server, working with a person who only holds an
/// invite link of another album of the same owner, answers the device's question "who asked to
/// join S?" with a request vouched for by that other album's invite — a card with their own
/// keys under the invited person's account. The device must approve only requests made for the
/// album it is asked about; otherwise a link to any album of an owner is a way into all of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_a_request_vouched_for_by_another_albums_invite_is_not_approved() {
    use tcore_space::identity::AccountSigningKey;
    use tcore_space::invite::InviteLink;

    let Some(w) = world_with("adv-join", 1, 0, Via::Owner).await else { return };
    let a = &w.a.profile;
    let (s, space) = (w.id.clone(), unhex16(&w.id));
    // Another album of the owner; its link is what the attacker holds.
    let s2 = a.share_photo_album(w.album, "Open to many", 0).await.unwrap();
    let link2 =
        InviteLink::parse(&a.create_shared_album_invite(&s2, 1).await.unwrap().url).unwrap();
    let (invite2, sealed2): (Vec<u8>, Vec<u8>) = db(&w.server)
        .query_row(
            "SELECT id, sealed_secret FROM space_invites WHERE space_id = ?1",
            [&unhex16(&s2)[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    // The invited person asks to join S with S's link.
    let invite = a.create_shared_album_invite(&s, 1).await.unwrap();
    let v = device(&w.server.url(), "adv-join-victim", false).await;
    let v_mail = email();
    sign_up(&w.server, &v, &v_mail, PW).await;
    v.profile.accept_shared_album_invite(&invite.url).await.unwrap();
    let reqs = a.shared_album_join_requests().await.unwrap();
    let v_account = reqs.iter().find(|r| r.album_id == s).expect("the request").account.clone();

    // The forgery: the attacker's keys under that account, vouched for with the other album's
    // invite. The server stores it as the waiting request (so that it will accept the approval)
    // and shows it to the owner's device when it asks about S.
    let fake = AccountSigningKey::derive(
        &tcore_crypto::MasterKey::from_bytes([0xee; 32]),
        unhex16(&v_account),
    )
    .card();
    let forged = link2.join_request(&fake);
    db(&w.server)
        .execute(
            "UPDATE space_joins SET card = ?3, mac = ?4 WHERE space_id = ?1 AND account_id = ?2",
            rusqlite::params![&space[..], &unhex16(&v_account)[..], &forged.card, &forged.mac[..]],
        )
        .unwrap();
    let answer = serde_json::to_vec(&serde_json::json!({"joins": [{
        "space_id": b64(&unhex16(&s2)), "account_id": b64(&unhex16(&v_account)), "email": v_mail,
        "invite_id": b64(&invite2), "card": b64(&forged.card), "mac": b64(&forged.mac),
        "created_at": 1_800_000_000, "sealed_secret": b64(&sealed2),
        "invite_expires_at": 4_000_000_000_u64,
    }]}))
    .unwrap();
    let joins_of_s = format!("/v1/spaces/{}/joins", b64(&space));
    w.proxy.set(move |method, path, _, _| {
        if method == "GET" && path == joins_of_s {
            evil::Action::Body(answer.clone())
        } else {
            evil::Action::Pass
        }
    });

    let allowed = a.allow_shared_album_join(&s, &v_account, false).await;
    let log = server_log(&w.server, &s);
    let added: Vec<_> = log
        .rows
        .iter()
        .map(|r| Entry::decode(&r.3).unwrap())
        .filter(|e| e.header.kind == Kind::AddMember && e.header.subject == unhex16(&v_account))
        .collect();
    assert!(
        added.is_empty(),
        "the owner's device put the attacker's key into the album ({allowed:?}): a link of another \
         album was enough"
    );
    assert!(allowed.is_err());

    // Without the proxy's answer the stored forgery (no valid MAC for S) is declined by the
    // device and not shown; the invited person asks again and gets in with its own key.
    w.proxy.clear();
    let reqs = a.shared_album_join_requests().await.unwrap();
    assert!(reqs.iter().all(|r| r.album_id != s), "a request that fails its MAC is not listed");
    v.profile.accept_shared_album_invite(&invite.url).await.unwrap();
    a.allow_shared_album_join(&s, &v_account, false).await.unwrap();
    assert_eq!(status_of(&v.profile.shared_albums().await.unwrap(), &s), SharedAlbumStatus::Active);
    let _ = &w.b_mail;
}

/// Whatever the server answers — no JSON, other types, entries that are noise, absurd numbers,
/// tens of megabytes, objects longer or shorter than asked for, or nothing at all — the app
/// returns an error (or stops the album) in bounded time, stores nothing of it, and works again
/// when the server does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_garbage_and_silence_from_the_server_are_survived() {
    use evil::Action;
    let Some(w) = world_with("adv-garbage", 2, 0, Via::Member).await else { return };
    let id = w.id.clone();
    let b = w.b.profile.clone();
    let sid = b64(&unhex16(&id));
    assert_eq!(b.shared_album_items(&id).await.unwrap().len(), 2);
    let honest_len = stored_log_len(&b, &id);
    let noise = |n: usize, seed: u8| -> Vec<u8> { content(n, seed, b"NOISE") };
    let head = server_log(&w.server, &id);
    let json = |v: serde_json::Value| serde_json::to_vec(&v).unwrap();
    let ok_tail = |entries: serde_json::Value| {
        serde_json::json!({"entries": entries, "head_seq": head.head_seq + 1,
                           "head_hash": b64(&[7; 32]), "signed_head": null})
    };
    let mut tdse = b"TDSE\x01\x10".to_vec();
    tdse.extend_from_slice(&[0; 400]);
    let log_answers: Vec<(&str, Action)> = vec![
        ("html", Action::Body(b"<html>busy</html>".to_vec())),
        ("empty", Action::Body(vec![])),
        ("null", Action::Body(b"null".to_vec())),
        (
            "wrong types",
            Action::Body(json(serde_json::json!({"entries": 5, "head_seq": "x", "head_hash": []}))),
        ),
        ("missing fields", Action::Body(b"{}".to_vec())),
        ("entries not text", Action::Body(json(ok_tail(serde_json::json!([1, null, {}]))))),
        ("not base64", Action::Body(json(ok_tail(serde_json::json!(["!!!", "@@@"]))))),
        ("noise entry", Action::Body(json(ok_tail(serde_json::json!([b64(&noise(300, 1))]))))),
        ("magic and noise", Action::Body(json(ok_tail(serde_json::json!([b64(&tdse)]))))),
        ("a huge entry", Action::Body(json(ok_tail(serde_json::json!([b64(&noise(400_000, 2))]))))),
        (
            "600 entries",
            Action::Body(json(ok_tail(serde_json::Value::Array(vec![
                serde_json::json!("AAAA");
                600
            ])))),
        ),
        (
            "head far ahead",
            Action::Body(json(
                serde_json::json!({"entries": [], "head_seq": u64::MAX, "head_hash": b64(&[1; 32]), "signed_head": null}),
            )),
        ),
        (
            "negative head",
            Action::Body(json(
                serde_json::json!({"entries": [], "head_seq": -1, "head_hash": b64(&[1; 32])}),
            )),
        ),
        (
            "short head hash",
            Action::Body(json(
                serde_json::json!({"entries": [], "head_seq": head.head_seq, "head_hash": "AAAA"}),
            )),
        ),
        (
            "signed head of zeros",
            Action::Body(json(
                serde_json::json!({"entries": [], "head_seq": head.head_seq, "head_hash": b64(&head.head_hash), "signed_head": b64(&[0; 128])}),
            )),
        ),
        (
            "signed head of noise",
            Action::Body(json(
                serde_json::json!({"entries": [], "head_seq": head.head_seq, "head_hash": b64(&head.head_hash), "signed_head": b64(&noise(5_000, 3))}),
            )),
        ),
        ("nested", Action::Body("[".repeat(2_000_000).into_bytes())),
        ("70 MiB", Action::Body(vec![b' '; 70 << 20])),
        ("500", Action::Reply(500, b"{}".to_vec())),
        ("302", Action::Reply(302, vec![])),
        (
            "200 for another question",
            Action::Body(json(serde_json::json!({"spaces": [], "pending": []}))),
        ),
    ];
    let mut blocked = 0;
    for (what, action) in log_answers {
        let (action, log_path) =
            (std::sync::Mutex::new(Some(action)), format!("/v1/spaces/{sid}/log"));
        w.proxy.set(move |method, path, _, _| {
            if method == "GET" && path.starts_with(&log_path) {
                // The same answer every time it asks.
                let mut slot = action.lock().unwrap();
                match slot.take() {
                    Some(Action::Body(b)) => {
                        *slot = Some(Action::Body(b.clone()));
                        Action::Body(b)
                    }
                    Some(Action::Reply(c, b)) => {
                        *slot = Some(Action::Reply(c, b.clone()));
                        Action::Reply(c, b)
                    }
                    _ => Action::Pass,
                }
            } else {
                Action::Pass
            }
        });
        let started = std::time::Instant::now();
        let p = b.clone();
        let album = id.clone();
        // In a task of its own: a panic inside the app would show as a failed join.
        let call = tokio::spawn(async move {
            let items = p.shared_album_items(&album).await;
            let list = p.shared_albums().await;
            (items.map(|i| i.len()), list.map(|l| l.len()))
        });
        let got = tokio::time::timeout(Duration::from_secs(150), call)
            .await
            .unwrap_or_else(|_| panic!("{what}: the app did not come back"))
            .unwrap_or_else(|e| panic!("{what}: the app panicked: {e}"));
        assert!(started.elapsed() < Duration::from_secs(140), "{what}: {:?}", started.elapsed());
        // Nothing of the answer was stored.
        assert_eq!(stored_log_len(&b, &id), honest_len, "{what}: {got:?}");
        w.proxy.clear();
        let after = b.shared_albums().await.unwrap_or_else(|e| panic!("{what}: afterwards {e}"));
        if matches!(status_of(&after, &id), SharedAlbumStatus::Blocked { .. }) {
            blocked += 1;
            b.unblock_shared_album(&id, None).unwrap();
        }
        let items =
            b.shared_album_items(&id).await.unwrap_or_else(|e| panic!("{what}: afterwards {e}"));
        assert_eq!(items.len(), 2, "{what}");
        assert_eq!(
            status_of(&b.shared_albums().await.unwrap(), &id),
            SharedAlbumStatus::Active,
            "{what}"
        );
    }
    eprintln!("answers that stopped the album until a person cleared it: {blocked}");

    // The list, the members and the objects.
    let items = b.shared_album_items(&id).await.unwrap();
    for (what, action) in [
        ("html", Action::Body(b"<html>".to_vec())),
        (
            "wrong types",
            Action::Body(json(serde_json::json!({"spaces": "x", "pending": 4, "members": {}}))),
        ),
        (
            "ids of noise",
            Action::Body(json(
                serde_json::json!({"spaces": [{"space_id": "!!", "owner_id": 5, "role": [], "head_seq": "q"}], "pending": ["x"], "members": [{"account_id": "zz"}]}),
            )),
        ),
        ("nested", Action::Body("{\"a\":".repeat(500_000).into_bytes())),
        ("5 MiB", Action::Body(vec![b'['; 5 << 20])),
    ] {
        let (action, sid2) = (std::sync::Mutex::new(Some(action)), sid.clone());
        w.proxy.set(move |method, path, _, _| {
            let ours = path == "/v1/spaces" || path == format!("/v1/spaces/{sid2}/members");
            match (method == "GET" && ours, action.lock().unwrap().as_ref()) {
                (true, Some(Action::Body(b))) => Action::Body(b.clone()),
                _ => Action::Pass,
            }
        });
        let p = b.clone();
        let album = id.clone();
        let call = tokio::spawn(async move {
            (
                p.shared_albums().await.map(|l| l.len()),
                p.shared_album_members(&album).await.map(|m| m.len()),
            )
        });
        let (list, members) = tokio::time::timeout(Duration::from_secs(150), call)
            .await
            .unwrap_or_else(|_| panic!("{what}: the app did not come back"))
            .unwrap_or_else(|e| panic!("{what}: the app panicked: {e}"));
        assert!(list.is_err(), "{what}: a list made of garbage: {list:?}");
        // Members come from the verified log; only their e-mail addresses are the server's.
        assert_eq!(members.ok(), Some(2), "{what}");
    }
    w.proxy.clear();
    let object_answers: Vec<(&str, Box<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>)> = vec![
        ("one byte more", Box::new(|b| [b, &[0u8][..]].concat())),
        ("one byte less", Box::new(|b| b[..b.len() - 1].to_vec())),
        ("empty", Box::new(|_| vec![])),
        ("other bytes", Box::new(|b| b.iter().map(|x| x ^ 0x55).collect())),
        ("html", Box::new(|_| b"<html>not found</html>".to_vec())),
        ("17 MiB", Box::new(|_| vec![1; 17 << 20])),
    ];
    for (what, change) in object_answers {
        let prefix = format!("/v1/spaces/{sid}/o/");
        w.proxy.set(move |method, path, status, body| {
            if method == "GET" && path.starts_with(&prefix) && status < 300 {
                Action::Body(change(body))
            } else {
                Action::Pass
            }
        });
        for it in &items {
            let dest = w.work.join(format!("garbage-{}", it.id));
            let (p, album, item, to) = (b.clone(), id.clone(), it.id.clone(), dest.clone());
            let call = tokio::spawn(async move {
                let saved = p.save_shared_album_item(&album, &item, to.to_str().unwrap()).await;
                let thumb = p.shared_album_thumbnail(&album, &item).await;
                (saved, thumb.map(|t| t.map(|b| b.len())))
            });
            let (saved, thumb) = tokio::time::timeout(Duration::from_secs(150), call)
                .await
                .unwrap_or_else(|_| panic!("{what}: the app did not come back"))
                .unwrap_or_else(|e| panic!("{what}: the app panicked: {e}"));
            assert!(saved.is_err(), "{what}: a photo was saved from a wrong object");
            assert!(!dest.exists(), "{what}: a partial file was left");
            assert!(!matches!(thumb, Ok(Some(_))), "{what}: a thumbnail from a wrong object");
        }
    }
    w.proxy.clear();
    assert_eq!(member_downloads(&w, "after-garbage").await.len(), 2);

    // Silence: the server takes the request and never answers. The log and an object at once.
    let log_path = format!("/v1/spaces/{sid}/log");
    let object_prefix = format!("/v1/spaces/{sid}/o/");
    w.proxy.set(move |_, path, _, _| {
        if path.starts_with(&log_path) || path.starts_with(&object_prefix) {
            Action::Hang
        } else {
            Action::Pass
        }
    });
    let started = std::time::Instant::now();
    let dest = w.work.join("silence");
    let (p1, p2, album, item) = (b.clone(), b.clone(), id.clone(), items[0].id.clone());
    let to = dest.clone();
    let album2 = album.clone();
    let calls = tokio::spawn(async move {
        tokio::join!(
            p1.shared_album_members(&album),
            p2.save_shared_album_item(&album2, &item, to.to_str().unwrap())
        )
    });
    let (pulled, saved) = tokio::time::timeout(Duration::from_secs(400), calls)
        .await
        .expect("a silent server must not hang the app for good")
        .expect("no panic");
    eprintln!("a silent server: the calls gave up after {:?}", started.elapsed());
    assert!(pulled.is_err() && saved.is_err(), "{pulled:?} {saved:?}");
    assert!(!dest.exists());
    w.proxy.clear();
    assert_eq!(stored_log_len(&b, &id), honest_len);
    assert_eq!(b.shared_album_items(&id).await.unwrap().len(), 2);
}

/// A reverse proxy in front of the test server that can replace what the server answers.
mod evil {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};

    /// What to do with one answer of the server.
    pub enum Action {
        /// Pass it on.
        Pass,
        /// The server's status with this body.
        Body(Vec<u8>),
        /// This status and body.
        Reply(u16, Vec<u8>),
        /// Never answer.
        Hang,
    }

    type Rule = Arc<dyn Fn(&str, &str, u16, &[u8]) -> Action + Send + Sync>;

    pub struct Proxy {
        port: u16,
        rule: Arc<Mutex<Option<Rule>>>,
        no_realtime: Arc<AtomicBool>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Proxy {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl Proxy {
        pub async fn start(upstream: u16) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let rule: Arc<Mutex<Option<Rule>>> = Arc::default();
            let no_realtime = Arc::new(AtomicBool::new(false));
            let (rules, cut) = (Arc::clone(&rule), Arc::clone(&no_realtime));
            let task = tokio::spawn(async move {
                while let Ok((client, _)) = listener.accept().await {
                    let (rules, cut) = (Arc::clone(&rules), Arc::clone(&cut));
                    tokio::spawn(async move {
                        let _ = serve(client, upstream, rules, cut).await;
                    });
                }
            });
            Self { port, rule, no_realtime, task }
        }

        /// Refuses new realtime (WebSocket) connections from now on, or accepts them again.
        pub fn refuse_realtime(&self, refuse: bool) {
            self.no_realtime.store(refuse, Ordering::SeqCst);
        }

        pub fn url(&self) -> String {
            format!("http://127.0.0.1:{}", self.port)
        }

        /// `rule(method, path with query, the server's status, the server's body)`.
        pub fn set(&self, rule: impl Fn(&str, &str, u16, &[u8]) -> Action + Send + Sync + 'static) {
            *self.rule.lock().unwrap() = Some(Arc::new(rule));
        }

        pub fn clear(&self) {
            *self.rule.lock().unwrap() = None;
        }
    }

    fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    fn header(head: &str, name: &str) -> Option<String> {
        head.split("\r\n").skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
    }

    fn dechunk(mut body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(i) = find(body, b"\r\n") {
            let size = std::str::from_utf8(&body[..i])
                .ok()
                .and_then(|s| {
                    usize::from_str_radix(s.split(';').next().unwrap_or("").trim(), 16).ok()
                })
                .unwrap_or(0);
            if size == 0 || body.len() < i + 2 + size {
                break;
            }
            out.extend_from_slice(&body[i + 2..i + 2 + size]);
            body = body.get(i + 2 + size + 2..).unwrap_or(&[]);
        }
        out
    }

    async fn serve(
        mut client: TcpStream,
        upstream: u16,
        rules: Arc<Mutex<Option<Rule>>>,
        no_realtime: Arc<AtomicBool>,
    ) -> std::io::Result<()> {
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let head_end = loop {
                if let Some(i) = find(&buf, b"\r\n\r\n") {
                    break i + 4;
                }
                let n = client.read(&mut chunk).await?;
                if n == 0 {
                    return Ok(());
                }
                buf.extend_from_slice(&chunk[..n]);
            };
            let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
            let mut line = head.split("\r\n").next().unwrap_or("").split(' ');
            let method = line.next().unwrap_or("").to_owned();
            let path = line.next().unwrap_or("").to_owned();
            let mut server = TcpStream::connect(("127.0.0.1", upstream)).await?;
            if header(&head, "upgrade").is_some() && no_realtime.load(Ordering::SeqCst) {
                return Ok(());
            }
            if header(&head, "upgrade").is_some() || header(&head, "transfer-encoding").is_some() {
                // The realtime connection (and anything streamed): untouched.
                server.write_all(&buf).await?;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                return Ok(());
            }
            let len: usize =
                header(&head, "content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
            while buf.len() < head_end + len {
                let n = client.read(&mut chunk).await?;
                if n == 0 {
                    return Ok(());
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            let request: Vec<u8> = buf.drain(..head_end + len).collect();
            let mut out = String::new();
            for (i, l) in head.trim_end_matches("\r\n").split("\r\n").enumerate() {
                if l.is_empty() || (i > 0 && l.to_ascii_lowercase().starts_with("connection:")) {
                    continue;
                }
                out.push_str(l);
                out.push_str("\r\n");
            }
            out.push_str("connection: close\r\n\r\n");
            server.write_all(out.as_bytes()).await?;
            server.write_all(&request[head_end..]).await?;
            let mut answer = Vec::new();
            server.read_to_end(&mut answer).await?;
            let Some(i) = find(&answer, b"\r\n\r\n") else { return Ok(()) };
            let answer_head = String::from_utf8_lossy(&answer[..i]).into_owned();
            let mut body = answer[i + 4..].to_vec();
            let status_line = answer_head.split("\r\n").next().unwrap_or("").to_owned();
            let status: u16 =
                status_line.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(502);
            if header(&answer_head, "transfer-encoding").is_some() {
                body = dechunk(&body);
            }
            let rule = rules.lock().unwrap().clone();
            let action = rule.map_or(Action::Pass, |r| r(&method, &path, status, &body));
            let (status_line, body) = match action {
                Action::Pass => (status_line, body),
                Action::Body(b) => (status_line, b),
                Action::Reply(code, b) => (format!("HTTP/1.1 {code} Changed"), b),
                Action::Hang => {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    return Ok(());
                }
            };
            let mut out = format!("{status_line}\r\n");
            for l in answer_head.split("\r\n").skip(1) {
                let low = l.to_ascii_lowercase();
                if low.starts_with("content-length:")
                    || low.starts_with("transfer-encoding:")
                    || low.starts_with("connection:")
                {
                    continue;
                }
                out.push_str(l);
                out.push_str("\r\n");
            }
            out.push_str(&format!("content-length: {}\r\n\r\n", body.len()));
            client.write_all(out.as_bytes()).await?;
            if method != "HEAD" {
                client.write_all(&body).await?;
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Hardening: unreadable albums and forgotten contributions
// ---------------------------------------------------------------------------------------------

fn unix_now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
    )
    .unwrap()
}

fn contributed(server: &TestServer, space: &[u8; 16]) -> i64 {
    db(server)
        .query_row("SELECT contributed_bytes FROM spaces WHERE id = ?1", [&space[..]], |r| r.get(0))
        .unwrap()
}

/// A contribution whose announcement never came (the network failed after the upload, or
/// a member with its own client uploads and never announces) is counted against the members'
/// limit. The owner's device deletes it once it is old enough and no item names it; a fresh
/// one (an upload still in progress) and the ones items name are kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn orphaned_contributions_are_released_by_the_owners_device() {
    let Some(w) = world("adv-orphan", 1, 64 << 20).await else { return };
    let id = w.id.clone();
    let space = unhex16(&id);
    let a = &w.a.profile;
    let used_before = contributed(&w.server, &space);
    let dir = Path::new(&home(&w.sshd)).join("drive").join("spaces").join("inbox").join(&id);
    std::fs::create_dir_all(&dir).unwrap();
    let orphan = format!("c-{}.s0", "ab".repeat(16));
    std::fs::write(dir.join(&orphan), vec![1; 4096]).unwrap();
    let c = db(&w.server);
    c.execute(
        "INSERT INTO space_inbox (space_id, name, uploader_id, size, created_at) VALUES (?1, ?2, ?3, 4096, ?4)",
        rusqlite::params![&space[..], format!("inbox/{orphan}"), &unhex16(&w.b_account)[..], unix_now() - 3600],
    )
    .unwrap();
    c.execute(
        "UPDATE spaces SET contributed_bytes = contributed_bytes + 4096 WHERE id = ?1",
        [&space[..]],
    )
    .unwrap();
    // An hour old: it may still be announced. Kept.
    a.shared_albums().await.unwrap();
    assert!(dir.join(&orphan).exists(), "a fresh upload is kept");
    assert_eq!(contributed(&w.server, &space), used_before + 4096);
    // Four days old and named by no item: deleted, released.
    c.execute(
        "UPDATE space_inbox SET created_at = created_at - 4 * 86400 WHERE name = ?1",
        [format!("inbox/{orphan}")],
    )
    .unwrap();
    a.shared_albums().await.unwrap();
    assert!(!dir.join(&orphan).exists(), "the orphan was deleted from the box");
    assert_eq!(contributed(&w.server, &space), used_before, "and released from the limit");
    let left: i64 = c
        .query_row(
            "SELECT count(*) FROM space_inbox WHERE name = ?1",
            [format!("inbox/{orphan}")],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(left, 0);
    // The album itself is untouched: the member still gets every photo.
    assert_eq!(member_downloads(&w, "orphan").await.len(), w.plain.len());
}

/// One album that cannot be synced (here its stored log on this device is damaged) is
/// listed as unavailable with the reason; the list itself and the other albums work. Once the
/// cause is gone it is active again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_failing_album_does_not_fail_the_list() {
    let Some(w) = world("adv-list", 1, 1 << 20).await else { return };
    let id = w.id.clone();
    let b = &w.b.profile;
    // A second album of the same owner, the member in it too.
    let other_album = w.a.profile.create_photo_album(None, "Other", false, None).await.unwrap();
    w.a.profile.add_to_photo_album(other_album, &w.ids, None).await.unwrap();
    w.a.profile.wait_idle(WAIT).await;
    let other = w.a.profile.share_photo_album(other_album, "Other", 0).await.unwrap();
    join(&w.a.profile, b, &other).await;
    let log = b.directory().join("spaces").join(format!("{id}.log"));
    let good = std::fs::read(&log).unwrap();
    let mut damaged = good.clone();
    damaged.extend_from_slice(&[0, 0, 0, 3, 0xde, 0xad, 0xff]);
    std::fs::write(&log, &damaged).unwrap();
    let list = b.shared_albums().await.expect("the list does not fail");
    let SharedAlbumStatus::Unavailable { reason } = status_of(&list, &id) else {
        panic!("{list:?}")
    };
    assert!(!reason.is_empty());
    assert_eq!(status_of(&list, &other), SharedAlbumStatus::Active, "{list:?}");
    std::fs::write(&log, &good).unwrap();
    let list = b.shared_albums().await.unwrap();
    assert_eq!(status_of(&list, &id), SharedAlbumStatus::Active, "{list:?}");
}

/// The background upkeep (and the album list) of the owner's device run while the same device
/// shares an album: both used to publish the album's photos at once, the share then failed with
/// "item exists" although the album was created (found on Windows, 2026-12-24). The share must
/// succeed and every photo be in the album once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn share_while_upkeep_runs_succeeds_without_duplicates() {
    let Some(sshd) = sshd_in_root() else { return };
    let server = TestServer::start().await;
    let a = device(&server.url(), "adv-share-race", false).await;
    sign_up(&server, &a, &email(), PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;
    let work = scratch("adv-share-race-work");
    let mut ids = Vec::new();
    for i in 0..6u8 {
        let bytes = content(1_500 + usize::from(i) * 10, i + 3, b"SHARE-RACE");
        ids.push(
            import(&a.profile, &work, &format!("r{i}.jpg"), &bytes, T0 + i64::from(i) * 60_000)
                .await,
        );
    }
    let album = a.profile.create_photo_album(None, "Race", false, None).await.unwrap();
    a.profile.add_to_photo_album(album, &ids, None).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    a.profile.set_up_shared_album_storage_for_tests(Some(PW.into()), &home(&sshd)).await.unwrap();

    let done = std::sync::atomic::AtomicBool::new(false);
    let p = &a.profile;
    let background = async {
        let mut rounds = 0u32;
        while !done.load(std::sync::atomic::Ordering::Acquire) {
            let _ =
                tokio::join!(p.shared_albums_upkeep(), p.shared_albums_upkeep(), p.shared_albums());
            rounds += 1;
            tokio::task::yield_now().await;
        }
        rounds
    };
    let share = async {
        let r = p.share_photo_album(album, "Race", 0).await;
        done.store(true, std::sync::atomic::Ordering::Release);
        r
    };
    let (shared, rounds) = tokio::join!(share, background);
    let id = shared.expect("sharing succeeds while the upkeep runs");
    assert!(rounds > 0, "the upkeep ran during the share");
    // One more of each afterwards changes nothing.
    p.shared_albums_upkeep().await.unwrap();
    let items = p.shared_album_items(&id).await.unwrap();
    let mut taken: Vec<_> = items.iter().filter_map(|i| i.taken_ms).collect();
    taken.sort_unstable();
    taken.dedup();
    assert_eq!(items.len(), ids.len(), "every photo once: {items:?}");
    assert_eq!(taken.len(), ids.len(), "no photo twice");
    assert_eq!(status_of(&p.shared_albums().await.unwrap(), &id), SharedAlbumStatus::Active);
}
