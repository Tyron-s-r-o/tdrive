// SPDX-License-Identifier: Apache-2.0
//! Shared folders: adversarial tests written independently of the code, end to end against the real
//! `tdrive-server` and a local `sshd` as the owner's box. Each test is a scenario the feature
//! must survive without losing a file: stopping a share while a member writes, sharing a folder
//! that still changes, an interrupted share, three writers on one file, a member that leaves,
//! a server that lies about permissions, kinds and history, objects swapped on the box,
//! interrupted uploads whose parts go missing or bad, and answers that are garbage.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::type_complexity,
    clippy::format_push_string,
    clippy::cast_possible_truncation,
    clippy::case_sensitive_file_extension_comparisons,
    clippy::single_match_else,
    dead_code,
    reason = "linear end-to-end scenarios and the test proxy of shared_albums_adversarial.rs"
)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::*;
use tcore_app::tree::ListOptions;
use tcore_app::{AppError, Profile, SharedAlbumStatus, SharedFolderPermission};
use tcore_meta::NodeId;
use tcore_space::entry::{Entry, Kind};
use tcore_store::testing::LocalSshd;

const PW: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(90);
const MARKER: &[u8] = b"PLAIN-FOLDER-PLAINTEXT";

fn home(sshd: &LocalSshd) -> String {
    std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned()
}

async fn names(p: &Profile, id: &str, parent: Option<&str>) -> Vec<String> {
    let mut v: Vec<String> =
        p.shared_folder_list(id, parent).await.unwrap().into_iter().map(|e| e.name).collect();
    v.sort();
    v
}

async fn find(
    p: &Profile,
    id: &str,
    parent: Option<&str>,
    name: &str,
) -> tcore_app::SharedFolderEntry {
    p.shared_folder_list(id, parent)
        .await
        .unwrap()
        .into_iter()
        .find(|e| e.name == name)
        .unwrap_or_else(|| panic!("{name} in {parent:?}"))
}

fn drive_names(p: &Profile, n: NodeId) -> Vec<String> {
    let mut v: Vec<String> =
        p.list(n, ListOptions::default()).unwrap().entries.into_iter().map(|e| e.name).collect();
    v.sort();
    v
}

fn drive_child(p: &Profile, parent: NodeId, name: &str) -> NodeId {
    p.list(parent, ListOptions::default())
        .unwrap()
        .entries
        .into_iter()
        .find(|e| e.name == name)
        .unwrap_or_else(|| panic!("{name} in the drive folder"))
        .id
}

async fn drive_bytes(p: &Profile, node: NodeId) -> Vec<u8> {
    let r = p.open_file(node).unwrap();
    r.read(0, r.size()).await.unwrap()
}

async fn fetch(p: &Profile, id: &str, item: &str, work: &Path) -> Result<Vec<u8>, AppError> {
    let dest = work.join(format!("dl-{}", unique()));
    let r = p.shared_folder_download(id, item, None, dest.to_str().unwrap(), None).await;
    let out = r.map(|_| std::fs::read(&dest).unwrap());
    if out.is_err() {
        assert!(!dest.exists(), "a file appeared although the download failed");
    }
    let _ = std::fs::remove_file(&dest);
    out
}

fn write(work: &Path, name: &str, bytes: &[u8]) -> String {
    let p = work.join(name);
    std::fs::write(&p, bytes).unwrap();
    p.to_string_lossy().into_owned()
}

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

fn kinds_in_log(server: &TestServer, id: &str) -> Vec<Kind> {
    let c = db(server);
    let space = unhex16(id);
    let mut q = c.prepare("SELECT entry FROM space_log WHERE space_id = ?1 ORDER BY seq").unwrap();
    q.query_map([&space[..]], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|e| Entry::decode(&e.unwrap()).unwrap().header.kind)
        .collect()
}

/// An owner with a box and a drive folder `Projekt` holding `files` small files, a subfolder
/// `Docs` with a segmented file, shared as a folder; the member has joined with `perm`.
struct World {
    sshd: LocalSshd,
    server: TestServer,
    proxy: evil::Proxy,
    a: Device,
    a_mail: String,
    b: Device,
    b_mail: String,
    b_account: String,
    top: NodeId,
    id: String,
    work: PathBuf,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Via {
    Nobody,
    Owner,
    Member,
}

fn small(i: usize) -> Vec<u8> {
    content(1_200 + i * 7, u8::try_from(i % 200).unwrap() + 1, MARKER)
}

fn big() -> Vec<u8> {
    content(300_000, 99, MARKER)
}

/// The owner's account, box and drive folder — not shared yet.
async fn owner_with_folder(tag: &str, files: usize, via: Via) -> Option<World> {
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
    let top = a.profile.create_folder(Profile::root_id(), "Projekt").await.unwrap();
    let docs = a.profile.create_folder(top, "Docs").await.unwrap();
    for i in 0..files {
        let src = write(&work, &format!("f{i}.txt"), &small(i));
        a.profile.import_file(top, Path::new(&src), None).await.unwrap();
    }
    let src = write(&work, "big.bin", &big());
    a.profile.import_file(docs, Path::new(&src), None).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    a.profile.set_up_shared_album_storage_for_tests(Some(PW.into()), &home(&sshd)).await.unwrap();
    let b = device(&url(Via::Member), &format!("{tag}-member"), false).await;
    let b_mail = email();
    sign_up(&server, &b, &b_mail, PW).await;
    Some(World {
        sshd,
        server,
        proxy,
        a,
        a_mail,
        b,
        b_mail,
        b_account: String::new(),
        top,
        id: String::new(),
        work,
    })
}

/// `member` joins folder `id` with a fresh invite of `perm`; the owner allows it. Returns the
/// member's account.
async fn join(owner: &Profile, member: &Profile, id: &str, perm: SharedFolderPermission) -> String {
    let invite = owner.create_shared_folder_invite(id, 1, perm).await.unwrap();
    member.join_shared_folder(&invite.url).await.unwrap();
    let before: Vec<String> =
        owner.shared_folder_members(id).await.unwrap().into_iter().map(|m| m.account).collect();
    let reqs = owner.shared_folder_join_requests().await.unwrap();
    let r = reqs.iter().find(|r| r.album_id == id && !before.contains(&r.account)).unwrap();
    owner.allow_shared_album_join(id, &r.account, false).await.unwrap();
    let listed = member.shared_folders().await.unwrap();
    assert!(
        listed.iter().any(|f| f.id == id && f.status == SharedAlbumStatus::Active),
        "{listed:?}"
    );
    r.account.clone()
}

async fn world(tag: &str, files: usize, via: Via, perm: SharedFolderPermission) -> Option<World> {
    let mut w = owner_with_folder(tag, files, via).await?;
    w.id = w.a.profile.share_drive_folder(w.top, "Projekt", 400 << 20).await.unwrap();
    w.b_account = join(&w.a.profile, &w.b.profile, &w.id, perm).await;
    Some(w)
}

/// Nothing on the owner's box holds plaintext: the drive, the shared folders, the inbox.
/// (`shared_folders_e2e.rs` looks below `<root>/spaces`, which does not exist: the shared
/// folders are below `<root>/drive/spaces`. This looks at everything and checks it saw them.)
fn no_plaintext_on_the_box(w: &World) {
    no_plaintext(w, true);
}

/// The same after the share was stopped (the shared folder's objects are gone by then).
fn no_plaintext_after_the_stop(w: &World) {
    no_plaintext(w, false);
}

fn no_plaintext(w: &World, shared: bool) {
    let all = files_below(w.sshd.root());
    let spaces = Path::new(&home(&w.sshd)).join("drive").join("spaces");
    let seen = all.iter().any(|p| std::fs::canonicalize(p).is_ok_and(|p| p.starts_with(&spaces)));
    assert!(seen || !shared, "no shared-folder object was looked at: {}", spaces.display());
    assert!(all.len() > 3, "nothing on the box was looked at");
    assert!(contains(&all, MARKER).is_none(), "plaintext on the box");
}

// ---------------------------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------------------------

/// The owner stops sharing while a member is working in the folder. Stopping copies the tree
/// back into the drive (downloads and imports: minutes for a real folder) and then deletes the
/// shared folder. Whatever a member's write was answered with "done" must be in the owner's
/// drive afterwards; a write that could not be kept must have been refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_stopping_a_share_loses_nothing_a_member_wrote() {
    let Some(w) = world("adv-stop", 10, Via::Nobody, SharedFolderPermission::Edit).await else {
        return;
    };
    let (a, b, id) = (w.a.profile.clone(), w.b.profile.clone(), w.id.clone());
    let f0 = find(&b, &id, None, "f0.txt").await;
    // Names a shared folder tells apart and the drive does not (composed and decomposed
    // accents, upper and lower case), and a name with a control character (macOS's custom
    // icon file is called `Icon\r`): all of them must come back when the share stops.
    for (name, text) in [
        ("caf\u{e9}.txt", "composed"),
        ("cafe\u{301}.txt", "decomposed"),
        ("CAF\u{c9}.TXT", "upper case"),
        ("Icon\r", "icon"),
    ] {
        let src = write(&w.work, &format!("n-{text}"), text.as_bytes());
        b.shared_folder_upload(&id, None, name, &src, None).await.unwrap();
    }
    assert!(names(&a, &id, None).await.contains(&"Icon_".to_owned()), "control characters");
    for bad in ["a/b", "..", "", "nul\0"] {
        let src = write(&w.work, "bad", b"x");
        let r = b.shared_folder_upload(&id, None, bad, &src, None).await;
        assert!(matches!(r, Err(AppError::InvalidInput(_))), "{bad:?}: {r:?}");
        let r = b.shared_folder_create_dir(&id, None, bad).await;
        assert!(matches!(r, Err(AppError::InvalidInput(_))), "{bad:?}: {r:?}");
        let r = b.shared_folder_rename(&id, &f0.id, bad).await;
        assert!(matches!(r, Err(AppError::InvalidInput(_))), "{bad:?}: {r:?}");
    }
    // The member writes as soon as the stop has begun copying: a new file at the top, and a new
    // version of a file.
    let started = Arc::new(tokio::sync::Notify::new());
    let once = Arc::new(AtomicBool::new(false));
    let progress: tcore_app::FolderProgress = {
        let (started, once) = (Arc::clone(&started), Arc::clone(&once));
        Arc::new(move |_done, _total| {
            if !once.swap(true, Ordering::SeqCst) {
                started.notify_one();
            }
        })
    };
    let late = write(&w.work, "late.txt", b"written by the member while the owner stopped sharing");
    let newer = write(&w.work, "f0-new.txt", b"the member's new version of f0");
    let member = {
        let (b, id, started, f0) = (b.clone(), id.clone(), Arc::clone(&started), f0.clone());
        tokio::spawn(async move {
            started.notified().await;
            let up = b.shared_folder_upload(&id, None, "late.txt", &late, None).await;
            let edit = b.shared_folder_update(&id, &f0.id, &newer, Some(&f0.version), None).await;
            (up, edit)
        })
    };
    let back = a.unshare_shared_folder(&id, Some(progress)).await.unwrap();
    assert_eq!(back, w.top);
    let (up, edit) = tokio::time::timeout(WAIT, member).await.unwrap().unwrap();
    eprintln!("the member's upload during the stop: {up:?}; its new version: {edit:?}");
    a.wait_idle(WAIT).await;
    let listed = drive_names(&a, w.top);
    if up.is_ok() {
        assert!(
            listed.contains(&"late.txt".to_owned()),
            "the member's upload was acknowledged and is gone: {listed:?}"
        );
    }
    if let Ok(wr) = &edit {
        let name = if wr.conflict {
            listed.iter().find(|n| n.contains("conflict")).cloned().unwrap_or_default()
        } else {
            "f0.txt".to_owned()
        };
        assert!(!name.is_empty(), "the member's conflict copy is gone: {listed:?}");
        let got = drive_bytes(&a, drive_child(&a, w.top, &name)).await;
        assert_eq!(
            got, b"the member's new version of f0",
            "the member's new version was acknowledged and is gone"
        );
    }
    // Everything that was there is there, byte for byte.
    for i in 0..10 {
        if i == 0 && edit.as_ref().is_ok_and(|e| !e.conflict) {
            continue;
        }
        let got = drive_bytes(&a, drive_child(&a, w.top, &format!("f{i}.txt"))).await;
        assert_eq!(got, small(i), "f{i}.txt");
    }
    let docs = drive_child(&a, w.top, "Docs");
    assert_eq!(drive_bytes(&a, drive_child(&a, docs, "big.bin")).await, big());
    assert!(a.list_trash(ListOptions::default()).unwrap().entries.is_empty());
    // The three look-alike names and the icon file all came back, each with its own bytes.
    let mut texts = Vec::new();
    for n in listed.iter().filter(|n| n.to_lowercase().starts_with("caf") || n.starts_with("Icon"))
    {
        texts.push(String::from_utf8(drive_bytes(&a, drive_child(&a, w.top, n)).await).unwrap());
    }
    texts.sort();
    assert_eq!(texts, ["composed", "decomposed", "icon", "upper case"], "{listed:?}");
    // The member is out; what it sends now is refused, not swallowed.
    let stale =
        b.shared_folder_upload(&id, None, "after.txt", &write(&w.work, "x", b"x"), None).await;
    assert!(stale.is_err(), "a write after the share ended: {stale:?}");
    let listed = b.shared_folders().await.unwrap();
    assert!(
        matches!(listed[0].status, SharedAlbumStatus::Closed | SharedAlbumStatus::Removed),
        "{:?}",
        listed[0].status
    );
    no_plaintext_after_the_stop(&w);
}

/// Sharing removes the folder's drive children once they are published. A file that arrives
/// in the folder while the share runs — here exactly between the last publishing pass and the
/// link — must be either published or left in the drive: never removed unpublished.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_sharing_a_folder_that_still_changes_loses_nothing() {
    let Some(w) = owner_with_folder("adv-busy", 3, Via::Owner).await else { return };
    let a = w.a.profile.clone();
    // The owner's device signs the head after publishing: hold that answer, add a file to the
    // folder meanwhile, then let the share go on.
    let (at_head_tx, at_head_rx) = std::sync::mpsc::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let go_rx = std::sync::Mutex::new(go_rx);
    let held = AtomicBool::new(false);
    w.proxy.set(move |method, path, _status, _body| {
        if method == "PUT" && path.ends_with("/head") && !held.swap(true, Ordering::SeqCst) {
            let _ = at_head_tx.send(());
            let _ = go_rx.lock().unwrap().recv_timeout(Duration::from_secs(60));
        }
        evil::Action::Pass
    });
    let late = content(2_000, 77, MARKER);
    let late_src = write(&w.work, "late.txt", &late);
    let share = {
        let (a, top) = (a.clone(), w.top);
        tokio::spawn(async move { a.share_drive_folder(top, "Projekt", 1 << 20).await })
    };
    tokio::task::spawn_blocking(move || at_head_rx.recv_timeout(Duration::from_secs(120)))
        .await
        .unwrap()
        .expect("the share signs its head");
    a.import_file(w.top, Path::new(&late_src), None).await.unwrap();
    go_tx.send(()).unwrap();
    let shared = tokio::time::timeout(WAIT, share).await.unwrap().unwrap();
    w.proxy.clear();
    a.wait_idle(WAIT).await;
    eprintln!("sharing a folder that changed meanwhile: {shared:?}");
    let in_drive = drive_names(&a, w.top);
    match &shared {
        Ok(id) => {
            let in_space = names(&a, id, None).await;
            assert!(
                in_space.contains(&"late.txt".to_owned())
                    || in_drive.contains(&"late.txt".to_owned()),
                "the file added during the share is in neither place: shared {in_space:?}, drive {in_drive:?}"
            );
            if in_space.contains(&"late.txt".to_owned()) {
                let e = find(&a, id, None, "late.txt").await;
                assert_eq!(fetch(&a, id, &e.id, &w.work).await.unwrap(), late);
            }
            for i in 0..3 {
                let e = find(&a, id, None, &format!("f{i}.txt")).await;
                assert_eq!(fetch(&a, id, &e.id, &w.work).await.unwrap(), small(i));
            }
        }
        Err(_) => {
            // Refused: then nothing was removed from the drive.
            for n in ["Docs", "f0.txt", "f1.txt", "f2.txt", "late.txt"] {
                assert!(in_drive.contains(&n.to_owned()), "{n} left the drive: {in_drive:?}");
            }
            assert_eq!(a.drive_folder_space(w.top).unwrap(), None);
        }
    }
    assert!(a.list_trash(ListOptions::default()).unwrap().entries.is_empty());
}

/// A share is interrupted after everything was published (the head could not be signed). The
/// owner then removes a subfolder with files from the drive folder and shares again. The second
/// call takes the removed items out of the shared folder — a folder and what is below it —
/// and finishes; it must not stop for good on the second of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_an_interrupted_share_continues_after_a_subfolder_was_removed() {
    let Some(w) = owner_with_folder("adv-resume", 2, Via::Owner).await else { return };
    let a = w.a.profile.clone();
    let docs = drive_child(&a, w.top, "Docs");
    for i in 0..14 {
        let src = write(&w.work, &format!("d{i}.txt"), &small(50 + i));
        a.import_file(docs, Path::new(&src), None).await.unwrap();
    }
    a.wait_idle(WAIT).await;
    let failed = Arc::new(AtomicBool::new(false));
    {
        let failed = Arc::clone(&failed);
        w.proxy.set(move |method, path, _status, _body| {
            if method == "PUT" && path.ends_with("/head") {
                failed.store(true, Ordering::SeqCst);
                return evil::Action::Reply(503, b"{\"code\":\"unavailable\"}".to_vec());
            }
            evil::Action::Pass
        });
    }
    let first = a.share_drive_folder(w.top, "Projekt", 1 << 20).await;
    assert!(
        first.is_err() && failed.load(Ordering::SeqCst),
        "the share was interrupted: {first:?}"
    );
    w.proxy.clear();
    // Nothing left the drive, the folder is not linked.
    assert_eq!(a.drive_folder_space(w.top).unwrap(), None);
    assert_eq!(drive_names(&a, w.top), ["Docs", "f0.txt", "f1.txt"]);
    assert_eq!(drive_names(&a, docs).len(), 15);
    // The subfolder goes to the drive trash; then the share is called again.
    a.trash(docs).await.unwrap();
    a.wait_idle(WAIT).await;
    let id = a
        .share_drive_folder(w.top, "Projekt", 1 << 20)
        .await
        .expect("the share continues after a subfolder was removed");
    assert_eq!(names(&a, &id, None).await, ["f0.txt", "f1.txt"]);
    for i in 0..2 {
        let e = find(&a, &id, None, &format!("f{i}.txt")).await;
        assert_eq!(fetch(&a, &id, &e.id, &w.work).await.unwrap(), small(i));
    }
    // The removed subfolder is where the owner put it: in the drive trash, whole.
    let trash = a.list_trash(ListOptions::default()).unwrap().entries;
    assert_eq!(trash.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["Docs"]);
    // Restoring it now would put drive items into a folder that shows the shared folder's
    // content: nobody would see them. Refused; it stays in the trash.
    let r = a.restore(docs).await;
    assert!(matches!(&r, Err(AppError::Rejected(m)) if m.starts_with("shared folder")), "{r:?}");
    assert!(a.list(w.top, ListOptions::default()).unwrap().entries.is_empty());
    assert_eq!(a.list_trash(ListOptions::default()).unwrap().entries.len(), 1);
    // Calling it once more is a no-op that returns the same shared folder.
    assert_eq!(a.share_drive_folder(w.top, "Projekt", 0).await.unwrap(), id);
    a_folder_called_an_album_is_not_an_album(&a, &w.proxy, &id).await;
    no_plaintext_on_the_box(&w);
}

/// Deleting a shared album deletes its objects: fine for an album (links and copies of library
/// photos). A shared folder's files exist only in the shared folder, so the album call must not
/// be a way to stop a share: it has to refuse, and stopping must go through the unshare that
/// writes the files back. Also: the owner's second device sees the link, cannot write drive
/// items into the linked folder, and the share survives the linked drive folder being trashed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_deleting_is_not_a_way_to_lose_a_shared_folders_files() {
    let Some(w) = world("adv-delete", 2, Via::Nobody, SharedFolderPermission::Edit).await else {
        return;
    };
    let (a, b, id) = (w.a.profile.clone(), w.b.profile.clone(), w.id.clone());
    let r = a.delete_shared_album(&id).await;
    assert!(r.is_err(), "the album delete destroyed a shared folder's files: {r:?}");
    for i in 0..2 {
        let e = find(&b, &id, None, &format!("f{i}.txt")).await;
        assert_eq!(fetch(&b, &id, &e.id, &w.work).await.unwrap(), small(i));
    }
    // A member cannot delete it either (nor through the album calls).
    assert!(b.delete_shared_album(&id).await.is_err());
    assert!(b.unshare_shared_folder(&id, None).await.is_err());
    assert_eq!(names(&a, &id, None).await, ["Docs", "f0.txt", "f1.txt"]);

    // The owner's second device: sees the link, lists the content, cannot create drive items
    // in the linked folder.
    let a2 = device(&w.server.url(), "adv-delete-owner2", false).await;
    a2.profile.sign_in(&w.a_mail, PW.into(), "Mac 2").await.unwrap();
    a2.profile.wait_idle(WAIT).await;
    assert_eq!(a2.profile.drive_folder_space(w.top).unwrap().as_deref(), Some(id.as_str()));
    let e = a2.profile.create_folder(w.top, "stale").await;
    assert!(matches!(&e, Err(AppError::Rejected(m)) if m.starts_with("shared folder")), "{e:?}");
    let listed = a2.profile.shared_folders().await.unwrap();
    assert!(listed.iter().any(|f| f.id == id && f.is_owner), "{listed:?}");
    assert_eq!(names(&a2.profile, &id, None).await, ["Docs", "f0.txt", "f1.txt"]);

    // A folder that holds this shared folder cannot be shared itself: that would publish an
    // empty folder and delete the drive folder that holds this share in place.
    let outer = a.create_folder(Profile::root_id(), "Outer").await.unwrap();
    a.move_item(w.top, outer, None).await.unwrap();
    a.wait_idle(WAIT).await;
    let r = a.share_drive_folder(outer, "Outer", 0).await;
    assert!(matches!(&r, Err(AppError::Rejected(m)) if m.contains("shared folder")), "{r:?}");
    assert_eq!(a.drive_folder_space(w.top).unwrap().as_deref(), Some(id.as_str()));
    assert_eq!(a.drive_folder_space(outer).unwrap(), None);
    assert_eq!(drive_names(&a, outer), ["Projekt"]);
    assert_eq!(names(&b, &id, None).await, ["Docs", "f0.txt", "f1.txt"]);

    // The owner trashes the linked drive folder, then deletes it for good. The files live in
    // the shared folder: nothing is lost, and stopping the share brings them back.
    a.trash(w.top).await.unwrap();
    a.wait_idle(WAIT).await;
    let member_sees = b.shared_folder_list(&id, None).await.map(|l| l.len());
    eprintln!("the linked drive folder is in the trash; the member lists: {member_sees:?}");
    a.delete_permanently(w.top).await.unwrap();
    a.wait_idle(WAIT).await;
    let links = a.drive_space_links().unwrap();
    let member_sees = b.shared_folder_list(&id, None).await.map(|l| l.len());
    eprintln!(
        "the linked drive folder is deleted; links: {links:?}; the member lists: {member_sees:?}"
    );
    let listed = a.shared_folders().await.unwrap();
    assert!(
        listed.iter().any(|f| f.id == id && f.status == SharedAlbumStatus::Active),
        "the owner no longer sees its shared folder: {listed:?}"
    );
    let back = a.unshare_shared_folder(&id, None).await.unwrap();
    a.wait_idle(WAIT).await;
    assert_ne!(back, w.top);
    let it = a.item(back).unwrap();
    assert!(!it.trashed, "the files came back into the trash");
    assert_eq!(drive_names(&a, back), ["Docs", "f0.txt", "f1.txt"]);
    for i in 0..2 {
        let got = drive_bytes(&a, drive_child(&a, back, &format!("f{i}.txt"))).await;
        assert_eq!(got, small(i));
    }
    let docs = drive_child(&a, back, "Docs");
    assert_eq!(drive_bytes(&a, drive_child(&a, docs, "big.bin")).await, big());
    no_plaintext_after_the_stop(&w);
}

/// With a lying server in front of the owner: a shared folder called an "album" in the
/// server's list must not appear among tPhotos' albums (where its files would be "photos" and
/// deleting the album would delete them).
async fn a_folder_called_an_album_is_not_an_album(p: &Profile, proxy: &evil::Proxy, id: &str) {
    proxy.set(|method, path, _status, body| {
        if method == "GET" && path == "/v1/spaces" {
            let text =
                String::from_utf8_lossy(body).replace("\"kind\":\"folder\"", "\"kind\":\"album\"");
            return evil::Action::Body(text.into_bytes());
        }
        evil::Action::Pass
    });
    let albums = p.shared_albums().await.unwrap();
    proxy.clear();
    assert!(
        albums.iter().all(|a| a.id != id),
        "a server that calls the folder an album put it among the albums: {albums:?}"
    );
    assert!(p.delete_shared_album(id).await.is_err(), "and the album delete took it");
    // The folder itself is untouched and listed again once the server stops lying.
    assert!(p.shared_folders().await.unwrap().iter().any(|f| f.id == id));
}

// ---------------------------------------------------------------------------------------------
// Concurrent writers, a member that leaves
// ---------------------------------------------------------------------------------------------

async fn third_member(w: &World, tag: &str, perm: SharedFolderPermission) -> (Device, String) {
    let c = device(&w.server.url(), tag, false).await;
    sign_up(&w.server, &c, &email(), PW).await;
    let account = join(&w.a.profile, &c.profile, &w.id, perm).await;
    (c, account)
}

/// Three devices of three accounts write a new version of one file from the same base at the
/// same moment. Exactly one becomes the file's new version; the two others are kept as conflict
/// copies beside it. All three contents and the old version can be read; nothing is lost and
/// nobody's write is silently dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_three_devices_write_one_file_at_once_and_nothing_is_lost() {
    let Some(w) = world("adv-three", 1, Via::Nobody, SharedFolderPermission::Edit).await else {
        return;
    };
    let (c, _) = third_member(&w, "adv-three-c", SharedFolderPermission::Edit).await;
    let (a, b, c, id) = (w.a.profile.clone(), w.b.profile.clone(), c.profile.clone(), w.id.clone());
    let f0 = find(&a, &id, None, "f0.txt").await;
    for round in 0..3 {
        let base = find(&a, &id, None, "f0.txt").await;
        let texts: Vec<Vec<u8>> =
            (0..3).map(|k| format!("round {round}: written by device {k}").into_bytes()).collect();
        let srcs: Vec<String> = texts
            .iter()
            .enumerate()
            .map(|(k, t)| write(&w.work, &format!("r{round}-{k}.txt"), t))
            .collect();
        // Every device knows the folder as it is now (the base is everyone's current version).
        for p in [&a, &b, &c] {
            assert_eq!(find(p, &id, None, "f0.txt").await.version, base.version);
        }
        let (ra, rb, rc) = tokio::join!(
            a.shared_folder_update(&id, &base.id, &srcs[0], Some(&base.version), None),
            b.shared_folder_update(&id, &base.id, &srcs[1], Some(&base.version), None),
            c.shared_folder_update(&id, &base.id, &srcs[2], Some(&base.version), None),
        );
        let results = [ra.unwrap(), rb.unwrap(), rc.unwrap()];
        let winners = results.iter().filter(|r| !r.conflict).count();
        assert_eq!(winners, 1, "round {round}: {results:?}");
        // Each write is where its writer was told it is, with the writer's bytes.
        for (k, r) in results.iter().enumerate() {
            assert_eq!(fetch(&a, &id, &r.item, &w.work).await.unwrap(), texts[k], "device {k}");
            assert_eq!(r.conflict, r.item != base.id);
        }
        // The version everybody started from is in the file's history.
        let versions = b.shared_folder_versions(&id, &base.id).await.unwrap();
        assert!(versions.iter().any(|v| v.version == base.version && !v.current), "{versions:?}");
        assert_eq!(versions.len(), 2 + round);
    }
    // Three rounds: the file, and six conflict copies with names that can be told apart.
    let listed = names(&c, &id, None).await;
    assert_eq!(listed.len(), 1 + 1 + 6, "{listed:?}");
    let unique: std::collections::BTreeSet<String> =
        listed.iter().map(|n| n.to_lowercase()).collect();
    assert_eq!(unique.len(), listed.len(), "{listed:?}");
    assert_eq!(listed.iter().filter(|n| n.contains("(conflict – ")).count(), 6, "{listed:?}");
    // The very first content is still there to go back to.
    let dest = w.work.join("first-version");
    a.shared_folder_download(&id, &f0.id, Some(&f0.version), dest.to_str().unwrap(), None)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), small(0));
    for p in [&a, &b, &c] {
        assert_eq!(names(p, &id, None).await, listed, "every device shows the same folder");
    }
}

/// A member leaves. It is out at once; the owner's device starts a new key at its next sync, so
/// what is written afterwards is sealed away from the leaver; the members who stay read old and
/// new files; the leaver's device shows the folder as gone and its stale write is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_a_member_leaves_and_the_key_moves_on() {
    let Some(w) = world("adv-leave", 2, Via::Nobody, SharedFolderPermission::Edit).await else {
        return;
    };
    let (c, _) = third_member(&w, "adv-leave-c", SharedFolderPermission::Read).await;
    let (a, b, c, id) = (w.a.profile.clone(), w.b.profile.clone(), c.profile.clone(), w.id.clone());
    let mine = write(&w.work, "from-b.txt", b"written by the member who leaves later");
    let from_b = b.shared_folder_upload(&id, None, "from-b.txt", &mine, None).await.unwrap();
    let f0 = find(&b, &id, None, "f0.txt").await;
    let rotations = |s: &TestServer| {
        kinds_in_log(s, &id)
            .iter()
            .filter(|k| matches!(k, Kind::Rotate | Kind::RemoveMember))
            .count()
    };
    assert_eq!(rotations(&w.server), 0);
    b.leave_shared_album(&id).await.unwrap();
    // Out at once, before the owner's device did anything.
    assert!(b.shared_folder_list(&id, None).await.is_err());
    assert!(fetch(&b, &id, &f0.id, &w.work).await.is_err());
    let stale = b.shared_folder_forced_trash_for_tests(&id, &f0.id).await;
    assert!(stale.is_err(), "a write after leaving: {stale:?}");
    let listed = b.shared_folders().await.unwrap();
    assert!(
        listed.iter().all(|f| f.id != id || f.status == SharedAlbumStatus::Removed),
        "{listed:?}"
    );
    // The owner's next sync starts a new key.
    a.shared_folders().await.unwrap();
    let kinds = kinds_in_log(&w.server, &id);
    let leave = kinds.iter().position(|k| *k == Kind::Leave).expect("the leave is in the log");
    assert!(kinds[leave..].contains(&Kind::Rotate), "no new key after a member left: {kinds:?}");
    let after = write(&w.work, "after.txt", b"written after the member left");
    let new = a.shared_folder_upload(&id, None, "after.txt", &after, None).await.unwrap();
    // Who stays reads the old, the leaver's and the new file.
    assert_eq!(fetch(&c, &id, &f0.id, &w.work).await.unwrap(), small(0));
    assert_eq!(
        fetch(&c, &id, &from_b.item, &w.work).await.unwrap(),
        b"written by the member who leaves later"
    );
    assert_eq!(fetch(&c, &id, &new.item, &w.work).await.unwrap(), b"written after the member left");
    assert_eq!(a.shared_folder_members(&id).await.unwrap().len(), 2);
    // The leaver's device still has nothing new and cannot ask for it.
    assert!(fetch(&b, &id, &new.item, &w.work).await.is_err());
    no_plaintext_on_the_box(&w);
}

// ---------------------------------------------------------------------------------------------
// A malicious server
// ---------------------------------------------------------------------------------------------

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

/// Makes the server serve `log` as the folder's log.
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

/// The app is closed and opened again (the same directory and keychain).
async fn restart(d: Device, url: &str) -> Device {
    d.profile.shutdown().await;
    let Device { profile, dir, secrets } = d;
    drop(profile);
    let profile = Profile::open(&dir, config(url, false), Arc::clone(&secrets)).await.unwrap();
    Device { profile, dir, secrets }
}

/// The server decides who may write; the log decides what a write is worth. A server that
/// "gives" a read-only member edit rights (its own table) and stores that member's entries
/// changes nothing for anyone. A server that calls the folder an album, or serves an older log
/// after the member's app restarted, is noticed or has no effect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_a_lying_server_grants_nothing_and_rewinds_nothing() {
    let Some(mut w) = world("adv-liar", 2, Via::Member, SharedFolderPermission::Read).await else {
        return;
    };
    let (c, _) = third_member(&w, "adv-liar-c", SharedFolderPermission::Edit).await;
    let (a, c, id) = (w.a.profile.clone(), c.profile.clone(), w.id.clone());
    let b = w.b.profile.clone();
    let f0 = find(&b, &id, None, "f0.txt").await;
    // The server's table says "edit" for the reader.
    let changed = db(&w.server)
        .execute(
            "UPDATE space_members SET permission = 'edit' WHERE space_id = ?1 AND account_id = ?2",
            rusqlite::params![&unhex16(&id)[..], &unhex16(&w.b_account)[..]],
        )
        .unwrap();
    assert_eq!(changed, 1);
    let listed = b.shared_folders().await.unwrap();
    assert_eq!(listed[0].my_permission, SharedFolderPermission::Read, "the log decides");
    let e = b.shared_folder_create_dir(&id, None, "mine").await.unwrap_err();
    assert!(matches!(&e, AppError::Rejected(m) if m.starts_with("read_only")), "{e:?}");
    // With its own client the member sends the entry anyway; the lying server stores it.
    let before = kinds_in_log(&w.server, &id).len();
    let forced = b.shared_folder_forced_trash_for_tests(&id, &f0.id).await;
    assert!(forced.is_ok(), "the lying server took the entry: {forced:?}");
    assert_eq!(kinds_in_log(&w.server, &id).len(), before + 1);
    for p in [&a, &c, &b] {
        assert_eq!(names(p, &id, None).await, ["Docs", "f0.txt", "f1.txt"], "nothing was trashed");
    }
    assert!(a.shared_folder_trash(&id).await.unwrap().is_empty());
    // The folder goes on for those who may write.
    let ok = write(&w.work, "c.txt", b"from the editor");
    c.shared_folder_upload(&id, None, "c.txt", &ok, None).await.unwrap();
    assert_eq!(names(&b, &id, None).await, ["Docs", "c.txt", "f0.txt", "f1.txt"]);

    // "It is an album": not in tPhotos' list on the member's device.
    w.proxy.set(|method, path, _status, body| {
        if method == "GET" && path == "/v1/spaces" {
            let text =
                String::from_utf8_lossy(body).replace("\"kind\":\"folder\"", "\"kind\":\"album\"");
            return evil::Action::Body(text.into_bytes());
        }
        evil::Action::Pass
    });
    let albums = b.shared_albums().await.unwrap();
    assert!(albums.iter().all(|x| x.id != id), "the folder is among the albums: {albums:?}");
    w.proxy.clear();

    // Rollback after a restart: the member saw `late.txt`, its app restarts, the server serves
    // the log from before it.
    let old = server_log(&w.server, &id);
    let late = write(&w.work, "late.txt", b"added after the snapshot");
    a.shared_folder_upload(&id, None, "late.txt", &late, None).await.unwrap();
    assert!(names(&b, &id, None).await.contains(&"late.txt".to_owned()));
    let honest = server_log(&w.server, &id);
    let url = w.proxy.url();
    drop(b);
    let b_dev = std::mem::replace(&mut w.b, device(&w.server.url(), "adv-liar-spare", false).await);
    let b_dev = restart(b_dev, &url).await;
    let b = b_dev.profile.clone();
    serve(&w.server, &id, &old);
    let rolled = b.shared_folder_list(&id, None).await;
    assert!(rolled.is_err(), "an older log was accepted after a restart: {rolled:?}");
    let listed = b.shared_folders().await.unwrap();
    let status = listed.iter().find(|f| f.id == id).map(|f| f.status.clone());
    assert!(
        matches!(status, Some(SharedAlbumStatus::Blocked { .. })),
        "a rolled-back folder is not reported: {status:?}"
    );
    // A fork: the same length as the honest log, another last entry (the old head re-served
    // with the honest head's number cannot be forged without the keys; the server can only
    // withhold or rewind — withholding the last entry while claiming the honest head).
    let mut withheld = honest.clone();
    withheld.rows.pop();
    serve(&w.server, &id, &withheld);
    assert!(b.shared_folder_list(&id, None).await.is_err(), "a withheld entry went unnoticed");
    serve(&w.server, &id, &honest);
}

fn objects_of(w: &World, id: &str, inbox: bool) -> Vec<PathBuf> {
    let spaces = Path::new(&home(&w.sshd)).join("drive").join("spaces");
    let dir = if inbox { spaces.join("inbox").join(id) } else { spaces.join(id) };
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| rd.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    v.retain(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("c-")));
    v.sort();
    v
}

fn swap(a: &Path, b: &Path) {
    let tmp = a.with_extension("swap");
    std::fs::rename(a, &tmp).unwrap();
    std::fs::rename(b, a).unwrap();
    std::fs::rename(&tmp, b).unwrap();
}

/// Whoever controls the storage swaps objects: between two files of one folder, between two
/// folders of the same owner, between a member's upload and another. Every reader refuses the
/// bytes (they are checked against the signed manifest before any of them is decrypted) and no
/// file appears; with the objects back in place everything reads again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_objects_swapped_between_files_folders_and_members_are_refused() {
    let Some(mut w) = owner_with_folder("adv-swap", 1, Via::Nobody).await else { return };
    let a = w.a.profile.clone();
    // Two segmented files of one size in the folder, a third in another folder.
    let big2 = content(300_000, 98, MARKER);
    let big3 = content(300_000, 97, MARKER);
    let docs = drive_child(&a, w.top, "Docs");
    a.import_file(docs, Path::new(&write(&w.work, "big2.bin", &big2)), None).await.unwrap();
    let other = a.create_folder(Profile::root_id(), "Other").await.unwrap();
    a.import_file(other, Path::new(&write(&w.work, "big3.bin", &big3)), None).await.unwrap();
    a.wait_idle(WAIT).await;
    w.id = a.share_drive_folder(w.top, "Projekt", 400 << 20).await.unwrap();
    let id2 = a.share_drive_folder(other, "Other", 400 << 20).await.unwrap();
    w.b_account = join(&a, &w.b.profile, &w.id, SharedFolderPermission::Edit).await;
    join(&a, &w.b.profile, &id2, SharedFolderPermission::Edit).await;
    let (b, id) = (w.b.profile.clone(), w.id.clone());
    let docs_e = find(&b, &id, None, "Docs").await;
    let e1 = find(&b, &id, Some(&docs_e.id), "big.bin").await;
    let e2 = find(&b, &id, Some(&docs_e.id), "big2.bin").await;
    let e3 = find(&b, &id2, None, "big3.bin").await;
    assert_eq!(fetch(&b, &id, &e1.id, &w.work).await.unwrap(), big());
    assert_eq!(fetch(&b, &id, &e2.id, &w.work).await.unwrap(), big2);
    assert_eq!(fetch(&b, &id2, &e3.id, &w.work).await.unwrap(), big3);
    // The segmented files' objects, by file: `c-<file id>.s<k>` (small segments in tests).
    let first_segments = |id: &str| -> Vec<(PathBuf, PathBuf)> {
        let mut by_file: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        let all = objects_of(&w, id, false);
        for p in &all {
            let n = p.file_name().unwrap().to_string_lossy().into_owned();
            *by_file.entry(n.split(".s").next().unwrap().to_owned()).or_default() += 1;
        }
        by_file
            .into_iter()
            .filter(|(_, n)| *n > 10)
            .map(|(f, _)| {
                let dir = all[0].parent().unwrap();
                (dir.join(format!("{f}.s0")), dir.join(format!("{f}.s1")))
            })
            .collect()
    };
    let (in1, in2) = (first_segments(&id), first_segments(&id2));
    assert_eq!((in1.len(), in2.len()), (2, 1), "{in1:?} {in2:?}");
    let size = |p: &Path| std::fs::metadata(p).unwrap().len();
    assert_eq!(size(&in1[0].0), size(&in1[1].0));
    assert_eq!(size(&in1[0].0), size(&in2[0].0));
    // Two segments of one file change places.
    swap(&in1[0].0, &in1[0].1);
    let both = (fetch(&b, &id, &e1.id, &w.work).await, fetch(&b, &id, &e2.id, &w.work).await);
    assert!(
        matches!(
            &both,
            (Err(AppError::Integrity(_)), Ok(_)) | (Ok(_), Err(AppError::Integrity(_)))
        ),
        "segments in another order: {both:?}"
    );
    swap(&in1[0].0, &in1[0].1);
    // The first segments of two files of one folder.
    swap(&in1[0].0, &in1[1].0);
    for e in [&e1, &e2] {
        let r = fetch(&b, &id, &e.id, &w.work).await;
        assert!(matches!(r, Err(AppError::Integrity(_))), "{}: {r:?}", e.name);
        let r = fetch(&a, &id, &e.id, &w.work).await;
        assert!(matches!(r, Err(AppError::Integrity(_))), "the owner too: {r:?}");
    }
    swap(&in1[0].0, &in1[1].0);
    // Between two folders.
    swap(&in1[0].0, &in2[0].0);
    assert!(matches!(fetch(&b, &id2, &e3.id, &w.work).await, Err(AppError::Integrity(_))));
    let both = (fetch(&b, &id, &e1.id, &w.work).await, fetch(&b, &id, &e2.id, &w.work).await);
    assert!(
        matches!(
            &both,
            (Err(AppError::Integrity(_)), Ok(_)) | (Ok(_), Err(AppError::Integrity(_)))
        ),
        "{both:?}"
    );
    swap(&in1[0].0, &in2[0].0);
    // A member's upload replaced by another upload of the same size (the inbox).
    let m1 = content(5_000, 11, MARKER);
    let m2 = content(5_000, 12, MARKER);
    let w1 = b
        .shared_folder_upload(&id, None, "m1.bin", &write(&w.work, "m1.bin", &m1), None)
        .await
        .unwrap();
    let w2 = b
        .shared_folder_upload(&id, None, "m2.bin", &write(&w.work, "m2.bin", &m2), None)
        .await
        .unwrap();
    let inbox: Vec<PathBuf> = objects_of(&w, &id, true)
        .into_iter()
        .filter(|p| p.to_string_lossy().ends_with(".s0"))
        .collect();
    assert_eq!(inbox.len(), 2, "{inbox:?}");
    assert_eq!(size(&inbox[0]), size(&inbox[1]));
    swap(&inbox[0], &inbox[1]);
    for item in [&w1.item, &w2.item] {
        let r = fetch(&a, &id, item, &w.work).await;
        assert!(matches!(r, Err(AppError::Integrity(_))), "{r:?}");
    }
    swap(&inbox[0], &inbox[1]);
    // A truncated and an emptied object.
    let keep = std::fs::read(&inbox[0]).unwrap();
    std::fs::write(&inbox[0], &keep[..keep.len() / 2]).unwrap();
    let cut = (fetch(&a, &id, &w1.item, &w.work).await, fetch(&a, &id, &w2.item, &w.work).await);
    assert!(cut.0.is_err() || cut.1.is_err(), "a truncated object was read: {cut:?}");
    std::fs::write(&inbox[0], &keep).unwrap();
    // Everything back in place: everything reads.
    assert_eq!(fetch(&b, &id, &e1.id, &w.work).await.unwrap(), big());
    assert_eq!(fetch(&b, &id, &e2.id, &w.work).await.unwrap(), big2);
    assert_eq!(fetch(&b, &id2, &e3.id, &w.work).await.unwrap(), big3);
    assert_eq!(fetch(&a, &id, &w1.item, &w.work).await.unwrap(), m1);
    assert_eq!(fetch(&a, &id, &w2.item, &w.work).await.unwrap(), m2);
    // The owner's drive is what it was: sharing made links, nobody wrote through them.
    assert!(a.list_trash(ListOptions::default()).unwrap().entries.is_empty());
    no_plaintext_on_the_box(&w);
}

// ---------------------------------------------------------------------------------------------
// Interrupted uploads
// ---------------------------------------------------------------------------------------------

/// Three segments of 8 MiB blocks: 17 MiB.
fn three_segments(seed: u32) -> Vec<u8> {
    (0..17u32 << 20)
        .map(|i| (i.wrapping_mul(2_654_435_761).wrapping_add(seed) >> 11) as u8)
        .collect()
}

fn inbox_rows(server: &TestServer, id: &str) -> i64 {
    db(server)
        .query_row(
            "SELECT count(*) FROM space_inbox WHERE space_id = ?1",
            [&unhex16(id)[..]],
            |r| r.get(0),
        )
        .unwrap()
}

/// Makes every upload in the folder's inbox look four days old to the server.
fn age_uploads(server: &TestServer, id: &str) {
    db(server)
        .execute(
            "UPDATE space_inbox SET created_at = created_at - 4 * 86400 WHERE space_id = ?1",
            [&unhex16(id)[..]],
        )
        .unwrap();
}

/// Holds the first answer `matches` picks until the returned sender fires; the receiver
/// reports that the answer is being held.
fn hold_first(
    proxy: &evil::Proxy,
    matches: impl Fn(&str, &str) -> bool + Send + Sync + 'static,
) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let (at_tx, at_rx) = std::sync::mpsc::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let go_rx = std::sync::Mutex::new(go_rx);
    let held = AtomicBool::new(false);
    proxy.set(move |method, path, _status, _body| {
        if matches(method, path) && !held.swap(true, Ordering::SeqCst) {
            let _ = at_tx.send(());
            let _ = go_rx.lock().unwrap().recv_timeout(Duration::from_secs(120));
        }
        evil::Action::Pass
    });
    (at_rx, go_tx)
}

async fn wait_for(rx: std::sync::mpsc::Receiver<()>, what: &str) {
    tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(120)))
        .await
        .unwrap()
        .unwrap_or_else(|_| panic!("never reached: {what}"));
}

/// A member's large upload is interrupted and resumed days later, while the owner's device
/// does its housekeeping (it releases uploads nobody announced after three days). Whatever the
/// order of events, a file the member's app reports as uploaded can be read, byte for byte:
///
/// 1. the owner's device cleans up while the resumed upload has only asked what is stored;
/// 2. it cleans up after the resumed upload stored its next segment;
/// 3. a stored part is silently changed on the storage in the meantime (no client can notice
///    that before reading: the reader refuses the file and nobody gets wrong bytes).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_an_interrupted_upload_never_becomes_a_file_with_missing_parts() {
    let Some(w) = world("adv-chunks", 1, Via::Member, SharedFolderPermission::Edit).await else {
        return;
    };
    let (a, b, id) = (w.a.profile.clone(), w.b.profile.clone(), w.id.clone());

    // --- 1 ---------------------------------------------------------------------------------------
    let one = three_segments(1);
    let src = write(&w.work, "one.bin", &one);
    let first = b.shared_folder_upload_for_tests(&id, None, "one.bin", &src, Some(2)).await;
    assert!(matches!(first, Err(AppError::Cancelled)), "{first:?}");
    assert_eq!(inbox_rows(&w.server, &id), 2);
    age_uploads(&w.server, &id);
    let (at, go) = hold_first(&w.proxy, |m, p| m == "GET" && p.contains("/inbox?after="));
    let resume = {
        let (b, id, src) = (b.clone(), id.clone(), src.clone());
        tokio::spawn(async move {
            b.shared_folder_upload_for_tests(&id, None, "one.bin", &src, None).await
        })
    };
    wait_for(at, "the resumed upload asks what is stored").await;
    a.shared_folders().await.unwrap(); // the owner's device syncs: housekeeping
    let left = inbox_rows(&w.server, &id);
    go.send(()).unwrap();
    let resumed = tokio::time::timeout(WAIT, resume).await.unwrap().unwrap();
    w.proxy.clear();
    eprintln!(
        "1: the owner's clean-up left {left} of 2 old parts; the resumed upload: {resumed:?}"
    );
    let item = match resumed {
        Ok((wr, _)) => wr.item,
        // Told to start again: then it does, and that upload is whole.
        Err(_) => {
            b.shared_folder_upload_for_tests(&id, None, "one.bin", &src, None).await.unwrap().0.item
        }
    };
    let got = fetch(&a, &id, &item, &w.work).await;
    assert!(
        got.as_ref().is_ok_and(|g| *g == one),
        "1: a file reported as uploaded cannot be read: {:?}",
        got.map(|g| g.len())
    );

    // --- 2 ---------------------------------------------------------------------------------------
    let two = three_segments(2);
    let src = write(&w.work, "two.bin", &two);
    let before = inbox_rows(&w.server, &id);
    let first = b.shared_folder_upload_for_tests(&id, None, "two.bin", &src, Some(2)).await;
    assert!(matches!(first, Err(AppError::Cancelled)), "{first:?}");
    assert_eq!(inbox_rows(&w.server, &id), before + 2);
    age_uploads(&w.server, &id);
    // Held: the answer to the upload of the third segment (it is stored by then).
    let (at, go) = hold_first(&w.proxy, |m, p| m == "PUT" && p.ends_with(".s2"));
    let resume = {
        let (b, id, src) = (b.clone(), id.clone(), src.clone());
        tokio::spawn(async move {
            b.shared_folder_upload_for_tests(&id, None, "two.bin", &src, None).await
        })
    };
    wait_for(at, "the resumed upload stores its third segment").await;
    a.shared_folders().await.unwrap();
    let left = inbox_rows(&w.server, &id);
    go.send(()).unwrap();
    let resumed = tokio::time::timeout(WAIT, resume).await.unwrap().unwrap();
    w.proxy.clear();
    eprintln!(
        "2: {left} parts stored after the owner's clean-up (3 of this file); the upload: {resumed:?}"
    );
    let item = match resumed {
        Ok((wr, sent)) => {
            assert_eq!(sent, 1, "2: only the missing segment is sent");
            wr.item
        }
        Err(_) => {
            b.shared_folder_upload_for_tests(&id, None, "two.bin", &src, None).await.unwrap().0.item
        }
    };
    let got = fetch(&a, &id, &item, &w.work).await;
    assert!(
        got.as_ref().is_ok_and(|g| *g == two),
        "2: a file reported as uploaded cannot be read: {:?}",
        got.map(|g| g.len())
    );
    // (`left` also counts what the clean-up rightly released: the part the first attempt of
    // scenario 1 stored before it was told to start again.)
    assert!(left >= 3, "2: an upload still going on lost parts to the clean-up");

    // --- 3 ---------------------------------------------------------------------------------------
    let three = three_segments(3);
    let src = write(&w.work, "three.bin", &three);
    let known: std::collections::BTreeSet<PathBuf> =
        objects_of(&w, &id, true).into_iter().collect();
    let first = b.shared_folder_upload_for_tests(&id, None, "three.bin", &src, Some(2)).await;
    assert!(matches!(first, Err(AppError::Cancelled)), "{first:?}");
    let new: Vec<PathBuf> =
        objects_of(&w, &id, true).into_iter().filter(|p| !known.contains(p)).collect();
    assert_eq!(new.len(), 2, "{new:?}");
    let victim = new.iter().find(|p| p.to_string_lossy().ends_with(".s1")).unwrap();
    let len = std::fs::metadata(victim).unwrap().len();
    std::fs::write(victim, vec![0x5a; usize::try_from(len).unwrap()]).unwrap();
    let (wr, sent) =
        b.shared_folder_upload_for_tests(&id, None, "three.bin", &src, None).await.unwrap();
    assert_eq!(sent, 1);
    let got = fetch(&a, &id, &wr.item, &w.work).await;
    assert!(matches!(got, Err(AppError::Integrity(_))), "3: {:?}", got.map(|g| g.len()));
    // The owner's own interrupted upload, a part cut short on the box: sent again, whole.
    let four = three_segments(4);
    let src = write(&w.work, "four.bin", &four);
    let known: std::collections::BTreeSet<PathBuf> =
        objects_of(&w, &id, false).into_iter().collect();
    let first = a.shared_folder_upload_for_tests(&id, None, "four.bin", &src, Some(2)).await;
    assert!(matches!(first, Err(AppError::Cancelled)), "{first:?}");
    let new: Vec<PathBuf> =
        objects_of(&w, &id, false).into_iter().filter(|p| !known.contains(p)).collect();
    assert_eq!(new.len(), 2, "{new:?}");
    let victim = new.iter().find(|p| p.to_string_lossy().ends_with(".s1")).unwrap();
    let bytes = std::fs::read(victim).unwrap();
    std::fs::write(victim, &bytes[..bytes.len() / 3]).unwrap();
    let (wr, sent) =
        a.shared_folder_upload_for_tests(&id, None, "four.bin", &src, None).await.unwrap();
    assert_eq!(sent, 2, "the cut part and the last one");
    assert_eq!(fetch(&b, &id, &wr.item, &w.work).await.unwrap(), four);
    no_plaintext_on_the_box(&w);
}

// ---------------------------------------------------------------------------------------------
// Garbage from the server
// ---------------------------------------------------------------------------------------------

/// Answers that are huge, cut, of the wrong shape or simply wrong, on every call a shared
/// folder makes: each call ends with an error in time (no hang, no panic, nothing half-kept),
/// and with an honest server again the folder is what it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_garbage_answers_to_folder_calls_are_survived() {
    let Some(w) = world("adv-garbage", 2, Via::Member, SharedFolderPermission::Edit).await else {
        return;
    };
    let (a, b, id) = (w.a.profile.clone(), w.b.profile.clone(), w.id.clone());
    let docs = find(&b, &id, None, "Docs").await;
    let big_e = find(&b, &id, Some(&docs.id), "big.bin").await;
    let f0 = find(&b, &id, None, "f0.txt").await;
    let honest = names(&b, &id, None).await;
    // The owner adds something the member has not seen: its next call must fetch the log.
    let more = write(&w.work, "more.txt", b"not seen by the member yet");
    a.shared_folder_upload(&id, None, "more.txt", &more, None).await.unwrap();
    let log_answers: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("not json", b"<html>502 Bad Gateway</html>".to_vec()),
        ("cut", b"{\"entries\":[\"AAAA".to_vec()),
        ("wrong shape", b"{\"entries\":{\"a\":1},\"head_seq\":\"x\"}".to_vec()),
        (
            "junk entries",
            b"{\"entries\":[\"AAAA\",\"////\",\"\"],\"head_seq\":99,\"head_hash\":\"AAAA\"}"
                .to_vec(),
        ),
        ("huge", {
            let mut v = b"{\"entries\":[\"".to_vec();
            v.resize(70 << 20, b'A');
            v.extend_from_slice(b"\"]}");
            v
        }),
        ("deep", {
            let mut v = vec![b'['; 200_000];
            v.extend(vec![b']'; 200_000]);
            v
        }),
    ];
    for (what, body) in log_answers {
        let body = Arc::new(body);
        w.proxy.set(move |method, path, _status, _body| {
            if method == "GET" && path.contains("/log") {
                return evil::Action::Body(body.to_vec());
            }
            evil::Action::Pass
        });
        let r =
            tokio::time::timeout(Duration::from_secs(60), b.shared_folder_list(&id, None)).await;
        let r = r.unwrap_or_else(|_| panic!("log answer '{what}': the call hangs"));
        assert!(r.is_err(), "log answer '{what}' was taken: {r:?}");
    }
    w.proxy.clear();
    let mut with_more = honest.clone();
    with_more.push("more.txt".into());
    with_more.sort();
    assert_eq!(names(&b, &id, None).await, with_more, "the folder is what it was");

    // Objects: too short, too long, another object's bytes, a 200 for a range.
    let object_answers: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("short", vec![1; 100]),
        ("one byte more", vec![2; 4213]),
        ("32 MiB", vec![3; 32 << 20]),
        ("an error page", b"{\"code\":\"storage_unavailable\"}".to_vec()),
    ];
    for (what, body) in object_answers {
        let body = Arc::new(body);
        w.proxy.set(move |method, path, _status, _body| {
            if method == "GET" && path.contains("/o/") {
                return evil::Action::Body(body.to_vec());
            }
            evil::Action::Pass
        });
        for item in [&big_e.id, &f0.id] {
            let r =
                tokio::time::timeout(Duration::from_secs(60), fetch(&b, &id, item, &w.work)).await;
            let r = r.unwrap_or_else(|_| panic!("object answer '{what}': the download hangs"));
            assert!(r.is_err(), "object answer '{what}' became a file");
        }
    }
    w.proxy.clear();
    assert_eq!(fetch(&b, &id, &big_e.id, &w.work).await.unwrap(), big());
    assert_eq!(fetch(&b, &id, &f0.id, &w.work).await.unwrap(), small(0));

    // The list of spaces: thousands of folders that do not exist, a list that is not one.
    let fake: String = (0..3000u32)
        .map(|i| {
            format!(
                "{{\"space_id\":\"{i:0>21}A\",\"owner_id\":\"AAAAAAAAAAAAAAAAAAAAAA\",\"role\":\"member\",\"head_seq\":1,\"closed\":false,\"contribution_limit\":0,\"contributed_bytes\":0,\"kind\":\"folder\",\"permission\":\"edit\"}}"
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let lists: Vec<(&str, Vec<u8>)> = vec![
        ("thousands", format!("{{\"spaces\":[{fake}],\"pending\":[]}}").into_bytes()),
        ("not a list", b"{\"spaces\":7}".to_vec()),
        ("empty", b"{}".to_vec()),
    ];
    for (what, body) in lists {
        let body = Arc::new(body);
        w.proxy.set(move |method, path, _status, _body| {
            if method == "GET" && path == "/v1/spaces" {
                return evil::Action::Body(body.to_vec());
            }
            evil::Action::Pass
        });
        let r = tokio::time::timeout(Duration::from_secs(120), b.shared_folders()).await;
        let r = r.unwrap_or_else(|_| panic!("list answer '{what}': the call hangs"));
        if let Ok(list) = r {
            // Folders this device never joined are not shown, whatever the server lists.
            assert!(
                list.iter().all(|f| f.id == id),
                "list answer '{what}': {} folders",
                list.len()
            );
        }
    }
    w.proxy.clear();
    // A member's inbox listing (asked when an upload resumes): junk, names that are not names.
    let one = three_segments(9);
    let src = write(&w.work, "g.bin", &one);
    let first = b.shared_folder_upload_for_tests(&id, None, "g.bin", &src, Some(1)).await;
    assert!(matches!(first, Err(AppError::Cancelled)), "{first:?}");
    let listings: Vec<(&str, Vec<u8>)> = vec![
        ("not json", b"nope".to_vec()),
        (
            "names that are paths",
            b"{\"objects\":[{\"name\":\"inbox/../../x\",\"uploader_id\":\"AAAAAAAAAAAAAAAAAAAAAA\",\"size\":5,\"age_secs\":1}]}".to_vec(),
        ),
        (
            "negative sizes",
            b"{\"objects\":[{\"name\":\"inbox/c-00000000000000000000000000000000.s0\",\"uploader_id\":\"AAAAAAAAAAAAAAAAAAAAAA\",\"size\":-5,\"age_secs\":-1}]}".to_vec(),
        ),
    ];
    for (what, body) in listings {
        let body = Arc::new(body);
        w.proxy.set(move |method, path, _status, _body| {
            if method == "GET" && path.contains("/inbox") {
                return evil::Action::Body(body.to_vec());
            }
            evil::Action::Pass
        });
        let r = tokio::time::timeout(
            WAIT,
            b.shared_folder_upload_for_tests(&id, None, "g.bin", &src, None),
        )
        .await
        .unwrap_or_else(|_| panic!("inbox listing '{what}': the upload hangs"));
        w.proxy.clear();
        // Whatever it answered: if the upload was reported as done, the file is whole.
        if let Ok((wr, _)) = r {
            assert_eq!(fetch(&a, &id, &wr.item, &w.work).await.unwrap(), one, "listing '{what}'");
        }
    }
    let (wr, _) =
        b.shared_folder_upload_for_tests(&id, None, "g-final.bin", &src, None).await.unwrap();
    assert_eq!(fetch(&a, &id, &wr.item, &w.work).await.unwrap(), one);
}

// ---------------------------------------------------------------------------------------------
// Regressions: an unreachable server, and drive items in a linked folder
// ---------------------------------------------------------------------------------------------

/// The owner reads its own shared files straight from its box. Object reads through our
/// server would fail here, and with our server answering nothing at all the owner still lists
/// and reads its folder from the state it verified. The member, who needs the server, cannot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_the_owner_reads_its_shared_folder_from_its_own_box() {
    let Some(w) = world("adv-own-read", 3, Via::Owner, SharedFolderPermission::Edit).await else {
        return;
    };
    let (a, id) = (w.a.profile.clone(), w.id.clone());
    let docs = find(&a, &id, None, "Docs").await;
    let big_item = find(&a, &id, Some(&docs.id), "big.bin").await;
    let f0 = find(&a, &id, None, "f0.txt").await;
    let object_reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    {
        let reads = Arc::clone(&object_reads);
        w.proxy.set(move |method, path, _status, _body| {
            if method == "GET" && path.contains("/o/") {
                reads.fetch_add(1, Ordering::SeqCst);
                return evil::Action::Reply(500, b"{}".to_vec());
            }
            evil::Action::Pass
        });
    }
    assert_eq!(fetch(&a, &id, &f0.id, &w.work).await.unwrap(), small(0));
    assert_eq!(fetch(&a, &id, &big_item.id, &w.work).await.unwrap(), big());
    assert_eq!(object_reads.load(Ordering::SeqCst), 0, "the owner read through our server");
    // Our server is down for the owner: every answer is a 503.
    w.proxy.set(|_, _, _, _| evil::Action::Reply(503, b"{}".to_vec()));
    assert_eq!(names(&a, &id, None).await, ["Docs", "f0.txt", "f1.txt", "f2.txt"]);
    assert_eq!(fetch(&a, &id, &f0.id, &w.work).await.unwrap(), small(0));
    assert_eq!(fetch(&a, &id, &big_item.id, &w.work).await.unwrap(), big());
    w.proxy.clear();
    // The member still reads through the server (and does, when it answers).
    let b_f0 = find(&w.b.profile, &id, None, "f0.txt").await;
    assert_eq!(fetch(&w.b.profile, &id, &b_f0.id, &w.work).await.unwrap(), small(0));
}

/// Stopping a share brings back the whole folder: every file with its versions and what
/// was in the folder trash (into the drive trash, restorable). Sharing it again carries the
/// versions over once more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_stopping_a_share_keeps_versions_and_the_trash() {
    let Some(w) = world("adv-stop-hist", 3, Via::Nobody, SharedFolderPermission::Edit).await else {
        return;
    };
    let (a, b, id) = (w.a.profile.clone(), w.b.profile.clone(), w.id.clone());
    // f1: two more versions, one by the owner, one by the member.
    let f1 = find(&a, &id, None, "f1.txt").await;
    let v2 = write(&w.work, "v2", b"f1, second version (owner)");
    let w2 = a.shared_folder_update(&id, &f1.id, &v2, Some(&f1.version), None).await.unwrap();
    let v3 = write(&w.work, "v3", b"f1, third version (member)");
    let w3 = b.shared_folder_update(&id, &f1.id, &v3, Some(&w2.version), None).await.unwrap();
    assert!(!w2.conflict && !w3.conflict);
    assert_eq!(a.shared_folder_versions(&id, &f1.id).await.unwrap().len(), 3);
    // The folder trash: a file the member deleted, and a folder with a file inside.
    let f2 = find(&b, &id, None, "f2.txt").await;
    b.shared_folder_delete(&id, &f2.id).await.unwrap();
    let old = b.shared_folder_create_dir(&id, None, "Old").await.unwrap();
    let inner = write(&w.work, "inner.txt", b"inside a trashed folder");
    b.shared_folder_upload(&id, Some(&old), "inner.txt", &inner, None).await.unwrap();
    a.shared_folder_delete(&id, &old).await.unwrap();
    let trash: Vec<String> =
        a.shared_folder_trash(&id).await.unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(trash.len(), 2, "{trash:?}");

    let back = a.unshare_shared_folder(&id, None).await.unwrap();
    assert_eq!(back, w.top);
    a.wait_idle(WAIT).await;
    assert_eq!(drive_names(&a, w.top), ["Docs", "f0.txt", "f1.txt"]);
    assert_eq!(
        drive_bytes(&a, drive_child(&a, w.top, "f1.txt")).await,
        b"f1, third version (member)"
    );
    let mut in_trash: Vec<(String, NodeId)> = a
        .list_trash(ListOptions::default())
        .unwrap()
        .entries
        .into_iter()
        .map(|e| (e.name, e.id))
        .collect();
    in_trash.sort();
    let trashed_names: Vec<&str> = in_trash.iter().map(|(n, _)| n.as_str()).collect();
    assert!(
        trashed_names.contains(&"Old") && trashed_names.contains(&"f2.txt"),
        "the folder trash went to the drive trash: {trashed_names:?}"
    );
    for (name, node) in &in_trash {
        if name == "Old" || name == "f2.txt" {
            a.restore(*node).await.unwrap();
        }
    }
    a.wait_idle(WAIT).await;
    assert_eq!(drive_bytes(&a, drive_child(&a, w.top, "f2.txt")).await, small(2));
    let old_node = drive_child(&a, w.top, "Old");
    assert_eq!(
        drive_bytes(&a, drive_child(&a, old_node, "inner.txt")).await,
        b"inside a trashed folder"
    );
    // The versions came back as drive versions: sharing again carries all three over.
    let again = a.share_drive_folder(w.top, "Projekt", 400 << 20).await.unwrap();
    let f1_again = find(&a, &again, None, "f1.txt").await;
    let versions = a.shared_folder_versions(&again, &f1_again.id).await.unwrap();
    assert_eq!(versions.len(), 3, "the history came back into the drive: {versions:?}");
    no_plaintext_on_the_box(&w);
}

/// A device of the owner that has not synced the link yet still writes drive items into
/// the folder. Any owner device that sees them moves them into the shared folder (a taken name
/// is shown with a number) and removes them from the drive: the member sees them, nothing is
/// left unseen in the drive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adversarial_drive_items_an_unsynced_device_wrote_into_a_shared_folder_are_redirected() {
    let Some(w) = world("adv-strays", 2, Via::Nobody, SharedFolderPermission::Edit).await else {
        return;
    };
    let (a, b, id) = (w.a.profile.clone(), w.b.profile.clone(), w.id.clone());
    // A synced device refuses the write.
    let src = write(&w.work, "stray.txt", b"written by a device that did not know");
    assert!(a.import_file(w.top, Path::new(&src), None).await.is_err());
    // An unsynced one does not.
    a.import_unsynced_for_tests(w.top, Path::new(&src)).await.unwrap();
    let same = write(&w.work, "f0.txt", b"a stray with a taken name");
    a.import_unsynced_for_tests(w.top, Path::new(&same)).await.unwrap();
    a.wait_idle(WAIT).await;
    assert_eq!(drive_names(&a, w.top), ["f0.txt", "stray.txt"]);
    assert_eq!(a.redirect_stray_drive_items().await.unwrap(), 2);
    a.wait_idle(WAIT).await;
    assert!(drive_names(&a, w.top).is_empty(), "{:?}", drive_names(&a, w.top));
    assert!(a.list_trash(ListOptions::default()).unwrap().entries.is_empty(), "no trash");
    assert_eq!(names(&b, &id, None).await, ["Docs", "f0 (2).txt", "f0.txt", "f1.txt", "stray.txt"]);
    let stray = find(&b, &id, None, "stray.txt").await;
    assert_eq!(
        fetch(&b, &id, &stray.id, &w.work).await.unwrap(),
        b"written by a device that did not know"
    );
    let twin = find(&b, &id, None, "f0 (2).txt").await;
    assert_eq!(fetch(&b, &id, &twin.id, &w.work).await.unwrap(), b"a stray with a taken name");
    // Nothing to do the next time; the list call does it too.
    assert_eq!(a.redirect_stray_drive_items().await.unwrap(), 0);
    a.import_unsynced_for_tests(w.top, Path::new(&write(&w.work, "late.txt", b"late")))
        .await
        .unwrap();
    a.wait_idle(WAIT).await;
    a.shared_folders().await.unwrap();
    a.wait_idle(WAIT).await;
    assert!(drive_names(&a, w.top).is_empty());
    assert!(names(&b, &id, None).await.contains(&"late.txt".to_owned()));
    no_plaintext_on_the_box(&w);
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
