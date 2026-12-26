// SPDX-License-Identifier: Apache-2.0
//! Shared folders end to end, two accounts against the real `tdrive-server` and a
//! local `sshd` as the owner's box:
//!
//! - the owner shares a drive folder (a packed small file, a segmented file in a subfolder); the
//!   drive folder stays in place, linked; the member joins with the `/s/` link and is pending
//!   until the owner allows it; tPhotos' lists never show the folder or its request;
//! - the member reads both files byte for byte;
//! - the member (edit) uploads a 40 MiB file, interrupted after two segments and resumed without
//!   sending them again; the owner downloads it, interrupted and resumed, byte for byte;
//! - the member renames, moves, creates a folder, deletes; the owner restores from the trash;
//! - concurrent edits from the same base: the second becomes a conflict copy;
//! - the change feed reports what changed;
//! - a segment that does not match its signed hash is refused and no file appears;
//! - the owner sets the member read-only: its writes are refused by its client and by the
//!   server; removal revokes access at once.

mod common;

use std::time::Duration;

use common::*;
use tcore_app::{AppError, Profile, SharedAlbumStatus, SharedFolderPermission};
use tcore_store::testing::LocalSshd;

const PW: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(90);
const MARKER: &[u8] = b"SHARED-FOLDER-PLAINTEXT-MARKER";

fn home(sshd: &LocalSshd) -> String {
    std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned()
}

fn is_read_only(e: &AppError) -> bool {
    matches!(e, AppError::Rejected(m) if m.starts_with("read_only"))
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    reason = "one linear end-to-end scenario"
)]
async fn shared_folder_two_accounts_end_to_end() {
    let Some(sshd) = sshd_in_root() else { return };
    let server = TestServer::start().await;
    let a = device(&server.url(), "folder-owner", false).await;
    sign_up(&server, &a, &email(), PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;
    let work = scratch("folder-work");

    // A drive folder: a small file at its root, a larger one in a subfolder.
    let small = content(1_500, 5, MARKER);
    let big = content(300_000, 3, MARKER);
    let top = a.profile.create_folder(Profile::root_id(), "Projekt").await.unwrap();
    let docs = a.profile.create_folder(top, "Docs").await.unwrap();
    std::fs::write(work.join("a.txt"), &small).unwrap();
    std::fs::write(work.join("big.bin"), &big).unwrap();
    a.profile.import_file(top, &work.join("a.txt"), None).await.unwrap();
    a.profile.import_file(docs, &work.join("big.bin"), None).await.unwrap();
    a.profile.wait_idle(WAIT).await;

    a.profile.set_up_shared_album_storage_for_tests(Some(PW.into()), &home(&sshd)).await.unwrap();
    let id = a.profile.share_drive_folder(top, "Projekt", 200 << 20).await.unwrap();
    assert!(!a.profile.item(top).unwrap().trashed, "the drive folder stays in place");
    assert_eq!(a.profile.drive_folder_space(top).unwrap().as_deref(), Some(id.as_str()));
    assert_eq!(names(&a.profile, &id, None).await, ["Docs", "a.txt"]);
    assert!(a.profile.shared_albums().await.unwrap().is_empty(), "not an album");

    // --- join: pending until the owner allows it ------------------------------------------------
    let b = device(&server.url(), "folder-member", false).await;
    let b_email = email();
    sign_up(&server, &b, &b_email, PW).await;
    let invite =
        a.profile.create_shared_folder_invite(&id, 3, SharedFolderPermission::Edit).await.unwrap();
    assert!(invite.url.contains("/s/"), "{}", invite.url);
    assert!(b.profile.accept_shared_album_invite(&invite.url).await.is_err(), "tPhotos refuses it");
    let joined = b.profile.join_shared_folder(&invite.url).await.unwrap();
    assert_eq!(joined.id, id);
    let pending = b.profile.shared_folders().await.unwrap();
    assert_eq!(pending[0].status, SharedAlbumStatus::Pending);
    assert!(a.profile.shared_album_join_requests().await.unwrap().is_empty(), "not for tPhotos");
    let reqs = a.profile.shared_folder_join_requests().await.unwrap();
    assert_eq!(reqs.len(), 1, "{reqs:?}");
    assert_eq!(reqs[0].album_title, "Projekt");
    let b_account = reqs[0].account.clone();
    a.profile.allow_shared_album_join(&id, &b_account, false).await.unwrap();
    let listed = b.profile.shared_folders().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].status, SharedAlbumStatus::Active);
    assert_eq!(listed[0].my_permission, SharedFolderPermission::Edit);
    assert_eq!(listed[0].file_count, 2);
    assert!(b.profile.shared_albums().await.unwrap().is_empty());
    let members = a.profile.shared_folder_members(&id).await.unwrap();
    assert_eq!(members.len(), 2);

    // --- the member reads ------------------------------------------------------------------------
    let anchor0 = b.profile.shared_folder_changes(&id, 0).await.unwrap();
    assert_eq!(anchor0.updated.len(), 3, "Docs, a.txt, big.bin");
    let a_txt = find(&b.profile, &id, None, "a.txt").await;
    let docs_e = find(&b.profile, &id, None, "Docs").await;
    let big_e = find(&b.profile, &id, Some(&docs_e.id), "big.bin").await;
    let out = work.join("b-a.txt");
    b.profile
        .shared_folder_download(&id, &a_txt.id, None, out.to_str().unwrap(), None)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), small);
    let out = work.join("b-big.bin");
    b.profile
        .shared_folder_download(&id, &big_e.id, None, out.to_str().unwrap(), None)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), big);

    // --- a large upload, interrupted and resumed --------------------------------------------------
    let large: Vec<u8> =
        (0..40u32 << 20).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let src = work.join("large.bin");
    std::fs::write(&src, &large).unwrap();
    let src_s = src.to_str().unwrap();
    let first =
        b.profile.shared_folder_upload_for_tests(&id, None, "large.bin", src_s, Some(2)).await;
    assert!(matches!(first, Err(AppError::Cancelled)), "{first:?}");
    let (w, sent) = b
        .profile
        .shared_folder_upload_for_tests(&id, None, "large.bin", src_s, None)
        .await
        .unwrap();
    assert_eq!(sent, 3, "5 segments of 8 MiB: the two stored ones are not sent again");
    assert!(!w.conflict);
    // The owner downloads it, interrupted after two segments and resumed.
    let dest = work.join("a-large.bin");
    let dest_s = dest.to_str().unwrap();
    let r = a.profile.shared_folder_download_for_tests(&id, &w.item, dest_s, Some(2)).await;
    assert!(matches!(r, Err(AppError::Cancelled)), "{r:?}");
    assert!(!dest.exists(), "no file before it is complete");
    a.profile.shared_folder_download_for_tests(&id, &w.item, dest_s, None).await.unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), large);

    // --- edits by the member, the owner's trash ------------------------------------------------------
    b.profile.shared_folder_rename(&id, &w.item, "renamed.bin").await.unwrap();
    b.profile.shared_folder_move(&id, &w.item, Some(&docs_e.id)).await.unwrap();
    let sub = b.profile.shared_folder_create_dir(&id, Some(&docs_e.id), "Sub").await.unwrap();
    assert_eq!(names(&a.profile, &id, Some(&docs_e.id)).await, ["Sub", "big.bin", "renamed.bin"]);
    assert!(b.profile.shared_folder_move(&id, &docs_e.id, Some(&sub)).await.is_err(), "cycle");
    b.profile.shared_folder_delete(&id, &a_txt.id).await.unwrap();
    assert_eq!(names(&a.profile, &id, None).await, ["Docs"]);
    let trash = a.profile.shared_folder_trash(&id).await.unwrap();
    assert_eq!(trash.len(), 1);
    assert!(b.profile.shared_folder_restore(&id, &a_txt.id).await.is_err(), "owner only");
    a.profile.shared_folder_restore(&id, &a_txt.id).await.unwrap();
    assert_eq!(names(&b.profile, &id, None).await, ["Docs", "a.txt"]);

    // --- concurrent edits from one base: a conflict copy ---------------------------------------------
    let v1 = a_txt.version.clone();
    std::fs::write(work.join("by-a.txt"), b"owner's edit").unwrap();
    std::fs::write(work.join("by-b.txt"), b"member's edit").unwrap();
    let wa = a
        .profile
        .shared_folder_update(
            &id,
            &a_txt.id,
            work.join("by-a.txt").to_str().unwrap(),
            Some(&v1),
            None,
        )
        .await
        .unwrap();
    assert!(!wa.conflict);
    let wb = b
        .profile
        .shared_folder_update(
            &id,
            &a_txt.id,
            work.join("by-b.txt").to_str().unwrap(),
            Some(&v1),
            None,
        )
        .await
        .unwrap();
    assert!(wb.conflict, "the member started from the old version");
    let local = b_email.split('@').next().unwrap();
    let copy = format!("a (conflict – {local}).txt");
    assert_eq!(names(&a.profile, &id, None).await, ["Docs", copy.as_str(), "a.txt"]);
    let versions = b.profile.shared_folder_versions(&id, &a_txt.id).await.unwrap();
    assert_eq!(versions.len(), 2);
    assert!(versions[0].current && versions[1].version == v1);
    // Nothing is lost: the old version comes back as a new version.
    let back = b.profile.shared_folder_restore_version(&id, &a_txt.id, &v1).await.unwrap();
    assert!(!back.conflict);
    let out = work.join("b-restored.txt");
    b.profile
        .shared_folder_download(&id, &a_txt.id, None, out.to_str().unwrap(), None)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), small);

    // --- the change feed --------------------------------------------------------------------------------
    let changes = b.profile.shared_folder_changes(&id, anchor0.anchor).await.unwrap();
    assert!(changes.anchor > anchor0.anchor);
    let updated: Vec<&str> = changes.updated.iter().map(|e| e.name.as_str()).collect();
    for n in ["renamed.bin", "Sub", "a.txt", copy.as_str()] {
        assert!(updated.contains(&n), "{n} in {updated:?}");
    }
    assert_eq!(
        b.profile.shared_folder_changes(&id, changes.anchor).await.unwrap().updated.len(),
        0
    );

    // --- a segment that does not match its signed hash ----------------------------------------------------
    let renamed = find(&b.profile, &id, Some(&docs_e.id), "renamed.bin").await;
    a.profile.corrupt_shared_folder_item_for_tests(&id, &renamed.id).await.unwrap();
    let bad = work.join("bad.bin");
    let r =
        b.profile.shared_folder_download(&id, &renamed.id, None, bad.to_str().unwrap(), None).await;
    assert!(matches!(r, Err(AppError::Integrity(_))), "{r:?}");
    assert!(!bad.exists());

    // --- read-only: refused by the client and by the server ---------------------------------------------------
    a.profile
        .set_shared_folder_permission(&id, &b_account, SharedFolderPermission::Read)
        .await
        .unwrap();
    let e = b.profile.shared_folder_create_dir(&id, None, "nope").await.unwrap_err();
    assert!(is_read_only(&e), "{e:?}");
    let e = b
        .profile
        .shared_folder_upload(&id, None, "x.txt", work.join("by-b.txt").to_str().unwrap(), None)
        .await
        .unwrap_err();
    assert!(is_read_only(&e), "{e:?}");
    let e = b.profile.shared_folder_forced_trash_for_tests(&id, &a_txt.id).await.unwrap_err();
    assert!(is_read_only(&e), "the server refuses it too: {e:?}");
    let listed = b.profile.shared_folders().await.unwrap();
    assert_eq!(listed[0].my_permission, SharedFolderPermission::Read);
    // Reading still works.
    let out = work.join("b-ro.txt");
    b.profile
        .shared_folder_download(&id, &a_txt.id, None, out.to_str().unwrap(), None)
        .await
        .unwrap();

    // --- removal: access ends at once ---------------------------------------------------------------------------
    a.profile.remove_shared_album_member(&id, &b_account).await.unwrap();
    assert!(b.profile.shared_folder_list(&id, None).await.is_err());
    let out = work.join("b-after.txt");
    assert!(
        b.profile
            .shared_folder_download(&id, &a_txt.id, None, out.to_str().unwrap(), None)
            .await
            .is_err()
    );
    let listed = b.profile.shared_folders().await.unwrap();
    assert!(matches!(listed[0].status, SharedAlbumStatus::Removed), "{:?}", listed[0].status);

    // No plaintext anywhere on the box: the drive and the shared folder (`<root>/drive/spaces`;
    // this looked below `<root>/spaces`, which does not exist).
    let all = files_below(sshd.root());
    assert!(all.iter().any(|p| p.to_string_lossy().contains("/spaces/")), "nothing was checked");
    assert!(contains(&all, MARKER).is_none(), "plaintext on the box");
}

/// A shared drive folder stays in place (same path, same name),
/// linked to the shared folder; the content is the shared folder's tree (all versions carried
/// over), nothing goes to the drive trash; the owner edits through the linked folder and the
/// member sees it; stopping the share turns it back into a normal folder with the current
/// content, again without the trash.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    reason = "one linear end-to-end scenario"
)]
async fn shared_folder_stays_in_place_and_unshares() {
    use tcore_app::tree::ListOptions;
    let Some(sshd) = sshd_in_root() else { return };
    let server = TestServer::start().await;
    let a = device(&server.url(), "inplace-owner", false).await;
    sign_up(&server, &a, &email(), PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;
    let work = scratch("inplace-work");
    let drive_names = |p: &Profile, n| -> Vec<String> {
        let mut v: Vec<String> = p
            .list(n, ListOptions::default())
            .unwrap()
            .entries
            .into_iter()
            .map(|e| e.name)
            .collect();
        v.sort();
        v
    };

    // A folder with a file in two versions, a subfolder with a segmented file.
    let parent = a.profile.create_folder(Profile::root_id(), "Work").await.unwrap();
    let top = a.profile.create_folder(parent, "Projekt").await.unwrap();
    let docs = a.profile.create_folder(top, "Docs").await.unwrap();
    let v1 = content(1_200, 7, MARKER);
    let v2 = content(1_300, 8, MARKER);
    let big = content(300_000, 9, MARKER);
    std::fs::write(work.join("notes.txt"), &v1).unwrap();
    std::fs::write(work.join("big.bin"), &big).unwrap();
    let notes = a.profile.import_file(top, &work.join("notes.txt"), None).await.unwrap();
    a.profile.import_file(docs, &work.join("big.bin"), None).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    std::fs::write(work.join("notes.txt"), &v2).unwrap();
    a.profile.update_file(notes, &work.join("notes.txt")).await.unwrap();
    a.profile.wait_idle(WAIT).await;

    a.profile.set_up_shared_album_storage_for_tests(Some(PW.into()), &home(&sshd)).await.unwrap();
    let id = a.profile.share_drive_folder(top, "Projekt", 200 << 20).await.unwrap();
    // In place: same parent, same name, not trashed, linked; nothing in the trash.
    let it = a.profile.item(top).unwrap();
    assert!(!it.trashed);
    assert_eq!((it.parent, it.name.as_str()), (parent, "Projekt"));
    assert_eq!(drive_names(&a.profile, parent), ["Projekt"]);
    assert_eq!(a.profile.drive_folder_space(top).unwrap().as_deref(), Some(id.as_str()));
    assert_eq!(a.profile.drive_space_links().unwrap(), vec![(top, id.clone())]);
    assert!(a.profile.list_trash(ListOptions::default()).unwrap().entries.is_empty(), "no trash");
    assert!(a.profile.list(top, ListOptions::default()).unwrap().entries.is_empty());
    let rev = tokio::time::timeout(Duration::from_secs(5), a.profile.shared_folders_changed(0))
        .await
        .expect("the revision moved")
        .unwrap();
    assert!(rev > 0);
    // The original path lists the files (through the link), with their history.
    assert_eq!(names(&a.profile, &id, None).await, ["Docs", "notes.txt"]);
    let n = find(&a.profile, &id, None, "notes.txt").await;
    let versions = a.profile.shared_folder_versions(&id, &n.id).await.unwrap();
    assert_eq!(versions.len(), 2, "both drive versions carried over");
    let out = work.join("a-notes.txt");
    a.profile.shared_folder_download(&id, &n.id, None, out.to_str().unwrap(), None).await.unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), v2);
    let docs_e = find(&a.profile, &id, None, "Docs").await;
    assert_eq!(names(&a.profile, &id, Some(&docs_e.id)).await, ["big.bin"]);
    // A drive write into the linked folder is refused (it goes through the shared folder).
    let e = a.profile.create_folder(top, "x").await.unwrap_err();
    assert!(matches!(&e, AppError::Rejected(m) if m.starts_with("shared folder")), "{e:?}");
    // Sharing again returns the same shared folder.
    assert_eq!(a.profile.share_drive_folder(top, "Projekt", 0).await.unwrap(), id);

    // A member joins and sees the owner's edit made through the linked folder.
    let b = device(&server.url(), "inplace-member", false).await;
    sign_up(&server, &b, &email(), PW).await;
    // The member runs with its own box, as an app does (its WebSocket carries the pushes).
    let Some(sshd_b) = sshd_in_root() else { return };
    connect(&b, &sshd_b, None).await;
    b.profile.wait_idle(WAIT).await;
    let invite =
        a.profile.create_shared_folder_invite(&id, 3, SharedFolderPermission::Edit).await.unwrap();
    b.profile.join_shared_folder(&invite.url).await.unwrap();
    let reqs = a.profile.shared_folder_join_requests().await.unwrap();
    a.profile.allow_shared_album_join(&id, &reqs[0].account, false).await.unwrap();
    let listed = b.profile.shared_folders().await.unwrap();
    assert_eq!(listed[0].status, SharedAlbumStatus::Active);
    let space = a.profile.drive_folder_space(top).unwrap().unwrap();
    // The member's revision wakes when the owner writes (pushed over the WebSocket): that is
    // what makes the apps signal Finder/Files and the DocumentsProvider.
    let cur = tokio::time::timeout(Duration::from_secs(1), b.profile.shared_folders_changed(0))
        .await
        .map_or(0, Result::unwrap);
    let waiter = {
        let p = b.profile.clone();
        tokio::spawn(async move { p.shared_folders_changed(cur).await })
    };
    std::fs::write(work.join("new.txt"), b"written by the owner through the folder").unwrap();
    a.profile
        .shared_folder_upload(&space, None, "new.txt", work.join("new.txt").to_str().unwrap(), None)
        .await
        .unwrap();
    let woke = tokio::time::timeout(WAIT, waiter).await.expect("member's revision moved");
    assert!(woke.unwrap().unwrap() > cur);
    assert_eq!(names(&b.profile, &id, None).await, ["Docs", "new.txt", "notes.txt"]);
    // And the owner sees the member's.
    std::fs::write(work.join("m.txt"), b"member").unwrap();
    b.profile
        .shared_folder_upload(
            &id,
            Some(&docs_e.id),
            "m.txt",
            work.join("m.txt").to_str().unwrap(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(names(&a.profile, &id, Some(&docs_e.id)).await, ["big.bin", "m.txt"]);

    // Unshare: a normal folder again with the current content; nothing in the trash.
    let back = a.profile.unshare_shared_folder(&id, None).await.unwrap();
    assert_eq!(back, top);
    assert_eq!(a.profile.drive_folder_space(top).unwrap(), None);
    assert!(a.profile.drive_space_links().unwrap().is_empty());
    assert_eq!(drive_names(&a.profile, parent), ["Projekt"]);
    assert_eq!(drive_names(&a.profile, top), ["Docs", "new.txt", "notes.txt"]);
    let docs2 = a
        .profile
        .list(top, ListOptions::default())
        .unwrap()
        .entries
        .into_iter()
        .find(|e| e.name == "Docs")
        .unwrap();
    assert_eq!(drive_names(&a.profile, docs2.id), ["big.bin", "m.txt"]);
    assert!(a.profile.list_trash(ListOptions::default()).unwrap().entries.is_empty(), "no trash");
    a.profile.wait_idle(WAIT).await;
    let notes2 = a
        .profile
        .list(top, ListOptions::default())
        .unwrap()
        .entries
        .into_iter()
        .find(|e| e.name == "notes.txt")
        .unwrap();
    let r = a.profile.open_file(notes2.id).unwrap();
    assert_eq!(r.read(0, r.size()).await.unwrap(), v2);
    // Drive writes into the folder work again; the member's access ended.
    a.profile.create_folder(top, "x").await.unwrap();
    let listed = b.profile.shared_folders().await.unwrap();
    assert!(
        matches!(listed[0].status, SharedAlbumStatus::Closed | SharedAlbumStatus::Removed),
        "{:?}",
        listed[0].status
    );
    let all = files_below(sshd.root());
    assert!(all.len() > 3, "nothing was checked");
    assert!(contains(&all, MARKER).is_none(), "plaintext on the box");
}
