// SPDX-License-Identifier: Apache-2.0
//! Cancelling shared-folder transfers: a cancelled transfer adds nothing, stays
//! resumable, can be forgotten without leaving objects behind, and an upload whose entry was
//! already announced is never added twice nor deleted.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    reason = "linear end-to-end scenarios"
)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::*;
use tcore_app::{
    AppError, CallCancel, FolderProgress, FolderSource, Profile, SharedAlbumStatus,
    SharedFolderPermission, SourceRule,
};
use tcore_store::testing::LocalSshd;

const PW: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(90);
/// What an AI job's upload uses. The rule about symlinks exists on Apple platforms only; the rest of
/// a checked upload is the same everywhere.
const CHECKED: FolderSource = FolderSource {
    rule: if cfg!(target_vendor = "apple") { SourceRule::NoSymlinks } else { SourceRule::Any },
    checked: true,
};
const SEG: u64 = 8 << 20;

/// A journal file kept aside: its path and bytes.
type Kept = Arc<std::sync::Mutex<Option<(PathBuf, Vec<u8>)>>>;

fn bytes(len: usize, seed: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761).wrapping_add(seed) >> 11) as u8)
        .collect()
}

/// Segment objects of a space on the owner's box: the owner's own, or the inbox.
fn objects(sshd: &LocalSshd, id: &str, inbox: bool) -> usize {
    let spaces = std::fs::canonicalize(sshd.root()).unwrap().join("drive").join("spaces");
    let dir = if inbox { spaces.join("inbox").join(id) } else { spaces.join(id) };
    std::fs::read_dir(dir).map_or(0, |rd| {
        rd.flatten().filter(|e| e.file_name().to_string_lossy().starts_with("c-")).count()
    })
}

fn journals(p: &Profile) -> Vec<PathBuf> {
    std::fs::read_dir(p.directory().join("spaces").join("uploads"))
        .map(|rd| rd.flatten().map(|e| e.path()).collect())
        .unwrap_or_default()
}

fn stamp(src: &Path) -> (u64, i64) {
    let m = std::fs::metadata(src).unwrap();
    let ms = m.modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis();
    (m.len(), i64::try_from(ms).unwrap())
}

/// Fires `cancel` once `at` bytes are done.
fn cancel_at(at: u64, cancel: &CallCancel) -> FolderProgress {
    let c = cancel.clone();
    Arc::new(move |done, _| {
        if done >= at {
            c.cancel();
        }
    })
}

async fn names(p: &Profile, id: &str) -> Vec<String> {
    let mut v: Vec<String> =
        p.shared_folder_list(id, None).await.unwrap().into_iter().map(|e| e.name).collect();
    v.sort();
    v
}

/// An owner with a shared folder and a member who may edit.
async fn pair(tag: &str) -> Option<(LocalSshd, TestServer, Device, Device, String, PathBuf)> {
    let sshd = sshd_in_root()?;
    let server = TestServer::start().await;
    let a = device(&server.url(), &format!("{tag}-owner"), false).await;
    sign_up(&server, &a, &email(), PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;
    let top = a.profile.create_folder(Profile::root_id(), "Projekt").await.unwrap();
    a.profile.wait_idle(WAIT).await;
    let home = std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned();
    a.profile.set_up_shared_album_storage_for_tests(Some(PW.into()), &home).await.unwrap();
    let id = a.profile.share_drive_folder(top, "Projekt", 400 << 20).await.unwrap();
    let b = device(&server.url(), &format!("{tag}-member"), false).await;
    sign_up(&server, &b, &email(), PW).await;
    let invite =
        a.profile.create_shared_folder_invite(&id, 1, SharedFolderPermission::Edit).await.unwrap();
    b.profile.join_shared_folder(&invite.url).await.unwrap();
    let r = a.profile.shared_folder_join_requests().await.unwrap().remove(0);
    a.profile.allow_shared_album_join(&id, &r.account, false).await.unwrap();
    let listed = b.profile.shared_folders().await.unwrap();
    assert!(listed.iter().any(|f| f.id == id && f.status == SharedAlbumStatus::Active));
    Some((sshd, server, a, b, id, scratch(&format!("{tag}-work"))))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_upload_adds_nothing_resumes_and_can_be_forgotten() {
    let Some((sshd, _server, a, b, id, work)) = pair("cancel-up").await else { return };
    let data = bytes((3 * SEG + 5) as usize, 1);
    let src = work.join("film.mov");
    std::fs::write(&src, &data).unwrap();
    let src_s = src.to_str().unwrap();

    for (who, inbox) in [(&a, false), (&b, true)] {
        let p = &who.profile;
        // Cancelled before it starts, then in the middle.
        let cancel = CallCancel::new();
        cancel.cancel();
        let r = p
            .shared_folder_upload_cancellable(&id, None, "film.mov", src_s, CHECKED, None, &cancel)
            .await;
        assert!(matches!(r, Err(AppError::Cancelled)), "{r:?}");
        let cancel = CallCancel::new();
        let progress = Some(cancel_at(2 * SEG, &cancel));
        let before = objects(&sshd, &id, inbox);
        let r = p
            .shared_folder_upload_cancellable(
                &id, None, "film.mov", src_s, CHECKED, progress, &cancel,
            )
            .await;
        assert!(matches!(r, Err(AppError::Cancelled)), "{r:?}");
        assert!(names(p, &id).await.is_empty(), "nothing is announced");
        assert_eq!(objects(&sshd, &id, inbox), before + 2);
        assert_eq!(journals(p).len(), 1, "resumable");

        // Resumed: starts after the two stored segments.
        let first = Arc::new(AtomicU64::new(u64::MAX));
        let f = Arc::clone(&first);
        let progress: Option<FolderProgress> = Some(Arc::new(move |d, _| {
            let _ = f.compare_exchange(u64::MAX, d, Ordering::SeqCst, Ordering::SeqCst);
        }));
        let w = p
            .shared_folder_upload_cancellable(
                &id,
                None,
                "film.mov",
                src_s,
                CHECKED,
                progress,
                &CallCancel::new(),
            )
            .await
            .unwrap();
        assert_eq!(first.load(Ordering::SeqCst), 2 * SEG);
        assert_eq!(
            w.sha256,
            Some(tcore_crypto::hash::sha256(&[&data])),
            "also of what was resumed"
        );
        let w = w.write;
        assert_eq!(journals(p).len(), 1, "until the result is stored");
        let (size, ms) = stamp(&src);
        p.shared_folder_finish_upload(&id, src_s, size, ms).unwrap();
        assert!(journals(p).is_empty());
        let out = work.join("out.mov");
        b.profile
            .shared_folder_download(&id, &w.item, None, out.to_str().unwrap(), None)
            .await
            .unwrap();
        assert!(std::fs::read(&out).unwrap().eq(&data), "whole after a cancel and a resume");
        std::fs::remove_file(&out).unwrap();
        p.shared_folder_delete(&id, &w.item).await.unwrap();

        // Cancelled for good: forgotten, also when the source is gone by then.
        let before = objects(&sshd, &id, inbox);
        let cancel = CallCancel::new();
        let progress = Some(cancel_at(SEG, &cancel));
        let other = work.join("other.mov");
        std::fs::write(&other, &data).unwrap();
        let (size, ms) = stamp(&other);
        let other_s = other.to_str().unwrap().to_owned();
        let r = p
            .shared_folder_upload_cancellable(
                &id,
                None,
                "other.mov",
                &other_s,
                CHECKED,
                progress,
                &cancel,
            )
            .await;
        assert!(matches!(r, Err(AppError::Cancelled)), "{r:?}");
        std::fs::remove_file(&other).unwrap();
        assert_eq!(p.shared_folder_discard_upload(&id, &other_s, size, ms).await.unwrap(), None);
        assert!(journals(p).is_empty());
        // The owner's segment is deleted; a member's waits for the owner's clean-up.
        assert_eq!(objects(&sshd, &id, inbox), before + usize::from(inbox));
    }
}

/// The cancel arrives while the entry is being announced, and the app ends before the journal
/// is removed: the file is there once, a second call finds it, forgetting deletes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_announced_upload_is_neither_cancelled_nor_repeated_nor_deleted() {
    let Some((_sshd, _server, a, b, id, work)) = pair("cancel-late").await else { return };
    let data = bytes((SEG + 9) as usize, 2);
    let src = work.join("mix.wav");
    std::fs::write(&src, &data).unwrap();
    let src_s = src.to_str().unwrap();
    let (size, ms) = stamp(&src);

    let plain = FolderSource::default();
    for (who, how) in [(&a, CHECKED), (&b, CHECKED), (&a, plain), (&b, plain)] {
        let p = who.profile.clone();
        let cancel = CallCancel::new();
        let (c, dir) = (cancel.clone(), p.directory().join("spaces").join("uploads"));
        let kept: Kept = Arc::default();
        let k = Arc::clone(&kept);
        let progress: Option<FolderProgress> = Some(Arc::new(move |done, total| {
            if done == total {
                let j = std::fs::read_dir(&dir)
                    .unwrap()
                    .flatten()
                    .map(|e| e.path())
                    .find(|p| p.extension().is_some_and(|x| x == "j"))
                    .unwrap();
                *k.lock().unwrap() = Some((j.clone(), std::fs::read(&j).unwrap()));
                c.cancel();
            }
        }));
        // The last segment's progress also says "all done": only the report after the last
        // check may cancel, so either answer is allowed, but never a half.
        let r = p
            .shared_folder_upload_cancellable(&id, None, "mix.wav", src_s, how, progress, &cancel)
            .await;
        let w = match r {
            Ok(w) => w.write,
            Err(AppError::Cancelled) => {
                assert!(names(&p, &id).await.is_empty());
                let go = CallCancel::new();
                p.shared_folder_upload_cancellable(&id, None, "mix.wav", src_s, how, None, &go)
                    .await
                    .unwrap()
                    .write
            }
            Err(e) => panic!("{e:?}"),
        };
        let (path, journal) = kept.lock().unwrap().take().unwrap();
        // As if the app had ended before removing it.
        std::fs::write(&path, &journal).unwrap();
        let go = CallCancel::new();
        let again = p
            .shared_folder_upload_cancellable(&id, None, "mix.wav", src_s, how, None, &go)
            .await
            .unwrap();
        assert_eq!(again.write, w, "the same item");
        assert_eq!(again.sha256, how.checked.then(|| tcore_crypto::hash::sha256(&[&data])));
        assert_eq!(names(&p, &id).await, ["mix.wav"]);
        assert_eq!(path.exists(), how.checked, "a checked one waits until its result is stored");
        if how.checked {
            let kept = p.shared_folder_discard_upload(&id, src_s, size, ms).await.unwrap();
            assert_eq!(kept.as_deref(), Some(w.item.as_str()), "it was added");
        }
        // Another name is another file.
        let other = p.shared_folder_upload(&id, None, "other.wav", src_s, None).await.unwrap();
        assert!(other.item != w.item && other.version != w.version);
        p.shared_folder_delete(&id, &other.item).await.unwrap();
        let out = work.join("out.wav");
        b.profile
            .shared_folder_download(&id, &w.item, None, out.to_str().unwrap(), None)
            .await
            .unwrap();
        assert!(std::fs::read(&out).unwrap().eq(&data));
        std::fs::remove_file(&out).unwrap();
        // The same for a new version.
        let edited = work.join("edit.wav");
        std::fs::write(&edited, bytes((SEG + 77) as usize, 3)).unwrap();
        let e = edited.to_str().unwrap();
        let up = p
            .shared_folder_update_cancellable(
                &id,
                &w.item,
                e,
                CHECKED,
                Some(&w.version),
                None,
                &CallCancel::new(),
            )
            .await
            .unwrap()
            .write;
        assert!(!up.conflict && up.item == w.item);
        // Results stored: their journals go (the next round looks for its own).
        let (edited_size, edited_ms) = stamp(&edited);
        p.shared_folder_finish_upload(&id, e, edited_size, edited_ms).unwrap();
        p.shared_folder_finish_upload(&id, src_s, size, ms).unwrap();
        assert!(journals(&p).is_empty());
        p.shared_folder_delete(&id, &w.item).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_edited_in_place_is_not_announced() {
    let Some((sshd, _server, a, _b, id, work)) = pair("cancel-edit").await else { return };
    let src = work.join("cut.mov");
    std::fs::write(&src, bytes((2 * SEG) as usize, 4)).unwrap();
    let s = src.clone();
    // The same size, other bytes, while it is uploaded.
    let progress: Option<FolderProgress> = Some(Arc::new(move |done, _| {
        if done == SEG {
            std::thread::sleep(Duration::from_millis(20));
            std::fs::write(&s, bytes((2 * SEG) as usize, 5)).unwrap();
        }
    }));
    let r =
        a.profile.shared_folder_upload(&id, None, "cut.mov", src.to_str().unwrap(), progress).await;
    assert!(matches!(r, Err(AppError::LocalFile(_))), "{r:?}");
    assert!(names(&a.profile, &id).await.is_empty());
    assert_eq!(objects(&sshd, &id, false), 0, "nothing is left on the box");
    assert!(journals(&a.profile).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_download_leaves_no_file_and_resumes() {
    let Some((_sshd, _server, a, b, id, work)) = pair("cancel-down").await else { return };
    let data = bytes((3 * SEG + 5) as usize, 6);
    let src = work.join("take.wav");
    std::fs::write(&src, &data).unwrap();
    let w = a
        .profile
        .shared_folder_upload(&id, None, "take.wav", src.to_str().unwrap(), None)
        .await
        .unwrap();
    for who in [&a, &b] {
        let dest = work.join("dest.wav");
        let dest_s = dest.to_str().unwrap();
        let cancel = CallCancel::new();
        let progress = Some(cancel_at(2 * SEG, &cancel));
        let r = who
            .profile
            .shared_folder_download_cancellable(&id, &w.item, None, dest_s, progress, &cancel)
            .await;
        assert!(matches!(r, Err(AppError::Cancelled)), "{r:?}");
        assert!(!dest.exists());
        assert!(PathBuf::from(format!("{dest_s}.part")).exists(), "resumable");
        let n = who
            .profile
            .shared_folder_download_cancellable(
                &id,
                &w.item,
                None,
                dest_s,
                None,
                &CallCancel::new(),
            )
            .await
            .unwrap();
        assert_eq!(n, data.len() as u64);
        assert!(std::fs::read(&dest).unwrap().eq(&data));
        std::fs::remove_file(&dest).unwrap();
    }
}

/// A directory of the path becomes a symlink after the app checked it: nothing outside is read.
#[cfg(target_vendor = "apple")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_behind_a_swapped_symlink_is_refused() {
    let Some((_sshd, _server, a, _b, id, work)) = pair("cancel-swap").await else { return };
    let p = &a.profile;
    let work = std::fs::canonicalize(work).unwrap();
    for size in [900, 300_000] {
        let _ = std::fs::remove_file(work.join("allowed"));
        let _ = std::fs::remove_dir_all(work.join("allowed"));
        std::fs::create_dir_all(work.join("allowed")).unwrap();
        std::fs::create_dir_all(work.join("secret")).unwrap();
        std::fs::write(work.join("allowed/a.bin"), bytes(size, 8)).unwrap();
        std::fs::write(work.join("secret/a.bin"), bytes(size, 9)).unwrap();
        let src = work.join("allowed/a.bin");
        let rule = SourceRule::NoSymlinks;
        let name = format!("ok-{size}");
        let node = p.import_file_with(Profile::root_id(), &src, Some(&name), rule).await.unwrap();
        let digest = p.item(node).unwrap().content_sha256.unwrap();
        assert_eq!(digest, tcore_crypto::hash::sha256(&[&bytes(size, 8)]));
        p.wait_idle(WAIT).await;

        std::fs::rename(work.join("allowed"), work.join(format!("moved-{size}"))).unwrap();
        std::os::unix::fs::symlink(work.join("secret"), work.join("allowed")).unwrap();
        let r = p.import_file_with(Profile::root_id(), &src, Some("leak"), rule).await;
        assert!(matches!(r, Err(AppError::LocalFile(_))), "{r:?}");
        let r = p.replace_file_with(node, &src, None, None, rule).await;
        assert!(matches!(r, Err(AppError::LocalFile(_))), "{r:?}");
        assert_eq!(p.item(node).unwrap().content_sha256, Some(digest));
        let r = p
            .shared_folder_upload_cancellable(
                &id,
                None,
                "leak",
                src.to_str().unwrap(),
                CHECKED,
                None,
                &CallCancel::new(),
            )
            .await;
        assert!(matches!(r, Err(AppError::LocalFile(_))), "{r:?}");
        assert!(names(p, &id).await.is_empty());
        // A path the person chose works as before.
        p.import_file(Profile::root_id(), &src, Some(&format!("chosen-{size}"))).await.unwrap();
    }
}

/// An edit that keeps the size and the time between a cancel and the resume.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checked_resume_never_mixes_two_contents() {
    let Some((sshd, _server, a, _b, id, work)) = pair("cancel-mix").await else { return };
    let p = &a.profile;
    let src = std::fs::canonicalize(&work).unwrap().join("cut.mov");
    let src_s = src.to_str().unwrap();
    std::fs::write(&src, bytes((2 * SEG + 1) as usize, 10)).unwrap();
    let time = std::fs::metadata(&src).unwrap().modified().unwrap();
    let cancel = CallCancel::new();
    let progress = Some(cancel_at(SEG, &cancel));
    let r = p
        .shared_folder_upload_cancellable(&id, None, "cut.mov", src_s, CHECKED, progress, &cancel)
        .await;
    assert!(matches!(r, Err(AppError::Cancelled)), "{r:?}");
    let new = bytes((2 * SEG + 1) as usize, 11);
    std::fs::write(&src, &new).unwrap();
    std::fs::File::options().write(true).open(&src).unwrap().set_modified(time).unwrap();
    let w = p
        .shared_folder_upload_cancellable(
            &id,
            None,
            "cut.mov",
            src_s,
            CHECKED,
            None,
            &CallCancel::new(),
        )
        .await
        .unwrap();
    assert_eq!(w.sha256, Some(tcore_crypto::hash::sha256(&[&new])));
    let out = work.join("out.mov");
    p.shared_folder_download(&id, &w.write.item, None, out.to_str().unwrap(), None).await.unwrap();
    assert!(std::fs::read(&out).unwrap().eq(&new));
    assert_eq!(objects(&sshd, &id, false), 3, "the first attempt's part is gone");
}

/// An AI app sends the file the person's own upload stopped at: what that upload stored stays.
#[cfg(target_vendor = "apple")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checked_upload_leaves_the_persons_interrupted_one_alone() {
    let Some((sshd, _server, a, b, id, work)) = pair("cancel-both").await else { return };
    let src = std::fs::canonicalize(&work).unwrap().join("both.mov");
    std::fs::write(&src, bytes((2 * SEG + 1) as usize, 13)).unwrap();
    let src_s = src.to_str().unwrap();
    let (size, ms) = stamp(&src);
    for (who, inbox) in [(&a, false), (&b, true)] {
        let p = &who.profile;
        let before = objects(&sshd, &id, inbox);
        let r = p.shared_folder_upload_for_tests(&id, None, "person.mov", src_s, Some(2)).await;
        assert!(matches!(r, Err(AppError::Cancelled)), "{r:?}");
        let cancel = CallCancel::new();
        let progress = Some(cancel_at(SEG, &cancel));
        let r = p
            .shared_folder_upload_cancellable(
                &id, None, "ai.mov", src_s, CHECKED, progress, &cancel,
            )
            .await;
        assert!(matches!(r, Err(AppError::Cancelled)), "{r:?}");
        assert_eq!(p.shared_folder_discard_upload(&id, src_s, size, ms).await.unwrap(), None);
        assert_eq!(objects(&sshd, &id, inbox), before + 2 + usize::from(inbox));
        let (w, sent) =
            p.shared_folder_upload_for_tests(&id, None, "person.mov", src_s, None).await.unwrap();
        assert_eq!(sent, 1, "the person's upload goes on where it stopped");
        p.shared_folder_delete(&id, &w.item).await.unwrap();
    }
}

/// Two calls for one file: the second announces it, then the file changes and the first gives
/// up. What the first call cleans away is by then the content of a listed file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn giving_up_never_deletes_an_announced_files_content() {
    let Some((_sshd, _server, a, _b, id, work)) = pair("cancel-two").await else { return };
    let p = a.profile.clone();
    let data = bytes((2 * SEG) as usize, 12);
    let src = work.join("two.mov");
    std::fs::write(&src, &data).unwrap();
    let item: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
    let (p2, id2, s2, i2) = (p.clone(), id.clone(), src.clone(), Arc::clone(&item));
    let handle = tokio::runtime::Handle::current();
    let progress: Option<FolderProgress> = Some(Arc::new(move |done, total| {
        if done == total && i2.lock().unwrap().is_none() {
            let w = tokio::task::block_in_place(|| {
                handle.block_on(p2.shared_folder_upload(
                    &id2,
                    None,
                    "two.mov",
                    s2.to_str().unwrap(),
                    None,
                ))
            });
            *i2.lock().unwrap() = Some(w.unwrap().item);
            std::fs::write(&s2, b"changed").unwrap();
        }
    }));
    let r = p.shared_folder_upload(&id, None, "two.mov", src.to_str().unwrap(), progress).await;
    assert!(matches!(r, Err(AppError::LocalFile(_))), "{r:?}");
    let item = item.lock().unwrap().clone().unwrap();
    let out = work.join("out.mov");
    p.shared_folder_download(&id, &item, None, out.to_str().unwrap(), None).await.unwrap();
    assert!(std::fs::read(&out).unwrap().eq(&data));
}

/// Apps wait for shared-folder changes in a loop. A wait left behind must not keep a closed
/// profile (and its lock) alive: it could not be opened again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wait_for_changes_ends_when_the_profile_is_shut_down() {
    let server = TestServer::start().await;
    let a = device(&server.url(), "cancel-wait", false).await;
    let p = a.profile.clone();
    let wait = tokio::spawn(async move { p.shared_folders_changed(1_000).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!wait.is_finished());
    a.profile.shutdown().await;
    let r = tokio::time::timeout(Duration::from_secs(5), wait).await.unwrap().unwrap();
    assert!(matches!(r, Err(AppError::Cancelled)), "{r:?}");
    let r = a.profile.shared_folders_changed(0).await;
    assert!(matches!(r, Err(AppError::Cancelled)), "{r:?}");
}

/// The per-item signal behind "safely stored": pending from the import until the server has the
/// change, whatever else still uploads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_items_pending_changes_end_when_the_server_has_them() {
    let Some((_sshd, _server, a, _b, _id, work)) = pair("cancel-pending").await else { return };
    let p = &a.profile;
    let src = work.join("one.bin");
    std::fs::write(&src, bytes(300_000, 7)).unwrap();
    p.set_online(false).await;
    let one = p.import_file(Profile::root_id(), &src, None).await.unwrap();
    assert!(p.has_pending_changes(one).unwrap());
    p.set_online(true).await;
    p.wait_idle(WAIT).await;
    assert!(!p.has_pending_changes(one).unwrap());
    p.set_online(false).await;
    let two = p.import_file(Profile::root_id(), &src, Some("two.bin")).await.unwrap();
    assert!(p.has_pending_changes(two).unwrap());
    assert!(!p.has_pending_changes(one).unwrap(), "another item's upload does not count");
}
