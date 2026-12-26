// SPDX-License-Identifier: Apache-2.0
//! Name conflicts on upload, core side: `Profile::match_names` (what holds each name,
//! by the core's own rule), `Entry::uploading`, the typed `NameTaken` / `Changed` errors, and
//! `Profile::replace_file` (old file to the trash + new file, all or nothing, guarded by the
//! head version the decision was made on). Also pins how concurrent changes on two devices end.
//!
//! The real server binary and a local `sshd`; skipped (passing) when the `sshd` cannot start.

#![allow(
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    reason = "tests"
)]

mod common;

use std::path::PathBuf;
use std::time::Duration;

use common::{Device, TestServer, connect, content, device, email, sign_up, sshd};
use tcore_app::{AppError, Entry, EntryKind, ListOptions, NodeId, SyncState};

const PW: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(90);

/// A signed-up device with storage connected, idle.
async fn ready(
    server: &TestServer,
    sshd: &tcore_store::testing::LocalSshd,
    tag: &str,
) -> (Device, String) {
    let a = device(&server.url(), tag, false).await;
    let mail = email();
    sign_up(server, &a, &mail, PW).await;
    connect(&a, sshd, None).await;
    idle(&a).await;
    (a, mail)
}

/// A second device of the same account, idle.
async fn second(server: &TestServer, mail: &str, tag: &str) -> Device {
    let b = device(&server.url(), tag, false).await;
    b.profile.sign_in(mail, PW.into(), "Mac B").await.unwrap();
    idle(&b).await;
    b
}

async fn idle(d: &Device) {
    let s = d.profile.wait_idle(WAIT).await;
    assert_eq!(s.sync, SyncState::Idle, "not idle: {s:?}");
    assert_eq!(s.pending_changes, 0, "{s:?}");
}

/// Fetches what `other` has already synchronised. A device that was idle still counts as idle
/// until it hears of the new changes, so [`idle`] alone could return before they arrive.
async fn catch_up(d: &Device, other: &Device) {
    let target = other.profile.status().applied_seq;
    let deadline = tokio::time::Instant::now() + WAIT;
    d.profile.sync_now();
    while d.profile.status().applied_seq < target {
        assert!(tokio::time::Instant::now() < deadline, "behind: {:?}", d.profile.status());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    idle(d).await;
}

fn source(d: &Device, name: &str, data: &[u8]) -> PathBuf {
    let dir = d.dir.join("sources");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, data).unwrap();
    p
}

fn names(d: &Device, folder: NodeId) -> Vec<String> {
    let mut v: Vec<String> = d
        .profile
        .list(folder, ListOptions::default())
        .unwrap()
        .entries
        .into_iter()
        .map(|e| e.name)
        .collect();
    v.sort();
    v
}

fn trash(d: &Device) -> Vec<Entry> {
    d.profile.list_trash(ListOptions::default()).unwrap().entries
}

fn matched(d: &Device, folder: NodeId, wanted: &[&str]) -> Vec<(usize, String)> {
    let names: Vec<String> = wanted.iter().map(|s| (*s).to_owned()).collect();
    d.profile
        .match_names(folder, &names)
        .unwrap()
        .into_iter()
        .map(|m| (m.index, m.entry.name))
        .collect()
}

fn sha(b: &[u8]) -> [u8; 32] {
    tcore_crypto::hash::sha256(&[b])
}

// ---------------------------------------------------------------------------------------------
// match_names, uploading, NameTaken

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn match_is_case_insensitive_and_nfc() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, _) = ready(&server, &sshd, "m-case").await;
    a.profile.import_bytes(NodeId::ROOT, "Report.pdf", b"r".to_vec(), 1).await.unwrap();
    a.profile.import_bytes(NodeId::ROOT, "Caf\u{e9}.txt", b"c".to_vec(), 1).await.unwrap();
    assert_eq!(
        matched(&a, NodeId::ROOT, &["nothing", "report.PDF", "Cafe\u{301}.txt", "REPORT.pdf"]),
        [(1, "Report.pdf".into()), (2, "Caf\u{e9}.txt".into()), (3, "Report.pdf".into())]
    );
    // The digest and the version come with the match.
    let m = a.profile.match_names(NodeId::ROOT, &["report.pdf".into()]).unwrap();
    assert_eq!(m[0].entry.content_sha256, Some(sha(b"r")));
    assert!(m[0].entry.version.is_some());
    a.profile.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn match_ignores_own_trashed_items() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, _) = ready(&server, &sshd, "m-trash").await;
    let f = a.profile.create_folder(NodeId::ROOT, "F").await.unwrap();
    let x = a.profile.import_bytes(f, "x.txt", b"x".to_vec(), 1).await.unwrap();
    a.profile.trash(x).await.unwrap();
    assert!(matched(&a, f, &["x.txt"]).is_empty(), "a trashed item holds no name");
    // An item inside a trashed folder: the folder itself is not a valid target.
    a.profile.trash(f).await.unwrap();
    assert_eq!(a.profile.match_names(f, &["x.txt".into()]).unwrap_err(), AppError::NotFound);
    a.profile.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn match_sees_pending_create_from_this_device() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, _) = ready(&server, &sshd, "m-pending").await;
    // Offline: the creation is only in the outbox.
    a.profile.set_online(false).await;
    a.profile.import_bytes(NodeId::ROOT, "pending.txt", b"p".to_vec(), 1).await.unwrap();
    assert!(a.profile.status().pending_changes > 0);
    assert_eq!(matched(&a, NodeId::ROOT, &["PENDING.txt"]), [(0, "pending.txt".into())]);
    a.profile.set_online(true).await;
    idle(&a).await;
    assert_eq!(matched(&a, NodeId::ROOT, &["pending.txt"]), [(0, "pending.txt".into())]);
    a.profile.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn match_uses_sanitized_name() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, _) = ready(&server, &sshd, "m-sanitize").await;
    let id = a.profile.import_bytes(NodeId::ROOT, "a\u{1}b/c.txt", b"s".to_vec(), 1).await.unwrap();
    let stored = a.profile.item(id).unwrap().name;
    assert_eq!(stored, "a_b_c.txt");
    assert_eq!(
        matched(&a, NodeId::ROOT, &["a\u{1}b/c.txt", "A_B_C.TXT"]),
        [(0, stored.clone()), (1, stored)]
    );
    a.profile.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn match_reports_uploading_until_blobs_confirmed() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, _) = ready(&server, &sshd, "m-uploading").await;
    a.profile.set_uploads_paused(None, true).await.unwrap();
    let big = content(20_000, 3, b"UPLOADING");
    let id = a.profile.import_file(NodeId::ROOT, &source(&a, "big.bin", &big), None).await.unwrap();
    let small = a.profile.import_bytes(NodeId::ROOT, "small.txt", b"s".to_vec(), 1).await.unwrap();
    let m = a.profile.match_names(NodeId::ROOT, &["big.bin".into(), "small.txt".into()]).unwrap();
    assert!(m.iter().all(|m| m.entry.uploading), "{m:?}");
    assert_eq!(m[0].entry.content_sha256, Some(sha(&big)), "digest known while pending");
    assert!(a.profile.item(id).unwrap().uploading);
    // A rename of the pending file does not end "uploading"; a folder never is.
    a.profile.rename(small, "small2.txt").await.unwrap();
    assert!(a.profile.item(small).unwrap().uploading);
    let f = a.profile.create_folder(NodeId::ROOT, "F").await.unwrap();
    assert!(!a.profile.item(f).unwrap().uploading);
    a.profile.set_uploads_paused(None, false).await.unwrap();
    idle(&a).await;
    let m = a.profile.match_names(NodeId::ROOT, &["big.bin".into(), "small2.txt".into()]).unwrap();
    assert_eq!(m.len(), 2);
    assert!(m.iter().all(|m| !m.entry.uploading), "{m:?}");
    let listed = a.profile.list(NodeId::ROOT, ListOptions::default()).unwrap();
    assert!(listed.entries.iter().all(|e| !e.uploading));
    a.profile.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn match_returns_folder_for_file_name() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, _) = ready(&server, &sshd, "m-kind").await;
    a.profile.create_folder(NodeId::ROOT, "Photos").await.unwrap();
    let m = a.profile.match_names(NodeId::ROOT, &["photos".into()]).unwrap();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].entry.kind, EntryKind::Folder);
    assert_eq!(m[0].entry.content_sha256, None);
    assert!(m[0].entry.version.is_none());
    a.profile.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn import_into_taken_name_is_typed_name_taken() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, _) = ready(&server, &sshd, "m-taken").await;
    a.profile.import_bytes(NodeId::ROOT, "Report.pdf", b"1".to_vec(), 1).await.unwrap();
    let big = content(20_000, 4, b"TAKEN");
    let p = source(&a, "report.PDF", &big);
    let err = a.profile.import_file(NodeId::ROOT, &p, None).await.unwrap_err();
    assert_eq!(err, AppError::NameTaken { name: "report.PDF".into() });
    let err = a.profile.import_bytes(NodeId::ROOT, "REPORT.pdf", b"2".to_vec(), 1).await;
    assert_eq!(err.unwrap_err(), AppError::NameTaken { name: "REPORT.pdf".into() });
    // Folders and renames say the same.
    let err = a.profile.create_folder(NodeId::ROOT, "report.pdf").await.unwrap_err();
    assert!(matches!(err, AppError::NameTaken { .. }), "{err:?}");
    let other = a.profile.import_bytes(NodeId::ROOT, "other.txt", b"o".to_vec(), 1).await.unwrap();
    let err = a.profile.rename(other, "Report.PDF").await.unwrap_err();
    assert!(matches!(err, AppError::NameTaken { .. }), "{err:?}");
    // Other refusals stay untyped.
    let err = a.profile.import_bytes(other, "x", b"x".to_vec(), 1).await.unwrap_err();
    assert!(matches!(err, AppError::Rejected(_)), "{err:?}");
    assert_eq!(names(&a, NodeId::ROOT), ["Report.pdf", "other.txt"]);
    // The staged copy of the refused large import was removed.
    idle(&a).await;
    let staged = std::fs::read_dir(a.dir.join("uploads")).map_or(0, Iterator::count);
    assert_eq!(staged, 0, "no staged copy left behind");
    a.profile.shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// replace_file

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replace_moves_old_to_trash_and_creates_new_with_same_name() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, mail) = ready(&server, &sshd, "r-basic").await;
    let docs = a.profile.create_folder(NodeId::ROOT, "Docs").await.unwrap();
    let old_data = content(20_000, 5, b"OLD");
    let old =
        a.profile.import_file(docs, &source(&a, "Report.pdf", &old_data), None).await.unwrap();
    idle(&a).await;
    let head = a.profile.item(old).unwrap().version;
    let new_data = content(25_000, 6, b"NEW");
    let new = a
        .profile
        .replace_file(old, &source(&a, "incoming.pdf", &new_data), head, Some("Report.pdf"))
        .await
        .unwrap();
    assert_ne!(new, old, "a new node");
    let e = a.profile.item(new).unwrap();
    assert_eq!((e.name.as_str(), e.parent), ("Report.pdf", docs));
    assert_eq!(e.content_sha256, Some(sha(&new_data)));
    assert_eq!(names(&a, docs), ["Report.pdf"]);
    let t = trash(&a);
    assert_eq!(t.len(), 1);
    assert_eq!((t[0].id, t[0].name.as_str()), (old, "Report.pdf"));
    idle(&a).await;
    // Another device sees the same: the new file listed, the old one in the trash.
    let b = second(&server, &mail, "r-basic-b").await;
    assert_eq!(names(&b, docs), ["Report.pdf"]);
    assert_eq!(b.profile.item(new).unwrap().content_sha256, Some(sha(&new_data)));
    assert_eq!(trash(&b).iter().map(|e| e.id).collect::<Vec<_>>(), [old]);
    let r = b.profile.open_file(new).unwrap();
    assert_eq!(r.read(0, r.size()).await.unwrap(), new_data);
    // Without a name: the existing name.
    let again = a
        .profile
        .replace_file(new, &source(&a, "whatever.bin", b"tiny"), None, None)
        .await
        .unwrap();
    assert_eq!(a.profile.item(again).unwrap().name, "Report.pdf");
    a.profile.shutdown().await;
    b.profile.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replace_is_atomic_when_create_is_rejected() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, _) = ready(&server, &sshd, "r-atomic").await;
    let old = a.profile.import_bytes(NodeId::ROOT, "a.txt", b"a".to_vec(), 1).await.unwrap();
    a.profile.import_bytes(NodeId::ROOT, "b.txt", b"b".to_vec(), 1).await.unwrap();
    idle(&a).await;
    // The trash would be accepted, the creation not (its name is held by b.txt): nothing.
    let big = content(20_000, 7, b"ATOMIC");
    let err = a
        .profile
        .replace_file(old, &source(&a, "in.bin", &big), None, Some("B.TXT"))
        .await
        .unwrap_err();
    assert_eq!(err, AppError::NameTaken { name: "B.TXT".into() });
    assert!(!a.profile.item(old).unwrap().trashed, "the old file was not trashed");
    assert!(trash(&a).is_empty());
    assert_eq!(names(&a, NodeId::ROOT), ["a.txt", "b.txt"]);
    assert_eq!(a.profile.status().pending_changes, 0, "nothing recorded");
    idle(&a).await;
    let staged = std::fs::read_dir(a.dir.join("uploads")).map_or(0, Iterator::count);
    assert_eq!(staged, 0, "the staged copy was removed");
    a.profile.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replace_refuses_when_head_changed() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, _) = ready(&server, &sshd, "r-head").await;
    let old = a.profile.import_bytes(NodeId::ROOT, "a.txt", b"v1".to_vec(), 1).await.unwrap();
    let scanned = a.profile.item(old).unwrap().version;
    a.profile.update_file(old, &source(&a, "v2", b"v2")).await.unwrap();
    let err =
        a.profile.replace_file(old, &source(&a, "v3", b"v3"), scanned, None).await.unwrap_err();
    assert_eq!(err, AppError::Changed);
    assert!(trash(&a).is_empty());
    assert_eq!(a.profile.item(old).unwrap().content_sha256, Some(sha(b"v2")));
    // The current head is accepted.
    let head = a.profile.item(old).unwrap().version;
    a.profile.replace_file(old, &source(&a, "v3", b"v3"), head, None).await.unwrap();
    // A folder is not a file to replace.
    let f = a.profile.create_folder(NodeId::ROOT, "F").await.unwrap();
    let err = a.profile.replace_file(f, &source(&a, "v4", b"v4"), None, None).await.unwrap_err();
    assert_eq!(err, AppError::Changed);
    a.profile.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replace_refuses_when_existing_was_trashed() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, _) = ready(&server, &sshd, "r-trashed").await;
    let x = a.profile.import_bytes(NodeId::ROOT, "x.txt", b"x".to_vec(), 1).await.unwrap();
    a.profile.trash(x).await.unwrap();
    let err = a.profile.replace_file(x, &source(&a, "n", b"n"), None, None).await.unwrap_err();
    assert_eq!(err, AppError::Changed);
    // Inside a folder that went to the trash: changed too (the folder is gone from view).
    let f = a.profile.create_folder(NodeId::ROOT, "F").await.unwrap();
    let y = a.profile.import_bytes(f, "y.txt", b"y".to_vec(), 1).await.unwrap();
    a.profile.trash(f).await.unwrap();
    let err = a.profile.replace_file(y, &source(&a, "n", b"n"), None, None).await.unwrap_err();
    assert_eq!(err, AppError::Changed);
    // Deleted for good: changed.
    a.profile.delete_permanently(x).await.unwrap();
    let err = a.profile.replace_file(x, &source(&a, "n", b"n"), None, None).await.unwrap_err();
    assert_eq!(err, AppError::Changed);
    assert_eq!(trash(&a).len(), 1, "only F");
    a.profile.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replace_of_own_pending_upload_cancels_it() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, _) = ready(&server, &sshd, "r-pending").await;
    a.profile.set_uploads_paused(None, true).await.unwrap();
    let first = content(20_000, 8, b"FIRST");
    let old =
        a.profile.import_file(NodeId::ROOT, &source(&a, "big.bin", &first), None).await.unwrap();
    assert!(a.profile.item(old).unwrap().uploading);
    let second_data = content(22_000, 9, b"SECOND");
    let head = a.profile.item(old).unwrap().version;
    let new = a
        .profile
        .replace_file(old, &source(&a, "big2.bin", &second_data), head, Some("big.bin"))
        .await
        .unwrap();
    // The pending creation is gone without a trace: not listed, not in the trash.
    assert_eq!(a.profile.item(old).unwrap_err(), AppError::NotFound);
    assert!(trash(&a).is_empty());
    assert_eq!(names(&a, NodeId::ROOT), ["big.bin"]);
    assert!(a.profile.item(new).unwrap().uploading);
    a.profile.set_uploads_paused(None, false).await.unwrap();
    idle(&a).await;
    assert!(!a.profile.item(new).unwrap().uploading);
    let r = a.profile.open_file(new).unwrap();
    assert_eq!(r.read(0, r.size()).await.unwrap(), second_data);
    assert!(
        a.profile
            .transfers()
            .unwrap()
            .iter()
            .all(|t| !matches!(t.state, tcore_app::TransferState::Failed { .. })),
        "no failed transfer left behind"
    );

    // A confirmed file with a pending new version from this device: the new version is
    // dropped and the confirmed file goes to the trash.
    a.profile.set_uploads_paused(None, true).await.unwrap();
    a.profile
        .update_file(new, &source(&a, "edit.bin", &content(21_000, 10, b"EDIT")))
        .await
        .unwrap();
    assert!(a.profile.item(new).unwrap().uploading);
    let head = a.profile.item(new).unwrap().version;
    let third =
        a.profile.replace_file(new, &source(&a, "big3.bin", b"third"), head, None).await.unwrap();
    let t = trash(&a);
    assert_eq!(t.iter().map(|e| e.id).collect::<Vec<_>>(), [new]);
    assert_eq!(t[0].content_sha256, Some(sha(&second_data)), "the confirmed version");
    a.profile.set_uploads_paused(None, false).await.unwrap();
    idle(&a).await;
    assert_eq!(names(&a, NodeId::ROOT), ["big.bin"]);
    assert_eq!(a.profile.item(third).unwrap().content_sha256, Some(sha(b"third")));
    a.profile.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replace_keeps_incoming_case() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, _) = ready(&server, &sshd, "r-case").await;
    let old = a.profile.import_bytes(NodeId::ROOT, "Report.pdf", b"1".to_vec(), 1).await.unwrap();
    idle(&a).await;
    let new = a
        .profile
        .replace_file(old, &source(&a, "x", b"2"), None, Some("report.PDF"))
        .await
        .unwrap();
    assert_eq!(a.profile.item(new).unwrap().name, "report.PDF");
    assert_eq!(names(&a, NodeId::ROOT), ["report.PDF"]);
    a.profile.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_after_replace_gets_conflict_suffix() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, _) = ready(&server, &sshd, "r-restore").await;
    let old = a.profile.import_bytes(NodeId::ROOT, "Report.pdf", b"1".to_vec(), 1).await.unwrap();
    idle(&a).await;
    a.profile.replace_file(old, &source(&a, "x", b"2"), None, None).await.unwrap();
    idle(&a).await;
    a.profile.restore(old).await.unwrap();
    idle(&a).await;
    assert_eq!(a.profile.item(old).unwrap().name, "Report (conflict).pdf");
    assert_eq!(names(&a, NodeId::ROOT), ["Report (conflict).pdf", "Report.pdf"]);
    a.profile.shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// Two devices: outcomes pinned

/// B edits the old file after A's Replace is in the log (B was offline and had not seen the
/// trash): the edit wins over the trash it had not seen (`META-MODEL` §4, `NewVersion`), so the old
/// node comes back out of the trash with B's version, named "doc (conflict).txt" because A's new
/// file holds the name. Nothing is lost, no content-conflict copy; A's new file is untouched.
/// Pinned in META-MODEL §3.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_replace_and_edit_converge() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, mail) = ready(&server, &sshd, "c-edit").await;
    let old = a.profile.import_bytes(NodeId::ROOT, "doc.txt", b"v1".to_vec(), 1).await.unwrap();
    idle(&a).await;
    let b = second(&server, &mail, "c-edit-b").await;
    b.profile.set_online(false).await;
    let new = a.profile.replace_file(old, &source(&a, "n", b"new"), None, None).await.unwrap();
    idle(&a).await;
    b.profile.update_file(old, &source(&b, "e", b"edited on B")).await.unwrap();
    b.profile.set_online(true).await;
    idle(&b).await;
    catch_up(&a, &b).await;
    for d in [&a, &b] {
        assert_eq!(names(d, NodeId::ROOT), ["doc (conflict).txt", "doc.txt"]);
        let n = d.profile.item(new).unwrap();
        assert_eq!((n.name.as_str(), n.content_sha256), ("doc.txt", Some(sha(b"new"))));
        let o = d.profile.item(old).unwrap();
        assert_eq!(o.name, "doc (conflict).txt");
        assert!(!o.trashed, "out of the trash");
        assert_eq!(o.content_sha256, Some(sha(b"edited on B")), "B's edit is kept");
        assert_eq!(o.conflict_of, None, "not a content-conflict copy");
        assert!(trash(d).is_empty());
    }
    a.profile.shutdown().await;
    b.profile.shutdown().await;
}

/// A file created in a folder that another device trashed without having seen the file: the
/// trash rescues it to the folder's parent (`META-MODEL` §4, `Trash`), the folder goes to the trash.
/// Locally, a folder in the trash refuses new files (untyped `Rejected`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_into_trashed_parent_outcome() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, mail) = ready(&server, &sshd, "c-parent").await;
    let f = a.profile.create_folder(NodeId::ROOT, "F").await.unwrap();
    idle(&a).await;
    let b = second(&server, &mail, "c-parent-b").await;
    b.profile.set_online(false).await;
    b.profile.trash(f).await.unwrap();
    // Locally on B the folder is in the trash: refused.
    let err = b.profile.import_bytes(f, "late.txt", b"l".to_vec(), 1).await.unwrap_err();
    assert_eq!(err, AppError::Rejected("folder is in the trash".into()));
    // A (who has not seen the trash) creates a file in it; its op comes first in the log.
    let x = a.profile.import_bytes(f, "x.txt", b"x".to_vec(), 1).await.unwrap();
    idle(&a).await;
    b.profile.set_online(true).await;
    idle(&b).await;
    catch_up(&a, &b).await;
    for d in [&a, &b] {
        assert_eq!(names(d, NodeId::ROOT), ["x.txt"], "rescued to the parent");
        assert_eq!(trash(d).iter().map(|e| e.id).collect::<Vec<_>>(), [f]);
        let e = d.profile.item(x).unwrap();
        assert_eq!((e.parent, e.trashed), (NodeId::ROOT, false));
    }
    a.profile.shutdown().await;
    b.profile.shutdown().await;
}

/// Two devices upload the same name at the same time: the later op in the log becomes
/// "x (conflict).pdf" on both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_same_name_upload_two_devices_gets_conflict_copy() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let (a, mail) = ready(&server, &sshd, "c-same").await;
    let b = second(&server, &mail, "c-same-b").await;
    a.profile.set_online(false).await;
    let xa = a.profile.import_bytes(NodeId::ROOT, "x.pdf", b"from A".to_vec(), 1).await.unwrap();
    let xb = b.profile.import_bytes(NodeId::ROOT, "x.pdf", b"from B".to_vec(), 1).await.unwrap();
    idle(&b).await;
    a.profile.set_online(true).await;
    idle(&a).await;
    catch_up(&b, &a).await;
    for d in [&a, &b] {
        assert_eq!(names(d, NodeId::ROOT), ["x (conflict).pdf", "x.pdf"]);
        assert_eq!(d.profile.item(xb).unwrap().name, "x.pdf", "B's op came first");
        assert_eq!(d.profile.item(xa).unwrap().name, "x (conflict).pdf");
    }
    a.profile.shutdown().await;
    b.profile.shutdown().await;
}
