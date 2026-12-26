// SPDX-License-Identifier: Apache-2.0
//! News for notifications: what other people added or changed in shared folders, each
//! exactly once, by the member who did it, on every device.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    reason = "linear end-to-end scenarios"
)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use common::*;
use tcore_app::{Profile, SharedFolderNewsList, SharedFolderPermission, SharedFolderPosition};

const PW: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(90);

type Known = BTreeMap<String, SharedFolderPosition>;

fn at(position: u64) -> SharedFolderPosition {
    SharedFolderPosition { position, told: vec![] }
}

/// Asks and moves the positions as the app does.
async fn news(p: &Profile, known: &mut Known) -> SharedFolderNewsList {
    let list = p.shared_folder_news(known, 50).await.unwrap();
    for f in &list.folders {
        known.insert(f.id.clone(), at(f.anchor));
    }
    for id in &list.gone {
        known.remove(id);
    }
    list
}

/// `(name, new, author's e-mail)` of the only folder with news.
fn told(list: &SharedFolderNewsList) -> Vec<(String, bool, String)> {
    assert!(!list.incomplete);
    list.folders
        .iter()
        .flat_map(|f| {
            assert_eq!(f.total, f.items.len() as u64);
            assert!(!f.first || f.items.is_empty());
            f.items.iter().map(|i| (i.name.clone(), i.is_new, i.author_email.clone()))
        })
        .collect()
}

fn write(work: &Path, name: &str, text: &str) -> String {
    let p = work.join(name);
    std::fs::write(&p, text).unwrap();
    p.to_string_lossy().into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn news_are_other_peoples_content_once_and_by_its_author() {
    let Some(sshd) = sshd_in_root() else { return };
    let server = TestServer::start().await;
    let work = scratch("news-work");
    let (a, b) = (
        device(&server.url(), "news-owner", false).await,
        device(&server.url(), "news-member", false).await,
    );
    let (am, bm) = (email(), email());
    sign_up(&server, &a, &am, PW).await;
    connect(&a, &sshd, None).await;
    let top = a.profile.create_folder(Profile::root_id(), "Projekt").await.unwrap();
    let old = write(&work, "old.txt", "was here before");
    a.profile.import_file(top, Path::new(&old), None).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    let home = std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned();
    a.profile.set_up_shared_album_storage_for_tests(Some(PW.into()), &home).await.unwrap();
    let id = a.profile.share_drive_folder(top, "Projekt", 400 << 20).await.unwrap();
    let (a, b) = (&a.profile, &b);
    sign_up(&server, b, &bm, PW).await;
    let b = &b.profile;

    // First sight: a position, no news. A folder one only asked to join is not there yet.
    let (mut ka, mut kb) = (Known::new(), Known::new());
    let first = news(a, &mut ka).await;
    assert!(first.folders.len() == 1 && first.folders[0].first && told(&first).is_empty());
    let edit = SharedFolderPermission::Edit;
    let invite = a.create_shared_folder_invite(&id, 1, edit).await.unwrap();
    b.join_shared_folder(&invite.url).await.unwrap();
    assert!(news(b, &mut kb).await.folders.is_empty() && kb.is_empty());
    let r = a.shared_folder_join_requests().await.unwrap().remove(0);
    a.allow_shared_album_join(&id, &r.account, false).await.unwrap();
    assert!(told(&news(b, &mut kb).await).is_empty(), "what was there before joining");
    assert_eq!(kb.len(), 1);
    assert!(told(&news(a, &mut ka).await).is_empty(), "a new member is no file");
    assert_eq!(news(a, &mut ka).await, SharedFolderNewsList::default(), "nothing moved");

    // The member adds a file and a folder with one: the owner hears of two files.
    let f = |n: &str, t: &str| write(&work, n, t);
    let up = b.shared_folder_upload(&id, None, "ponuka.pdf", &f("p1", "one"), None).await.unwrap();
    let docs = b.shared_folder_create_dir(&id, None, "Docs").await.unwrap();
    b.shared_folder_upload(&id, Some(&docs), "in.txt", &f("p2", "two"), None).await.unwrap();
    assert!(told(&news(b, &mut kb).await).is_empty(), "not of its own");
    // The owner's device does its housekeeping with the contributions first.
    a.shared_folders().await.unwrap();
    let list = news(a, &mut ka).await;
    assert_eq!(
        told(&list),
        [("in.txt".into(), true, bm.clone()), ("ponuka.pdf".into(), true, bm.clone())]
    );
    assert_eq!(list.folders[0].title, "Projekt");
    assert_eq!(list.folders[0].items[0].parent.as_deref(), Some(docs.as_str()));
    a.shared_folders().await.unwrap();
    assert!(told(&news(a, &mut ka).await).is_empty(), "once");

    // A new version by the owner; the member hears it, by the owner.
    let v2 = f("p3", "three");
    let w = a.shared_folder_update(&id, &up.item, &v2, None, None).await.unwrap();
    assert!(told(&news(a, &mut ka).await).is_empty());
    assert_eq!(told(&news(b, &mut kb).await), [("ponuka.pdf".into(), false, am.clone())]);

    // Renames, moves, the trash and numbers after equal names are no news, also of the files
    // they touch; a file written and trashed at once is none either.
    b.shared_folder_rename(&id, &up.item, "old.txt").await.unwrap();
    b.shared_folder_move(&id, &up.item, Some(&docs)).await.unwrap();
    b.shared_folder_move(&id, &docs, None).await.unwrap();
    let gone = b.shared_folder_upload(&id, None, "x", &f("p4", "four"), None).await.unwrap();
    b.shared_folder_delete(&id, &gone.item).await.unwrap();
    b.shared_folder_delete(&id, &up.item).await.unwrap();
    a.shared_folder_restore(&id, &up.item).await.unwrap();
    assert!(told(&news(a, &mut ka).await).is_empty());
    assert!(told(&news(b, &mut kb).await).is_empty());

    // The same account on another device: the change is its own there and here.
    let b2 = device(&server.url(), "news-member-2", false).await;
    b2.profile.sign_in(&bm, PW.to_owned(), "Phone").await.unwrap();
    let mut kb2 = Known::new();
    assert!(told(&news(&b2.profile, &mut kb2).await).is_empty());
    let v = f("p5", "five");
    let base = Some(w.version.as_str());
    b.shared_folder_update(&id, &up.item, &v, base, None).await.unwrap();
    assert!(told(&news(&b2.profile, &mut kb2).await).is_empty());
    assert_eq!(told(&news(a, &mut ka).await), [("old.txt".into(), false, bm.clone())]);

    // Changed by the member, then by the owner before it looked: nothing new to the owner.
    let base = b.shared_folder_entry(&id, &up.item).await.unwrap().unwrap().version;
    let w =
        b.shared_folder_update(&id, &up.item, &f("p6", "six"), Some(&base), None).await.unwrap();
    a.shared_folder_update(&id, &up.item, &f("p7", "7"), Some(&w.version), None).await.unwrap();
    assert!(told(&news(a, &mut ka).await).is_empty());
    assert_eq!(told(&news(b, &mut kb).await), [("old.txt".into(), false, am.clone())]);

    // More than the limit: the newest, and how many there are. A position past the log's head
    // (another log) starts again without news.
    for i in 0..4 {
        let src = f(&format!("m{i}"), "m");
        b.shared_folder_upload(&id, None, &format!("m{i}"), &src, None).await.unwrap();
    }
    let list = a.shared_folder_news(&ka, 2).await.unwrap();
    assert_eq!(list.folders[0].total, 4);
    let shown: Vec<_> = list.folders[0].items.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(shown, ["m3", "m2"]);
    // Some of it was told already: the rest, counted right.
    let start = ka[&id].position;
    let mut some = Known::from([(id.clone(), at(start))]);
    some.get_mut(&id).unwrap().told = vec![(start + 1, start + 3)];
    let list = a.shared_folder_news(&some, 1).await.unwrap();
    assert_eq!((list.folders[0].total, list.folders[0].items[0].name.as_str()), (2, "m3"));
    let far = Known::from([(id.clone(), at(1_000_000))]);
    let list = a.shared_folder_news(&far, 2).await.unwrap();
    assert!(list.folders[0].first && list.folders[0].total == 0);
    assert_eq!(
        Some(&list.folders[0].anchor),
        news(a, &mut ka).await.folders.first().map(|f| &f.anchor)
    );

    // Left: the position goes.
    b.leave_shared_album(&id).await.unwrap();
    assert_eq!(news(b, &mut kb).await.gone, [id]);
    assert!(kb.is_empty());
}
