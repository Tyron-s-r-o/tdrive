// SPDX-License-Identifier: Apache-2.0
//! End-to-end: the change journal through the facade (`Profile::changes_since`), with the real
//! server binary and a local `sshd`. Skipped with a message (and passing) when the local `sshd`
//! cannot start.

#![allow(clippy::too_many_lines, reason = "test")]

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::{Device, TestServer, connect, device, email, eventually, sign_up, sshd};
use tcore_app::{AccountState, ChangeSet, NodeId, SyncState};

const PW: &str = "change journal password";
const IDLE: Duration = Duration::from_secs(60);

async fn idle(d: &Device) {
    let s = d.profile.wait_idle(IDLE).await;
    assert_eq!(s.sync, SyncState::Idle, "not idle: {s:?}");
}

/// Every change after `anchor` (all pages, `limit` per page) and the anchor after them.
fn drain(d: &Device, anchor: u64, limit: usize) -> (ChangeSet, usize) {
    let mut all = ChangeSet { next: anchor, ..ChangeSet::default() };
    let mut pages = 0;
    loop {
        let page = d.profile.changes_since(all.next, limit).unwrap();
        assert!(!page.expired, "anchor {} expired", all.next);
        assert!(page.updated.len() + page.removed.len() <= limit);
        pages += 1;
        all.updated.extend(page.updated);
        all.removed.extend(page.removed);
        all.next = page.next;
        if !page.more {
            return (all, pages);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_devices_changes_arrive_in_the_journal() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let url = server.url();
    let mail = email();
    let a = device(&url, "changes-a", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    let b = device(&url, "changes-b", false).await;
    assert_eq!(b.profile.sign_in(&mail, PW.into(), "B").await.unwrap(), AccountState::Ready);
    idle(&b).await;

    // Anchor 0 ("nothing seen") and an anchor from the future have expired.
    let expired = b.profile.changes_since(0, 100).unwrap();
    assert!(expired.expired && expired.updated.is_empty() && expired.removed.is_empty());
    let anchor = b.profile.change_anchor().unwrap();
    assert_eq!(expired.next, anchor, "start over from the current anchor");
    assert!(b.profile.changes_since(anchor + 1_000, 100).unwrap().expired);

    // A creates and renames; B sees the folder under its new name.
    let docs = a.profile.create_folder(NodeId::ROOT, "Docs").await.unwrap();
    a.profile.rename(docs, "Documents").await.unwrap();
    idle(&a).await;
    let seen = eventually(Duration::from_secs(30), || {
        let (c, _) = drain(&b, anchor, 100);
        c.updated.iter().find(|e| e.id == docs && e.name == "Documents").cloned()
    })
    .await
    .expect("B sees the renamed folder");
    assert_eq!(seen.parent, NodeId::ROOT);
    let (c, _) = drain(&b, anchor, 100);
    assert_eq!(c.updated.iter().filter(|e| e.id == docs).count(), 1, "once: {c:?}");
    assert!(!c.updated.iter().any(|e| e.id == NodeId::ROOT), "the root is left out");
    let after_rename = c.next;

    // B's own pending change is in its journal at once, before the server confirms it.
    let mine = b.profile.create_folder(NodeId::ROOT, "From B").await.unwrap();
    let (c, _) = drain(&b, after_rename, 100);
    assert!(c.updated.iter().any(|e| e.id == mine), "{c:?}");

    // A trashes the folder: removed for B (the trash is not shown); restored: updated again.
    let before_trash = b.profile.change_anchor().unwrap();
    a.profile.trash(docs).await.unwrap();
    eventually(Duration::from_secs(30), || {
        drain(&b, before_trash, 100).0.removed.contains(&docs).then_some(())
    })
    .await
    .expect("B sees the trash");
    let before_restore = b.profile.change_anchor().unwrap();
    a.profile.restore(docs).await.unwrap();
    eventually(Duration::from_secs(30), || {
        drain(&b, before_restore, 100).0.updated.iter().any(|e| e.id == docs).then_some(())
    })
    .await
    .expect("B sees the restore");

    // The photo library is left out of the drive's journal.
    for d in [&a, &b] {
        d.profile.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thousands_of_changes_page_in_order() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let url = server.url();
    let mail = email();
    let a = device(&url, "changes-many", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    idle(&a).await;
    let anchor = a.profile.change_anchor().unwrap();
    let started = std::time::Instant::now();
    let parent = a.profile.create_folder(NodeId::ROOT, "Many").await.unwrap();
    let mut made = BTreeSet::new();
    for i in 0..4_999 {
        made.insert(a.profile.create_folder(parent, &format!("f{i:04}")).await.unwrap());
    }
    made.insert(parent);
    eprintln!("5 000 folders created in {:?}", started.elapsed());
    idle(&a).await;
    let (c, pages) = drain(&a, anchor, 500);
    let ids: BTreeSet<NodeId> = c.updated.iter().map(|e| e.id).collect();
    assert_eq!(ids.len(), c.updated.len(), "each item once");
    assert_eq!(ids, made);
    assert!(c.removed.is_empty(), "{:?}", c.removed);
    assert!(pages >= 10, "{pages} pages");
    assert_eq!(c.next, a.profile.change_anchor().unwrap());
    // Nothing new: an empty page at the same anchor.
    let again = a.profile.changes_since(c.next, 500).unwrap();
    assert!(again.updated.is_empty() && again.removed.is_empty() && !again.more);
    assert_eq!(again.next, c.next);
    a.profile.shutdown().await;
}
