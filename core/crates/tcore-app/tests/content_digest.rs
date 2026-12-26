// SPDX-License-Identifier: Apache-2.0
//! Format revision 5: every version this core writes carries the plaintext SHA-256 of the file
//! (`tdrive.sha256`), listed as `Entry::content_sha256` while that version is the head —
//! pending changes included.

#![allow(
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    clippy::cast_possible_truncation,
    reason = "tests"
)]

mod common;

use std::time::Duration;

use common::{TestServer, connect, content, device, email, sign_up, sshd};
use tcore_app::NodeId;

const WAIT: Duration = Duration::from_secs(90);

fn sha(b: &[u8]) -> [u8; 32] {
    tcore_crypto::hash::sha256(&[b])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_written_version_lists_its_digest() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let a = device(&server.url(), "digest", false).await;
    sign_up(&server, &a, &email(), "correct horse battery staple").await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;

    // Pending: uploads paused, the digest is listed at once.
    a.profile.set_uploads_paused(None, true).await.unwrap();
    let large = content(20_000, 1, b"DIGEST-LARGE");
    let path = a.dir.join("large.bin");
    std::fs::write(&path, &large).unwrap();
    let big = a.profile.import_file(NodeId::ROOT, &path, None).await.unwrap();
    let small = b"small file".to_vec();
    let tiny = a.profile.import_bytes(NodeId::ROOT, "small.txt", small.clone(), 1).await.unwrap();
    assert_eq!(a.profile.item(big).unwrap().content_sha256, Some(sha(&large)), "pending");
    assert_eq!(a.profile.item(tiny).unwrap().content_sha256, Some(sha(&small)));
    a.profile.set_uploads_paused(None, false).await.unwrap();
    let idle = a.profile.wait_idle(WAIT).await;
    assert_eq!(idle.pending_changes, 0, "{idle:?}");
    assert_eq!(a.profile.item(big).unwrap().content_sha256, Some(sha(&large)), "confirmed");

    // A new version: the new digest; renaming keeps it.
    let edited = content(30_000, 2, b"DIGEST-EDIT");
    std::fs::write(&path, &edited).unwrap();
    a.profile.update_file(big, &path).await.unwrap();
    assert_eq!(a.profile.item(big).unwrap().content_sha256, Some(sha(&edited)));
    a.profile.rename(big, "renamed.bin").await.unwrap();
    a.profile.wait_idle(WAIT).await;
    let e = a.profile.item(big).unwrap();
    assert_eq!(e.name, "renamed.bin");
    assert_eq!(e.content_sha256, Some(sha(&edited)));
    // Listing reads it too.
    let page = a.profile.list(NodeId::ROOT, tcore_app::ListOptions::default()).unwrap();
    let listed = page.entries.iter().find(|x| x.id == big).unwrap();
    assert_eq!(listed.content_sha256, Some(sha(&edited)));
    a.profile.shutdown().await;
}
