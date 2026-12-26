// SPDX-License-Identifier: Apache-2.0
//! The staging clean-up and imports: a clean-up pass between an import's private copy and the
//! change that records it never deletes the copy (it used to, when the copy of an old file kept
//! the source's modification time and the engine was busy: the file was listed, its upload
//! failed with "segment source: No such file"). Crash leftovers are still removed after the
//! grace period, a copy that is gone anyway is a typed, listed state, and both are logged.

#![allow(
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    clippy::cast_possible_truncation,
    reason = "tests"
)]

mod common;

use std::path::Path;
use std::time::{Duration, SystemTime};

use common::{TestServer, connect, content, device, email, sign_up, sshd};
use tcore_app::{AssetDraft, CaptureTime, NodeId, ResourceRole, TimeSource, TransferState};

const WAIT: Duration = Duration::from_secs(90);

/// Gives `path` a modification time years back (what a clone of an old file has).
fn age(path: &Path, secs: u64) {
    let f = std::fs::File::options().write(true).open(path).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(secs)).unwrap();
}

fn staged(dir: &Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(dir.join("staging").join("uploads"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clean_up_between_copy_and_change_keeps_the_copy() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let a = device(&server.url(), "staging-race", false).await;
    sign_up(&server, &a, &email(), "correct horse battery staple").await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;

    // A crash leftover (no upload, no import) past the grace period.
    let leftover = a.dir.join("staging").join("uploads").join("00ff00ff00ff00ff00ff00ff00ff00ff");
    std::fs::write(&leftover, b"left over").unwrap();
    age(&leftover, 3_600);

    // An old file, imported while a clean-up pass runs between its copy and its change (the
    // copy aged as a clone would be).
    let path = a.dir.join("old video.mov");
    let bytes = content(20_000, 3, b"STAGING-RACE");
    std::fs::write(&path, &bytes).unwrap();
    age(&path, 5 * 365 * 86_400);
    a.profile.inject_staging_race(true);
    let node = a.profile.import_file(NodeId::ROOT, &path, None).await.unwrap();
    a.profile.inject_staging_race(false);
    assert!(!leftover.exists(), "the race pass removed the crash leftover");

    let idle = a.profile.wait_idle(WAIT).await;
    assert_eq!(idle.pending_changes, 0, "the upload completed: {idle:?}");
    assert_eq!(idle.pending_uploads, 0, "{idle:?}");
    assert!(a.profile.uploads_missing_source().unwrap().is_empty());
    let entry = a.profile.item(node).unwrap();
    assert_eq!(entry.size, Some(bytes.len() as u64));
    let log = a.profile.diagnostic_log(50).unwrap();
    assert!(log.iter().all(|e| e.kind != "upload_failed"), "{log:?}");
    let removed: Vec<_> = log.iter().filter(|e| e.kind == "staging_removed").collect();
    assert_eq!(removed.len(), 1, "{log:?}");
    assert!(removed[0].detail.starts_with("staged 00ff00ff00ff00ff00ff00ff00ff00ff age "));
    assert!(log.iter().all(|e| !e.detail.contains("old video")), "no file names in the log");
    a.profile.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_photo_import_keeps_its_copy_through_a_clean_up() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let a = device(&server.url(), "staging-race-photo", false).await;
    sign_up(&server, &a, &email(), "correct horse battery staple").await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;
    let path = a.dir.join("IMG_0001.HEIC");
    std::fs::write(&path, content(20_000, 9, b"PHOTO-RACE")).unwrap();
    age(&path, 5 * 365 * 86_400);
    let draft = AssetDraft {
        source_key: Some("race:1".into()),
        role: Some(ResourceRole::Original),
        capture: Some(CaptureTime {
            utc_ms: 1_500_000_000_000,
            tz_offset_min: None,
            source: TimeSource::Embedded,
        }),
        ..AssetDraft::default()
    };
    a.profile.inject_staging_race(true);
    let (asset, resource) = a.profile.import_photo_resource(&path, draft).await.unwrap();
    a.profile.inject_staging_race(false);
    let idle = a.profile.wait_idle(WAIT).await;
    assert_eq!(idle.pending_changes, 0, "{idle:?}");
    assert!(
        a.profile
            .photo_asset(asset)
            .unwrap()
            .resources
            .iter()
            .any(|r| r.id == resource && r.uploaded)
    );
    a.profile.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_copy_is_listed_and_fails_as_source_missing() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let a = device(&server.url(), "staging-lost", false).await;
    sign_up(&server, &a, &email(), "correct horse battery staple").await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;
    // Uploads paused: the change waits for its content while the copy disappears (what the
    // clean-up of earlier builds did).
    a.profile.set_uploads_paused(None, true).await.unwrap();
    let path = a.dir.join("report.pdf");
    std::fs::write(&path, content(20_000, 5, b"LOST")).unwrap();
    let node = a.profile.import_file(NodeId::ROOT, &path, None).await.unwrap();
    for p in staged(&a.dir) {
        std::fs::remove_file(p).unwrap();
    }
    assert_eq!(a.profile.uploads_missing_source().unwrap(), vec![node]);
    a.profile.set_uploads_paused(None, false).await.unwrap();
    let mut failed = None;
    for _ in 0..600 {
        failed = a.profile.transfers().unwrap().into_iter().find_map(|t| match t.state {
            TransferState::Failed { code, .. } => Some(code),
            _ => None,
        });
        if failed.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(failed.as_deref(), Some("source_missing"));
    // The log line follows the state.
    let hex = tcore_app::tree::node_id_text(node);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let log = a.profile.diagnostic_log(50).unwrap();
        if log.iter().any(|e| {
            e.kind == "upload_failed"
                && e.detail.contains(&hex)
                && e.detail.contains("code source_missing")
        }) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "{log:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    a.profile.shutdown().await;
}
