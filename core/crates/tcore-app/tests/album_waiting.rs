// SPDX-License-Identifier: Apache-2.0
//! An album whose photos have not arrived: another device made it and its uploads wait. The
//! album and its photos are there at once, but not their files; `photo_album_waiting` says how many are missing.

#![allow(clippy::unwrap_used, clippy::missing_panics_doc, reason = "tests")]

mod common;

use std::time::Duration;

use common::{TestServer, connect, content, device, email, eventually, sign_up, sshd};
use tcore_app::{AssetDraft, CaptureTime, NodeId, Profile, ResourceRole, TimeSource};

const PW: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(60);

fn draft(key: &str) -> AssetDraft {
    AssetDraft {
        source_key: Some(key.into()),
        role: Some(ResourceRole::Original),
        capture: Some(CaptureTime {
            utc_ms: 1_500_000_000_000,
            tz_offset_min: None,
            source: TimeSource::Embedded,
        }),
        ..AssetDraft::default()
    }
}

/// `(photos in the album, those without their content)`.
fn album(p: &Profile, id: NodeId) -> Option<(usize, u64)> {
    Some((p.photo_album_members(id).ok()?.len(), p.photo_album_waiting(id).ok()?))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_album_says_how_many_of_its_photos_have_not_arrived() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let a = device(&server.url(), "waiting-a", false).await;
    let mail = email();
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;

    // The storage takes nothing more (here: the uploads are paused).
    a.profile.set_photo_uploads_paused(true).await;
    let mut photos = Vec::new();
    for i in 0..3u8 {
        let path = a.dir.join(format!("IMG_{i}.JPG"));
        std::fs::write(&path, content(20_000, i + 1, b"WAITING")).unwrap();
        photos.push(
            a.profile.import_photo_resource(&path, draft(&format!("w:{i}"))).await.unwrap().0,
        );
    }
    let id = a.profile.create_photo_album(None, "Trip", false, None).await.unwrap();
    a.profile.add_to_photo_album(id, &photos, None).await.unwrap();
    assert_eq!(album(&a.profile, id), Some((3, 0)), "the device that has them shows them");

    let b = device(&server.url(), "waiting-b", false).await;
    b.profile.sign_in(&mail, PW.into(), "Mac B").await.unwrap();
    let seen = eventually(WAIT, || album(&b.profile, id).filter(|x| x.0 == 3)).await;
    assert_eq!(seen, Some((3, 3)));

    a.profile.set_photo_uploads_paused(false).await;
    a.profile.wait_idle(WAIT).await;
    let arrived = eventually(WAIT, || album(&b.profile, id).filter(|x| x.1 == 0)).await;
    assert_eq!(arrived, Some((3, 0)));

    // A photo deleted for good is not waited for.
    b.profile.wait_idle(WAIT).await;
    b.profile.trash_photos(&photos[..1]).await.unwrap();
    b.profile.delete_photos(&photos[..1]).await.unwrap();
    b.profile.wait_idle(WAIT).await;
    let after = eventually(WAIT, || album(&b.profile, id).filter(|x| x.0 == 2)).await;
    assert_eq!(after, Some((2, 0)));
    a.profile.shutdown().await;
    b.profile.shutdown().await;
}
