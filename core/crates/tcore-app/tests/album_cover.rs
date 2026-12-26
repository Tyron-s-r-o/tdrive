// SPDX-License-Identifier: Apache-2.0
//! Album covers: a cover chosen on one device shows on another; the first member
//! stands in while none is chosen, when the chosen photo leaves the album, and for albums
//! written before the key existed.

#![allow(missing_docs, clippy::too_many_lines, reason = "test")]

mod common;

use std::time::Duration;

use common::{TestServer, connect, content, device, email, eventually, sign_up, sshd};
use tcore_app::{AssetDraft, NodeId};
use tcore_meta::photo::{CaptureTime, ResourceRole, TimeSource, kind};

const PW: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(90);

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
        uti: Some("public.heic".into()),
        hidden: false,
    }
}

fn listed_cover(p: &tcore_app::Profile, album: NodeId) -> Option<NodeId> {
    p.photo_albums(None).unwrap().into_iter().find(|a| a.id == album).and_then(|a| a.cover)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn album_cover_syncs_and_falls_back() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let mail = email();
    let a = device(&server.url(), "cover-a", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;

    let mut ids = Vec::new();
    for i in 0..3u8 {
        let f = a.dir.join(format!("c{i}.heic"));
        std::fs::write(&f, content(9_000, 40 + i, b"ALBUM-COVER")).unwrap();
        let (id, _) = a
            .profile
            .import_photo_resource(
                &f,
                draft(&format!("icloud:c{i}"), 1_600_000_000_000 + i64::from(i) * 1000),
            )
            .await
            .unwrap();
        ids.push(id);
    }
    let (p0, p1, p2) = (ids[0], ids[1], ids[2]);
    let trip = a.profile.create_photo_album(None, "Trip", false, None).await.unwrap();
    let folder = a.profile.create_photo_album(None, "Folder", true, Some(trip)).await.unwrap();
    // An empty album has no cover; a folder never has one.
    assert_eq!(a.profile.photo_album_cover(trip).unwrap(), None);
    assert_eq!(listed_cover(&a.profile, folder), None);
    a.profile.add_to_photo_album(trip, &[p0, p1, p2], None).await.unwrap();
    // No key (an album as older apps wrote it): the first member.
    assert_eq!(a.profile.photo_album_cover(trip).unwrap(), Some(p0));
    assert_eq!(listed_cover(&a.profile, trip), Some(p0));
    // Only members can be chosen; not on a folder.
    assert!(a.profile.set_photo_album_cover(folder, Some(p0)).await.is_err());

    let b = device(&server.url(), "cover-b", false).await;
    b.profile.sign_in(&mail, PW.into(), "Phone B").await.unwrap();
    b.profile.wait_idle(WAIT).await;
    eventually(WAIT, || (listed_cover(&b.profile, trip) == Some(p0)).then_some(()))
        .await
        .expect("B sees the album");

    // Chosen on A, shown on B.
    a.profile.set_photo_album_cover(trip, Some(p2)).await.unwrap();
    assert_eq!(listed_cover(&a.profile, trip), Some(p2));
    a.profile.wait_idle(WAIT).await;
    eventually(WAIT, || (listed_cover(&b.profile, trip) == Some(p2)).then_some(()))
        .await
        .expect("cover syncs");

    // The cover leaves the album on B: both fall back to the first member.
    b.profile.remove_from_photo_album(trip, &[p2]).await.unwrap();
    assert_eq!(b.profile.photo_album_cover(trip).unwrap(), Some(p0));
    b.profile.wait_idle(WAIT).await;
    eventually(WAIT, || (listed_cover(&a.profile, trip) == Some(p0)).then_some(()))
        .await
        .expect("fallback after removal");
    assert!(a.profile.set_photo_album_cover(trip, Some(p2)).await.is_err(), "not a member now");

    // Chosen again, then the photo goes to the trash: fallback; cleared: automatic pick.
    a.profile.set_photo_album_cover(trip, Some(p1)).await.unwrap();
    assert_eq!(a.profile.photo_album_cover(trip).unwrap(), Some(p1));
    a.profile.trash_photos(&[p1]).await.unwrap();
    assert_eq!(a.profile.photo_album_cover(trip).unwrap(), Some(p0));
    a.profile.set_photo_album_cover(trip, None).await.unwrap();
    assert_eq!(a.profile.photo_album_cover(trip).unwrap(), Some(p0));
    a.profile.shutdown().await;
    b.profile.shutdown().await;
}
