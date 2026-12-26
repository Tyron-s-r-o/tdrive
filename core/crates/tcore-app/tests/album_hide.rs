// SPDX-License-Identifier: Apache-2.0
//! Albums hidden from the Library end to end: the flag on an album and the
//! account-wide setting sync to a second device, whose timeline leaves the photos out while
//! the album keeps them.

#![allow(missing_docs, clippy::too_many_lines, reason = "test")]

mod common;

use std::time::Duration;

use common::{TestServer, connect, content, device, email, eventually, sign_up, sshd};
use tcore_app::{AssetDraft, NodeId};
use tcore_meta::db::photo::TimelineFilter;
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

fn timeline(p: &tcore_app::Profile) -> Vec<NodeId> {
    let mut v: Vec<NodeId> = p
        .photo_page(TimelineFilter::default(), None, None, 100)
        .unwrap()
        .iter()
        .map(|r| r.id)
        .collect();
    v.sort();
    v
}

fn sorted(mut v: Vec<NodeId>) -> Vec<NodeId> {
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hide_from_library_syncs_between_devices() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let mail = email();
    let a = device(&server.url(), "hide-a", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;

    let mut ids = Vec::new();
    for i in 0..3u8 {
        let f = a.dir.join(format!("p{i}.heic"));
        std::fs::write(&f, content(9_000, 20 + i, b"ALBUM-HIDE")).unwrap();
        let (id, _) = a
            .profile
            .import_photo_resource(
                &f,
                draft(&format!("icloud:{i}"), 1_600_000_000_000 + i64::from(i) * 1000),
            )
            .await
            .unwrap();
        ids.push(id);
    }
    let (p0, p1, p2) = (ids[0], ids[1], ids[2]);
    let trip = a.profile.create_photo_album(None, "Trip", false, None).await.unwrap();
    let work = a.profile.create_photo_album(None, "Work", false, Some(trip)).await.unwrap();
    a.profile.add_to_photo_album(trip, &[p0, p1], None).await.unwrap();
    a.profile.add_to_photo_album(work, &[p1], None).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    assert_eq!(timeline(&a.profile), sorted(ids.clone()));
    assert!(!a.profile.photo_album_hides_library(trip).unwrap(), "an album without the key");

    let b = device(&server.url(), "hide-b", false).await;
    b.profile.sign_in(&mail, PW.into(), "Phone B").await.unwrap();
    b.profile.wait_idle(WAIT).await;
    eventually(WAIT, || (timeline(&b.profile).len() == 3).then_some(()))
        .await
        .expect("B sees the library");

    // A hides "Trip": B's timeline drops 0 and 1 (1 is also in "Work", not flagged).
    a.profile.set_photo_album_hides_library(trip, true).await.unwrap();
    assert!(a.profile.photo_album_hides_library(trip).unwrap());
    a.profile.wait_idle(WAIT).await;
    assert_eq!(timeline(&a.profile), vec![p2]);
    eventually(WAIT, || (timeline(&b.profile) == vec![p2]).then_some(())).await.expect("B follows");
    assert!(b.profile.photo_album_hides_library(trip).unwrap());
    assert_eq!(b.profile.photo_albums_hiding_library().unwrap(), vec![trip]);
    assert_eq!(sorted(b.profile.photo_library_hidden_assets().unwrap()), sorted(vec![p0, p1]));
    // The album keeps its photos.
    assert_eq!(sorted(b.profile.photo_album_members(trip).unwrap()), sorted(vec![p0, p1]));

    // The account-wide setting from B: every album's photos leave, on A too.
    b.profile.set_photo_library_hides_all_albums(true).await.unwrap();
    b.profile.wait_idle(WAIT).await;
    eventually(WAIT, || a.profile.photo_library_hides_all_albums().unwrap().then_some(()))
        .await
        .expect("A sees the setting");
    // Trip off: the setting still hides it.
    a.profile.set_photo_album_hides_library(trip, false).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    eventually(WAIT, || (timeline(&a.profile) == vec![p2]).then_some(()))
        .await
        .expect("global wins");

    // Setting off: the per-album flags decide again (none left): all back on both.
    a.profile.set_photo_library_hides_all_albums(false).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    assert_eq!(timeline(&a.profile), sorted(ids.clone()));
    eventually(WAIT, || (timeline(&b.profile).len() == 3).then_some(())).await.expect("B restores");
    assert!(b.profile.photo_library_hidden_assets().unwrap().is_empty());
    // Not an album: refused.
    assert!(a.profile.set_photo_album_hides_library(p0, true).await.is_err());
    a.profile.shutdown().await;
    b.profile.shutdown().await;
}
