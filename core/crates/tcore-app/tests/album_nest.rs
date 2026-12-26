// SPDX-License-Identifier: Apache-2.0
//! Albums inside albums (`p.in`): nest and un-nest, the cycle and depth guards,
//! the tree syncing to a second device, a parent deleted concurrently, concurrent moves into
//! each other, what an older reader lists, the cover falling back to a sub-album, and deleting
//! an album with sub-albums (move them up, or delete them too).

#![allow(
    missing_docs,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names,
    reason = "test"
)]

mod common;

use std::time::Duration;

use common::{TestServer, connect, content, device, email, eventually, sign_up, sshd};
use tcore_app::{AlbumEntry, AssetDraft, ListOptions, NodeId, Profile};
use tcore_meta::photo::{ALBUMS_ROOT, CaptureTime, ResourceRole, TimeSource, kind};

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

fn ids(v: &[AlbumEntry]) -> Vec<NodeId> {
    v.iter().map(|e| e.id).collect()
}

fn names(p: &Profile, parent: Option<NodeId>) -> Vec<String> {
    p.photo_albums(parent).unwrap().into_iter().map(|e| e.name).collect()
}

/// What an app from before nested albums lists at the top: the albums root's children in the tree
/// (its `photo_albums(None)` was exactly that).
fn old_reader_top(p: &Profile) -> Vec<NodeId> {
    let mut v: Vec<NodeId> = p
        .list(ALBUMS_ROOT, ListOptions { limit: 10_000, ..ListOptions::default() })
        .unwrap()
        .entries
        .into_iter()
        .map(|e| e.id)
        .collect();
    v.sort();
    v
}

/// The whole album tree as `(depth, name)` in display order.
fn tree(p: &Profile) -> Vec<(usize, String)> {
    fn walk(p: &Profile, parent: Option<NodeId>, depth: usize, out: &mut Vec<(usize, String)>) {
        for e in p.photo_albums(parent).unwrap() {
            out.push((depth, e.name.clone()));
            if e.folder || e.albums > 0 {
                walk(p, Some(e.id), depth + 1, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(p, None, 0, &mut out);
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nested_albums_end_to_end() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let mail = email();
    let a = device(&server.url(), "nest-a", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;

    let mut photos = Vec::new();
    for i in 0..3u8 {
        let f = a.dir.join(format!("n{i}.heic"));
        std::fs::write(&f, content(9_000, 60 + i, b"NESTED")).unwrap();
        let (id, _) = a
            .profile
            .import_photo_resource(
                &f,
                draft(&format!("icloud:n{i}"), 1_600_000_000_000 + i64::from(i) * 1000),
            )
            .await
            .unwrap();
        photos.push(id);
    }
    let p = &a.profile;

    // Nest: Holidays > Thailand 2025; Holidays has no photos of its own yet.
    let holidays = p.create_photo_album(None, "Holidays", false, None).await.unwrap();
    let thailand =
        p.create_photo_album(Some(holidays), "Thailand 2025", false, None).await.unwrap();
    let top = p.photo_albums(None).unwrap();
    assert_eq!(ids(&top), vec![holidays], "the sub-album is not at the top");
    assert_eq!(top[0].albums, 1);
    let inside = p.photo_albums(Some(holidays)).unwrap();
    assert_eq!(ids(&inside), vec![thailand]);
    assert_eq!(inside[0].parent, holidays);
    // An older app lists both albums at the top: nothing lost, nothing hidden.
    let mut both = vec![holidays, thailand];
    both.sort();
    assert_eq!(old_reader_top(p), both);

    // Cover: no own photo → the sub-album's; an own photo wins.
    p.add_to_photo_album(thailand, &[photos[0]], None).await.unwrap();
    assert_eq!(p.photo_albums(None).unwrap()[0].cover, Some(photos[0]));
    p.add_to_photo_album(holidays, &[photos[1]], None).await.unwrap();
    assert_eq!(p.photo_albums(None).unwrap()[0].cover, Some(photos[1]));
    assert_eq!(p.photo_albums(None).unwrap()[0].count, 1, "own photos only");

    // Guards: not into itself or a sub-album; folders stay out of albums.
    assert!(p.move_photo_album(holidays, Some(thailand), None).await.is_err());
    assert!(p.move_photo_album(holidays, Some(holidays), None).await.is_err());
    assert!(p.create_photo_album(Some(holidays), "F", true, None).await.is_err());
    let folder = p.create_photo_album(None, "Trips", true, Some(holidays)).await.unwrap();
    assert!(p.move_photo_album(folder, Some(holidays), None).await.is_err());
    // Depth: eight levels at most (Holidays 1, Thailand 2, … 8).
    let mut deepest = thailand;
    for level in 3..=8 {
        deepest =
            p.create_photo_album(Some(deepest), &format!("L{level}"), false, None).await.unwrap();
    }
    assert!(p.create_photo_album(Some(deepest), "L9", false, None).await.is_err());
    // A tree of height 7 (Thailand…L8) does not fit into a folder's album (2 + 7 > 8).
    let in_folder = p.create_photo_album(Some(folder), "In folder", false, None).await.unwrap();
    assert!(p.move_photo_album(thailand, Some(in_folder), None).await.is_err());
    // Remove L4..L8 again (deleting L4 with its sub-albums).
    let l3 = p.photo_albums(Some(thailand)).unwrap()[0].id;
    let l4 = p.photo_albums(Some(l3)).unwrap()[0].id;
    p.delete_photo_album_with(l4, true).await.unwrap();
    assert!(p.photo_albums(Some(l3)).unwrap().is_empty(), "L4..L8 deleted");
    // Move the Holidays tree into the folder: the sub-albums go along.
    p.move_photo_album(holidays, Some(folder), None).await.unwrap();
    assert_eq!(names(p, Some(folder)), vec!["Holidays", "In folder"]);
    assert_eq!(ids(&p.photo_albums(Some(holidays)).unwrap()), vec![thailand]);
    assert_eq!(ids(&p.photo_albums(Some(thailand)).unwrap()), vec![l3]);
    // Un-nest: Thailand to the top, L3 stays inside it.
    p.move_photo_album(thailand, None, None).await.unwrap();
    assert_eq!(ids(&p.photo_albums(None).unwrap())[0], thailand);
    assert_eq!(ids(&p.photo_albums(Some(thailand)).unwrap()), vec![l3]);
    assert!(p.photo_albums(Some(holidays)).unwrap().is_empty());
    // Back in, after nothing.
    p.move_photo_album(thailand, Some(holidays), None).await.unwrap();
    // Hide from Library is per album, also for a sub-album (no cascade).
    p.set_photo_album_hides_library(l3, true).await.unwrap();
    assert_eq!(p.photo_albums_hiding_library().unwrap(), vec![l3]);
    p.set_photo_album_hides_library(l3, false).await.unwrap();
    a.profile.wait_idle(WAIT).await;

    // A second device gets the same tree.
    let b = device(&server.url(), "nest-b", false).await;
    b.profile.sign_in(&mail, PW.into(), "Phone B").await.unwrap();
    b.profile.wait_idle(WAIT).await;
    let want = tree(&a.profile);
    assert_eq!(
        want,
        vec![
            (0, "Trips".to_owned()),
            (1, "Holidays".to_owned()),
            (2, "Thailand 2025".to_owned()),
            (3, "L3".to_owned()),
            (1, "In folder".to_owned()),
        ]
    );
    eventually(WAIT, || (tree(&b.profile) == want).then_some(())).await.expect("tree synced");

    // Concurrent: A deletes Thailand while B, not having seen it, puts "Beach" into it.
    let (del, beach) = tokio::join!(
        a.profile.delete_photo_album(thailand),
        b.profile.create_photo_album(Some(thailand), "Beach", false, None),
    );
    del.unwrap();
    let beach = beach.unwrap();
    a.profile.wait_idle(WAIT).await;
    b.profile.wait_idle(WAIT).await;
    for d in [&a.profile, &b.profile] {
        eventually(WAIT, || {
            let mut inside = ids(&d.photo_albums(Some(holidays)).ok()?);
            inside.sort();
            let mut want = vec![l3, beach];
            want.sort();
            (inside == want).then_some(())
        })
        .await
        .expect("Thailand's albums (seen or not) went up one level, on both devices");
    }

    // Concurrent moves into each other: both devices end up with the same, acyclic tree.
    let x = a.profile.create_photo_album(None, "X", false, None).await.unwrap();
    let y = a.profile.create_photo_album(None, "Y", false, None).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    b.profile.wait_idle(WAIT).await;
    eventually(WAIT, || b.profile.photo_albums(None).ok()?.iter().any(|e| e.id == y).then_some(()))
        .await
        .expect("X and Y synced");
    let (m1, m2) = tokio::join!(
        a.profile.move_photo_album(x, Some(y), None),
        b.profile.move_photo_album(y, Some(x), None),
    );
    m1.unwrap();
    m2.unwrap();
    a.profile.wait_idle(WAIT).await;
    b.profile.wait_idle(WAIT).await;
    let settled = eventually(WAIT, || {
        let (ta, tb) = (tree(&a.profile), tree(&b.profile));
        (ta == tb && ta.iter().filter(|(_, n)| n == "X" || n == "Y").count() == 2).then_some(ta)
    })
    .await
    .expect("same tree on both devices");
    let top: Vec<&str> = settled.iter().filter(|(d, _)| *d == 0).map(|(_, n)| n.as_str()).collect();
    assert_eq!(
        top.iter().filter(|n| **n == "X" || **n == "Y").count(),
        1,
        "exactly one of X and Y at the top: {settled:?}"
    );

    // Deleting an album with sub-albums: "move them up" keeps them, "delete" removes them;
    // photos are never deleted.
    let p = &a.profile;
    let keep = p.create_photo_album(None, "Keep", false, None).await.unwrap();
    let kept_child = p.create_photo_album(Some(keep), "Kept child", false, None).await.unwrap();
    let gone = p.create_photo_album(None, "Gone", false, None).await.unwrap();
    let gone_child = p.create_photo_album(Some(gone), "Gone child", false, None).await.unwrap();
    p.add_to_photo_album(gone_child, &[photos[2]], None).await.unwrap();
    p.delete_photo_album_with(keep, false).await.unwrap();
    p.delete_photo_album_with(gone, true).await.unwrap();
    let top = ids(&p.photo_albums(None).unwrap());
    assert!(top.contains(&kept_child) && !top.contains(&keep));
    assert!(!top.contains(&gone) && !top.contains(&gone_child));
    assert!(!old_reader_top(p).contains(&gone_child));
    assert!(p.photo_asset(photos[2]).is_ok(), "the photo stays in the library");
}
