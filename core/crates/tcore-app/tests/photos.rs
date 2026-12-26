// SPDX-License-Identifier: Apache-2.0
//! Photos end to end: the real server binary with its upload gateway, the local test
//! sshd as the Storage Box, two devices on the facade.
//!
//! An HTTP client stands in for the iOS photo-upload extension. Device A adopts; B races it;
//! crashes at every adoption step are repeated; B sees the asset live, reads identical bytes;
//! concurrent edits, albums, ordering, trash and restore converge; the same through the
//! "encrypted on device" path; nothing readable on storage or in the server database.

#![allow(
    missing_docs,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    reason = "test"
)]

mod common;

use std::time::Duration;

use common::{
    Device, TestServer, connect, content, device, email, eventually, files_below, location,
    sign_up, sshd,
};
use tcore_app::{
    AdoptionOutcome, AdoptionRequest, AssetDraft, GatewayUploadResult, NodeId, PhotoInbox,
    UploadMode, UploadState, UploadTokenRequest,
};
use tcore_meta::db::photo::{Scale, TimelineFilter};
use tcore_meta::photo::{CaptureTime, ResourceRole, TimeSource, kind};
use tcore_store::sftp::{KeyInstallAuth, install_public_key};
use tokio::net::TcpStream;

const PW: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(90);

struct Raw {
    status: u16,
    headers: Vec<(String, String)>,
}

async fn post(port: u16, headers: &[(&str, &str)], body: &[u8]) -> Raw {
    use std::fmt::Write as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut head =
        format!("POST /v1/uploads HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    for (n, v) in headers {
        let _ = write!(head, "{n}: {v}\r\n");
    }
    let _ = write!(head, "Content-Length: {}\r\n\r\n", body.len());
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = Vec::new();
    loop {
        let mut chunk = vec![0u8; 16 * 1024];
        let n = tokio::time::timeout(Duration::from_secs(60), stream.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            let mut lines = head.split("\r\n");
            let status: u16 = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
            if (100..200).contains(&status) {
                buf.drain(..end + 4);
                continue;
            }
            let headers = lines
                .filter_map(|l| {
                    l.split_once(':').map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
                })
                .collect();
            return Raw { status, headers };
        }
        assert!(n > 0, "connection closed before a response");
    }
}

/// Uploads `body` through the gateway with a fresh token of `mode`; returns the result headers.
async fn upload(
    server: &TestServer,
    d: &Device,
    mode: UploadMode,
    body: &[u8],
) -> GatewayUploadResult {
    let token = d
        .profile
        .create_upload_token(&UploadTokenRequest {
            mode: Some(mode),
            single_use: true,
            ..UploadTokenRequest::default()
        })
        .await
        .unwrap();
    let bearer = format!("Bearer {}", token.token.expose_secret());
    let headers = [
        ("Authorization", bearer.as_str()),
        ("TDrive-Client", "ios/1.0.0"),
        ("Upload-Draft-Interop-Version", "6"),
        ("Upload-Complete", "?1"),
    ];
    let r = post(server.gateway_port, &headers, body).await;
    assert_eq!(r.status, 201, "{:?}", r.headers);
    GatewayUploadResult::from_headers(r.headers.iter().map(|(n, v)| (n.as_str(), v.as_str())))
        .unwrap()
}

async fn stored(d: &Device, upload: tcore_app::UploadId) {
    for _ in 0..600 {
        let list = d.profile.gateway_uploads(Some(UploadState::Stored)).await.unwrap();
        if list.iter().any(|u| u.upload_id == upload) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("upload never stored");
}

async fn adopt(d: &Device, req: &AdoptionRequest) -> AdoptionOutcome {
    for _ in 0..30 {
        match d.profile.adopt_upload(req.clone(), WAIT).await {
            Ok(AdoptionOutcome::Pending(_)) | Err(_) => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Ok(o) => return o,
        }
    }
    panic!("adoption never finished");
}

fn draft(source: &str, role: ResourceRole, t: i64) -> AssetDraft {
    AssetDraft {
        source_key: Some(source.to_owned()),
        role: Some(role),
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

fn inbox_files(sshd: &tcore_store::testing::LocalSshd) -> Vec<std::path::PathBuf> {
    files_below(&std::fs::canonicalize(sshd.root()).unwrap().join("drive").join("inbox"))
        .into_iter()
        .filter(|p| !p.to_string_lossy().ends_with(".part"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn photos_end_to_end() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let url = server.url();
    let mail = email();

    // --- Two devices, one storage.
    let a = device(&url, "pa", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    let b = device(&url, "pb", false).await;
    b.profile.sign_in(&mail, PW.into(), "iPhone B").await.unwrap();
    // Background adoption off on both: the test drives every step.
    a.profile.set_photo_auto_adopt(false, Duration::ZERO);
    b.profile.set_photo_auto_adopt(false, Duration::ZERO);

    // --- The gateway delivers into `<drive root>/inbox` on the same account.
    let loc = location(&sshd, None);
    let inbox_dir = format!("{}/inbox", loc.root);
    std::fs::create_dir_all(&inbox_dir).unwrap();
    let inbox = PhotoInbox {
        location: loc.clone(),
        inbox_path: inbox_dir.clone(),
        host_key: sshd.host_fingerprint().to_owned(),
    };
    let key = a.profile.enable_photo_gateway_key_for_tests(PW.into(), &inbox).await.unwrap();
    let home = std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned();
    install_public_key(&sshd.config(""), KeyInstallAuth::Key(sshd.key()), &key, &home)
        .await
        .unwrap();
    let v = a.profile.verify_photo_gateway().await.unwrap();
    assert!(v.ok, "{v:?}");

    // --- 1. Automatic mode: the "extension" uploads a synthetic image; A and B race to adopt.
    let image = content(20_000, 7, b"PLAINTEXT-IMAGE-MARKER");
    let r1 = upload(&server, &a, UploadMode::SealOnReceipt, &image).await;
    stored(&a, r1.upload_id).await;
    let req1 = AdoptionRequest::from_result(
        &r1,
        draft("library/asset-1", ResourceRole::Original, 1_700_000_000_000),
    )
    .unwrap();
    let (oa, ob) = tokio::join!(adopt(&a, &req1), adopt(&b, &req1));
    let AdoptionOutcome::Verified { asset, resource } = oa else { panic!("{oa:?}") };
    assert_eq!(ob, AdoptionOutcome::Verified { asset, resource }, "both devices agree on one item");
    assert!(inbox_files(&sshd).is_empty(), "inbox cleaned: {:?}", inbox_files(&sshd));
    assert!(
        !a.profile.gateway_uploads(None).await.unwrap().iter().any(|u| u.upload_id == r1.upload_id),
        "server forgot it"
    );
    let status = a.profile.adoption_status(Some(r1.upload_id), None).unwrap().unwrap();
    assert_eq!(status.state, "verified");

    // Exactly one asset with one resource on both devices once synchronised.
    for d in [&a, &b] {
        d.profile.wait_idle(WAIT).await;
        let page = eventually(WAIT, || {
            let p = d.profile.photo_page(TimelineFilter::default(), None, None, 100).unwrap();
            (p.len() == 1).then_some(p)
        })
        .await
        .expect("one asset in the timeline");
        assert_eq!(page[0].id, asset);
        let detail = d.profile.photo_asset(asset).unwrap();
        assert_eq!(detail.resources.len(), 1, "{detail:?}");
        assert_eq!(detail.resources[0].id, resource);
        assert_eq!(detail.facts.width, 4032);
    }
    // B opens the original: identical bytes (ranged reads).
    let reader =
        eventually(WAIT, || b.profile.open_file(resource).ok()).await.expect("readable on B");
    assert_eq!(reader.read(0, reader.size()).await.unwrap(), image);
    assert_eq!(reader.read(100, 50).await.unwrap(), image[100..150].to_vec());
    // Duplicate lookup by content digest.
    let digest = tcore_crypto::hash::sha256(&[&image]);
    assert_eq!(b.profile.photo_duplicates(&digest).unwrap(), vec![asset]);

    // --- 2. Crash at every adoption step, then resume: still exactly one item.
    for (i, step) in ["recorded", "hashed", "staged", "submitted", "accepted", "inbox_deleted"]
        .into_iter()
        .enumerate()
    {
        let body =
            content(3_000 + i * 997, 20 + u8::try_from(i).unwrap(), b"PLAINTEXT-IMAGE-MARKER");
        let r = upload(&server, &a, UploadMode::SealOnReceipt, &body).await;
        stored(&a, r.upload_id).await;
        let req = AdoptionRequest::from_result(
            &r,
            draft(
                &format!("library/crash-{i}"),
                ResourceRole::Original,
                1_700_000_100_000 + i64::try_from(i).unwrap(),
            ),
        )
        .unwrap();
        a.profile.inject_adoption_crash(Some(step));
        let first = a.profile.adopt_upload(req.clone(), WAIT).await;
        assert!(first.is_err(), "{step}: {first:?}");
        a.profile.inject_adoption_crash(None);
        let AdoptionOutcome::Verified { resource: res, .. } = adopt(&a, &req).await else {
            panic!("{step}")
        };
        let reader = eventually(WAIT, || a.profile.open_file(res).ok()).await.unwrap();
        assert_eq!(reader.read(0, reader.size()).await.unwrap(), body, "{step}");
    }
    a.profile.wait_idle(WAIT).await;
    assert_eq!(a.profile.photo_page(TimelineFilter::default(), None, None, 100).unwrap().len(), 7);
    assert!(inbox_files(&sshd).is_empty());

    // --- 3. A mismatching digest is refused and nothing is adopted.
    let r = upload(&server, &a, UploadMode::SealOnReceipt, &content(500, 99, b"x")).await;
    stored(&a, r.upload_id).await;
    let mut bad = AdoptionRequest::from_result(&r, AssetDraft::default()).unwrap();
    bad.expected_digest = Some([0; 32]);
    assert_eq!(
        a.profile.adopt_upload(bad, WAIT).await.unwrap(),
        AdoptionOutcome::Mismatch("digest".into())
    );
    a.profile
        .discard_upload(r.upload_id, Some(tcore_app::parse_name(&r.name).unwrap()))
        .await
        .unwrap();
    assert!(inbox_files(&sshd).is_empty());

    // --- 4. Encrypted on device: the core seals the resource (public key only); the
    // "extension" uploads ciphertext; B adopts it from its listing (no record of its own).
    let clip = content(9_000, 42, b"PLAINTEXT-VIDEO-MARKER");
    let src = a.dir.join("clip.mov");
    let sealed = a.dir.join("clip.sealed");
    std::fs::write(&src, &clip).unwrap();
    let pk = a.profile.account_public_key().unwrap();
    let (n, plain_digest, blob_digest) = tcore_app::seal_resource(
        &pk,
        tcore_format::content::ContentParams::new(1024, 4)
            .unwrap_or(tcore_format::content::ContentParams::V1),
        &src,
        &sealed,
    )
    .unwrap();
    assert_eq!(n, clip.len() as u64);
    assert_eq!(plain_digest, tcore_crypto::hash::sha256(&[&clip]));
    let rc = upload(&server, &a, UploadMode::Ciphertext, &std::fs::read(&sealed).unwrap()).await;
    assert_eq!(rc.sha256, blob_digest);
    stored(&b, rc.upload_id).await;
    let listed = b.profile.gateway_uploads(Some(UploadState::Stored)).await.unwrap();
    let u = listed.iter().find(|u| u.upload_id == rc.upload_id).unwrap();
    let req = AdoptionRequest::from_listing(u).unwrap();
    let AdoptionOutcome::Verified { asset: clip_asset, resource: clip_res } = adopt(&b, &req).await
    else {
        panic!()
    };
    let reader =
        eventually(WAIT, || a.profile.open_file(clip_res).ok()).await.expect("readable on A");
    assert_eq!(reader.read(0, reader.size()).await.unwrap(), clip);

    // --- 5. Concurrent edits: caption and favourite on both devices; last in log order wins,
    // both converge.
    a.profile.wait_idle(WAIT).await;
    b.profile.wait_idle(WAIT).await;
    let (ra, rb) = tokio::join!(
        a.profile.set_photo_caption(asset, Some("PLAINTEXT-CAPTION from A")),
        b.profile.set_photo_caption(asset, Some("PLAINTEXT-CAPTION from B"))
    );
    ra.unwrap();
    rb.unwrap();
    let words = vec!["PLAINTEXT-KEYWORD".to_owned()];
    let (ra, rb) = tokio::join!(
        a.profile.set_photo_favorite(asset, true),
        b.profile.set_photo_keywords(asset, &words)
    );
    ra.unwrap();
    rb.unwrap();
    a.profile.wait_idle(WAIT).await;
    b.profile.wait_idle(WAIT).await;
    let converge = |d: &Device| d.profile.photo_asset(asset).unwrap();
    let same = eventually(WAIT, || {
        let (x, y) = (converge(&a), converge(&b));
        (x == y && x.favorite && !x.keywords.is_empty()).then_some(x)
    })
    .await
    .expect("edits converge");
    assert!(same.caption.as_deref().is_some_and(|c| c.starts_with("PLAINTEXT-CAPTION from ")));
    assert!(
        b.profile
            .photo_page(
                TimelineFilter { favorites_only: true, ..TimelineFilter::default() },
                None,
                None,
                10
            )
            .unwrap()
            .iter()
            .any(|r| r.id == asset)
    );

    // --- 6. Albums: both devices create albums concurrently, add members, reorder; a folder
    // with a nested album.
    let (x, y) = tokio::join!(
        a.profile.create_photo_album(None, "PLAINTEXT-ALBUM A", false, None),
        b.profile.create_photo_album(None, "PLAINTEXT-ALBUM B", false, None)
    );
    let (album_a, album_b) = (x.unwrap(), y.unwrap());
    a.profile.wait_idle(WAIT).await;
    b.profile.wait_idle(WAIT).await;
    let all: Vec<NodeId> = a
        .profile
        .photo_page(TimelineFilter::default(), None, None, 100)
        .unwrap()
        .iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(all.len(), 8);
    let (x, y) = tokio::join!(
        a.profile.add_to_photo_album(album_a, &all[..4], None),
        b.profile.add_to_photo_album(album_a, &all[4..6], None)
    );
    x.unwrap();
    y.unwrap();
    b.profile.add_to_photo_album(album_b, &[asset], None).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    b.profile.wait_idle(WAIT).await;
    let members = eventually(WAIT, || {
        let (x, y) = (
            a.profile.photo_album_members(album_a).unwrap(),
            b.profile.photo_album_members(album_a).unwrap(),
        );
        (x == y && x.len() == 6).then_some(x)
    })
    .await
    .expect("membership converges");
    // Reorder: move the last member to the front on A while B appends one.
    let last = *members.last().unwrap();
    let (one, other) = ([last], [all[7]]);
    let (x, y) = tokio::join!(
        a.profile.add_to_photo_album(album_a, &one, Some(members[0])),
        b.profile.add_to_photo_album(album_a, &other, None)
    );
    x.unwrap();
    y.unwrap();
    a.profile.wait_idle(WAIT).await;
    b.profile.wait_idle(WAIT).await;
    let after = eventually(WAIT, || {
        let (x, y) = (
            a.profile.photo_album_members(album_a).unwrap(),
            b.profile.photo_album_members(album_a).unwrap(),
        );
        (x == y && x.len() == 7).then_some(x)
    })
    .await
    .expect("order converges");
    assert_eq!(after[1], last, "moved right after the first member: {after:?}");
    assert_eq!(*after.last().unwrap(), all[7]);
    // Album order and nesting.
    let folder = a.profile.create_photo_album(None, "Trips", true, None).await.unwrap();
    a.profile.move_photo_album(album_b, Some(folder), None).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    b.profile.wait_idle(WAIT).await;
    let top = eventually(WAIT, || {
        let t = b.profile.photo_albums(None).unwrap();
        (t.len() == 2).then_some(t)
    })
    .await
    .expect("albums synchronised");
    assert!(top.iter().any(|e| e.id == folder && e.folder));
    assert_eq!(
        b.profile.photo_albums(Some(folder)).unwrap().iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![album_b]
    );
    assert!(b.profile.photo_asset(asset).unwrap().albums.contains(&album_b));
    // Names may repeat; a folder's deletion lifts its albums to its parent.
    let twin = b.profile.create_photo_album(None, "Trips", false, Some(folder)).await.unwrap();
    b.profile.rename_photo_album(album_a, "PLAINTEXT-ALBUM renamed").await.unwrap();
    b.profile.delete_photo_album(folder).await.unwrap();
    b.profile.wait_idle(WAIT).await;
    a.profile.wait_idle(WAIT).await;
    let top = eventually(WAIT, || {
        let t = a.profile.photo_albums(None).unwrap();
        (t.len() == 3 && t.iter().all(|e| e.id != folder)).then_some(t)
    })
    .await
    .expect("folder deleted, its album lifted");
    assert!(top.iter().any(|e| e.id == album_b));
    assert!(top.iter().any(|e| e.id == twin && e.name == "Trips"));
    assert!(top.iter().any(|e| e.id == album_a && e.name == "PLAINTEXT-ALBUM renamed"));
    assert_eq!(
        a.profile.photo_album_members(album_b).unwrap(),
        vec![asset],
        "the album keeps its photos"
    );

    // --- 7. Trash and restore.
    a.profile.trash_photos(&[clip_asset]).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    eventually(WAIT, || {
        let t = b
            .profile
            .photo_page(
                TimelineFilter { trashed: true, ..TimelineFilter::default() },
                None,
                None,
                10,
            )
            .unwrap();
        (t.len() == 1 && t[0].id == clip_asset).then_some(())
    })
    .await
    .expect("trash synchronised");
    // The drive's own views never show the library: not in the root, not in the drive trash.
    let root = b.profile.list(NodeId::ROOT, tcore_app::ListOptions::default()).unwrap();
    assert!(root.entries.iter().all(|e| e.id != tcore_meta::photo::LIBRARY_ROOT), "{root:?}");
    assert!(b.profile.list_trash(tcore_app::ListOptions::default()).unwrap().entries.is_empty());
    assert!(b.profile.search("original", true, 10).unwrap().is_empty());
    let trashed = b.profile.photo_asset(clip_asset).unwrap();
    assert!(trashed.trashed && trashed.resources.len() == 1);
    b.profile.restore_photos(&[clip_asset]).await.unwrap();
    b.profile.wait_idle(WAIT).await;
    eventually(WAIT, || {
        (a.profile.photo_page(TimelineFilter::default(), None, None, 100).unwrap().len() == 8)
            .then_some(())
    })
    .await
    .expect("restore synchronised");
    let sections = a.profile.photo_sections(Scale::Year, TimelineFilter::default()).unwrap();
    assert_eq!(sections.iter().map(|s| s.count).sum::<u64>(), 8);

    // --- 8. Thumbnails: stored encrypted per asset, readable on the other device; the one of
    // a photo deleted for good is collected, the others stay.
    let keep = all[1];
    let doomed = all[2];
    a.profile.put_photo_thumbnail(keep, b"PLAINTEXT-THUMB keep").await.unwrap();
    a.profile.put_photo_thumbnail(doomed, b"PLAINTEXT-THUMB doomed").await.unwrap();
    a.profile.wait_idle(WAIT).await;
    b.profile.wait_idle(WAIT).await;
    assert_eq!(
        b.profile.photo_thumbnail(keep).await.unwrap().unwrap().bytes,
        b"PLAINTEXT-THUMB keep".to_vec()
    );
    a.profile.trash_photos(&[doomed]).await.unwrap();
    a.profile.delete_photos(&[doomed]).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    b.profile.wait_idle(WAIT).await;
    assert!(b.profile.photo_asset(doomed).is_err());
    let collected = b.profile.collect_thumbnail_garbage_for_tests(Duration::ZERO).await.unwrap();
    assert_eq!(collected, 1, "only the deleted photo's thumbnail");
    assert_eq!(
        a.profile.photo_thumbnail(keep).await.unwrap().unwrap().bytes,
        b"PLAINTEXT-THUMB keep".to_vec()
    );
    assert_eq!(
        b.profile.collect_thumbnail_garbage().await.unwrap(),
        0,
        "nothing older than a week"
    );

    // --- 9. Direct import (foreground app, macOS, Takeout): idempotent, one item per content.
    let pic = content(5_000, 77, b"PLAINTEXT-IMAGE-MARKER");
    let file = b.dir.join("IMG_0042.JPG");
    std::fs::write(&file, &pic).unwrap();
    let d = AssetDraft {
        source_key: Some("takeout:item-42".into()),
        ..draft("unused", ResourceRole::Original, 1_500_000_000_000)
    };
    let first = b.profile.import_photo_resource(&file, d.clone()).await.unwrap();
    let again = b.profile.import_photo_resource(&file, d).await.unwrap();
    assert_eq!(first, again);
    let keyless = b.profile.import_photo_resource(&file, AssetDraft::default()).await.unwrap();
    assert_eq!(
        keyless,
        b.profile.import_photo_resource(&file, AssetDraft::default()).await.unwrap()
    );
    b.profile.wait_idle(WAIT).await;
    a.profile.wait_idle(WAIT).await;
    let imported = eventually(WAIT, || a.profile.open_file(first.1).ok())
        .await
        .expect("imported photo readable on A");
    assert_eq!(imported.read(0, imported.size()).await.unwrap(), pic);
    let pic_digest = tcore_crypto::hash::sha256(&[&pic]);
    let dups = eventually(WAIT, || {
        let d = a.profile.photo_duplicates(&pic_digest).unwrap();
        (d.len() == 2).then_some(d)
    })
    .await
    .expect("both imports share the content digest");
    assert!(dups.contains(&first.0) && dups.contains(&keyless.0));

    // --- 10. Nothing readable on storage or in the server database.
    a.profile.wait_idle(WAIT).await;
    let stored_files = files_below(sshd.root());
    for marker in [
        &b"PLAINTEXT-IMAGE-MARKER"[..],
        b"PLAINTEXT-VIDEO-MARKER",
        b"PLAINTEXT-CAPTION",
        b"PLAINTEXT-ALBUM",
        b"PLAINTEXT-KEYWORD",
        b"PLAINTEXT-THUMB",
        b"library/asset-1",
    ] {
        assert_eq!(
            common::contains(&stored_files, marker),
            None,
            "{}",
            String::from_utf8_lossy(marker)
        );
        assert_eq!(
            common::contains(&files_below(&server.dir), marker),
            None,
            "server: {}",
            String::from_utf8_lossy(marker)
        );
    }
}

/// The importer's confirmation is per asset: an asset whose own changes (folder, facts, file,
/// thumbnail) are accepted is not held back by another photo still pending, and one with any
/// change pending is reported until the server accepted it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_changes_are_reported_per_asset() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let a = device(&server.url(), "pending-a", false).await;
    sign_up(&server, &a, &email(), PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;

    let file = |name: &str, seed: u8| {
        let path = a.dir.join(name);
        std::fs::write(&path, content(20_000, seed, b"PENDING-MARKER")).unwrap();
        path
    };
    // Offline: nothing reaches the server, so the import stays pending.
    a.profile.set_online(false).await;
    let (x, x_res) = a
        .profile
        .import_photo_resource(
            &file("x.jpg", 1),
            draft("pending:x", ResourceRole::Original, 1_600_000_000_000),
        )
        .await
        .unwrap();
    let unrelated = NodeId([9; 16]);
    assert_eq!(
        a.profile.photo_assets_with_pending_changes(&[x, unrelated]).unwrap(),
        std::collections::BTreeSet::from([x])
    );
    a.profile.set_online(true).await;
    a.profile.wait_idle(WAIT).await;
    assert!(a.profile.photo_assets_with_pending_changes(&[x]).unwrap().is_empty());
    assert!(
        a.profile.photo_asset(x).unwrap().resources.iter().any(|r| r.id == x_res && r.uploaded)
    );

    // Only the thumbnail of X pending (an attribute of its resource): X is pending again.
    a.profile.set_online(false).await;
    a.profile.put_photo_thumbnail(x, b"thumb").await.unwrap();
    assert_eq!(
        a.profile.photo_assets_with_pending_changes(&[x]).unwrap(),
        std::collections::BTreeSet::from([x])
    );
    a.profile.set_online(true).await;
    a.profile.wait_idle(WAIT).await;

    // Y pending while X is done: the profile has pending changes, X has none.
    a.profile.set_online(false).await;
    let (y, _) = a
        .profile
        .import_photo_resource(
            &file("y.jpg", 2),
            draft("pending:y", ResourceRole::Original, 1_600_000_001_000),
        )
        .await
        .unwrap();
    assert_eq!(
        a.profile.photo_assets_with_pending_changes(&[x, y]).unwrap(),
        std::collections::BTreeSet::from([y])
    );
    a.profile.set_online(true).await;
    a.profile.wait_idle(WAIT).await;
    assert!(a.profile.photo_assets_with_pending_changes(&[x, y]).unwrap().is_empty());
}

/// Kinds and sizes through the facade (the Videos view lists videos only; a Live Photo is a
/// photo), the per-asset reads that an import's queue must not slow down, and a thumbnail stored
/// on this device readable at once, while its upload still waits for the storage.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kinds_counts_and_local_thumbnails() {
    use tcore_meta::db::photo::MediaSet;
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let proxy = tcore_store::testing::FaultProxy::start(sshd.addr()).await.unwrap();
    let a = device(&server.url(), "kinds-a", false).await;
    sign_up(&server, &a, &email(), PW).await;
    connect(&a, &sshd, Some(proxy.port())).await;
    a.profile.wait_idle(WAIT).await;

    let import = |name: &str, seed: u8, flags: u32, t: i64, size: usize| {
        let path = a.dir.join(name);
        std::fs::write(&path, content(size, seed, b"KIND-MARKER")).unwrap();
        let mut d = draft(&format!("kinds:{name}"), ResourceRole::Original, t);
        d.kind = flags;
        (path, d)
    };
    let mut ids = Vec::new();
    for (name, seed, flags, t, size) in [
        ("photo.heic", 1u8, kind::PHOTO, 1_700_000_000_000i64, 30_000usize),
        ("live.heic", 2, kind::PHOTO | kind::LIVE, 1_700_000_100_000, 20_000),
        ("clip.mov", 3, kind::VIDEO, 1_700_000_200_000, 50_000),
        ("shot.png", 4, kind::PHOTO | kind::SCREENSHOT, 1_700_000_300_000, 10_000),
    ] {
        let (path, d) = import(name, seed, flags, t, size);
        ids.push(a.profile.import_photo_resource(&path, d).await.unwrap().0);
    }
    a.profile.wait_idle(WAIT).await;
    let counts = a.profile.photo_counts(false, false).unwrap();
    assert_eq!(
        (counts.total, counts.photos, counts.videos, counts.live_photos, counts.screenshots),
        (4, 3, 1, 1, 1),
        "{counts:?}"
    );
    assert_eq!(counts.bytes, 110_000);
    assert_eq!(counts.video_bytes, 50_000);
    let videos = a
        .profile
        .photo_page(
            TimelineFilter { media: MediaSet::VIDEOS, ..TimelineFilter::default() },
            None,
            None,
            10,
        )
        .unwrap();
    assert_eq!(videos.iter().map(|r| r.id).collect::<Vec<_>>(), vec![ids[2]]);
    let default_view =
        TimelineFilter { media: MediaSet::of(true, false, true), ..TimelineFilter::default() };
    let rows = a.profile.photo_page(default_view, None, None, 10).unwrap();
    assert_eq!(
        rows.iter().map(|r| r.id).collect::<Vec<_>>(),
        vec![ids[2], ids[1], ids[0]],
        "screenshots hidden, newest first"
    );
    let sections = a
        .profile
        .photo_sections(
            Scale::Year,
            TimelineFilter { media: MediaSet::VIDEOS, ..TimelineFilter::default() },
        )
        .unwrap();
    assert_eq!(sections.iter().map(|s| (s.count, s.videos)).collect::<Vec<_>>(), vec![(1, 1)]);

    // An import's queue (ops waiting for the server) does not slow the reads of one asset.
    a.profile.set_online(false).await;
    for i in 0..150u8 {
        let (path, d) = import(
            &format!("queued-{i}.jpg"),
            i,
            kind::PHOTO,
            1_600_000_000_000 + i64::from(i),
            2_000,
        );
        a.profile.import_photo_resource(&path, d).await.unwrap();
    }
    let t0 = std::time::Instant::now();
    for _ in 0..20 {
        a.profile.photo_asset(ids[0]).unwrap();
        a.profile.photo_assets_with_pending_changes(&ids).unwrap();
    }
    let per = t0.elapsed() / 20;
    println!("per-asset reads with 150 photos queued: {per:?}");
    assert!(per < Duration::from_millis(250), "{per:?}");
    a.profile.set_online(true).await;
    a.profile.wait_idle(WAIT).await;

    // A thumbnail stored here is readable at once, from this device, while the storage is
    // silent (its upload waits): no round trip to show a photo just imported.
    proxy.stall_all();
    let p = a.profile.clone();
    let photo = ids[0];
    let storing = tokio::spawn(async move { p.put_photo_thumbnail(photo, b"LOCAL-THUMB").await });
    let started = std::time::Instant::now();
    let mut local = None;
    while local.is_none() && started.elapsed() < Duration::from_secs(5) {
        if let Ok(Ok(Some(t))) =
            tokio::time::timeout(Duration::from_secs(2), a.profile.photo_thumbnail(photo)).await
        {
            local = Some(t.bytes);
        } else {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    println!("thumbnail readable here {:?} after it was handed over", started.elapsed());
    assert_eq!(
        local.as_deref(),
        Some(&b"LOCAL-THUMB"[..]),
        "served from this device while the upload waits"
    );
    assert!(!storing.is_finished(), "the upload is still waiting for the silent storage");
    storing.abort();
}

/// Several resources in one role (`docs/format/photos.md` §2): parts that share the catch-all
/// role are all kept under names of their own; a re-edit replaces the edit before it; identical
/// content is a no-op and a replaced edit imported again stays replaced; originals are never
/// replaced by an import.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resources_sharing_a_role() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let a = device(&server.url(), "roles-a", false).await;
    sign_up(&server, &a, &email(), PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;

    let file = |name: &str, seed: u8| {
        let path = a.dir.join(name);
        std::fs::write(&path, content(9_000, seed, b"ROLE-MARKER")).unwrap();
        path
    };
    let part = |role: ResourceRole| draft("roles:IMG_0007", role, 1_650_000_000_000);
    let roles_of = |asset: NodeId| {
        let mut v: Vec<(ResourceRole, NodeId)> = a
            .profile
            .photo_asset(asset)
            .unwrap()
            .resources
            .iter()
            .map(|r| (r.role, r.id))
            .collect();
        v.sort();
        v
    };
    let (asset, original) = a
        .profile
        .import_photo_resource(&file("o.heic", 1), part(ResourceRole::Original))
        .await
        .unwrap();

    // An edited Live Photo's two adjustment bases: both `Other`, different content, both kept.
    let (_, base_photo) = a
        .profile
        .import_photo_resource(&file("base.heic", 2), part(ResourceRole::Other))
        .await
        .unwrap();
    let (_, base_video) = a
        .profile
        .import_photo_resource(&file("base.mov", 3), part(ResourceRole::Other))
        .await
        .unwrap();
    assert_ne!(base_photo, base_video);
    // The same content again: the same resource, nothing new.
    assert_eq!(
        a.profile
            .import_photo_resource(&file("base-again.heic", 2), part(ResourceRole::Other))
            .await
            .unwrap()
            .1,
        base_photo
    );
    let others: Vec<NodeId> =
        roles_of(asset).into_iter().filter(|r| r.0 == ResourceRole::Other).map(|r| r.1).collect();
    assert_eq!(others.len(), 2);

    // An edit, then a re-edit: the newer edited rendition and adjustment data replace the older.
    let (_, edit1) = a
        .profile
        .import_photo_resource(&file("e1.jpg", 4), part(ResourceRole::Edited))
        .await
        .unwrap();
    let (_, adj1) = a
        .profile
        .import_photo_resource(&file("a1.plist", 5), part(ResourceRole::Adjustments))
        .await
        .unwrap();
    let (_, edit2) = a
        .profile
        .import_photo_resource(&file("e2.jpg", 6), part(ResourceRole::Edited))
        .await
        .unwrap();
    let (_, adj2) = a
        .profile
        .import_photo_resource(&file("a2.plist", 7), part(ResourceRole::Adjustments))
        .await
        .unwrap();
    assert_ne!(edit1, edit2);
    let kept: Vec<NodeId> =
        roles_of(asset).into_iter().filter(|r| r.0 == ResourceRole::Edited).map(|r| r.1).collect();
    assert_eq!(kept, vec![edit2], "the re-edit replaced the edit");
    let adjustments: Vec<NodeId> = roles_of(asset)
        .into_iter()
        .filter(|r| r.0 == ResourceRole::Adjustments)
        .map(|r| r.1)
        .collect();
    assert_eq!(adjustments, vec![adj2]);
    // Importing the replaced edit again (a re-run) does not bring it back: the answer is the edit
    // the asset keeps (an importer confirms that one); the current one is a no-op.
    assert_eq!(
        a.profile
            .import_photo_resource(&file("e1-again.jpg", 4), part(ResourceRole::Edited))
            .await
            .unwrap()
            .1,
        edit2
    );
    assert_eq!(
        a.profile
            .import_photo_resource(&file("e2-again.jpg", 6), part(ResourceRole::Edited))
            .await
            .unwrap()
            .1,
        edit2
    );
    assert_eq!(
        a.profile
            .import_photo_resource(&file("a1-again.plist", 5), part(ResourceRole::Adjustments))
            .await
            .unwrap()
            .1,
        adj2
    );
    assert_ne!(adj1, adj2);
    // A second original (different content) is kept beside the first: an import never deletes one.
    let (_, original2) = a
        .profile
        .import_photo_resource(&file("o2.heic", 8), part(ResourceRole::Original))
        .await
        .unwrap();

    a.profile.wait_idle(WAIT).await;
    let mut expected = vec![
        (ResourceRole::Original, original),
        (ResourceRole::Original, original2),
        (ResourceRole::Edited, edit2),
        (ResourceRole::Adjustments, adj2),
        (ResourceRole::Other, base_photo),
        (ResourceRole::Other, base_video),
    ];
    expected.sort();
    assert_eq!(roles_of(asset), expected, "as accepted by the server");
    assert!(a.profile.photo_assets_with_pending_changes(&[asset]).unwrap().is_empty());
    // The asset's size counts what it holds now (the replaced edit is gone).
    let counts = a.profile.photo_counts(false, false).unwrap();
    assert_eq!((counts.total, counts.bytes), (1, 6 * 9_000));
}

/// Whether the profile is ready within a while (it reads the storage's checkpoints once after it
/// opens).
async fn ready(p: &tcore_app::Profile) -> bool {
    for _ in 0..300 {
        if p.photo_library_ready().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// An importer recognises photos already in the library from their source key alone: the asset
/// derived from it, its resources and whether each is uploaded, a page at a time, also on a
/// second device right after it signed in (once it has caught up).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn asset_states_recognise_what_the_library_has() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let mail = email();
    let a = device(&server.url(), "states-a", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;
    assert!(ready(&a.profile).await);

    let path = a.dir.join("x.heic");
    std::fs::write(&path, content(20_000, 3, b"STATES-MARKER")).unwrap();
    let (x, x_res) = a
        .profile
        .import_photo_resource(&path, draft("icloud:x", ResourceRole::Original, 1_600_000_000_000))
        .await
        .unwrap();
    assert_eq!(
        x,
        tcore_meta::photo::asset_for_source("icloud:x"),
        "the asset follows from the source key"
    );
    let missing = tcore_meta::photo::asset_for_source("icloud:never-imported");
    a.profile.wait_idle(WAIT).await;

    let states = a.profile.photo_asset_states(&[x, missing]).unwrap();
    assert_eq!(states.len(), 1, "only what the library has");
    let s = &states[0];
    assert_eq!(s.id, x);
    assert!(!s.trashed && !s.pending);
    assert!(s.resources.iter().any(|r| r.id == x_res
        && r.role == ResourceRole::Original
        && r.size == Some(20_000)
        && r.uploaded));

    // A second device of the account sees it too once it has caught up.
    let b = device(&server.url(), "states-b", false).await;
    b.profile.sign_in(&mail, PW.into(), "Mac B").await.unwrap();
    assert!(ready(&b.profile).await, "caught up after the sign-in");
    let seen = b.profile.photo_asset_states(&[x]).unwrap();
    assert!(
        seen.first().is_some_and(|s| s.resources.iter().any(|r| r.id == x_res && r.uploaded)),
        "{seen:?}"
    );

    // In the trash: reported as such.
    a.profile.trash_photos(&[x]).await.unwrap();
    assert!(a.profile.photo_asset_states(&[x]).unwrap().first().is_some_and(|s| s.trashed));
    a.profile.shutdown().await;
    b.profile.shutdown().await;
}

/// A photo hidden on its source is imported hidden: out of the timeline and its counts, in the
/// Hidden part; importing it again changes nothing, and a later resource of an existing asset
/// does not override what the person set in the library.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hidden_photos_import_hidden() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let a = device(&server.url(), "hidden-a", false).await;
    sign_up(&server, &a, &email(), PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;

    let visible_file = a.dir.join("v.heic");
    std::fs::write(&visible_file, content(9_000, 4, b"VISIBLE")).unwrap();
    let hidden_file = a.dir.join("h.heic");
    std::fs::write(&hidden_file, content(9_000, 5, b"HIDDEN")).unwrap();
    let (v, _) = a
        .profile
        .import_photo_resource(
            &visible_file,
            draft("icloud:v", ResourceRole::Original, 1_600_000_000_000),
        )
        .await
        .unwrap();
    let hidden_draft =
        AssetDraft { hidden: true, ..draft("icloud:h", ResourceRole::Original, 1_600_000_100_000) };
    let (h, h_res) =
        a.profile.import_photo_resource(&hidden_file, hidden_draft.clone()).await.unwrap();
    assert!(a.profile.photo_asset(h).unwrap().hidden);
    assert!(!a.profile.photo_asset(v).unwrap().hidden);
    a.profile.wait_idle(WAIT).await;

    let timeline: Vec<NodeId> = a
        .profile
        .photo_page(TimelineFilter::default(), None, None, 100)
        .unwrap()
        .iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(timeline, vec![v], "hidden photos stay out of the timeline");
    let hidden_view = TimelineFilter { hidden: true, ..TimelineFilter::default() };
    let hidden: Vec<NodeId> =
        a.profile.photo_page(hidden_view, None, None, 100).unwrap().iter().map(|r| r.id).collect();
    assert_eq!(hidden, vec![h]);
    assert_eq!(a.profile.photo_counts(false, false).unwrap().total, 1);
    assert_eq!(a.profile.photo_counts(false, true).unwrap().total, 1);

    // Again: the same ids, nothing new.
    assert_eq!(
        a.profile.import_photo_resource(&hidden_file, hidden_draft).await.unwrap(),
        (h, h_res)
    );
    // Shown by the person; a later part of the photo (still hidden on the source) keeps it shown.
    a.profile.set_photo_hidden(h, false).await.unwrap();
    let edit = a.dir.join("h-edit.heic");
    std::fs::write(&edit, content(7_000, 6, b"HIDDEN-EDIT")).unwrap();
    let edit_draft =
        AssetDraft { hidden: true, ..draft("icloud:h", ResourceRole::Edited, 1_600_000_100_000) };
    a.profile.import_photo_resource(&edit, edit_draft).await.unwrap();
    assert!(!a.profile.photo_asset(h).unwrap().hidden);
    a.profile.shutdown().await;
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = tcore_crypto::hash::Sha256Hasher::new();
    h.update(bytes);
    h.finalize()
}

/// A library made by cores that named a resource after its role only ("original",
/// "live-video"), as before resources were named `<role>-<id>`, imported again from a fresh
/// ledger on a fresh device of the account (a new container): the parts are recognised, every
/// identical part is a no-op (the same ids, nothing to send), whatever its name or id scheme;
/// a part deleted for good answers with what the asset keeps in its role.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn libraries_with_role_named_resources() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let mail = email();
    let a = device(&server.url(), "rolenamed-a", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;
    let file = |name: &str, seed: u8, n: usize| {
        let path = a.dir.join(name);
        std::fs::write(&path, content(n, seed, b"ROLE-NAMED")).unwrap();
        path
    };
    let still = file("still.heic", 1, 20_000);
    let video = file("video.mov", 2, 30_000);
    let plain = file("plain.heic", 3, 25_000);
    let adopted = file("adopted.mov", 4, 28_000);
    let live_draft = |key: &str, role| AssetDraft {
        kind: kind::PHOTO | kind::LIVE,
        ..draft(key, role, 1_600_000_000_000)
    };
    let old = |path: &std::path::PathBuf, d: AssetDraft, other_id: bool| {
        let p = a.profile.clone();
        let path = path.clone();
        async move {
            p.import_photo_resource_with_role_name_for_tests(&path, d, other_id).await.unwrap()
        }
    };
    let (live, still_id) =
        old(&still, live_draft("icloud:live", ResourceRole::Original), false).await;
    let (_, video_id) =
        old(&video, live_draft("icloud:live", ResourceRole::LiveVideo), false).await;
    let (photo, plain_id) =
        old(&plain, draft("icloud:plain", ResourceRole::Original, 1_600_000_001_000), false).await;
    // A paired video under an id of another scheme (as adopted from a gateway upload).
    let (other, _) = old(&still, live_draft("icloud:other", ResourceRole::Original), false).await;
    let (_, adopted_id) =
        old(&adopted, live_draft("icloud:other", ResourceRole::LiveVideo), true).await;
    assert_ne!(
        adopted_id,
        tcore_meta::photo::resource_for_import(
            other,
            ResourceRole::LiveVideo,
            &sha256(&std::fs::read(&adopted).unwrap())
        )
    );
    a.profile.wait_idle(WAIT).await;

    // A fresh device of the account (the importer's new container) catches up.
    let b = device(&server.url(), "rolenamed-b", false).await;
    b.profile.sign_in(&mail, PW.into(), "Mac B").await.unwrap();
    assert!(ready(&b.profile).await);
    let states = b.profile.photo_asset_states(&[live, photo, other]).unwrap();
    let parts = |id| {
        states
            .iter()
            .find(|s| s.id == id)
            .unwrap()
            .resources
            .iter()
            .map(|r| (r.id, r.role, r.size, r.uploaded))
            .collect::<Vec<_>>()
    };
    assert!(
        parts(live).contains(&(still_id, ResourceRole::Original, Some(20_000), true)),
        "{:?}",
        parts(live)
    );
    assert!(
        parts(live).contains(&(video_id, ResourceRole::LiveVideo, Some(30_000), true)),
        "{:?}",
        parts(live)
    );
    assert!(
        parts(other).contains(&(adopted_id, ResourceRole::LiveVideo, Some(28_000), true)),
        "{:?}",
        parts(other)
    );

    // Every part imported again (identical content): the same ids, nothing to send.
    let again = |path: &std::path::PathBuf, d: AssetDraft| {
        let p = b.profile.clone();
        let src = b.dir.join(path.file_name().unwrap());
        std::fs::copy(path, &src).unwrap();
        async move { p.import_photo_resource(&src, d).await.unwrap() }
    };
    assert_eq!(
        again(&still, live_draft("icloud:live", ResourceRole::Original)).await,
        (live, still_id)
    );
    assert_eq!(
        again(&video, live_draft("icloud:live", ResourceRole::LiveVideo)).await,
        (live, video_id)
    );
    assert_eq!(
        again(&plain, draft("icloud:plain", ResourceRole::Original, 1_600_000_001_000)).await,
        (photo, plain_id)
    );
    assert_eq!(
        again(&adopted, live_draft("icloud:other", ResourceRole::LiveVideo)).await,
        (other, adopted_id),
        "the same content under another id"
    );
    assert!(
        b.profile.photo_assets_with_pending_changes(&[live, photo, other]).unwrap().is_empty(),
        "nothing to send"
    );
    assert_eq!(b.profile.photo_asset(live).unwrap().resources.len(), 2);

    // A different paired video (another export): kept beside the first (paired videos are not
    // replaced), under its own name — no clash with the role-named one.
    let other_video = file("video2.mov", 9, 30_500);
    let (_, second) = again(&other_video, live_draft("icloud:live", ResourceRole::LiveVideo)).await;
    assert_ne!(second, video_id);
    assert_eq!(b.profile.photo_asset(live).unwrap().resources.len(), 3);

    // An edit replaced by a newer one, imported again: stays deleted; the answer is the newer edit.
    let edit1 = file("edit1.heic", 5, 21_000);
    let edit2 = file("edit2.heic", 6, 22_000);
    let (_, e1) = again(&edit1, live_draft("icloud:live", ResourceRole::Edited)).await;
    let (_, e2) = again(&edit2, live_draft("icloud:live", ResourceRole::Edited)).await;
    b.profile.wait_idle(WAIT).await;
    assert_ne!(e1, e2);
    assert_eq!(
        again(&edit1, live_draft("icloud:live", ResourceRole::Edited)).await,
        (live, e2),
        "what the asset keeps in the role"
    );
    let roles = b
        .profile
        .photo_asset(live)
        .unwrap()
        .resources
        .iter()
        .filter(|r| r.role == ResourceRole::Edited)
        .map(|r| r.id)
        .collect::<Vec<_>>();
    assert_eq!(roles, vec![e2]);
    a.profile.shutdown().await;
    b.profile.shutdown().await;
}
