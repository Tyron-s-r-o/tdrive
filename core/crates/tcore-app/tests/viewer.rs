// SPDX-License-Identifier: Apache-2.0
//! Viewer profiles (META-MODEL §11): a read-only device on the
//! real server and the local test sshd. It reads the account like any device, refuses every
//! change, leaves the storage byte-identical, survives the loss of its local database without
//! signing in again, treats vanished content as "not found", stops storage access after 24 h
//! without the server and wipes itself when the account removes it.

#![allow(
    missing_docs,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::unwrap_used,
    reason = "test"
)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::{Device, TestServer, connect, content, device, email, eventually, sign_up, sshd};
use tcore_app::{
    AccountState, AppError, AssetDraft, MemorySecretStore, NodeId, Profile, ProfileConfig,
    ProfileRole, SecretStore, ShareKind, ShareRequest, StorageLocation,
};
use tcore_meta::db::photo::{Scale, TimelineFilter};
use tcore_meta::photo::{CaptureTime, ResourceRole, TimeSource, kind};

const PW: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(90);

fn viewer_config(url: &str) -> ProfileConfig {
    let mut c = common::config(url, false);
    c.role = ProfileRole::Viewer;
    c
}

async fn open_viewer(url: &str, dir: &Path, secrets: &Arc<dyn SecretStore>) -> Profile {
    Profile::open(dir, viewer_config(url), Arc::clone(secrets)).await.unwrap()
}

/// A viewer device signed in to the account of `mail`.
async fn viewer(url: &str, tag: &str, mail: &str) -> Device {
    let dir = common::scratch(tag);
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
    let profile = open_viewer(url, &dir, &secrets).await;
    let state = profile.sign_in(mail, PW.into(), "Living room TV").await.unwrap();
    assert_eq!(state, AccountState::Ready);
    Device { profile, dir, secrets }
}

/// The drive's directory on the test sshd.
fn drive_root(sshd: &tcore_store::testing::LocalSshd) -> PathBuf {
    std::fs::canonicalize(sshd.root()).unwrap().join("drive")
}

/// Every file below `root` with its size, modification time and content digest.
fn listing(root: &Path) -> Vec<(String, u64, std::time::SystemTime, [u8; 32])> {
    let mut out: Vec<_> = common::files_below(root)
        .into_iter()
        .map(|p| {
            let meta = std::fs::metadata(&p).unwrap();
            let bytes = std::fs::read(&p).unwrap();
            (
                p.strip_prefix(root).unwrap().to_string_lossy().into_owned(),
                meta.len(),
                meta.modified().unwrap(),
                tcore_crypto::hash::sha256(&[&bytes]),
            )
        })
        .collect();
    out.sort();
    out
}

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

/// Imports `n` photos on `d` (20 kB each: several content segments) with thumbnails.
async fn import_photos(d: &Device, n: usize, seed: u8) -> Vec<(NodeId, NodeId, Vec<u8>)> {
    let mut out = Vec::new();
    for i in 0..n {
        let bytes = content(20_000 + i * 101, seed.wrapping_add(i as u8), b"PLAINTEXT-PHOTO");
        let file = d.dir.join(format!("IMG_{seed}_{i}.HEIC"));
        std::fs::write(&file, &bytes).unwrap();
        let (asset, resource) = d
            .profile
            .import_photo_resource(
                &file,
                draft(&format!("library/{seed}-{i}"), 1_700_000_000_000 + i as i64 * 86_400_000),
            )
            .await
            .unwrap();
        d.profile
            .put_photo_thumbnail(asset, format!("PLAINTEXT-THUMB {seed}-{i}").as_bytes())
            .await
            .unwrap();
        out.push((asset, resource, bytes));
    }
    d.profile.wait_idle(WAIT).await;
    out
}

fn favourites() -> TimelineFilter {
    TimelineFilter { favorites_only: true, ..TimelineFilter::default() }
}

fn ids(d: &Device, filter: TimelineFilter) -> Vec<NodeId> {
    d.profile.photo_page(filter, None, None, 100).unwrap().into_iter().map(|r| r.id).collect()
}

/// What a library looks like from a device, for comparisons.
#[derive(Debug, PartialEq, Eq)]
struct Library {
    counts: tcore_app::PhotoCounts,
    sections: Vec<(i32, u64)>,
    all: Vec<NodeId>,
    favourites: Vec<NodeId>,
    albums: Vec<(NodeId, String, Vec<NodeId>)>,
}

fn library(d: &Device) -> Library {
    Library {
        counts: d.profile.photo_counts(false, false).unwrap(),
        sections: d
            .profile
            .photo_sections(Scale::Day, TimelineFilter::default())
            .unwrap()
            .into_iter()
            .map(|s| (s.key, s.count))
            .collect(),
        all: ids(d, TimelineFilter::default()),
        favourites: ids(d, favourites()),
        albums: d
            .profile
            .photo_albums(None)
            .unwrap()
            .into_iter()
            .map(|a| (a.id, a.name.clone(), d.profile.photo_album_members(a.id).unwrap()))
            .collect(),
    }
}

/// Waits until `d` shows `expected`.
async fn shows(d: &Device, expected: &Library) {
    let ok = eventually(WAIT, || (library(d) == *expected).then_some(())).await;
    assert!(ok.is_some(), "library differs: {:?}\nexpected {expected:?}", library(d));
}

/// Shuts `d` down and releases its directory (the profile lock goes with the profile).
async fn close(d: Device) -> (PathBuf, Arc<dyn SecretStore>) {
    d.profile.shutdown().await;
    let Device { profile, dir, secrets } = d;
    drop(profile);
    (dir, secrets)
}

fn read_only<T: std::fmt::Debug>(what: &str, r: Result<T, AppError>) {
    match r {
        Err(AppError::ReadOnlyProfile) => {}
        other => panic!("{what}: expected ReadOnlyProfile, got {other:?}"),
    }
}

/// Behaviours 4, 5 and 9: the viewer reads A's library exactly, refuses every change (and
/// changes nothing), leaves the storage byte-identical over its whole session including sign-out,
/// and its role is fixed per profile directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn viewer_reads_refuses_and_writes_nothing() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let url = server.url();
    let mail = email();
    let a = device(&url, "va", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    a.profile.set_photo_auto_adopt(false, Duration::ZERO);
    let photos = import_photos(&a, 3, 1).await;
    let (p0, p1, p2) = (photos[0].0, photos[1].0, photos[2].0);
    a.profile.set_photo_favorite(p1, true).await.unwrap();
    let album = a.profile.create_photo_album(None, "Trip", false, None).await.unwrap();
    a.profile.add_to_photo_album(album, &[p0, p2], None).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    let expected = library(&a);
    assert_eq!(expected.all.len(), 3);
    assert_eq!(expected.favourites, vec![p1]);
    assert_eq!(expected.albums.len(), 1);
    // A stops: from here on the storage only changes if the viewer writes.
    let (a_dir, a_secrets) = close(a).await;
    let root = drive_root(&sshd);
    let before = listing(&root);

    // --- 4. The viewer signs in with e-mail and password and reads the same library.
    let v = viewer(&url, "vv", &mail).await;
    shows(&v, &expected).await;
    let mut ready = false;
    for _ in 0..600 {
        if v.profile.photo_library_ready().await {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "the viewer caught up and verified the checkpoints");
    for (i, (asset, resource, bytes)) in photos.iter().enumerate() {
        let thumb = v.profile.photo_thumbnail(*asset).await.unwrap().expect("thumbnail");
        assert_eq!(thumb.bytes, format!("PLAINTEXT-THUMB 1-{i}").into_bytes());
        let reader = v.profile.open_file(*resource).unwrap();
        assert_eq!(&reader.read(0, reader.size()).await.unwrap(), bytes);
    }
    let detail = v.profile.photo_asset(p0).unwrap();
    assert_eq!(detail.albums, vec![album]);

    // --- 5. Every changing call is refused and changes nothing.
    let file = v.dir.join("new.heic");
    std::fs::write(&file, content(5_000, 9, b"x")).unwrap();
    let res0 = photos[0].1;
    let folder = NodeId::ROOT;
    let p = &v.profile;
    read_only("sign_up_start", p.sign_up_start("x@example.org").await);
    read_only(
        "sign_up_finish",
        p.sign_up_finish("x@example.org", "12345678", PW.into(), "TV").await,
    );
    read_only("recovery_start", p.recovery_start(&mail).await);
    read_only("recover", p.recover(&mail, "12345678", "words", PW.into(), "TV").await);
    read_only(
        "change_password",
        p.change_password(PW.into(), "new password here".into(), false).await,
    );
    read_only("remove_device", p.remove_device(tcore_app::DeviceId([1; 16])).await);
    read_only("sign_out_other_devices", p.sign_out_other_devices().await);
    read_only("sign_out_everywhere", p.sign_out_everywhere(true).await);
    read_only("delete_account", p.delete_account(PW.into()).await);
    read_only("export_account", p.export_account(&v.dir.join("export.json")).await);
    read_only("replace_recovery_phrase", p.replace_recovery_phrase(PW.into()).await);
    read_only(
        "enable_photo_gateway_on_storage",
        p.enable_photo_gateway_on_storage(PW.into()).await,
    );
    read_only("verify_photo_gateway", p.verify_photo_gateway().await);
    read_only("disable_photo_gateway", p.disable_photo_gateway().await);
    read_only(
        "create_upload_token",
        p.create_upload_token(&tcore_app::UploadTokenRequest::default()).await,
    );
    let loc =
        StorageLocation { host: "127.0.0.1".into(), port: 22, user: "u".into(), root: "r".into() };
    read_only("connect_storage", p.connect_storage(loc, "SHA256:x", None).await);
    read_only("test_connection", p.test_connection().await);
    read_only("claim_managed_storage", p.claim_managed_storage("code").await);
    read_only("create_folder", p.create_folder(folder, "x").await);
    read_only("rename", p.rename(res0, "x").await);
    read_only("move_item", p.move_item(res0, folder, None).await);
    read_only("trash", p.trash(res0).await);
    read_only("restore", p.restore(res0).await);
    read_only("delete_permanently", p.delete_permanently(res0).await);
    read_only("empty_trash", p.empty_trash().await);
    read_only("import_file", p.import_file(folder, &file, None).await);
    read_only("import_bytes", p.import_bytes(folder, "x.txt", b"x".to_vec(), 1).await);
    read_only("update_file", p.update_file(res0, &file).await);
    read_only("replace_file", p.replace_file(res0, &file, None, None).await);
    read_only("put_thumbnail", p.put_thumbnail(res0, b"t").await);
    read_only("import_photo_resource", p.import_photo_resource(&file, draft("library/v", 1)).await);
    read_only("set_photo_favorite", p.set_photo_favorite(p0, true).await);
    read_only("set_photo_hidden", p.set_photo_hidden(p0, true).await);
    read_only("set_photo_caption", p.set_photo_caption(p0, Some("c")).await);
    read_only("set_photo_keywords", p.set_photo_keywords(p0, &["k".into()]).await);
    read_only("set_photo_capture_time", p.set_photo_capture_time(p0, 1, None).await);
    read_only("trash_photos", p.trash_photos(&[p0]).await);
    read_only("restore_photos", p.restore_photos(&[p0]).await);
    read_only("delete_photos", p.delete_photos(&[p0]).await);
    read_only("create_photo_album", p.create_photo_album(None, "x", false, None).await);
    read_only("rename_photo_album", p.rename_photo_album(album, "x").await);
    read_only("move_photo_album", p.move_photo_album(album, None, None).await);
    read_only("delete_photo_album", p.delete_photo_album(album).await);
    read_only("add_to_photo_album", p.add_to_photo_album(album, &[p1], None).await);
    read_only("remove_from_photo_album", p.remove_from_photo_album(album, &[p0]).await);
    read_only("put_photo_thumbnail", p.put_photo_thumbnail(p0, b"t").await);
    read_only("adopt_pending", p.adopt_pending().await);
    read_only("note_photo_adoptions", p.note_photo_adoptions(Vec::new(), true).await);
    read_only("discard_upload", p.discard_upload(tcore_app::UploadId([1; 16]), None).await);
    read_only("collect_thumbnail_garbage", p.collect_thumbnail_garbage().await);
    read_only(
        "collect_thumbnail_garbage_for_tests",
        p.collect_thumbnail_garbage_for_tests(Duration::ZERO).await,
    );
    let share = ShareRequest { kind: ShareKind::Photos, title: None, expires_at: 0, items: vec![] };
    read_only("create_share", p.create_share(share, None, &tcore_app::CallCancel::new()).await);
    read_only("revoke_share", p.revoke_share(&[1; 16]).await);
    read_only("extend_share", p.extend_share(&[1; 16], 0, None).await);
    read_only("clean_up_shares", p.clean_up_shares().await);
    read_only("set_up_share_reader", p.set_up_share_reader(None).await);
    read_only("remove_share_reader", p.remove_share_reader().await);
    assert_eq!(v.profile.status().pending_changes, 0, "nothing recorded");
    assert_eq!(v.profile.status().pending_uploads, 0);
    shows(&v, &expected).await;

    // Allowed: reads, the device list, renaming itself (server only).
    let devices = v.profile.devices().await.unwrap();
    assert_eq!(devices.len(), 2);
    v.profile.rename_this_device("Bedroom TV").await.unwrap();
    assert!(v.profile.photo_gateway().await.is_ok());
    assert!(v.profile.list_shares().await.is_ok());

    // Many checkpoint and snapshot intervals later the storage is still untouched.
    tokio::time::sleep(Duration::from_secs(2)).await;
    v.profile.wait_idle(WAIT).await;
    assert_eq!(listing(&root), before, "the viewer wrote nothing to the storage");

    // --- 9. The role is fixed per profile directory.
    let (v_dir, v_secrets) = close(v).await;
    let as_full = Profile::open(&v_dir, common::config(&url, false), Arc::clone(&v_secrets)).await;
    assert_eq!(as_full.unwrap_err(), AppError::Rejected("profile role mismatch".into()));
    let a_as_viewer = Profile::open(&a_dir, viewer_config(&url), Arc::clone(&a_secrets)).await;
    assert_eq!(a_as_viewer.unwrap_err(), AppError::Rejected("profile role mismatch".into()));
    let v2 = open_viewer(&url, &v_dir, &v_secrets).await;
    let v2 = Device { profile: v2, dir: v_dir.clone(), secrets: Arc::clone(&v_secrets) };
    shows(&v2, &expected).await;

    // Sign-out is allowed and writes no retired checkpoint (the viewer never had one).
    v2.profile.sign_out(false).await.unwrap();
    assert_eq!(v2.profile.status().account, AccountState::SignedOut);
    assert_eq!(listing(&root), before, "sign-out wrote nothing to the storage");
    // A (full) still opens as before and sees its library.
    drop(v2);
    let a2 =
        Profile::open(&a_dir, common::config(&url, false), Arc::clone(&a_secrets)).await.unwrap();
    let a2 = Device { profile: a2, dir: a_dir.clone(), secrets: Arc::clone(&a_secrets) };
    shows(&a2, &expected).await;
    a2.profile.shutdown().await;
}

/// Behaviours 6 and 7: tvOS purges the viewer's local files (database, floors file,
/// thumbnails, staging) but not its secrets: it reopens under the same device id without
/// signing in, with the floors from the secret store before any server answer, catches up
/// without a halt and follows A's later changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn viewer_survives_a_purge() {
    let Some(sshd) = sshd() else { return };
    let mut server = TestServer::start().await;
    let url = server.url();
    let mail = email();
    let a = device(&url, "pa", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    a.profile.set_photo_auto_adopt(false, Duration::ZERO);
    let photos = import_photos(&a, 2, 2).await;
    let expected = library(&a);

    let v = viewer(&url, "pv", &mail).await;
    shows(&v, &expected).await;
    v.profile.wait_idle(WAIT).await;
    let identity = v.profile.identity().unwrap();
    let floors = v.profile.floors_for_tests();
    assert!(floors.0 > 0, "floors recorded: {floors:?}");
    // Let the floors reach the secret store (saved with the profile's periodic work).
    let mirrored = eventually(WAIT, || v.secrets.get("floors").unwrap()).await;
    assert!(mirrored.is_some(), "a viewer mirrors its floors in the secret store");
    let (v_dir, v_secrets) = close(v).await;

    // --- The purge: everything local but the secrets.
    for f in ["profile.sqlite3", "profile.sqlite3-wal", "profile.sqlite3-shm", "floors.bin"] {
        let _ = std::fs::remove_file(v_dir.join(f));
    }
    let _ = std::fs::remove_dir_all(v_dir.join("thumbs"));
    let _ = std::fs::remove_dir_all(v_dir.join("staging"));
    assert!(!v_dir.join("profile.sqlite3").exists());

    // Reopened while the server is down: the floors come back before any server answer.
    server.stop().await;
    let reopened = open_viewer(&url, &v_dir, &v_secrets).await;
    let again = reopened.floors_for_tests();
    assert!(
        again.0 >= floors.0 && again.1 >= floors.1 && again.2 >= floors.2 && again.3 >= floors.3,
        "floors after the purge {again:?} below {floors:?}"
    );
    assert_eq!(reopened.identity(), Some(identity), "same device id, no new sign-in");
    server.restart().await;
    reopened.sync_now();
    let v = Device { profile: reopened, dir: v_dir.clone(), secrets: Arc::clone(&v_secrets) };
    shows(&v, &expected).await;
    let st = v.profile.wait_idle(WAIT).await;
    assert!(st.problems.is_empty(), "no halt, no rolled-back state: {:?}", st.problems);
    assert_eq!(v.profile.identity(), Some(identity));
    let thumb = v.profile.photo_thumbnail(photos[0].0).await.unwrap().expect("thumbnail");
    assert_eq!(thumb.bytes, b"PLAINTEXT-THUMB 2-0".to_vec());

    // A change A makes afterwards appears on the viewer.
    a.profile.set_photo_favorite(photos[1].0, true).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    shows(&v, &library(&a)).await;
    assert_eq!(ids(&v, favourites()), vec![photos[1].0]);
    let st = v.profile.status();
    assert!(st.problems.is_empty(), "{:?}", st.problems);
    v.profile.shutdown().await;
    a.profile.shutdown().await;
}

/// Behaviour 8: content collected while the viewer was away reads as "not found", never as a
/// halt; a missing thumbnail is no thumbnail; once caught up the asset is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn viewer_treats_vanished_content_as_not_found() {
    let Some(sshd) = sshd() else { return };
    let mut server = TestServer::start().await;
    let url = server.url();
    let mail = email();
    let a = device(&url, "ga", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    a.profile.set_photo_auto_adopt(false, Duration::ZERO);
    let root = drive_root(&sshd);
    let thumbs_before: Vec<PathBuf> = common::files_below(&root.join("thumbs"));
    let photos = import_photos(&a, 2, 3).await;
    let (doomed, doomed_res) = (photos[0].0, photos[0].1);
    let kept = photos[1].0;
    let v = viewer(&url, "gv", &mail).await;
    shows(&v, &library(&a)).await;
    v.profile.wait_idle(WAIT).await;
    let (v_dir, v_secrets) = close(v).await;

    // A deletes a photo for good and its content is collected (minimum age 0).
    let blobs_before = common::files_below(&root.join("blobs"));
    a.profile.trash_photos(&[doomed]).await.unwrap();
    a.profile.delete_photos(&[doomed]).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    let collected = eventually(WAIT, || {
        let now = common::files_below(&root.join("blobs"));
        (blobs_before.iter().filter(|p| !now.contains(p)).count() >= 5).then_some(())
    })
    .await;
    assert!(collected.is_some(), "A's collection removed the deleted photo's segments");
    // Another device's thumbnail of the kept photo disappears too (as a thumbnail collection
    // would delete it).
    let thumbs_now = common::files_below(&root.join("thumbs"));
    for t in thumbs_now.iter().filter(|t| !thumbs_before.contains(t)) {
        std::fs::remove_file(t).unwrap();
    }

    // The viewer comes back while the server is down: its tree still has the photo.
    server.stop().await;
    let back = open_viewer(&url, &v_dir, &v_secrets).await;
    let v = Device { profile: back, dir: v_dir.clone(), secrets: Arc::clone(&v_secrets) };
    assert!(v.profile.photo_asset(doomed).is_ok(), "not caught up yet");
    let read = match v.profile.open_file(doomed_res) {
        Ok(reader) => reader.read(0, reader.size()).await.map(drop),
        Err(e) => Err(e),
    };
    assert_eq!(read, Err(AppError::NotFound), "vanished content is not found");
    assert_eq!(v.profile.photo_thumbnail(kept).await.unwrap(), None, "no thumbnail");
    assert!(
        !v.profile
            .status()
            .problems
            .iter()
            .any(|p| matches!(p, tcore_app::Problem::VerificationFailed { .. })),
        "never a halt: {:?}",
        v.profile.status().problems
    );

    // Once caught up the photo is gone.
    server.restart().await;
    v.profile.sync_now();
    shows(&v, &library(&a)).await;
    assert_eq!(v.profile.photo_asset(doomed).unwrap_err(), AppError::NotFound);
    let st = v.profile.wait_idle(WAIT).await;
    assert!(st.problems.is_empty(), "{:?}", st.problems);
    v.profile.shutdown().await;
    a.profile.shutdown().await;
}

/// Without a successful authenticated server request for
/// 24 hours the viewer stops every storage access and resumes after one succeeds; when the
/// account removes it (WebSocket close 4403) it wipes its profile and secrets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn viewer_locks_without_server_and_wipes_when_removed() {
    let Some(sshd) = sshd() else { return };
    let mut server = TestServer::start().await;
    let url = server.url();
    let mail = email();
    let a = device(&url, "la", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    a.profile.set_photo_auto_adopt(false, Duration::ZERO);
    let photos = import_photos(&a, 1, 4).await;
    let v = viewer(&url, "lv", &mail).await;
    shows(&v, &library(&a)).await;
    v.profile.wait_idle(WAIT).await;
    assert!(!v.profile.server_contact_lost());
    let res = photos[0].1;

    // Cut off from the server for over 24 hours: no storage access.
    server.stop().await;
    v.profile.set_server_contact_age_for_tests(Duration::from_hours(25));
    let locked = eventually(WAIT, || v.profile.server_contact_lost().then_some(())).await;
    assert!(locked.is_some(), "the status says the server has not been reached");
    let read = match v.profile.open_file(res) {
        Ok(reader) => reader.read(0, reader.size()).await.map(drop),
        Err(e) => Err(e),
    };
    assert!(read.is_err(), "no storage access while locked: {read:?}");
    assert!(v.profile.storage_space().await.is_err(), "no storage access while locked");
    // A full device has no such lock.
    a.profile.set_server_contact_age_for_tests(Duration::from_hours(25));
    assert!(!a.profile.server_contact_lost());

    // The server is back: the first successful request lifts the lock.
    server.restart().await;
    v.profile.sync_now();
    let unlocked = eventually(WAIT, || (!v.profile.server_contact_lost()).then_some(())).await;
    assert!(unlocked.is_some(), "the lock lifts after a successful request");
    let reader = v.profile.open_file(res).unwrap();
    assert_eq!(reader.read(0, reader.size()).await.unwrap(), photos[0].2);

    // A removes the TV: it wipes itself (profile and secrets).
    let (_, tv) = v.profile.identity().unwrap();
    a.profile.remove_device(tv).await.unwrap();
    let wiped =
        eventually(WAIT, || (v.profile.status().account == AccountState::SignedOut).then_some(()))
            .await;
    assert!(wiped.is_some(), "the removed viewer is signed out");
    for key in ["master-key", "storage", "session", "floors", "storage-key-pending"] {
        let gone = eventually(WAIT, || v.secrets.get(key).unwrap().is_none().then_some(())).await;
        assert!(gone.is_some(), "secret {key} wiped");
    }
    assert!(!v.dir.join("profile.sqlite3").exists(), "local database wiped");
    assert!(
        v.profile.status().problems.contains(&tcore_app::Problem::SignedOutRemotely),
        "{:?}",
        v.profile.status().problems
    );
    v.profile.shutdown().await;
    a.profile.shutdown().await;
}

/// Secrets whose session cannot be read while `failing` (a locked iPhone's Keychain).
#[derive(Debug, Default)]
struct FlakySession {
    inner: MemorySecretStore,
    failing: std::sync::atomic::AtomicBool,
}

impl SecretStore for FlakySession {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, tcore_app::SecretError> {
        if key == "session" && self.failing.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(tcore_app::SecretError("errSecInteractionNotAllowed".into()));
        }
        self.inner.get(key)
    }
    fn set(&self, key: &str, value: &[u8]) -> Result<(), tcore_app::SecretError> {
        self.inner.set(key, value)
    }
    fn delete(&self, key: &str) -> Result<(), tcore_app::SecretError> {
        self.inner.delete(key)
    }
}

/// A session that cannot be read for a while (a locked iPhone's Keychain) is no
/// sign-out — the viewer keeps its profile and secrets while its feed reconnects; the server
/// signing it out (`4401`, then `401`) still wipes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn viewer_survives_an_unreadable_session_and_wipes_on_a_real_sign_out() {
    let Some(sshd) = sshd() else { return };
    let mut server = TestServer::start().await;
    let url = server.url();
    let mail = email();
    let a = device(&url, "ua", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    let dir = common::scratch("uv");
    let flaky = Arc::new(FlakySession::default());
    let secrets: Arc<dyn SecretStore> = flaky.clone();
    let profile = open_viewer(&url, &dir, &secrets).await;
    assert_eq!(profile.sign_in(&mail, PW.into(), "TV").await.unwrap(), AccountState::Ready);
    let v = Device { profile, dir, secrets };
    v.profile.wait_idle(WAIT).await;

    // The session is unreadable while the server restarts: the feed reconnects and polls.
    flaky.failing.store(true, std::sync::atomic::Ordering::SeqCst);
    server.restart().await;
    v.profile.sync_now();
    // Past the feed's 30-second resubscription, where the old code took the failed read for a
    // sign-out.
    tokio::time::sleep(Duration::from_secs(35)).await;
    let st = v.profile.status();
    assert_ne!(st.account, AccountState::SignedOut);
    assert!(!st.problems.contains(&tcore_app::Problem::SignedOutRemotely), "{:?}", st.problems);
    flaky.failing.store(false, std::sync::atomic::Ordering::SeqCst);
    for key in ["master-key", "storage", "session"] {
        assert!(v.secrets.get(key).unwrap().is_some(), "secret {key} kept");
    }
    assert!(v.dir.join("profile.sqlite3").exists(), "local database kept");

    // The server signs every device out: the viewer wipes itself.
    a.profile.sign_out_everywhere(false).await.unwrap();
    let wiped =
        eventually(WAIT, || (v.profile.status().account == AccountState::SignedOut).then_some(()))
            .await;
    assert!(wiped.is_some(), "the signed-out viewer is signed out");
    let gone = eventually(WAIT, || v.secrets.get("session").unwrap().is_none().then_some(())).await;
    assert!(gone.is_some(), "session wiped");
    assert!(!v.dir.join("profile.sqlite3").exists(), "local database wiped");
    v.profile.shutdown().await;
    a.profile.shutdown().await;
}
