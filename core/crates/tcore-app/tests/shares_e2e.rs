// SPDX-License-Identifier: Apache-2.0
//! Share links end to end, against the real `tdrive-server` (share listener on) and a local
//! `sshd` whose SFTP starts in its root (as a Storage Box account's home):
//!
//! - the reader set-up (password required, wrong password refused, the probe), then `Ready`;
//! - a `files` link of two drive files — one hard-linked (segments), one re-encrypted (packed) —
//!   opened with [`ShareReader`] and compared byte for byte; the hard link really is one inode;
//!   the originals deleted in the drive and collected by GC: the link still reads;
//! - a `photos` link of a photo and a Live Photo from local renditions with thumbnails;
//! - revoke → `revoked`, folder gone; an expired link → `expired`, its folder cleaned up; a
//!   takedown through the server's CLI → `removed`, its folder kept;
//! - cancelling mid-way leaves no registered link and no folder; a pending id whose folder was
//!   left by a crash is deleted by the reconciliation; an orphan folder older than a day goes;
//! - saving a shared file into the recipient's drive;
//! - no plaintext on the storage, in the server's directory or outside the profile's staging.

mod common;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use tcore_app::{
    AppError, NodeId, OriginalSource, PhotoItemType, PhotoShareInput, Platform, ReaderSettings,
    RenditionInput, ShareItemInput, ShareKind, ShareProgress, ShareProgressPhase, ShareReader,
    ShareReaderState, ShareRequest, ShareStatus, SharedItemType, SharedObjectRole,
};
use tcore_store::testing::LocalSshd;

const IDLE: Duration = Duration::from_secs(60);
const MARKER: &[u8] = b"SHARE-E2E-PLAINTEXT-MARKER";

fn home(sshd: &LocalSshd) -> String {
    std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned()
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn settings() -> ReaderSettings {
    ReaderSettings {
        platform: Platform::Macos,
        app_version: "1.0.0".into(),
        allow_http_localhost: true,
    }
}

fn tok() -> tcore_api::CancelToken {
    tcore_api::CancelToken::new()
}

fn shares_on_disk(sshd: &LocalSshd) -> std::path::PathBuf {
    Path::new(&home(sshd)).join("drive").join("shares")
}

fn hex(id: &[u8; 16]) -> String {
    use std::fmt::Write as _;
    id.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn folder_on_disk(sshd: &LocalSshd, id: &[u8; 16]) -> std::path::PathBuf {
    shares_on_disk(sshd).join(hex(id))
}

async fn fetch(reader: &ShareReader, index: u32, role: SharedObjectRole, dir: &Path) -> Vec<u8> {
    let to = dir.join(format!("fetched-{index}-{role:?}"));
    reader.fetch(index, role, &to, None, &tok()).await.unwrap();
    let bytes = std::fs::read(&to).unwrap();
    std::fs::remove_file(&to).unwrap();
    bytes
}

fn rendition(dir: &Path, name: &str, bytes: &[u8], mime: &str) -> RenditionInput {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    RenditionInput { path, mime: mime.into(), sha256: None }
}

fn photo(dir: &Path, i: u8, live: bool) -> PhotoShareInput {
    PhotoShareInput {
        item_type: if live { PhotoItemType::Live } else { PhotoItemType::Photo },
        asset: None,
        source_key: Some(format!("device-photo-{i}")),
        web: rendition(
            dir,
            &format!("web-{i}.jpg"),
            &content(30_000 + usize::from(i), i, MARKER),
            "image/jpeg",
        ),
        motion: live.then(|| {
            rendition(
                dir,
                &format!("motion-{i}.mp4"),
                &content(50_000, i + 50, MARKER),
                "video/mp4",
            )
        }),
        thumbnail: Some(rendition(
            dir,
            &format!("thumb-{i}.jpg"),
            &content(4_000, i + 100, MARKER),
            "image/jpeg",
        )),
        width: 2560,
        height: 1920,
        duration_ms: if live { 2_500 } else { 0 },
        taken: Some("2026-07-14T18:03:22".into()),
        original: None,
        original_motion: None,
        name: None,
    }
}

async fn photo_share(d: &Device, dir: &Path, expires_at: u64) -> tcore_app::ShareSummary {
    let request = ShareRequest {
        kind: ShareKind::Photos,
        title: Some("Summer".into()),
        expires_at,
        items: vec![ShareItemInput::Photo(photo(dir, 1, false))],
    };
    d.profile.create_share(request, None, &tok()).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines, reason = "one linear end-to-end scenario")]
async fn share_links_end_to_end() {
    let Some(sshd) = sshd_in_root() else { return };
    let server = TestServer::start().await;
    let d = device(&server.url(), "share-a", false).await;
    let email = email();
    sign_up(&server, &d, &email, "pw").await;
    connect(&d, &sshd, None).await;
    let work = scratch("share-work");

    // Reader set-up.
    assert_eq!(
        d.profile.share_reader_state().await.unwrap(),
        ShareReaderState::NotSetUp { requires_password: true }
    );
    assert_eq!(
        d.profile.set_up_share_reader_for_tests(None, &home(&sshd)).await.unwrap_err(),
        AppError::PasswordRequired
    );
    assert_eq!(
        d.profile
            .set_up_share_reader_for_tests(Some("nope".into()), &home(&sshd))
            .await
            .unwrap_err(),
        AppError::InvalidCredentials
    );
    d.profile.set_up_share_reader_for_tests(Some("pw".into()), &home(&sshd)).await.unwrap();
    assert_eq!(d.profile.share_reader_state().await.unwrap(), ShareReaderState::Ready);
    assert!(
        std::fs::read_dir(shares_on_disk(&sshd)).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("probe-")),
        "the probe is deleted"
    );

    // Two drive files: a segmented one (5 segments of 4 KiB in the test configuration) and a
    // packed one (below 2 KiB).
    let big = content(20_000, 7, MARKER);
    let small = content(1_500, 9, MARKER);
    let big_path = work.join("big.bin");
    let small_path = work.join("small.txt");
    std::fs::write(&big_path, &big).unwrap();
    std::fs::write(&small_path, &small).unwrap();
    let docs = d.profile.create_folder(NodeId::ROOT, "Docs").await.unwrap();
    let big_node = d.profile.import_file(docs, &big_path, None).await.unwrap();
    let small_node = d.profile.import_file(docs, &small_path, None).await.unwrap();
    let st = d.profile.wait_idle(IDLE).await;
    assert_eq!(st.pending_uploads, 0, "{st:?}");

    // A files link of the folder's contents, with progress.
    let seen: Arc<Mutex<Vec<ShareProgress>>> = Arc::default();
    let sink = Arc::clone(&seen);
    let files = d
        .profile
        .create_share(
            ShareRequest {
                kind: ShareKind::Files,
                title: None,
                expires_at: now() + 3600,
                items: vec![ShareItemInput::DriveFolderContents { node: docs }],
            },
            Some(Arc::new(move |p| sink.lock().unwrap().push(p))),
            &tok(),
        )
        .await
        .unwrap();
    assert!(files.url.starts_with(&format!("{}/f/", server.share_url())), "{}", &*files.url);
    assert_eq!((files.item_count, files.title.as_deref()), (2, Some("Docs")));
    // The record references the folder's contents (drive node ids), not the folder.
    let mut refs = files.item_refs.clone();
    refs.sort_unstable();
    let mut expected = vec![big_node, small_node];
    expected.sort_unstable();
    assert_eq!(refs, expected);
    {
        let p = seen.lock().unwrap();
        assert_eq!(p.first().map(|x| x.phase), Some(ShareProgressPhase::Preparing));
        assert_eq!(p.last().map(|x| x.phase), Some(ShareProgressPhase::Registering));
        assert!(p.windows(2).all(|w| w[0].phase <= w[1].phase), "phases in order");
        assert!(
            p.windows(2)
                .all(|w| w[0].phase != w[1].phase || w[0].completed_bytes <= w[1].completed_bytes)
        );
    }
    let reader = ShareReader::open(&files.url, &settings(), &tok()).await.unwrap();
    assert_eq!(reader.kind(), ShareKind::Files);
    let items = reader.items();
    assert_eq!(items.len(), 2);
    let by_name = |n: &str| items.iter().find(|i| i.name.as_deref() == Some(n)).unwrap().index;
    assert!(items.iter().all(|i| i.item_type == SharedItemType::File && i.parent.is_none()));
    assert_eq!(fetch(&reader, by_name("big.bin"), SharedObjectRole::Original, &work).await, big);
    assert_eq!(
        fetch(&reader, by_name("small.txt"), SharedObjectRole::Original, &work).await,
        small
    );

    // The big file is hard-linked: each share segment is the same inode as a library blob.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let folder = folder_on_disk(&sshd, &files.id);
        let linked: Vec<_> = std::fs::read_dir(&folder)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| std::fs::metadata(p).unwrap().nlink() == 2)
            .collect();
        assert_eq!(linked.len(), 5, "five hard-linked segments in {folder:?}");
    }

    // The originals deleted in the drive and collected: the link still reads.
    for node in [big_node, small_node] {
        d.profile.trash(node).await.unwrap();
        d.profile.delete_permanently(node).await.unwrap();
    }
    d.profile.wait_idle(IDLE).await;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let folder = folder_on_disk(&sshd, &files.id);
        let collected = eventually(Duration::from_secs(60), || {
            std::fs::read_dir(&folder)
                .unwrap()
                .all(|e| std::fs::metadata(e.unwrap().path()).unwrap().nlink() == 1)
                .then_some(())
        })
        .await;
        assert!(collected.is_some(), "GC deleted the library blobs");
    }
    let reader = ShareReader::open(&files.url, &settings(), &tok()).await.unwrap();
    assert_eq!(fetch(&reader, by_name("big.bin"), SharedObjectRole::Original, &work).await, big);
    assert_eq!(
        fetch(&reader, by_name("small.txt"), SharedObjectRole::Original, &work).await,
        small
    );

    // Save a shared file into the drive (the recipient's side, here the same account).
    let saved = d
        .profile
        .import_shared_file(&reader, by_name("big.bin"), NodeId::ROOT, &tok())
        .await
        .unwrap();
    d.profile.wait_idle(IDLE).await;
    let r = d.profile.open_file(saved).unwrap();
    assert_eq!(r.read(0, r.size()).await.unwrap(), big);

    // A photos link from local renditions: a photo and a Live Photo, with thumbnails.
    let photos = d
        .profile
        .create_share(
            ShareRequest {
                kind: ShareKind::Photos,
                title: Some("Summer 2026".into()),
                expires_at: now() + 7 * 86_400,
                items: vec![
                    ShareItemInput::Photo(photo(&work, 1, false)),
                    ShareItemInput::Photo(photo(&work, 2, true)),
                ],
            },
            None,
            &tok(),
        )
        .await
        .unwrap();
    assert!(photos.url.contains("/p/"));
    let reader = ShareReader::open(&photos.url, &settings(), &tok()).await.unwrap();
    assert_eq!(reader.title().as_deref(), Some("Summer 2026"));
    let items = reader.items();
    assert_eq!(items[0].item_type, SharedItemType::Photo);
    assert_eq!(items[1].item_type, SharedItemType::Live);
    assert_eq!(items[1].taken.as_deref(), Some("2026-07-14T18:03:22"));
    assert_eq!(fetch(&reader, 0, SharedObjectRole::Web, &work).await, content(30_001, 1, MARKER));
    assert_eq!(
        fetch(&reader, 1, SharedObjectRole::Motion, &work).await,
        content(50_000, 52, MARKER)
    );
    let thumb = reader.thumbnail(1, &tok()).await.unwrap().unwrap();
    assert_eq!(&*thumb, &content(4_000, 102, MARKER)[..]);
    assert!(matches!(
        reader.fetch(0, SharedObjectRole::Original, &work.join("x"), None, &tok()).await,
        Err(AppError::NotFound)
    ));

    // Listing: both links, records opened, the same URLs.
    let list = d.profile.list_shares().await.unwrap();
    let f = list.iter().find(|s| s.id == files.id).unwrap();
    assert_eq!((&*f.url, f.status.clone(), f.item_count), (&*files.url, ShareStatus::Active, 2));
    // Every device of the account reads the drive node ids from the sealed record.
    assert_eq!(f.item_refs, files.item_refs);
    let p = list.iter().find(|s| s.id == photos.id).unwrap();
    assert_eq!(
        (p.kind, p.item_count, p.title.as_deref()),
        (ShareKind::Photos, 2, Some("Summer 2026"))
    );
    assert!(p.item_refs.is_empty(), "photo assets are not drive nodes");

    // Revoke: the link answers "revoked" at once and its folder is gone.
    d.profile.revoke_share(&files.id).await.unwrap();
    assert_eq!(
        ShareReader::open(&files.url, &settings(), &tok()).await.unwrap_err(),
        AppError::ShareGone { state: "revoked".into() }
    );
    assert!(!folder_on_disk(&sshd, &files.id).exists());
    assert_eq!(d.profile.revoke_share(&[9; 16]).await.unwrap_err(), AppError::NotFound);
    // A wrong key for an existing id: indistinguishable from an unknown link.
    let wrong = format!(
        "{}AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        &photos.url[..photos.url.len() - 43]
    );
    assert_eq!(
        ShareReader::open(&wrong, &settings(), &tok()).await.unwrap_err(),
        AppError::NotFound
    );

    // Expired: answered "expired"; the cleanup deletes its folder.
    let short = photo_share(&d, &work, now() + 2).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        ShareReader::open(&short.url, &settings(), &tok()).await.unwrap_err(),
        AppError::ShareGone { state: "expired".into() }
    );
    assert!(folder_on_disk(&sshd, &short.id).exists());

    // Taken down by the operator: "removed", the folder kept by the cleanup.
    let reported = photo_share(&d, &work, now() + 3600).await;
    let id_text = reported.url.rsplit('/').next().unwrap().split('#').next().unwrap().to_owned();
    server.cli(&["shares", "disable", &id_text, "--reason", "abuse"]).await;
    assert_eq!(
        ShareReader::open(&reported.url, &settings(), &tok()).await.unwrap_err(),
        AppError::ShareRemoved { reason: "abuse".into() }
    );
    let cleanup = d.profile.clean_up_shares().await.unwrap();
    assert!(cleanup.ended >= 1, "{cleanup:?}");
    assert_eq!(cleanup.kept_removed, 1, "{cleanup:?}");
    assert!(!folder_on_disk(&sshd, &short.id).exists(), "expired folder deleted");
    assert!(folder_on_disk(&sshd, &reported.id).exists(), "removed folder kept");
    let list = d.profile.list_shares().await.unwrap();
    assert_eq!(
        list.iter().find(|s| s.id == reported.id).unwrap().status,
        ShareStatus::Removed { reason: "abuse".into() }
    );

    // Cancelled mid-way: no link, no folder, nothing pending.
    let before: Vec<_> = d.profile.list_shares().await.unwrap().into_iter().map(|s| s.id).collect();
    let cancel = tcore_api::CancelToken::new();
    let trigger = cancel.clone();
    let big_rendition = content(3 << 20, 3, MARKER);
    let mut input = photo(&work, 5, false);
    input.web = rendition(&work, "big-web.jpg", &big_rendition, "image/jpeg");
    let r = d
        .profile
        .create_share(
            ShareRequest {
                kind: ShareKind::Photos,
                title: None,
                expires_at: now() + 3600,
                items: vec![ShareItemInput::Photo(input)],
            },
            Some(Arc::new(move |p: ShareProgress| {
                if p.phase == ShareProgressPhase::Uploading && p.completed_bytes > 0 {
                    trigger.cancel();
                }
            })),
            &cancel,
        )
        .await;
    assert_eq!(r.unwrap_err(), AppError::Cancelled);
    let after: Vec<_> = d.profile.list_shares().await.unwrap().into_iter().map(|s| s.id).collect();
    assert_eq!(before, after, "no link registered");
    let folders: Vec<String> = std::fs::read_dir(shares_on_disk(&sshd))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    let known: Vec<String> = [&photos.id, &reported.id].iter().map(|id| hex(id)).collect();
    assert!(folders.iter().all(|f| known.contains(f)), "only live links' folders: {folders:?}");
    assert!(
        std::fs::read_to_string(d.dir.join("shares/pending")).unwrap_or_default().trim().is_empty()
    );

    // A crash after the first write: the pending id the server does not know loses its folder.
    let crashed = folder_on_disk(&sshd, &[0xab; 16]);
    std::fs::create_dir_all(&crashed).unwrap();
    std::fs::write(crashed.join("t-0.part"), b"x").unwrap();
    std::fs::write(d.dir.join("shares/pending"), format!("{} 100\n", "ab".repeat(16))).unwrap();
    d.profile.list_shares().await.unwrap();
    assert!(!crashed.exists(), "pending folder reconciled");
    // An orphan folder: deleted only once every file in it is a day old.
    let orphan = folder_on_disk(&sshd, &[0xcd; 16]);
    std::fs::create_dir_all(&orphan).unwrap();
    std::fs::write(orphan.join("m-x"), b"x").unwrap();
    d.profile.clean_up_shares().await.unwrap();
    assert!(orphan.exists(), "a young orphan stays");
    let touched = std::process::Command::new("touch")
        .args(["-t", "202001010000"])
        .arg(orphan.join("m-x"))
        .status()
        .unwrap();
    assert!(touched.success());
    let cleanup = d.profile.clean_up_shares().await.unwrap();
    assert!(!orphan.exists() && cleanup.orphans >= 1, "{cleanup:?}");

    // No plaintext on the storage's share folders, in the server's directory, or in the
    // profile outside its staging folder.
    assert_eq!(contains(&files_below(&shares_on_disk(&sshd)), MARKER), None);
    assert_eq!(contains(&files_below(&server.dir), MARKER), None);
    let outside: Vec<_> =
        files_below(&d.dir).into_iter().filter(|p| !p.starts_with(d.dir.join("staging"))).collect();
    assert_eq!(contains(&outside, MARKER), None);

    d.profile.shutdown().await;
    let _ = std::fs::remove_dir_all(&work);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_need_the_reader_and_a_server_that_serves_them() {
    let Some(sshd) = sshd_in_root() else { return };
    let server = TestServer::start().await;
    let d = device(&server.url(), "share-b", false).await;
    sign_up(&server, &d, &email(), "pw").await;
    connect(&d, &sshd, None).await;
    let work = scratch("share-b-work");
    // Without the reader: refused before anything is written.
    let r = d
        .profile
        .create_share(
            ShareRequest {
                kind: ShareKind::Photos,
                title: None,
                expires_at: now() + 3600,
                items: vec![ShareItemInput::Photo(photo(&work, 1, false))],
            },
            None,
            &tok(),
        )
        .await;
    assert_eq!(r.unwrap_err(), AppError::ShareRefused { code: "share_reader_not_verified".into() });
    assert!(
        !shares_on_disk(&sshd).exists()
            || std::fs::read_dir(shares_on_disk(&sshd)).unwrap().next().is_none()
    );
    d.profile.set_up_share_reader_for_tests(Some("pw".into()), &home(&sshd)).await.unwrap();
    // Wrong kind, bad expiry, a title too long, an original not in the library.
    let mut bad = ShareRequest {
        kind: ShareKind::Files,
        title: None,
        expires_at: now() + 3600,
        items: vec![ShareItemInput::Photo(photo(&work, 1, false))],
    };
    assert!(matches!(
        d.profile.create_share(bad.clone(), None, &tok()).await,
        Err(AppError::InvalidInput(_))
    ));
    bad.kind = ShareKind::Photos;
    bad.expires_at = now() + 400 * 86_400;
    assert!(matches!(
        d.profile.create_share(bad.clone(), None, &tok()).await,
        Err(AppError::InvalidInput(_))
    ));
    bad.expires_at = now() + 3600;
    bad.title = Some("x".repeat(201));
    assert!(matches!(
        d.profile.create_share(bad.clone(), None, &tok()).await,
        Err(AppError::InvalidInput(_))
    ));
    bad.title = None;
    let mut with_original = photo(&work, 3, false);
    with_original.original = Some(OriginalSource::Library);
    bad.items = vec![ShareItemInput::Photo(with_original)];
    assert!(matches!(d.profile.create_share(bad, None, &tok()).await, Err(AppError::Rejected(_))));
    // A link of another version needs a newer app; not a link at all is invalid input.
    let newer = format!("{}/p/AAAAAAAAAAAAAAAAAAAAAA#{}", server.share_url(), "A".repeat(44));
    assert_eq!(
        ShareReader::open(&newer, &settings(), &tok()).await.unwrap_err(),
        AppError::ShareNewerVersion
    );
    assert!(matches!(
        ShareReader::open("hello", &settings(), &tok()).await,
        Err(AppError::InvalidInput(_))
    ));
    d.profile.shutdown().await;
    let _ = std::fs::remove_dir_all(&work);
}
