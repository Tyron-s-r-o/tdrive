// SPDX-License-Identifier: Apache-2.0
//! The photo gateway on the connected storage: the real server binary with its
//! upload gateway, the local test sshd as the Storage Box, one device on the facade.
//!
//! - one call turns the gateway on for the storage the drive is connected to, whatever its
//!   root: the inbox is `<root>/inbox`, derived by the core;
//! - an adopted original whose content the library already has resolves to that asset;
//! - a device without a record of an upload leaves it to its uploader for seven days.
//!
//! The local sshd signs in to the developer's real account, so every root here is an absolute
//! directory below the sshd's scratch directory (a relative root would resolve against the real
//! home directory). The relative shapes (`tdrive/<account>/v1`, `tdrive/v1`, an empty root) are
//! covered by the unit test `the_inbox_of_a_storage_root_is_below_it`.

#![allow(
    missing_docs,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    reason = "test"
)]

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{Device, TestServer, content, device, email, eventually, files_below, sign_up, sshd};
use tcore_app::{
    AdoptionOutcome, AdoptionRequest, AppError, AssetDraft, GatewayUploadResult, NodeId,
    StorageContents, StorageLocation, UNRECORDED_ADOPTION_GRACE, UploadId, UploadMode, UploadState,
    UploadTokenRequest, account_root,
};
use tcore_meta::db::photo::TimelineFilter;
use tcore_meta::photo::{CaptureTime, ResourceRole, TimeSource, kind};
use tcore_store::sftp::{KeyInstallAuth, SftpKey, install_public_key};
use tcore_store::testing::LocalSshd;
use tokio::net::TcpStream;

const PW: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(90);

// ----------------------------------------------------------------------------------------
// Harness

/// The sshd's directory (where its `authorized_keys` lives), canonical.
fn home(sshd: &LocalSshd) -> String {
    std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned()
}

/// Connects the local sshd as the storage with the drive in `root` (absolute).
async fn connect_at(d: &Device, sshd: &LocalSshd, root: &str) -> StorageLocation {
    let c = sshd.config("");
    let loc = StorageLocation {
        host: "127.0.0.1".into(),
        port: c.port,
        user: c.user.clone(),
        root: root.to_owned(),
    };
    let host = d.profile.probe_storage(&loc).await.unwrap();
    let err = d.profile.connect_storage(loc.clone(), &host.fingerprint, None).await.unwrap_err();
    assert_eq!(err, AppError::StorageAuthFailed, "{err}");
    let pending = d.secrets.get("storage-key-pending").unwrap().expect("pending key");
    let key = SftpKey::from_openssh(&String::from_utf8(pending).unwrap(), None).unwrap();
    install_public_key(
        &sshd.config(""),
        KeyInstallAuth::Key(sshd.key()),
        &key.public_key_openssh().unwrap(),
        &home(sshd),
    )
    .await
    .unwrap();
    let report = d.profile.connect_storage(loc.clone(), &host.fingerprint, None).await.unwrap();
    assert!(report.passed(), "{report:?}");
    loc
}

struct Fixture {
    sshd: LocalSshd,
    server: TestServer,
    a: Device,
    loc: StorageLocation,
}

impl Fixture {
    /// A signed-up device whose drive is in `<sshd directory>/<root(account)>`; the gateway is
    /// turned on for that storage with the one call under test.
    async fn start(tag: &str, root: impl FnOnce(tcore_app::AccountId) -> String) -> Option<Self> {
        let sshd = sshd()?;
        let server = TestServer::start().await;
        let a = device(&server.url(), tag, false).await;
        sign_up(&server, &a, &email(), PW).await;
        let (account, _) = a.profile.identity().unwrap();
        let root = format!("{}/{}", home(&sshd), root(account));
        // The store creates only the last directory of an absolute root (a relative one, as on
        // a Storage Box, is created whole).
        std::fs::create_dir_all(Path::new(&root).parent().unwrap()).unwrap();
        let loc = connect_at(&a, &sshd, &root).await;
        let v = a
            .profile
            .enable_photo_gateway_on_storage_for_tests(PW.into(), &home(&sshd))
            .await
            .unwrap();
        assert!(v.ok, "{v:?}");
        Some(Self { sshd, server, a, loc })
    }

    fn inbox(&self) -> PathBuf {
        Path::new(self.loc.root.trim_end_matches('/')).join("inbox")
    }

    fn inbox_files(&self) -> Vec<PathBuf> {
        files_below(&self.inbox())
            .into_iter()
            .filter(|p| !p.to_string_lossy().ends_with(".part"))
            .collect()
    }

    /// Uploads `body` through the gateway (sealed on receipt) and waits until it is stored.
    async fn upload(&self, body: &[u8]) -> GatewayUploadResult {
        let r = upload(&self.server, &self.a, body).await;
        stored(&self.a, r.upload_id).await;
        r
    }

    async fn listed(&self, upload: UploadId) -> bool {
        self.a.profile.gateway_uploads(None).await.unwrap().iter().any(|u| u.upload_id == upload)
    }

    fn timeline(&self, trashed: bool) -> Vec<NodeId> {
        self.a
            .profile
            .photo_page(TimelineFilter { trashed, ..TimelineFilter::default() }, None, None, 100)
            .unwrap()
            .iter()
            .map(|r| r.id)
            .collect()
    }

    /// Imports `body` directly (the foreground path) and waits until the server accepted it.
    async fn import(&self, name: &str, body: &[u8], draft: AssetDraft) -> (NodeId, NodeId) {
        let file = self.a.dir.join(name);
        std::fs::write(&file, body).unwrap();
        let ids = self.a.profile.import_photo_resource(&file, draft).await.unwrap();
        self.a.profile.wait_idle(WAIT).await;
        eventually(WAIT, || {
            self.a
                .profile
                .photo_assets_with_pending_changes(&[ids.0])
                .unwrap()
                .is_empty()
                .then_some(())
        })
        .await
        .expect("import accepted");
        ids
    }

    /// Runs the background adoption pass until `name` is verified.
    async fn adopt_pending_until_verified(&self, name: [u8; 16]) -> tcore_app::AdoptionStatus {
        for _ in 0..300 {
            let _ = self.a.profile.adopt_pending().await;
            if let Some(s) = self.a.profile.adoption_status(None, Some(name)).unwrap()
                && s.state == "verified"
            {
                return s;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        panic!("the adoption pass never verified the upload");
    }
}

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

/// An HTTP client standing in for the iOS upload daemon: the original, readable, to the gateway.
async fn upload(server: &TestServer, d: &Device, body: &[u8]) -> GatewayUploadResult {
    let token = d
        .profile
        .create_upload_token(&UploadTokenRequest {
            mode: Some(UploadMode::SealOnReceipt),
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

async fn stored(d: &Device, upload: UploadId) {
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

fn draft(source: &str, role: ResourceRole, flags: u32) -> AssetDraft {
    AssetDraft {
        source_key: Some(source.to_owned()),
        role: Some(role),
        capture: Some(CaptureTime {
            utc_ms: 1_700_000_000_000,
            tz_offset_min: Some(60),
            source: TimeSource::Embedded,
        }),
        kind: flags,
        width: 4032,
        height: 3024,
        duration_ms: 0,
        favorite: false,
        uti: Some("public.heic".into()),
        hidden: false,
    }
}

fn request(r: &GatewayUploadResult, d: AssetDraft) -> AdoptionRequest {
    AdoptionRequest::from_result(r, d).unwrap()
}

fn name_of(r: &GatewayUploadResult) -> [u8; 16] {
    tcore_app::parse_name(&r.name).unwrap()
}

// ----------------------------------------------------------------------------------------
// Task 1: the gateway on the connected storage

/// The whole path for a drive in `<sshd directory>/<root(account)>`: one call sets the gateway
/// up, the server stores `<root>/inbox` and delivers there, a sealed upload is adopted, and the
/// folder with its `inbox/` is still this account's own storage.
async fn gateway_on_storage(tag: &str, root: impl FnOnce(tcore_app::AccountId) -> String) {
    let Some(f) = Fixture::start(tag, root).await else { return };
    let root = f.loc.root.trim_end_matches('/').to_owned();
    let want = format!("{root}/inbox");

    // What the core derives, and what the server was told and stored.
    let inbox = f.a.profile.photo_inbox_for_storage().unwrap();
    assert_eq!(inbox.inbox_path, want);
    assert_eq!(
        (inbox.location.host.as_str(), inbox.location.port, inbox.location.user.as_str()),
        (f.loc.host.as_str(), f.loc.port, f.loc.user.as_str())
    );
    assert_eq!(inbox.host_key, f.sshd.host_fingerprint());
    let settings = f.a.profile.photo_gateway().await.unwrap().expect("gateway set up");
    assert_eq!(settings.inbox_path, want);
    assert_eq!((settings.host.as_str(), settings.port), (f.loc.host.as_str(), f.loc.port));
    assert_eq!(settings.username, f.loc.user);
    assert!(f.a.profile.verify_photo_gateway().await.unwrap().ok);

    // A sealed upload lands in `<root>/inbox` (the server made the directory) …
    let image = content(20_000, 7, b"PLAINTEXT-IMAGE-MARKER");
    let r = f.upload(&image).await;
    let delivered = f.inbox_files();
    assert!(delivered.len() >= 2, "envelope and segments in {want}: {delivered:?}");
    assert!(delivered.iter().all(|p| p.starts_with(&want)), "{delivered:?}");
    assert_eq!(common::contains(&delivered, b"PLAINTEXT-IMAGE-MARKER"), None);

    // … while it waits there, the folder is not mistaken for another account's data …
    let host_key = f.sshd.host_fingerprint().to_owned();
    assert_ne!(
        f.a.profile.inspect_storage_for_tests(f.loc.clone(), &host_key).await.unwrap(),
        StorageContents::Foreign,
        "a waiting upload in inbox/ is not foreign data"
    );
    // … and a folder that holds nothing but an inbox is empty, free to connect.
    let bare = format!("{}/bare-{tag}", home(&f.sshd));
    std::fs::create_dir_all(format!("{bare}/inbox")).unwrap();
    std::fs::write(format!("{bare}/inbox/0123.env"), b"sealed").unwrap();
    assert_eq!(
        f.a.profile
            .inspect_storage_for_tests(StorageLocation { root: bare, ..f.loc.clone() }, &host_key)
            .await
            .unwrap(),
        StorageContents::Empty
    );

    // … and is adopted.
    let req = request(&r, draft("library/asset-1", ResourceRole::Original, kind::PHOTO));
    let AdoptionOutcome::Verified { asset, resource } = adopt(&f.a, &req).await else {
        panic!("not adopted")
    };
    assert!(f.inbox_files().is_empty(), "inbox cleaned: {:?}", f.inbox_files());
    assert!(!f.listed(r.upload_id).await, "server forgot it");
    let reader = eventually(WAIT, || f.a.profile.open_file(resource).ok()).await.unwrap();
    assert_eq!(reader.read(0, reader.size()).await.unwrap(), image);
    assert_eq!(f.timeline(false), vec![asset]);

    // The drive's folder, with its inbox directory, is this account's own storage.
    f.a.profile.wait_idle(WAIT).await;
    assert!(f.inbox().is_dir());
    let mut contents = StorageContents::Empty;
    for _ in 0..150 {
        contents = f.a.profile.inspect_storage_for_tests(f.loc.clone(), &host_key).await.unwrap();
        if contents == StorageContents::Own {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(contents, StorageContents::Own, "the folder with inbox/ is the account's own");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_on_a_per_account_root() {
    gateway_on_storage("gw-account", account_root).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_on_a_legacy_root() {
    gateway_on_storage("gw-legacy", |_| tcore_app::DEFAULT_ROOT.to_owned()).await;
}

/// An absolute root as the person typed it, with a trailing slash: an absolute inbox path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_on_an_absolute_root() {
    gateway_on_storage("gw-absolute", |_| "drive/".to_owned()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_on_storage_needs_a_connection() {
    let server = TestServer::start().await;
    let a = device(&server.url(), "gw-none", false).await;
    // Signed out: no session.
    assert_eq!(
        a.profile.enable_photo_gateway_on_storage(PW.into()).await.unwrap_err(),
        AppError::NotSignedIn
    );
    assert_eq!(a.profile.photo_inbox_for_storage().unwrap_err(), AppError::StorageNotConnected);
    // Signed in, no storage connected.
    sign_up(&server, &a, &email(), PW).await;
    assert_eq!(a.profile.photo_inbox_for_storage().unwrap_err(), AppError::StorageNotConnected);
    assert_eq!(
        a.profile.enable_photo_gateway_on_storage(PW.into()).await.unwrap_err(),
        AppError::StorageNotConnected
    );
    assert!(a.profile.photo_gateway().await.unwrap().is_none(), "nothing was set up");
}

// ----------------------------------------------------------------------------------------
// Task 2: an adopted original the library already has

/// A photo imported directly (source key `icloud:A`) and then uploaded through the gateway
/// under another key (`local:B`): one asset.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_original_resolves_to_the_existing_asset() {
    let Some(f) = Fixture::start("dup-one", |_| "drive".to_owned()).await else { return };
    f.a.profile.set_photo_auto_adopt(false, Duration::ZERO);
    let image = content(20_000, 11, b"PLAINTEXT-IMAGE-MARKER");
    let (asset, resource) = f
        .import("IMG_0001.HEIC", &image, draft("icloud:A", ResourceRole::Original, kind::PHOTO))
        .await;

    let r = f.upload(&image).await;
    let req = request(&r, draft("local:B", ResourceRole::Original, kind::PHOTO));
    assert_eq!(adopt(&f.a, &req).await, AdoptionOutcome::Verified { asset, resource });

    assert!(f.inbox_files().is_empty(), "inbox blobs deleted: {:?}", f.inbox_files());
    assert!(!f.listed(r.upload_id).await, "upload forgotten");
    let status = f.a.profile.adoption_status(Some(r.upload_id), None).unwrap().unwrap();
    assert_eq!((status.state, status.asset, status.resource), ("verified", asset, resource));
    // Asking again answers the same (the confirmation loop's second witness).
    assert_eq!(
        f.a.profile.adopt_upload(req.clone(), Duration::ZERO).await.unwrap(),
        AdoptionOutcome::Verified { asset, resource }
    );
    f.a.profile.wait_idle(WAIT).await;
    assert_eq!(f.timeline(false), vec![asset], "one asset");
    let detail = f.a.profile.photo_asset(asset).unwrap();
    assert_eq!(detail.resources.len(), 1, "{detail:?}");
    assert_eq!(detail.facts.source_id.as_deref(), Some("icloud:A"), "the asset keeps its facts");
    // No readable copy is left behind in the staging directory.
    let staged: Vec<_> = files_below(&f.a.dir)
        .into_iter()
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("adopt-")))
        .collect();
    assert!(staged.is_empty(), "{staged:?}");

    // An upload without any record of the photo (as another device finds it) resolves too.
    let r2 = f.upload(&image).await;
    let listed = f.a.profile.gateway_uploads(Some(UploadState::Stored)).await.unwrap();
    let u = listed.iter().find(|u| u.upload_id == r2.upload_id).unwrap();
    let bare = AdoptionRequest::from_listing(u).unwrap();
    assert_eq!(adopt(&f.a, &bare).await, AdoptionOutcome::Verified { asset, resource });
    f.a.profile.wait_idle(WAIT).await;
    assert_eq!(f.timeline(false), vec![asset]);
    assert!(f.inbox_files().is_empty());
}

/// A Live Photo: the still is in the library (imported directly); its still and paired video
/// arrive through the gateway under another key. One asset with both parts, also when the same
/// pair arrives once more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_live_photo_stays_one_asset() {
    let Some(f) = Fixture::start("dup-live", |_| "drive".to_owned()).await else { return };
    f.a.profile.set_photo_auto_adopt(false, Duration::ZERO);
    let live = kind::PHOTO | kind::LIVE;
    let still = content(20_000, 21, b"PLAINTEXT-IMAGE-MARKER");
    let video = content(30_000, 22, b"PLAINTEXT-VIDEO-MARKER");
    let (asset, still_id) =
        f.import("IMG_0002.HEIC", &still, draft("icloud:L", ResourceRole::Original, live)).await;

    // Still (already there) and video (new) under `local:M`: the video joins the asset.
    let rs = f.upload(&still).await;
    let rv = f.upload(&video).await;
    assert_eq!(
        adopt(&f.a, &request(&rs, draft("local:M", ResourceRole::Original, live))).await,
        AdoptionOutcome::Verified { asset, resource: still_id }
    );
    let AdoptionOutcome::Verified { asset: video_asset, resource: video_id } =
        adopt(&f.a, &request(&rv, draft("local:M", ResourceRole::LiveVideo, live))).await
    else {
        panic!("video not adopted")
    };
    assert_eq!(video_asset, asset, "the paired video follows its still");
    f.a.profile.wait_idle(WAIT).await;
    let roles = |f: &Fixture| {
        let mut r: Vec<_> =
            f.a.profile
                .photo_asset(asset)
                .unwrap()
                .resources
                .iter()
                .map(|r| (r.role, r.id))
                .collect();
        r.sort_by_key(|(role, _)| *role as u8);
        r
    };
    let both = vec![(ResourceRole::Original, still_id), (ResourceRole::LiveVideo, video_id)];
    assert_eq!(roles(&f), both);
    let reader = eventually(WAIT, || f.a.profile.open_file(video_id).ok()).await.unwrap();
    assert_eq!(reader.read(0, reader.size()).await.unwrap(), video);

    // The same pair once more, under a third key and through the background pass, which takes
    // the still first whatever the inbox names: both parts are the ones the asset has.
    let rs2 = f.upload(&still).await;
    let rv2 = f.upload(&video).await;
    for (r, role) in [(&rv2, ResourceRole::LiveVideo), (&rs2, ResourceRole::Original)] {
        f.a.profile.inject_adoption_crash(Some("recorded"));
        let first = f.a.profile.adopt_upload(request(r, draft("local:N", role, live)), WAIT).await;
        assert!(first.is_err(), "{first:?}");
        f.a.profile.inject_adoption_crash(None);
    }
    let s = f.adopt_pending_until_verified(name_of(&rs2)).await;
    assert_eq!((s.asset, s.resource), (asset, still_id));
    let v = f.adopt_pending_until_verified(name_of(&rv2)).await;
    assert_eq!((v.asset, v.resource), (asset, video_id));

    f.a.profile.wait_idle(WAIT).await;
    assert_eq!(f.timeline(false), vec![asset], "one asset");
    assert_eq!(roles(&f), both, "with both parts, once each");
    assert!(f.inbox_files().is_empty(), "{:?}", f.inbox_files());
    for r in [&rs, &rv, &rs2, &rv2] {
        assert!(!f.listed(r.upload_id).await, "upload forgotten");
    }
}

/// The process dies after the inbox blobs of a resolved duplicate are deleted and before the
/// server is told: the next background pass finishes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_resolution_survives_a_crash_before_the_forget() {
    let Some(f) = Fixture::start("dup-crash", |_| "drive".to_owned()).await else { return };
    f.a.profile.set_photo_auto_adopt(false, Duration::ZERO);
    let image = content(20_000, 31, b"PLAINTEXT-IMAGE-MARKER");
    let (asset, resource) = f
        .import("IMG_0003.HEIC", &image, draft("icloud:C", ResourceRole::Original, kind::PHOTO))
        .await;
    let r = f.upload(&image).await;
    let req = request(&r, draft("local:D", ResourceRole::Original, kind::PHOTO));

    f.a.profile.inject_adoption_crash(Some("inbox_deleted"));
    let mut crashed = false;
    for _ in 0..30 {
        match f.a.profile.adopt_upload(req.clone(), WAIT).await {
            Err(AppError::Internal(m)) if m.contains("inbox_deleted") => {
                crashed = true;
                break;
            }
            other => {
                assert!(
                    !matches!(other, Ok(AdoptionOutcome::Verified { .. })),
                    "finished despite the crash"
                );
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
    assert!(crashed, "the crash point was never reached");
    f.a.profile.inject_adoption_crash(None);
    assert!(f.inbox_files().is_empty(), "blobs deleted before the crash");
    assert!(f.listed(r.upload_id).await, "the server was not told yet");
    let status = f.a.profile.adoption_status(Some(r.upload_id), None).unwrap().unwrap();
    assert_eq!((status.state, status.asset), ("accepted", asset));

    let done = f.adopt_pending_until_verified(name_of(&r)).await;
    assert_eq!((done.asset, done.resource), (asset, resource));
    assert!(!f.listed(r.upload_id).await, "upload forgotten");
    f.a.profile.wait_idle(WAIT).await;
    assert_eq!(f.timeline(false), vec![asset], "one asset");
    assert_eq!(f.a.profile.photo_asset(asset).unwrap().resources.len(), 1);
}

/// A match in the trash does not count: the upload becomes a new asset, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_in_the_trash_is_ignored() {
    let Some(f) = Fixture::start("dup-trash", |_| "drive".to_owned()).await else { return };
    f.a.profile.set_photo_auto_adopt(false, Duration::ZERO);
    let image = content(20_000, 41, b"PLAINTEXT-IMAGE-MARKER");
    let (old, _) = f
        .import("IMG_0004.HEIC", &image, draft("icloud:T", ResourceRole::Original, kind::PHOTO))
        .await;
    f.a.profile.trash_photos(&[old]).await.unwrap();
    f.a.profile.wait_idle(WAIT).await;
    eventually(WAIT, || (f.timeline(true) == vec![old]).then_some(())).await.expect("trashed");

    let r = f.upload(&image).await;
    let req = request(&r, draft("local:U", ResourceRole::Original, kind::PHOTO));
    let AdoptionOutcome::Verified { asset, resource } = adopt(&f.a, &req).await else {
        panic!("not adopted")
    };
    assert_ne!(asset, old, "a new asset");
    f.a.profile.wait_idle(WAIT).await;
    assert_eq!(f.timeline(false), vec![asset]);
    assert_eq!(f.timeline(true), vec![old], "the trashed one is untouched");
    let reader = eventually(WAIT, || f.a.profile.open_file(resource).ok()).await.unwrap();
    assert_eq!(reader.read(0, reader.size()).await.unwrap(), image);
    assert!(f.inbox_files().is_empty());
}

// ----------------------------------------------------------------------------------------
// Task 3: the grace for uploads this device has no record of

/// A device that did not upload a photo (no record) leaves it alone for seven days.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grace_unrecorded_upload_waits_seven_days() {
    assert_eq!(UNRECORDED_ADOPTION_GRACE, Duration::from_hours(7 * 24));
    // The default: `set_photo_auto_adopt` is not called.
    let Some(f) = Fixture::start("grace-wait", |_| "drive".to_owned()).await else { return };
    let image = content(20_000, 51, b"PLAINTEXT-IMAGE-MARKER");
    let r = f.upload(&image).await;
    let name = name_of(&r);

    let hour = Duration::from_hours(1);
    for ahead in [Duration::ZERO, hour, 6 * 24 * hour + 23 * hour] {
        f.a.profile.set_photo_clock_ahead_for_tests(ahead);
        assert_eq!(f.a.profile.adopt_pending().await.unwrap(), (0, 0), "after {ahead:?}");
        assert_eq!(f.a.profile.adoption_status(None, Some(name)).unwrap(), None);
    }
    assert!(f.listed(r.upload_id).await, "still waiting for its uploader");
    assert!(!f.inbox_files().is_empty());
    assert!(f.timeline(false).is_empty());

    f.a.profile.set_photo_clock_ahead_for_tests(7 * 24 * hour);
    let done = f.adopt_pending_until_verified(name).await;
    f.a.profile.wait_idle(WAIT).await;
    assert_eq!(f.timeline(false), vec![done.asset]);
    assert!(f.inbox_files().is_empty());
    assert!(!f.listed(r.upload_id).await);
}

/// An upload this device recorded (with the photo's facts) is adopted by the background pass at
/// once, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grace_does_not_delay_a_recorded_upload() {
    let Some(f) = Fixture::start("grace-own", |_| "drive".to_owned()).await else { return };
    let image = content(20_000, 61, b"PLAINTEXT-IMAGE-MARKER");
    let r = f.upload(&image).await;
    // The record is written, then the process dies.
    f.a.profile.inject_adoption_crash(Some("recorded"));
    let req = request(&r, draft("library/own-1", ResourceRole::Original, kind::PHOTO));
    assert!(f.a.profile.adopt_upload(req, WAIT).await.is_err());
    f.a.profile.inject_adoption_crash(None);

    let done = f.adopt_pending_until_verified(name_of(&r)).await;
    f.a.profile.wait_idle(WAIT).await;
    assert_eq!(f.timeline(false), vec![done.asset]);
    let detail = f.a.profile.photo_asset(done.asset).unwrap();
    assert_eq!(detail.facts.width, 4032, "adopted with the uploader's facts");
    assert_eq!(detail.facts.source_id.as_deref(), Some("library/own-1"));
    assert!(f.inbox_files().is_empty());
}

// ----------------------------------------------------------------------------------------
// Facts of uploads the background pass finds before the uploader's app passed them

/// The uploading iPhone opens the app hours after Automatic backup uploaded its photos: every
/// upload is past the iPhone's 30-minute grace already. The pass does not adopt them as unknown
/// uploads at once: it waits until it has seen them for a while, and the facts the app notes in
/// that time are used. An upload nobody notes is adopted as unknown after that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unrecorded_uploads_wait_to_be_seen_and_noted_facts_are_used() {
    let Some(f) = Fixture::start("seen-noted", |_| "drive".to_owned()).await else { return };
    f.a.profile.set_photo_auto_adopt(true, Duration::from_mins(30));
    // The uploads arrived five hours before the app runs (the profile's own background pass
    // reads the same clock).
    let hour = Duration::from_hours(1);
    f.a.profile.set_photo_clock_ahead_for_tests(5 * hour);
    let noted = f.upload(&content(20_000, 71, b"PLAINTEXT-IMAGE-MARKER")).await;
    let unknown = f.upload(&content(20_000, 72, b"PLAINTEXT-IMAGE-MARKER")).await;
    assert_eq!(f.a.profile.adopt_pending().await.unwrap(), (0, 0), "seen just now");
    assert_eq!(f.a.profile.adoption_status(None, Some(name_of(&noted))).unwrap(), None);

    // The app passes what its ledger knows; the next pass adopts with it.
    let req = request(&noted, draft("library/noted-1", ResourceRole::Original, kind::PHOTO));
    assert_eq!(f.a.profile.note_photo_adoptions(vec![req.clone()], true).await.unwrap(), 1);
    assert_eq!(f.a.profile.note_photo_adoptions(vec![req], true).await.unwrap(), 0, "once");
    let done = f.adopt_pending_until_verified(name_of(&noted)).await;
    f.a.profile.wait_idle(WAIT).await;
    let detail = f.a.profile.photo_asset(done.asset).unwrap();
    assert_eq!((detail.facts.width, detail.facts.height), (4032, 3024));
    assert_eq!(detail.facts.source_id.as_deref(), Some("library/noted-1"));
    let capture = detail.capture.expect("capture time");
    assert_eq!(capture.source, TimeSource::Embedded);
    assert_eq!((capture.utc_ms, capture.tz_offset_min), (1_700_000_000_000, Some(60)));
    assert_eq!(f.a.profile.adoption_status(None, Some(name_of(&unknown))).unwrap(), None);

    // Seen for ten minutes without facts: adopted as an unknown upload.
    f.a.profile.set_photo_clock_ahead_for_tests(5 * hour + Duration::from_mins(10));
    let other = f.adopt_pending_until_verified(name_of(&unknown)).await;
    f.a.profile.wait_idle(WAIT).await;
    let detail = f.a.profile.photo_asset(other.asset).unwrap();
    assert_eq!(detail.capture.map(|c| c.source), Some(TimeSource::Upload));
    assert_eq!(detail.facts.width, 0);
}

/// The bug the owner saw: the background pass adopted an upload before the app passed its
/// facts, so the asset was dated by the upload ("Google upload date" on the Mac), 0 × 0, no
/// kind or source key — and the app's later adoption call with the facts was ignored (the
/// record's stored request won). Now the later call, or a note for an existing record, fills
/// the asset's facts and capture time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn facts_arriving_after_an_unknown_adoption_fill_the_asset() {
    let Some(f) = Fixture::start("late-facts", |_| "drive".to_owned()).await else { return };
    f.a.profile.set_photo_auto_adopt(true, Duration::ZERO);
    let first = f.upload(&content(20_000, 81, b"PLAINTEXT-IMAGE-MARKER")).await;
    let second = f.upload(&content(20_000, 82, b"PLAINTEXT-IMAGE-MARKER")).await;
    let a = f.adopt_pending_until_verified(name_of(&first)).await;
    let b = f.adopt_pending_until_verified(name_of(&second)).await;
    f.a.profile.wait_idle(WAIT).await;
    for asset in [a.asset, b.asset] {
        let broken = f.a.profile.photo_asset(asset).unwrap();
        assert_eq!(broken.capture.map(|c| c.source), Some(TimeSource::Upload), "dated by upload");
        assert_eq!((broken.facts.width, broken.facts.height), (0, 0));
    }

    // The app's confirmation loop adopts with the facts: same asset, now with them.
    let req = request(&first, draft("library/late-1", ResourceRole::Original, kind::PHOTO));
    let AdoptionOutcome::Verified { asset, .. } = adopt(&f.a, &req).await else {
        panic!("not verified")
    };
    assert_eq!(asset, a.asset);
    // A repair pass notes the facts of an upload adopted earlier.
    let req = request(&second, draft("library/late-2", ResourceRole::Original, kind::PHOTO));
    assert_eq!(f.a.profile.note_photo_adoptions(vec![req.clone()], false).await.unwrap(), 1);
    assert_eq!(f.a.profile.note_photo_adoptions(vec![req], false).await.unwrap(), 0, "once");
    f.a.profile.wait_idle(WAIT).await;
    for (asset, key) in [(a.asset, "library/late-1"), (b.asset, "library/late-2")] {
        let fixed = f.a.profile.photo_asset(asset).unwrap();
        let capture = fixed.capture.expect("capture time");
        assert_eq!(capture.source, TimeSource::Embedded);
        assert_eq!(capture.tz_offset_min, Some(60));
        assert_eq!((fixed.facts.width, fixed.facts.height), (4032, 3024));
        assert_eq!(fixed.facts.kind, kind::PHOTO);
        assert_eq!(fixed.facts.source_id.as_deref(), Some(key));
    }

    // A time the person set before the facts arrived stays; the size is filled.
    let third = f.upload(&content(20_000, 83, b"PLAINTEXT-IMAGE-MARKER")).await;
    let c = f.adopt_pending_until_verified(name_of(&third)).await;
    f.a.profile.wait_idle(WAIT).await;
    f.a.profile.set_photo_capture_time(c.asset, 1_600_000_000_000, None).await.unwrap();
    let req = request(&third, draft("library/late-3", ResourceRole::Original, kind::PHOTO));
    assert_eq!(f.a.profile.note_photo_adoptions(vec![req], false).await.unwrap(), 1);
    f.a.profile.wait_idle(WAIT).await;
    let kept = f.a.profile.photo_asset(c.asset).unwrap();
    assert_eq!(
        kept.capture.map(|t| (t.source, t.utc_ms)),
        Some((TimeSource::User, 1_600_000_000_000))
    );
    assert_eq!(kept.facts.width, 4032);
}
