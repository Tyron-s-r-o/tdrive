// SPDX-License-Identifier: Apache-2.0
//! Adoption of a gateway upload whose change was submitted but whose content never uploaded
//! (seen on an iPhone): the change was recorded while the device could not send
//! (halted), the app was then updated — iOS gives the data container a new path — and the
//! upload read its staged copy from the old path, failed for ever, and the clean-up removed the
//! copy at the new path as unused. The adoption answered "submitted" for ever.
//!
//! Now a copy recorded under an earlier profile path is found by name (the upload runs, the
//! clean-up keeps it), and an adoption whose copy is gone anyway is submitted again from the
//! inbox. The inbox is never emptied before acceptance.

#![allow(clippy::unwrap_used, clippy::missing_panics_doc, clippy::too_many_lines, reason = "tests")]

mod common;

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use common::{
    Device, TestServer, config, connect, content, device, email, eventually, files_below, location,
    sign_up, sshd,
};
use tcore_app::{
    AdoptionOutcome, AdoptionRequest, AssetDraft, GatewayUploadResult, PhotoInbox, Profile,
    UploadMode, UploadState, UploadTokenRequest,
};
use tcore_meta::db::photo::TimelineFilter;
use tcore_meta::photo::{CaptureTime, ResourceRole, TimeSource, kind};
use tcore_store::sftp::{KeyInstallAuth, install_public_key};
use tcore_store::testing::LocalSshd;
use tokio::net::TcpStream;

const PW: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(90);

async fn post(port: u16, headers: &[(&str, &str)], body: &[u8]) -> (u16, Vec<(String, String)>) {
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
            return (status, headers);
        }
        assert!(n > 0, "connection closed before a response");
    }
}

/// The "extension": uploads `body` through the gateway (Automatic mode) and waits until stored.
async fn upload(server: &TestServer, p: &Profile, body: &[u8]) -> GatewayUploadResult {
    let token = p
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
    let (status, headers) = post(server.gateway_port, &headers, body).await;
    assert_eq!(status, 201, "{headers:?}");
    let r =
        GatewayUploadResult::from_headers(headers.iter().map(|(n, v)| (n.as_str(), v.as_str())))
            .unwrap();
    for _ in 0..600 {
        let list = p.gateway_uploads(Some(UploadState::Stored)).await.unwrap();
        if list.iter().any(|u| u.upload_id == r.upload_id) {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("upload never stored");
}

/// Adopts until the core answers something other than "pending" (bounded: a stuck adoption
/// fails the test instead of hanging it).
async fn adopt(p: &Profile, req: &AdoptionRequest) -> AdoptionOutcome {
    let mut last = None;
    for _ in 0..20 {
        match p.adopt_upload(req.clone(), Duration::from_secs(5)).await {
            Ok(AdoptionOutcome::Pending(stage)) => last = Some(Ok(stage)),
            Err(e) => last = Some(Err(e)),
            Ok(o) => return o,
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!(
        "adoption never finished, last answer {last:?}; {:?}; {:?}; {:?}",
        p.status(),
        p.transfers(),
        p.diagnostic_log(20)
    );
}

fn draft(source: &str) -> AssetDraft {
    AssetDraft {
        source_key: Some(source.to_owned()),
        role: Some(ResourceRole::Original),
        capture: Some(CaptureTime {
            utc_ms: 1_766_500_000_000,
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

fn inbox_files(sshd: &LocalSshd) -> Vec<std::path::PathBuf> {
    files_below(&std::fs::canonicalize(sshd.root()).unwrap().join("drive").join("inbox"))
        .into_iter()
        .filter(|p| !p.to_string_lossy().ends_with(".part"))
        .collect()
}

fn adopt_copies(core: &std::path::Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(core.join("staging").join("uploads"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("adopt-")))
        .collect()
}

/// One device with the gateway delivering into `<drive root>/inbox`; background adoption of
/// unknown uploads off (the test drives every adoption).
async fn setup(server: &TestServer, sshd: &LocalSshd, tag: &str) -> Device {
    let a = device(&server.url(), tag, false).await;
    sign_up(server, &a, &email(), PW).await;
    connect(&a, sshd, None).await;
    a.profile.set_photo_auto_adopt(false, Duration::ZERO);
    let loc = location(sshd, None);
    let inbox_dir = format!("{}/inbox", loc.root);
    std::fs::create_dir_all(&inbox_dir).unwrap();
    let inbox = PhotoInbox {
        location: loc.clone(),
        inbox_path: inbox_dir,
        host_key: sshd.host_fingerprint().to_owned(),
    };
    let key = a.profile.enable_photo_gateway_key_for_tests(PW.into(), &inbox).await.unwrap();
    let home = std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned();
    install_public_key(&sshd.config(""), KeyInstallAuth::Key(sshd.key()), &key, &home)
        .await
        .unwrap();
    assert!(a.profile.verify_photo_gateway().await.unwrap().ok);
    a.profile.wait_idle(WAIT).await;
    a
}

/// Submits the adoption while nothing can upload (as on the halted iPhone): the change is
/// recorded, its content waits.
async fn submitted_but_not_sent(server: &TestServer, p: &Profile, body: &[u8]) -> AdoptionRequest {
    p.set_photo_uploads_paused(true).await;
    let r = upload(server, p, body).await;
    let req = AdoptionRequest::from_result(&r, draft("library/stuck")).unwrap();
    assert_eq!(
        p.adopt_upload(req.clone(), Duration::ZERO).await.unwrap(),
        AdoptionOutcome::Pending("submitted".into())
    );
    assert_eq!(p.adoption_status(Some(r.upload_id), None).unwrap().unwrap().state, "submitted");
    req
}

async fn assert_adopted_once(p: &Profile, req: &AdoptionRequest, body: &[u8], sshd: &LocalSshd) {
    let AdoptionOutcome::Verified { asset, resource } = adopt(p, req).await else {
        panic!("not verified")
    };
    let reader = eventually(WAIT, || p.open_file(resource).ok()).await.unwrap();
    assert_eq!(reader.read(0, reader.size()).await.unwrap(), body);
    p.wait_idle(WAIT).await;
    let page = p.photo_page(TimelineFilter::default(), None, None, 100).unwrap();
    assert_eq!(page.len(), 1, "one photo");
    assert_eq!(page[0].id, asset);
    assert_eq!(p.photo_asset(asset).unwrap().resources.len(), 1);
    assert!(inbox_files(sshd).is_empty(), "inbox emptied after acceptance");
    assert!(
        !p.gateway_uploads(None).await.unwrap().iter().any(|u| Some(u.upload_id) == req.upload_id),
        "server forgot the upload"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_adoption_survives_the_profile_moving_before_its_upload_ran() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let a = setup(&server, &sshd, "adopt-moved").await;
    let body = content(200_000, 11, b"MOVED-CONTAINER");
    let req = submitted_but_not_sent(&server, &a.profile, &body).await;
    assert_eq!(adopt_copies(&a.dir).len(), 1);

    // The app is updated: the data container (and the profile in it) gets a new path.
    a.profile.shutdown().await;
    drop(a.profile);
    let moved =
        a.dir.with_file_name(format!("{}-moved", a.dir.file_name().unwrap().to_string_lossy()));
    std::fs::rename(&a.dir, &moved).unwrap();
    let p =
        Profile::open(&moved, config(&server.url(), false), Arc::clone(&a.secrets)).await.unwrap();
    p.set_photo_auto_adopt(false, Duration::ZERO);

    // The clean-up runs long after: the copy the pending upload needs stays.
    let copy = adopt_copies(&moved).pop().unwrap();
    std::fs::File::options()
        .write(true)
        .open(&copy)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(3_600))
        .unwrap();
    assert!(p.clean_staging_now().await.is_empty(), "the moved copy is still in use");
    assert!(copy.exists());
    assert!(p.uploads_missing_source().unwrap().is_empty());

    p.set_photo_uploads_paused(false).await;
    assert_adopted_once(&p, &req, &body, &sshd).await;
    p.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_adoption_whose_staged_copy_is_gone_is_submitted_again_from_the_inbox() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let a = setup(&server, &sshd, "adopt-lost").await;
    let body = content(200_000, 12, b"LOST-STAGED-COPY");
    let req = submitted_but_not_sent(&server, &a.profile, &body).await;

    // The copy is gone (removed while recorded under another path, or lost with the folder).
    for c in adopt_copies(&a.dir) {
        std::fs::remove_file(c).unwrap();
    }
    assert_eq!(inbox_files(&sshd).len(), 2, "the upload is still in the inbox");
    a.profile.set_photo_uploads_paused(false).await;
    assert_adopted_once(&a.profile, &req, &body, &sshd).await;
    assert!(a.profile.uploads_missing_source().unwrap().is_empty());
    a.profile.shutdown().await;
}

/// The app and the background pass adopt the same upload at the same time. They used to write
/// the same staged file together, so that one failed, or submitted a copy the other was still
/// writing. One runs after the other: every call answers, there is one copy, and it is whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adopting_one_upload_at_the_same_time_stages_it_once() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let a = setup(&server, &sshd, "adopt-twice").await;
    let p = &a.profile;
    let body = content(3_000_000, 13, b"ADOPTED-TWICE");
    p.set_photo_uploads_paused(true).await;
    let r = upload(&server, p, &body).await;
    let req = AdoptionRequest::from_result(&r, draft("library/twice")).unwrap();
    let call = || p.adopt_upload(req.clone(), Duration::ZERO);
    let (first, second, third, pass) = tokio::join!(call(), call(), call(), p.adopt_pending());
    for got in [first, second, third] {
        assert_eq!(got.unwrap(), AdoptionOutcome::Pending("submitted".into()));
    }
    pass.unwrap();
    let copies = adopt_copies(&a.dir);
    assert_eq!(copies.len(), 1, "{copies:?}");
    assert!(std::fs::read(&copies[0]).unwrap() == body, "the copy is whole");
    p.set_photo_uploads_paused(false).await;
    assert_adopted_once(p, &req, &body, &sshd).await;
    p.shutdown().await;
}
