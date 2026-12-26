// SPDX-License-Identifier: Apache-2.0
//! Share links from the core through the real server into the real browser viewer.
//!
//! The core creates links on a local `sshd` "box" (SFTP in its root, as a Storage Box home); the
//! real `tdrive-server` serves them on its share listener through the read-only reader key and
//! serves the viewer from `server/share-viewer/`; the viewer's own modules
//! (`assets/tshare.js` + `tshare.wasm` + `assets/objstream.js`, as served) decrypt them in Node
//! (`server/share-viewer/test/e2e/run.mjs`), and optionally in headless browsers
//! (`test/e2e/browser.mjs`, `TDRIVE_E2E_BROWSERS=chrome,firefox`).
//!
//! Covered: a `photos` link (photo with a local original, a 40 MB video, a Live Photo, all with
//! thumbnails), a `files` link of a folder with subfolders (a hard-linked multi-segment file and
//! re-encrypted packed files), a single-file link, a single-file `.zip` link (downloads as an
//! attachment, never opens); every object and thumbnail compared by
//! SHA-256, 50 random ranges of the video equal to plaintext slices; wrong secret = unknown id
//! (identical 404); tampered manifest, segment and thumbnail refused; revoked and expired → 410,
//! takedown → 451, per-share egress → 429 `share_egress_exceeded`, per-share request rate → 429
//! `rate_limited`; the viewer's header set and CSP; on the wire (a recording proxy in front of the
//! share listener) the fragment never appears and the token only in `Authorization: TDShare`; the
//! server's log never holds a secret, token, share id or plaintext; no plaintext on the box.
//!
//! Needs `node` ≥ 22 (skipped otherwise); real media need `ffmpeg` (synthetic bytes otherwise,
//! and the browser part is skipped).

mod common;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::*;
use tcore_app::{
    LocalOriginal, NodeId, OriginalSource, PhotoItemType, PhotoShareInput, RenditionInput,
    ShareItemInput, ShareKind, ShareRequest, ShareSummary,
};
use tcore_share::link::{Link, LinkOptions};
use tcore_store::testing::LocalSshd;

const IDLE: Duration = Duration::from_secs(60);
const MARKER: &[u8] = b"SHARE-VIEWER-E2E-PLAINTEXT-MARKER";
const NODE_TIMEOUT: Duration = Duration::from_secs(600);
/// The archive of the single-file `.zip` link (non-ASCII, so both header forms of the name count).
const ARCHIVE_NAME: &str = "Ponuka klient č.1.zip";

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn tok() -> tcore_api::CancelToken {
    tcore_api::CancelToken::new()
}

fn home(sshd: &LocalSshd) -> String {
    std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned()
}

fn hex(id: &[u8; 16]) -> String {
    id.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn share_folder(sshd: &LocalSshd, id: &[u8; 16]) -> PathBuf {
    Path::new(&home(sshd)).join("drive").join("shares").join(hex(id))
}

fn viewer_dir() -> PathBuf {
    std::fs::canonicalize(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../server/share-viewer"),
    )
    .unwrap()
}

/// Whether `node` ≥ 22 (global `fetch`, `WebSocket`, web streams) is on the `PATH`.
fn node_available() -> bool {
    let Ok(out) = std::process::Command::new("node").arg("--version").output() else {
        return false;
    };
    let v = String::from_utf8_lossy(&out.stdout);
    out.status.success()
        && v.trim()
            .trim_start_matches('v')
            .split('.')
            .next()
            .and_then(|m| m.parse::<u32>().ok())
            .is_some_and(|m| m >= 22)
}

fn ffmpeg(args: &[&str], out: &Path) -> bool {
    std::process::Command::new("ffmpeg")
        .args(["-v", "error", "-y"])
        .args(args)
        .arg(out)
        .status()
        .is_ok_and(|s| s.success())
}

/// Runs a script of `server/share-viewer/test/e2e/` and fails the test when it fails. The
/// scripts never print a link, secret or token.
async fn node(script: &str, args: &[&str]) {
    let path = viewer_dir().join("test").join("e2e").join(script);
    let child = tokio::process::Command::new("node")
        .arg(&path)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("node starts");
    let out = tokio::time::timeout(NODE_TIMEOUT, child.wait_with_output())
        .await
        .unwrap_or_else(|_| panic!("node {script} {args:?} timed out"))
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    println!("---- node {script} {args:?}\n{stdout}{stderr}");
    assert!(out.status.success(), "node {script} {args:?} failed:\n{stdout}\n{stderr}");
}

/// Test media with the plaintext marker inside (a JPEG comment segment, a trailing MP4 `free`
/// box) so a leak of any of them is found by [`contains`].
struct Media {
    real: bool,
    photo: PathBuf,
    photo_thumb: PathBuf,
    original: PathBuf,
    video: PathBuf,
    video_thumb: PathBuf,
    live: PathBuf,
    live_motion: PathBuf,
    live_thumb: PathBuf,
}

fn media(dir: &Path) -> Media {
    let real = std::process::Command::new("ffmpeg")
        .arg("-version")
        .output()
        .is_ok_and(|o| o.status.success());
    let jpeg = |name: &str, w: u32, h: u32, seed: u8| {
        let path = dir.join(name);
        let size = format!("testsrc2=size={w}x{h}");
        if real && ffmpeg(&["-f", "lavfi", "-i", &size, "-frames:v", "1", "-q:v", "3"], &path) {
            // A COM segment right after SOI.
            let bytes = std::fs::read(&path).unwrap();
            assert_eq!(&bytes[..2], &[0xff, 0xd8]);
            let mut payload = MARKER.to_vec();
            payload.extend_from_slice(name.as_bytes());
            let len = u16::try_from(payload.len() + 2).unwrap();
            let mut out = vec![0xff, 0xd8, 0xff, 0xfe];
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&payload);
            out.extend_from_slice(&bytes[2..]);
            std::fs::write(&path, out).unwrap();
        } else {
            std::fs::write(&path, content(usize::try_from(w * h / 20).unwrap(), seed, MARKER))
                .unwrap();
        }
        path
    };
    let mp4 = |name: &str, size: &str, secs: &str, rate: &str, synthetic: usize, seed: u8| {
        let path = dir.join(name);
        let src = format!("testsrc2=size={size}:rate=30");
        let args = [
            "-f",
            "lavfi",
            "-i",
            &src,
            "-t",
            secs,
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-pix_fmt",
            "yuv420p",
            "-b:v",
            rate,
            "-maxrate",
            rate,
            "-bufsize",
            "32M",
            "-movflags",
            "+faststart",
        ];
        if real && ffmpeg(&args, &path) {
            let mut bytes = std::fs::read(&path).unwrap();
            let mut payload = MARKER.to_vec();
            payload.extend_from_slice(name.as_bytes());
            bytes.extend_from_slice(&u32::try_from(payload.len() + 8).unwrap().to_be_bytes());
            bytes.extend_from_slice(b"free");
            bytes.extend_from_slice(&payload);
            std::fs::write(&path, bytes).unwrap();
        } else {
            std::fs::write(&path, content(synthetic, seed, MARKER)).unwrap();
        }
        path
    };
    Media {
        real,
        photo: jpeg("photo.jpg", 1600, 1200, 1),
        photo_thumb: jpeg("photo-thumb.jpg", 320, 240, 2),
        original: jpeg("IMG_0001.JPG", 3000, 2000, 3),
        video: mp4("video.mp4", "1280x720", "20", "16.5M", 41 << 20, 4),
        video_thumb: jpeg("video-thumb.jpg", 320, 180, 5),
        live: jpeg("live.jpg", 1200, 1600, 6),
        live_motion: mp4("live.mp4", "640x480", "3", "1M", 400_000, 7),
        live_thumb: jpeg("live-thumb.jpg", 240, 320, 8),
    }
}

fn rendition(path: &Path, mime: &str) -> RenditionInput {
    RenditionInput { path: path.to_path_buf(), mime: mime.into(), sha256: None }
}

fn still(m: &Media) -> PhotoShareInput {
    PhotoShareInput {
        item_type: PhotoItemType::Photo,
        asset: None,
        source_key: Some("viewer-e2e-photo".into()),
        web: rendition(&m.photo, "image/jpeg"),
        motion: None,
        thumbnail: Some(rendition(&m.photo_thumb, "image/jpeg")),
        width: 1600,
        height: 1200,
        duration_ms: 0,
        taken: Some("2026-07-14T18:03:22".into()),
        original: Some(OriginalSource::Local(LocalOriginal {
            path: m.original.clone(),
            mime: "image/jpeg".into(),
        })),
        original_motion: None,
        name: Some("IMG_0001.JPG".into()),
    }
}

fn photos_request(m: &Media, expires_at: u64) -> ShareRequest {
    let video = PhotoShareInput {
        item_type: PhotoItemType::Video,
        asset: None,
        source_key: Some("viewer-e2e-video".into()),
        web: rendition(&m.video, "video/mp4"),
        motion: None,
        thumbnail: Some(rendition(&m.video_thumb, "image/jpeg")),
        width: 1280,
        height: 720,
        duration_ms: 20_000,
        taken: Some("2026-07-15T09:00:00".into()),
        original: None,
        original_motion: None,
        name: None,
    };
    let live = PhotoShareInput {
        item_type: PhotoItemType::Live,
        asset: None,
        source_key: Some("viewer-e2e-live".into()),
        web: rendition(&m.live, "image/jpeg"),
        motion: Some(rendition(&m.live_motion, "video/mp4")),
        thumbnail: Some(rendition(&m.live_thumb, "image/jpeg")),
        width: 1200,
        height: 1600,
        duration_ms: 3_000,
        taken: None,
        original: None,
        original_motion: None,
        name: None,
    };
    ShareRequest {
        kind: ShareKind::Photos,
        title: Some("Summer 2026".into()),
        expires_at,
        items: vec![
            ShareItemInput::Photo(still(m)),
            ShareItemInput::Photo(video),
            ShareItemInput::Photo(live),
        ],
    }
}

fn one_photo(m: &Media, expires_at: u64) -> ShareRequest {
    ShareRequest {
        kind: ShareKind::Photos,
        title: None,
        expires_at,
        items: vec![ShareItemInput::Photo(still(m))],
    }
}

/// Text with the marker in every line (valid UTF-8, so the viewer may show it inline).
fn text(lines: usize, tag: &str) -> Vec<u8> {
    let mut s = String::new();
    let marker = std::str::from_utf8(MARKER).unwrap();
    for i in 0..lines {
        let _ = writeln!(s, "{tag} line {i:04} {marker} – žluťoučký kůň");
    }
    s.into_bytes()
}

fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_path(p: &Path) -> String {
    json_str(&p.to_string_lossy())
}

/// The secret (fragment), the access token and the share id of a link: none of them may reach
/// the server's log.
fn link_secrets(url: &str) -> Vec<String> {
    let link = Link::parse_with(url, LinkOptions { allow_http_localhost: true }).unwrap();
    let fragment = url.rsplit('#').next().unwrap().to_owned();
    let id = url.rsplit('/').next().unwrap().split('#').next().unwrap().to_owned();
    vec![fragment, link.keys().access_token().to_base64().to_string(), id]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines, reason = "one linear end-to-end scenario")]
async fn the_viewer_opens_links_made_by_the_core() {
    let Some(sshd) = sshd_in_root() else { return };
    if !node_available() {
        eprintln!("SKIPPED: node >= 22 not found");
        return;
    }
    let viewer = viewer_dir();
    let viewer_text = viewer.to_string_lossy().into_owned();
    // The production limits for the request rate would be hit by the many ranged reads of this
    // run (two clients on one share within a minute); the limit itself is tested at the end.
    let mut server = TestServer::start_with(&[
        ("TDRIVE_SHARES__VIEWER_DIR", &viewer_text),
        ("TDRIVE_LOG__FILTER", "info"),
        ("TDRIVE_SHARES__REQUESTS_PER_SHARE_PER_MIN", "100000.0"),
        ("TDRIVE_SHARES__REQUESTS_PER_IP_PER_MIN", "100000.0"),
    ])
    .await;
    let d = device(&server.url(), "viewer-a", false).await;
    sign_up(&server, &d, &email(), "pw").await;
    connect(&d, &sshd, None).await;
    d.profile.set_up_share_reader_for_tests(Some("pw".into()), &home(&sshd)).await.unwrap();
    let work = scratch("viewer-work");
    let m = media(&work);

    // A drive folder with subfolders: Trip/{notes.txt, Docs/{big.bin, small.txt, Deep/deep.txt}}
    // and a single file readme.txt at the root. big.bin has 5 segments (4 KiB in the test
    // configuration) and is hard-linked; the small ones are packed and re-encrypted.
    let notes = text(20, "notes");
    let big = content(20_000, 7, MARKER);
    let small = text(10, "small");
    let deep = text(5, "deep");
    let readme = text(40, "readme");
    let trip = d.profile.create_folder(NodeId::ROOT, "Trip").await.unwrap();
    let docs = d.profile.create_folder(trip, "Docs").await.unwrap();
    let deep_dir = d.profile.create_folder(docs, "Deep").await.unwrap();
    let write_plain = |name: &str, bytes: &[u8]| {
        let p = work.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    };
    let notes_path = write_plain("notes.txt", &notes);
    let big_path = write_plain("big.bin", &big);
    let small_path = write_plain("small.txt", &small);
    let deep_path = write_plain("deep.txt", &deep);
    let readme_path = write_plain("readme.txt", &readme);
    d.profile.import_file(trip, &notes_path, None).await.unwrap();
    d.profile.import_file(docs, &big_path, None).await.unwrap();
    d.profile.import_file(docs, &small_path, None).await.unwrap();
    d.profile.import_file(deep_dir, &deep_path, None).await.unwrap();
    let readme_node = d.profile.import_file(NodeId::ROOT, &readme_path, None).await.unwrap();
    // A single-file link to an archive (not an inline type): it must download, never open.
    let archive = content(50_000, 11, MARKER);
    let archive_path = write_plain(ARCHIVE_NAME, &archive);
    let archive_node = d.profile.import_file(NodeId::ROOT, &archive_path, None).await.unwrap();
    let st = d.profile.wait_idle(IDLE).await;
    assert_eq!(st.pending_uploads, 0, "{st:?}");

    let create = |r: ShareRequest| {
        let p = &d.profile;
        async move { p.create_share(r, None, &tok()).await.unwrap() }
    };
    let photos: ShareSummary = create(photos_request(&m, now() + 7 * 86_400)).await;
    let files = create(ShareRequest {
        kind: ShareKind::Files,
        title: None,
        expires_at: now() + 3600,
        items: vec![ShareItemInput::DriveFolderContents { node: trip }],
    })
    .await;
    let single = create(ShareRequest {
        kind: ShareKind::Files,
        title: None,
        expires_at: now() + 3600,
        items: vec![ShareItemInput::DriveNode { node: readme_node }],
    })
    .await;
    let archive_link = create(ShareRequest {
        kind: ShareKind::Files,
        title: None,
        expires_at: now() + 3600,
        items: vec![ShareItemInput::DriveNode { node: archive_node }],
    })
    .await;
    let short = create(one_photo(&m, now() + 5)).await;
    let taken = create(one_photo(&m, now() + 3600)).await;
    assert_eq!((photos.item_count, files.item_count, single.item_count), (3, 6, 1));
    assert_eq!(archive_link.item_count, 1);

    // The plan for the scripts: links, folders on the box, expected plaintext files.
    let plan_path = work.join("plan.json");
    let photo_items = format!(
        "[{{\"type\":\"photo\",\"name\":\"IMG_0001.JPG\",\"web\":{},\"thumb\":{},\"original\":{}}},\
         {{\"type\":\"video\",\"name\":null,\"web\":{},\"thumb\":{}}},\
         {{\"type\":\"live\",\"name\":null,\"web\":{},\"motion\":{},\"thumb\":{}}}]",
        json_path(&m.photo),
        json_path(&m.photo_thumb),
        json_path(&m.original),
        json_path(&m.video),
        json_path(&m.video_thumb),
        json_path(&m.live),
        json_path(&m.live_motion),
        json_path(&m.live_thumb),
    );
    let tree = format!(
        "[{{\"path\":\"Docs\",\"type\":\"folder\"}},{{\"path\":\"Docs/Deep\",\"type\":\"folder\"}},\
         {{\"path\":\"notes.txt\",\"type\":\"file\",\"original\":{}}},\
         {{\"path\":\"Docs/big.bin\",\"type\":\"file\",\"original\":{}}},\
         {{\"path\":\"Docs/small.txt\",\"type\":\"file\",\"original\":{}}},\
         {{\"path\":\"Docs/Deep/deep.txt\",\"type\":\"file\",\"original\":{}}}]",
        json_path(&notes_path),
        json_path(&big_path),
        json_path(&small_path),
        json_path(&deep_path),
    );
    let link = |s: &ShareSummary, rest: &str| {
        format!(
            "{{\"url\":{},\"dir\":{}{rest}}}",
            json_str(&s.url),
            json_path(&share_folder(&sshd, &s.id))
        )
    };
    let plan = format!(
        "{{\"server\":{},\"real_media\":{},\"links\":{{\
         \"photos\":{},\"files\":{},\"single\":{},\"archive\":{},\"short\":{},\"taken\":{}}}}}",
        json_str(&format!("http://127.0.0.1:{}", server.share_port)),
        m.real,
        link(
            &photos,
            &format!(",\"kind\":\"photos\",\"title\":\"Summer 2026\",\"items\":{photo_items}")
        ),
        link(&files, &format!(",\"kind\":\"files\",\"title\":\"Trip\",\"tree\":{tree}")),
        link(
            &single,
            &format!(
                ",\"kind\":\"files\",\"tree\":[{{\"path\":\"readme.txt\",\
                 \"type\":\"file\",\"original\":{}}}]",
                json_path(&readme_path)
            )
        ),
        link(
            &archive_link,
            &format!(
                ",\"kind\":\"files\",\"tree\":[{{\"path\":{},\
                 \"type\":\"file\",\"original\":{}}}]",
                json_str(ARCHIVE_NAME),
                json_path(&archive_path)
            )
        ),
        link(&short, ""),
        link(&taken, ""),
    );
    std::fs::write(&plan_path, plan).unwrap();
    let plan_arg = plan_path.to_string_lossy().into_owned();
    let plan_arg = plan_arg.as_str();

    // Node: every object of the three links decrypted through the real server.
    node("run.mjs", &[plan_arg, "open"]).await;

    // Browsers (opt-in: they are heavy and need real media).
    let browsers = std::env::var("TDRIVE_E2E_BROWSERS").unwrap_or_default();
    let browsers: Vec<&str> = browsers.split(',').filter(|b| !b.trim().is_empty()).collect();
    if browsers.is_empty() || !m.real {
        eprintln!(
            "browser part not run (set TDRIVE_E2E_BROWSERS=chrome,firefox; needs ffmpeg: {})",
            m.real
        );
    } else {
        let mut args = vec![plan_arg, "viewer"];
        args.extend(&browsers);
        node("browser.mjs", &args).await;
    }

    // Revoked: 410 at once.
    d.profile.revoke_share(&files.id).await.unwrap();
    node("run.mjs", &[plan_arg, "gone", "files", "410", "revoked"]).await;
    // Expired: 410.
    let wait = u64::try_from(short.expires_at).unwrap().saturating_sub(now()) + 1;
    tokio::time::sleep(Duration::from_secs(wait)).await;
    node("run.mjs", &[plan_arg, "gone", "short", "410", "expired"]).await;
    // Taken down by the operator: 451 with the reason.
    let taken_id = taken.url.rsplit('/').next().unwrap().split('#').next().unwrap().to_owned();
    server.cli(&["shares", "disable", &taken_id, "--reason", "abuse"]).await;
    node("run.mjs", &[plan_arg, "gone", "taken", "451", "abuse"]).await;
    if !browsers.is_empty() && m.real {
        let mut args = vec![plan_arg, "states"];
        args.extend(&browsers);
        node("browser.mjs", &args).await;
    }

    // Per-share egress: a small daily budget cuts the video and then answers 429; another link
    // of the account still reads.
    server.set_env("TDRIVE_SHARES__EGRESS_PER_SHARE_PER_DAY", "4194304");
    server.restart().await;
    node("run.mjs", &[plan_arg, "egress", "photos", "single"]).await;
    // Per-share request rate: 429 `rate_limited` with Retry-After; another link still answers.
    server.set_env("TDRIVE_SHARES__EGRESS_PER_SHARE_PER_DAY", "10737418240");
    server.set_env("TDRIVE_SHARES__REQUESTS_PER_SHARE_PER_MIN", "5.0");
    server.restart().await;
    node("run.mjs", &[plan_arg, "rate", "single", "photos"]).await;

    // The server's log (info level, every run above): no secret, token, share id or plaintext.
    let log = server.output();
    assert!(log.contains("share object stream"), "the log was captured at info level");
    for s in [&photos, &files, &single, &archive_link, &short, &taken] {
        for secret in link_secrets(&s.url) {
            assert!(!log.contains(&secret), "a link secret, token or id is in the server log");
        }
        assert!(!log.contains(&hex(&s.id)), "a share id (hex) is in the server log");
    }
    assert!(!log.as_bytes().windows(MARKER.len()).any(|w| w == MARKER));
    // No plaintext on the box's share folders or in the server's directory.
    let box_shares = Path::new(&home(&sshd)).join("drive").join("shares");
    assert_eq!(contains(&files_below(&box_shares), MARKER), None);
    assert_eq!(contains(&files_below(&server.dir), MARKER), None);

    d.profile.shutdown().await;
    server.stop().await;
    let _ = std::fs::remove_dir_all(&work);
}
