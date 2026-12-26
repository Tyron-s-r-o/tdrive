// SPDX-License-Identifier: Apache-2.0
//! Google Takeout import end to end: a synthetic export in three ZIP parts (a
//! sidecar in another part than its photo, a truncated sidecar name, a Live Photo pair, an
//! album, a trashed item, an item without metadata, bursts) imported into a library that
//! already holds phone backups of some of the same photos: same bytes, re-encoded
//! ("Storage saver"), HEIC on the phone and JPEG in Takeout. Then pause and resume, and a
//! second import of the same export that adds nothing.

#![allow(
    missing_docs,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::unwrap_used,
    clippy::many_single_char_names,
    clippy::match_wild_err_arm,
    reason = "test"
)]

mod common;

use std::time::Duration;

use common::{TestServer, connect, device, email, sign_up, sshd};
use takeout_import::fixture::{Fixture, Parts, SidecarSpec};
use tcore_app::{
    AssetDraft, CaptureTime, NodeId, PhotoShape, Profile, ResourceRole, SamePhoto, TakeoutPhase,
    TakeoutProgress, TakeoutRunOptions, TakeoutSource, TimeSource,
};
use tcore_meta::db::photo::TimelineFilter;
use tcore_meta::photo::{GeoPoint, K_LOCATION, kind};

const PW: &str = "correct horse battery staple";

/// 2019-05-09T15:47:33Z and friends (seconds).
const T1: i64 = 1_557_416_853;
const T2: i64 = 1_583_079_111;
const T3: i64 = 1_600_000_000;
const T4: i64 = 1_610_705_410;
const T5: i64 = 1_620_000_000;
const T6: i64 = 1_630_000_000;
const T7: i64 = 1_640_000_000;

/// A JPEG the probe reads: SOI, SOF0 (size), a comment (`tag`, padded), EOI.
fn jpeg(w: u16, h: u16, tag: &str, pad: usize) -> Vec<u8> {
    let mut v = vec![0xFF, 0xD8, 0xFF, 0xC0, 0, 17, 8];
    v.extend_from_slice(&h.to_be_bytes());
    v.extend_from_slice(&w.to_be_bytes());
    v.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    let mut body = tag.as_bytes().to_vec();
    body.resize(tag.len() + pad, b'.');
    for chunk in body.chunks(60_000) {
        v.extend_from_slice(&[0xFF, 0xFE]);
        v.extend_from_slice(&u16::try_from(chunk.len() + 2).unwrap().to_be_bytes());
        v.extend_from_slice(chunk);
    }
    v.extend_from_slice(&[0xFF, 0xD9]);
    v
}

/// A minimal MP4 (`moov` › `mvhd` + `tkhd`).
fn mp4(w: u32, h: u32, ms: u32, tag: &str) -> Vec<u8> {
    fn bx(ty: [u8; 4], body: &[u8]) -> Vec<u8> {
        let mut v = u32::try_from(body.len() + 8).unwrap().to_be_bytes().to_vec();
        v.extend_from_slice(&ty);
        v.extend_from_slice(body);
        v
    }
    let mut mvhd = vec![0u8; 100];
    mvhd[12..16].copy_from_slice(&1000u32.to_be_bytes());
    mvhd[16..20].copy_from_slice(&ms.to_be_bytes());
    let mut tkhd = vec![0u8; 84];
    tkhd[40..44].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    tkhd[76..80].copy_from_slice(&(w << 16).to_be_bytes());
    tkhd[80..84].copy_from_slice(&(h << 16).to_be_bytes());
    let mut moov = bx(*b"mvhd", &mvhd);
    moov.extend(bx(*b"trak", &bx(*b"tkhd", &tkhd)));
    let mut v = bx(*b"ftyp", b"isom\0\0\0\0isommp42");
    v.extend(bx(*b"mdat", tag.as_bytes()));
    v.extend(bx(*b"moov", &moov));
    v
}

fn phone(source: &str, t_ms: i64, w: u32, h: u32, extra: u32) -> AssetDraft {
    AssetDraft {
        source_key: Some(source.into()),
        role: Some(ResourceRole::Original),
        capture: Some(CaptureTime {
            utc_ms: t_ms,
            tz_offset_min: Some(120),
            source: TimeSource::Library,
        }),
        kind: kind::PHOTO | extra,
        width: w,
        height: h,
        uti: Some("public.heic".into()),
        ..AssetDraft::default()
    }
}

async fn import_phone(
    p: &Profile,
    dir: &std::path::Path,
    name: &str,
    bytes: &[u8],
    d: AssetDraft,
) -> NodeId {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    p.import_photo_resource(&path, d).await.unwrap().0
}

fn all_assets(p: &Profile) -> Vec<NodeId> {
    let filter = TimelineFilter::default();
    let mut out = Vec::new();
    let page = p.photo_page(filter, None, None, 10_000).unwrap();
    for r in page {
        out.push(r.id);
    }
    out
}

async fn run(p: &Profile, job: &str, sources: &[TakeoutSource], budget: u64) -> TakeoutProgress {
    let fut = p.takeout_run(
        job,
        sources.to_vec(),
        TakeoutRunOptions { staging_budget_bytes: budget, scan_only: false },
    );
    match tokio::time::timeout(Duration::from_secs(300), fut).await {
        Ok(r) => r.unwrap(),
        Err(_) => panic!("import did not finish: {:?}", p.takeout_progress(job).unwrap()),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn takeout_import_dedups_against_phone_backups_and_resumes() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start().await;
    let d = device(&server.url(), "takeout", false).await;
    sign_up(&server, &d, &email(), PW).await;
    connect(&d, &sshd, None).await;
    let p = &d.profile;
    let files = d.dir.join("phone");
    std::fs::create_dir_all(&files).unwrap();

    // ---- The library before: phone backups ----------------------------------------------
    // A: the original HEIC of the photo Google re-encoded (4032×3024, ms precision).
    let heic_a = b"phone HEIC original A".repeat(40);
    let a = import_phone(
        p,
        &files,
        "a.heic",
        &heic_a,
        phone("ph:A", T1 * 1000 + 412, 4032, 3024, kind::LIVE),
    )
    .await;
    // B: the very bytes Takeout also has.
    let same_b = jpeg(1600, 1200, "identical B", 0);
    let b =
        import_phone(p, &files, "b.jpg", &same_b, phone("ph:B", T2 * 1000, 1600, 1200, 0)).await;
    // Two burst shots in one second (library side).
    let c1 = import_phone(
        p,
        &files,
        "c1.heic",
        b"burst c1",
        phone("ph:C1", T3 * 1000 + 100, 4032, 3024, 0),
    )
    .await;
    let c2 = import_phone(
        p,
        &files,
        "c2.heic",
        b"burst c2",
        phone("ph:C2", T3 * 1000 + 400, 4032, 3024, 0),
    )
    .await;
    // One photo at T4; the export has two different photos of that second.
    let e = import_phone(
        p,
        &files,
        "e.heic",
        b"photo e",
        phone("ph:E", T4 * 1000 + 200, 4032, 3024, 0),
    )
    .await;
    // The library index follows the server-accepted tree: wait until the backups are in.
    p.wait_idle(Duration::from_secs(120)).await;
    let before =
        common::eventually(Duration::from_secs(120), || (all_assets(p).len() == 5).then_some(5))
            .await
            .unwrap();

    // ---- The export ---------------------------------------------------------------------
    let mut f = Fixture::new();
    // Re-encoded A: smaller, JPEG, whole seconds, favourite + description + location.
    f.raw("Photos from 2019", "IMG_0001.jpg", jpeg(2016, 1512, "storage saver A", 3000));
    let spec_a = SidecarSpec::new("IMG_0001.HEIC", T1).desc("Lake").geo(46.5, 8.25).fav();
    f.sidecar("Photos from 2019", "IMG_0001.jpg.supplemental-metadata.json", &spec_a);
    // Identical B.
    f.raw("Photos from 2020", "IMG_0002.jpg", same_b.clone());
    f.sidecar("Photos from 2020", "IMG_0002.jpg.json", &SidecarSpec::new("IMG_0002.jpg", T2));
    // Truncated sidecar name (47-character media name).
    let long = format!("{}.jpg", "c".repeat(43));
    f.raw("Photos from 2020", &long, jpeg(800, 600, "long name", 3000));
    f.sidecar(
        "Photos from 2020",
        &format!("{}.json", &long[..46]),
        &SidecarSpec::new(&long, T2 + 50),
    );
    // Live Photo pair.
    f.raw("Photos from 2020", "IMG_1234.HEIC", jpeg(3024, 4032, "live still", 3000));
    f.raw("Photos from 2020", "IMG_1234.MP4", mp4(1080, 1920, 2500, "live video"));
    f.sidecar(
        "Photos from 2020",
        "IMG_1234.HEIC.json",
        &SidecarSpec::new("IMG_1234.HEIC", T2 + 100),
    );
    // An album: its own copy of a photo plus album metadata.
    let trip = jpeg(1200, 800, "trip photo", 3000);
    f.raw("Photos from 2020", "IMG_0005.jpg", trip.clone());
    f.sidecar("Photos from 2020", "IMG_0005.jpg.json", &SidecarSpec::new("IMG_0005.jpg", T2 + 200));
    f.raw("Trip to Bled", "IMG_0005.jpg", trip);
    f.sidecar("Trip to Bled", "IMG_0005.jpg.json", &SidecarSpec::new("IMG_0005.jpg", T2 + 200));
    f.album_meta("Trip to Bled", "metadata.json", "Trip to Bled", "", false);
    // In Google's trash.
    f.raw("Photos from 2020", "IMG_0006.jpg", jpeg(640, 480, "trashed", 0));
    let mut trashed = SidecarSpec::new("IMG_0006.jpg", T2 + 300);
    trashed.trashed = true;
    f.sidecar("Photos from 2020", "IMG_0006.jpg.json", &trashed);
    // Same moment as the library burst C1/C2: ambiguous, imported.
    f.raw("Photos from 2020", "IMG_0007.jpg", jpeg(2016, 1512, "burst c re-encoded", 0));
    f.sidecar("Photos from 2020", "IMG_0007.jpg.json", &SidecarSpec::new("IMG_0007.jpg", T3));
    // Two different photos of second T4 (and one library photo E fits both): never merged.
    f.raw("Photos from 2021", "IMG_0008.jpg", jpeg(2016, 1512, "series 1", 0));
    f.sidecar("Photos from 2021", "IMG_0008.jpg.json", &SidecarSpec::new("IMG_0008.jpg", T4));
    f.raw("Photos from 2021", "IMG_0009.jpg", jpeg(2016, 1512, "series 2", 0));
    f.sidecar("Photos from 2021", "IMG_0009.jpg.json", &SidecarSpec::new("IMG_0009.jpg", T4));
    // No sidecar, no EXIF: imported with a fallback date and reported.
    f.raw("Photos from 2021", "random.jpg", jpeg(500, 500, "no metadata", 0));
    // A photo unlike anything in the library (control).
    f.raw("Photos from 2021", "IMG_0010.jpg", jpeg(1000, 1000, "new", 0));
    f.sidecar("Photos from 2021", "IMG_0010.jpg.json", &SidecarSpec::new("IMG_0010.jpg", T5));

    // Only in Google so far (re-encoded), in the album, a favourite with a caption: the phone's
    // original arrives later.
    let x_small = jpeg(2016, 1512, "storage saver X", 0);
    f.raw("Photos from 2021", "IMG_0011.jpg", x_small.clone());
    f.sidecar(
        "Photos from 2021",
        "IMG_0011.jpg.json",
        &SidecarSpec::new("IMG_0011.jpg", T6).desc("Bled").fav(),
    );
    f.raw("Trip to Bled", "IMG_0011.jpg", x_small);
    f.sidecar(
        "Trip to Bled",
        "IMG_0011.jpg.json",
        &SidecarSpec::new("IMG_0011.jpg", T6).desc("Bled").fav(),
    );
    // Archived in Google Photos: imported hidden.
    f.raw("Photos from 2021", "IMG_0012.jpg", jpeg(900, 900, "archived", 0));
    let mut archived = SidecarSpec::new("IMG_0012.jpg", T7);
    archived.archived = true;
    f.sidecar("Photos from 2021", "IMG_0012.jpg.json", &archived);

    let zips = f
        .write_zips(&d.dir.join("export"), &Parts::Seeded { n: 3, seed: 7 }, "20261222T100000Z")
        .unwrap();
    // The sidecar of IMG_0001 sits in another part than its photo in this layout? Force one:
    // the split layout is tested by the scanner; here three seeded parts mix them.
    let sources: Vec<TakeoutSource> = zips
        .iter()
        .map(|z| TakeoutSource {
            name: z.file_name().unwrap().to_string_lossy().into_owned(),
            path: z.clone(),
        })
        .collect();

    // ---- Review: the plan's figures, nothing imported -------------------------------------
    let job = p.takeout_create(&sources).unwrap().job;
    let planned = p.takeout_scan(&job, sources.clone()).await.unwrap();
    assert_eq!(planned.phase, TakeoutPhase::Ready, "{planned:?}");
    assert_eq!(planned.items_found, 13);
    assert_eq!(planned.handled(), 0);
    assert_eq!(all_assets(p).len(), before);

    // ---- Run, paused once on the way ------------------------------------------------------
    let p2 = p.clone();
    let (j2, s2) = (job.clone(), sources.clone());
    let task = tokio::spawn(async move { run(&p2, &j2, &s2, 0).await });
    // Pause as soon as it runs, then continue.
    for _ in 0..2000 {
        if p.takeout_progress(&job).unwrap().imported > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    p.takeout_pause(&job).unwrap();
    let paused = task.await.unwrap();
    assert!(matches!(paused.phase, TakeoutPhase::Paused | TakeoutPhase::Done), "{paused:?}");
    // A restart: the job is listed with its figures.
    assert!(p.takeout_jobs().iter().any(|j| j.job == job));
    // Tiny staging budget: every item waits for the uploads before it.
    let done = run(p, &job, &sources, 1).await;
    assert_eq!(done.phase, TakeoutPhase::Done, "{done:?}");

    // ---- Figures ------------------------------------------------------------------------
    // Items: A, B, long, live, trip, trashed, burst-c, 8, 9, random, 10, X, archived = 13.
    assert_eq!(done.items_found, 13, "{done:?}");
    assert_eq!(done.skipped_trashed, 1);
    assert_eq!(done.already_in_library, 2, "A (re-encoded) and B (same bytes): {done:?}");
    assert_eq!(done.imported, 10, "{done:?}");
    assert_eq!(done.hidden_archived, 1);
    assert_eq!(done.failed, 0, "{:?}", done.attention);
    assert_eq!(done.no_metadata, 1);
    assert_eq!(done.live_pairs, 1);
    assert_eq!(done.albums, 1);
    assert_eq!(done.bytes_done, done.bytes_total);
    assert!(done.attention.iter().any(|a| a.category == "no_metadata" && a.name == "random.jpg"));

    p.wait_idle(Duration::from_secs(120)).await;
    let after = common::eventually(Duration::from_secs(120), || {
        let a = all_assets(p);
        (a.len() >= before + 9).then_some(a)
    })
    .await
    .unwrap();
    assert_eq!(after.len(), before + 9, "no duplicates of A and B; the archived one is hidden");
    let archived_rows = p.photo_rows_in_time_window(T7 * 1000, T7 * 1000).unwrap();
    assert!(archived_rows.len() == 1 && archived_rows[0].hidden, "{archived_rows:?}");

    // A: kept the phone's original, gained the Takeout facts.
    let da = p.photo_asset(a).unwrap();
    assert!(da.favorite);
    assert_eq!(da.caption.as_deref(), Some("Lake"));
    let loc = GeoPoint::decode(&p.photo_asset_attr(a, K_LOCATION).unwrap().unwrap()).unwrap();
    assert!((loc.lat - 46.5).abs() < 1e-9 && (loc.lon - 8.25).abs() < 1e-9);
    assert_eq!(da.facts.width, 4032, "the phone's original stays");
    assert_eq!(da.resources.len(), 1);
    let _ = b;
    // C1, C2, E untouched; the export's T3/T4 photos are new assets.
    for x in [c1, c2, e] {
        assert!(!p.photo_asset(x).unwrap().favorite);
    }
    let rows_t4 = p.photo_rows_in_time_window(T4 * 1000 - 2000, T4 * 1000 + 2000).unwrap();
    assert_eq!(rows_t4.len(), 3, "E plus both series photos");
    let rows_t3 = p.photo_rows_in_time_window(T3 * 1000 - 2000, T3 * 1000 + 2000).unwrap();
    assert_eq!(rows_t3.len(), 3, "C1, C2 plus the re-encoded copy (ambiguous, kept)");

    // The Live Photo: one asset, still + paired video, flagged live.
    let live = after
        .iter()
        .map(|id| p.photo_asset(*id).unwrap())
        .find(|x| {
            x.facts.kind & kind::LIVE != 0
                && x.facts.source_id.as_deref().is_some_and(|s| s.starts_with("takeout:"))
        })
        .expect("live photo imported");
    let roles: Vec<ResourceRole> = live.resources.iter().map(|r| r.role).collect();
    assert!(
        roles.contains(&ResourceRole::Original) && roles.contains(&ResourceRole::LiveVideo),
        "{roles:?}"
    );
    assert_eq!((live.facts.width, live.facts.height), (3024, 4032));
    assert_eq!(live.capture.unwrap().utc_ms, (T2 + 100) * 1000);

    // The album exists with its photo.
    let albums = p.photo_albums(None).unwrap();
    let trip = albums.iter().find(|x| x.name == "Trip to Bled").expect("album");
    assert_eq!(p.photo_album_members(trip.id).unwrap().len(), 2);

    // The truncated sidecar gave its date.
    assert!(after.iter().any(|id| {
        p.photo_asset(*id)
            .unwrap()
            .capture
            .is_some_and(|c| c.utc_ms == (T2 + 50) * 1000 && c.source == TimeSource::Library)
    }));

    // ---- The same export again: nothing new ----------------------------------------------
    p.wait_idle(Duration::from_secs(120)).await;
    let again = p.takeout_create(&sources).unwrap().job;
    let second = run(p, &again, &sources, 0).await;
    assert_eq!(second.phase, TakeoutPhase::Done);
    assert_eq!(second.imported, 0, "{second:?}");
    assert_eq!(second.already_in_library, 12);
    assert_eq!(all_assets(p).len(), before + 9);
    assert_eq!(
        p.photo_albums(None).unwrap().iter().filter(|x| x.name == "Trip to Bled").count(),
        1
    );
    p.takeout_discard(&again).await.unwrap();
    assert!(p.takeout_jobs().iter().all(|j| j.job != again));

    // Nothing left in the job's temporary folder; staging drains.
    assert!(!d.dir.join("takeout").join(&job).join("tmp").exists());

    // ---- The same rule everywhere (`photo_same_photo`) -------------------------------------
    let shape = |t: i64, w: u32, h: u32| PhotoShape {
        instant_ms: Some(t),
        video: false,
        width: w,
        height: h,
        duration_ms: 0,
    };
    // A Finder drop of a re-encoded copy of A: the same photo.
    assert_eq!(
        p.photo_same_photo(None, &shape(T1 * 1000 + 900, 1600, 1200), false, None).unwrap(),
        SamePhoto::SameMoment(a)
    );
    // Same bytes as B.
    let digest_b = tcore_crypto::hash::sha256(&[same_b.as_slice()]);
    assert_eq!(
        p.photo_same_photo(Some(&digest_b), &shape(0, 0, 0), false, None).unwrap(),
        SamePhoto::SameContent(b)
    );
    // The library's burst: ambiguous, never merged.
    assert_eq!(
        p.photo_same_photo(None, &shape(T3 * 1000, 2016, 1512), false, None).unwrap(),
        SamePhoto::Ambiguous
    );
    // A fallback date is not an instant: nothing.
    let floating = PhotoShape { instant_ms: None, ..shape(0, 4032, 3024) };
    assert_eq!(p.photo_same_photo(None, &floating, false, None).unwrap(), SamePhoto::None);

    // ---- Takeout first, then the phone's original ------------------------------------------
    let x_small_id = p.photo_rows_in_time_window(T6 * 1000, T6 * 1000).unwrap()[0].id;
    let x = import_phone(
        p,
        &files,
        "x.heic",
        b"phone original X",
        phone("ph:X", T6 * 1000 + 300, 4032, 3024, 0),
    )
    .await;
    p.wait_idle(Duration::from_secs(120)).await;
    let kept = p.photo_asset(x).unwrap();
    let gone = p.photo_asset(x_small_id).unwrap();
    assert!(
        !kept.hidden && gone.hidden,
        "the phone original stays visible, the re-encoded copy is hidden"
    );
    assert_eq!(
        p.photo_asset_attr(x_small_id, tcore_meta::photo::K_SAME_AS).unwrap(),
        Some(x.as_bytes().to_vec())
    );
    assert!(kept.favorite && kept.caption.as_deref() == Some("Bled"), "{kept:?}");
    assert!(kept.albums.contains(&trip.id), "the album came along");
    assert_eq!(gone.resources.len(), 1, "nothing deleted");
    // A phone photo in the second of the export's series: ambiguous, nothing hidden.
    import_phone(p, &files, "s3.heic", b"series 3", phone("ph:S3", T4 * 1000 + 500, 4032, 3024, 0))
        .await;
    p.wait_idle(Duration::from_secs(120)).await;
    let t4 = p.photo_rows_in_time_window(T4 * 1000 - 2000, T4 * 1000 + 2000).unwrap();
    assert_eq!(t4.len(), 4);
    assert!(t4.iter().all(|r| !r.hidden), "{t4:?}");
}
