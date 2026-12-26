// SPDX-License-Identifier: Apache-2.0
//! Location backfill end to end with a real server, a local sshd and two
//! devices: originals without `p.loc` get the location read from their first content block
//! (or a video's `moov` block) — and only those bytes are read —, existing locations stay,
//! "no location" is marked and not retried, a stopped run resumes, a second device takes other
//! months while the first holds a lease, and place search finds the backfilled photos.

#![allow(missing_docs, clippy::too_many_lines, clippy::unwrap_used, reason = "test")]

mod common;

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{TestServer, connect, device, email, eventually, sign_up, sshd};
use tcore_app::{AssetDraft, LocationControl, NodeId};
use tcore_meta::db::photo::TimelineFilter;
use tcore_meta::photo::{CaptureTime, GeoPoint, K_LOCATION, ResourceRole, TimeSource, kind};

const PW: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(120);
const MIB: u64 = 1 << 20;
/// Segment header + block authentication tag (`docs/format/content.md`).
const HEADER: u64 = 52;
const TAG: u64 = 16;

fn fixture(name: &str) -> Vec<u8> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tcore-understand/tests/fixtures/location")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// `gps.jpg` with 1.5 MiB of APP2 segments before its Exif (metadata past the first block).
fn padded_jpeg() -> Vec<u8> {
    let f = fixture("gps.jpg");
    let mut out = vec![0xFF, 0xD8];
    for i in 0..24u8 {
        out.extend_from_slice(&[0xFF, 0xE2, 0xFF, 0xFF]);
        out.extend(std::iter::repeat_n(i, 0xFFFD));
    }
    out.extend_from_slice(&f[2..]);
    out
}

/// `nogps.mp4` with 5 MiB of `free` before `moov` and a `udta/©xyz` (New York).
fn long_mp4() -> Vec<u8> {
    let f = fixture("nogps.mp4");
    let moov_at = f.windows(4).position(|w| w == b"moov").unwrap() - 4;
    let mut out = f[..moov_at].to_vec();
    let pad = 5 * MIB + 321;
    out.extend_from_slice(&u32::try_from(pad).unwrap().to_be_bytes());
    out.extend_from_slice(b"free");
    out.extend(std::iter::repeat_n(7u8, usize::try_from(pad - 8).unwrap()));
    let loc = b"+40.7484-073.9857/";
    let mut moov = f[moov_at..].to_vec();
    let xyz_len = u32::try_from(12 + loc.len()).unwrap();
    moov.extend_from_slice(&(xyz_len + 8).to_be_bytes());
    moov.extend_from_slice(b"udta");
    moov.extend_from_slice(&xyz_len.to_be_bytes());
    moov.extend_from_slice(&[0xA9, b'x', b'y', b'z']);
    moov.extend_from_slice(&u16::try_from(loc.len()).unwrap().to_be_bytes());
    moov.extend_from_slice(&[0x15, 0xC7]);
    moov.extend_from_slice(loc);
    let n = u32::try_from(moov.len()).unwrap();
    moov[..4].copy_from_slice(&n.to_be_bytes());
    out.extend_from_slice(&moov);
    out
}

fn draft(source: &str, t: i64, video: bool) -> AssetDraft {
    AssetDraft {
        source_key: Some(source.to_owned()),
        role: Some(ResourceRole::Original),
        capture: Some(CaptureTime {
            utc_ms: t,
            tz_offset_min: Some(60),
            source: TimeSource::Embedded,
        }),
        kind: if video { kind::VIDEO } else { kind::PHOTO },
        width: 64,
        height: 48,
        duration_ms: if video { 300 } else { 0 },
        favorite: false,
        uti: None,
        hidden: false,
    }
}

struct Always;
impl LocationControl for Always {
    fn keep_going(&self, _: u32, _: u32) -> bool {
        true
    }
}

struct StopAfter(u32);
impl LocationControl for StopAfter {
    fn keep_going(&self, done: u32, _: u32) -> bool {
        done < self.0
    }
}

/// Holds the run at its first photo until the test lets it go.
struct Gate(Mutex<Option<mpsc::Receiver<()>>>);
impl LocationControl for Gate {
    fn keep_going(&self, _: u32, _: u32) -> bool {
        if let Some(rx) = self.0.lock().unwrap().take() {
            let _ = rx.recv_timeout(Duration::from_secs(180));
        }
        true
    }
}

fn loc(p: &tcore_app::Profile, id: NodeId) -> Option<GeoPoint> {
    p.photo_asset_attr(id, K_LOCATION).unwrap().map(|v| GeoPoint::decode(&v).unwrap())
}

fn near(g: Option<GeoPoint>, lat: f64, lon: f64) -> bool {
    g.is_some_and(|g| (g.lat - lat).abs() < 1e-4 && (g.lon - lon).abs() < 1e-4)
}

fn found(p: &tcore_app::Profile, rt: &tokio::runtime::Handle, q: &str) -> Vec<NodeId> {
    let r = tokio::task::block_in_place(|| rt.block_on(p.understanding_search(q, 60, 50))).unwrap();
    r.hits.iter().map(|h| NodeId(h.photo)).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backfill_reads_locations_from_originals() {
    let Some(sshd) = sshd() else { return };
    let rt = tokio::runtime::Handle::current();
    let server = TestServer::start().await;
    let mail = email();
    let a = device(&server.url(), "loc-a", true).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;

    // One item per month, newest first.
    let month = |m: i64| 1_764_547_200_000 - m * 31 * 86_400_000; // 2025-12-01 and earlier
    let items: Vec<(&str, Vec<u8>, bool)> = vec![
        ("padded.jpg", padded_jpeg(), false), // 0: Bratislava, Exif after 1.5 MiB
        ("long.mp4", long_mp4(), true),       // 1: New York, moov at the end of 5 MiB
        ("gps.heic", fixture("gps.heic"), false), // 2: Bratislava
        ("gps-mdta.mov", fixture("gps-mdta.mov"), true), // 3: Bratislava (QuickTime key)
        ("nogps.jpg", fixture("nogps.jpg"), false), // 4: none
        ("gps.jpg", fixture("gps.jpg"), false), // 5: already has a location (Phuket)
        ("gps-sw.heic", fixture("gps-sw.heic"), false), // 6: Rio de Janeiro
        ("nogps.mov", fixture("nogps.mov"), true), // 7: none
        ("gps.png", fixture("gps.png"), false), // 8: the phone sent its place (no p.loc)
    ];
    let mut ids = Vec::new();
    let mut sizes = Vec::new();
    for (i, (name, bytes, video)) in items.iter().enumerate() {
        let f = a.dir.join(name);
        std::fs::write(&f, bytes).unwrap();
        let t = month(i64::try_from(i).unwrap());
        let (id, _) = a
            .profile
            .import_photo_resource(&f, draft(&format!("loc:{i}"), t, *video))
            .await
            .unwrap();
        ids.push(id);
        sizes.push(bytes.len() as u64);
    }
    let phuket = GeoPoint { lat: 7.8804, lon: 98.3923, alt: None };
    a.profile.set_photo_location(ids[5], Some(phuket)).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    // A phone's place record (phones send places to the index, not `p.loc`).
    assert_eq!(
        a.profile.understanding_submit_places(vec![(ids[8], 7.8804, 98.3923)]).await.unwrap(),
        1
    );

    let st = a.profile.location_backfill_status().unwrap();
    assert_eq!((st.total, st.done, st.found), (7, 0, 0), "everything but the located photos");

    // 1. Exif past the first block: blocks 0 and 1 only (one segment header, two blocks).
    let run = a.profile.location_backfill_run(Arc::new(Always), 1, 0).await.unwrap();
    assert_eq!((run.claimed, run.found, run.not_found), (1, 1, 0));
    let expect = HEADER + (MIB + TAG) + (sizes[0] - MIB + TAG);
    assert_eq!(run.bytes_read, expect, "of a {} byte original", sizes[0]);
    assert!(near(loc(&a.profile, ids[0]), 48.142, 17.1));

    // 2. A 5 MiB video: the first block and the last (moov), nothing in between.
    let run = a.profile.location_backfill_run(Arc::new(Always), 1, 0).await.unwrap();
    assert_eq!((run.claimed, run.found), (1, 1));
    let last = sizes[1] - (sizes[1] - 1) / MIB * MIB;
    assert_eq!(run.bytes_read, HEADER + (MIB + TAG) + (last + TAG), "of {} bytes", sizes[1]);
    assert!(near(loc(&a.profile, ids[1]), 40.7484, -73.9857));

    // 3. Stopped after one photo: the rest stays pending, the lease is released.
    let run = a.profile.location_backfill_run(Arc::new(StopAfter(1)), 10, 0).await.unwrap();
    assert!(run.stopped);
    assert_eq!((run.claimed, run.found, run.not_found), (5, 1, 0));
    assert!(near(loc(&a.profile, ids[2]), 48.142, 17.1));
    assert_eq!(a.profile.location_backfill_status().unwrap().done, 3);
    a.profile.wait_idle(WAIT).await;

    // 4. A second device takes other months while A holds a lease.
    let b = device(&server.url(), "loc-b", true).await;
    b.profile.sign_in(&mail, PW.into(), "Mac B").await.unwrap();
    b.profile.wait_idle(WAIT).await;
    eventually(WAIT, || {
        (b.profile.photo_page(TimelineFilter::default(), None, None, 20).unwrap().len() == 9)
            .then_some(())
    })
    .await
    .expect("B sees the library");
    let (go, wait) = mpsc::channel();
    let pa = a.profile.clone();
    let held = tokio::spawn(async move {
        pa.location_backfill_run(Arc::new(Gate(Mutex::new(Some(wait)))), 2, 0).await
    });
    eventually(WAIT, || {
        (b.profile.location_backfill_status().ok()?.leased_elsewhere == 2).then_some(())
    })
    .await
    .expect("B sees A's lease on two months");
    let rb = b.profile.location_backfill_run(Arc::new(Always), 10, 0).await.unwrap();
    assert_eq!(
        (rb.claimed, rb.found, rb.not_found),
        (2, 1, 1),
        "B: the two months A does not hold"
    );
    go.send(()).unwrap();
    let ra = held.await.unwrap().unwrap();
    assert_eq!((ra.claimed, ra.found, ra.not_found), (2, 1, 1), "A: its two months");
    a.profile.wait_idle(WAIT).await;
    b.profile.wait_idle(WAIT).await;

    // 5. Done everywhere: nothing is tried again, the preset location stayed.
    eventually(WAIT, || {
        tokio::task::block_in_place(|| rt.block_on(a.profile.understanding_refresh(false))).ok()?;
        let s = a.profile.location_backfill_status().ok()?;
        (s.done == 7).then_some(())
    })
    .await
    .expect("A sees B's results");
    tokio::task::block_in_place(|| rt.block_on(a.profile.understanding_refresh(true))).unwrap();
    let st = a.profile.location_backfill_status().unwrap();
    assert_eq!((st.total, st.done, st.found, st.leased_elsewhere), (7, 7, 5, 0));
    let again = a.profile.location_backfill_run(Arc::new(Always), 100, 0).await.unwrap();
    assert_eq!((again.claimed, again.bytes_read), (0, 0), "\"not found\" is not retried");
    assert_eq!(loc(&a.profile, ids[5]), Some(phuket), "an existing location is never overwritten");
    for i in [4, 7, 8] {
        assert_eq!(loc(&a.profile, ids[i]), None, "item {i}");
    }
    assert!(near(loc(&a.profile, ids[3]), 48.1486, 17.1077));
    assert!(near(loc(&a.profile, ids[6]), -22.9519, -43.2105));

    // 6. Place search finds them on both devices (place records in the encrypted index).
    let bratislava = found(&a.profile, &rt, "Bratislava");
    for i in [0, 2, 3] {
        assert!(bratislava.contains(&ids[i]), "A: item {i} in {bratislava:?}");
    }
    tokio::task::block_in_place(|| rt.block_on(b.profile.understanding_refresh(true))).unwrap();
    let rio = found(&b.profile, &rt, "Rio de Janeiro");
    assert!(rio.contains(&ids[6]), "B: {rio:?}");
    assert!(found(&b.profile, &rt, "New York").contains(&ids[1]));
}
