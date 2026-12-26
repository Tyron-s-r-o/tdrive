// SPDX-License-Identifier: Apache-2.0
//! Photo understanding end to end with two devices: leases split the work, records
//! from both devices merge on the storage (encrypted), search finds them on either device,
//! compaction folds deltas into monthly bundles, and a new analyzer version re-analyzes.

#![allow(missing_docs, clippy::too_many_lines, reason = "test")]

mod common;

use std::time::Duration;

use common::{TestServer, connect, content, device, email, eventually, sign_up, sshd};
use tcore_app::understand::record::{AnalyzerTag, Capabilities, Label, PhotoRecord};
use tcore_app::{AssetDraft, NodeId};
use tcore_meta::db::photo::TimelineFilter;
use tcore_meta::photo::{CaptureTime, GeoPoint, ResourceRole, TimeSource, kind};

const PW: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(90);
const JAN_2025: i64 = 1_736_000_000_000; // 2025-01-04
const JUL_2025: i64 = 1_752_000_000_000; // 2025-07-08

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

fn record(photo: NodeId, tag: &AnalyzerTag, caption: &str, words: &[&str]) -> PhotoRecord {
    let mut r = PhotoRecord::new(photo.0, tag.clone());
    r.caps = Capabilities::CAPTION.union(Capabilities::KEYWORDS).union(Capabilities::LABELS);
    r.caption = caption.into();
    r.keywords = words.iter().map(|w| (*w).to_string()).collect();
    r.labels = words.iter().map(|w| Label { name: (*w).into(), confidence: 0.8 }).collect();
    r
}

fn found(p: &tcore_app::Profile, rt: &tokio::runtime::Handle, q: &str) -> Vec<NodeId> {
    let r = tokio::task::block_in_place(|| rt.block_on(p.understanding_search(q, 60, 50))).unwrap();
    let mut v: Vec<NodeId> = r.hits.iter().map(|h| NodeId(h.photo)).collect();
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_devices_analyze_search_and_compact() {
    let Some(sshd) = sshd() else { return };
    let rt = tokio::runtime::Handle::current();
    let server = TestServer::start().await;
    let mail = email();
    let a = device(&server.url(), "ix-a", false).await;
    sign_up(&server, &a, &mail, PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;

    // Two photos in January, two in July.
    let mut ids = Vec::new();
    for (i, t) in [JAN_2025, JAN_2025 + 1000, JUL_2025, JUL_2025 + 1000].into_iter().enumerate() {
        let f = a.dir.join(format!("p{i}.heic"));
        let i8 = u8::try_from(i).unwrap();
        std::fs::write(&f, content(9_000, 40 + i8, b"PHOTO-INDEX")).unwrap();
        let (id, _) =
            a.profile.import_photo_resource(&f, draft(&format!("icloud:{i}"), t)).await.unwrap();
        ids.push(id);
    }
    // Photo 2 has a recorded location (Phuket): the core adds its place.
    a.profile
        .set_photo_location(ids[2], Some(GeoPoint { lat: 7.8804, lon: 98.3923, alt: None }))
        .await
        .unwrap();
    a.profile.wait_idle(WAIT).await;

    let b = device(&server.url(), "ix-b", false).await;
    b.profile.sign_in(&mail, PW.into(), "Mac B").await.unwrap();
    b.profile.wait_idle(WAIT).await;
    eventually(WAIT, || {
        (b.profile.photo_page(TimelineFilter::default(), None, None, 10).unwrap().len() == 4)
            .then_some(())
    })
    .await
    .expect("B sees the library");

    // A claims two photos: the newest month (July), leased in the op log.
    let v1 = AnalyzerTag::new("apple", 1);
    let wa = a.profile.understanding_claim(&v1, Capabilities::LABELS, 2, 600_000).await.unwrap();
    let mut got_a: Vec<NodeId> = wa.iter().map(|w| w.photo).collect();
    got_a.sort();
    assert_eq!(got_a, {
        let mut v = vec![ids[2], ids[3]];
        v.sort();
        v
    });
    a.profile.wait_idle(WAIT).await;
    b.profile.wait_idle(WAIT).await;
    // B sees A's lease and gets January.
    let wb = eventually(WAIT, || {
        let w = tokio::task::block_in_place(|| {
            rt.block_on(b.profile.understanding_claim(&v1, Capabilities::LABELS, 10, 600_000))
        })
        .ok()?;
        let mut got: Vec<NodeId> = w.iter().map(|w| w.photo).collect();
        got.sort();
        (got == {
            let mut v = vec![ids[0], ids[1]];
            v.sort();
            v
        })
        .then_some(w)
    })
    .await
    .expect("B takes the other month");
    assert_eq!(wb.len(), 2);

    // Both analyze and submit.
    let n = a
        .profile
        .understanding_submit(vec![
            record(ids[2], &v1, "A sandy beach with palm trees.", &["beach", "palm"]),
            record(ids[3], &v1, "A dog in the snow.", &["dog", "snow"]),
        ])
        .await
        .unwrap();
    assert_eq!(n, 3, "two records and the place of photo 2");
    b.profile
        .understanding_submit(vec![
            record(ids[0], &v1, "A receipt from a café.", &["receipt"]),
            record(ids[1], &v1, "Two dogs on a beach.", &["dog", "beach"]),
        ])
        .await
        .unwrap();
    a.profile.understanding_release().await.unwrap();
    b.profile.understanding_release().await.unwrap();
    a.profile.wait_idle(WAIT).await;
    b.profile.wait_idle(WAIT).await;

    // Either device finds everything (the p.ix notice makes A read B's delta).
    let beach = {
        let mut v = vec![ids[1], ids[2]];
        v.sort();
        v
    };
    eventually(WAIT, || (found(&a.profile, &rt, "beach") == beach).then_some(()))
        .await
        .expect("A finds B's records");
    eventually(WAIT, || (found(&b.profile, &rt, "pláž") == beach).then_some(()))
        .await
        .expect("B finds A's records");
    assert_eq!(found(&b.profile, &rt, "beach Thailand 2025"), vec![ids[2]]);
    assert_eq!(found(&a.profile, &rt, "psy").len(), 2);
    let st = a.profile.understanding_status(Some(&v1)).unwrap();
    assert_eq!((st.library, st.analyzed, st.searchable, st.with_place), (4, 4, 4, 1));
    assert!(
        a.profile
            .understanding_claim(&v1, Capabilities::LABELS, 10, 600_000)
            .await
            .unwrap()
            .is_empty(),
        "all done"
    );

    // The index on the storage is ciphertext: no caption text in any file.
    let cache = a.dir.join("profile").join("photo-index");
    let cache = if cache.exists() { cache } else { a.dir.join("photo-index") };
    let files: Vec<_> =
        walk(&a.dir).into_iter().filter(|p| p.to_string_lossy().contains("photo-index/")).collect();
    assert!(!files.is_empty(), "local copies exist under {}", cache.display());
    for f in &files {
        let b = std::fs::read(f).unwrap();
        assert!(!b.windows(5).any(|w| w == b"beach" || w == b"sandy"), "{}", f.display());
    }

    // Compaction: two monthly bundles, the deltas are gone, B still finds everything.
    let written = a.profile.understanding_compact(1).await.unwrap();
    assert_eq!(written, 2);
    a.profile.wait_idle(WAIT).await;
    b.profile.wait_idle(WAIT).await;
    let st = a.profile.understanding_status(Some(&v1)).unwrap();
    assert_eq!(st.files, 2, "only bundles remain");
    eventually(WAIT, || (found(&b.profile, &rt, "beach") == beach).then_some(()))
        .await
        .expect("B after compaction");
    let c = device(&server.url(), "ix-c", false).await;
    c.profile.sign_in(&mail, PW.into(), "TV C").await.unwrap();
    c.profile.wait_idle(WAIT).await;
    eventually(WAIT, || (found(&c.profile, &rt, "beach") == beach).then_some(()))
        .await
        .expect("a fresh device reads the bundles");

    // A new model version: every photo needs analysis again; old records stay searchable.
    let v2 = AnalyzerTag::new("apple", 2);
    let again =
        a.profile.understanding_claim(&v2, Capabilities::LABELS, 10, 600_000).await.unwrap();
    assert_eq!(again.len(), 4);
    assert!(again.iter().all(|w| w.outdated));
    assert_eq!(found(&a.profile, &rt, "beach"), beach);
    a.profile.understanding_release().await.unwrap();
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}
