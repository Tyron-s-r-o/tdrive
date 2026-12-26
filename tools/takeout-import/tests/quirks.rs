// SPDX-License-Identifier: Apache-2.0
//! One test per documented Takeout quirk, against the kitchen-sink fixture.
//! The fixture is read from archives in several layouts; results must not change.

mod common;

use common::*;
use takeout_import::fixture::{Fixture, Parts, SidecarSpec, T_2019, T_2020, kitchen_sink};
use takeout_import::plan::*;

fn layouts() -> Vec<Parts> {
    vec![Parts::Single, Parts::SplitSidecars, Parts::RoundRobin(3), Parts::Seeded { n: 4, seed: 9 }]
}

/// Run `check` against every layout.
fn each_layout(check: impl Fn(&Plan)) {
    let f = kitchen_sink();
    for l in layouts() {
        check(&plan(&f, &l));
    }
}

fn captured(i: &Item) -> i64 {
    i.capture.as_ref().expect("capture").utc
}

#[test]
fn sidecar_legacy_name_and_all_fields() {
    each_layout(|p| {
        let i = one(p, "IMG_0001.jpg");
        let c = i.capture.as_ref().unwrap();
        assert_eq!(
            (c.utc, c.source, c.confidence, c.floating),
            (T_2019, TimeSource::SidecarTaken, Confidence::High, false)
        );
        assert_eq!(c.rfc3339, "2019-05-09T15:47:33Z");
        assert_eq!(i.description.as_deref(), Some("Sunset"));
        assert!(i.favorite);
        let l = i.location.as_ref().unwrap();
        assert_eq!((l.geo.latitude, l.source), (48.1486, LocationSource::SidecarGeoData));
        assert_eq!(
            i.components[0].sidecar.as_ref().unwrap().rank,
            takeout_import::names::SidecarRank::LegacyFull
        );
    });
}

#[test]
fn sidecar_supplemental_metadata_name() {
    each_layout(|p| {
        let i = one(p, "IMG_0002.jpg");
        assert_eq!(captured(i), T_2019 + 60);
        assert_eq!(
            i.components[0].sidecar.as_ref().unwrap().rank,
            takeout_import::names::SidecarRank::SupplementalFull
        );
    });
}

#[test]
fn supplemental_metadata_truncated_inside_the_suffix() {
    each_layout(|p| {
        let i = one(p, "Screenshot_20200301-161151.png");
        assert_eq!(captured(i), T_2020);
        assert_eq!(
            i.components[0].sidecar.as_ref().unwrap().rank,
            takeout_import::names::SidecarRank::SupplementalTruncated
        );
    });
}

#[test]
fn legacy_truncation_boundary_46_and_47_characters() {
    each_layout(|p| {
        // 46-character media name: sidecar keeps the full name.
        let i = one(p, &format!("{}.jpg", "b".repeat(42)));
        assert_eq!(captured(i), T_2020 + 1);
        assert_eq!(
            i.components[0].sidecar.as_ref().unwrap().rank,
            takeout_import::names::SidecarRank::LegacyFull
        );
        // 47-character media name: sidecar is cut to 46 characters.
        let i = one(p, &format!("{}.jpg", "c".repeat(43)));
        assert_eq!(captured(i), T_2020 + 2);
        // A 47-character name makes both truncation rules produce the same string.
        use takeout_import::names::SidecarRank::{LegacyTruncated, SupplementalTruncated};
        assert!(matches!(
            i.components[0].sidecar.as_ref().unwrap().rank,
            LegacyTruncated | SupplementalTruncated
        ));
    });
}

#[test]
fn counter_is_before_extension_on_media_and_after_it_on_sidecar() {
    each_layout(|p| {
        let items = find(p, "IMG_3479.JPG");
        assert_eq!(items.len(), 2);
        let plain = items.iter().find(|i| i.components[0].name == "IMG_3479.JPG").unwrap();
        let counted = items.iter().find(|i| i.components[0].name == "IMG_3479(1).JPG").unwrap();
        assert_eq!(captured(plain), T_2019 + 100);
        assert_eq!(captured(counted), T_2019 + 200);
        // supplemental-metadata form: counter after the suffix
        let items = find(p, "Scan35.jpg");
        let plain = items.iter().find(|i| i.components[0].name == "Scan35.jpg").unwrap();
        let counted = items.iter().find(|i| i.components[0].name == "Scan35(1).jpg").unwrap();
        assert_eq!(captured(plain), T_2019 + 301);
        assert_eq!(captured(counted), T_2019 + 300);
    });
}

#[test]
fn edited_copies_share_the_original_sidecar_in_every_language() {
    each_layout(|p| {
        for (orig, edited) in [
            ("IMG_0010.jpg", "IMG_0010-edited.jpg"),
            ("IMG_0011.jpg", "IMG_0011-bearbeitet.jpg"),
            ("IMG_0012.jpg", "IMG_0012-modifié.jpg"),
        ] {
            let i = one(p, orig);
            assert_eq!(i.components.len(), 2, "{orig}");
            assert_eq!(
                (i.components[0].role, i.components[0].name.as_str()),
                (Role::Original, orig)
            );
            assert_eq!(
                (i.components[1].role, i.components[1].name.as_str()),
                (Role::Edited, edited)
            );
            assert!(i.attention.is_empty());
            assert!(i.components[1].sidecar.is_none());
        }
        assert_eq!(p.stats.edited_copies_merged, 3);
    });
}

#[test]
fn live_photo_heic_plus_mp4_is_one_item_using_the_stills_sidecar() {
    each_layout(|p| {
        let i = one(p, "IMG_4488.HEIC");
        assert_eq!(
            i.components.iter().map(|c| (c.role, c.name.as_str())).collect::<Vec<_>>(),
            vec![(Role::Original, "IMG_4488.HEIC"), (Role::MotionVideo, "IMG_4488.MP4")]
        );
        assert_eq!(captured(i), T_2020 + 400);
        assert_eq!(i.kind, MediaKind::Photo);
    });
}

#[test]
fn pixel_motion_photo_mp_plus_mp_jpg_and_mvimg_hint() {
    each_layout(|p| {
        let i = one(p, "PXL_20231118_035751175.MP.jpg");
        assert_eq!(i.components.len(), 2);
        assert_eq!(i.components[1].role, Role::MotionVideo);
        assert!(i.likely_motion_photo);
        let m = one(p, "MVIMG_20191230_232926.jpg");
        assert_eq!(m.components.len(), 1);
        assert!(m.likely_motion_photo);
        assert_eq!(p.stats.live_photo_pairs_merged, 2);
    });
}

#[test]
fn same_photo_in_year_folder_and_three_albums_is_one_item() {
    each_layout(|p| {
        let i = one(p, "IMG_0100.jpg");
        let albums: Vec<_> = i.albums.iter().map(|m| (m.album.as_str(), m.via)).collect();
        assert_eq!(
            albums,
            vec![
                ("Best of", MembershipVia::Copy),
                ("Family", MembershipVia::Copy),
                ("Photos from 2020", MembershipVia::Copy),
                ("Trip to Paris", MembershipVia::Copy)
            ]
            .into_iter()
            .filter(|(a, _)| *a != "Photos from 2020")
            .collect::<Vec<_>>()
        );
        let c = &i.components[0];
        assert_eq!(c.copies.len(), 3);
        assert!(c.copies.iter().all(|x| x.disposition == CopyDisposition::AlbumCopy));
        assert!(
            c.file.path.contains("Photos from 2020"),
            "the year-folder copy is the one to stream"
        );
        assert_eq!(i.description.as_deref(), Some("Family dinner"));
    });
}

#[test]
fn album_metadata_titles_descriptions_shared_flag_and_localised_file_name() {
    each_layout(|p| {
        let a =
            |id: &str| p.albums.iter().find(|a| a.id == id).unwrap_or_else(|| panic!("album {id}"));
        let t = a("Trip to Paris");
        assert_eq!(
            (t.title.as_str(), t.description.as_deref(), t.has_metadata, t.item_count),
            ("Trip to Paris", Some("Spring 2020"), true, 1)
        );
        // `métadonnées.json` (French name) is recognised and marks the album shared.
        let f = a("Family");
        assert_eq!((f.has_metadata, f.access.as_deref()), (true, Some("protected")));
        // No metadata file: title falls back to the folder name.
        let b = a("Best of");
        assert_eq!((b.title.as_str(), b.has_metadata), ("Best of", false));
        // Year folders are not albums.
        assert!(!p.albums.iter().any(|a| a.id.starts_with("Photos from")));
    });
}

#[test]
fn album_folder_with_only_a_sidecar_adds_membership_by_reference() {
    each_layout(|p| {
        let i = one(p, "IMG_0001.jpg");
        let m = i.albums.iter().find(|m| m.album == "Sidecar Only Album").expect("membership");
        assert_eq!(m.via, MembershipVia::SidecarReference);
        assert!(!p.attention.iter().any(|a| a.category == AttentionCategory::OrphanSidecar
            && a.files[0].path.contains("Sidecar Only Album")));
    });
}

#[test]
fn identical_bytes_uploaded_twice_are_deduplicated_by_content() {
    each_layout(|p| {
        let items = p.items.iter().filter(|i| i.components[0].name.starts_with("dup_")).count();
        assert_eq!(items, 1);
        let i = by_file(p, "dup_a.jpg");
        let c = &i.components[0];
        assert_eq!(c.copies.len(), 1);
        assert_eq!(c.copies[0].disposition, CopyDisposition::Duplicate);
        assert!(c.copies[0].file.path.ends_with("dup_b.jpg"));
        assert_eq!(p.stats.duplicates_skipped, 1);
        // Separate uploads have their own dates: that is not a conflict.
        assert!(i.attention.is_empty());
    });
}

#[test]
fn media_without_sidecar_falls_back_to_file_name_then_archive_timestamp() {
    each_layout(|p| {
        let i = by_file(p, "IMG_20210115_101010.jpg");
        let c = i.capture.as_ref().unwrap();
        assert_eq!(
            (c.source, c.floating, c.confidence),
            (TimeSource::FilenamePattern, true, Confidence::Medium)
        );
        assert_eq!(c.rfc3339, "2021-01-15T10:10:10");
        assert!(i.attention.contains(&AttentionCode::NoMetadata));
        let r = by_file(p, "random_name.jpg");
        let c = r.capture.as_ref().unwrap();
        // "Photos from 2021" (no template match needed: the year template is known) beats the archive time.
        assert_eq!((c.source, c.confidence), (TimeSource::FolderYear, Confidence::Low));
        assert_eq!(c.rfc3339, "2021-01-01T00:00:00");
        assert!(!attention_for(p, "random_name.jpg").is_empty());
    });
}

#[test]
fn orphan_sidecar_unsupported_and_ignored_files() {
    each_layout(|p| {
        assert_eq!(
            attention_for(p, "ghost.jpg.json")[0].category,
            AttentionCategory::OrphanSidecar
        );
        assert_eq!(
            attention_for(p, "notes.txt")[0].category,
            AttentionCategory::UnsupportedFileType
        );
        assert_eq!(
            attention_for(p, "weird.xyz")[0].category,
            AttentionCategory::UnsupportedFileType
        );
        assert!(
            attention_for(p, ".DS_Store").is_empty() && attention_for(p, "Thumbs.db").is_empty()
        );
        assert_eq!(p.ignored["os-metadata-file"], 2);
        assert_eq!(p.ignored["other-takeout-product"], 1);
        assert_eq!(p.ignored["takeout-root-file"], 1);
        assert_eq!(p.ignored["known-non-photo-json"], 1);
    });
}

#[test]
fn trash_archive_partner_shared_album_and_people_flags() {
    each_layout(|p| {
        let t = by_file(p, "Trash/deleted.jpg");
        assert!(t.trashed && t.albums.is_empty());
        let a = by_file(p, "archived.jpg");
        assert!(a.archived && !a.trashed);
        assert!(by_file(p, "partner.jpg").origin.partner_shared);
        let s = by_file(p, "shared.jpg");
        assert!(s.origin.from_shared_album);
        assert_eq!(s.people, vec!["Adam", "Zoe"]);
    });
}

#[test]
fn corrupt_zero_length_and_invalid_json_entries_are_reported_not_dropped() {
    each_layout(|p| {
        assert_eq!(attention_for(p, "corrupt.jpg")[0].category, AttentionCategory::UnreadableEntry);
        assert!(attention_for(p, "corrupt.jpg")[0].detail.to_lowercase().contains("checksum"));
        assert_eq!(attention_for(p, "zero.jpg")[0].category, AttentionCategory::UnreadableEntry);
        // The corrupt file's sidecar is not an orphan.
        assert!(
            !attention_for(p, "corrupt.jpg.json")
                .iter()
                .any(|a| a.category == AttentionCategory::OrphanSidecar)
        );
        // Invalid JSON: item exists, metadata falls back, the sidecar is listed.
        let i = by_file(p, "badjson.jpg");
        assert!(i.attention.contains(&AttentionCode::SidecarUnreadable));
        assert_eq!(
            attention_for(p, "badjson.jpg.json")[0].category,
            AttentionCategory::UnreadableEntry
        );
        // Nothing was imported from the unreadable media.
        assert!(!p.items.iter().any(|i| {
            i.components
                .iter()
                .any(|c| c.file.path.ends_with("corrupt.jpg") || c.file.path.ends_with("zero.jpg"))
        }));
    });
}

#[test]
fn year_folder_disagreement_is_a_date_conflict() {
    each_layout(|p| {
        let i = by_file(p, "wrong_year.jpg");
        assert!(i.attention.contains(&AttentionCode::ConflictingDates));
        assert_eq!(i.capture.as_ref().unwrap().confidence, Confidence::Medium);
        assert_eq!(i.capture.as_ref().unwrap().source, TimeSource::SidecarTaken);
    });
}

#[test]
fn unmatched_live_photo_halves() {
    each_layout(|p| {
        // Video whose still is missing borrows the still's sidecar.
        let v = by_file(p, "IMG_5000.MP4");
        assert_eq!(captured(v), T_2020 + 500);
        assert!(v.components[0].sidecar.as_ref().unwrap().borrowed);
        assert!(v.attention.contains(&AttentionCode::UnmatchedLivePhotoHalf));
        assert!(!p.attention.iter().any(|a| a.category == AttentionCategory::OrphanSidecar
            && a.files[0].path.contains("IMG_5000")));
        // Pixel .MP without its .MP.jpg.
        let m = by_file(p, "PXL_20231119_000000000.MP");
        assert!(m.attention.contains(&AttentionCode::UnmatchedLivePhotoHalf));
    });
}

#[test]
fn truncated_names_that_collide_are_split_by_title_or_reported_ambiguous() {
    each_layout(|p| {
        // Two media, sidecars `…(46 chars).json` (title D) and `…(1).json` (title C).
        let c = one(p, &format!("{}C.jpg", "e".repeat(50)));
        let d = one(p, &format!("{}D.jpg", "e".repeat(50)));
        assert_eq!(
            (captured(c), captured(d)),
            (T_2020 - T_2020 + 1_610_705_410 + 71, 1_610_705_410 + 70)
        );
        // No title: ambiguous, nothing guessed.
        let amb = attention_for(p, &format!("{}A.jpg", "d".repeat(50)));
        assert!(amb.iter().any(|a| a.category == AttentionCategory::AmbiguousSidecar));
        let a = by_file(p, &format!("{}A.jpg", "d".repeat(50)));
        assert!(
            a.attention.contains(&AttentionCode::AmbiguousSidecar)
                && a.attention.contains(&AttentionCode::NoMetadata)
        );
    });
}

#[test]
fn statistics_for_the_import_screen() {
    each_layout(|p| {
        let s = &p.stats;
        assert_eq!(s.items_found, p.items.len() as u64);
        assert_eq!(s.live_photo_pairs_merged, 2);
        assert_eq!(s.duplicates_skipped, 1);
        assert_eq!(s.album_copies_merged, 3);
        assert_eq!(
            s.items_needing_attention,
            p.items.iter().filter(|i| !i.attention.is_empty()).count() as u64
        );
        assert_eq!(s.attention_entries, p.attention.len() as u64);
        assert!(s.items_needing_attention > 0);
    });
}

#[test]
fn nothing_is_silently_dropped() {
    let f = kitchen_sink();
    for l in layouts() {
        assert_nothing_dropped(&f, &plan(&f, &l));
    }
}

#[test]
fn plan_does_not_depend_on_how_the_export_was_cut_into_parts() {
    let f = kitchen_sink();
    let base = normalised(&plan(&f, &Parts::Single));
    for l in layouts() {
        assert_eq!(normalised(&plan(&f, &l)), base, "layout {l:?}");
    }
}

#[test]
fn sidecar_in_a_different_part_than_its_media_is_matched() {
    let f = kitchen_sink();
    let p = plan(&f, &Parts::SplitSidecars);
    let i = one(&p, "IMG_0001.jpg");
    let c = &i.components[0];
    let sc = c.sidecar.as_ref().unwrap();
    assert_ne!(c.file.archive, sc.file.archive, "media and sidecar are in different parts");
}

#[test]
fn localised_export_german_folder_names() {
    let mut f = Fixture::new();
    f.root = "Google Fotos".into();
    f.photo("Fotos von 2020", "IMG_1.jpg", "g1", &SidecarSpec::new("IMG_1.jpg", T_2020));
    f.photo("Urlaub", "IMG_1.jpg", "g1", &SidecarSpec::new("IMG_1.jpg", T_2020));
    f.album_meta("Urlaub", "Metadaten.json", "Urlaub 2020", "", false);
    f.photo(
        "Papierkorb",
        "IMG_2.jpg",
        "g2",
        &SidecarSpec { trashed: true, ..SidecarSpec::new("IMG_2.jpg", T_2020) },
    );
    f.media("Fotos von 2020", "IMG_3-bearbeitet.jpg", "g3e");
    f.photo("Fotos von 2020", "IMG_3.jpg", "g3", &SidecarSpec::new("IMG_3.jpg", T_2020 + 3));
    let p = plan(&f, &Parts::Single);
    assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    let i = one(&p, "IMG_1.jpg");
    assert_eq!(i.albums.len(), 1);
    assert_eq!(p.albums.iter().find(|a| a.id == "Urlaub").unwrap().title, "Urlaub 2020");
    assert!(one(&p, "IMG_2.jpg").trashed);
    assert_eq!(one(&p, "IMG_3.jpg").components.len(), 2);
    assert_nothing_dropped(&f, &p);
}

#[test]
fn unknown_year_folder_template_is_an_album_with_a_warning() {
    let mut f = Fixture::new();
    f.photo("Zdjecia z roku 2020", "IMG_1.jpg", "w1", &SidecarSpec::new("IMG_1.jpg", T_2020));
    let p = plan(&f, &Parts::Single);
    assert_eq!(p.warnings[0].code, "unrecognised_year_folder");
    assert_eq!(p.albums.len(), 1);
}

#[test]
fn nfd_file_names_match_nfc_sidecars() {
    // macOS-extracted names may be decomposed while the sidecar is composed.
    let mut f = Fixture::new();
    f.media("Photos from 2020", "caf\u{65}\u{301}.jpg", "n1");
    f.sidecar("Photos from 2020", "caf\u{e9}.jpg.json", &SidecarSpec::new("café.jpg", T_2020));
    let p = plan(&f, &Parts::Single);
    assert_eq!(p.items[0].capture.as_ref().unwrap().source, TimeSource::SidecarTaken);
}

#[test]
fn edited_copy_without_its_original_uses_the_borrowed_sidecar() {
    let mut f = Fixture::new();
    f.media("Photos from 2020", "IMG_9-edited.jpg", "e9");
    f.sidecar("Photos from 2020", "IMG_9.jpg.json", &SidecarSpec::new("IMG_9.jpg", T_2020));
    let p = plan(&f, &Parts::Single);
    let c = &p.items[0].components[0];
    assert!(c.sidecar.as_ref().unwrap().borrowed);
    assert!(attention_for(&p, "IMG_9.jpg.json").is_empty());
}

#[test]
fn live_pair_with_conflicting_own_sidecar_is_split() {
    let mut f = Fixture::new();
    let d = "Photos from 2020";
    f.media(d, "IMG_7.HEIC", "s7");
    f.media(d, "IMG_7.MOV", "v7");
    f.sidecar(d, "IMG_7.HEIC.json", &SidecarSpec::new("IMG_7.HEIC", T_2020));
    f.sidecar(d, "IMG_7.MOV.json", &SidecarSpec::new("IMG_7.MOV", T_2020 + 3600));
    let p = plan(&f, &Parts::Single);
    assert_eq!(p.items.len(), 2, "different capture times: not a Live Photo");
    assert_eq!(p.stats.live_photo_pairs_merged, 0);
}

#[test]
fn still_and_video_with_the_same_stem_but_own_equal_sidecars_stay_paired() {
    let mut f = Fixture::new();
    let d = "Photos from 2020";
    f.media(d, "IMG_8.HEIC", "s8");
    f.media(d, "IMG_8.MOV", "v8");
    f.sidecar(d, "IMG_8.HEIC.json", &SidecarSpec::new("IMG_8.HEIC", T_2020));
    f.sidecar(d, "IMG_8.MOV.json", &SidecarSpec::new("IMG_8.MOV", T_2020 + 1));
    let p = plan(&f, &Parts::Single);
    assert_eq!(p.items.len(), 1);
    assert!(attention_for(&p, "IMG_8.MOV.json").is_empty());
}

#[test]
fn archive_dates_do_not_decide_when_nothing_better_exists_only_as_last_resort() {
    // A file with no sidecar, no date in its name and no year folder.
    let mut f = Fixture::new();
    f.media("Some Album", "x.jpg", "x1");
    let p = plan(&f, &Parts::Single);
    let c = p.items[0].capture.as_ref().unwrap();
    assert_eq!(
        (c.source, c.confidence, c.floating),
        (TimeSource::ArchiveTimestamp, Confidence::Low, true)
    );
}

#[test]
fn a_sidecar_that_only_exists_for_an_edit_or_a_live_video_still_describes_the_item() {
    let mut f = Fixture::new();
    let d = "Photos from 2020";
    f.media(d, "A.jpg", "a");
    f.media(d, "A-edited.jpg", "a-e");
    f.sidecar(d, "A-edited.jpg.json", &SidecarSpec::new("A-edited.jpg", T_2020 + 5));
    f.media(d, "B.HEIC", "b");
    f.media(d, "B.MOV", "b-v");
    f.sidecar(d, "B.MOV.json", &SidecarSpec::new("B.MOV", T_2020 + 6));
    let p = plan(&f, &Parts::Single);
    assert_eq!(p.items.len(), 2);
    for i in &p.items {
        assert!(!i.attention.contains(&AttentionCode::NoMetadata), "{:?}", i.original_name);
        assert_eq!(i.capture.as_ref().unwrap().source, TimeSource::SidecarTaken);
    }
    assert!(p.attention.iter().all(|a| a.category != AttentionCategory::OrphanSidecar));
}
