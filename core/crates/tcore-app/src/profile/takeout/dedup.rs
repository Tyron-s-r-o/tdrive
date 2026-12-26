// SPDX-License-Identifier: Apache-2.0
//! "Is this the same photo under other bytes?" — the rule the Takeout import uses when the
//! content digest finds nothing.
//!
//! People keep the same photos in Google Photos and on the phone (iCloud Photos, the phone's
//! backup to tPhotos). Google's "Storage saver" re-encodes (other bytes, smaller), HEIC can come
//! out as JPEG and EXIF may be stripped, so the digest differs. What survives is the moment
//! (the sidecar's `photoTakenTime`, an absolute UTC instant) and the shape. Two photos match when
//!
//! - both are stills or both are videos (a Live Photo is a still);
//! - their capture instants are at most [`WINDOW_MS`] apart (sidecars keep whole seconds,
//!   photo libraries milliseconds);
//! - their aspect ratios agree within 1 % (either orientation; a smaller size is fine, Storage
//!   saver scales down), both sizes known;
//! - videos: durations within 1 s (or 2 %).
//!
//! Conservative: a match counts only when exactly one library asset fits, none of the fitting
//! assets is a burst member, and no other item of the export falls in the same window (a burst
//! or a series shot in one second). Anything ambiguous is imported, never merged: a duplicate
//! can be deleted, a lost photo cannot be brought back. Callers use the rule only for capture
//! times that are absolute instants (sidecar or embedded with zone), never for fallback dates.

use tcore_meta::NodeId;
use tcore_meta::db::photo::IndexRow;
use tcore_meta::photo::kind;

/// Largest distance between two capture instants of the same photo (ms).
pub const WINDOW_MS: i64 = 2000;

/// What the import knows about the item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe {
    /// Capture instant (unix ms, UTC).
    pub t_ms: i64,
    /// A video (not a Live Photo).
    pub video: bool,
    /// Displayed width.
    pub width: u32,
    /// Displayed height.
    pub height: u32,
    /// Video duration (ms).
    pub duration_ms: u64,
}

/// The answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match {
    /// No library asset fits.
    None,
    /// Exactly this one fits.
    One(NodeId),
    /// More than one fits, or a burst: import, don't merge.
    Ambiguous,
}

/// Same aspect ratio (1 % tolerance), either orientation; sizes must be known.
#[must_use]
pub fn same_shape(w1: u32, h1: u32, w2: u32, h2: u32) -> bool {
    if w1 == 0 || h1 == 0 || w2 == 0 || h2 == 0 {
        return false;
    }
    let close = |a: u64, b: u64| a.abs_diff(b) * 100 <= a.max(b);
    let (w1, h1, w2, h2) = (u64::from(w1), u64::from(h1), u64::from(w2), u64::from(h2));
    close(w1 * h2, h1 * w2) || close(w1 * w2, h1 * h2)
}

fn same_duration(a: u64, b: u64) -> bool {
    a.abs_diff(b) <= 1000 || a.abs_diff(b) * 50 <= a.max(b)
}

/// Whether a library row fits the probe.
#[must_use]
pub fn fits(p: &Probe, row: &IndexRow) -> bool {
    let video = row.kind & kind::VIDEO != 0;
    if video != p.video || (row.t - p.t_ms).abs() > WINDOW_MS {
        return false;
    }
    if !same_shape(p.width, p.height, row.width, row.height) {
        return false;
    }
    !video || same_duration(p.duration_ms, row.duration_ms)
}

/// Applies the rule to the library rows of the window around `p.t_ms`.
/// `crowded`: another item of the export is in the same window (decided by the caller).
#[must_use]
pub fn same_moment(p: &Probe, rows: &[IndexRow], crowded: bool) -> Match {
    let fitting: Vec<&IndexRow> = rows.iter().filter(|r| fits(p, r)).collect();
    match fitting.as_slice() {
        [] => Match::None,
        [one] if !crowded && one.kind & kind::BURST == 0 => Match::One(one.id),
        _ => Match::Ambiguous,
    }
}

/// Of capture instants sorted ascending, the indexes that have a neighbour within the window
/// (a burst or series inside the export).
#[must_use]
pub fn crowded(sorted_ms: &[i64]) -> Vec<bool> {
    let mut out = vec![false; sorted_ms.len()];
    for i in 1..sorted_ms.len() {
        if sorted_ms[i] - sorted_ms[i - 1] <= WINDOW_MS {
            out[i] = true;
            out[i - 1] = true;
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::many_single_char_names, reason = "test rows")]
mod tests {
    use super::*;

    fn row(id: u8, t: i64, k: u32, w: u32, h: u32, d: u64) -> IndexRow {
        IndexRow {
            id: NodeId([id; 16]),
            t,
            tz: None,
            ymd: 0,
            kind: k,
            favorite: false,
            hidden: false,
            library_hidden: false,
            trashed: false,
            width: w,
            height: h,
            duration_ms: d,
            digest: None,
            bytes: 0,
        }
    }

    const T: i64 = 1_557_416_853_000;

    #[test]
    fn reencoded_and_downscaled_still_matches() {
        // Phone HEIC 4032×3024 at .412 s; Storage-saver JPEG 2048×1536 rotated, whole second.
        let lib = [row(1, T + 412, kind::PHOTO | kind::LIVE, 4032, 3024, 0)];
        let p = Probe { t_ms: T, video: false, width: 1536, height: 2048, duration_ms: 0 };
        assert_eq!(same_moment(&p, &lib, false), Match::One(NodeId([1; 16])));
    }

    #[test]
    fn shape_time_and_media_must_agree() {
        let p = Probe { t_ms: T, video: false, width: 4000, height: 3000, duration_ms: 0 };
        assert_eq!(same_moment(&p, &[row(1, T, kind::PHOTO, 3000, 3000, 0)], false), Match::None);
        assert_eq!(
            same_moment(&p, &[row(1, T + 2500, kind::PHOTO, 4000, 3000, 0)], false),
            Match::None
        );
        assert_eq!(
            same_moment(&p, &[row(1, T, kind::VIDEO, 4000, 3000, 9000)], false),
            Match::None
        );
        let unknown = Probe { width: 0, ..p };
        assert_eq!(
            same_moment(&unknown, &[row(1, T, kind::PHOTO, 4000, 3000, 0)], false),
            Match::None
        );
    }

    #[test]
    fn bursts_and_crowds_are_never_merged() {
        let p = Probe { t_ms: T, video: false, width: 4032, height: 3024, duration_ms: 0 };
        // Two library photos in the same second.
        let two =
            [row(1, T, kind::PHOTO, 4032, 3024, 0), row(2, T + 300, kind::PHOTO, 4032, 3024, 0)];
        assert_eq!(same_moment(&p, &two, false), Match::Ambiguous);
        // One library photo flagged as a burst member.
        let burst = [row(1, T, kind::PHOTO | kind::BURST, 4032, 3024, 0)];
        assert_eq!(same_moment(&p, &burst, false), Match::Ambiguous);
        // The export itself holds two photos of that second.
        let one = [row(1, T, kind::PHOTO, 4032, 3024, 0)];
        assert_eq!(same_moment(&p, &one, true), Match::Ambiguous);
        assert_eq!(crowded(&[0, 5000, 5900, 20_000]), vec![false, true, true, false]);
    }

    #[test]
    fn videos_compare_durations() {
        let p = Probe { t_ms: T, video: true, width: 1280, height: 720, duration_ms: 30_000 };
        assert!(fits(&p, &row(1, T, kind::VIDEO, 1920, 1080, 30_400)));
        assert!(!fits(&p, &row(1, T, kind::VIDEO, 1920, 1080, 45_000)));
    }
}
