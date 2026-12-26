// SPDX-License-Identifier: Apache-2.0
//! Calendar arithmetic and file-name date patterns (no external date crate).

/// Days since 1970-01-01 for a proleptic Gregorian date.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`].
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Is `(y, m, d)` a real calendar date?
pub fn valid_date(y: i64, m: u32, d: u32) -> bool {
    if !(1..=12).contains(&m) || d == 0 {
        return false;
    }
    let (y2, m2, d2) = civil_from_days(days_from_civil(y, m, d));
    (y2, m2, d2) == (y, m, d)
}

/// Seconds since the epoch for a civil date and time, interpreted as UTC.
pub fn epoch_secs(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> i64 {
    days_from_civil(y, mo, d) * 86_400 + i64::from(h) * 3600 + i64::from(mi) * 60 + i64::from(s)
}

/// Format `secs` (UTC) plus an optional offset as RFC 3339. With `floating`
/// the zone designator is omitted (wall-clock time of unknown zone).
pub fn format_rfc3339(secs: i64, offset_secs: Option<i32>, floating: bool) -> String {
    let local = secs + i64::from(offset_secs.unwrap_or(0));
    let days = local.div_euclid(86_400);
    let rem = local.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let base =
        format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}", rem / 3600, (rem % 3600) / 60, rem % 60);
    if floating {
        base
    } else if let Some(o) = offset_secs {
        let sign = if o < 0 { '-' } else { '+' };
        let a = o.abs();
        format!("{base}{sign}{:02}:{:02}", a / 3600, (a % 3600) / 60)
    } else {
        format!("{base}Z")
    }
}

/// Result of a file-name date guess: wall-clock seconds (as if UTC) and
/// whether the time of day was present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameDate {
    /// Wall-clock time as seconds since the epoch, zone unknown.
    pub wall_secs: i64,
    /// False when only a date was found (time set to midnight).
    pub has_time: bool,
}

fn digits(b: &[u8], from: usize, n: usize) -> Option<u32> {
    let s = b.get(from..from + n)?;
    if s.iter().all(u8::is_ascii_digit) {
        let mut v = 0u32;
        for c in s {
            v = v * 10 + u32::from(c - b'0');
        }
        Some(v)
    } else {
        None
    }
}

fn is_sep(c: u8) -> bool {
    matches!(c, b'-' | b'_' | b'.' | b' ' | b':')
}

fn run_len(b: &[u8], i: usize) -> usize {
    b[i..].iter().take_while(|c| c.is_ascii_digit()).count()
}

/// Time of day starting at `t`: `HHMMSS` (6 or 9 digits, the latter with
/// milliseconds) or `HH?MM?SS` with single-character separators.
fn time_at(b: &[u8], t: usize, y: i64, m: u32, d: u32) -> Option<NameDate> {
    if t >= b.len() {
        return None;
    }
    let run = run_len(b, t);
    if (run == 6 || run == 9)
        && let (Some(h), Some(mi), Some(s)) =
            (digits(b, t, 2), digits(b, t + 2, 2), digits(b, t + 4, 2))
        && time_ok(h, mi, s)
    {
        return Some(NameDate { wall_secs: epoch_secs(y, m, d, h, mi, s), has_time: true });
    }
    if run == 2
        && let (Some(h), Some(mi), Some(s)) =
            (digits(b, t, 2), digits(b, t + 3, 2), digits(b, t + 6, 2))
        && b.get(t + 2).is_some_and(|c| is_sep(*c))
        && b.get(t + 5).is_some_and(|c| is_sep(*c))
        && run_len(b, t + 3) == 2
        && run_len(b, t + 6) == 2
        && time_ok(h, mi, s)
    {
        return Some(NameDate { wall_secs: epoch_secs(y, m, d, h, mi, s), has_time: true });
    }
    None
}

fn plausible(y: u32, m: u32, d: u32) -> bool {
    (1970..=2099).contains(&y) && valid_date(i64::from(y), m, d)
}

fn time_ok(h: u32, mi: u32, s: u32) -> bool {
    h < 24 && mi < 60 && s < 60
}

/// Find a capture date in a file name (extension already removed).
///
/// Recognised, first match from the left wins:
/// * `YYYYMMDD` followed by an optional separator and `HHMMSS`
///   (`IMG_20190509_154733`, `PXL_20231118_035751175`, `Screenshot_20190919-053857`);
/// * `YYYY-MM-DD` (separators `-`, `_` or `.`) followed by an optional
///   separator and `HH-MM-SS` / `HH.MM.SS` / `HHMMSS`
///   (`signal-2020-10-26-163832`, `2016_01_30_11_49_15`);
/// * date only, in either form (`IMG-20190509-WA0001`), time set to 00:00:00.
///
/// Digit runs that are longer than the pattern at either end (phone numbers,
/// epoch milliseconds) are rejected.
pub fn date_from_file_name(stem: &str) -> Option<NameDate> {
    let b = stem.as_bytes();
    let n = b.len();
    let mut i = 0;
    while i < n {
        if !b[i].is_ascii_digit() || (i > 0 && b[i - 1].is_ascii_digit()) {
            i += 1;
            continue;
        }
        let run = run_len(b, i);
        // Compact form: YYYYMMDD (8 digits) or fused YYYYMMDDHHMMSS[mmm].
        if (run == 8 || run == 14 || run == 17)
            && let (Some(y), Some(m), Some(d)) =
                (digits(b, i, 4), digits(b, i + 4, 2), digits(b, i + 6, 2))
            && plausible(y, m, d)
        {
            let ymd = i64::from(y);
            if run > 8 {
                if let (Some(h), Some(mi), Some(s)) =
                    (digits(b, i + 8, 2), digits(b, i + 10, 2), digits(b, i + 12, 2))
                    && time_ok(h, mi, s)
                {
                    return Some(NameDate {
                        wall_secs: epoch_secs(ymd, m, d, h, mi, s),
                        has_time: true,
                    });
                }
            } else {
                let after = i + 8;
                let t = if after < n && is_sep(b[after]) { after + 1 } else { after };
                if t > after || after == n {
                    if let Some(nd) = time_at(b, t, ymd, m, d) {
                        return Some(nd);
                    }
                }
                return Some(NameDate {
                    wall_secs: epoch_secs(ymd, m, d, 0, 0, 0),
                    has_time: false,
                });
            }
        }
        // Separated form YYYY-MM-DD
        if run == 4
            && let (Some(y), Some(m), Some(d)) =
                (digits(b, i, 4), digits(b, i + 5, 2), digits(b, i + 8, 2))
            && matches!(b.get(i + 4), Some(b'-' | b'_' | b'.'))
            && b.get(i + 4) == b.get(i + 7)
            && plausible(y, m, d)
            && run_len(b, i + 8) == 2
        {
            let ymd = i64::from(y);
            let after = i + 10;
            let t = if after < n && is_sep(b[after]) { after + 1 } else { after };
            if let Some(nd) = time_at(b, t, ymd, m, d) {
                return Some(nd);
            }
            return Some(NameDate { wall_secs: epoch_secs(ymd, m, d, 0, 0, 0), has_time: false });
        }
        // skip this digit run
        while i < n && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_roundtrip() {
        for z in [-800_000i64, -1, 0, 1, 18_000, 20_000, 60_000] {
            let (y, m, d) = civil_from_days(z);
            assert_eq!(days_from_civil(y, m, d), z);
        }
        assert_eq!(epoch_secs(1970, 1, 1, 0, 0, 0), 0);
        assert_eq!(epoch_secs(2000, 3, 1, 0, 0, 0), 951_868_800);
        assert!(!valid_date(2023, 2, 29));
        assert!(valid_date(2024, 2, 29));
    }

    #[test]
    fn rfc3339() {
        assert_eq!(format_rfc3339(0, None, false), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339(0, Some(3600), false), "1970-01-01T01:00:00+01:00");
        assert_eq!(format_rfc3339(0, None, true), "1970-01-01T00:00:00");
        assert_eq!(format_rfc3339(-1, None, false), "1969-12-31T23:59:59Z");
    }

    fn t(s: &str) -> Option<(i64, bool)> {
        date_from_file_name(s).map(|d| (d.wall_secs, d.has_time))
    }

    #[test]
    fn patterns() {
        let want = epoch_secs(2019, 5, 9, 15, 47, 33);
        assert_eq!(t("IMG_20190509_154733"), Some((want, true)));
        assert_eq!(t("PXL_20190509_154733123"), Some((want, true)));
        assert_eq!(t("Screenshot_20190509-154733"), Some((want, true)));
        assert_eq!(t("signal-2019-05-09-154733"), Some((want, true)));
        assert_eq!(t("2019_05_09_15_47_33"), Some((want, true)));
        assert_eq!(t("Screenshot_2019-05-09-15-47-33"), Some((want, true)));
        assert_eq!(t("IMG-20190509-WA0001"), Some((epoch_secs(2019, 5, 9, 0, 0, 0), false)));
        assert_eq!(t("IMG_1234"), None);
        assert_eq!(t("1569230112345"), None);
        assert_eq!(t("IMG_20191340_000000"), None);
        assert_eq!(t("phone_201905091547339999"), None);
    }
}
