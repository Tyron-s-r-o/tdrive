// SPDX-License-Identifier: Apache-2.0
//! Query understanding: what a person types → words to match, places, dates and kinds.
//! Rule-based and deterministic (no model), English and Slovak.
//!
//! "pláž Thajsko 2025" → word `beach`, place candidate `thajsko`, year 2025.
//! "psy minulé leto" → word `dog`, last year's June–August.

use std::collections::BTreeSet;

use crate::textnorm;
use crate::vocab;

/// Kind bits of the catalog (equal to `tcore_meta::photo::kind`; a test in `tcore-app` checks).
pub mod kind {
    /// A still image.
    pub const PHOTO: u32 = 1;
    /// A video.
    pub const VIDEO: u32 = 1 << 1;
    /// A Live Photo.
    pub const LIVE: u32 = 1 << 2;
    /// A screenshot.
    pub const SCREENSHOT: u32 = 1 << 3;
    /// A panorama.
    pub const PANORAMA: u32 = 1 << 4;
    /// Portrait (depth effect).
    pub const PORTRAIT: u32 = 1 << 6;
    /// Slow motion.
    pub const SLOW_MOTION: u32 = 1 << 8;
    /// Time-lapse.
    pub const TIME_LAPSE: u32 = 1 << 9;
    /// RAW.
    pub const RAW: u32 = 1 << 10;
}

/// One word to match (all words of a query must match: AND).
#[derive(Debug, Clone, PartialEq)]
pub struct Term {
    /// What was typed, folded.
    pub typed: String,
    /// What it matches.
    pub expansion: vocab::Expansion,
    /// The vocabulary knows the word (a Slovak translation or a concept): never read as a
    /// place name.
    pub known: bool,
}

/// An understood query.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Query {
    /// Words (AND).
    pub terms: Vec<Term>,
    /// Folded tokens that may name a place, in order (the search decides against the index's
    /// place names; a token that names no place is matched as a word instead).
    pub tokens: Vec<String>,
    /// Allowed years (empty = any).
    pub years: BTreeSet<i32>,
    /// Allowed months 1–12 (empty = any).
    pub months: BTreeSet<u32>,
    /// A day range, local days since 1970 (inclusive).
    pub days: Option<(i64, i64)>,
    /// Any of these kind bits (0 = any).
    pub kinds: u32,
    /// Favourites only.
    pub favourite: bool,
}

impl Query {
    /// Nothing to match and no filter.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
            && self.years.is_empty()
            && self.months.is_empty()
            && self.days.is_none()
            && self.kinds == 0
            && !self.favourite
    }

    /// Whether the date and kind filters pass.
    #[must_use]
    pub fn passes(&self, local_day: Option<i64>, kinds: u32, favourite: bool) -> bool {
        if self.favourite && !favourite {
            return false;
        }
        if self.kinds != 0 && kinds & self.kinds == 0 {
            return false;
        }
        if self.years.is_empty() && self.months.is_empty() && self.days.is_none() {
            return true;
        }
        let Some(day) = local_day else { return false };
        if let Some((a, b)) = self.days
            && (day < a || day > b)
        {
            return false;
        }
        let (y, m, _) = civil_from_days(day);
        (self.years.is_empty() || self.years.contains(&y))
            && (self.months.is_empty() || self.months.contains(&m))
    }
}

const MONTHS: [&str; 12] = [
    "january",
    "february",
    "march",
    "april",
    "may",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
];

fn month_number(w: &str) -> Option<u32> {
    if let Some(i) = MONTHS.iter().position(|m| *m == w) {
        return u32::try_from(i + 1).ok();
    }
    let short =
        ["jan", "feb", "mar", "apr", "jun", "jul", "aug", "sep", "sept", "oct", "nov", "dec"];
    let nums = [1, 2, 3, 4, 6, 7, 8, 9, 9, 10, 11, 12];
    short.iter().position(|m| *m == w).map(|i| nums[i])
}

fn season(w: &str) -> Option<[u32; 3]> {
    match w {
        "spring" => Some([3, 4, 5]),
        "summer" => Some([6, 7, 8]),
        "autumn" | "fall" => Some([9, 10, 11]),
        "winter" => Some([12, 1, 2]),
        _ => None,
    }
}

fn kind_of(w: &str) -> Option<u32> {
    Some(match w {
        "video" | "videos" | "movie" | "movies" | "clip" | "clips" => kind::VIDEO,
        "screenshot" | "screenshots" | "screen" => kind::SCREENSHOT,
        "live" => kind::LIVE,
        "panorama" | "panoramas" | "pano" => kind::PANORAMA,
        "portrait" | "portraits" => kind::PORTRAIT,
        "slomo" | "slowmo" => kind::SLOW_MOTION,
        "timelapse" | "timelapses" => kind::TIME_LAPSE,
        "raw" => kind::RAW,
        _ => return None,
    })
}

/// Days since 1970-01-01 → (year, month, day). Howard Hinnant's algorithm.
#[must_use]
pub fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    ((y + i64::from(m <= 2)) as i32, m as u32, d as u32)
}

/// (year, month, day) → days since 1970-01-01.
#[must_use]
pub fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = i64::from(y) - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The days of this month or (`last`) the previous one.
fn month_range(today: i64, last: bool) -> (i64, i64) {
    let (y, m, _) = civil_from_days(today);
    let (y, m) = if !last {
        (y, m)
    } else if m == 1 {
        (y - 1, 12)
    } else {
        (y, m - 1)
    };
    let next = if m == 12 { days_from_civil(y + 1, 1, 1) } else { days_from_civil(y, m + 1, 1) };
    (days_from_civil(y, m, 1), next - 1)
}

/// Understands `text`. `today` is the local day number (days since 1970) for "yesterday",
/// "last year" and the like.
#[must_use]
pub fn parse(text: &str, today: i64) -> Query {
    let mut q = Query::default();
    let raw = textnorm::tokenize(text);
    // Slovak → English first, keeping the folded original for words without a translation.
    let mut words: Vec<(String, String)> = Vec::with_capacity(raw.len());
    for t in raw {
        if vocab::is_sk_stop(&t) && kind_of(&t).is_none() {
            continue;
        }
        let prev = words.last().map(|(_, e)| e.as_str());
        let en = vocab::english(&t, prev).map_or_else(|| t.clone(), str::to_string);
        words.push((t, en));
    }
    let (ty, _, _) = civil_from_days(today);
    let mut i = 0;
    let mut pending_relative: Option<&str> = None;
    while i < words.len() {
        let (typed, w) = (&words[i].0, words[i].1.as_str());
        i += 1;
        // Years.
        if w.len() == 4
            && let Ok(y) = w.parse::<i32>()
            && (1900..=2100).contains(&y)
        {
            q.years.insert(y);
            continue;
        }
        if let Some(m) = month_number(w) {
            q.months.insert(m);
            if pending_relative.take() == Some("last") {
                q.years.insert(if m >= civil_from_days(today).1 { ty - 1 } else { ty });
            }
            continue;
        }
        if let Some(s) = season(w) {
            q.months.extend(s);
            if let Some(rel) = pending_relative.take() {
                q.years.insert(if rel == "last" { ty - 1 } else { ty });
            }
            continue;
        }
        match w {
            "today" => {
                q.days = Some((today, today));
                continue;
            }
            "yesterday" => {
                q.days = Some((today - 1, today - 1));
                continue;
            }
            "last" | "this" | "past" => {
                pending_relative = Some(if w == "this" { "this" } else { "last" });
                continue;
            }
            "year" if pending_relative.is_some() => {
                let rel = pending_relative.take();
                q.years.insert(if rel == Some("last") { ty - 1 } else { ty });
                continue;
            }
            "month" if pending_relative.is_some() => {
                q.days = Some(month_range(today, pending_relative.take() == Some("last")));
                continue;
            }
            "week" | "weekend" if pending_relative.is_some() => {
                let rel = pending_relative.take();
                let back = if rel == Some("last") { 7 } else { 0 };
                q.days = Some((today - 6 - back, today - back));
                continue;
            }
            "favourite" | "favourites" | "favorite" | "favorites" | "liked" => {
                q.favourite = true;
                continue;
            }
            _ => {}
        }
        if let Some(k) = kind_of(w) {
            q.kinds |= k;
            continue;
        }
        if textnorm::STOP.contains(&w) {
            continue;
        }
        q.tokens.push(typed.clone());
        let mut expansion = vocab::expand(w);
        let known = typed != w || vocab::is_concept(w);
        if typed != w {
            // Keep the Slovak word itself (Slovak text in photos, Slovak keywords later).
            expansion.terms.push((typed.clone(), 1.0));
        }
        q.terms.push(Term { typed: typed.clone(), expansion, known });
    }
    q
}

#[cfg(test)]
mod tests {
    use super::*;

    fn today() -> i64 {
        days_from_civil(2026, 12, 23)
    }

    #[test]
    fn calendar_round_trips() {
        for d in [-1000, 0, 1, 19_000, 20_810, 60_000] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d);
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
    }

    #[test]
    fn combinations() {
        let q = parse("pláž Thajsko 2025", today());
        assert_eq!(q.years.iter().copied().collect::<Vec<_>>(), vec![2025]);
        assert_eq!(q.tokens, vec!["plaz", "thajsko"]);
        assert!(q.terms[0].expansion.terms.iter().any(|(t, _)| t == "beach"));

        let q = parse("beach Thailand 2025", today());
        assert_eq!(q.tokens, vec!["beach", "thailand"]);
    }

    #[test]
    fn relative_dates_in_both_languages() {
        let q = parse("psy minulé leto", today());
        assert_eq!(q.years.iter().copied().collect::<Vec<_>>(), vec![2025]);
        assert_eq!(q.months.iter().copied().collect::<Vec<_>>(), vec![6, 7, 8]);
        assert_eq!(q.terms.len(), 1);
        let q = parse("last month", today());
        assert_eq!(q.days, Some((days_from_civil(2026, 11, 1), days_from_civil(2026, 11, 30))));
        let q = parse("včera", today());
        assert_eq!(q.days, Some((today() - 1, today() - 1)));
        let q = parse("videos from march", today());
        assert_eq!(q.kinds, kind::VIDEO);
        assert!(q.months.contains(&3));
        assert!(q.terms.is_empty());
    }

    #[test]
    fn filters() {
        let q = parse("summer 2024", today());
        let d = days_from_civil(2024, 7, 10);
        assert!(q.passes(Some(d), kind::PHOTO, false));
        assert!(!q.passes(Some(days_from_civil(2024, 10, 1)), kind::PHOTO, false));
        assert!(!q.passes(None, kind::PHOTO, false));
        let q = parse("obľúbené videá", today());
        assert!(q.favourite);
        assert_eq!(q.kinds, kind::VIDEO);
    }
}
