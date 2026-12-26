// SPDX-License-Identifier: Apache-2.0
//! The photo library's local tables (schema versions 3 and 4): the timeline index and adoption
//! records.
//!
//! The index (`p_asset`) is derived state: triggers on the remote tree mark changed assets in
//! `p_dirty`, and [`refresh_index`] recomputes those rows before a query. It is never sent
//! anywhere and can be rebuilt from the remote tree at any time ([`rebuild_index`]).
//!
//! Every asset is in exactly one media class ([`media`]: photo, screenshot, video), so a
//! timeline filter is a set of classes ([`MediaSet`]). One class pages by time on its own index
//! (`p_asset_media`); a set of two merges one keyset scan per class, so a page costs
//! `O(page)` however large the library and however rare the class.

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::MetaResult;
use crate::ids::NodeId;
use crate::photo::{
    self, AssetFacts, CaptureTime, K_ASSET, K_FAVORITE, K_HIDDEN, K_TIME, LIBRARY_ROOT,
};

fn blob16(v: &[u8]) -> rusqlite::Result<[u8; 16]> {
    v.try_into().map_err(|_| {
        rusqlite::Error::InvalidColumnType(0, "id".into(), rusqlite::types::Type::Blob)
    })
}

/// One asset in the index.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools, reason = "one flag per index column")]
pub struct IndexRow {
    /// Asset id.
    pub id: NodeId,
    /// Capture time (unix ms, UTC).
    pub t: i64,
    /// Time-zone offset at capture (minutes east of UTC), if known.
    pub tz: Option<i16>,
    /// Local capture date `yyyymmdd`.
    pub ymd: i32,
    /// Kind flags.
    pub kind: u32,
    /// Favourite.
    pub favorite: bool,
    /// Hidden (per photo, `p.hidden`).
    pub hidden: bool,
    /// Hidden from the Library only: a member of an album with `p.nolib` (never together with
    /// `hidden`, never in the trash). Column `hidden` = 2.
    pub library_hidden: bool,
    /// In the trash.
    pub trashed: bool,
    /// Pixel width.
    pub width: u32,
    /// Pixel height.
    pub height: u32,
    /// Duration (ms).
    pub duration_ms: u64,
    /// Content digest of the original.
    pub digest: Option<[u8; 32]>,
    /// Plaintext bytes of its resources (head versions of the files in it).
    pub bytes: u64,
}

impl IndexRow {
    /// Its media class ([`media`]).
    #[must_use]
    pub const fn media(&self) -> u8 {
        media::of(self.kind)
    }
}

/// Media classes of the index: every asset is in exactly one.
pub mod media {
    use crate::photo::kind;

    /// A still (Live Photos, bursts, panoramas, RAW … included), not a screenshot.
    pub const PHOTO: u8 = 0;
    /// A screenshot that is not a video.
    pub const SCREENSHOT: u8 = 1;
    /// A video (the kind flag; slow motion and time-lapse included). A Live Photo is a photo.
    pub const VIDEO: u8 = 2;

    /// The class of an asset with these kind flags.
    #[must_use]
    pub const fn of(flags: u32) -> u8 {
        if flags & kind::VIDEO != 0 {
            VIDEO
        } else if flags & kind::SCREENSHOT != 0 {
            SCREENSHOT
        } else {
            PHOTO
        }
    }
}

/// Which media classes a timeline shows (bit `1 << class`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MediaSet(pub u8);

impl MediaSet {
    /// No class: an empty timeline.
    pub const NONE: Self = Self(0);
    /// Photos (not screenshots, not videos).
    pub const PHOTOS: Self = Self(1 << media::PHOTO);
    /// Screenshots.
    pub const SCREENSHOTS: Self = Self(1 << media::SCREENSHOT);
    /// Videos.
    pub const VIDEOS: Self = Self(1 << media::VIDEO);
    /// Every class.
    pub const ALL: Self = Self(Self::PHOTOS.0 | Self::SCREENSHOTS.0 | Self::VIDEOS.0);

    /// From the three switches.
    #[must_use]
    pub const fn of(photos: bool, screenshots: bool, videos: bool) -> Self {
        let mut v = 0;
        if photos {
            v |= Self::PHOTOS.0;
        }
        if screenshots {
            v |= Self::SCREENSHOTS.0;
        }
        if videos {
            v |= Self::VIDEOS.0;
        }
        Self(v)
    }

    /// Whether `class` is in the set.
    #[must_use]
    pub const fn contains(self, class: u8) -> bool {
        class < 8 && self.0 & (1 << class) != 0
    }

    /// The classes in the set, ascending.
    #[must_use]
    pub fn classes(self) -> Vec<u8> {
        [media::PHOTO, media::SCREENSHOT, media::VIDEO]
            .into_iter()
            .filter(|c| self.contains(*c))
            .collect()
    }

    /// Every class (unknown bits ignored).
    #[must_use]
    pub const fn is_all(self) -> bool {
        self.0 & Self::ALL.0 == Self::ALL.0
    }
}

impl Default for MediaSet {
    fn default() -> Self {
        Self::ALL
    }
}

const ROW_COLUMNS: &str =
    "id, t, tz, ymd, kind, fav, hidden, trashed, width, height, duration, digest, bytes";

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<IndexRow> {
    let id: Vec<u8> = r.get(0)?;
    let digest: Option<Vec<u8>> = r.get(11)?;
    Ok(IndexRow {
        id: NodeId(blob16(&id)?),
        t: r.get(1)?,
        tz: r.get::<_, Option<i64>>(2)?.and_then(|v| i16::try_from(v).ok()),
        ymd: r.get(3)?,
        kind: u32::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
        favorite: r.get::<_, i64>(5)? != 0,
        hidden: r.get::<_, i64>(6)? == 1,
        library_hidden: r.get::<_, i64>(6)? == 2,
        trashed: r.get::<_, i64>(7)? != 0,
        width: u32::try_from(r.get::<_, i64>(8)?).unwrap_or(0),
        height: u32::try_from(r.get::<_, i64>(9)?).unwrap_or(0),
        duration_ms: u64::try_from(r.get::<_, i64>(10)?).unwrap_or(0),
        digest: digest.and_then(|d| <[u8; 32]>::try_from(d.as_slice()).ok()),
        bytes: u64::try_from(r.get::<_, i64>(12)?).unwrap_or(0),
    })
}

/// Whether `asset` is a member of an album (not in the trash) that hides its photos from the
/// Library (`p.nolib` on the album, or on the albums root: every album). One look-up per album
/// holding the asset (`r_meta_key`).
fn in_album_hiding_library(conn: &Connection, asset: NodeId) -> MetaResult<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT 1 FROM r_meta m JOIN r_node n ON n.id = m.node AND n.trash IS NULL \
             WHERE m.key = ?1 AND ( \
               EXISTS (SELECT 1 FROM r_meta f WHERE f.node = m.node AND f.key = ?2 AND substr(f.value, 1, 1) = X'01') \
               OR EXISTS (SELECT 1 FROM r_meta g WHERE g.node = ?3 AND g.key = ?2 AND substr(g.value, 1, 1) = X'01')) \
             LIMIT 1",
        )?
        .query_row(
            params![
                photo::member_key(asset),
                photo::K_HIDE_FROM_LIBRARY,
                photo::ALBUMS_ROOT.as_bytes()
            ],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Assets hidden from the Library by an album (`p.nolib`), not in the trash and not hidden per
/// photo: what a client that merges other photos into the timeline (the device's own library)
/// leaves out. Call after [`refresh_index`].
///
/// # Errors
///
/// Database failures.
pub fn library_hidden_ids(conn: &Connection) -> MetaResult<Vec<NodeId>> {
    let mut st = conn.prepare_cached("SELECT id FROM p_asset WHERE trashed = 0 AND hidden = 2")?;
    let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
    rows.map(|r| Ok(NodeId(blob16(&r?)?))).collect()
}

/// Nodes of the verified tree carrying the attribute `key` (one pass over the `r_meta_key`
/// index): the location backfill asks which assets already have `p.loc`.
///
/// # Errors
///
/// Database failures.
pub fn nodes_with_attr(conn: &Connection, key: &str) -> MetaResult<Vec<NodeId>> {
    let mut st = conn.prepare_cached("SELECT node FROM r_meta WHERE key = ?1")?;
    let rows = st.query_map(params![key], |r| r.get::<_, Vec<u8>>(0))?;
    rows.map(|r| Ok(NodeId(blob16(&r?)?))).collect()
}

/// Plaintext bytes of the files in `asset` (their head versions, as the remote tree has them).
fn resource_bytes(conn: &Connection, asset: NodeId) -> MetaResult<u64> {
    let mut st = conn.prepare_cached(
        "SELECT v.body FROM r_node r JOIN r_version v ON v.node = r.id AND v.id = r.head \
         WHERE r.parent = ?1 AND r.head IS NOT NULL",
    )?;
    let bodies = st.query_map(params![asset.as_bytes()], |r| r.get::<_, Vec<u8>>(0))?;
    let mut total = 0u64;
    for body in bodies {
        total = total.saturating_add(crate::op::version_size(&body?).unwrap_or(0));
    }
    Ok(total)
}

/// Computes the index row of `id` from the remote tree (`None`: not an asset).
///
/// # Errors
///
/// Database failures.
pub fn compute_row(conn: &Connection, id: NodeId) -> MetaResult<Option<IndexRow>> {
    if photo::is_reserved(id) {
        return Ok(None);
    }
    let node: Option<(Vec<u8>, bool)> = conn
        .prepare_cached("SELECT parent, trash IS NOT NULL FROM r_node WHERE id = ?1")?
        .query_row(params![id.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let Some((parent, trashed)) = node else { return Ok(None) };
    if parent.as_slice() != LIBRARY_ROOT.as_bytes() {
        return Ok(None);
    }
    let mut st = conn.prepare_cached(
        "SELECT key, value FROM r_meta WHERE node = ?1 AND key >= 'p.' AND key < 'p/'",
    )?;
    let rows = st.query_map(params![id.as_bytes()], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
    })?;
    let (mut facts, mut time, mut fav, mut hidden) = (None, None, false, false);
    for row in rows {
        let (k, v) = row?;
        match k.as_str() {
            K_ASSET => facts = AssetFacts::decode(&v).ok(),
            K_TIME => time = CaptureTime::decode(&v).ok(),
            K_FAVORITE => fav = v.first() == Some(&1),
            K_HIDDEN => hidden = v.first() == Some(&1),
            _ => {}
        }
    }
    let Some(facts) = facts else { return Ok(None) };
    let library_hidden = !hidden && !trashed && in_album_hiding_library(conn, id)?;
    let time = time.unwrap_or(CaptureTime {
        utc_ms: 0,
        tz_offset_min: None,
        source: photo::TimeSource::Upload,
    });
    Ok(Some(IndexRow {
        id,
        t: time.utc_ms,
        tz: time.tz_offset_min,
        ymd: time.local_ymd(),
        kind: facts.kind,
        favorite: fav,
        hidden,
        library_hidden,
        trashed,
        width: facts.width,
        height: facts.height,
        duration_ms: facts.duration_ms,
        digest: facts.digest,
        bytes: resource_bytes(conn, id)?,
    }))
}

fn put_row(conn: &Connection, r: &IndexRow) -> MetaResult<()> {
    conn.prepare_cached(
        "INSERT OR REPLACE INTO p_asset (id, t, tz, ymd, kind, fav, hidden, trashed, width, height, duration, digest, media, bytes) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
    )?
    .execute(params![
        r.id.as_bytes(),
        r.t,
        r.tz.map(i64::from),
        r.ymd,
        i64::from(r.kind),
        i64::from(r.favorite),
        if r.hidden {
            1
        } else {
            i64::from(r.library_hidden) * 2
        },
        i64::from(r.trashed),
        i64::from(r.width),
        i64::from(r.height),
        i64::try_from(r.duration_ms).unwrap_or(i64::MAX),
        r.digest.as_ref().map(<[u8; 32]>::as_slice),
        i64::from(r.media()),
        i64::try_from(r.bytes).unwrap_or(i64::MAX),
    ])?;
    Ok(())
}

fn in_tx<T>(conn: &Connection, f: impl FnOnce(&Connection) -> MetaResult<T>) -> MetaResult<T> {
    conn.execute_batch("BEGIN IMMEDIATE")?;
    match f(conn) {
        Ok(v) => {
            conn.execute_batch("COMMIT")?;
            Ok(v)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// Brings the index up to date with the remote tree; returns how many assets were recomputed.
/// Call before reading the index (cheap when nothing changed). Works in batches of 2,000 rows,
/// one short write transaction each, so a large refresh (the first one after an upgrade)
/// never holds the database's write lock for long.
///
/// # Errors
///
/// Database failures.
pub fn refresh_index(conn: &Connection) -> MetaResult<usize> {
    let pending: i64 =
        conn.prepare_cached("SELECT count(*) FROM p_dirty")?.query_row([], |r| r.get(0))?;
    if pending == 0 {
        return Ok(0);
    }
    let mut done = 0usize;
    loop {
        let batch = in_tx(conn, |c| {
            let ids: Vec<Vec<u8>> = c
                .prepare_cached("SELECT id FROM p_dirty LIMIT 2000")?
                .query_map([], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            ensure_change_log(c)?;
            for raw in &ids {
                let id = NodeId(blob16(raw)?);
                // The days the asset leaves and joins (`changed_days`).
                let old: Option<i32> = c
                    .prepare_cached("SELECT ymd FROM p_asset WHERE id = ?1")?
                    .query_row(params![raw], |r| r.get(0))
                    .optional()?;
                let mut days = Vec::with_capacity(2);
                days.extend(old);
                match compute_row(c, id)? {
                    Some(row) => {
                        if old != Some(row.ymd) {
                            days.push(row.ymd);
                        }
                        put_row(c, &row)?;
                    }
                    None => {
                        c.prepare_cached("DELETE FROM p_asset WHERE id = ?1")?
                            .execute(params![raw])?;
                    }
                }
                for day in days {
                    c.prepare_cached("INSERT INTO temp.p_changed_day (ymd) VALUES (?1)")?
                        .execute(params![day])?;
                }
                c.prepare_cached("DELETE FROM p_dirty WHERE id = ?1")?.execute(params![raw])?;
            }
            trim_change_log(c)?;
            Ok(ids.len())
        })?;
        if batch == 0 {
            return Ok(done);
        }
        done += batch;
    }
}

/// Entries of the change log kept (older ones are dropped: a reader that far behind reads
/// everything again).
const CHANGE_LOG_KEPT: i64 = 50_000;

/// The log of days whose assets changed (this connection only: `temp`), with a token that
/// tells logs of different connections apart.
fn ensure_change_log(c: &Connection) -> MetaResult<()> {
    c.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS p_changed_day (seq INTEGER PRIMARY KEY AUTOINCREMENT, ymd INTEGER NOT NULL);
         CREATE TEMP TABLE IF NOT EXISTS p_changed_log (token INTEGER NOT NULL, trimmed INTEGER NOT NULL);
         INSERT INTO temp.p_changed_log (token, trimmed)
           SELECT (abs(random()) % 4294967294) + 1, 0 WHERE NOT EXISTS (SELECT 1 FROM temp.p_changed_log);",
    )?;
    Ok(())
}

fn trim_change_log(c: &Connection) -> MetaResult<()> {
    let max: Option<i64> =
        c.prepare_cached("SELECT max(seq) FROM temp.p_changed_day")?.query_row([], |r| r.get(0))?;
    if let Some(max) = max
        && max > CHANGE_LOG_KEPT
    {
        let cut = max - CHANGE_LOG_KEPT;
        c.prepare_cached("DELETE FROM temp.p_changed_day WHERE seq <= ?1")?
            .execute(params![cut])?;
        c.prepare_cached("UPDATE temp.p_changed_log SET trimmed = max(trimmed, ?1)")?
            .execute(params![cut])?;
    }
    Ok(())
}

/// The days (`yyyymmdd`) whose assets changed since `after` (a cursor this function returned
/// before; 0 at first), and the cursor to ask with next time. `None` instead of days when the
/// changes since `after` are not known (a first call, another connection's cursor, a log
/// trimmed past it): then read everything again. Brings the index up to date first.
///
/// # Errors
///
/// Database failures.
pub fn changed_days(conn: &Connection, after: u64) -> MetaResult<(u64, Option<Vec<i32>>)> {
    refresh_index(conn)?;
    ensure_change_log(conn)?;
    let (token, trimmed): (i64, i64) = conn
        .prepare_cached("SELECT token, trimmed FROM temp.p_changed_log")?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let latest: i64 = conn
        .prepare_cached("SELECT coalesce(max(seq), 0) FROM temp.p_changed_day")?
        .query_row([], |r| r.get(0))?;
    let latest = latest.max(trimmed);
    let token = u64::try_from(token).unwrap_or(0);
    let cursor = (token << 32) | u64::try_from(latest).unwrap_or(0);
    let seq = i64::try_from(after & 0xffff_ffff).unwrap_or(i64::MAX);
    if after >> 32 != token || seq < trimmed || seq > latest {
        return Ok((cursor, None));
    }
    let days = conn
        .prepare_cached(
            "SELECT DISTINCT ymd FROM temp.p_changed_day WHERE seq > ?1 ORDER BY ymd DESC",
        )?
        .query_map(params![seq], |r| r.get(0))?
        .collect::<Result<Vec<i32>, _>>()?;
    Ok((cursor, Some(days)))
}

/// Day sections ([`Scale::Day`]) of `days` only, newest first: a day without assets in the
/// filter is left out. One look-up per day on the day index.
///
/// # Errors
///
/// Database failures.
pub fn day_sections(
    conn: &Connection,
    filter: TimelineFilter,
    days: &[i32],
) -> MetaResult<Vec<Section>> {
    let sql = format!(
        "SELECT ymd, count(*), max(t), sum(media = {v}) FROM p_asset INDEXED BY p_asset_day WHERE {w} AND ymd = ?3 GROUP BY ymd",
        v = media::VIDEO,
        w = filter_sql(filter)
    );
    let mut st = conn.prepare_cached(&sql)?;
    let mut out = Vec::with_capacity(days.len());
    let mut sorted = days.to_vec();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    sorted.dedup();
    for day in sorted {
        let row = st
            .query_row(params![i64::from(filter.trashed), i64::from(filter.hidden), day], |r| {
                Ok(Section {
                    key: r.get(0)?,
                    count: u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                    newest: r.get(2)?,
                    videos: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                })
            })
            .optional()?;
        out.extend(row);
    }
    Ok(out)
}

/// Recomputes the whole index from the remote tree.
///
/// # Errors
///
/// Database failures.
pub fn rebuild_index(conn: &Connection) -> MetaResult<usize> {
    in_tx(conn, |c| {
        c.execute_batch("DELETE FROM p_asset")?;
        c.prepare_cached(
            "INSERT OR IGNORE INTO p_dirty (id) SELECT id FROM r_node WHERE parent = ?1",
        )?
        .execute(params![LIBRARY_ROOT.as_bytes()])?;
        Ok(())
    })?;
    refresh_index(conn)
}

/// Which assets a timeline shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TimelineFilter {
    /// The trash instead of the library.
    pub trashed: bool,
    /// Hidden assets instead of visible ones.
    pub hidden: bool,
    /// Favourites only.
    pub favorites_only: bool,
    /// Media classes shown (default: all).
    pub media: MediaSet,
}

/// Section granularity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scale {
    /// Calendar year (key `yyyy`).
    Year,
    /// Calendar month (key `yyyymm`).
    Month,
    /// Calendar day (key `yyyymmdd`).
    Day,
}

impl Scale {
    const fn divisor(self) -> i32 {
        match self {
            Self::Year => 10_000,
            Self::Month => 100,
            Self::Day => 1,
        }
    }

    /// The `yyyymmdd` range a section key covers.
    #[must_use]
    pub const fn day_range(self, key: i32) -> (i32, i32) {
        match self {
            Self::Year => (key * 10_000, key * 10_000 + 9_999),
            Self::Month => (key * 100, key * 100 + 99),
            Self::Day => (key, key),
        }
    }
}

/// One timeline section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section {
    /// `yyyy`, `yyyymm` or `yyyymmdd` (local capture date).
    pub key: i32,
    /// Assets in it.
    pub count: u64,
    /// Newest capture time in it (unix ms).
    pub newest: i64,
    /// Videos among them.
    pub videos: u64,
}

/// `media IN (…)` for a partial set ("" for every class, "0" for none).
fn media_sql(set: MediaSet) -> String {
    if set.is_all() {
        return String::new();
    }
    let classes = set.classes();
    if classes.is_empty() {
        return " AND 0".into();
    }
    let list: Vec<String> = classes.iter().map(ToString::to_string).collect();
    format!(" AND media IN ({})", list.join(", "))
}

/// The filter's condition (`?1` trashed, `?2` hidden).
fn filter_sql(f: TimelineFilter) -> String {
    let fav = if f.favorites_only { " AND fav = 1" } else { "" };
    format!("trashed = ?1 AND hidden = ?2{fav}{}", media_sql(f.media))
}

/// Sections of the timeline, newest first.
///
/// # Errors
///
/// Database failures.
pub fn sections(
    conn: &Connection,
    scale: Scale,
    filter: TimelineFilter,
) -> MetaResult<Vec<Section>> {
    // `p_asset_day` holds every column used here: an index-only scan.
    let sql = format!(
        "SELECT ymd / {d} AS k, count(*), max(t), sum(media = {v}) FROM p_asset INDEXED BY p_asset_day WHERE {w} \
         GROUP BY k ORDER BY k DESC",
        d = scale.divisor(),
        v = media::VIDEO,
        w = filter_sql(filter)
    );
    let mut st = conn.prepare_cached(&sql)?;
    let rows = st.query_map(params![i64::from(filter.trashed), i64::from(filter.hidden)], |r| {
        Ok(Section {
            key: r.get(0)?,
            count: u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
            newest: r.get(2)?,
            videos: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The statement [`page`] runs for a filter, across the whole timeline or `within` one section
/// (parameters: `?1` trashed, `?2` hidden, `?3`–`?4` the `yyyymmdd` range, `?5`–`?6` the
/// cursor, `?7` the limit). Exposed so tests can check its plan.
///
/// Across the whole timeline a page reads `O(limit)` rows whatever the filter: every class
/// on the time index, one class on its own index, two classes as one keyset scan each merged
/// (at most `2 × limit` rows sorted). Within a section the day index narrows the rows first.
#[must_use]
pub fn page_sql(filter: TimelineFilter, within: bool) -> String {
    let classes = filter.media.classes();
    let fav = if filter.favorites_only { " AND fav = 1" } else { "" };
    let keyset = format!(
        "trashed = ?1 AND hidden = ?2{fav} AND ymd BETWEEN ?3 AND ?4 AND (t, id) < (?5, ?6)"
    );
    if within || classes.is_empty() {
        // A section is a few thousand rows at most.
        format!(
            "SELECT {ROW_COLUMNS} FROM p_asset INDEXED BY p_asset_day WHERE {keyset}{m} ORDER BY t DESC, id DESC LIMIT ?7",
            m = media_sql(filter.media)
        )
    } else if filter.media.is_all() {
        format!(
            "SELECT {ROW_COLUMNS} FROM p_asset INDEXED BY p_asset_time WHERE {keyset} ORDER BY t DESC, id DESC LIMIT ?7"
        )
    } else if let [class] = classes.as_slice() {
        format!(
            "SELECT {ROW_COLUMNS} FROM p_asset INDEXED BY p_asset_media WHERE {keyset} AND media = {class} \
             ORDER BY t DESC, id DESC LIMIT ?7"
        )
    } else {
        let scans: Vec<String> = classes
            .iter()
            .map(|c| {
                format!(
                    "SELECT * FROM (SELECT {ROW_COLUMNS} FROM p_asset INDEXED BY p_asset_media \
                     WHERE {keyset} AND media = {c} ORDER BY t DESC, id DESC LIMIT ?7)"
                )
            })
            .collect();
        format!(
            "SELECT {ROW_COLUMNS} FROM ({}) ORDER BY t DESC, id DESC LIMIT ?7",
            scans.join(" UNION ALL ")
        )
    }
}

/// A page of the timeline, newest first, after the cursor `(t, id)` of the previous page's last
/// row; optionally within one section. `O(limit)` rows read ([`page_sql`]).
///
/// # Errors
///
/// Database failures.
pub fn page(
    conn: &Connection,
    filter: TimelineFilter,
    within: Option<(Scale, i32)>,
    after: Option<(i64, NodeId)>,
    limit: usize,
) -> MetaResult<Vec<IndexRow>> {
    if filter.media.classes().is_empty() || limit == 0 {
        return Ok(Vec::new());
    }
    let (lo, hi) = within.map_or((i32::MIN, i32::MAX), |(s, k)| s.day_range(k));
    let (t, id) = after.map_or((i64::MAX, [0xff; 16]), |(t, id)| (t, id.0));
    let mut st = conn.prepare_cached(&page_sql(filter, within.is_some()))?;
    let rows = st.query_map(
        params![
            i64::from(filter.trashed),
            i64::from(filter.hidden),
            lo,
            hi,
            t,
            id.as_slice(),
            i64::try_from(limit).unwrap_or(i64::MAX)
        ],
        read_row,
    )?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Number of assets a filter shows.
///
/// # Errors
///
/// Database failures.
pub fn count(conn: &Connection, filter: TimelineFilter) -> MetaResult<u64> {
    let sql = format!("SELECT count(*) FROM p_asset WHERE {}", filter_sql(filter));
    let n: i64 = conn
        .prepare_cached(&sql)?
        .query_row(params![i64::from(filter.trashed), i64::from(filter.hidden)], |r| r.get(0))?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// Counts and sizes of one part of the library (see [`counts`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KindCounts {
    /// Every asset.
    pub total: u64,
    /// Every asset that is not a video (screenshots and Live Photos included).
    pub photos: u64,
    /// Videos.
    pub videos: u64,
    /// Live Photos (photos with a paired video; not videos).
    pub live_photos: u64,
    /// Screenshots (not videos).
    pub screenshots: u64,
    /// Favourites.
    pub favorites: u64,
    /// Plaintext bytes of every asset's resources.
    pub bytes: u64,
    /// Of which videos.
    pub video_bytes: u64,
}

/// Counts by kind and sizes of the library (`trashed`/`hidden` as in [`TimelineFilter`]; its
/// other fields do not apply). One pass over that part of the index.
///
/// # Errors
///
/// Database failures.
pub fn counts(conn: &Connection, trashed: bool, hidden: bool) -> MetaResult<KindCounts> {
    let sql = format!(
        "SELECT count(*), coalesce(sum(media != {v}), 0), coalesce(sum(media = {v}), 0), \
                coalesce(sum(media != {v} AND (kind & {live}) != 0), 0), coalesce(sum(media = {s}), 0), \
                coalesce(sum(fav), 0), coalesce(sum(bytes), 0), coalesce(sum(CASE WHEN media = {v} THEN bytes ELSE 0 END), 0) \
         FROM p_asset WHERE trashed = ?1 AND hidden = ?2",
        v = media::VIDEO,
        s = media::SCREENSHOT,
        live = crate::photo::kind::LIVE,
    );
    let n = |v: i64| u64::try_from(v).unwrap_or(0);
    Ok(conn.prepare_cached(&sql)?.query_row(
        params![i64::from(trashed), i64::from(hidden)],
        |r| {
            Ok(KindCounts {
                total: n(r.get(0)?),
                photos: n(r.get(1)?),
                videos: n(r.get(2)?),
                live_photos: n(r.get(3)?),
                screenshots: n(r.get(4)?),
                favorites: n(r.get(5)?),
                bytes: n(r.get(6)?),
                video_bytes: n(r.get(7)?),
            })
        },
    )?)
}

/// The index row of one asset.
///
/// # Errors
///
/// Database failures.
pub fn row(conn: &Connection, id: NodeId) -> MetaResult<Option<IndexRow>> {
    Ok(conn
        .prepare_cached(&format!("SELECT {ROW_COLUMNS} FROM p_asset WHERE id = ?1"))?
        .query_row(params![id.as_bytes()], read_row)
        .optional()?)
}

/// Assets whose original has this content digest (duplicates), trash included.
///
/// # Errors
///
/// Database failures.
pub fn by_digest(conn: &Connection, digest: &[u8; 32]) -> MetaResult<Vec<NodeId>> {
    let mut st = conn.prepare_cached("SELECT id FROM p_asset WHERE digest = ?1 ORDER BY id")?;
    let rows = st.query_map(params![digest.as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
    rows.map(|r| Ok(NodeId(blob16(&r?)?))).collect()
}

/// Assets (trash and hidden included) captured between `from_ms` and `to_ms` (inclusive),
/// oldest first: the candidates when an import looks for the same photo under other bytes
/// (a re-encoded copy has another digest but the same moment).
///
/// # Errors
///
/// Database failures.
pub fn in_time_window(conn: &Connection, from_ms: i64, to_ms: i64) -> MetaResult<Vec<IndexRow>> {
    let mut st = conn.prepare_cached(&format!(
        "SELECT {ROW_COLUMNS} FROM p_asset INDEXED BY p_asset_time \
         WHERE trashed IN (0, 1) AND hidden IN (0, 1, 2) AND t BETWEEN ?1 AND ?2 ORDER BY t, id"
    ))?;
    let rows = st.query_map(params![from_ms, to_ms], read_row)?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

// ----------------------------------------------------------------------------------------
// Adoption records

/// Adoption states (`p_adoption.state`).
pub mod adoption_state {
    /// Recorded; nothing done yet (or redo from the start).
    pub const PENDING: u8 = 0;
    /// The plaintext is staged locally (`staged`, `digest`, `size` set).
    pub const STAGED: u8 = 1;
    /// The ops are in the outbox.
    pub const SUBMITTED: u8 = 2;
    /// The resource is in the verified tree; inbox clean-up and the server's forget pending.
    pub const ACCEPTED: u8 = 3;
    /// Done: adopted, inbox cleaned, server told.
    pub const DONE: u8 = 4;
    /// Refused (verification mismatch); `error` says why.
    pub const FAILED: u8 = 5;
}

/// One adoption record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdoptionRow {
    /// Inbox name of the upload (16 bytes).
    pub name: [u8; 16],
    /// Gateway upload id, if known.
    pub upload: Option<[u8; 16]>,
    /// State ([`adoption_state`]).
    pub state: u8,
    /// The request, encoded by the caller.
    pub request: Vec<u8>,
    /// Asset id.
    pub asset: NodeId,
    /// Resource id.
    pub resource: NodeId,
    /// Staged plaintext path.
    pub staged: Option<String>,
    /// Plaintext SHA-256.
    pub digest: Option<[u8; 32]>,
    /// Plaintext size.
    pub size: Option<u64>,
    /// Failure reason.
    pub error: Option<String>,
    /// Last change (unix ms).
    pub updated: u64,
}

fn read_adoption(r: &rusqlite::Row<'_>) -> rusqlite::Result<AdoptionRow> {
    let name: Vec<u8> = r.get(0)?;
    let upload: Option<Vec<u8>> = r.get(1)?;
    let asset: Vec<u8> = r.get(4)?;
    let resource: Vec<u8> = r.get(5)?;
    let digest: Option<Vec<u8>> = r.get(7)?;
    Ok(AdoptionRow {
        name: blob16(&name)?,
        upload: upload.map(|u| blob16(&u)).transpose()?,
        state: u8::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
        request: r.get(3)?,
        asset: NodeId(blob16(&asset)?),
        resource: NodeId(blob16(&resource)?),
        staged: r.get(6)?,
        digest: digest.and_then(|d| <[u8; 32]>::try_from(d.as_slice()).ok()),
        size: r.get::<_, Option<i64>>(8)?.and_then(|v| u64::try_from(v).ok()),
        error: r.get(9)?,
        updated: u64::try_from(r.get::<_, i64>(10)?).unwrap_or(0),
    })
}

const ADOPTION_COLUMNS: &str =
    "name, upload, state, request, asset, resource, staged, digest, size, error, updated";

/// The adoption record of an inbox name.
///
/// # Errors
///
/// Database failures.
pub fn adoption(conn: &Connection, name: &[u8; 16]) -> MetaResult<Option<AdoptionRow>> {
    Ok(conn
        .prepare_cached(&format!("SELECT {ADOPTION_COLUMNS} FROM p_adoption WHERE name = ?1"))?
        .query_row(params![name.as_slice()], read_adoption)
        .optional()?)
}

/// The adoption record of a gateway upload id.
///
/// # Errors
///
/// Database failures.
pub fn adoption_by_upload(conn: &Connection, upload: &[u8; 16]) -> MetaResult<Option<AdoptionRow>> {
    Ok(conn
        .prepare_cached(&format!("SELECT {ADOPTION_COLUMNS} FROM p_adoption WHERE upload = ?1"))?
        .query_row(params![upload.as_slice()], read_adoption)
        .optional()?)
}

/// Every adoption record.
///
/// # Errors
///
/// Database failures.
pub fn adoptions(conn: &Connection) -> MetaResult<Vec<AdoptionRow>> {
    let mut st = conn
        .prepare_cached(&format!("SELECT {ADOPTION_COLUMNS} FROM p_adoption ORDER BY updated"))?;
    let rows = st.query_map([], read_adoption)?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Writes an adoption record (insert or replace).
///
/// # Errors
///
/// Database failures.
pub fn put_adoption(conn: &Connection, a: &AdoptionRow) -> MetaResult<()> {
    conn.prepare_cached(&format!(
        "INSERT OR REPLACE INTO p_adoption ({ADOPTION_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
    ))?
    .execute(params![
        a.name.as_slice(),
        a.upload.as_ref().map(<[u8; 16]>::as_slice),
        i64::from(a.state),
        a.request,
        a.asset.as_bytes(),
        a.resource.as_bytes(),
        a.staged,
        a.digest.as_ref().map(<[u8; 32]>::as_slice),
        a.size.map(|s| i64::try_from(s).unwrap_or(i64::MAX)),
        a.error,
        i64::try_from(a.updated).unwrap_or(i64::MAX),
    ])?;
    Ok(())
}
