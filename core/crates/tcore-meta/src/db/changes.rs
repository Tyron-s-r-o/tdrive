// SPDX-License-Identifier: Apache-2.0
//! The local change journal (schema version 7): which nodes changed since a position.
//!
//! Triggers on the remote tree, the local overlay and the content digest attribute write the id
//! of every node whose listed state changed into `x_change` under a new position. A node keeps
//! only its newest position, so a page lists each node once. Positions grow and are never
//! reused; an *anchor* is a position a reader has seen.
//!
//! - [`current_anchor`]: the position to remember after a full enumeration (take it *before*
//!   enumerating: changes made meanwhile are reported again, never lost).
//! - [`changes_since`]: the nodes changed after an anchor, in position order, a page at a time.
//! - [`prune`]: keeps the newest rows and raises the floor; an anchor below the floor has
//!   expired and the reader enumerates everything again.
//!
//! The journal is local bookkeeping of one profile: never synced, not part of the format.

use rusqlite::{OptionalExtension, params};

use crate::error::MetaResult;
use crate::ids::NodeId;

/// Rows [`prune`] keeps by default.
pub const CHANGE_JOURNAL_KEEP: usize = 100_000;

/// One page of [`changes_since`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChangesPage {
    /// Nodes that changed (created, changed, moved, trashed, restored or removed), each once,
    /// in the order of their newest change.
    pub ids: Vec<NodeId>,
    /// The anchor to ask from next.
    pub next: u64,
    /// More changes follow `next` (ask again at once).
    pub more: bool,
    /// The anchor is older than the journal (pruned) or newer than it (another database):
    /// `ids` is empty, enumerate everything and continue from `next`.
    pub expired: bool,
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// The floor: positions at or below it may have been pruned.
///
/// # Errors
///
/// SQLite failures.
pub fn floor(conn: &rusqlite::Connection) -> MetaResult<u64> {
    let f: Option<i64> = conn
        .prepare_cached("SELECT seq FROM x_change_floor WHERE k = 0")?
        .query_row([], |r| r.get(0))
        .optional()?;
    Ok(f.map_or(0, to_u64))
}

/// The newest position: what a reader that has seen everything up to now remembers.
///
/// # Errors
///
/// SQLite failures.
pub fn current_anchor(conn: &rusqlite::Connection) -> MetaResult<u64> {
    let newest: Option<i64> =
        conn.prepare_cached("SELECT max(seq) FROM x_change")?.query_row([], |r| r.get(0))?;
    Ok(newest.map_or(0, to_u64).max(floor(conn)?))
}

/// The nodes changed after `anchor`, at most `limit` (at least 1) per page.
///
/// # Errors
///
/// SQLite failures.
pub fn changes_since(
    conn: &rusqlite::Connection,
    anchor: u64,
    limit: usize,
) -> MetaResult<ChangesPage> {
    let current = current_anchor(conn)?;
    if anchor < floor(conn)? || anchor > current {
        return Ok(ChangesPage { ids: Vec::new(), next: current, more: false, expired: true });
    }
    let limit = limit.max(1);
    let mut st =
        conn.prepare_cached("SELECT seq, id FROM x_change WHERE seq > ?1 ORDER BY seq LIMIT ?2")?;
    let rows = st
        .query_map(params![to_i64(anchor), to_i64(limit as u64 + 1)], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let more = rows.len() > limit;
    let mut ids = Vec::with_capacity(rows.len().min(limit));
    let mut next = anchor;
    for (seq, id) in rows.into_iter().take(limit) {
        next = to_u64(seq);
        // Ids are 16 bytes (the triggers copy them from the node tables); anything else is
        // skipped rather than failing the page.
        if let Ok(b) = <[u8; 16]>::try_from(id.as_slice()) {
            ids.push(NodeId(b));
        }
    }
    if !more {
        next = next.max(current);
    }
    Ok(ChangesPage { ids, next, more, expired: false })
}

/// Keeps the newest `keep` rows and raises the floor over the rest. Returns how many rows it
/// removed.
///
/// # Errors
///
/// SQLite failures.
pub fn prune(conn: &rusqlite::Connection, keep: usize) -> MetaResult<usize> {
    let cut: Option<i64> = conn
        .prepare_cached("SELECT seq FROM x_change ORDER BY seq DESC LIMIT 1 OFFSET ?1")?
        .query_row(params![to_i64(keep as u64)], |r| r.get(0))
        .optional()?;
    let Some(cut) = cut else { return Ok(0) };
    // The floor first, then the rows: a reader in between sees its old anchor expire (and
    // enumerates again), never a page with changes missing. No transaction needed.
    conn.prepare_cached("UPDATE x_change_floor SET seq = max(seq, ?1) WHERE k = 0")?
        .execute(params![cut])?;
    let removed =
        conn.prepare_cached("DELETE FROM x_change WHERE seq <= ?1")?.execute(params![cut])?;
    Ok(removed)
}
