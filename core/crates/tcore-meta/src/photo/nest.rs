// SPDX-License-Identifier: Apache-2.0
//! Albums inside albums (`docs/format/photos.md` `p.in`).
//!
//! An album that sits inside another album stays in the tree next to it — in the same folder
//! of albums, or at the top — and names its parent album with the attribute [`K_IN`]. Readers
//! that predate the key list it as an ordinary album of that folder (nothing is lost or
//! hidden); readers that know it show it inside its parent.
//!
//! The value is a path: the parent album first, then its parent, and so on (at most
//! [`MAX_IN_PATH`] ids). The effective parent is the first album of the path that still lives
//! in the same folder, so a parent deleted concurrently (unseen by the device that put an album
//! into it) hands its children to the nearest surviving ancestor on every device. Concurrent
//! moves that would close a cycle are resolved by every reader alike: the album with the
//! smallest id in the cycle goes back to the folder.

use std::collections::{BTreeMap, BTreeSet};

use crate::ids::NodeId;

/// On an album: the album it sits in (and that album's ancestors); value
/// `01 ‖ count u8 ‖ album id[16]…`, nearest first. Absent, empty or unreadable: the album is
/// directly in its folder (or at the top). Older readers ignore it.
pub const K_IN: &str = "p.in";
/// Most ids a [`K_IN`] path keeps.
pub const MAX_IN_PATH: usize = 8;
/// Deepest level writers put an album at, counting folders and albums below the albums root
/// (an album at the top is 1). Concurrent moves can go deeper; readers still show it.
pub const MAX_NESTED_DEPTH: usize = 8;

/// The [`K_IN`] value for `path` (nearest first; cut to [`MAX_IN_PATH`]).
#[must_use]
pub fn in_value(path: &[NodeId]) -> Vec<u8> {
    let path = &path[..path.len().min(MAX_IN_PATH)];
    let mut v = Vec::with_capacity(2 + 16 * path.len());
    v.push(1);
    #[allow(clippy::cast_possible_truncation, reason = "at most MAX_IN_PATH")]
    v.push(path.len() as u8);
    for id in path {
        v.extend_from_slice(&id.0);
    }
    v
}

/// The path a [`K_IN`] value names; empty for an unknown version or a malformed value.
#[must_use]
pub fn in_of_value(value: &[u8]) -> Vec<NodeId> {
    let [1, n, rest @ ..] = value else { return Vec::new() };
    let n = usize::from(*n);
    if rest.len() != n * 16 {
        return Vec::new();
    }
    rest.as_chunks::<16>().0.iter().take(MAX_IN_PATH).map(|c| NodeId(*c)).collect()
}

/// The effective parent album of every album of one folder that sits inside another album.
///
/// `albums` are the live albums (not folders) of one folder of albums (or of the top), each
/// with its [`K_IN`] path. An album missing from the result is directly in the folder. Every
/// device computes the same result from the same input.
#[must_use]
pub fn resolve_parents(albums: &BTreeMap<NodeId, Vec<NodeId>>) -> BTreeMap<NodeId, NodeId> {
    let mut parent: BTreeMap<NodeId, NodeId> = albums
        .iter()
        .filter_map(|(id, path)| {
            path.iter().find(|p| *p != id && albums.contains_key(p)).map(|p| (*id, *p))
        })
        .collect();
    // Each album has at most one parent, so every cycle is a simple loop; break each one at
    // its smallest id (deterministic on every device).
    let mut done: BTreeSet<NodeId> = BTreeSet::new();
    for start in albums.keys() {
        let mut walk: Vec<NodeId> = Vec::new();
        let mut at = *start;
        loop {
            if done.contains(&at) {
                break;
            }
            if let Some(pos) = walk.iter().position(|w| *w == at) {
                if let Some(min) = walk[pos..].iter().min().copied() {
                    parent.remove(&min);
                }
                break;
            }
            walk.push(at);
            match parent.get(&at) {
                Some(p) => at = *p,
                None => break,
            }
        }
        done.extend(walk);
    }
    parent
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> NodeId {
        NodeId([n; 16])
    }

    #[test]
    fn value_round_trips_and_rejects_garbage() {
        let p = vec![id(1), id(2)];
        assert_eq!(in_of_value(&in_value(&p)), p);
        assert!(in_of_value(&[]).is_empty());
        assert!(in_of_value(&[2, 1]).is_empty(), "unknown version");
        assert!(in_of_value(&[1, 2, 0, 0]).is_empty(), "short");
        let long: Vec<NodeId> = (0..12).map(id).collect();
        assert_eq!(in_of_value(&in_value(&long)).len(), MAX_IN_PATH);
    }

    #[test]
    fn nests_and_falls_back_to_the_nearest_survivor() {
        // Holidays > Thailand > Beach; Thailand deleted concurrently: Beach goes to Holidays.
        let (holidays, thailand, beach) = (id(1), id(2), id(3));
        let mut a = BTreeMap::new();
        a.insert(holidays, vec![]);
        a.insert(thailand, vec![holidays]);
        a.insert(beach, vec![thailand, holidays]);
        let p = resolve_parents(&a);
        assert_eq!(p.get(&thailand), Some(&holidays));
        assert_eq!(p.get(&beach), Some(&thailand));
        a.remove(&thailand);
        let p = resolve_parents(&a);
        assert_eq!(p.get(&beach), Some(&holidays));
        // The whole path gone (or moved to another folder): back at the folder.
        a.remove(&holidays);
        assert!(resolve_parents(&a).is_empty());
    }

    #[test]
    fn breaks_cycles_at_the_smallest_id() {
        let mut a = BTreeMap::new();
        a.insert(id(5), vec![id(9)]);
        a.insert(id(9), vec![id(5)]);
        a.insert(id(7), vec![id(9)]);
        a.insert(id(3), vec![id(3)]);
        let p = resolve_parents(&a);
        assert_eq!(p.get(&id(5)), None, "smallest of the loop goes back to the folder");
        assert_eq!(p.get(&id(9)), Some(&id(5)));
        assert_eq!(p.get(&id(7)), Some(&id(9)));
        assert_eq!(p.get(&id(3)), None, "an album is never its own parent");
        // Longer loop, every start order gives the same answer.
        let mut b = BTreeMap::new();
        b.insert(id(4), vec![id(6)]);
        b.insert(id(6), vec![id(8)]);
        b.insert(id(8), vec![id(4)]);
        let q = resolve_parents(&b);
        assert_eq!(q.len(), 2);
        assert_eq!(q.get(&id(4)), None);
    }
}
