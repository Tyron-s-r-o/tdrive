// SPDX-License-Identifier: Apache-2.0
//! Per-change cost does not grow with the size of a folder: placing a name in a layer over the
//! remote tree (what every new photo of an import does in the library's root, which has one child
//! per photo) looks up that name, not every child of the folder.

#![allow(clippy::unwrap_used, clippy::cast_possible_truncation, reason = "tests")]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::time::Instant;

use tcore_meta::apply::place_name;
use tcore_meta::db::Db;
use tcore_meta::overlay::Overlay;
use tcore_meta::{
    MetaResult, Node, NodeId, NodeKind, Stamp, Tomb, TreeRead, TreeWrite, VersionRec,
};

fn folder(i: u32, parent: NodeId) -> Node {
    let mut id = [0u8; 16];
    id[..4].copy_from_slice(&i.to_be_bytes());
    id[15] = 1;
    Node {
        id: NodeId(id),
        kind: NodeKind::Folder,
        parent,
        name: format!("{i:032x}"),
        created: Stamp::GENESIS,
        placed: Stamp::GENESIS,
        content: None,
        head: None,
        trash: None,
    }
}

const PARENT: NodeId = NodeId([7; 16]);

fn library(n: u32) -> Db {
    let mut db = Db::open_in_memory().unwrap();
    let tx = db.transaction().unwrap();
    {
        let mut tree = tx.tree();
        let mut p = folder(0, NodeId::ROOT);
        p.id = PARENT;
        p.name = "Library".into();
        tree.put_node(&p).unwrap();
        for i in 1..=n {
            tree.put_node(&folder(i, PARENT)).unwrap();
        }
    }
    tx.commit().unwrap();
    db
}

/// Microseconds per name placed in a layer over a library of `n` photos.
fn placing(n: u32) -> f64 {
    let db = library(n);
    let base = tcore_meta::db::SqlTree::new(db.conn(), None);
    let ov = Overlay::new(&base);
    let rounds = 400u32;
    let t = Instant::now();
    for i in 0..rounds {
        // A new photo's folder name, and an existing one (a clash: the next free name).
        let fresh = place_name(&ov, PARENT, &format!("new-{i}"), NodeId([9; 16])).unwrap();
        assert_eq!(fresh, format!("new-{i}"));
        let clash =
            place_name(&ov, PARENT, &format!("{:032x}", 1 + i % n), NodeId([9; 16])).unwrap();
        assert_ne!(clash, format!("{:032x}", 1 + i % n));
    }
    t.elapsed().as_secs_f64() * 1e6 / f64::from(rounds * 2)
}

#[test]
fn placing_a_name_does_not_read_every_sibling() {
    let small = placing(1_000);
    let large = placing(20_000);
    // Index look-ups: the same cost at 20,000 photos as at 1,000 (allow noise). Reading every
    // sibling made it 20 times as much.
    assert!(
        large < small * 3.0 + 20.0,
        "1,000 photos: {small:.1} µs, 20,000 photos: {large:.1} µs per name"
    );
}

/// A tree that counts how often its children are listed.
#[derive(Default)]
struct Counting {
    nodes: BTreeMap<NodeId, Node>,
    listed: Cell<u32>,
}

impl TreeRead for Counting {
    fn node(&self, id: NodeId) -> MetaResult<Option<Node>> {
        Ok(self.nodes.get(&id).cloned())
    }
    fn tomb(&self, _id: NodeId) -> MetaResult<Option<Tomb>> {
        Ok(None)
    }
    fn children(&self, parent: NodeId) -> MetaResult<Vec<Node>> {
        self.listed.set(self.listed.get() + 1);
        Ok(self.nodes.values().filter(|n| n.parent == parent && !n.id.is_root()).cloned().collect())
    }
    fn name_taken(&self, parent: NodeId, key: &str, except: NodeId) -> MetaResult<bool> {
        Ok(self.children_named(parent, key)?.into_iter().any(|id| id != except))
    }
    fn children_named(&self, parent: NodeId, key: &str) -> MetaResult<Vec<NodeId>> {
        Ok(self
            .nodes
            .values()
            .filter(|n| n.parent == parent && n.trash.is_none() && n.key() == key)
            .map(|n| n.id)
            .collect())
    }
    fn versions(&self, _node: NodeId) -> MetaResult<Vec<VersionRec>> {
        Ok(Vec::new())
    }
    fn meta(&self, _node: NodeId) -> MetaResult<BTreeMap<String, Vec<u8>>> {
        Ok(BTreeMap::new())
    }
}

#[test]
fn a_layer_asks_its_base_for_the_name_only() {
    let mut base = Counting::default();
    for i in 1..=50 {
        let n = folder(i, PARENT);
        base.nodes.insert(n.id, n);
    }
    let ov = Overlay::new(&base);
    assert!(
        ov.name_taken(PARENT, &tcore_meta::name::key(&format!("{:032x}", 3)), NodeId([9; 16]))
            .unwrap()
    );
    assert!(!ov.name_taken(PARENT, &tcore_meta::name::key("free"), NodeId([9; 16])).unwrap());
    assert_eq!(base.listed.get(), 0, "the base's children were listed");
}

/// Microseconds per name placed in a layer that already holds `pending` new photo folders (an
/// import's outbox, replayed for every new change).
fn placing_in_layer(pending: u32) -> f64 {
    let db = library(100);
    let base = tcore_meta::db::SqlTree::new(db.conn(), None);
    let mut ov = Overlay::new(&base);
    for i in 0..pending {
        ov.put_node(&folder(1_000_000 + i, PARENT)).unwrap();
    }
    let rounds = 400u32;
    let t = Instant::now();
    for i in 0..rounds {
        let clash =
            place_name(&ov, PARENT, &format!("{:032x}", 1_000_000 + i % pending), NodeId([9; 16]))
                .unwrap();
        assert_ne!(clash, format!("{:032x}", 1_000_000 + i % pending));
    }
    t.elapsed().as_secs_f64() * 1e6 / f64::from(rounds)
}

#[test]
fn placing_a_name_does_not_read_every_pending_change() {
    let small = placing_in_layer(100);
    let large = placing_in_layer(5_000);
    assert!(
        large < small * 3.0 + 20.0,
        "100 pending: {small:.1} µs, 5,000 pending: {large:.1} µs per name"
    );
}

/// "Which albums hold this photo" (asked for every photo shown in detail and every import
/// confirmation) reads the attributes with that key only.
#[test]
fn album_membership_is_a_lookup_by_key() {
    let db = library(10);
    let plan: Vec<String> = db
        .conn()
        .prepare("EXPLAIN QUERY PLAN SELECT node FROM r_meta WHERE key = ?1")
        .unwrap()
        .query_map(["m.0123"], |r| r.get::<_, String>(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(plan.iter().any(|p| p.contains("r_meta_key")), "{plan:?}");
}
