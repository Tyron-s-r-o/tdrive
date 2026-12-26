// SPDX-License-Identifier: Apache-2.0
//! The remote tree in SQLite, as a [`TreeWrite`] store for the apply rules.

use std::collections::{BTreeMap, HashMap};

use rusqlite::{Connection, OptionalExtension, Row, params};
use tcore_crypto::FileId;

use super::CrashHook;
use super::state::{decode_stamp, encode_stamp};
use crate::error::{MetaError, MetaResult};
use crate::ids::NodeId;
use crate::name;
use crate::op::{decode_version_bytes, encode_version_bytes, version_modified};
use crate::tree::{Node, NodeKind, Tomb, TrashMark, TreeRead, TreeWrite, VersionRec};

/// The remote tree tables seen through one connection (inside a transaction).
pub struct SqlTree<'a> {
    conn: &'a Connection,
    crash: Option<&'a CrashHook>,
    seq: u64,
}

impl std::fmt::Debug for SqlTree<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqlTree").finish_non_exhaustive()
    }
}

const NODE_COLUMNS: &str =
    "id, kind, parent, name, created, placed, content, head, trash, trash_at";

fn blob16(v: &[u8]) -> rusqlite::Result<[u8; 16]> {
    v.try_into().map_err(|_| {
        rusqlite::Error::InvalidColumnType(0, "id".into(), rusqlite::types::Type::Blob)
    })
}

fn row_node(r: &Row<'_>) -> rusqlite::Result<Node> {
    let id: Vec<u8> = r.get(0)?;
    let kind: u8 = r.get(1)?;
    let parent: Vec<u8> = r.get(2)?;
    let created: Vec<u8> = r.get(4)?;
    let placed: Vec<u8> = r.get(5)?;
    let content: Option<Vec<u8>> = r.get(6)?;
    let head: Option<Vec<u8>> = r.get(7)?;
    let trash: Option<Vec<u8>> = r.get(8)?;
    let trash_at: Option<i64> = r.get(9)?;
    let bad =
        |_| rusqlite::Error::InvalidColumnType(0, "stamp".into(), rusqlite::types::Type::Blob);
    Ok(Node {
        id: NodeId(blob16(&id)?),
        kind: NodeKind::from_code(kind).unwrap_or(NodeKind::Folder),
        parent: NodeId(blob16(&parent)?),
        name: r.get(3)?,
        created: decode_stamp(&created).map_err(bad)?,
        placed: decode_stamp(&placed).map_err(bad)?,
        content: content.map(|c| decode_stamp(&c)).transpose().map_err(bad)?,
        head: head.map(|h| blob16(&h).map(FileId)).transpose()?,
        trash: match trash {
            None => None,
            Some(t) => Some(TrashMark {
                stamp: decode_stamp(&t).map_err(bad)?,
                at_ms: u64::try_from(trash_at.unwrap_or(0)).unwrap_or(0),
            }),
        },
    })
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

impl<'a> SqlTree<'a> {
    /// A store over `conn`.
    #[must_use]
    pub const fn new(conn: &'a Connection, crash: Option<&'a CrashHook>) -> Self {
        Self { conn, crash, seq: 0 }
    }

    /// The store, recording `seq` as the position of the op being applied (blob releases).
    #[must_use]
    pub const fn at(mut self, seq: u64) -> Self {
        self.seq = seq;
        self
    }

    fn hook(&self, at: &'static str) -> MetaResult<()> {
        if self.crash.is_some_and(|h| h(at)) {
            return Err(MetaError::InjectedCrash(at));
        }
        Ok(())
    }

    fn change_refs(&self, rec: &crate::op::Version, delta: i64) -> MetaResult<()> {
        for blob in rec.content.blobs() {
            self.conn
                .prepare_cached(
                    "INSERT INTO r_blob (blob, refs, released) VALUES (?1, max(?2, 0), NULL) \
                     ON CONFLICT (blob) DO UPDATE SET refs = max(refs + ?2, 0), \
                     released = CASE WHEN refs + ?2 > 0 THEN NULL ELSE ?3 END",
                )?
                .execute(params![blob.as_bytes(), delta, to_i64(self.seq)])?;
        }
        Ok(())
    }

    /// The position at which a blob stopped being referenced: `None` if it is referenced or
    /// was never seen; `Some(seq)` once released.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn blob_released(&self, blob: &tcore_crypto::BlobId) -> MetaResult<Option<u64>> {
        let r: Option<Option<i64>> = self
            .conn
            .prepare_cached("SELECT released FROM r_blob WHERE blob = ?1 AND refs = 0")?
            .query_row(params![blob.as_bytes()], |r| r.get(0))
            .optional()?;
        Ok(r.flatten().map(|v| u64::try_from(v).unwrap_or(0)))
    }

    /// All live nodes (snapshots, tests).
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn all_nodes(&self) -> MetaResult<Vec<Node>> {
        let mut st =
            self.conn.prepare_cached(&format!("SELECT {NODE_COLUMNS} FROM r_node ORDER BY id"))?;
        let rows = st.query_map([], row_node)?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// All tombstones.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn all_tombs(&self) -> MetaResult<Vec<Tomb>> {
        let mut st = self.conn.prepare_cached("SELECT id FROM r_tomb ORDER BY id")?;
        let ids = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?.collect::<Result<Vec<_>, _>>()?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            let id = NodeId(blob16(&id)?);
            if let Some(t) = self.tomb(id)? {
                out.push(t);
            }
        }
        Ok(out)
    }

    /// Versions of every file (snapshots, tests).
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn all_versions(&self) -> MetaResult<Vec<VersionRec>> {
        let mut st = self
            .conn
            .prepare_cached("SELECT node, stamp, body FROM r_version ORDER BY node, ord")?;
        let rows = st
            .query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(node, stamp, body)| {
                Ok(VersionRec {
                    node: NodeId(blob16(&node)?),
                    stamp: decode_stamp(&stamp)?,
                    version: decode_version_bytes(&body)?,
                })
            })
            .collect()
    }

    /// All metadata attributes.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn all_meta(&self) -> MetaResult<Vec<(NodeId, String, Vec<u8>)>> {
        let mut st =
            self.conn.prepare_cached("SELECT node, key, value FROM r_meta ORDER BY node, key")?;
        let rows = st
            .query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?, r.get::<_, Vec<u8>>(2)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().map(|(n, k, v)| Ok((NodeId(blob16(&n)?), k, v))).collect()
    }

    /// Every node that holds the attribute `key`, with its value (indexed by key).
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn meta_by_key(&self, key: &str) -> MetaResult<Vec<(NodeId, Vec<u8>)>> {
        let mut st = self
            .conn
            .prepare_cached("SELECT node, value FROM r_meta WHERE key = ?1 ORDER BY node")?;
        let rows = st
            .query_map(params![key], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().map(|(n, v)| Ok((NodeId(blob16(&n)?), v))).collect()
    }

    /// Reference count of a blob in the remote tree.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn blob_refs(&self, blob: &tcore_crypto::BlobId) -> MetaResult<u64> {
        let refs: Option<i64> = self
            .conn
            .prepare_cached("SELECT refs FROM r_blob WHERE blob = ?1 AND refs > 0")?
            .query_row(params![blob.as_bytes()], |r| r.get(0))
            .optional()?;
        Ok(refs.map_or(0, |r| u64::try_from(r).unwrap_or(0)))
    }

    /// Removes everything (before importing a snapshot); keeps the root.
    ///
    /// # Errors
    ///
    /// SQLite failures.
    pub fn clear(&self) -> MetaResult<()> {
        self.conn.execute_batch(
            "DELETE FROM r_node WHERE id != zeroblob(16); DELETE FROM r_tomb; DELETE FROM r_version; \
             DELETE FROM r_meta; DELETE FROM r_blob;",
        )?;
        Ok(())
    }
}

/// Fills the display time of every folder that has none (`r_node.modified IS NULL`) from what the
/// tree records: the newest of its direct entries' times — a file's head-version modification
/// time (or its own display time if newer), a subfolder's display time (filled first, deepest
/// folders first), and the trash time of an entry moved to the trash. A folder with nothing to go
/// by stays without a time. One pass over the nodes; nothing is downloaded. Returns how many
/// folders got a time.
///
/// Used by schema migration 6 and after a snapshot import (snapshots do not carry display times).
///
/// # Errors
///
/// SQLite failures.
pub fn backfill_modified(conn: &Connection) -> MetaResult<usize> {
    struct Row {
        parent: [u8; 16],
        folder: bool,
        own: Option<u64>,
        /// What this node contributes to its parent (files and trash marks; folders later).
        contrib: Option<u64>,
    }
    let mut st = conn.prepare(
        "SELECT r.id, r.parent, r.kind, r.modified, r.trash_at, \
                (SELECT v.body FROM r_version v WHERE v.node = r.id AND v.id = r.head) \
         FROM r_node r WHERE r.id != zeroblob(16)",
    )?;
    let mut rows: HashMap<[u8; 16], Row> = HashMap::new();
    let mut q = st.query([])?;
    while let Some(r) = q.next()? {
        let id = blob16(&r.get::<_, Vec<u8>>(0)?)?;
        let parent = blob16(&r.get::<_, Vec<u8>>(1)?)?;
        let folder = r.get::<_, i64>(2)? == i64::from(NodeKind::Folder.code());
        let own = r.get::<_, Option<i64>>(3)?.and_then(|v| u64::try_from(v).ok());
        let trash_at = r.get::<_, Option<i64>>(4)?.and_then(|v| u64::try_from(v).ok());
        let head = r.get::<_, Option<Vec<u8>>>(5)?.and_then(|b| version_modified(&b));
        let contrib = [own.filter(|_| !folder), head, trash_at].into_iter().flatten().max();
        rows.insert(id, Row { parent, folder, own, contrib });
    }
    drop(q);
    drop(st);
    // Depth of every folder (parent chains are short; memoised).
    let mut depth: HashMap<[u8; 16], usize> = HashMap::new();
    let root = *NodeId::ROOT.as_bytes();
    let folders: Vec<[u8; 16]> = rows.iter().filter(|(_, r)| r.folder).map(|(id, _)| *id).collect();
    for id in &folders {
        let mut chain = Vec::new();
        let mut cur = *id;
        let base = loop {
            if let Some(d) = depth.get(&cur) {
                break *d;
            }
            if cur == root || chain.len() > 100_000 {
                break 0;
            }
            chain.push(cur);
            match rows.get(&cur) {
                Some(r) => cur = r.parent,
                None => break 0,
            }
        };
        for (i, c) in chain.iter().rev().enumerate() {
            depth.insert(*c, base + i + 1);
        }
    }
    // Entries' times by parent: files and trash marks now, folders deepest first.
    let mut newest: HashMap<[u8; 16], u64> = HashMap::new();
    for r in rows.values() {
        if let Some(t) = r.contrib {
            let e = newest.entry(r.parent).or_insert(t);
            *e = (*e).max(t);
        }
    }
    let mut order = folders;
    order.sort_by_key(|id| std::cmp::Reverse(depth.get(id).copied().unwrap_or(0)));
    let mut set =
        conn.prepare_cached("UPDATE r_node SET modified = ?2 WHERE id = ?1 AND modified IS NULL")?;
    let mut filled = 0;
    for id in order {
        let Some(r) = rows.get(&id) else { continue };
        let value = r.own.or_else(|| newest.get(&id).copied());
        if r.own.is_none()
            && let Some(t) = value
        {
            filled += set.execute(params![id.as_slice(), to_i64(t)])?;
        }
        if let Some(t) = [value, r.contrib].into_iter().flatten().max() {
            let e = newest.entry(r.parent).or_insert(t);
            *e = (*e).max(t);
        }
    }
    Ok(filled)
}

impl From<crate::codec::CodecError> for rusqlite::Error {
    fn from(_: crate::codec::CodecError) -> Self {
        Self::InvalidColumnType(0, "encoded".into(), rusqlite::types::Type::Blob)
    }
}

impl TreeRead for SqlTree<'_> {
    fn node(&self, id: NodeId) -> MetaResult<Option<Node>> {
        Ok(self
            .conn
            .prepare_cached(&format!("SELECT {NODE_COLUMNS} FROM r_node WHERE id = ?1"))?
            .query_row(params![id.as_bytes()], row_node)
            .optional()?)
    }

    fn tomb(&self, id: NodeId) -> MetaResult<Option<Tomb>> {
        let row = self
            .conn
            .prepare_cached("SELECT kind, parent, name, deleted FROM r_tomb WHERE id = ?1")?
            .query_row(params![id.as_bytes()], |r| {
                Ok((
                    r.get::<_, u8>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })
            .optional()?;
        row.map(|(kind, parent, name, deleted)| {
            Ok(Tomb {
                id,
                kind: NodeKind::from_code(kind).unwrap_or(NodeKind::Folder),
                parent: NodeId(blob16(&parent)?),
                name,
                deleted: decode_stamp(&deleted)?,
            })
        })
        .transpose()
    }

    fn children(&self, parent: NodeId) -> MetaResult<Vec<Node>> {
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT {NODE_COLUMNS} FROM r_node WHERE parent = ?1 AND id != zeroblob(16) ORDER BY id"
        ))?;
        let rows =
            st.query_map(params![parent.as_bytes()], row_node)?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    fn name_taken(&self, parent: NodeId, key: &str, except: NodeId) -> MetaResult<bool> {
        let hit: Option<i64> = self
            .conn
            .prepare_cached(
                "SELECT 1 FROM r_node WHERE parent = ?1 AND name_key = ?2 AND id != ?3 \
                 AND id != zeroblob(16) AND trash IS NULL LIMIT 1",
            )?
            .query_row(params![parent.as_bytes(), key, except.as_bytes()], |r| r.get(0))
            .optional()?;
        Ok(hit.is_some())
    }

    fn children_named(&self, parent: NodeId, key: &str) -> MetaResult<Vec<NodeId>> {
        let mut st = self.conn.prepare_cached(
            "SELECT id FROM r_node WHERE parent = ?1 AND name_key = ?2 AND id != zeroblob(16) AND trash IS NULL",
        )?;
        let rows = st
            .query_map(params![parent.as_bytes(), key], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        rows.iter().map(|b| Ok(NodeId(blob16(b)?))).collect()
    }

    fn versions(&self, node: NodeId) -> MetaResult<Vec<VersionRec>> {
        let mut st = self
            .conn
            .prepare_cached("SELECT stamp, body FROM r_version WHERE node = ?1 ORDER BY ord")?;
        let rows = st
            .query_map(params![node.as_bytes()], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(stamp, body)| {
                Ok(VersionRec {
                    node,
                    stamp: decode_stamp(&stamp)?,
                    version: decode_version_bytes(&body)?,
                })
            })
            .collect()
    }

    fn meta(&self, node: NodeId) -> MetaResult<BTreeMap<String, Vec<u8>>> {
        let mut st = self
            .conn
            .prepare_cached("SELECT key, value FROM r_meta WHERE node = ?1 ORDER BY key")?;
        let rows = st
            .query_map(params![node.as_bytes()], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        Ok(rows)
    }

    fn modified(&self, node: NodeId) -> MetaResult<Option<u64>> {
        let t: Option<Option<i64>> = self
            .conn
            .prepare_cached("SELECT modified FROM r_node WHERE id = ?1")?
            .query_row(params![node.as_bytes()], |r| r.get(0))
            .optional()?;
        Ok(t.flatten().and_then(|v| u64::try_from(v).ok()))
    }
}

impl TreeWrite for SqlTree<'_> {
    fn put_node(&mut self, n: &Node) -> MetaResult<()> {
        self.hook("tree.put_node")?;
        self.conn
            .prepare_cached(
                "INSERT INTO r_node (id, kind, parent, name, name_key, created, placed, content, head, trash, trash_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
                 ON CONFLICT (id) DO UPDATE SET kind = ?2, parent = ?3, name = ?4, name_key = ?5, created = ?6, \
                 placed = ?7, content = ?8, head = ?9, trash = ?10, trash_at = ?11",
            )?
            .execute(params![
                n.id.as_bytes(),
                n.kind.code(),
                n.parent.as_bytes(),
                n.name,
                name::key(&n.name),
                encode_stamp(&n.created),
                encode_stamp(&n.placed),
                n.content.as_ref().map(encode_stamp),
                n.head.as_ref().map(|h| h.as_bytes().to_vec()),
                n.trash.as_ref().map(|t| encode_stamp(&t.stamp)),
                n.trash.as_ref().map(|t| to_i64(t.at_ms)),
            ])?;
        Ok(())
    }

    fn remove_node(&mut self, id: NodeId) -> MetaResult<()> {
        self.hook("tree.remove_node")?;
        for v in self.versions(id)? {
            self.change_refs(&v.version, -1)?;
        }
        self.conn
            .prepare_cached("DELETE FROM r_version WHERE node = ?1")?
            .execute(params![id.as_bytes()])?;
        self.conn
            .prepare_cached("DELETE FROM r_meta WHERE node = ?1")?
            .execute(params![id.as_bytes()])?;
        self.conn
            .prepare_cached("DELETE FROM r_node WHERE id = ?1")?
            .execute(params![id.as_bytes()])?;
        Ok(())
    }

    fn put_tomb(&mut self, t: &Tomb) -> MetaResult<()> {
        self.hook("tree.put_tomb")?;
        self.conn
            .prepare_cached(
                "INSERT INTO r_tomb (id, kind, parent, name, deleted) VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT (id) DO UPDATE SET kind = ?2, parent = ?3, name = ?4, deleted = ?5",
            )?
            .execute(params![
                t.id.as_bytes(),
                t.kind.code(),
                t.parent.as_bytes(),
                t.name,
                encode_stamp(&t.deleted)
            ])?;
        Ok(())
    }

    fn remove_tomb(&mut self, id: NodeId) -> MetaResult<()> {
        self.conn
            .prepare_cached("DELETE FROM r_tomb WHERE id = ?1")?
            .execute(params![id.as_bytes()])?;
        Ok(())
    }

    fn add_version(&mut self, rec: &VersionRec) -> MetaResult<()> {
        self.hook("tree.add_version")?;
        let ord: i64 = self
            .conn
            .prepare_cached("SELECT coalesce(max(ord), 0) + 1 FROM r_version WHERE node = ?1")?
            .query_row(params![rec.node.as_bytes()], |r| r.get(0))?;
        self.conn
            .prepare_cached(
                "INSERT INTO r_version (node, ord, id, stamp, body) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?
            .execute(params![
                rec.node.as_bytes(),
                ord,
                rec.version.id.as_bytes(),
                encode_stamp(&rec.stamp),
                encode_version_bytes(&rec.version)
            ])?;
        self.change_refs(&rec.version, 1)
    }

    fn set_meta(&mut self, node: NodeId, key: &str, value: Option<&[u8]>) -> MetaResult<()> {
        match value {
            Some(v) => self
                .conn
                .prepare_cached(
                    "INSERT INTO r_meta (node, key, value) VALUES (?1, ?2, ?3) \
                     ON CONFLICT (node, key) DO UPDATE SET value = ?3",
                )?
                .execute(params![node.as_bytes(), key, v])?,
            None => self
                .conn
                .prepare_cached("DELETE FROM r_meta WHERE node = ?1 AND key = ?2")?
                .execute(params![node.as_bytes(), key])?,
        };
        Ok(())
    }

    fn touch(&mut self, node: NodeId, at_ms: u64) -> MetaResult<()> {
        self.conn
            .prepare_cached(
                "UPDATE r_node SET modified = ?2 WHERE id = ?1 AND (modified IS NULL OR modified < ?2)",
            )?
            .execute(params![node.as_bytes(), to_i64(at_ms)])?;
        Ok(())
    }
}
