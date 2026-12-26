// SPDX-License-Identifier: Apache-2.0
//! The deterministic apply function: one operation, applied in log order to a tree state.
//!
//! Every device applies the same verified log with this function, so the states converge.
//! The rules (normative text: `META-MODEL.md` §4) follow one principle: **an operation never
//! destroys or hides state its author had not seen** ([`ApplyCtx::seen`]). Unseen content is
//! *rescued* to the nearest live folder outside the trash; name and position changes are
//! last-writer-wins in log order; a content conflict keeps both versions.

use tcore_crypto::{OpId, hash};

use crate::error::{MetaError, MetaResult};
use crate::ids::{NodeId, Stamp};
use crate::name;
use crate::op::{TreeOp, Version};
use crate::tree::{Node, NodeKind, Tomb, TrashMark, TreeWrite, VersionRec};

/// Longest parent chain followed before the state is declared corrupt.
const MAX_DEPTH: usize = 100_000;

/// Who applies an operation, and what its author had seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplyCtx {
    /// Stamp of this operation (its log position and device chain position).
    pub stamp: Stamp,
    /// The author's `base_seq`.
    pub base_seq: u64,
    /// The author's wall clock (trash retention).
    pub authored_ms: u64,
    /// The operation's `client_op_id` (conflict copies derive their node id from it).
    pub op_id: OpId,
}

impl ApplyCtx {
    /// Whether this operation's author had seen the operation that set `stamp`.
    #[must_use]
    pub fn seen(&self, stamp: Stamp) -> bool {
        stamp.seen_by(self.base_seq, self.stamp.device, self.stamp.counter)
    }

    fn unseen_node(&self, n: &Node) -> bool {
        !self.seen(n.placed) || n.content.is_some_and(|c| !self.seen(c))
    }
}

/// Why an operation changed nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NoOpReason {
    /// The node id already exists (or existed).
    Duplicate,
    /// The node is not known.
    Unknown,
    /// The node was permanently deleted.
    Deleted,
    /// The target of a content operation is a folder.
    NotAFile,
    /// The root cannot be changed this way.
    Root,
    /// The move would put a folder inside itself.
    Cycle,
    /// The move target no longer exists or is not a folder.
    TargetGone,
    /// The move target is in a trash the mover had not seen.
    TargetTrashedUnseen,
    /// The node already has its own trash mark.
    AlreadyTrashed,
    /// Delete of a node that is not in the trash (restore wins over delete).
    NotInTrash,
    /// Delete under a trash mark the deleter had not seen.
    TrashUnseen,
    /// Trash or delete of a node whose current content or position the author had not seen
    /// (edit wins over delete).
    EditUnseen,
    /// Create or new version into a deletion the author had seen: the change is dropped.
    DroppedIntoDeleted,
}

/// What applying an operation did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Applied as written.
    Applied,
    /// A content conflict: the version went to a new "(conflict)" file with this id.
    ConflictCopy(NodeId),
    /// The node was resurrected from a deletion its author had not seen.
    Resurrected,
    /// Nothing changed.
    NoOp(NoOpReason),
}

/// Result of [`apply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyReport {
    /// The main effect.
    pub outcome: Outcome,
    /// Nodes moved to safety because the operation's author had not seen them.
    pub rescued: Vec<NodeId>,
}

impl ApplyReport {
    const fn of(outcome: Outcome) -> Self {
        Self { outcome, rescued: Vec::new() }
    }

    const fn noop(reason: NoOpReason) -> Self {
        Self::of(Outcome::NoOp(reason))
    }
}

/// Node id of the conflict copy an operation creates (deterministic on every device).
#[must_use]
pub fn conflict_node_id(op: &OpId) -> NodeId {
    let digest = hash::sha256(&[b"tdrive/v1/conflict-node", op.as_bytes()]);
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    NodeId(id)
}

/// Own trash marks on the path from `id` to the root, nearest first.
///
/// # Errors
///
/// Storage failures; [`MetaError::Invalid`] if the parent chain does not reach the root.
pub fn trash_marks<S: TreeWrite + ?Sized>(s: &S, id: NodeId) -> MetaResult<Vec<TrashMark>> {
    let mut marks = Vec::new();
    let mut cur = id;
    for _ in 0..MAX_DEPTH {
        let Some(n) = s.node(cur)? else { return Ok(marks) };
        if let Some(m) = n.trash {
            marks.push(m);
        }
        if cur.is_root() {
            return Ok(marks);
        }
        cur = n.parent;
    }
    Err(MetaError::Invalid("parent chain does not reach the root".into()))
}

/// Whether `id` is `ancestor` or lies below it.
///
/// # Errors
///
/// As [`trash_marks`].
pub fn is_within<S: TreeWrite + ?Sized>(s: &S, id: NodeId, ancestor: NodeId) -> MetaResult<bool> {
    let mut cur = id;
    for _ in 0..MAX_DEPTH {
        if cur == ancestor {
            return Ok(true);
        }
        if cur.is_root() {
            return Ok(false);
        }
        match s.node(cur)? {
            Some(n) => cur = n.parent,
            None => return Ok(false),
        }
    }
    Err(MetaError::Invalid("parent chain does not reach the root".into()))
}

/// The nearest live folder at or above `start` that is not in the trash. `start` may be a
/// tombstone (its recorded parents are followed) or a file (its parent is used).
///
/// # Errors
///
/// As [`trash_marks`].
pub fn nearest_visible<S: TreeWrite + ?Sized>(s: &S, start: NodeId) -> MetaResult<NodeId> {
    let mut cur = start;
    // Climb out of deleted subtrees.
    let mut steps = 0;
    let live = loop {
        steps += 1;
        if steps > MAX_DEPTH {
            return Err(MetaError::Invalid("tombstone chain does not reach the root".into()));
        }
        if let Some(n) = s.node(cur)? {
            break n;
        }
        match s.tomb(cur)? {
            Some(t) => cur = t.parent,
            None => break Node::root(),
        }
    };
    // Path from the live node to the root (files skipped: only folders hold children).
    let mut path: Vec<Node> = Vec::new();
    let mut node = live;
    for _ in 0..MAX_DEPTH {
        let parent = node.parent;
        let is_root = node.id.is_root();
        if node.kind == NodeKind::Folder {
            path.push(node);
        }
        if is_root {
            break;
        }
        node = s.node(parent)?.unwrap_or_else(Node::root);
    }
    if path.last().is_none_or(|n| !n.id.is_root()) {
        return Err(MetaError::Invalid("parent chain does not reach the root".into()));
    }
    // Below the topmost trashed folder nothing is visible: take its parent.
    match path.iter().rposition(|n| n.trash.is_some()) {
        Some(k) => Ok(path.get(k + 1).map_or(NodeId::ROOT, |n| n.id)),
        None => Ok(path[0].id),
    }
}

/// A name for `node` (being placed under `parent`) that collides with no visible sibling:
/// `desired`, else its conflict variants in order.
///
/// # Errors
///
/// Storage failures.
pub fn place_name<S: TreeWrite + ?Sized>(
    s: &S,
    parent: NodeId,
    desired: &str,
    node: NodeId,
) -> MetaResult<String> {
    if !s.name_taken(parent, &name::key(desired), node)? {
        return Ok(desired.to_owned());
    }
    let mut n = 1u32;
    loop {
        let candidate = name::conflict_name(desired, n);
        if !s.name_taken(parent, &name::key(&candidate), node)? {
            return Ok(candidate);
        }
        n += 1;
    }
}

/// Name for a node with its trash state: nodes with their own trash mark are outside the
/// folder's namespace (they are checked again when restored).
fn assign_name<S: TreeWrite + ?Sized>(
    s: &S,
    node: &Node,
    parent: NodeId,
    desired: &str,
) -> MetaResult<String> {
    if node.trash.is_some() {
        Ok(desired.to_owned())
    } else {
        place_name(s, parent, desired, node.id)
    }
}

/// Raises the display times of `ids` to the author's clock of `ctx` ([`TreeWrite::touch`]): the
/// node an op created, renamed or moved, and the folders that gained, lost or renamed an entry.
fn touch<S: TreeWrite + ?Sized>(s: &mut S, ctx: &ApplyCtx, ids: &[NodeId]) -> MetaResult<()> {
    for id in ids {
        s.touch(*id, ctx.authored_ms)?;
    }
    Ok(())
}

/// Moves `node` under `target` as a rescue performed by `ctx`.
fn relocate<S: TreeWrite + ?Sized>(
    s: &mut S,
    ctx: &ApplyCtx,
    mut node: Node,
    target: NodeId,
) -> MetaResult<()> {
    let from = node.parent;
    node.parent = target;
    node.placed = ctx.stamp;
    node.name = assign_name(s, &node, target, &node.name.clone())?;
    s.put_node(&node)?;
    touch(s, ctx, &[node.id, from, target])
}

enum Placement {
    /// Put the new node here; `true` if this is a rescue.
    At(NodeId, bool),
    /// The author had seen the parent deleted: drop, recording this deleting stamp.
    Drop(Stamp),
}

fn place_new<S: TreeWrite + ?Sized>(
    s: &S,
    ctx: &ApplyCtx,
    parent: NodeId,
) -> MetaResult<Placement> {
    if let Some(p) = s.node(parent)? {
        if p.kind != NodeKind::Folder {
            return Ok(Placement::At(nearest_visible(s, p.parent)?, true));
        }
        let marks = trash_marks(s, parent)?;
        if marks.is_empty() || marks.iter().any(|m| ctx.seen(m.stamp)) {
            return Ok(Placement::At(parent, false));
        }
        return Ok(Placement::At(nearest_visible(s, parent)?, true));
    }
    if let Some(t) = s.tomb(parent)? {
        if ctx.seen(t.deleted) {
            return Ok(Placement::Drop(t.deleted));
        }
        return Ok(Placement::At(nearest_visible(s, parent)?, true));
    }
    Ok(Placement::At(NodeId::ROOT, true))
}

fn create<S: TreeWrite + ?Sized>(
    s: &mut S,
    ctx: &ApplyCtx,
    id: NodeId,
    parent: NodeId,
    raw_name: &str,
    version: Option<&Version>,
) -> MetaResult<ApplyReport> {
    if id.is_root() || s.node(id)?.is_some() || s.tomb(id)?.is_some() {
        return Ok(ApplyReport::noop(NoOpReason::Duplicate));
    }
    let kind = if version.is_some() { NodeKind::File } else { NodeKind::Folder };
    let wanted = name::sanitize(raw_name);
    let (target, rescued) = match place_new(s, ctx, parent)? {
        Placement::Drop(deleted) => {
            s.put_tomb(&Tomb { id, kind, parent, name: wanted, deleted })?;
            return Ok(ApplyReport::noop(NoOpReason::DroppedIntoDeleted));
        }
        Placement::At(target, rescued) => (target, rescued),
    };
    let name = place_name(s, target, &wanted, id)?;
    let node = Node {
        id,
        kind,
        parent: target,
        name,
        created: ctx.stamp,
        placed: ctx.stamp,
        content: version.map(|_| ctx.stamp),
        head: version.map(|v| v.id),
        trash: None,
    };
    s.put_node(&node)?;
    if let Some(v) = version {
        s.add_version(&VersionRec { node: id, version: v.clone(), stamp: ctx.stamp })?;
    }
    touch(s, ctx, &[id, target])?;
    Ok(ApplyReport {
        outcome: Outcome::Applied,
        rescued: if rescued { vec![id] } else { Vec::new() },
    })
}

fn new_version<S: TreeWrite + ?Sized>(
    s: &mut S,
    ctx: &ApplyCtx,
    id: NodeId,
    base: Option<tcore_crypto::FileId>,
    version: &Version,
) -> MetaResult<ApplyReport> {
    let Some(mut node) = s.node(id)? else {
        let Some(tomb) = s.tomb(id)? else { return Ok(ApplyReport::noop(NoOpReason::Unknown)) };
        if ctx.seen(tomb.deleted) || tomb.kind != NodeKind::File {
            return Ok(ApplyReport::noop(NoOpReason::DroppedIntoDeleted));
        }
        // Edit wins over an unseen permanent deletion: the file comes back with this version.
        let target = nearest_visible(s, tomb.parent)?;
        s.remove_tomb(id)?;
        let name = place_name(s, target, &tomb.name, id)?;
        let node = Node {
            id,
            kind: NodeKind::File,
            parent: target,
            name,
            created: ctx.stamp,
            placed: ctx.stamp,
            content: Some(ctx.stamp),
            head: Some(version.id),
            trash: None,
        };
        s.put_node(&node)?;
        s.add_version(&VersionRec { node: id, version: version.clone(), stamp: ctx.stamp })?;
        touch(s, ctx, &[id, target])?;
        return Ok(ApplyReport { outcome: Outcome::Resurrected, rescued: vec![id] });
    };
    if node.kind != NodeKind::File {
        return Ok(ApplyReport::noop(NoOpReason::NotAFile));
    }
    let mut rescued = Vec::new();
    let marks = trash_marks(s, id)?;
    if !marks.is_empty() && !marks.iter().any(|m| ctx.seen(m.stamp)) {
        // Edit wins over an unseen trash: the file leaves the trash.
        node.trash = None;
        let target = if trash_marks(s, node.parent)?.is_empty() {
            node.parent
        } else {
            nearest_visible(s, node.parent)?
        };
        relocate(s, ctx, node, target)?;
        rescued.push(id);
        node = s.node(id)?.ok_or_else(|| MetaError::Invalid("rescued node vanished".into()))?;
    }
    if node.head == base {
        node.head = Some(version.id);
        node.content = Some(ctx.stamp);
        s.put_node(&node)?;
        s.add_version(&VersionRec { node: id, version: version.clone(), stamp: ctx.stamp })?;
        return Ok(ApplyReport { outcome: Outcome::Applied, rescued });
    }
    // Content conflict: both versions stay, the later one in a "(conflict)" copy beside it.
    let copy_id = conflict_node_id(&ctx.op_id);
    if s.node(copy_id)?.is_some() || s.tomb(copy_id)?.is_some() {
        return Ok(ApplyReport { outcome: Outcome::NoOp(NoOpReason::Duplicate), rescued });
    }
    let parent = if node.trash.is_some() { nearest_visible(s, node.parent)? } else { node.parent };
    let copy_name = place_name(s, parent, &name::conflict_name(&node.name, 1), copy_id)?;
    let copy = Node {
        id: copy_id,
        kind: NodeKind::File,
        parent,
        name: copy_name,
        created: ctx.stamp,
        placed: ctx.stamp,
        content: Some(ctx.stamp),
        head: Some(version.id),
        trash: None,
    };
    s.put_node(&copy)?;
    s.add_version(&VersionRec { node: copy_id, version: version.clone(), stamp: ctx.stamp })?;
    touch(s, ctx, &[copy_id, parent])?;
    Ok(ApplyReport { outcome: Outcome::ConflictCopy(copy_id), rescued })
}

fn rename<S: TreeWrite + ?Sized>(
    s: &mut S,
    ctx: &ApplyCtx,
    id: NodeId,
    raw: &str,
) -> MetaResult<ApplyReport> {
    if id.is_root() {
        return Ok(ApplyReport::noop(NoOpReason::Root));
    }
    let Some(mut node) = s.node(id)? else { return Ok(ApplyReport::noop(gone(s, id)?)) };
    let wanted = name::sanitize(raw);
    node.name = assign_name(s, &node, node.parent, &wanted)?;
    s.put_node(&node)?;
    touch(s, ctx, &[id, node.parent])?;
    Ok(ApplyReport::of(Outcome::Applied))
}

fn gone<S: TreeWrite + ?Sized>(s: &S, id: NodeId) -> MetaResult<NoOpReason> {
    Ok(if s.tomb(id)?.is_some() { NoOpReason::Deleted } else { NoOpReason::Unknown })
}

fn move_node<S: TreeWrite + ?Sized>(
    s: &mut S,
    ctx: &ApplyCtx,
    id: NodeId,
    parent: NodeId,
    new_name: Option<&str>,
) -> MetaResult<ApplyReport> {
    if id.is_root() {
        return Ok(ApplyReport::noop(NoOpReason::Root));
    }
    let Some(mut node) = s.node(id)? else { return Ok(ApplyReport::noop(gone(s, id)?)) };
    let Some(target) = s.node(parent)? else {
        return Ok(ApplyReport::noop(NoOpReason::TargetGone));
    };
    if target.kind != NodeKind::Folder {
        return Ok(ApplyReport::noop(NoOpReason::TargetGone));
    }
    if is_within(s, parent, id)? {
        return Ok(ApplyReport::noop(NoOpReason::Cycle));
    }
    let marks = trash_marks(s, parent)?;
    if !marks.is_empty() && !marks.iter().any(|m| ctx.seen(m.stamp)) {
        return Ok(ApplyReport::noop(NoOpReason::TargetTrashedUnseen));
    }
    // Moving a node someone else trashed meanwhile takes it out of the trash.
    if node.trash.is_some_and(|m| !ctx.seen(m.stamp)) {
        node.trash = None;
    }
    let wanted = new_name.map_or_else(|| node.name.clone(), name::sanitize);
    let from = node.parent;
    node.parent = parent;
    node.placed = ctx.stamp;
    node.name = assign_name(s, &node, parent, &wanted)?;
    s.put_node(&node)?;
    touch(s, ctx, &[id, from, parent])?;
    Ok(ApplyReport::of(Outcome::Applied))
}

/// Rescues every member of `root`'s subtree the operation had not seen, to `target`.
/// Members with their own trash mark are left alone (they are in the trash independently).
fn rescue_unseen<S: TreeWrite + ?Sized>(
    s: &mut S,
    ctx: &ApplyCtx,
    root: NodeId,
    target: NodeId,
    rescued: &mut Vec<NodeId>,
) -> MetaResult<()> {
    let mut stack = vec![root];
    while let Some(cur) = stack.pop() {
        let children = s.children(cur)?;
        for child in children.into_iter().rev() {
            if child.trash.is_some() {
                continue;
            }
            if ctx.unseen_node(&child) {
                rescued.push(child.id);
                relocate(s, ctx, child, target)?;
            } else {
                stack.push(child.id);
            }
        }
    }
    Ok(())
}

fn trash<S: TreeWrite + ?Sized>(s: &mut S, ctx: &ApplyCtx, id: NodeId) -> MetaResult<ApplyReport> {
    if id.is_root() {
        return Ok(ApplyReport::noop(NoOpReason::Root));
    }
    let Some(mut node) = s.node(id)? else { return Ok(ApplyReport::noop(gone(s, id)?)) };
    if node.trash.is_some() {
        return Ok(ApplyReport::noop(NoOpReason::AlreadyTrashed));
    }
    if node.content.is_some_and(|c| !ctx.seen(c)) {
        return Ok(ApplyReport::noop(NoOpReason::EditUnseen));
    }
    let target = nearest_visible(s, node.parent)?;
    let mut rescued = Vec::new();
    rescue_unseen(s, ctx, id, target, &mut rescued)?;
    node.trash = Some(TrashMark { stamp: ctx.stamp, at_ms: ctx.authored_ms });
    s.put_node(&node)?;
    // The folder lost a visible entry.
    touch(s, ctx, &[node.parent])?;
    Ok(ApplyReport { outcome: Outcome::Applied, rescued })
}

fn restore<S: TreeWrite + ?Sized>(
    s: &mut S,
    ctx: &ApplyCtx,
    id: NodeId,
) -> MetaResult<ApplyReport> {
    if id.is_root() {
        return Ok(ApplyReport::noop(NoOpReason::Root));
    }
    let Some(mut node) = s.node(id)? else { return Ok(ApplyReport::noop(gone(s, id)?)) };
    if node.trash.is_none() && trash_marks(s, id)?.is_empty() {
        return Ok(ApplyReport::noop(NoOpReason::NotInTrash));
    }
    node.trash = None;
    let parent_ok = s.node(node.parent)?.is_some_and(|p| p.kind == NodeKind::Folder)
        && trash_marks(s, node.parent)?.is_empty();
    if parent_ok {
        node.name = place_name(s, node.parent, &node.name, id)?;
        s.put_node(&node)?;
        touch(s, ctx, &[node.parent])?;
    } else {
        let target = nearest_visible(s, node.parent)?;
        relocate(s, ctx, node, target)?;
    }
    Ok(ApplyReport::of(Outcome::Applied))
}

fn delete<S: TreeWrite + ?Sized>(s: &mut S, ctx: &ApplyCtx, id: NodeId) -> MetaResult<ApplyReport> {
    if id.is_root() {
        return Ok(ApplyReport::noop(NoOpReason::Root));
    }
    let Some(node) = s.node(id)? else { return Ok(ApplyReport::noop(gone(s, id)?)) };
    let marks = trash_marks(s, id)?;
    let Some(nearest) = marks.first() else { return Ok(ApplyReport::noop(NoOpReason::NotInTrash)) };
    if !ctx.seen(nearest.stamp) {
        return Ok(ApplyReport::noop(NoOpReason::TrashUnseen));
    }
    if ctx.unseen_node(&node) {
        return Ok(ApplyReport::noop(NoOpReason::EditUnseen));
    }
    let target = nearest_visible(s, node.parent)?;
    // Rescue unseen members (also those with their own trash mark: they keep it), then
    // tombstone what the deleter had seen, children before parents.
    let mut rescued = Vec::new();
    let mut doomed: Vec<Node> = Vec::new();
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        for child in s.children(cur.id)? {
            if ctx.unseen_node(&child) {
                rescued.push(child.id);
                relocate(s, ctx, child, target)?;
            } else {
                stack.push(child);
            }
        }
        doomed.push(cur);
    }
    for n in doomed.into_iter().rev() {
        s.put_tomb(&Tomb {
            id: n.id,
            kind: n.kind,
            parent: n.parent,
            name: n.name,
            deleted: ctx.stamp,
        })?;
        s.remove_node(n.id)?;
    }
    Ok(ApplyReport { outcome: Outcome::Applied, rescued })
}

fn set_meta<S: TreeWrite + ?Sized>(
    s: &mut S,
    id: NodeId,
    key: &str,
    value: Option<&[u8]>,
) -> MetaResult<ApplyReport> {
    if s.node(id)?.is_none() {
        return Ok(ApplyReport::noop(gone(s, id)?));
    }
    s.set_meta(id, key, value)?;
    Ok(ApplyReport::of(Outcome::Applied))
}

/// Applies `op` to `s`.
///
/// # Errors
///
/// Storage failures; [`MetaError::Invalid`] if the stored state is corrupt (a parent chain
/// that does not reach the root).
pub fn apply<S: TreeWrite + ?Sized>(
    s: &mut S,
    ctx: &ApplyCtx,
    op: &TreeOp,
) -> MetaResult<ApplyReport> {
    match op {
        TreeOp::CreateFolder { node, parent, name } => create(s, ctx, *node, *parent, name, None),
        TreeOp::CreateFile { node, parent, name, version } => {
            create(s, ctx, *node, *parent, name, Some(version))
        }
        TreeOp::NewVersion { node, base, version } => new_version(s, ctx, *node, *base, version),
        TreeOp::Rename { node, name } => rename(s, ctx, *node, name),
        TreeOp::Move { node, parent, name } => move_node(s, ctx, *node, *parent, name.as_deref()),
        TreeOp::Trash { node } => trash(s, ctx, *node),
        TreeOp::Restore { node } => restore(s, ctx, *node),
        TreeOp::Delete { node } => delete(s, ctx, *node),
        TreeOp::SetMeta { node, key, value } => set_meta(s, *node, key, value.as_deref()),
    }
}
