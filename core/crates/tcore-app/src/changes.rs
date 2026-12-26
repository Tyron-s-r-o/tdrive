// SPDX-License-Identifier: Apache-2.0
//! What changed in the drive since an anchor ([`Profile::changes_since`](crate::Profile::changes_since)),
//! for the File Provider working set and Spotlight.
//!
//! The profile's database journals every node whose listed state changed (`tcore_meta::db::changes`).
//! A page of journalled ids is resolved against the local view (pending changes included):
//! - a node that exists and is outside the trash is **updated** (with its current entry);
//! - a node that is gone, in the trash (its own mark or a trashed folder above it) is
//!   **removed**: the File Provider and Spotlight do not show the trash;
//! - the root and the photo library (hidden from the drive) are left out.
//!
//! Only the node that changed is reported: when a folder is moved, trashed or restored, its
//! descendants are not listed (the File Provider follows the hierarchy itself; an index keyed
//! by item must treat a removed folder as removing what it contained).

use tcore_meta::NodeId;
use tcore_meta::db::{ChangesPage, Connection, StateRead};

use crate::error::AppResult;
use crate::tree::Entry;

/// Changes since an anchor ([`Profile::changes_since`](crate::Profile::changes_since)).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChangeSet {
    /// Items created or changed (name, place, content, upload state, restored from the trash),
    /// with their current state.
    pub updated: Vec<Entry>,
    /// Items deleted, purged or moved to the trash.
    pub removed: Vec<NodeId>,
    /// The anchor to ask from next.
    pub next: u64,
    /// More changes follow (ask again from `next` at once).
    pub more: bool,
    /// The anchor has expired (pruned, or from another database): enumerate everything, then
    /// continue from `next`. `updated` and `removed` are empty.
    pub expired: bool,
}

/// Resolves a journal page against the local view.
pub(crate) fn resolve(c: &Connection, page: ChangesPage) -> AppResult<ChangeSet> {
    let mut out = ChangeSet {
        updated: Vec::new(),
        removed: Vec::new(),
        next: page.next,
        more: page.more,
        expired: page.expired,
    };
    for id in page.ids {
        if id == NodeId::ROOT || id == tcore_meta::photo::LIBRARY_ROOT {
            continue;
        }
        match c.local_node(id)? {
            None => out.removed.push(id),
            Some(_) if crate::profile::in_library(c, id)? => {}
            Some(_) if crate::profile::in_trash(c, id)? => out.removed.push(id),
            Some(e) => out.updated.push(Entry::from(e)),
        }
    }
    Ok(out)
}
