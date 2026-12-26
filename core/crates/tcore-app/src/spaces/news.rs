// SPDX-License-Identifier: Apache-2.0
//! What other people added or changed in the shared folders, for notifications.
//!
//! The caller keeps one log position per folder. One request (`GET /v1/spaces`) says which logs
//! moved past it; only those are fetched. News is content only: a file whose current version was
//! written after the position by another account. Everything else moves positions without news:
//! this account's changes from any of its devices, renames, moves, the trash, numbers that change
//! because of a neighbour's name, and items the owner's device re-adds for a contributor.

use std::collections::{BTreeMap, BTreeSet};

use tcore_api::CancelToken;
use tcore_space::body::SpaceKind;
use tcore_space::state::SpaceState;
use tcore_space::state::tree::FILE;

use super::{SharedAlbumStatus, hex, unhex16};
use crate::error::{AppError, AppResult};
use crate::profile::Profile;

/// What the caller knows of one folder's log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharedFolderPosition {
    /// Everything up to here was told.
    pub position: u64,
    /// Later pieces told already, as `(after, up to)`, while something before them was not.
    pub told: Vec<(u64, u64)>,
}

/// One added or changed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedFolderNewsItem {
    /// Item id.
    pub id: String,
    /// Parent folder item, `None` = root.
    pub parent: Option<String>,
    /// Display name.
    pub name: String,
    /// Added after the position; else a new version of a file that was there.
    pub is_new: bool,
    /// Account that wrote the current version.
    pub author: String,
    /// Its e-mail address, `""` if unknown.
    pub author_email: String,
}

/// One folder whose log moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedFolderNews {
    /// Folder.
    pub id: String,
    /// Title.
    pub title: String,
    /// The position from now on.
    pub anchor: u64,
    /// Seen for the first time (or its log is another one): nothing in it is news.
    pub first: bool,
    /// Newest first, at most the limit asked for.
    pub items: Vec<SharedFolderNewsItem>,
    /// All of them.
    pub total: u64,
}

/// The answer of [`Profile::shared_folder_news`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharedFolderNewsList {
    /// Folders whose position moves.
    pub folders: Vec<SharedFolderNews>,
    /// Known folders this account is not in any more: forget their positions.
    pub gone: Vec<String>,
    /// A folder could not be read now (its position stays); ask again later.
    pub incomplete: bool,
}

impl Profile {
    /// News after the positions in `known` (folder id → log position). A folder that is not in it
    /// gets a position without news.
    ///
    /// # Errors
    ///
    /// Network and server errors of the list; a single folder's are in
    /// [`SharedFolderNewsList::incomplete`].
    pub async fn shared_folder_news(
        &self,
        known: &BTreeMap<String, SharedFolderPosition>,
        limit: usize,
    ) -> AppResult<SharedFolderNewsList> {
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        let list = self.inner.api.list_spaces(&cancel).await?;
        let mut out = SharedFolderNewsList::default();
        let mut seen = BTreeSet::new();
        for s in list.spaces.iter().filter(|s| s.kind == "folder" && !s.closed) {
            let id = hex(&s.space);
            let since = known.get(&id);
            seen.insert(id.clone());
            if since.is_some_and(|k| k.position == s.head_seq) {
                continue;
            }
            // Joined or created on another device and not opened here yet: no position, no news.
            if store.local(&s.space)?.is_none() {
                continue;
            }
            let (state, local) = match self.space_pull(&store, &s.space, &me, &cancel).await {
                Ok(r) => r,
                Err(AppError::NotFound) => continue,
                Err(_) => {
                    out.incomplete = true;
                    continue;
                }
            };
            let status = super::summary(&state, &local, 0, 0).status;
            if state.kind() != SpaceKind::Folder || status != SharedAlbumStatus::Active {
                continue;
            }
            out.folders.push(self.news_of(&id, &state, &me.account, since, limit).await);
        }
        out.gone = known.keys().filter(|k| !seen.contains(*k)).cloned().collect();
        Ok(out)
    }

    async fn news_of(
        &self,
        id: &str,
        state: &SpaceState,
        me: &[u8; 16],
        known: Option<&SharedFolderPosition>,
        limit: usize,
    ) -> SharedFolderNews {
        let anchor = state.head_seq();
        let mut news = SharedFolderNews {
            id: id.to_owned(),
            title: state.info().title.clone(),
            anchor,
            first: false,
            items: vec![],
            total: 0,
        };
        let Some(SharedFolderPosition { position: since, told }) =
            known.filter(|k| k.position <= anchor)
        else {
            news.first = true;
            return news;
        };
        let mut found: Vec<_> = state
            .items()
            .iter()
            .filter(|(i, it)| {
                it.version_seq > *since
                    && !told.iter().any(|(a, b)| it.version_seq > *a && it.version_seq <= *b)
                    && it.version_by != *me
                    && it.manifest.kind == FILE
                    && it.manifest.from.is_none()
                    && !state.is_hidden(i)
            })
            .collect();
        found.sort_by_key(|(_, it)| std::cmp::Reverse(it.version_seq));
        news.total = found.len() as u64;
        found.truncate(limit);
        let emails = self.news_emails(id, found.iter().map(|(_, it)| it.version_by)).await;
        let mut names: BTreeMap<_, BTreeMap<_, _>> = BTreeMap::new();
        for (i, it) in found {
            let parent = state.parent_of(i);
            let group = names
                .entry(parent)
                .or_insert_with(|| state.children(parent.as_ref()).into_iter().collect());
            let author = hex(&it.version_by);
            news.items.push(SharedFolderNewsItem {
                id: hex(i),
                parent: parent.map(|p| hex(&p)),
                name: group.get(i).cloned().unwrap_or_default(),
                is_new: it.added_seq > *since,
                author_email: emails.get(&author).cloned().unwrap_or_default(),
                author,
            });
        }
        news
    }

    /// The addresses this device knows; asks the server once when one is missing.
    async fn news_emails(
        &self,
        id: &str,
        authors: impl Iterator<Item = [u8; 16]>,
    ) -> BTreeMap<String, String> {
        let authors: BTreeSet<String> = authors.map(|a| hex(&a)).collect();
        let known = || {
            let (Ok(store), Ok(space)) = (self.space_store(), unhex16(id)) else {
                return BTreeMap::new();
            };
            store.local(&space).ok().flatten().map(|l| l.emails).unwrap_or_default()
        };
        let emails = known();
        if authors.iter().all(|a| emails.contains_key(a)) {
            return emails;
        }
        let _ = self.shared_album_members(id).await;
        known()
    }
}
