// SPDX-License-Identifier: Apache-2.0
//! Albums hidden from the Library (`docs/format/photos.md` `p.nolib`).
//!
//! An album with the flag keeps showing its photos, but they leave the timeline (and what is
//! drawn from it: sections, counts, a TV's carousel) on every device. The local index stores
//! it as `p_asset.hidden = 2` (`tcore_meta::db::photo`), so timeline queries are unchanged.
//! Apps that merge their device's own photos into the timeline leave out the device photos
//! whose backup is in [`Profile::photo_library_hidden_assets`].

use tcore_meta::NodeId;
use tcore_meta::db::StateRead;
use tcore_meta::db::photo as pdb;
use tcore_meta::photo::{ALBUMS_ROOT, K_ALBUM, K_HIDE_FROM_LIBRARY};
use tcore_sync::Intent;

use super::super::{Profile, Running};
use crate::error::{AppError, AppResult};

impl Profile {
    /// Whether `album` hides its photos from the Library (this device's view: pending change
    /// included).
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn photo_album_hides_library(&self, album: NodeId) -> AppResult<bool> {
        let r = self.inner.running()?;
        Self::hides_library(&r, album)
    }

    fn hides_library(r: &Running, album: NodeId) -> AppResult<bool> {
        Ok(Self::meta_view(r, album)?
            .get(K_HIDE_FROM_LIBRARY)
            .is_some_and(|v| v.first() == Some(&1)))
    }

    /// Sets or clears an album's "Hide from Library". Synced to every device; the photos stay
    /// in the album (and in their other albums).
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] (not an album), [`AppError::Rejected`].
    pub async fn set_photo_album_hides_library(&self, album: NodeId, hide: bool) -> AppResult<()> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let m = Self::meta_view(&r, album)?;
        if m.get(K_ALBUM).and_then(|v| v.first().copied()) != Some(1) {
            return Err(AppError::InvalidInput("not an album".into()));
        }
        self.submit_photo(
            &r,
            vec![Intent::SetMeta {
                node: album,
                key: K_HIDE_FROM_LIBRARY.into(),
                value: hide.then(|| vec![1]),
            }],
        )
        .await
    }

    /// The account-wide setting: photos in any album are hidden from the Library (`p.nolib` on
    /// the albums root). Overrides the per-album flag while on.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn photo_library_hides_all_albums(&self) -> AppResult<bool> {
        let r = self.inner.running()?;
        if r.read(|c| c.local_node(ALBUMS_ROOT))?.is_none() {
            return Ok(false);
        }
        Self::hides_library(&r, ALBUMS_ROOT)
    }

    /// Sets or clears the account-wide setting (synced to every device).
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`].
    pub async fn set_photo_library_hides_all_albums(&self, hide: bool) -> AppResult<()> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let mut intents = self.library_roots(&r)?;
        intents.push(Intent::SetMeta {
            node: ALBUMS_ROOT,
            key: K_HIDE_FROM_LIBRARY.into(),
            value: hide.then(|| vec![1]),
        });
        self.submit_photo(&r, intents).await
    }

    /// Every album (any folder depth) that hides its photos from the Library, for the albums
    /// list's marker. Walks the album tree (albums are few).
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn photo_albums_hiding_library(&self) -> AppResult<Vec<NodeId>> {
        let r = self.inner.running()?;
        let mut out = Vec::new();
        let mut stack = vec![ALBUMS_ROOT];
        let mut seen = 0usize;
        while let Some(parent) = stack.pop() {
            for a in self.photo_albums(Some(parent))? {
                seen += 1;
                if seen > 100_000 {
                    return Ok(out);
                }
                if a.folder || a.albums > 0 {
                    stack.push(a.id);
                }
                if !a.folder && Self::hides_library(&r, a.id)? {
                    out.push(a.id);
                }
            }
        }
        Ok(out)
    }

    /// Assets of the verified library hidden from the Library by an album (not hidden per
    /// photo, not in the trash). Read once per library change; an app that merges its device's
    /// photos into the timeline leaves out those whose backup is one of these.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn photo_library_hidden_assets(&self) -> AppResult<Vec<NodeId>> {
        let r = self.inner.running()?;
        r.read_index(|c| -> AppResult<Vec<NodeId>> {
            pdb::refresh_index(c)?;
            Ok(pdb::library_hidden_ids(c)?)
        })
    }
}
