// SPDX-License-Identifier: Apache-2.0
//! Album covers (`docs/format/photos.md` `p.cover`).
//!
//! An album's cover is the member chosen on any device ("Set as album cover"), synced like any
//! album attribute (last writer wins). When none is chosen, or the chosen photo has left the
//! album (removed, trashed, deleted), the cover is the first member in album order: the pick
//! every app used before the key existed.

use std::collections::BTreeMap;

use tcore_meta::NodeId;
use tcore_meta::db::StateRead;
use tcore_meta::photo::{self, K_ALBUM, K_COVER};
use tcore_sync::Intent;

use super::super::{Profile, Running};
use crate::error::{AppError, AppResult};

impl Profile {
    /// Whether `asset` is in the verified tree (or this device's pending view) and not trashed.
    fn live_asset(r: &Running, asset: NodeId) -> bool {
        r.read(|c| c.local_node(asset)).ok().flatten().is_some_and(|e| e.present && !e.trashed)
    }

    /// The cover of an album from its attributes `m`: the chosen member while it is a live
    /// member, else the first live member by order key.
    pub(super) fn album_cover(r: &Running, m: &BTreeMap<String, Vec<u8>>) -> Option<NodeId> {
        if let Some(chosen) = m.get(K_COVER).and_then(|v| photo::cover_of_value(v))
            && m.contains_key(&photo::member_key(chosen))
            && Self::live_asset(r, chosen)
        {
            return Some(chosen);
        }
        let mut members: Vec<(&[u8], NodeId)> = m
            .iter()
            .filter_map(|(k, v)| photo::member_of_key(k).map(|a| (v.as_slice(), a)))
            .collect();
        members.sort();
        members.into_iter().map(|(_, a)| a).find(|a| Self::live_asset(r, *a))
    }

    /// The album's cover (see [`super::AlbumEntry::cover`]); `None` for an empty album.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] (not an album), database failures.
    pub fn photo_album_cover(&self, album: NodeId) -> AppResult<Option<NodeId>> {
        let r = self.inner.running()?;
        let m = Self::meta_view(&r, album)?;
        if m.get(K_ALBUM).and_then(|v| v.first().copied()) != Some(1) {
            return Err(AppError::InvalidInput("not an album".into()));
        }
        Ok(Self::album_cover(&r, &m))
    }

    /// Chooses `asset` as the album's cover (`None`: back to the automatic pick). Synced to
    /// every device.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] (not an album, or `asset` not one of its members),
    /// [`AppError::Rejected`].
    pub async fn set_photo_album_cover(
        &self,
        album: NodeId,
        asset: Option<NodeId>,
    ) -> AppResult<()> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let m = Self::meta_view(&r, album)?;
        if m.get(K_ALBUM).and_then(|v| v.first().copied()) != Some(1) {
            return Err(AppError::InvalidInput("not an album".into()));
        }
        if let Some(a) = asset
            && !(m.contains_key(&photo::member_key(a)) && Self::live_asset(&r, a))
        {
            return Err(AppError::InvalidInput("not a member of the album".into()));
        }
        self.submit_photo(
            &r,
            vec![Intent::SetMeta {
                node: album,
                key: K_COVER.into(),
                value: asset.map(photo::cover_value),
            }],
        )
        .await
    }
}
