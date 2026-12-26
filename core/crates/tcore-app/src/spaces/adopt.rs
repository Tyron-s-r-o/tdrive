// SPDX-License-Identifier: Apache-2.0
//! The owner adopts members' contributions into its library album, and the background upkeep of
//! the owner's albums.
//!
//! Adoption (any of the owner's devices, at its owner sync): the contribution is downloaded
//! through the server (segments checked against the signed manifest), compared with the library
//! by the one same-photo rule (`same_photo`: same SHA-256, or same moment and shape) and either
//! matched to the photo already there or imported as a new library photo; either way it is put
//! in the library album. The next publish adds it to the shared album as the owner's item (its
//! segments hard-linked, attributed to the contributor with `from`); then the contribution is
//! purged and its inbox objects deleted through the server, so it is stored once.

use tcore_api::CancelToken;
use tcore_meta::NodeId;
use tcore_meta::photo::{CaptureTime, ResourceRole, TimeSource, kind};
use tcore_space::SpaceId;
use tcore_space::state::Item;

use super::local::Store;
use super::{Me, hex, unhex16};
use crate::error::{AppError, AppResult};
use crate::profile::Profile;
use crate::profile::same_photo::{PhotoShape, SamePhoto};

impl Profile {
    fn space_staging(&self) -> AppResult<std::path::PathBuf> {
        let dir = self.directory().join("staging").join("spaces");
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    /// Adopts every contribution not adopted yet into the library album `album`.
    pub(crate) async fn space_adopt(
        &self,
        store: &Store,
        space: &SpaceId,
        me: &Me,
        album: NodeId,
        _cancel: &CancelToken,
    ) -> AppResult<()> {
        let (state, _) = self.space_state(store, space, me)?;
        let todo: Vec<([u8; 16], Item)> = state
            .items()
            .iter()
            .filter(|(_, it)| {
                it.added_by != me.account && !it.trashed && it.manifest.from.is_none()
            })
            .map(|(id, it)| (*id, it.clone()))
            .collect();
        for (item, it) in todo {
            let key = hex(&item);
            if store.local(space)?.is_some_and(|l| l.adopted.contains_key(&key)) {
                continue;
            }
            // A failure is retried at the next sync (network, storage, a file still arriving).
            if let Ok(asset) = self.adopt_one(space, &item, &it, album).await {
                let mut local = store.local(space)?.ok_or(AppError::NotFound)?;
                local.adopted.insert(key, hex(&asset.0));
                store.save_local(space, &local)?;
            }
        }
        Ok(())
    }

    async fn adopt_one(
        &self,
        space: &SpaceId,
        item: &[u8; 16],
        it: &Item,
        album: NodeId,
    ) -> AppResult<NodeId> {
        let m = &it.manifest;
        let original = m
            .files
            .iter()
            .find(|f| f.role == tcore_space::body::FileRole::Original)
            .ok_or(AppError::NotFound)?;
        let mime = original.mime.clone().unwrap_or_default();
        let tmp = self.space_staging()?.join(format!(
            "{}-{}.{}",
            hex(space),
            hex(item),
            crate::profile::shares::ext_for_mime(&mime)
        ));
        let result = async {
            self.save_shared_album_item(&hex(space), &hex(item), &tmp.to_string_lossy()).await?;
            let digest = sha256_file(&tmp).await?;
            let video = m.kind == "video" || mime.starts_with("video/");
            let shape = PhotoShape {
                instant_ms: m.taken_ms,
                video,
                width: m.width.unwrap_or(0),
                height: m.height.unwrap_or(0),
                duration_ms: 0,
            };
            // The manifest's capture time and size are the member's claims. They may match a
            // photo that is in this album already (the same photo sent again, re-encoded), but
            // never select another photo of the owner's library: a member who guessed the
            // moment of a private photo would get it published to the album.
            let same = match self.photo_same_photo(Some(&digest), &shape, false, None)? {
                SamePhoto::SameMoment(a) if !self.photo_album_members(album)?.contains(&a) => {
                    SamePhoto::None
                }
                other => other,
            };
            let asset = match same {
                // Already in the library with the same bytes, or in this album as the same
                // photo re-encoded: no second copy.
                SamePhoto::SameContent(a) | SamePhoto::SameMoment(a) => a,
                SamePhoto::None | SamePhoto::Ambiguous => {
                    let draft = crate::AssetDraft {
                        // "share:" marks an imported copy for the same-photo rule.
                        source_key: Some(format!("share:space:{}:{}", hex(space), hex(item))),
                        role: Some(ResourceRole::Original),
                        capture: m.taken_ms.map(|t| CaptureTime {
                            utc_ms: t,
                            tz_offset_min: None,
                            source: TimeSource::Library,
                        }),
                        kind: if video { kind::VIDEO } else { kind::PHOTO },
                        width: m.width.unwrap_or(0),
                        height: m.height.unwrap_or(0),
                        uti: original.mime.clone(),
                        ..crate::AssetDraft::default()
                    };
                    let (asset, _) = self.import_photo_resource(&tmp, draft).await?;
                    if let Some(loc) = m.loc {
                        let g =
                            tcore_meta::photo::GeoPoint { lat: loc.lat, lon: loc.lon, alt: None };
                        let _ = self.set_photo_location(asset, Some(g)).await;
                    }
                    if let Some(c) = m.caption.as_deref() {
                        let _ = self.set_photo_caption(asset, Some(c)).await;
                    }
                    asset
                }
            };
            if !self.photo_album_members(album)?.contains(&asset) {
                self.add_to_photo_album(album, &[asset], None).await?;
            }
            AppResult::Ok(asset)
        }
        .await;
        let _ = tokio::fs::remove_file(&tmp).await;
        result
    }

    /// Purges contributions whose adopted photo is now in the album as the owner's item.
    pub(crate) async fn space_finish_adoption(
        &self,
        store: &Store,
        space: &SpaceId,
        me: &Me,
        cancel: &CancelToken,
    ) -> AppResult<()> {
        let (state, local) = self.space_state(store, space, me)?;
        for (citem, asset) in &local.adopted {
            let (Ok(c), Ok(a)) = (unhex16(citem), unhex16(asset)) else { continue };
            let published = state.items().contains_key(&self.space_item_id(space, NodeId(a))?);
            if published && state.items().contains_key(&c) {
                self.purge_item(store, space, me, &c, cancel).await?;
            }
        }
        // Forget adoptions whose contribution is gone.
        let (state, mut local) = self.space_state(store, space, me)?;
        let before = local.adopted.len();
        local.adopted.retain(|c, _| unhex16(c).is_ok_and(|c| state.items().contains_key(&c)));
        if local.adopted.len() != before {
            store.save_local(space, &local)?;
        }
        Ok(())
    }

    /// The owner's upkeep of every album it owns: publish library changes (new photos, and
    /// deletions purged for the members), rotate after a leave, remove deleted accounts, adopt
    /// contributions. Runs in the background when the library changes or the server reports a
    /// shared-album change, so a deletion reaches members without anyone opening Shared albums.
    ///
    /// # Errors
    ///
    /// Not signed in; per-album failures are skipped (retried next time).
    pub async fn shared_albums_upkeep(&self) -> AppResult<()> {
        if self.inner.viewer() || self.ensure_writable().is_err() {
            return Ok(());
        }
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        let Ok(list) = self.inner.api.list_spaces(&cancel).await else { return Ok(()) };
        for s in list.spaces.iter().filter(|s| s.is_owner && !s.closed) {
            // An album this device is sharing right now: wait for the share to finish (it
            // writes the record and publishes the photos), then sync what it left.
            let _owner = store.owner_lock(&s.space).await;
            if store.local(&s.space)?.is_none() {
                store.save_local(
                    &s.space,
                    &super::local::LocalSpace::new(me.account, me.sk.public_key().0),
                )?;
            }
            // A failing album is retried at the next upkeep.
            let _ = self.space_owner_sync_locked(&store, &s.space, &me, &cancel).await;
        }
        // Drive items an unsynced device put into a shared folder.
        let _ = self.redirect_stray_drive_items().await;
        Ok(())
    }
}

async fn sha256_file(path: &std::path::Path) -> AppResult<[u8; 32]> {
    use tokio::io::AsyncReadExt as _;
    let mut f = tokio::fs::File::open(path).await?;
    let mut h = tcore_crypto::hash::Sha256Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize())
}
