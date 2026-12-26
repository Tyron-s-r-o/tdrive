// SPDX-License-Identifier: Apache-2.0
//! Albums hidden from the Library (`tcore_app::Profile` album-hide methods,
//! `docs/format/photos.md` `p.nolib`).

use super::{DriveProfile, R, hex, node};
use crate::runtime;

#[uniffi::export]
impl DriveProfile {
    /// Whether an album hides its photos from the Library (its own flag; see also
    /// `photo_library_hides_all_albums`).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn photo_album_hides_library(&self, album: String) -> R<bool> {
        Ok(self.inner.photo_album_hides_library(node(&album)?)?)
    }

    /// Sets or clears an album's "Hide from Library" (synced to every device).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn set_photo_album_hides_library(&self, album: String, hide: bool) -> R<()> {
        let (p, album) = (self.inner.clone(), node(&album)?);
        runtime::spawn(async move { Ok(p.set_photo_album_hides_library(album, hide).await?) }).await
    }

    /// Albums (any depth) whose own flag hides their photos from the Library.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn photo_albums_hiding_library(&self) -> R<Vec<String>> {
        Ok(self.inner.photo_albums_hiding_library()?.into_iter().map(hex).collect())
    }

    /// The account-wide setting: photos in any album are hidden from the Library (overrides
    /// the per-album flag while on).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn photo_library_hides_all_albums(&self) -> R<bool> {
        Ok(self.inner.photo_library_hides_all_albums()?)
    }

    /// Sets or clears the account-wide setting (synced to every device).
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub async fn set_photo_library_hides_all_albums(&self, hide: bool) -> R<()> {
        let p = self.inner.clone();
        runtime::spawn(async move { Ok(p.set_photo_library_hides_all_albums(hide).await?) }).await
    }

    /// Assets hidden from the Library by an album (verified library, not hidden per photo, not
    /// in the trash). Read once per library change: a timeline that merges the device's own
    /// photos leaves out those whose backup is one of these.
    ///
    /// # Errors
    ///
    /// See [`super::DriveError`].
    pub fn photo_library_hidden_assets(&self) -> R<Vec<String>> {
        Ok(self.inner.photo_library_hidden_assets()?.into_iter().map(hex).collect())
    }
}
