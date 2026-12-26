// SPDX-License-Identifier: Apache-2.0
//! Reading album items through the server (thumbnails, originals) and contributing photos.
//!
//! Every segment is checked against the SHA-256 pinned in the signed item manifest before its
//! plaintext is kept, and decrypted with the file key unwrapped from the album key (0x05).

use std::path::Path;

use tcore_api::CancelToken;
use tcore_crypto::{FileId, OsRandom};
use tcore_space::body::{FileEntry, FileRole, ItemManifest, Location, SegmentEntry};
use tcore_space::entry::Kind;
use tcore_space::{SpaceId, names};
use tokio::io::AsyncWriteExt as _;

use super::owner::{album_params, encrypt_object};
use super::unhex16;
use crate::error::{AppError, AppResult};
use crate::profile::Profile;

/// Range size of one read.
const CHUNK: u64 = 8 << 20;

/// Largest thumbnail an item may carry: the library's own limit for a thumbnail
/// (`tcore_format::pack::MAX_ENTRY_PLAINTEXT`). A thumbnail is loaded whole into memory by every
/// member's app that shows the album, and its size comes from a member's manifest: without a
/// limit one member could make the others' apps load hundreds of megabytes per "thumbnail".
const MAX_THUMBNAIL: u64 = 1 << 20;
/// Stored bytes of a thumbnail of [`MAX_THUMBNAIL`] at most (block tags and headers).
const MAX_THUMBNAIL_STORED: u64 = MAX_THUMBNAIL + (64 << 10);

/// A photo or video a member adds to a shared album.
#[derive(Debug, Clone, PartialEq)]
pub struct ContributionInput {
    /// The file.
    pub path: String,
    /// Media type (`image/jpeg`, `video/quicktime`, …).
    pub mime: String,
    /// A JPEG thumbnail the app rendered, if any.
    pub thumbnail: Option<Vec<u8>>,
    /// Capture time (Unix ms), if known.
    pub taken_ms: Option<i64>,
    /// Location, if known (members always see it).
    pub lat: Option<f64>,
    /// Location.
    pub lon: Option<f64>,
    /// Pixel size.
    pub width: Option<u32>,
    /// Pixel size.
    pub height: Option<u32>,
    /// Original file name.
    pub name: Option<String>,
}

impl Profile {
    fn space_file_of(
        &self,
        id: &str,
        item: &str,
        role: Option<FileRole>,
    ) -> AppResult<(SpaceId, [u8; 16], FileEntry, tcore_crypto::FileKey)> {
        let space = unhex16(id)?;
        let item = unhex16(item)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let (state, local) = self.space_state(&store, &space, &me)?;
        if let Some(why) = local.blocked {
            return Err(AppError::Rejected(format!("shared album blocked: {why}")));
        }
        let it = state.items().get(&item).ok_or(AppError::NotFound)?;
        let file = match role {
            Some(r) => it.manifest.files.iter().find(|f| f.role == r),
            None => it
                .manifest
                .files
                .iter()
                .find(|f| f.role == FileRole::Edited)
                .or_else(|| it.manifest.files.iter().find(|f| f.role == FileRole::Original)),
        }
        .cloned()
        .ok_or(AppError::NotFound)?;
        // The key comes from this replay of the log: callers do not replay it a second time.
        let Ok(key) = state.file_key(&item, &file) else {
            return Err(AppError::Rejected("no key for this item".into()));
        };
        Ok((space, item, file, key))
    }

    /// Downloads one segment in ranges, checks its pinned SHA-256, returns it.
    async fn space_segment(
        &self,
        space: &SpaceId,
        seg: &SegmentEntry,
        cancel: &CancelToken,
    ) -> AppResult<Vec<u8>> {
        let objects = self.inner.api.space_objects()?;
        // `seg.size` comes from a member's manifest: never reserve more than one range up front.
        let mut out = Vec::with_capacity(usize::try_from(seg.size.min(CHUNK)).unwrap_or(0));
        let mut hasher = tcore_crypto::hash::Sha256Hasher::new();
        let mut offset = 0;
        while offset < seg.size {
            let len = (seg.size - offset).min(CHUNK);
            let part = objects.read(space, &seg.name, Some((offset, len)), cancel).await?;
            if part.len() as u64 != len {
                return Err(AppError::Integrity("short album object".into()));
            }
            hasher.update(&part);
            out.extend_from_slice(&part);
            offset += len;
        }
        if hasher.finalize() != seg.sha256 {
            return Err(AppError::Integrity(
                "an album object does not match its signed hash".into(),
            ));
        }
        Ok(out)
    }

    /// The thumbnail of an item (JPEG bytes), `None` without one.
    ///
    /// # Errors
    ///
    /// [`AppError::Integrity`] for bytes that do not match the signed manifest, network errors.
    pub async fn shared_album_thumbnail(&self, id: &str, item: &str) -> AppResult<Option<Vec<u8>>> {
        let (space, _, file, key) = match self.space_file_of(id, item, Some(FileRole::Thumb)) {
            Ok(v) => v,
            Err(AppError::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        let stored = file.segments.iter().fold(0u64, |n, s| n.saturating_add(s.size));
        if file.size > MAX_THUMBNAIL || stored > MAX_THUMBNAIL_STORED {
            return Err(AppError::Integrity(
                "an album thumbnail is larger than a thumbnail".into(),
            ));
        }
        let cancel = CancelToken::new();
        let mut dec = tcore_format::content::StreamDecryptor::with_plaintext_len(
            key,
            FileId(file.file_id),
            file.size,
        );
        let mut plain = Vec::new();
        for seg in &file.segments {
            let bytes = self.space_segment(&space, seg, &cancel).await?;
            plain.extend(dec.update(&bytes).map_err(|e| AppError::Integrity(e.to_string()))?);
        }
        plain.extend(dec.finish().map_err(|e| AppError::Integrity(e.to_string()))?);
        Ok(Some(plain))
    }

    /// Saves an item's original (the edited rendition when there is one) to `dest`.
    ///
    /// # Errors
    ///
    /// [`AppError::Integrity`], local file and network errors. A partial file is deleted.
    pub async fn save_shared_album_item(&self, id: &str, item: &str, dest: &str) -> AppResult<u64> {
        let (space, _, file, key) = self.space_file_of(id, item, None)?;
        let cancel = CancelToken::new();
        let result = async {
            let mut out = tokio::fs::File::create(dest).await?;
            let mut dec = tcore_format::content::StreamDecryptor::with_plaintext_len(
                key,
                FileId(file.file_id),
                file.size,
            );
            // One range at a time: a segment of a hard-linked library original can
            // be 256 MiB, so it is never collected whole. Each range is hashed and decrypted as
            // it arrives (every block is authenticated under the file key); the segment's
            // pinned SHA-256 is checked at its end, and any failure deletes the partial file.
            let objects = self.inner.api.space_objects()?;
            for seg in &file.segments {
                let mut hasher = tcore_crypto::hash::Sha256Hasher::new();
                let mut offset = 0;
                while offset < seg.size {
                    let len = (seg.size - offset).min(CHUNK);
                    let part =
                        objects.read(&space, &seg.name, Some((offset, len)), &cancel).await?;
                    if part.len() as u64 != len {
                        return Err(AppError::Integrity("short album object".into()));
                    }
                    hasher.update(&part);
                    let plain =
                        dec.update(&part).map_err(|e| AppError::Integrity(e.to_string()))?;
                    drop(part);
                    out.write_all(&plain).await?;
                    offset += len;
                }
                if hasher.finalize() != seg.sha256 {
                    return Err(AppError::Integrity(
                        "an album object does not match its signed hash".into(),
                    ));
                }
            }
            out.write_all(&dec.finish().map_err(|e| AppError::Integrity(e.to_string()))?).await?;
            out.sync_all().await?;
            AppResult::Ok(file.size)
        }
        .await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(dest).await;
        }
        result
    }

    /// Adds photos to a shared album (any member, within the owner's limit): each file is
    /// encrypted on this device under a fresh key, uploaded through the server into the album
    /// inbox on the owner's storage, and announced with a signed item manifest.
    ///
    /// # Errors
    ///
    /// [`AppError::StorageFull`] when the owner's limit is reached, local file and network
    /// errors.
    pub async fn add_to_shared_album(
        &self,
        id: &str,
        inputs: Vec<ContributionInput>,
    ) -> AppResult<u32> {
        // Readers refuse a larger thumbnail ([`MAX_THUMBNAIL`]): say so before anything is sent.
        if inputs
            .iter()
            .any(|i| i.thumbnail.as_ref().is_some_and(|t| t.len() as u64 > MAX_THUMBNAIL))
        {
            return Err(AppError::InvalidInput("thumbnail too large".into()));
        }
        self.contribute(id, inputs).await
    }

    /// Tests: [`Self::add_to_shared_album`] without the check of the thumbnail's size (a member
    /// with its own client).
    ///
    /// # Errors
    ///
    /// As [`Self::add_to_shared_album`].
    #[cfg(feature = "test-util")]
    pub async fn add_to_shared_album_unchecked_for_tests(
        &self,
        id: &str,
        inputs: Vec<ContributionInput>,
    ) -> AppResult<u32> {
        self.contribute(id, inputs).await
    }

    async fn contribute(&self, id: &str, inputs: Vec<ContributionInput>) -> AppResult<u32> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        let objects = self.inner.api.space_objects()?;
        let mut added = 0;
        for input in inputs {
            let (state, _) = self.space_pull(&store, &space, &me, &cancel).await?;
            let item: [u8; 16] = tcore_crypto::rng::random_array(&mut OsRandom)
                .map_err(|e| AppError::Internal(e.to_string()))?;
            let mut files = Vec::new();
            // The original is read, encrypted and uploaded one segment at a time (a long video
            // never sits whole in memory).
            files.push(
                self.contribute_file(
                    &objects,
                    &state,
                    &space,
                    &item,
                    FileRole::Original,
                    Path::new(&input.path),
                    Some(input.mime.clone()),
                    &cancel,
                )
                .await?,
            );
            if let Some(t) = input.thumbnail.clone() {
                let (fid, key, segments) = encrypt_object(&t)?;
                let mut entries = Vec::new();
                for (k, (seg, sha)) in segments.into_iter().enumerate() {
                    let name = names::segment(
                        &fid,
                        u32::try_from(k).map_err(|e| AppError::Internal(e.to_string()))?,
                    );
                    let size = seg.len() as u64;
                    upload(&objects, &space, &name, seg, &cancel).await?;
                    entries.push(SegmentEntry { name: format!("inbox/{name}"), sha256: sha, size });
                }
                let (kv, wrapped) = state
                    .wrap_file_key(&item, &fid, &key, &mut OsRandom)
                    .map_err(super::space_error)?;
                let p = album_params();
                files.push(FileEntry {
                    role: FileRole::Thumb,
                    file_id: fid,
                    size: t.len() as u64,
                    mime: Some("image/jpeg".into()),
                    block_size: p.block_size(),
                    segment_blocks: p.segment_blocks(),
                    segments: entries,
                    kv,
                    key: wrapped,
                });
            }
            let kind = if input.mime.starts_with("video/") { "video" } else { "photo" };
            let manifest = ItemManifest {
                item,
                kind: kind.into(),
                taken_ms: input.taken_ms,
                loc: input.lat.zip(input.lon).map(|(lat, lon)| Location { lat, lon }),
                caption: None,
                name: input.name.clone(),
                width: input.width,
                height: input.height,
                files,
                from: None,
                ..ItemManifest::default()
            };
            self.space_append(&store, &space, &me, &cancel, |s| {
                s.encrypted(Kind::AddItem, &me.sk, me.device, &manifest, &mut OsRandom)
            })
            .await?;
            added += 1;
        }
        Ok(added)
    }

    /// Encrypts the file at `path` under a fresh key and uploads it to the album inbox segment
    /// by segment, reading 1 MiB at a time.
    #[allow(clippy::too_many_arguments)]
    async fn contribute_file(
        &self,
        objects: &tcore_api::spaces::SpaceObjects,
        state: &tcore_space::state::SpaceState,
        space: &SpaceId,
        item: &[u8; 16],
        role: FileRole,
        path: &Path,
        mime: Option<String>,
        cancel: &CancelToken,
    ) -> AppResult<FileEntry> {
        use tokio::io::AsyncReadExt as _;
        let mut rng = OsRandom;
        let fid: [u8; 16] = tcore_crypto::rng::random_array(&mut rng)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let key = tcore_crypto::FileKey::generate(&mut rng)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let params = album_params();
        let mut enc = tcore_format::content::StreamEncryptor::new(key.clone(), FileId(fid), params);
        let mut file = tokio::fs::File::open(path).await?;
        let mut buf = vec![0u8; 1 << 20];
        let mut size = 0u64;
        let mut current: Vec<u8> = Vec::new();
        let mut entries = Vec::new();
        loop {
            let n = file.read(&mut buf).await?;
            let chunks = if n == 0 {
                std::mem::replace(
                    &mut enc,
                    tcore_format::content::StreamEncryptor::new(key.clone(), FileId(fid), params),
                )
                .finish(&mut rng)
            } else {
                size += n as u64;
                enc.update(&buf[..n], &mut rng)
            }
            .map_err(|e| AppError::Internal(e.to_string()))?;
            for c in chunks {
                current.extend_from_slice(&c.bytes);
                if c.segment_complete {
                    let seg = std::mem::take(&mut current);
                    let sha = tcore_crypto::hash::sha256(&[&seg]);
                    let name = names::segment(&fid, c.segment);
                    let len = seg.len() as u64;
                    upload(objects, space, &name, seg, cancel).await?;
                    entries.push(SegmentEntry {
                        name: format!("inbox/{name}"),
                        sha256: sha,
                        size: len,
                    });
                }
            }
            if n == 0 {
                break;
            }
        }
        if !current.is_empty() {
            return Err(AppError::Internal("unfinished segment".into()));
        }
        let (kv, wrapped) =
            state.wrap_file_key(item, &fid, &key, &mut rng).map_err(super::space_error)?;
        Ok(FileEntry {
            role,
            file_id: fid,
            size,
            mime,
            block_size: params.block_size(),
            segment_blocks: params.segment_blocks(),
            segments: entries,
            kv,
            key: wrapped,
        })
    }

    /// Tests: appends a contribution whose signed manifest claims one segment of
    /// `segment_size` bytes (a forged size); returns its item id.
    ///
    /// # Errors
    ///
    /// As [`Self::add_to_shared_album`].
    #[cfg(feature = "test-util")]
    pub async fn add_forged_shared_album_item_for_tests(
        &self,
        id: &str,
        segment_size: u64,
    ) -> AppResult<String> {
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        let (state, _) = self.space_pull(&store, &space, &me, &cancel).await?;
        let item: [u8; 16] = tcore_crypto::rng::random_array(&mut OsRandom)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let (fid, key, segments) = encrypt_object(b"forged")?;
        let name = names::segment(&fid, 0);
        let (seg, sha) = segments.into_iter().next().ok_or(AppError::NotFound)?;
        upload(&self.inner.api.space_objects()?, &space, &name, seg, &cancel).await?;
        let (kv, wrapped) =
            state.wrap_file_key(&item, &fid, &key, &mut OsRandom).map_err(super::space_error)?;
        let p = album_params();
        let manifest = ItemManifest {
            item,
            kind: "photo".into(),
            taken_ms: None,
            loc: None,
            caption: None,
            name: Some("forged.jpg".into()),
            width: None,
            height: None,
            files: vec![FileEntry {
                role: FileRole::Original,
                file_id: fid,
                size: segment_size,
                mime: Some("image/jpeg".into()),
                block_size: p.block_size(),
                segment_blocks: p.segment_blocks(),
                segments: vec![SegmentEntry {
                    name: format!("inbox/{name}"),
                    sha256: sha,
                    size: segment_size,
                }],
                kv,
                key: wrapped,
            }],
            from: None,
            ..ItemManifest::default()
        };
        self.space_append(&store, &space, &me, &cancel, |s| {
            s.encrypted(Kind::AddItem, &me.sk, me.device, &manifest, &mut OsRandom)
        })
        .await?;
        Ok(super::hex(&item))
    }
}

async fn upload(
    objects: &tcore_api::spaces::SpaceObjects,
    space: &SpaceId,
    name: &str,
    bytes: Vec<u8>,
    cancel: &CancelToken,
) -> AppResult<()> {
    match objects.write_inbox(space, name, bytes, cancel).await {
        Ok(()) => Ok(()),
        Err(e) if tcore_api::spaces::is_contribution_limit(&e) => Err(AppError::StorageFull),
        Err(e) => Err(e.into()),
    }
}
