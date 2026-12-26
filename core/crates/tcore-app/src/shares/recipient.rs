// SPDX-License-Identifier: Apache-2.0
//! The recipient's side: [`ShareReader`] opens a link without a profile or an account — status,
//! the signed manifest, thumbnails, and objects streamed to a file with every whole segment's
//! SHA-256 checked against the manifest before the file is complete (`shares.md` §6.4). With a
//! profile, [`Profile::import_shared_photo`] and [`Profile::import_shared_file`] save an item to
//! the recipient's own library or drive (through the profile's staging folder).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tcore_api::{ClientIdentity, ObjectRange, Platform, PublicShareClient, PublicShareStatus};
use tcore_crypto::hash::Sha256Hasher;
use tcore_meta::NodeId;
use tcore_share::manifest::{
    ItemType, Manifest, ManifestName, ManifestReader, ObjectEntry, ObjectRef,
};
use tcore_share::{Link, LinkOptions, ShareKeys};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use zeroize::Zeroizing;

use super::{ShareKind, format_error};
use crate::error::{AppError, AppResult};
use crate::profile::Profile;

/// How a recipient's client identifies itself and which links it accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaderSettings {
    /// Platform (`TDrive-Client`, informational for the share host).
    pub platform: Platform,
    /// App version `MAJOR.MINOR.PATCH`.
    pub app_version: String,
    /// Accept `http://localhost…` links (development builds and tests only).
    pub allow_http_localhost: bool,
}

/// The type of a shared item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SharedItemType {
    /// A still.
    Photo,
    /// A video.
    Video,
    /// A Live Photo.
    Live,
    /// A file.
    File,
    /// A folder (files links).
    Folder,
    /// A type this build does not know: show "needs a newer app".
    Unknown,
}

/// Which object of an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SharedObjectRole {
    /// The displayed rendition (JPEG or MP4).
    Web,
    /// A Live Photo's motion.
    Motion,
    /// The original (files: the file).
    Original,
    /// A Live Photo's original video.
    OriginalMotion,
}

/// One object of an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedObject {
    /// Which one.
    pub role: SharedObjectRole,
    /// Plaintext size.
    pub size: u64,
    /// Media type as the sender wrote it.
    pub mime: String,
    /// Whether a viewer may show it inline (`shares.md` §6.6); otherwise offer it for download.
    pub inline: bool,
}

/// One item of a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedItem {
    /// Its index in the manifest.
    pub index: u32,
    /// The type.
    pub item_type: SharedItemType,
    /// The name as the sender wrote it (display it isolated; may be absent for photos).
    pub name: Option<String>,
    /// The name made safe as a local file name (§6.6), if there is a name.
    pub file_name: Option<String>,
    /// The containing folder item (files links), `None` at the root.
    pub parent: Option<u32>,
    /// Pixels of the displayed rendition.
    pub width: u64,
    /// Pixels of the displayed rendition.
    pub height: u64,
    /// Duration (ms).
    pub duration_ms: u64,
    /// Capture time `YYYY-MM-DDTHH:MM:SS`.
    pub taken: Option<String>,
    /// Whether it has a thumbnail.
    pub has_thumbnail: bool,
    /// Its objects.
    pub objects: Vec<SharedObject>,
}

/// An open link: status and the verified manifest, without a profile or an account.
pub struct ShareReader {
    client: PublicShareClient,
    keys: ShareKeys,
    id_text: String,
    token: Zeroizing<String>,
    status: PublicShareStatus,
    manifest: Manifest,
    manifest_oid: tcore_crypto::ObjectId,
}

impl std::fmt::Debug for ShareReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareReader")
            .field("kind", &self.manifest.kind)
            .field("items", &self.manifest.items.len())
            .finish_non_exhaustive()
    }
}

fn item_type(t: &ItemType) -> SharedItemType {
    match t {
        ItemType::Photo => SharedItemType::Photo,
        ItemType::Video => SharedItemType::Video,
        ItemType::Live => SharedItemType::Live,
        ItemType::File => SharedItemType::File,
        ItemType::Folder => SharedItemType::Folder,
        ItemType::Unknown(_) => SharedItemType::Unknown,
    }
}

impl ShareReader {
    /// Opens `link`: parses it (a link of another version is [`AppError::ShareNewerVersion`]),
    /// asks the link's host for the share's status, then fetches the manifest and checks its
    /// share id, signature and every rule of `shares.md` §6 before anything is shown.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] (not a link), [`AppError::ShareNewerVersion`],
    /// [`AppError::NotFound`] (unknown or wrong link: indistinguishable), [`AppError::ShareGone`]
    /// (`expired` / `revoked`), [`AppError::ShareRemoved`], [`AppError::RateLimited`],
    /// [`AppError::Offline`], [`AppError::Integrity`] (a manifest that does not verify).
    pub async fn open(
        link: &str,
        settings: &ReaderSettings,
        cancel: &tcore_api::CancelToken,
    ) -> AppResult<Self> {
        let link = Link::parse_with(
            link,
            LinkOptions { allow_http_localhost: settings.allow_http_localhost },
        )
        .map_err(|e| format_error(tcore_share::ShareError::Link(e)))?;
        let identity = ClientIdentity::new(settings.platform, &settings.app_version)?;
        let client = PublicShareClient::new(&link.api_base(), &identity)?;
        let keys = link.keys();
        let id_text = link.id.to_base64();
        let token = keys.access_token().to_base64();
        let status = client.status(&id_text, &token, cancel).await.map_err(AppError::from)?;
        let name = ManifestName::parse(&status.manifest).map_err(format_error)?;
        let mut reader = ManifestReader::new(&keys, name);
        let mut stream = client
            .object(
                &id_text,
                &token,
                &status.manifest,
                None,
                tcore_share::manifest::MAX_CIPHERTEXT,
                cancel,
            )
            .await
            .map_err(AppError::from)?;
        while let Some(chunk) = stream.next_chunk(cancel).await.map_err(AppError::from)? {
            reader.push(&chunk).map_err(format_error)?;
        }
        let opened = reader.finish().map_err(format_error)?;
        Ok(Self {
            client,
            keys,
            id_text,
            token,
            status,
            manifest: opened.manifest,
            manifest_oid: name.object_id,
        })
    }

    /// The share id.
    #[must_use]
    pub fn share_id(&self) -> [u8; 16] {
        self.manifest.share_id.0
    }

    /// Photos or files (the manifest's kind, authoritative over the link's letter).
    #[must_use]
    pub fn kind(&self) -> ShareKind {
        ShareKind::from_format(self.manifest.kind)
    }

    /// The title, if any (sender text: display it isolated).
    #[must_use]
    pub fn title(&self) -> Option<String> {
        self.manifest.title.clone()
    }

    /// The expiry the server reported (unix seconds).
    #[must_use]
    pub fn expires_at(&self) -> i64 {
        self.status.expires_at
    }

    /// When the sender created it (informational).
    #[must_use]
    pub fn created(&self) -> u64 {
        self.manifest.created
    }

    /// The items, in display order.
    #[must_use]
    pub fn items(&self) -> Vec<SharedItem> {
        self.manifest
            .items
            .iter()
            .enumerate()
            .map(|(i, it)| {
                let mut objects = Vec::new();
                for (oid, role) in [
                    (it.web, SharedObjectRole::Web),
                    (it.motion, SharedObjectRole::Motion),
                    (it.original, SharedObjectRole::Original),
                    (it.original_motion, SharedObjectRole::OriginalMotion),
                ] {
                    if let Some(e) = oid.and_then(|o| self.manifest.objects.get(&o)) {
                        objects.push(SharedObject {
                            role,
                            size: e.size,
                            mime: e.mime.clone(),
                            inline: tcore_share::names::is_inline_mime(&e.mime),
                        });
                    }
                }
                SharedItem {
                    index: u32::try_from(i).unwrap_or(u32::MAX),
                    item_type: item_type(&it.item_type),
                    name: it.name.clone(),
                    file_name: it.name.as_deref().map(tcore_share::names::sanitize_file_name),
                    parent: it.parent,
                    width: it.w,
                    height: it.h,
                    duration_ms: it.duration_ms,
                    taken: it.taken.clone(),
                    has_thumbnail: it.thumb.is_some(),
                    objects,
                }
            })
            .collect()
    }

    fn object_of(
        &self,
        index: u32,
        role: SharedObjectRole,
    ) -> AppResult<(ObjectRef, &ObjectEntry)> {
        let it = self.manifest.items.get(index as usize).ok_or(AppError::NotFound)?;
        let oid = match role {
            SharedObjectRole::Web => it.web,
            SharedObjectRole::Motion => it.motion,
            SharedObjectRole::Original => it.original,
            SharedObjectRole::OriginalMotion => it.original_motion,
        }
        .ok_or(AppError::NotFound)?;
        let entry = self.manifest.objects.get(&oid).ok_or(AppError::NotFound)?;
        Ok((oid, entry))
    }

    /// The thumbnail of item `index` (JPEG, at most 256 KiB), checked against the manifest's
    /// SHA-256 before it is opened; `None` if the item has none.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`] (no such item), [`AppError::Integrity`], as [`Self::open`].
    pub async fn thumbnail(
        &self,
        index: u32,
        cancel: &tcore_api::CancelToken,
    ) -> AppResult<Option<Zeroizing<Vec<u8>>>> {
        let it = self.manifest.items.get(index as usize).ok_or(AppError::NotFound)?;
        let Some(thumb) = &it.thumb else { return Ok(None) };
        let range = ObjectRange {
            start: thumb.offset,
            end: Some(thumb.offset + u64::from(thumb.length) - 1),
        };
        let name = tcore_share::names::pack_name(thumb.pack);
        let mut stream = self
            .client
            .object(&self.id_text, &self.token, &name, Some(range), u64::from(thumb.length), cancel)
            .await?;
        let mut entry = Vec::with_capacity(thumb.length as usize);
        while let Some(chunk) = stream.next_chunk(cancel).await? {
            entry.extend_from_slice(&chunk);
        }
        let plain =
            tcore_share::thumbs::open_thumb(&self.keys, &self.manifest_oid, index, thumb, &entry)
                .map_err(format_error)?;
        Ok(Some(plain))
    }

    /// Writes the thumbnail of item `index` to `path`; `false` if it has none.
    ///
    /// # Errors
    ///
    /// As [`Self::thumbnail`]; [`AppError::LocalFile`].
    pub async fn thumbnail_to(
        &self,
        index: u32,
        path: &Path,
        cancel: &tcore_api::CancelToken,
    ) -> AppResult<bool> {
        let Some(jpeg) = self.thumbnail(index, cancel).await? else { return Ok(false) };
        tokio::fs::write(path, &*jpeg).await?;
        Ok(true)
    }

    /// Streams object `role` of item `index` to `to` (through `<to>.tdshare-<object>.part`,
    /// renamed when complete): every segment is decrypted block by block, its SHA-256 compared
    /// with the manifest's pin before the next one starts and before the file is complete.
    /// An interrupted fetch resumes at its first incomplete segment. `progress(done, total)`.
    /// Returns the size.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`] (no such object), [`AppError::Integrity`] (a segment differs from
    /// the manifest; nothing is renamed), [`AppError::Cancelled`], [`AppError::LocalFile`], as
    /// [`Self::open`].
    pub async fn fetch(
        &self,
        index: u32,
        role: SharedObjectRole,
        to: &Path,
        progress: Option<Arc<dyn Fn(u64, u64) + Send + Sync>>,
        cancel: &tcore_api::CancelToken,
    ) -> AppResult<u64> {
        let (oid, entry) = self.object_of(index, role)?;
        let layout = entry.layout().map_err(format_error)?;
        let seg_plain = entry.params.segment_size();
        let segments = u32::try_from(entry.segments.len())
            .map_err(|_| AppError::Internal("segments".into()))?;
        let part = part_path(to, &oid);
        let existing = tokio::fs::metadata(&part).await.map_or(0, |m| m.len());
        let resume = u32::try_from((existing / seg_plain).min(u64::from(segments))).unwrap_or(0);
        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&part)
            .await?;
        file.set_len(u64::from(resume) * seg_plain).await?;
        file.seek(std::io::SeekFrom::Start(u64::from(resume) * seg_plain)).await?;
        let mut done = u64::from(resume) * seg_plain;
        for k in resume..segments {
            let r = self
                .fetch_segment(
                    entry,
                    &layout,
                    &oid,
                    k,
                    &mut file,
                    &mut done,
                    progress.as_ref(),
                    entry.size,
                    cancel,
                )
                .await;
            if let Err(e) = r {
                // Nothing of a failed segment stays: a resume starts at its beginning.
                let _ = file.set_len(u64::from(k) * seg_plain).await;
                return Err(e);
            }
        }
        file.flush().await?;
        file.sync_all().await?;
        drop(file);
        if done != entry.size {
            return Err(AppError::Integrity("object size".into()));
        }
        tokio::fs::rename(&part, to).await?;
        Ok(entry.size)
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_segment(
        &self,
        entry: &ObjectEntry,
        layout: &tcore_format::content::ContentLayout,
        oid: &ObjectRef,
        k: u32,
        file: &mut tokio::fs::File,
        done: &mut u64,
        progress: Option<&Arc<dyn Fn(u64, u64) + Send + Sync>>,
        total: u64,
        cancel: &tcore_api::CancelToken,
    ) -> AppResult<()> {
        let len = layout
            .segment_ciphertext_len(k)
            .ok_or_else(|| AppError::Integrity("segment".into()))?;
        let blocks =
            layout.segment_block_count(k).ok_or_else(|| AppError::Integrity("segment".into()))?;
        let name = oid.segment_name(k);
        let mut stream =
            self.client.object(&self.id_text, &self.token, &name, None, len, cancel).await?;
        let header_len = tcore_share::object::SEGMENT_HEADER_LEN;
        let mut hasher = Sha256Hasher::new();
        let mut buf: Vec<u8> = Vec::with_capacity(entry.params.block_size() as usize + 64);
        let mut header: Option<Vec<u8>> = None;
        let mut consumed = 0u64; // ciphertext bytes before `buf`
        let mut block = 0u32;
        let mut received = 0u64;
        loop {
            let chunk = stream.next_chunk(cancel).await?;
            let end = chunk.is_none();
            if let Some(c) = chunk {
                received += c.len() as u64;
                if received > len {
                    return Err(AppError::Integrity(
                        "segment longer than the manifest says".into(),
                    ));
                }
                hasher.update(&c);
                buf.extend_from_slice(&c);
            }
            if header.is_none() && buf.len() >= header_len {
                let h: Vec<u8> = buf.drain(..header_len).collect();
                entry.check_segment_header(k, &h).map_err(format_error)?;
                consumed = header_len as u64;
                header = Some(h);
            }
            if let Some(h) = &header {
                while block < blocks {
                    let range = layout
                        .block_ciphertext_range(k, block)
                        .ok_or_else(|| AppError::Integrity("block".into()))?;
                    let need = usize::try_from(range.end - consumed)
                        .map_err(|_| AppError::Internal("block".into()))?;
                    if buf.len() < need {
                        break;
                    }
                    let ct: Vec<u8> = buf.drain(..need).collect();
                    let plain = entry.decrypt_block(k, h, block, &ct).map_err(format_error)?;
                    file.write_all(&plain).await?;
                    consumed = range.end;
                    *done += plain.len() as u64;
                    block += 1;
                }
                if let Some(p) = progress {
                    p(*done, total);
                }
            }
            if end {
                break;
            }
        }
        if received != len || block != blocks || !buf.is_empty() {
            return Err(AppError::Integrity("segment truncated".into()));
        }
        let pin =
            entry.segments.get(k as usize).ok_or_else(|| AppError::Integrity("segment".into()))?;
        if hasher.finalize() != pin.sha256 {
            return Err(AppError::Integrity("segment differs from the manifest".into()));
        }
        Ok(())
    }

    /// Sends a report about this link to the server's operator (the access token proves the
    /// reporter holds the link; the link's key is never sent unless written into `text`).
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] (category not one of `illegal_content`, `copyright`,
    /// `malware`, `abuse`, `other`; text over 2 000 bytes), [`AppError::RateLimited`],
    /// [`AppError::Offline`].
    pub async fn report(
        &self,
        category: &str,
        text: Option<&str>,
        contact: Option<&str>,
        cancel: &tcore_api::CancelToken,
    ) -> AppResult<()> {
        Ok(self
            .client
            .report(&self.id_text, Some(&self.token), category, text, contact, cancel)
            .await?)
    }
}

/// `<to>.tdshare-<object id>.part`, next to the destination (one per object, so a stale part of
/// another object is never resumed).
fn part_path(to: &Path, oid: &ObjectRef) -> PathBuf {
    let mut name = to.file_name().map(std::ffi::OsStr::to_os_string).unwrap_or_default();
    name.push(format!(".tdshare-{}.part", oid.to_hex()));
    to.with_file_name(name)
}

impl Profile {
    fn share_staging(&self) -> AppResult<PathBuf> {
        let dir = self.directory().join("staging").join("shares");
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    /// Saves a shared photo item to this account's library: its original when the link
    /// includes it, else its rendition (and a Live Photo's video), fetched into the profile's
    /// staging folder and imported with source key `share:<share id hex>:<item>` (importing the
    /// same item again changes nothing). Returns the asset.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] (not a photo item), as [`ShareReader::fetch`] and
    /// [`Profile::import_photo_resource`].
    pub async fn import_shared_photo(
        &self,
        reader: &ShareReader,
        index: u32,
        cancel: &tcore_api::CancelToken,
    ) -> AppResult<NodeId> {
        use tcore_meta::photo::ResourceRole;
        self.ensure_writable()?;
        let item = reader.items().into_iter().nth(index as usize).ok_or(AppError::NotFound)?;
        let has = |r| item.objects.iter().any(|o| o.role == r);
        let (still, video) = match item.item_type {
            SharedItemType::Photo | SharedItemType::Video => (
                if has(SharedObjectRole::Original) {
                    SharedObjectRole::Original
                } else {
                    SharedObjectRole::Web
                },
                None,
            ),
            SharedItemType::Live => {
                if has(SharedObjectRole::Original) {
                    (
                        SharedObjectRole::Original,
                        has(SharedObjectRole::OriginalMotion)
                            .then_some(SharedObjectRole::OriginalMotion),
                    )
                } else {
                    (SharedObjectRole::Web, Some(SharedObjectRole::Motion))
                }
            }
            _ => return Err(AppError::InvalidInput("not a photo item".into())),
        };
        let key = format!("share:{}:{index}", tcore_meta::sealed::id_hex(&reader.share_id()));
        let staging = self.share_staging()?;
        let mut asset = None;
        for (role, resource_role) in
            [(Some(still), ResourceRole::Original), (video, ResourceRole::LiveVideo)]
        {
            let Some(role) = role else { continue };
            let obj = item.objects.iter().find(|o| o.role == role).ok_or(AppError::NotFound)?;
            let tmp = staging.join(format!(
                "{}-{index}-{resource_role:?}.{}",
                tcore_meta::sealed::id_hex(&reader.share_id()),
                super::ext_for_mime(&obj.mime)
            ));
            let fetched = reader.fetch(index, role, &tmp, None, cancel).await;
            let imported = match fetched {
                Ok(_) => {
                    let draft = crate::AssetDraft {
                        source_key: Some(key.clone()),
                        role: Some(resource_role),
                        width: u32::try_from(item.width).unwrap_or(0),
                        height: u32::try_from(item.height).unwrap_or(0),
                        duration_ms: item.duration_ms,
                        ..crate::AssetDraft::default()
                    };
                    self.import_photo_resource(&tmp, draft).await
                }
                Err(e) => Err(e),
            };
            let _ = tokio::fs::remove_file(&tmp).await;
            asset = Some(imported?.0);
        }
        asset.ok_or(AppError::NotFound)
    }

    /// Saves a shared file item into the drive folder `parent` (fetched into the profile's
    /// staging folder, then imported under its sanitised name). Returns the new item.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] (not a file item), as [`ShareReader::fetch`] and
    /// [`Profile::import_file`].
    pub async fn import_shared_file(
        &self,
        reader: &ShareReader,
        index: u32,
        parent: NodeId,
        cancel: &tcore_api::CancelToken,
    ) -> AppResult<NodeId> {
        self.ensure_writable()?;
        let item = reader.items().into_iter().nth(index as usize).ok_or(AppError::NotFound)?;
        if item.item_type != SharedItemType::File {
            return Err(AppError::InvalidInput("not a file item".into()));
        }
        let name = item.file_name.clone().unwrap_or_else(|| "file".into());
        let tmp = self
            .share_staging()?
            .join(format!("{}-{index}", tcore_meta::sealed::id_hex(&reader.share_id())));
        let r = match reader.fetch(index, SharedObjectRole::Original, &tmp, None, cancel).await {
            Ok(_) => self.import_file(parent, &tmp, Some(&name)).await,
            Err(e) => Err(e),
        };
        let _ = tokio::fs::remove_file(&tmp).await;
        r
    }
}
