// SPDX-License-Identifier: Apache-2.0
//! [`Profile::create_share`]: plan the items, write the folder (thumbnail packs, objects, the
//! manifest last), seal the record, register; clean up on refusal and cancellation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use tcore_api::ApiError;
use tcore_crypto::OsRandom;
use tcore_crypto::wrap::unwrap_file_key;
use tcore_meta::db::StateRead;
use tcore_meta::{Content, NodeId, TreeRead, Version};
use tcore_share::manifest::{Item, ItemType, Manifest, ManifestName, ObjectEntry, ObjectRef, Role};
use tcore_share::record::{REF_DRIVE_NODE, REF_PHOTO_ASSET};
use tcore_share::thumbs::{MAX_THUMB_PLAINTEXT, ThumbPacker};
use tcore_share::{ItemRef, Link, ShareKeys, ShareRecord, ShareSecret, ShareSigningKey};
use tcore_store::{BlobStore, Lane};
use zeroize::Zeroizing;

use super::upload::{FolderWriter, PackWriter, Progress, Source, file_digest};
use super::{
    LocalOriginal, OriginalSource, PhotoItemType, PhotoShareInput, RenditionInput, ShareItemInput,
    ShareKind, ShareProgressFn, ShareProgressPhase, ShareRequest, ShareStatus, ShareSummary,
    definite_refusal, folder_path, now_secs, pending,
};
use crate::error::{AppError, AppResult};
use crate::profile::{Profile, Running};

/// Record reference type of an item that is neither a drive node nor a library photo (a local
/// file shared by tDrive without importing it). Readers treat unknown types as opaque (§8).
const REF_LOCAL: u8 = 3;
/// Largest folder depth (§6.3.1).
const MAX_DEPTH: usize = tcore_share::manifest::MAX_FOLDER_DEPTH;

/// Where an object's bytes come from.
enum ObjSource {
    /// A complete local file, encrypted under a fresh key.
    Local { path: PathBuf, recorded: Option<[u8; 32]> },
    /// A library version: segments hard-linked (or copied); a packed one re-encrypted.
    Library { version: Version },
}

struct PlannedObject {
    source: ObjSource,
    mime: String,
    role: Role,
}

impl PlannedObject {
    fn size_hint(&self) -> u64 {
        match &self.source {
            ObjSource::Local { path, .. } => std::fs::metadata(path).map_or(0, |m| m.len()),
            ObjSource::Library { version } => version.size,
        }
    }
}

struct PlannedItem {
    item: Item,
    reference: ItemRef,
    thumb: Option<RenditionInput>,
    /// `web`, `motion`, `original`, `original_motion`.
    objects: [Option<PlannedObject>; 4],
}

fn rendition(r: &RenditionInput) -> PlannedObject {
    PlannedObject {
        source: ObjSource::Local { path: r.path.clone(), recorded: r.sha256 },
        mime: super::clean_mime(&r.mime),
        role: Role::Rendition,
    }
}

fn local_original(l: &LocalOriginal) -> PlannedObject {
    PlannedObject {
        source: ObjSource::Local { path: l.path.clone(), recorded: None },
        mime: super::clean_mime(&l.mime),
        role: Role::Original,
    }
}

/// `YYYY-MM-DDTHH:MM:SS` with plausible fields (as the manifest parser checks).
fn valid_taken(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 19
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return false;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        b[r].iter().try_fold(0u32, |n, &c| c.is_ascii_digit().then(|| n * 10 + u32::from(c - b'0')))
    };
    matches!(
        (num(0..4), num(5..7), num(8..10), num(11..13), num(14..16), num(17..19)),
        (Some(_), Some(1..=12), Some(1..=31), Some(0..=23), Some(0..=59), Some(0..=59))
    )
}

/// A name the manifest accepts, made unique in its folder (ASCII case folded, §6.3.1).
fn unique_name(name: &str, taken: &mut BTreeSet<String>) -> String {
    let base = if tcore_share::names::valid_name(name) {
        name.to_owned()
    } else {
        tcore_share::names::sanitize_file_name(name)
    };
    let mut candidate = base.clone();
    let mut n = 2u32;
    while taken.contains(&candidate.to_ascii_lowercase()) {
        let (stem, ext) = match base.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() => (s.to_owned(), format!(".{e}")),
            _ => (base.clone(), String::new()),
        };
        candidate = format!("{stem} ({n}){ext}");
        n += 1;
    }
    taken.insert(candidate.to_ascii_lowercase());
    candidate
}

/// The full link: `<public_url>/<letter>/<id>#<secret>`.
pub(crate) fn link_url(
    public_url: &str,
    kind: tcore_share::Kind,
    id: tcore_share::ShareId,
    secret: &ShareSecret,
) -> AppResult<Zeroizing<String>> {
    let (insecure, host) = if let Some(h) = public_url.strip_prefix("https://") {
        (false, h)
    } else if let Some(h) = public_url.strip_prefix("http://")
        // §2: plain http only for a development share host on localhost.
        && (h.trim_end_matches('/') == "localhost" || h.starts_with("localhost:"))
    {
        (true, h)
    } else {
        return Err(AppError::ServerMisbehaved("share host".into()));
    };
    let mut link = Link::new(kind, host.trim_end_matches('/'), id, secret);
    link.insecure = insecure;
    Ok(link.to_url())
}

impl Profile {
    /// Creates a share link (`docs/format/shares.md` §9.1): writes the encrypted folder on the
    /// storage — thumbnails, renditions and local files under fresh keys, library originals as
    /// hard links of their verified segments, the signed manifest last — and registers it.
    /// Returns the link only after the server accepted it.
    ///
    /// `progress` gets the phases in order and byte progress that never goes backwards.
    /// Cancelling `cancel` stops the upload, deletes the folder and fails with
    /// [`AppError::Cancelled`]; a cancellation during the (short) registration revokes the
    /// registered link before returning. A dropped future leaves the id pending; the next
    /// reconciliation deletes the folder.
    ///
    /// # Errors
    ///
    /// [`AppError::SharesUnsupported`], [`AppError::ShareRefused`] (with the server's code:
    /// `share_reader_not_verified`, `too_many_shares`, `sharing_blocked`, `invalid_request`, …),
    /// [`AppError::InvalidInput`] (no items, more than 1 000, a title over 200 bytes, an item
    /// that does not fit the kind), [`AppError::Rejected`] (a drive file still uploading, an
    /// original not in the library), [`AppError::RateLimited`], [`AppError::Offline`],
    /// [`AppError::LocalFile`] (a file changed while it was shared), storage errors,
    /// [`AppError::Cancelled`].
    #[allow(clippy::too_many_lines, reason = "one linear sequence of §9.1, with its clean-ups")]
    pub async fn create_share(
        &self,
        request: ShareRequest,
        progress: Option<ShareProgressFn>,
        cancel: &tcore_api::CancelToken,
    ) -> AppResult<ShareSummary> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let (account, _) = self.identity().ok_or(AppError::NotSignedIn)?;
        let api = self.inner.api.clone();
        let call = tcore_api::CancelToken::new();
        if let Some(p) = &progress {
            p(super::ShareProgress {
                phase: ShareProgressPhase::Preparing,
                completed_bytes: 0,
                total_bytes: 0,
            });
        }
        let meta = api.server_meta(&call).await?;
        let shares = meta.shares.ok_or(AppError::SharesUnsupported)?;
        match api.share_reader(&call).await.map_err(super::owner_error)? {
            Some(reader) if reader.verified_at.is_some() => {}
            _ => return Err(AppError::ShareRefused { code: "share_reader_not_verified".into() }),
        }
        let now = now_secs();
        let max_expiry = now + u64::from(shares.max_lifetime_days) * 86_400;
        if request.expires_at <= now || request.expires_at > max_expiry {
            return Err(AppError::InvalidInput("expiry outside the server's allowed range".into()));
        }
        let _ = self.reconcile_pending().await;
        let (items, title) = self.plan(&r, &request)?;
        let originals = items.iter().any(|i| i.objects[2].is_some() || i.objects[3].is_some());
        cancel.check().map_err(|_| AppError::Cancelled)?;

        // Keys.
        let mut rng = OsRandom;
        let err = |e: tcore_share::ShareError| AppError::Internal(e.to_string());
        let secret = ShareSecret::generate(&mut rng).map_err(err)?;
        let signing = ShareSigningKey::generate(&mut rng).map_err(err)?;
        let share_id = signing.share_id();
        let manifest_oid = tcore_crypto::ObjectId(
            tcore_crypto::rng::random_array(&mut rng)
                .map_err(|e| AppError::Internal(e.to_string()))?,
        );
        let keys = ShareKeys::new(&secret, share_id);
        let folder = folder_path(share_id.as_bytes())?;

        let total: u64 = items
            .iter()
            .flat_map(|i| i.objects.iter().flatten())
            .map(PlannedObject::size_hint)
            .sum();
        let progress = Progress::new(total, progress);
        let dir = self.directory().to_path_buf();
        pending::mark_used(&dir);
        pending::add(&dir, share_id.as_bytes(), now)?;
        // Reconciliation must not delete this folder while it is being written.
        let _in_flight = pending::begin(share_id.as_bytes());

        let written = self
            .write_folder(
                &r,
                &items,
                &keys,
                &signing,
                &secret,
                manifest_oid,
                request.kind,
                title.clone(),
                now,
                &progress,
                cancel,
                &folder,
            )
            .await;
        let manifest_name = match written {
            Ok(name) => name,
            Err(e) => {
                self.drop_folder(&r.store, share_id.as_bytes()).await;
                return Err(e);
            }
        };

        // Seal the record and register (not interrupted by `cancel`: it is short and its
        // outcome must be known).
        progress.phase(ShareProgressPhase::Registering);
        let mk = self.inner.master_key()?;
        let record = ShareRecord {
            secret: ShareSecret::from_bytes(*secret.expose_secret()),
            signing: ShareSigningKey::from_seed(*signing.expose_seed()),
            kind: request.kind.format(),
            originals,
            created: now,
            requested_expiry: request.expires_at,
            manifest_object_id: manifest_oid,
            title: title.clone().unwrap_or_default(),
            refs: items.iter().map(|i| i.reference).collect(),
        };
        let sealed = record.seal(&mk.metadata_key(), &account, 1, &mut rng).map_err(err)?;
        let new = tcore_api::NewShare {
            share_id: share_id.0,
            public_key: signing.public_key(),
            kind: request.kind.api(),
            access_hash: keys.access_token().hash(),
            expires_at: i64::try_from(request.expires_at)
                .map_err(|_| AppError::InvalidInput("expiry".into()))?,
            manifest_name,
            record: sealed,
        };
        let registered = match api.create_share(&new, &call).await {
            Ok(reg) => reg,
            Err(e) if definite_refusal(&e) => {
                self.drop_folder(&r.store, share_id.as_bytes()).await;
                return Err(super::owner_error(e));
            }
            Err(e @ (ApiError::RateLimited { .. } | ApiError::TooManyShares { .. })) => {
                // A 429 is answered before anything is stored; confirm with the list, then
                // delete (§9.1: only after a definite refusal or the list).
                if let Ok(list) = api.list_all_shares(&call).await
                    && !list.iter().any(|s| s.share_id == share_id.0)
                {
                    self.drop_folder(&r.store, share_id.as_bytes()).await;
                }
                return Err(super::refusal(e));
            }
            // No answer: the share may be registered. The folder stays, the id stays pending.
            Err(e) => return Err(super::refusal(e)),
        };
        let _ = pending::remove(&dir, share_id.as_bytes());
        if cancel.is_cancelled() {
            // The folder goes only once the server stopped serving the link; otherwise the
            // link stays listed and working (revocable from the list) rather than broken.
            // The cleanup deletes the folder of a revoked link later anyway.
            if api.revoke_share(&share_id.0, &call).await.is_ok() {
                self.drop_folder(&r.store, share_id.as_bytes()).await;
            }
            return Err(AppError::Cancelled);
        }
        Ok(ShareSummary {
            id: share_id.0,
            url: link_url(&shares.public_url, request.kind.format(), share_id, &secret)?,
            kind: request.kind,
            title,
            item_count: u32::try_from(items.len()).unwrap_or(u32::MAX),
            includes_originals: originals,
            created_at: registered.created_at,
            expires_at: registered.expires_at,
            status: ShareStatus::Active,
            record_version: 1,
            item_refs: super::drive_node_refs(&record.refs),
        })
    }

    /// Deletes a share's folder and, once it is gone, forgets the pending id.
    pub(crate) async fn drop_folder(&self, store: &Arc<dyn BlobStore>, id: &[u8; 16]) {
        let Ok(folder) = folder_path(id) else { return };
        if tcore_store::delete_tree(store.as_ref(), Lane::Bulk, &folder).await.is_ok() {
            let _ = pending::remove(self.directory(), id);
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn write_folder(
        &self,
        r: &Running,
        items: &[PlannedItem],
        keys: &ShareKeys,
        signing: &ShareSigningKey,
        secret: &ShareSecret,
        manifest_oid: tcore_crypto::ObjectId,
        kind: ShareKind,
        title: Option<String>,
        now: u64,
        progress: &Progress,
        cancel: &tcore_api::CancelToken,
        folder: &tcore_store::BlobPath,
    ) -> AppResult<String> {
        let mut rng = OsRandom;
        r.store.create_dir_all(Lane::Bulk, folder).await?;
        let w = FolderWriter {
            store: &r.store,
            folder: folder.clone(),
            progress,
            cancel,
            params: tcore_format::content::ContentParams::V1,
        };
        progress.phase(ShareProgressPhase::Uploading);

        // Thumbnail packs first (one writer at a time).
        let mut manifest_items: Vec<Item> = items.iter().map(|i| i.item.clone()).collect();
        let mut packer = ThumbPacker::new(keys, manifest_oid);
        let mut packs = PackWriter::new();
        for (i, planned) in items.iter().enumerate() {
            let Some(t) = &planned.thumb else { continue };
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let len = tokio::fs::metadata(&t.path).await?.len();
            if len == 0 || len > MAX_THUMB_PLAINTEXT as u64 {
                return Err(AppError::InvalidInput("thumbnail larger than 256 KiB".into()));
            }
            let jpeg = Zeroizing::new(tokio::fs::read(&t.path).await?);
            if let Some(expected) = t.sha256
                && tcore_crypto::hash::sha256(&[&jpeg]) != expected
            {
                return Err(AppError::LocalFile("the thumbnail changed".into()));
            }
            let index = u32::try_from(i).map_err(|_| AppError::Internal("index".into()))?;
            let append = packer
                .add(index, &jpeg, &mut rng)
                .map_err(|e| AppError::InvalidInput(e.to_string()))?;
            manifest_items[i].thumb = Some(append.thumb);
            packs.add(&w, append).await?;
        }
        packs.close(&w).await?;

        // Objects.
        let mut objects: BTreeMap<ObjectRef, ObjectEntry> = BTreeMap::new();
        for (i, planned) in items.iter().enumerate() {
            for (slot, obj) in planned.objects.iter().enumerate() {
                let Some(obj) = obj else { continue };
                if cancel.is_cancelled() {
                    return Err(AppError::Cancelled);
                }
                let base = w.done();
                let (oid, entry) = self.write_object(r, &w, obj, base).await?;
                let target = &mut manifest_items[i];
                match slot {
                    0 => target.web = Some(oid),
                    1 => target.motion = Some(oid),
                    2 => target.original = Some(oid),
                    _ => target.original_motion = Some(oid),
                }
                objects.insert(oid, entry);
            }
        }

        // The manifest, last.
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let manifest = Manifest {
            share_id: signing.share_id(),
            rev: 1,
            kind: kind.format(),
            title,
            created: now,
            items: manifest_items,
            objects,
        };
        manifest.validate().map_err(|e| AppError::InvalidInput(format!("link: {e}")))?;
        let name = ManifestName::first(manifest_oid);
        let sealed =
            tcore_share::manifest::seal_manifest(signing, secret, &name, &manifest, &mut rng)
                .map_err(|e| AppError::InvalidInput(format!("link: {e}")))?;
        w.put(&name.to_name(), sealed.bytes).await?;
        Ok(name.to_name())
    }

    async fn write_object(
        &self,
        r: &Running,
        w: &FolderWriter<'_>,
        obj: &PlannedObject,
        base: u64,
    ) -> AppResult<(ObjectRef, ObjectEntry)> {
        match &obj.source {
            ObjSource::Local { path, recorded } => {
                let (recorded, size) = match recorded {
                    Some(h) => (*h, tokio::fs::metadata(path).await?.len()),
                    None => file_digest(path).await?,
                };
                w.encrypt_object(Source::File(path), recorded, size, &obj.mime, obj.role, base)
                    .await
            }
            ObjSource::Library { version } => {
                let key = unwrap_file_key(&r.collection, &version.id, &version.key.wrapped)
                    .map_err(|e| AppError::Integrity(format!("file key: {e}")))?;
                match &version.content {
                    Content::Segments { .. } => {
                        w.link_version(version, key, &obj.mime, obj.role, base).await
                    }
                    Content::Packed { pack, offset, length } => {
                        // A small file: decrypt its pack entry (never hard-link a pack, §5.1)
                        // and encrypt it as a new object under a fresh key.
                        let path =
                            tcore_store::BlobPath::new(tcore_meta::sealed::pack_blob_path(*pack))
                                .map_err(|e| AppError::Internal(e.to_string()))?;
                        let entry = r
                            .store
                            .read_range(
                                Lane::Bulk,
                                &path,
                                tcore_store::ByteRange::new(*offset, u64::from(*length)),
                            )
                            .await?;
                        let plain = Zeroizing::new(
                            tcore_format::pack::open_entry(
                                &key,
                                &tcore_crypto::ObjectId(version.id.0),
                                &entry,
                            )
                            .map_err(|e| AppError::Integrity(e.to_string()))?,
                        );
                        if plain.len() as u64 != version.size {
                            return Err(AppError::Integrity("packed file size".into()));
                        }
                        let digest = tcore_crypto::hash::sha256(&[&plain]);
                        w.encrypt_object(
                            Source::Memory(&plain),
                            digest,
                            version.size,
                            &obj.mime,
                            obj.role,
                            base,
                        )
                        .await
                    }
                }
            }
        }
    }

    /// The head version of a drive file if it is in the verified tree with every blob on the
    /// storage (only such a version may be hard-linked, §5.1).
    fn confirmed_version(r: &Running, node: NodeId) -> AppResult<Version> {
        let entry = r.read(|c| c.local_node(node))?.ok_or(AppError::NotFound)?;
        let head = entry.head.ok_or_else(|| AppError::InvalidInput("not a file".into()))?;
        let found = r.read(|c| -> AppResult<Option<Version>> {
            let tree = tcore_meta::db::SqlTree::new(c, None);
            Ok(tree.versions(node)?.into_iter().map(|v| v.version).find(|v| v.id == head))
        })?;
        let v = found.ok_or_else(|| AppError::Rejected("the file is still uploading".into()))?;
        if let Content::Segments { segments, .. } = &v.content
            && segments.iter().any(|s| s.sha256 == [0; 32])
        {
            return Err(AppError::Rejected("the file is still uploading".into()));
        }
        Ok(v)
    }

    /// A library original of a photo (role `Original`, or `LiveVideo` for the paired video), if it
    /// is uploaded and verified.
    fn library_original(
        &self,
        r: &Running,
        asset: NodeId,
        motion: bool,
    ) -> Option<(Version, Option<String>)> {
        let detail = self.photo_asset(asset).ok()?;
        let role = if motion {
            tcore_meta::photo::ResourceRole::LiveVideo
        } else {
            tcore_meta::photo::ResourceRole::Original
        };
        let res = detail.resources.iter().find(|x| x.role == role && x.uploaded)?;
        let v = Self::confirmed_version(r, res.id).ok()?;
        Some((v, res.uti.clone()))
    }

    fn photo_original(
        &self,
        r: &Running,
        asset: Option<NodeId>,
        source: &OriginalSource,
        motion: bool,
    ) -> AppResult<PlannedObject> {
        let library = |asset: Option<NodeId>| {
            asset.and_then(|a| self.library_original(r, a, motion)).map(|(version, uti)| {
                PlannedObject {
                    mime: super::mime_for_uti(uti.as_deref())
                        .unwrap_or("application/octet-stream")
                        .to_owned(),
                    source: ObjSource::Library { version },
                    role: Role::Original,
                }
            })
        };
        match source {
            OriginalSource::Library => library(asset)
                .ok_or_else(|| AppError::Rejected("the original is not in the library yet".into())),
            OriginalSource::Local(l) => Ok(local_original(l)),
            OriginalSource::LibraryOrLocal(l) => {
                Ok(library(asset).unwrap_or_else(|| local_original(l)))
            }
        }
    }

    fn plan_photo(&self, r: &Running, p: &PhotoShareInput) -> AppResult<PlannedItem> {
        let item_type = match p.item_type {
            PhotoItemType::Photo => ItemType::Photo,
            PhotoItemType::Video => ItemType::Video,
            PhotoItemType::Live => ItemType::Live,
        };
        let mut item = Item::new(item_type);
        item.w = u64::from(p.width);
        item.h = u64::from(p.height);
        item.duration_ms =
            if matches!(p.item_type, PhotoItemType::Photo) { 0 } else { p.duration_ms };
        item.taken = p.taken.clone().filter(|t| valid_taken(t));
        let asset =
            p.asset.or_else(|| p.source_key.as_deref().map(tcore_meta::photo::asset_for_source));
        let motion = match (p.item_type, &p.motion) {
            (PhotoItemType::Live, Some(m)) => Some(rendition(m)),
            (PhotoItemType::Live, None) => {
                return Err(AppError::InvalidInput("a Live Photo needs its motion".into()));
            }
            _ => None,
        };
        let original =
            p.original.as_ref().map(|o| self.photo_original(r, asset, o, false)).transpose()?;
        let original_motion = match (&original, p.item_type, &p.original_motion) {
            (Some(_), PhotoItemType::Live, Some(o)) => {
                Some(self.photo_original(r, asset, o, true)?)
            }
            _ => None,
        };
        if let Some(o) = &original {
            let name = p
                .name
                .clone()
                .filter(|n| tcore_share::names::valid_name(n))
                .unwrap_or_else(|| format!("photo.{}", super::ext_for_mime(&o.mime)));
            item.name = Some(name);
        }
        let reference = ItemRef {
            ref_type: REF_PHOTO_ASSET,
            // Neither an asset nor a source key: a random reference (the sender's devices
            // cannot match it to a photo, which they could not anyway).
            id: match asset {
                Some(a) => a.0,
                None => tcore_crypto::rng::random_array(&mut OsRandom)
                    .map_err(|e| AppError::Internal(e.to_string()))?,
            },
        };
        Ok(PlannedItem {
            item,
            reference,
            thumb: p.thumbnail.clone(),
            objects: [Some(rendition(&p.web)), motion, original, original_motion],
        })
    }

    fn plan_file(
        r: &Running,
        node: NodeId,
        name: String,
        parent: Option<u32>,
    ) -> AppResult<PlannedItem> {
        let version = Self::confirmed_version(r, node)?;
        let mut item = Item::new(ItemType::File);
        item.parent = parent;
        let mime = super::mime_for_name(&name).to_owned();
        item.name = Some(name);
        Ok(PlannedItem {
            item,
            reference: ItemRef { ref_type: REF_DRIVE_NODE, id: node.0 },
            thumb: None,
            objects: [
                None,
                None,
                Some(PlannedObject {
                    source: ObjSource::Library { version },
                    mime,
                    role: Role::Original,
                }),
                None,
            ],
        })
    }

    /// Appends `folder`'s children (and their subtrees, folders before their contents) under
    /// `parent`.
    fn plan_tree(
        &self,
        r: &Running,
        folder: NodeId,
        parent: Option<u32>,
        depth: usize,
        out: &mut Vec<PlannedItem>,
    ) -> AppResult<()> {
        let page = self.list(folder, crate::tree::ListOptions::default())?;
        let mut names = BTreeSet::new();
        let mut subfolders = Vec::new();
        for e in page.entries {
            if e.trashed {
                continue;
            }
            if out.len() >= tcore_share::manifest::MAX_ITEMS {
                return Err(AppError::InvalidInput("more than 1 000 items".into()));
            }
            let name = unique_name(&e.name, &mut names);
            match e.kind {
                crate::tree::EntryKind::File => out.push(Self::plan_file(r, e.id, name, parent)?),
                crate::tree::EntryKind::Folder => {
                    if depth + 1 > MAX_DEPTH {
                        return Err(AppError::InvalidInput("folders nested too deep".into()));
                    }
                    let mut item = Item::new(ItemType::Folder);
                    item.name = Some(name);
                    item.parent = parent;
                    let index =
                        u32::try_from(out.len()).map_err(|_| AppError::Internal("index".into()))?;
                    out.push(PlannedItem {
                        item,
                        reference: ItemRef { ref_type: REF_DRIVE_NODE, id: e.id.0 },
                        thumb: None,
                        objects: [None, None, None, None],
                    });
                    subfolders.push((e.id, index));
                }
            }
        }
        for (id, index) in subfolders {
            self.plan_tree(r, id, Some(index), depth + 1, out)?;
        }
        Ok(())
    }

    /// Expands the request into manifest items (folders before contents) and the title.
    fn plan(
        &self,
        r: &Running,
        request: &ShareRequest,
    ) -> AppResult<(Vec<PlannedItem>, Option<String>)> {
        let mut title =
            request.title.as_deref().map(str::trim).filter(|t| !t.is_empty()).map(str::to_owned);
        if title.as_ref().is_some_and(|t| t.len() > tcore_share::manifest::MAX_TITLE) {
            return Err(AppError::InvalidInput("title longer than 200 bytes".into()));
        }
        let mut out: Vec<PlannedItem> = Vec::new();
        let mut root_names = BTreeSet::new();
        for input in &request.items {
            match (request.kind, input) {
                (ShareKind::Photos, ShareItemInput::Photo(p)) => out.push(self.plan_photo(r, p)?),
                (ShareKind::Files, ShareItemInput::DriveNode { node }) => {
                    let e = self.item(*node)?;
                    let name = unique_name(&e.name, &mut root_names);
                    match e.kind {
                        crate::tree::EntryKind::File => {
                            out.push(Self::plan_file(r, *node, name, None)?);
                        }
                        crate::tree::EntryKind::Folder => {
                            let mut item = Item::new(ItemType::Folder);
                            item.name = Some(name);
                            let index = u32::try_from(out.len())
                                .map_err(|_| AppError::Internal("index".into()))?;
                            out.push(PlannedItem {
                                item,
                                reference: ItemRef { ref_type: REF_DRIVE_NODE, id: node.0 },
                                thumb: None,
                                objects: [None, None, None, None],
                            });
                            self.plan_tree(r, *node, Some(index), 1, &mut out)?;
                        }
                    }
                }
                (ShareKind::Files, ShareItemInput::DriveFolderContents { node }) => {
                    let e = self.item(*node)?;
                    if e.kind != crate::tree::EntryKind::Folder {
                        return Err(AppError::InvalidInput("not a folder".into()));
                    }
                    if title.is_none() && e.name.len() <= tcore_share::manifest::MAX_TITLE {
                        title = Some(e.name.clone());
                    }
                    self.plan_tree(r, *node, None, 0, &mut out)?;
                }
                (ShareKind::Files, ShareItemInput::LocalFile { path, name, mime, thumbnail }) => {
                    let name = unique_name(name, &mut root_names);
                    let mut item = Item::new(ItemType::File);
                    let mime = super::clean_mime(
                        mime.as_deref().unwrap_or_else(|| super::mime_for_name(&name)),
                    );
                    item.name = Some(name);
                    out.push(PlannedItem {
                        item,
                        reference: ItemRef { ref_type: REF_LOCAL, id: [0; 16] },
                        thumb: thumbnail.clone(),
                        objects: [
                            None,
                            None,
                            Some(PlannedObject {
                                source: ObjSource::Local { path: path.clone(), recorded: None },
                                mime,
                                role: Role::Original,
                            }),
                            None,
                        ],
                    });
                }
                _ => {
                    return Err(AppError::InvalidInput(
                        "an item does not fit the link's kind".into(),
                    ));
                }
            }
            if out.len() > tcore_share::manifest::MAX_ITEMS {
                return Err(AppError::InvalidInput("more than 1 000 items".into()));
            }
        }
        if out.is_empty() {
            return Err(AppError::InvalidInput("nothing to share".into()));
        }
        Ok((out, title))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_per_folder_ignoring_ascii_case() {
        let mut taken = BTreeSet::new();
        assert_eq!(unique_name("a.txt", &mut taken), "a.txt");
        assert_eq!(unique_name("A.TXT", &mut taken), "A (2).TXT");
        assert_eq!(unique_name("a.txt", &mut taken), "a (3).txt");
        assert_eq!(unique_name("..", &mut taken), "_");
        assert_eq!(unique_name("x/y", &mut taken), "x_y");
        assert_eq!(unique_name("noext", &mut taken), "noext");
        assert_eq!(unique_name("NOEXT", &mut taken), "NOEXT (2)");
    }

    #[test]
    fn capture_times() {
        assert!(valid_taken("2026-07-14T18:03:22"));
        assert!(!valid_taken("2026-13-14T18:03:22"));
        assert!(!valid_taken("2026-07-14 18:03:22"));
        assert!(!valid_taken("2026-07-14T18:03:22Z"));
    }

    #[test]
    fn links_from_the_public_url() {
        let secret = ShareSecret::from_bytes([1; 32]);
        let id = tcore_share::ShareId([2; 16]);
        let url =
            link_url("https://share.tydrive.eu", tcore_share::Kind::Photos, id, &secret).unwrap();
        assert!(url.starts_with("https://share.tydrive.eu/p/"));
        let parsed = Link::parse(&url).unwrap();
        assert_eq!(parsed.id, id);
        let dev = link_url("http://localhost:8092", tcore_share::Kind::Files, id, &secret).unwrap();
        let parsed =
            Link::parse_with(&dev, tcore_share::LinkOptions { allow_http_localhost: true })
                .unwrap();
        assert_eq!((parsed.kind, parsed.insecure), (tcore_share::Kind::Files, true));
        assert!(link_url("ftp://x", tcore_share::Kind::Files, id, &secret).is_err());
        // Plain http only for localhost (§2).
        assert!(
            link_url("http://share.tydrive.eu", tcore_share::Kind::Files, id, &secret).is_err()
        );
        assert!(link_url("http://localhost.evil", tcore_share::Kind::Files, id, &secret).is_err());
    }
}
