// SPDX-License-Identifier: Apache-2.0
//! The photo library on the profile: adoption of gateway uploads, the timeline, asset edits,
//! albums and the "encrypted on device" upload format (`docs/format/photos.md`).
//!
//! # Adoption
//!
//! A gateway upload sits in the inbox on the box as `<name>.env` + `<name>.s<k>` (Automatic:
//! sealed on receipt) or `<name>.blob` (Encrypted on device: an envelope followed by the
//! segments, [`seal_resource`]). Adoption, per inbox name, every step re-derived from durable
//! state so a crash anywhere repeats at most one step:
//!
//! 1. record the request (`p_adoption`, state `PENDING`);
//! 2. hash every blob **on the box** (`sha256sum`) and compare with the uploader's digest;
//! 3. stream: read the envelope, open the file key with the account identity key, decrypt
//!    the segments block by block into a private staged copy (bounded memory: one read
//!    buffer and one block), hashing the plaintext (`STAGED`);
//! 4. submit, in one batch, the library roots (if missing), the asset folder and its facts,
//!    and the resource file — **re-encrypted under a new file key** by the normal engine
//!    path — with ids derived from the inbox name (`SUBMITTED`);
//! 5. once the resource is in the verified tree (`ACCEPTED`), delete the inbox blobs and tell
//!    the server to forget the upload (`DONE`).
//!
//! **Duplicates.** Between 3 and 4, once the plaintext digest is known: an original whose
//! asset does not exist yet and whose digest is the original of another asset out of the trash
//! (the same photo imported directly, or uploaded under another source key) is *resolved* to
//! that asset — nothing is created, the record points at the existing asset and resource and
//! continues at 5 once that resource is in the verified tree. The other parts of such a photo
//! (the paired video of a Live Photo, an edit) follow their original: a part the existing asset
//! already holds is resolved the same way, any other is attached to the existing asset.
//!
//! Two devices racing derive the same asset and resource ids; the later creates are duplicate
//! no-ops in the log, so exactly one item results. A device deletes inbox blobs only after the
//! resource is in its verified tree, whoever created it; it never touches another device's
//! blobs (those are referenced by the log, and the loser's own unreferenced blobs are ordinary
//! garbage for GC).

#![allow(clippy::single_match_else, reason = "the failure arms clean up before they return")]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tcore_api::{GatewayUpload, UploadId, UploadMode, UploadState};
use tcore_crypto::rng::OsRandom;
use tcore_format::content::{ContentParams, StreamDecryptor};
use tcore_format::upload::ENVELOPE_LEN;
use tcore_meta::codec::{Reader, Writer};
use tcore_meta::db::photo::{
    self as pdb, AdoptionRow, IndexRow, Scale, Section, TimelineFilter, adoption_state as st,
};
use tcore_meta::db::{SqlTree, StateRead};
use tcore_meta::photo::{
    self, ALBUMS_NAME, ALBUMS_ROOT, AssetFacts, CaptureTime, K_ALBUM, K_ASSET, K_CAPTION,
    K_FAVORITE, K_HIDDEN, K_KEYWORDS, K_NAME, K_ORDER, K_RESOURCE, K_TIME, LIBRARY_NAME,
    LIBRARY_ROOT, ResourceInfo, ResourceRole, TimeSource,
};
use tcore_meta::{NodeId, TreeOp, TreeRead};
use tcore_store::{BlobPath, ByteRange, Lane, StoreError};
use tcore_sync::{FileContent, Intent};

use super::{Profile, Running};
use crate::error::{AppError, AppResult};

mod album_cover;
mod album_hide;
mod album_nest;
pub(crate) mod location_backfill;
pub(crate) mod understanding;

/// Read size when streaming inbox blobs (bounded memory).
const READ_CHUNK: u64 = 4 << 20;

/// What the uploading device knows about the photo a resource belongs to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssetDraft {
    /// Stable identifier of the photo on its source (for example the photo-library
    /// identifier): every resource of one photo lands in one asset. `None`: one asset per
    /// upload.
    pub source_key: Option<String>,
    /// The resource's role.
    pub role: Option<ResourceRole>,
    /// Capture time, if known.
    pub capture: Option<CaptureTime>,
    /// Kind flags (`tcore_meta::photo::kind`).
    pub kind: u32,
    /// Pixel width.
    pub width: u32,
    /// Pixel height.
    pub height: u32,
    /// Video duration (ms).
    pub duration_ms: u64,
    /// Favourite at upload.
    pub favorite: bool,
    /// Uniform type identifier.
    pub uti: Option<String>,
    /// Hidden on its source (the photo library's Hidden album): the asset is created hidden
    /// (`p.hidden`), out of the timeline. Applies only when the resource creates the asset; an
    /// asset that exists keeps what the person set in the library.
    pub hidden: bool,
}

impl AssetDraft {
    /// Whether this carries what the uploading device knew about the photo, rather than the
    /// stand-in for an upload found without a record ([`AdoptionRequest::from_listing`]: no
    /// source key, no role, no size, dated by the upload).
    #[must_use]
    pub fn has_facts(&self) -> bool {
        self.source_key.is_some()
            || self.role.is_some()
            || self.width > 0
            || self.height > 0
            || self.capture.is_some_and(|c| c.source != TimeSource::Upload)
    }
}

/// What a device asks the core to adopt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdoptionRequest {
    /// Inbox name of the upload (`TDrive-Upload-Name`, 32 hex digits).
    pub name: [u8; 16],
    /// Gateway upload id, if known.
    pub upload_id: Option<UploadId>,
    /// Mode of the upload.
    pub mode: UploadMode,
    /// The uploader's digest (`TDrive-Upload-Sha256`: SHA-256 over the blobs' SHA-256 values,
    /// a single blob's own hash). `None` only for uploads this device found without a record
    /// (then the server's listing is used).
    pub expected_digest: Option<[u8; 32]>,
    /// Blob count from the result headers, if known.
    pub expected_blobs: Option<u32>,
    /// Plaintext bytes the gateway received (Automatic mode), if known.
    pub expected_plaintext: Option<u64>,
    /// The photo.
    pub asset: AssetDraft,
}

/// The core's answer to an adoption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdoptionOutcome {
    /// Hashed on the box, matched, part of the verified library, inbox cleaned and the server
    /// told: the resource is backed up and verified.
    Verified {
        /// The asset.
        asset: NodeId,
        /// The resource.
        resource: NodeId,
    },
    /// In progress (uploading the re-encrypted copy, waiting for the log, storage offline …);
    /// call again later. The string is a stage code.
    Pending(String),
    /// Refused: something did not match (a sanitised code).
    Mismatch(String),
    /// Cannot be adopted by this device (for example the inbox is on another storage account).
    Unsupported(String),
}

/// Per-upload state for the backup screens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdoptionStatus {
    /// Inbox name.
    pub name: [u8; 16],
    /// Upload id, if known.
    pub upload_id: Option<UploadId>,
    /// `pending`, `staged`, `submitted`, `accepted`, `verified` or `failed`.
    pub state: &'static str,
    /// The asset.
    pub asset: NodeId,
    /// The resource.
    pub resource: NodeId,
    /// Failure code.
    pub error: Option<String>,
}

const fn state_name(s: u8) -> &'static str {
    match s {
        st::STAGED => "staged",
        st::SUBMITTED => "submitted",
        st::ACCEPTED => "accepted",
        st::DONE => "verified",
        st::FAILED => "failed",
        _ => "pending",
    }
}

fn mode_code(m: UploadMode) -> u8 {
    match m {
        UploadMode::SealOnReceipt => 1,
        UploadMode::Ciphertext => 2,
    }
}

impl AdoptionRequest {
    /// Record version 2 appends the hidden flag; version 1 records (written before it) decode as
    /// not hidden.
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(2);
        w.raw(&self.name);
        opt_raw(&mut w, self.upload_id.as_ref().map(|u| u.0.as_slice()));
        w.u8(mode_code(self.mode));
        opt_raw(&mut w, self.expected_digest.as_ref().map(<[u8; 32]>::as_slice));
        match self.expected_blobs {
            Some(n) => {
                w.u8(1);
                w.u32(n);
            }
            None => w.u8(0),
        }
        match self.expected_plaintext {
            Some(n) => {
                w.u8(1);
                w.u64(n);
            }
            None => w.u8(0),
        }
        let a = &self.asset;
        match &a.source_key {
            Some(s) => {
                w.u8(1);
                w.str(s);
            }
            None => w.u8(0),
        }
        w.u8(a.role.map_or(0xff, |r| r as u8));
        match &a.capture {
            Some(c) => {
                w.u8(1);
                w.bytes(&c.encode());
            }
            None => w.u8(0),
        }
        w.u32(a.kind);
        w.u32(a.width);
        w.u32(a.height);
        w.u64(a.duration_ms);
        w.bool(a.favorite);
        match &a.uti {
            Some(s) => {
                w.u8(1);
                w.str(s);
            }
            None => w.u8(0),
        }
        w.bool(a.hidden);
        w.finish()
    }

    fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b);
        let version = r.u8().ok()?;
        if version != 1 && version != 2 {
            return None;
        }
        let name = r.array().ok()?;
        let upload_id = if r.bool().ok()? { Some(UploadId(r.array().ok()?)) } else { None };
        let mode =
            if r.u8().ok()? == 2 { UploadMode::Ciphertext } else { UploadMode::SealOnReceipt };
        let expected_digest = if r.bool().ok()? { Some(r.array().ok()?) } else { None };
        let expected_blobs = if r.bool().ok()? { Some(r.u32().ok()?) } else { None };
        let expected_plaintext = if r.bool().ok()? { Some(r.u64().ok()?) } else { None };
        let source_key = if r.bool().ok()? { Some(r.str(512).ok()?) } else { None };
        let role = match r.u8().ok()? {
            0xff => None,
            c => Some(ResourceRole::from_code(c)),
        };
        let capture =
            if r.bool().ok()? { CaptureTime::decode(&r.bytes(64).ok()?).ok() } else { None };
        let kind = r.u32().ok()?;
        let width = r.u32().ok()?;
        let height = r.u32().ok()?;
        let duration_ms = r.u64().ok()?;
        let favorite = r.bool().ok()?;
        let uti = if r.bool().ok()? { Some(r.str(256).ok()?) } else { None };
        let hidden = version >= 2 && r.bool().ok()?;
        r.finish().ok()?;
        Some(Self {
            name,
            upload_id,
            mode,
            expected_digest,
            expected_blobs,
            expected_plaintext,
            asset: AssetDraft {
                source_key,
                role,
                capture,
                kind,
                width,
                height,
                duration_ms,
                favorite,
                uti,
                hidden,
            },
        })
    }

    /// The request for an upload the server lists (no uploader record: its digest is the
    /// server's, still checked against the box).
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] for a malformed inbox name.
    pub fn from_listing(u: &GatewayUpload) -> AppResult<Self> {
        Ok(Self {
            name: parse_name(&u.target_name)?,
            upload_id: Some(u.upload_id),
            mode: u.mode,
            expected_digest: u.sha256,
            expected_blobs: u32::try_from(u.blobs.len()).ok(),
            expected_plaintext: (u.mode == UploadMode::SealOnReceipt).then_some(u.received_bytes),
            asset: AssetDraft {
                capture: Some(CaptureTime {
                    utc_ms: u.created_at.saturating_mul(1000),
                    tz_offset_min: None,
                    source: TimeSource::Upload,
                }),
                ..AssetDraft::default()
            },
        })
    }

    /// The request from the result headers the uploader recorded.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] for a malformed inbox name.
    pub fn from_result(
        result: &tcore_api::GatewayUploadResult,
        asset: AssetDraft,
    ) -> AppResult<Self> {
        Ok(Self {
            name: parse_name(&result.name)?,
            upload_id: Some(result.upload_id),
            mode: result.mode,
            expected_digest: Some(result.sha256),
            expected_blobs: u32::try_from(result.blobs).ok(),
            expected_plaintext: (result.mode == UploadMode::SealOnReceipt)
                .then_some(result.received),
            asset,
        })
    }

    fn ids(&self) -> (NodeId, NodeId) {
        let asset = self
            .asset
            .source_key
            .as_deref()
            .map_or_else(|| photo::asset_for_upload(&self.name), photo::asset_for_source);
        (asset, photo::resource_for_upload(&self.name))
    }
}

fn opt_raw(w: &mut Writer, v: Option<&[u8]>) {
    match v {
        Some(b) => {
            w.u8(1);
            w.raw(b);
        }
        None => w.u8(0),
    }
}

/// Parses an inbox name (32 hex digits).
///
/// # Errors
///
/// [`AppError::InvalidInput`].
pub fn parse_name(hex: &str) -> AppResult<[u8; 16]> {
    if hex.len() != 32 {
        return Err(AppError::InvalidInput("inbox name".into()));
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
            .map_err(|_| AppError::InvalidInput("inbox name".into()))?;
    }
    Ok(out)
}

fn hex(b: &[u8; 16]) -> String {
    tcore_meta::sealed::id_hex(b)
}

fn now_ms() -> u64 {
    tcore_sync::driver::now_ms()
}

/// The inbox directory relative to the drive's storage root, when the inbox is on the drive's
/// own storage account below its root.
fn inbox_relative(root: &str, inbox: &str) -> Option<String> {
    let root = root.trim_end_matches('/');
    let inbox = inbox.trim_end_matches('/');
    let rest = if root.is_empty() {
        Some(inbox)
    } else {
        inbox.strip_prefix(root).and_then(|r| r.strip_prefix('/'))
    }?;
    (!rest.is_empty() && !rest.starts_with('/')).then(|| rest.to_owned())
}

/// Seals a resource for the "encrypted on device" path: one blob, the upload envelope
/// (file key sealed to the account's public key, as the gateway does) followed by the content
/// segments. Needs only the account's **public** key — no secret, no session — so an app
/// extension can run it. Streams with bounded memory. Returns `(plaintext bytes, sha256 of
/// the plaintext, sha256 of the blob)`.
///
/// # Errors
///
/// Local file failures, crypto failures.
pub fn seal_resource(
    account_public_key: &tcore_crypto::IdentityPublicKey,
    params: ContentParams,
    source: &std::path::Path,
    dest: &std::path::Path,
) -> AppResult<(u64, [u8; 32], [u8; 32])> {
    use std::io::{Read as _, Write as _};
    use tcore_crypto::hash::Sha256Hasher as Sha256;
    let mut rng = OsRandom;
    let mut up = tcore_format::upload::SealedUpload::start(account_public_key, params, &mut rng)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let mut input = std::fs::File::open(source)?;
    let tmp = dest.with_extension("part");
    let mut out = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
    let mut blob_hash = Sha256::new();
    let mut plain_hash = Sha256::new();
    out.write_all(up.envelope())?;
    blob_hash.update(up.envelope());
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        plain_hash.update(&buf[..n]);
        for chunk in
            up.update(&buf[..n], &mut rng).map_err(|e| AppError::Internal(e.to_string()))?
        {
            out.write_all(&chunk.bytes)?;
            blob_hash.update(&chunk.bytes);
        }
    }
    for chunk in up.finish(&mut rng).map_err(|e| AppError::Internal(e.to_string()))? {
        out.write_all(&chunk.bytes)?;
        blob_hash.update(&chunk.bytes);
    }
    out.flush()?;
    out.into_inner().map_err(|e| AppError::LocalFile(e.to_string()))?.sync_all()?;
    std::fs::rename(&tmp, dest)?;
    Ok((total, plain_hash.finalize(), blob_hash.finalize()))
}

/// A resource of an asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceEntry {
    /// The file node (open it with [`Profile::open_file`] for ranged reading).
    pub id: NodeId,
    /// Role.
    pub role: ResourceRole,
    /// Plaintext size.
    pub size: Option<u64>,
    /// Plaintext SHA-256.
    pub digest: Option<[u8; 32]>,
    /// Uniform type identifier.
    pub uti: Option<String>,
    /// Whether the content is uploaded (readable on other devices).
    pub uploaded: bool,
}

/// One asset with everything the detail view shows (pending own edits included).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetDetail {
    /// Asset id.
    pub id: NodeId,
    /// Facts.
    pub facts: AssetFacts,
    /// Capture time.
    pub capture: Option<CaptureTime>,
    /// Favourite.
    pub favorite: bool,
    /// Hidden.
    pub hidden: bool,
    /// In the trash.
    pub trashed: bool,
    /// Caption.
    pub caption: Option<String>,
    /// Keywords.
    pub keywords: Vec<String>,
    /// Resources.
    pub resources: Vec<ResourceEntry>,
    /// Albums it is in.
    pub albums: Vec<NodeId>,
}

/// An asset's local entry, attributes and resources.
type AssetParts = (tcore_meta::db::LocalEntry, BTreeMap<String, Vec<u8>>, Vec<ResourceEntry>);

/// What the library holds of one asset, for an importer deciding whether a photo is already
/// there ([`Profile::photo_asset_states`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetState {
    /// Asset id.
    pub id: NodeId,
    /// In the library's trash.
    pub trashed: bool,
    /// Changes of this device to the asset or its resources are not accepted by the server yet.
    pub pending: bool,
    /// Its resources (pending own changes included), with whether each is uploaded.
    pub resources: Vec<ResourceEntry>,
}

/// An album or an album folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlbumEntry {
    /// Id.
    pub id: NodeId,
    /// Parent folder ([`ALBUMS_ROOT`] at the top).
    pub parent: NodeId,
    /// Name.
    pub name: String,
    /// A folder of albums (else an album).
    pub folder: bool,
    /// Order key among its siblings.
    pub order: String,
    /// Members (albums only).
    pub count: u64,
    /// Cover (albums with members only): the member chosen with
    /// [`Profile::set_photo_album_cover`] (`p.cover`) while it is still a live member, else the
    /// first member in album order; with no own member, the cover of its first sub-album that
    /// has one.
    pub cover: Option<NodeId>,
    /// Albums directly inside this album (`p.in`); 0 for a folder.
    pub albums: u64,
}

impl Profile {
    // ------------------------------------------------------------------------------------
    // Adoption

    /// The account's public identity key (32 bytes, X25519): what [`seal_resource`] seals to.
    /// Public; an app extension may keep a copy.
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`].
    pub fn account_public_key(&self) -> AppResult<tcore_crypto::IdentityPublicKey> {
        Ok(self.inner.master_key()?.identity().public_key())
    }

    /// Tests: sets the gateway up without installing its key (the test installs it where its
    /// local sshd looks); returns the key line.
    ///
    /// # Errors
    ///
    /// As [`Profile::enable_photo_gateway`].
    #[cfg(feature = "test-util")]
    pub async fn enable_photo_gateway_key_for_tests(
        &self,
        password: String,
        inbox: &super::PhotoInbox,
    ) -> AppResult<String> {
        self.ensure_writable()?;
        let password = tcore_api::Password::new(password)?;
        let target = tcore_api::GatewayTarget {
            host: inbox.location.host.clone(),
            port: inbox.location.port,
            username: inbox.location.user.clone(),
            inbox_path: inbox.inbox_path.clone(),
            host_key_fingerprint: inbox.host_key.clone(),
        };
        let key = self
            .inner
            .api
            .enable_gateway(&password, &target, &tcore_api::CancelToken::new())
            .await?;
        Ok(key.ssh_public_key)
    }

    /// Turns automatic adoption of uploads this device has no record of on or off, and sets
    /// how long after the server stored one this device waits for the uploader to adopt it
    /// with its own record first (default 7 days,
    /// [`UNRECORDED_ADOPTION_GRACE`](crate::UNRECORDED_ADOPTION_GRACE); the uploading device
    /// sets a shorter time for its own lost records).
    pub fn set_photo_auto_adopt(&self, enabled: bool, grace: Duration) {
        let ms = if enabled {
            u64::try_from(grace.as_millis()).unwrap_or(u64::MAX - 1)
        } else {
            u64::MAX
        };
        self.inner.photo_grace_ms.store(ms, Ordering::SeqCst);
    }

    /// Tests: the adoption pass reads the time `ahead` of the system clock from now on (an
    /// upload stored now is then `ahead` old).
    #[cfg(feature = "test-util")]
    pub fn set_photo_clock_ahead_for_tests(&self, ahead: Duration) {
        self.inner
            .photo_clock_ahead_ms
            .store(u64::try_from(ahead.as_millis()).unwrap_or(u64::MAX), Ordering::SeqCst);
    }

    /// The time the adoption pass measures an upload's age against.
    #[cfg(feature = "test-util")]
    fn adoption_now_ms(&self) -> u64 {
        now_ms().saturating_add(self.inner.photo_clock_ahead_ms.load(Ordering::SeqCst))
    }

    /// The time the adoption pass measures an upload's age against.
    #[cfg(not(feature = "test-util"))]
    #[allow(clippy::unused_self)]
    fn adoption_now_ms(&self) -> u64 {
        now_ms()
    }

    /// The adoption status of an upload (by upload id or inbox name), if this device knows it.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn adoption_status(
        &self,
        upload: Option<UploadId>,
        name: Option<[u8; 16]>,
    ) -> AppResult<Option<AdoptionStatus>> {
        let r = self.inner.running()?;
        let row = r.read(|c| -> AppResult<Option<AdoptionRow>> {
            if let Some(n) = name
                && let Some(row) = pdb::adoption(c, &n)?
            {
                return Ok(Some(row));
            }
            match upload {
                Some(u) => Ok(pdb::adoption_by_upload(c, &u.0)?),
                None => Ok(None),
            }
        })?;
        Ok(row.map(|a| AdoptionStatus {
            name: a.name,
            upload_id: a.upload.map(UploadId),
            state: state_name(a.state),
            asset: a.asset,
            resource: a.resource,
            error: a.error,
        }))
    }

    fn put_row(r: &Running, row: &AdoptionRow) -> AppResult<()> {
        r.read_index(|c| pdb::put_adoption(c, row))?;
        Ok(())
    }

    #[cfg(feature = "test-util")]
    fn adoption_fault(&self, at: &str) -> AppResult<()> {
        let f = self
            .inner
            .photo_fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if f.as_deref() == Some(at) {
            return Err(AppError::Internal(format!("injected crash at {at}")));
        }
        Ok(())
    }

    #[cfg(not(feature = "test-util"))]
    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    fn adoption_fault(&self, _at: &str) -> AppResult<()> {
        Ok(())
    }

    /// Tests: makes adoption fail (as if the process died) when it reaches step `at`
    /// (`recorded`, `hashed`, `staged`, `submitted`, `accepted`, `inbox_deleted`).
    #[cfg(feature = "test-util")]
    pub fn inject_adoption_crash(&self, at: Option<&str>) {
        *self.inner.photo_fault.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            at.map(str::to_owned);
    }

    /// Adopts a gateway upload (see the module documentation). Idempotent by inbox name:
    /// call it again after any error or [`AdoptionOutcome::Pending`]. Waits up to `wait` for
    /// the library change to be accepted before answering `Pending`.
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`], [`AppError::StorageNotConnected`], storage, network and
    /// database failures (all retryable).
    pub async fn adopt_upload(
        &self,
        request: AdoptionRequest,
        wait: Duration,
    ) -> AppResult<AdoptionOutcome> {
        // One adoption of an upload at a time: the app and the background pass find the same
        // one at the same moment, and two would write one staged file and one record.
        let turn = self.adoption_turn(&request.name);
        let _turn = turn.lock().await;
        self.adopt_upload_once(request, wait, true).await
    }

    /// The lock of one upload's adoption; locks nobody holds or waits for are dropped.
    fn adoption_turn(&self, name: &[u8; 16]) -> Arc<tokio::sync::Mutex<()>> {
        let mut turns =
            self.inner.photo_adopting.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        turns.retain(|_, turn| Arc::strong_count(turn) > 1);
        Arc::clone(turns.entry(*name).or_default())
    }

    /// [`Self::adopt_upload`]; `recover`: a submitted adoption whose content can no longer
    /// upload is submitted again from the inbox in this call (once).
    #[allow(clippy::too_many_lines)]
    async fn adopt_upload_once(
        &self,
        request: AdoptionRequest,
        wait: Duration,
        recover: bool,
    ) -> AppResult<AdoptionOutcome> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let (asset, resource) = request.ids();
        let mut row = match r.read(|c| pdb::adoption(c, &request.name))? {
            Some(mut existing) => {
                if existing.upload.is_none() {
                    existing.upload = request.upload_id.map(|u| u.0);
                }
                // Recorded without the photo's facts (the background pass found the upload
                // first): the facts this caller brings replace the stand-in, and an asset
                // already made from it gets them.
                match self.upgrade_adoption(&r, &existing, &request).await? {
                    Some(upgraded) => upgraded,
                    None => existing,
                }
            }
            None => {
                let row = AdoptionRow {
                    name: request.name,
                    upload: request.upload_id.map(|u| u.0),
                    state: st::PENDING,
                    request: request.encode(),
                    asset,
                    resource,
                    staged: None,
                    digest: None,
                    size: None,
                    error: None,
                    updated: now_ms(),
                };
                Self::put_row(&r, &row)?;
                row
            }
        };
        self.adoption_fault("recorded")?;
        let request = AdoptionRequest::decode(&row.request).unwrap_or(request);
        match row.state {
            st::DONE => {
                return Ok(AdoptionOutcome::Verified { asset: row.asset, resource: row.resource });
            }
            st::FAILED => {
                return Ok(AdoptionOutcome::Mismatch(row.error.clone().unwrap_or_default()));
            }
            _ => {}
        }
        // In the verified tree, alive or deleted (adopted and since deleted permanently by the
        // person: a later adoption of the same upload is a duplicate no-op, so done). The
        // record's resource: the upload's own, or the one a duplicate was resolved to.
        let in_remote = |r: &Running, resource: NodeId| -> AppResult<bool> {
            r.read(|c| -> AppResult<bool> {
                let t = SqlTree::new(c, None);
                Ok(t.node(resource)?.is_some() || t.tomb(resource)?.is_some())
            })
        };
        let in_local = |r: &Running, resource: NodeId| -> AppResult<bool> {
            Ok(r.read(|c| c.local_node(resource))?.is_some_and(|e| e.present))
        };
        let inbox = self.inbox_dir(&r).await?;
        if row.state < st::ACCEPTED && in_remote(&r, row.resource)? {
            row.state = st::ACCEPTED;
            Self::put_row(&r, &row)?;
        }
        if row.state < st::SUBMITTED && in_local(&r, row.resource)? {
            row.state = st::SUBMITTED;
            Self::put_row(&r, &row)?;
        }
        if row.state < st::SUBMITTED {
            let Some(inbox) = inbox.clone() else {
                return Ok(AdoptionOutcome::Unsupported("inbox_not_on_drive_storage".into()));
            };
            // 2. Hash on the box.
            let blobs = match self.inbox_blobs(&r, &inbox, &request).await? {
                Ok(b) => b,
                Err(code) => return Ok(AdoptionOutcome::Pending(code)),
            };
            if let Some(n) = request.expected_blobs
                && n as usize != blobs.len()
            {
                return self.refuse(&r, row, "blob_count").await;
            }
            let mut hashes = Vec::with_capacity(blobs.len());
            for b in &blobs {
                match r.store.remote_sha256(Lane::Bulk, b).await {
                    Ok(d) => hashes.push(d.0),
                    Err(StoreError::Unsupported(_)) => {
                        return Ok(AdoptionOutcome::Unsupported("remote_hash_unavailable".into()));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            let digest = if hashes.len() == 1 && request.mode == UploadMode::Ciphertext {
                hashes[0]
            } else {
                let parts: Vec<&[u8]> = hashes.iter().map(<[u8; 32]>::as_slice).collect();
                tcore_crypto::hash::sha256(&parts)
            };
            if request.expected_digest.is_some_and(|d| d != digest) {
                return self.refuse(&r, row, "digest").await;
            }
            self.adoption_fault("hashed")?;
            // 3. Stream, decrypt, stage.
            let staged_ok = row.state == st::STAGED
                && row
                    .staged
                    .as_ref()
                    .is_some_and(|p| std::fs::metadata(p).is_ok_and(|m| Some(m.len()) == row.size));
            if !staged_ok {
                let path = self.inner.layout.uploads().join(format!("adopt-{}", hex(&row.name)));
                match self.stage(&r, &request, &blobs, &hashes, &path).await? {
                    Ok((size, plain)) => {
                        if request.expected_plaintext.is_some_and(|n| n != size) {
                            let _ = std::fs::remove_file(&path);
                            return self.refuse(&r, row, "plaintext_size").await;
                        }
                        row.staged = Some(path.to_string_lossy().into_owned());
                        row.size = Some(size);
                        row.digest = Some(plain);
                        row.state = st::STAGED;
                        row.updated = now_ms();
                        Self::put_row(&r, &row)?;
                    }
                    Err(code) => return self.refuse(&r, row, &code).await,
                }
            }
            self.adoption_fault("staged")?;
            // 3a. A photo the library already has is resolved to it instead of created again.
            let (asset, resource, create) = self.adoption_target(&r, &request, &row)?;
            if (asset, resource) != (row.asset, row.resource) {
                row.asset = asset;
                row.resource = resource;
                row.updated = now_ms();
                Self::put_row(&r, &row)?;
            }
            if create {
                // 4. Submit.
                self.submit_adoption(&r, &request, &row).await?;
            } else if let Some(staged) = row.staged.take() {
                // Resolved to a resource the library holds: the staged copy is not needed.
                let _ = tokio::fs::remove_file(staged).await;
            }
            row.state = st::SUBMITTED;
            row.updated = now_ms();
            Self::put_row(&r, &row)?;
            self.adoption_fault("submitted")?;
        }
        if row.state < st::ACCEPTED
            && !in_remote(&r, row.resource)?
            && self.content_lost(&r, row.resource)?
        {
            // Submitted, but the staged copy its upload reads is gone (an iOS app update moved
            // the profile before the upload ran, and the clean-up then removed the copy as
            // unused): the change could never be sent and the adoption waited for ever. The
            // inbox still holds the upload (it is emptied only after acceptance): drop the
            // change and adopt again from the inbox.
            self.cancel_upload(row.resource).await?;
            if let Some(staged) = row.staged.take() {
                let _ = tokio::fs::remove_file(staged).await;
            }
            row.state = st::PENDING;
            row.updated = now_ms();
            Self::put_row(&r, &row)?;
            if !recover {
                return Ok(AdoptionOutcome::Pending("resubmit".into()));
            }
            return Box::pin(self.adopt_upload_once(request, wait, false)).await;
        }
        if row.state < st::ACCEPTED {
            let deadline = tokio::time::Instant::now() + wait;
            loop {
                if in_remote(&r, row.resource)? {
                    row.state = st::ACCEPTED;
                    row.updated = now_ms();
                    Self::put_row(&r, &row)?;
                    break;
                }
                if !in_local(&r, row.resource)? {
                    // Neither pending nor in the log (abandoned, or a restore dropped it): redo.
                    row.state = st::PENDING;
                    Self::put_row(&r, &row)?;
                    return Ok(AdoptionOutcome::Pending("resubmit".into()));
                }
                if tokio::time::Instant::now() >= deadline {
                    return Ok(AdoptionOutcome::Pending("submitted".into()));
                }
                r.driver.nudge();
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        self.adoption_fault("accepted")?;
        // 5. Clean the inbox, tell the server.
        if let Some(inbox) = inbox {
            for b in self.inbox_blobs(&r, &inbox, &request).await?.unwrap_or_default() {
                match r.store.delete(Lane::Bulk, &b).await {
                    Ok(()) | Err(StoreError::NotFound) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        self.adoption_fault("inbox_deleted")?;
        if let Some(u) = row.upload {
            match self
                .inner
                .api
                .forget_gateway_upload(UploadId(u), &tcore_api::CancelToken::new())
                .await
            {
                Ok(()) => {}
                Err(e) => {
                    let e = AppError::from(e);
                    if e != AppError::NotFound {
                        return Err(e);
                    }
                }
            }
        }
        row.state = st::DONE;
        row.updated = now_ms();
        Self::put_row(&r, &row)?;
        self.inner.bump();
        Ok(AdoptionOutcome::Verified { asset: row.asset, resource: row.resource })
    }

    /// Gives the core what the uploading device knows about gateway uploads (the result
    /// headers it recorded and the photo's facts) without adopting them yet. With
    /// `insert_missing`, an upload the core has no record of gets one, so the background pass
    /// ([`Self::adopt_pending`]) adopts it with these facts instead of as an unknown upload
    /// dated by its arrival; without, only existing records are touched. A record made without
    /// facts takes these: before submission it is rewritten (the asset id follows the source
    /// key), after it the asset made from it gets the capture time, size and kind — only while
    /// its time is still the upload's, so nothing the person or a better source set is
    /// overwritten. Requests without facts and failed records are skipped. Returns how many
    /// records were added or changed.
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`], database and submission failures.
    pub async fn note_photo_adoptions(
        &self,
        requests: Vec<AdoptionRequest>,
        insert_missing: bool,
    ) -> AppResult<usize> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let mut changed = 0;
        for request in requests {
            if !request.asset.has_facts() {
                continue;
            }
            match r.read(|c| pdb::adoption(c, &request.name))? {
                None if insert_missing => {
                    let (asset, resource) = request.ids();
                    let row = AdoptionRow {
                        name: request.name,
                        upload: request.upload_id.map(|u| u.0),
                        state: st::PENDING,
                        request: request.encode(),
                        asset,
                        resource,
                        staged: None,
                        digest: None,
                        size: None,
                        error: None,
                        updated: now_ms(),
                    };
                    Self::put_row(&r, &row)?;
                    changed += 1;
                }
                Some(existing)
                    if self.upgrade_adoption(&r, &existing, &request).await?.is_some() =>
                {
                    changed += 1;
                }
                _ => {}
            }
        }
        Ok(changed)
    }

    /// The record with `request`'s facts, when the record has none and `request` has (saved);
    /// `None` when nothing changes. Before submission the stored request is replaced and the
    /// ids are derived again; after it the stored request is replaced (later parts of the photo
    /// follow its source key to this asset) and, for an original, the asset's facts and capture
    /// time are filled while its time is still the upload's.
    async fn upgrade_adoption(
        &self,
        r: &Running,
        row: &AdoptionRow,
        request: &AdoptionRequest,
    ) -> AppResult<Option<AdoptionRow>> {
        if row.state == st::FAILED || !request.asset.has_facts() {
            return Ok(None);
        }
        let old = AdoptionRequest::decode(&row.request);
        if old.as_ref().is_some_and(|o| o.asset.has_facts()) {
            return Ok(None);
        }
        let mut stored = request.clone();
        if let Some(o) = &old {
            stored.upload_id = stored.upload_id.or(o.upload_id);
            stored.expected_digest = stored.expected_digest.or(o.expected_digest);
            stored.expected_blobs = stored.expected_blobs.or(o.expected_blobs);
            stored.expected_plaintext = stored.expected_plaintext.or(o.expected_plaintext);
        }
        let mut row = row.clone();
        row.request = stored.encode();
        row.updated = now_ms();
        if row.state < st::SUBMITTED {
            let (asset, resource) = stored.ids();
            row.asset = asset;
            row.resource = resource;
            Self::put_row(r, &row)?;
            return Ok(Some(row));
        }
        Self::put_row(r, &row)?;
        if stored.asset.role.unwrap_or(ResourceRole::Original) == ResourceRole::Original {
            self.fill_asset_facts(r, row.asset, &stored.asset).await?;
        }
        Ok(Some(row))
    }

    /// Fills the facts an asset made from an upload without them lacks from `draft`: kind,
    /// size, duration and source key only where they are unknown, the capture time only while
    /// it is still [`TimeSource::Upload`] (a time the person or a better source set stays).
    /// `false` when nothing changed or the asset is not in this device's view or in its trash.
    async fn fill_asset_facts(
        &self,
        r: &Running,
        asset: NodeId,
        draft: &AssetDraft,
    ) -> AppResult<bool> {
        if !Self::asset_is_live(r, asset)? {
            return Ok(false);
        }
        let m = Self::meta_view(r, asset)?;
        let time = m.get(K_TIME).and_then(|v| CaptureTime::decode(v).ok());
        let upload_dated = time.is_none_or(|t| t.source == TimeSource::Upload);
        let old = m.get(K_ASSET).and_then(|v| AssetFacts::decode(v).ok()).unwrap_or_default();
        let (width, height) = if old.width == 0 || old.height == 0 {
            (draft.width, draft.height)
        } else {
            (old.width, old.height)
        };
        let facts = AssetFacts {
            kind: if old.kind == 0 { draft.kind } else { old.kind },
            width,
            height,
            duration_ms: if old.duration_ms == 0 { draft.duration_ms } else { old.duration_ms },
            source_device: old.source_device,
            source_id: old.source_id.clone().or_else(|| draft.source_key.clone()),
            digest: old.digest,
        };
        let mut intents = Vec::new();
        if facts != old {
            intents.push(Intent::SetMeta {
                node: asset,
                key: K_ASSET.into(),
                value: Some(facts.encode()),
            });
        }
        if upload_dated && let Some(c) = draft.capture.filter(|c| c.source != TimeSource::Upload) {
            intents.push(Intent::SetMeta {
                node: asset,
                key: K_TIME.into(),
                value: Some(c.encode()),
            });
        }
        if upload_dated && draft.favorite && !m.contains_key(K_FAVORITE) {
            intents.push(Intent::SetMeta {
                node: asset,
                key: K_FAVORITE.into(),
                value: Some(vec![1]),
            });
        }
        if intents.is_empty() {
            return Ok(false);
        }
        self.submit_photo(r, intents).await?;
        Ok(true)
    }

    /// Where a staged upload goes: `(asset, resource, create)`. `create`: the resource is new
    /// and is submitted under these ids; else the library already holds this content in this
    /// role as `resource` of `asset`, and the upload is resolved to it (nothing is created).
    ///
    /// The ids the request derives, unless the photo is one the library already has:
    ///
    /// - an **original** whose derived asset does not exist yet and whose plaintext digest is
    ///   the original of another asset out of the trash goes to that asset;
    /// - **another part** (paired video, edit, …) whose derived asset does not exist yet
    ///   follows the original of the same photo this device resolved to another asset: there it
    ///   is the part of that role and content the asset already has, or else a new resource.
    ///
    /// Derived from durable state only (the record, the verified index, the local view), so
    /// repeating it after a crash gives the same answer or, when the library changed in
    /// between, a still valid one.
    fn adoption_target(
        &self,
        r: &Running,
        request: &AdoptionRequest,
        row: &AdoptionRow,
    ) -> AppResult<(NodeId, NodeId, bool)> {
        let _ = self;
        let (asset, resource) = request.ids();
        let Some(digest) = row.digest else { return Ok((asset, resource, true)) };
        if r.read(|c| c.local_node(asset))?.is_some() {
            return Ok((asset, resource, true));
        }
        let role = request.asset.role.unwrap_or(ResourceRole::Original);
        if role == ResourceRole::Original {
            let live = r.read_index(|c| -> AppResult<Vec<NodeId>> {
                pdb::refresh_index(c)?;
                let mut out = Vec::new();
                for id in pdb::by_digest(c, &digest)? {
                    if id != asset && pdb::row(c, id)?.is_some_and(|a| !a.trashed) {
                        out.push(id);
                    }
                }
                Ok(out)
            })?;
            for existing in live {
                // Still there for this device (not trashed or deleted by a pending change).
                if !Self::asset_is_live(r, existing)? {
                    continue;
                }
                if let Some(part) = Self::part_of(r, existing, role, Some(&digest))? {
                    return Ok((existing, part, false));
                }
            }
            return Ok((asset, resource, true));
        }
        // Where this device's adoption of the photo's original went, if elsewhere.
        let Some(key) = request.asset.source_key.as_deref() else {
            return Ok((asset, resource, true));
        };
        for other in r.read(pdb::adoptions)? {
            if other.name == row.name || other.state == st::FAILED || other.asset == asset {
                continue;
            }
            let same_photo = AdoptionRequest::decode(&other.request).is_some_and(|q| {
                q.asset.source_key.as_deref() == Some(key)
                    && q.asset.role.unwrap_or(ResourceRole::Original) == ResourceRole::Original
            });
            if !same_photo || !Self::asset_is_live(r, other.asset)? {
                continue;
            }
            return Ok(match Self::part_of(r, other.asset, role, Some(&digest))? {
                Some(part) => (other.asset, part, false),
                None => (other.asset, resource, true),
            });
        }
        Ok((asset, resource, true))
    }

    /// Whether a pending, unsent change of `resource` waits for an upload whose staged copy is
    /// gone (neither at its recorded path nor in the staging directory now): it can never be
    /// sent.
    fn content_lost(&self, r: &Running, resource: NodeId) -> AppResult<bool> {
        let staging = self.inner.layout.uploads();
        r.read(|c| -> AppResult<bool> {
            let blobs: std::collections::BTreeSet<tcore_crypto::BlobId> = c
                .outbox()?
                .into_iter()
                .filter(|row| {
                    row.op.node() == resource && row.state != tcore_meta::db::OutboxState::Sealed
                })
                .filter_map(|row| row.op.version().map(|v| v.content.blobs()))
                .flatten()
                .collect();
            if blobs.is_empty() {
                return Ok(false);
            }
            for u in c.pending_uploads()? {
                if !blobs.contains(&u.blob) {
                    continue;
                }
                let Ok(spec) = tcore_sync::SegmentSpec::decode(&u.spec) else { continue };
                if !crate::staging::resolve_staged(&spec.path, &staging).exists() {
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }

    /// Whether `asset` is in this device's view of the library and out of its trash.
    fn asset_is_live(r: &Running, asset: NodeId) -> AppResult<bool> {
        Ok(r.read(|c| c.local_node(asset))?.is_some_and(|e| e.present && !e.trashed))
    }

    async fn refuse(
        &self,
        r: &Running,
        mut row: AdoptionRow,
        code: &str,
    ) -> AppResult<AdoptionOutcome> {
        row.state = st::FAILED;
        row.error = Some(code.to_owned());
        row.updated = now_ms();
        Self::put_row(r, &row)?;
        if let Some(s) = row.staged.take() {
            let _ = tokio::fs::remove_file(s).await;
        }
        Ok(AdoptionOutcome::Mismatch(code.to_owned()))
    }

    /// Forgets an upload that is not wanted (superseded, failed verification) without
    /// adopting it; its inbox blobs are deleted when they are on the drive's storage.
    ///
    /// # Errors
    ///
    /// Network, storage and database failures.
    pub async fn discard_upload(&self, upload: UploadId, name: Option<[u8; 16]>) -> AppResult<()> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        if let (Some(name), Some(inbox)) = (name, self.inbox_dir(&r).await?) {
            let fake = AdoptionRequest {
                name,
                upload_id: Some(upload),
                mode: UploadMode::SealOnReceipt,
                expected_digest: None,
                expected_blobs: None,
                expected_plaintext: None,
                asset: AssetDraft::default(),
            };
            let done = r
                .read(|c| pdb::adoption(c, &name))?
                .is_some_and(|a| a.state >= st::SUBMITTED && a.state != st::FAILED);
            if !done {
                for b in self.inbox_blobs(&r, &inbox, &fake).await?.unwrap_or_default() {
                    match r.store.delete(Lane::Bulk, &b).await {
                        Ok(()) | Err(StoreError::NotFound) => {}
                        Err(e) => return Err(e.into()),
                    }
                }
            }
        }
        match self.inner.api.forget_gateway_upload(upload, &tcore_api::CancelToken::new()).await {
            Ok(()) => Ok(()),
            Err(e) => match AppError::from(e) {
                AppError::NotFound => Ok(()),
                e => Err(e),
            },
        }
    }

    /// One pass of the background adoption: uploads the server lists as stored (records of
    /// this device first; others after the grace period, if automatic adoption is on), and
    /// unfinished records whose upload the server no longer lists (found by listing the
    /// inbox). Returns `(verified, pending)`.
    ///
    /// # Errors
    ///
    /// Network and database failures.
    pub async fn adopt_pending(&self) -> AppResult<(usize, usize)> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let grace = self.inner.photo_grace_ms.load(Ordering::SeqCst);
        let listed = self
            .inner
            .api
            .gateway_uploads(Some(UploadState::Stored), &tcore_api::CancelToken::new())
            .await?;
        let mut requests: BTreeMap<[u8; 16], AdoptionRequest> = BTreeMap::new();
        let clock_ms = self.adoption_now_ms();
        let now_s = i64::try_from(clock_ms / 1000).unwrap_or(i64::MAX);
        let sighting = grace
            .min(u64::try_from(super::UNRECORDED_SIGHTING_GRACE.as_millis()).unwrap_or(u64::MAX));
        let mut seen_now = std::collections::HashSet::new();
        for u in &listed {
            let Ok(req) = AdoptionRequest::from_listing(u) else { continue };
            let known = r.read(|c| pdb::adoption(c, &req.name))?;
            match known {
                Some(row) => {
                    if row.state != st::DONE && row.state != st::FAILED {
                        requests
                            .insert(req.name, AdoptionRequest::decode(&row.request).unwrap_or(req));
                    }
                }
                None => {
                    let age_ms = u64::try_from(now_s.saturating_sub(u.updated_at))
                        .unwrap_or(0)
                        .saturating_mul(1000);
                    // Seen by this open profile for a while too: the grace counts from the
                    // upload's arrival, which can be long before the uploader's app ran.
                    seen_now.insert(req.name);
                    let first = *self
                        .inner
                        .photo_seen
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .entry(req.name)
                        .or_insert(clock_ms);
                    let seen_ms = clock_ms.saturating_sub(first);
                    if grace != u64::MAX && age_ms >= grace && seen_ms >= sighting {
                        requests.insert(req.name, req);
                    }
                }
            }
        }
        self.inner
            .photo_seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|name, _| seen_now.contains(name));
        // Records the server forgot (or never listed to us), still in the inbox or already
        // past submission: finish them from the local record.
        for row in r.read(pdb::adoptions)? {
            if row.state != st::DONE
                && row.state != st::FAILED
                && !requests.contains_key(&row.name)
                && let Some(req) = AdoptionRequest::decode(&row.request)
            {
                requests.insert(row.name, req);
            }
        }
        // Originals first: the other parts of a photo follow where its original went (an
        // original resolved to an asset the library already has takes its paired video along).
        let mut requests: Vec<AdoptionRequest> = requests.into_values().collect();
        requests.sort_by_key(|q| q.asset.role.is_some_and(|role| role != ResourceRole::Original));
        let (mut verified, mut pending) = (0, 0);
        for req in requests {
            // One the app is adopting right now is left to it (it may wait for minutes).
            let turn = self.adoption_turn(&req.name);
            let Ok(_turn) = turn.try_lock() else {
                pending += 1;
                continue;
            };
            match self.adopt_upload_once(req, Duration::ZERO, true).await {
                Ok(AdoptionOutcome::Verified { .. }) => verified += 1,
                Ok(_) | Err(_) => pending += 1,
            }
        }
        Ok((verified, pending))
    }

    async fn inbox_dir(&self, r: &Running) -> AppResult<Option<BlobPath>> {
        let _ = r;
        let Some(g) = self.inner.api.gateway(&tcore_api::CancelToken::new()).await? else {
            return Ok(None);
        };
        let Some(record) = self.inner.connection()? else { return Ok(None) };
        let same = record.location.host == g.host
            && record.location.port == g.port
            && record.location.user == g.username;
        if !same {
            return Ok(None);
        }
        Ok(inbox_relative(&record.location.root, &g.inbox_path).and_then(|p| BlobPath::new(p).ok()))
    }

    /// The upload's blobs in the inbox, in order (envelope first). `Err(code)` when they are
    /// not (all) there yet.
    async fn inbox_blobs(
        &self,
        r: &Running,
        inbox: &BlobPath,
        req: &AdoptionRequest,
    ) -> AppResult<Result<Vec<BlobPath>, String>> {
        let prefix = format!("{}.", hex(&req.name));
        let entries = match tcore_store::list_all(r.store.as_ref(), Lane::Bulk, inbox).await {
            Ok(e) => e,
            Err(StoreError::NotFound) => return Ok(Err("inbox_missing".into())),
            Err(e) => return Err(e.into()),
        };
        let mut env = None;
        let mut blob = None;
        let mut segs: Vec<(u32, String)> = Vec::new();
        for e in entries {
            let Some(suffix) = e.name.strip_prefix(&prefix) else { continue };
            match suffix {
                "env" => env = Some(e.name.clone()),
                "blob" => blob = Some(e.name.clone()),
                s => {
                    if let Some(k) = s.strip_prefix('s').and_then(|k| k.parse::<u32>().ok()) {
                        segs.push((k, e.name.clone()));
                    }
                }
            }
        }
        segs.sort_unstable();
        let mut out = Vec::new();
        if let Some(b) = blob {
            out.push(inbox.join(&b)?);
            return Ok(Ok(out));
        }
        let Some(env) = env else { return Ok(Err("not_in_inbox".into())) };
        out.push(inbox.join(&env)?);
        for (i, (k, name)) in segs.into_iter().enumerate() {
            if k as usize != i {
                return Ok(Err("segment_missing".into()));
            }
            out.push(inbox.join(&name)?);
        }
        if out.len() < 2 {
            return Ok(Err("segment_missing".into()));
        }
        Ok(Ok(out))
    }

    /// Streams the inbox blobs through the decryptor into `path`. `Ok(Err(code))`: the
    /// content is not what it claims (refuse).
    async fn stage(
        &self,
        r: &Running,
        req: &AdoptionRequest,
        blobs: &[BlobPath],
        hashes: &[[u8; 32]],
        path: &std::path::Path,
    ) -> AppResult<Result<(u64, [u8; 32]), String>> {
        use tcore_crypto::hash::Sha256Hasher as Sha256;
        use tokio::io::AsyncWriteExt as _;
        let identity = self.inner.master_key()?.identity();
        let tmp = path.with_extension("part");
        let mut out = tokio::fs::File::create(&tmp).await?;
        let mut plain = Sha256::new();
        let mut total = 0u64;
        let mut decryptor: Option<StreamDecryptor> = None;
        let mut envelope: Vec<u8> = Vec::new();
        for (i, b) in blobs.iter().enumerate() {
            let size = r.store.stat(Lane::Bulk, b).await?.size;
            let mut reader = r.store.open_reader(Lane::Bulk, b).await?;
            let mut blob_hash = Sha256::new();
            let mut off = 0u64;
            while off < size {
                let len = READ_CHUNK.min(size - off);
                let chunk = match reader.read_at(ByteRange { offset: off, len }).await {
                    Ok(c) => c,
                    Err(e) => {
                        reader.close().await;
                        return Err(e.into());
                    }
                };
                if chunk.is_empty() {
                    break;
                }
                off += chunk.len() as u64;
                blob_hash.update(&chunk);
                let mut data: &[u8] = &chunk;
                if decryptor.is_none() {
                    let need = ENVELOPE_LEN - envelope.len();
                    let take = need.min(data.len());
                    envelope.extend_from_slice(&data[..take]);
                    data = &data[take..];
                    if envelope.len() == ENVELOPE_LEN {
                        match tcore_format::upload::open_envelope(&identity, &envelope) {
                            Ok((file_id, key)) => {
                                decryptor = Some(StreamDecryptor::new(key, file_id));
                            }
                            Err(_) => {
                                reader.close().await;
                                let _ = tokio::fs::remove_file(&tmp).await;
                                return Ok(Err("envelope".into()));
                            }
                        }
                    }
                }
                if let Some(d) = decryptor.as_mut()
                    && !data.is_empty()
                {
                    match d.update(data) {
                        Ok(p) => {
                            plain.update(&p);
                            total += p.len() as u64;
                            out.write_all(&p).await?;
                        }
                        Err(_) => {
                            reader.close().await;
                            let _ = tokio::fs::remove_file(&tmp).await;
                            return Ok(Err("content".into()));
                        }
                    }
                }
            }
            reader.close().await;
            // What we read must be what the box hashed (the box could change in between).
            if blob_hash.finalize() != hashes[i] || off != size {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Ok(Err("changed_while_reading".into()));
            }
        }
        let Some(d) = decryptor else {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Ok(Err("envelope".into()));
        };
        match d.finish() {
            Ok(p) => {
                plain.update(&p);
                total += p.len() as u64;
                out.write_all(&p).await?;
            }
            Err(_) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Ok(Err("truncated".into()));
            }
        }
        out.flush().await?;
        out.sync_all().await?;
        drop(out);
        tokio::fs::rename(&tmp, path).await?;
        let _ = req;
        Ok(Ok((total, plain.finalize())))
    }

    #[allow(clippy::too_many_lines, reason = "one adoption's intents in order")]
    async fn submit_adoption(
        &self,
        r: &Running,
        req: &AdoptionRequest,
        row: &AdoptionRow,
    ) -> AppResult<()> {
        let staged = row.staged.clone().ok_or_else(|| AppError::Internal("not staged".into()))?;
        let size = row.size.unwrap_or(0);
        let content = if size < self.inner.config.engine.pack_threshold {
            FileContent::Small(tokio::fs::read(&staged).await?)
        } else {
            self.pinned(std::path::Path::new(&staged), size).await?
        };
        let role = req.asset.role.unwrap_or(ResourceRole::Original);
        let mut intents = self.library_roots(r)?;
        let asset_exists = r.read(|c| c.local_node(row.asset))?.is_some();
        let facts = AssetFacts {
            kind: req.asset.kind,
            width: req.asset.width,
            height: req.asset.height,
            duration_ms: req.asset.duration_ms,
            source_device: None,
            source_id: req.asset.source_key.clone(),
            digest: (role == ResourceRole::Original).then_some(row.digest).flatten(),
        };
        if !asset_exists {
            intents.push(Intent::CreateFolderAt {
                node: row.asset,
                parent: LIBRARY_ROOT,
                name: hex(row.asset.as_bytes()),
            });
            intents.push(Intent::SetMeta {
                node: row.asset,
                key: K_ASSET.into(),
                value: Some(facts.encode()),
            });
            let capture = req.asset.capture.unwrap_or(CaptureTime {
                utc_ms: i64::try_from(now_ms()).unwrap_or(0),
                tz_offset_min: None,
                source: TimeSource::Upload,
            });
            intents.push(Intent::SetMeta {
                node: row.asset,
                key: K_TIME.into(),
                value: Some(capture.encode()),
            });
            if req.asset.favorite {
                intents.push(Intent::SetMeta {
                    node: row.asset,
                    key: K_FAVORITE.into(),
                    value: Some(vec![1]),
                });
            }
            if req.asset.hidden {
                intents.push(Intent::SetMeta {
                    node: row.asset,
                    key: K_HIDDEN.into(),
                    value: Some(vec![1]),
                });
            }
        } else if role == ResourceRole::Original {
            // The original arrived after another resource created the asset: record its facts.
            intents.push(Intent::SetMeta {
                node: row.asset,
                key: K_ASSET.into(),
                value: Some(facts.encode()),
            });
            if let Some(c) = req.asset.capture {
                intents.push(Intent::SetMeta {
                    node: row.asset,
                    key: K_TIME.into(),
                    value: Some(c.encode()),
                });
            }
        }
        let modified_ms = req.asset.capture.map_or(0, |c| u64::try_from(c.utc_ms).unwrap_or(0));
        intents.push(Intent::CreateFileAt {
            node: row.resource,
            parent: row.asset,
            name: role.resource_name(row.resource),
            content,
            modified_ms,
        });
        let info = ResourceInfo {
            role,
            digest: row.digest.unwrap_or([0; 32]),
            upload: Some(row.name),
            uti: req.asset.uti.clone(),
        };
        intents.push(Intent::SetMeta {
            node: row.resource,
            key: K_RESOURCE.into(),
            value: Some(info.encode()),
        });
        let results = r.driver.submit(intents, &r.cancel).await?;
        self.refresh(r).await;
        self.inner.bump();
        for res in results {
            if let Err(reason) = res
                && reason != "the id exists"
            {
                return Err(AppError::Rejected(reason));
            }
        }
        self.retire_superseded(r, row.asset, role, row.resource).await?;
        if !asset_exists && role == ResourceRole::Original {
            // Automatic backup: the phone's original next to a re-encoded copy of the same photo.
            self.settle_same_photo(row.asset, &facts, req.asset.capture).await;
        }
        Ok(())
    }

    /// The asset's files of `role` that a new resource `kept` of that role supersedes
    /// ([`ResourceRole::supersedes_older`]; none for the roles kept side by side).
    fn superseded(
        r: &Running,
        asset: NodeId,
        role: ResourceRole,
        kept: NodeId,
    ) -> AppResult<Vec<NodeId>> {
        if !role.supersedes_older() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for child in
            r.read(|c| c.local_children(asset))?.into_iter().filter(|e| e.present && e.id != kept)
        {
            let same = Self::meta_view(r, child.id)?
                .get(K_RESOURCE)
                .and_then(|v| ResourceInfo::decode(v).ok())
                .is_some_and(|i| i.role == role);
            if same {
                out.push(child.id);
            }
        }
        Ok(out)
    }

    /// A present resource of `asset` in `role` (with this content digest, if given); the one with
    /// the lowest id when several are.
    fn part_of(
        r: &Running,
        asset: NodeId,
        role: ResourceRole,
        digest: Option<&[u8; 32]>,
    ) -> AppResult<Option<NodeId>> {
        let mut found: Option<NodeId> = None;
        for child in r.read(|c| c.local_children(asset))?.into_iter().filter(|e| e.present) {
            let fits = Self::meta_view(r, child.id)?
                .get(K_RESOURCE)
                .and_then(|v| ResourceInfo::decode(v).ok())
                .is_some_and(|i| i.role == role && digest.is_none_or(|d| i.digest == *d));
            if fits && found.is_none_or(|f| child.id.0 < f.0) {
                found = Some(child.id);
            }
        }
        Ok(found)
    }

    /// A re-edit replaces the edit before it: once the new resource is submitted, the older
    /// files of its role leave the asset for good (trash, then delete; their content is
    /// released to garbage collection). Repeated after a crash it finds nothing left to do.
    async fn retire_superseded(
        &self,
        r: &Running,
        asset: NodeId,
        role: ResourceRole,
        kept: NodeId,
    ) -> AppResult<()> {
        let older = Self::superseded(r, asset, role, kept)?;
        if older.is_empty() {
            return Ok(());
        }
        let mut intents = Vec::with_capacity(older.len() * 2);
        for node in older {
            intents.push(Intent::Trash { node });
            intents.push(Intent::Delete { node });
        }
        self.submit_photo(r, intents).await
    }

    /// Imports a local file directly as a resource of a photo (the foreground app's backup
    /// path, the macOS importer, a Google Takeout plan item): no gateway, the normal
    /// encrypted upload. Idempotent: the asset id comes from `draft.source_key` (for Takeout
    /// use `"takeout:" + item id`) or, without one, from the content digest (one item per
    /// content hash); the resource id from asset, role and content, so importing the same
    /// file again changes nothing. Returns `(asset, resource)`.
    ///
    /// Several resources may share a role. For an edit ([`ResourceRole::supersedes_older`]:
    /// edited rendition, edited paired video, adjustment data) a different content replaces
    /// the earlier files of that role (a re-edit); importing a replaced content again changes
    /// nothing (it stays deleted). Originals, paired videos, alternates and `Other` parts are
    /// all kept.
    ///
    /// # Errors
    ///
    /// [`AppError::LocalFile`], [`AppError::Rejected`].
    pub async fn import_photo_resource(
        &self,
        source: &std::path::Path,
        draft: AssetDraft,
    ) -> AppResult<(NodeId, NodeId)> {
        self.ensure_writable()?;
        self.ensure_room()?;
        self.import_photo_resource_named(source, draft, None).await
    }

    /// Tests: imports as cores before resources were named after their id did (the file named
    /// after its role only), to check that libraries made then keep working; `other_id`: under
    /// an id of another scheme (as a part adopted from a gateway upload has).
    ///
    /// # Errors
    ///
    /// As [`Self::import_photo_resource`].
    #[cfg(feature = "test-util")]
    pub async fn import_photo_resource_with_role_name_for_tests(
        &self,
        source: &std::path::Path,
        draft: AssetDraft,
        other_id: bool,
    ) -> AppResult<(NodeId, NodeId)> {
        self.ensure_writable()?;
        self.import_photo_resource_named(source, draft, Some(other_id)).await
    }

    /// `legacy`: tests only — `Some(other_id)` names the file after its role only.
    #[allow(clippy::too_many_lines)]
    async fn import_photo_resource_named(
        &self,
        source: &std::path::Path,
        draft: AssetDraft,
        legacy: Option<bool>,
    ) -> AppResult<(NodeId, NodeId)> {
        let r = self.inner.running()?;
        let path = source.to_path_buf();
        let digest = tokio::task::spawn_blocking(move || -> AppResult<[u8; 32]> {
            use std::io::Read as _;
            let mut f = std::fs::File::open(&path)?;
            let mut h = tcore_crypto::hash::Sha256Hasher::new();
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    return Ok(h.finalize());
                }
                h.update(&buf[..n]);
            }
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
        let role = draft.role.unwrap_or(ResourceRole::Original);
        let asset = draft
            .source_key
            .as_deref()
            .map_or_else(|| photo::asset_for_digest(&digest), photo::asset_for_source);
        let standard = photo::resource_for_import(asset, role, &digest);
        #[cfg(feature = "test-util")]
        let resource = if legacy == Some(true) {
            photo::resource_for_upload(
                &tcore_crypto::rng::random_array(&mut OsRandom)
                    .map_err(|e| AppError::Internal(e.to_string()))?,
            )
        } else {
            standard
        };
        #[cfg(not(feature = "test-util"))]
        let resource = standard;
        // Imported before: under this id, or the same content in this role under another id
        // (adopted from a gateway upload, or named by an earlier scheme) — a no-op.
        let existing = if r.read(|c| c.local_node(resource))?.is_some() {
            Some(resource)
        } else {
            Self::part_of(&r, asset, role, Some(&digest))?
        };
        if let Some(existing) = existing {
            // Finish what a crash may have left (the edit it replaces). An importer asks again
            // when the photo is still not confirmed (its "Retry"): uploads waiting out a
            // back-off are tried now.
            self.retire_superseded(&r, asset, role, existing).await?;
            if !r.read(|c| c.outbox_for(existing))?.is_empty() {
                r.driver.with_engine(tcore_sync::Engine::retry_uploads_now).await;
                r.driver.nudge();
            }
            return Ok((asset, existing));
        }
        let deleted_here = r.read(|c| -> AppResult<bool> {
            Ok(c.prepare_cached("SELECT 1 FROM l_node WHERE id = ?1 AND present = 0")
                .and_then(|mut st| st.exists([resource.as_bytes().as_slice()]))
                .map_err(tcore_meta::MetaError::from)?)
        })?;
        if deleted_here || r.read(|c| SqlTree::new(c, None).tomb(resource))?.is_some() {
            // Deleted for good (or replaced by a later edit), confirmed or still pending: stays
            // so. The answer is the part of this role the asset holds now (the edit that
            // replaced it), so an importer confirms what the library keeps; the deleted id
            // when there is none.
            return Ok((asset, Self::part_of(&r, asset, role, None)?.unwrap_or(resource)));
        }
        let (content, modified, staged) = self.content_for(source, crate::SourceRule::Any).await?;
        let mut intents = self.library_roots(&r)?;
        let facts = AssetFacts {
            kind: draft.kind,
            width: draft.width,
            height: draft.height,
            duration_ms: draft.duration_ms,
            source_device: None,
            source_id: draft.source_key.clone(),
            digest: (role == ResourceRole::Original).then_some(digest),
        };
        let capture = draft.capture.unwrap_or(CaptureTime {
            utc_ms: i64::try_from(modified).unwrap_or(0),
            tz_offset_min: None,
            source: TimeSource::File,
        });
        let created = r.read(|c| c.local_node(asset))?.is_none();
        if created {
            intents.push(Intent::CreateFolderAt {
                node: asset,
                parent: LIBRARY_ROOT,
                name: hex(asset.as_bytes()),
            });
            intents.push(Intent::SetMeta {
                node: asset,
                key: K_ASSET.into(),
                value: Some(facts.encode()),
            });
            intents.push(Intent::SetMeta {
                node: asset,
                key: K_TIME.into(),
                value: Some(capture.encode()),
            });
            if draft.favorite {
                intents.push(Intent::SetMeta {
                    node: asset,
                    key: K_FAVORITE.into(),
                    value: Some(vec![1]),
                });
            }
            if draft.hidden {
                intents.push(Intent::SetMeta {
                    node: asset,
                    key: K_HIDDEN.into(),
                    value: Some(vec![1]),
                });
            }
        } else if role == ResourceRole::Original {
            intents.push(Intent::SetMeta {
                node: asset,
                key: K_ASSET.into(),
                value: Some(facts.encode()),
            });
        }
        // Every resource has a name of its own (role and id): two parts sharing a role (the
        // adjustment bases of an edited Live Photo, both `Other`) or a re-edit never clash.
        let name = if legacy.is_some() {
            role.file_name().to_owned()
        } else {
            role.resource_name(resource)
        };
        intents.push(Intent::CreateFileAt {
            node: resource,
            parent: asset,
            name,
            content,
            modified_ms: modified,
        });
        let info = ResourceInfo { role, digest, upload: None, uti: draft.uti.clone() };
        intents.push(Intent::SetMeta {
            node: resource,
            key: K_RESOURCE.into(),
            value: Some(info.encode()),
        });
        let results = r.driver.submit(intents, &r.cancel).await?;
        self.refresh(&r).await;
        self.inner.bump();
        for res in results {
            if let Err(reason) = res
                && reason != "the id exists"
            {
                if let Some(s) = &staged {
                    let _ = tokio::fs::remove_file(&s.path).await;
                }
                return Err(AppError::Rejected(reason));
            }
        }
        self.retire_superseded(&r, asset, role, resource).await?;
        // The Takeout import decided already, knowing the export's own bursts.
        let from_takeout = draft.source_key.as_deref().is_some_and(|k| k.starts_with("takeout:"));
        if created && role == ResourceRole::Original && !from_takeout {
            // The same photo under other bytes (a re-encoded copy): one stays visible.
            self.settle_same_photo(asset, &facts, Some(capture)).await;
        }
        Ok((asset, resource))
    }

    /// Intents creating the library roots that the local view lacks.
    fn library_roots(&self, r: &Running) -> AppResult<Vec<Intent>> {
        let _ = self;
        let mut out = Vec::new();
        if r.read(|c| c.local_node(LIBRARY_ROOT))?.is_none() {
            out.push(Intent::CreateFolderAt {
                node: LIBRARY_ROOT,
                parent: NodeId::ROOT,
                name: LIBRARY_NAME.into(),
            });
        }
        if r.read(|c| c.local_node(ALBUMS_ROOT))?.is_none() {
            out.push(Intent::CreateFolderAt {
                node: ALBUMS_ROOT,
                parent: LIBRARY_ROOT,
                name: ALBUMS_NAME.into(),
            });
        }
        Ok(out)
    }

    async fn submit_photo(&self, r: &Running, intents: Vec<Intent>) -> AppResult<()> {
        let results = r.driver.submit(intents, &r.cancel).await?;
        self.refresh(r).await;
        self.inner.bump();
        for res in results {
            if let Err(reason) = res {
                return Err(AppError::Rejected(reason));
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------------------------
    // Timeline

    /// Timeline sections (newest first) at a scale.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn photo_sections(&self, scale: Scale, filter: TimelineFilter) -> AppResult<Vec<Section>> {
        let r = self.inner.running()?;
        r.read_index(|c| -> AppResult<Vec<Section>> {
            pdb::refresh_index(c)?;
            Ok(pdb::sections(c, scale, filter)?)
        })
    }

    /// The days (`yyyymmdd`) whose assets changed since `after` (0 at first) and the cursor for
    /// the next call; `None` instead of days when that is not known (the first call, a restart):
    /// then read the sections again. A timeline then re-reads only these days
    /// ([`Self::photo_day_sections`]) instead of every section, whatever the library's size.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn photo_changed_days(&self, after: u64) -> AppResult<(u64, Option<Vec<i32>>)> {
        let r = self.inner.running()?;
        r.read_index(|c| -> AppResult<_> { Ok(pdb::changed_days(c, after)?) })
    }

    /// Day sections of `days` only (newest first; days without assets in the filter left out).
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn photo_day_sections(
        &self,
        filter: TimelineFilter,
        days: &[i32],
    ) -> AppResult<Vec<Section>> {
        let r = self.inner.running()?;
        r.read_index(|c| -> AppResult<Vec<Section>> {
            pdb::refresh_index(c)?;
            Ok(pdb::day_sections(c, filter, days)?)
        })
    }

    /// Counts by kind (photos, videos, Live Photos, screenshots, favourites) and plaintext sizes
    /// of one part of the verified library: `trashed` the trash, `hidden` the hidden assets.
    /// One pass over that part of the index.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn photo_counts(&self, trashed: bool, hidden: bool) -> AppResult<pdb::KindCounts> {
        let r = self.inner.running()?;
        r.read_index(|c| -> AppResult<pdb::KindCounts> {
            pdb::refresh_index(c)?;
            Ok(pdb::counts(c, trashed, hidden)?)
        })
    }

    /// A page of the timeline (newest first) after the previous page's last `(time, id)`,
    /// optionally within one section.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn photo_page(
        &self,
        filter: TimelineFilter,
        within: Option<(Scale, i32)>,
        after: Option<(i64, NodeId)>,
        limit: usize,
    ) -> AppResult<Vec<IndexRow>> {
        let r = self.inner.running()?;
        r.read_index(|c| -> AppResult<Vec<IndexRow>> {
            pdb::refresh_index(c)?;
            Ok(pdb::page(c, filter, within, after, limit.clamp(1, 2000))?)
        })
    }

    /// Assets (trash included) whose original has this content digest.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn photo_duplicates(&self, digest: &[u8; 32]) -> AppResult<Vec<NodeId>> {
        let r = self.inner.running()?;
        r.read_index(|c| -> AppResult<Vec<NodeId>> {
            pdb::refresh_index(c)?;
            Ok(pdb::by_digest(c, digest)?)
        })
    }

    /// Of `assets`, those with changes of this device the server has not accepted yet: a change
    /// of the asset itself or of one of its resources (the file with its content hashes, its
    /// attributes, the thumbnail) still in the outbox. The per-asset form of
    /// [`Status::pending_changes`](crate::Status::pending_changes): an importer confirms a photo
    /// once its own changes are accepted, without waiting for every other photo in flight.
    /// Own changes are accepted in the order they were made, so an asset that has none pending
    /// also has every earlier change it builds on (the library folders) accepted.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn photo_assets_with_pending_changes(
        &self,
        assets: &[NodeId],
    ) -> AppResult<std::collections::BTreeSet<NodeId>> {
        let r = self.inner.running()?;
        let wanted: std::collections::BTreeSet<NodeId> = assets.iter().copied().collect();
        r.read(|c| -> AppResult<std::collections::BTreeSet<NodeId>> {
            // One pass over the outbox's targets (ops are not decoded): an importer asks this
            // for every photo in flight while thousands of ops wait.
            let mut out = std::collections::BTreeSet::new();
            for (node, parent) in c.outbox_targets()? {
                if wanted.contains(&node) {
                    out.insert(node);
                } else if let Some(p) = parent
                    && wanted.contains(&p)
                {
                    out.insert(p);
                }
            }
            Ok(out)
        })
    }

    /// Of `assets`, those with content of this device that cannot get onto the storage: an
    /// upload of the asset or one of its resources failed `UPLOAD_TROUBLE_FAILURES` times in a
    /// row (each a transfer that gave up after its own retries; the core keeps trying with a
    /// growing back-off). An importer reports these instead of waiting for a confirmation that
    /// may never come.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub async fn photo_assets_with_upload_trouble(
        &self,
        assets: &[NodeId],
    ) -> AppResult<std::collections::BTreeSet<NodeId>> {
        let r = self.inner.running()?;
        let failing = r.driver.with_engine(|e| e.failing_uploads(UPLOAD_TROUBLE_FAILURES)).await;
        let mut out = std::collections::BTreeSet::new();
        if failing.is_empty() {
            return Ok(out);
        }
        let wanted: std::collections::BTreeSet<NodeId> = assets.iter().copied().collect();
        r.read(|c| -> AppResult<()> {
            for blob in failing {
                for target in c.outbox_targets_of_blob(blob)? {
                    if wanted.contains(&target) {
                        out.insert(target);
                    } else if let Some(e) = c.local_node(target)?
                        && wanted.contains(&e.parent)
                    {
                        out.insert(e.parent);
                    }
                }
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// Attributes of a node as this device sees them: the verified value with this device's
    /// pending changes applied in order.
    fn meta_view(r: &Running, node: NodeId) -> AppResult<BTreeMap<String, Vec<u8>>> {
        r.read(|c| -> AppResult<BTreeMap<String, Vec<u8>>> {
            let mut m = SqlTree::new(c, None).meta(node)?;
            for row in c.outbox_for(node)? {
                if let TreeOp::SetMeta { node: n, key, value } = row.op
                    && n == node
                {
                    match value {
                        Some(v) => m.insert(key, v),
                        None => m.remove(&key),
                    };
                }
            }
            Ok(m)
        })
    }

    /// One asset with its resources and albums (pending own edits included).
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], database failures.
    pub fn photo_asset(&self, id: NodeId) -> AppResult<AssetDetail> {
        let r = self.inner.running()?;
        let (entry, m, resources) = Self::asset_parts(&r, id)?.ok_or(AppError::NotFound)?;
        let facts =
            m.get(K_ASSET).and_then(|v| AssetFacts::decode(v).ok()).ok_or(AppError::NotFound)?;
        let albums = self.albums_containing(&r, id)?;
        Ok(AssetDetail {
            id,
            facts,
            capture: m.get(K_TIME).and_then(|v| CaptureTime::decode(v).ok()),
            favorite: m.get(K_FAVORITE).is_some_and(|v| v.first() == Some(&1)),
            hidden: m.get(K_HIDDEN).is_some_and(|v| v.first() == Some(&1)),
            trashed: entry.trashed,
            caption: m.get(K_CAPTION).and_then(|v| String::from_utf8(v.clone()).ok()),
            keywords: m
                .get(K_KEYWORDS)
                .and_then(|v| photo::decode_keywords(v).ok())
                .unwrap_or_default(),
            resources,
            albums,
        })
    }

    /// An asset of the library (its local entry, attributes and resources); `None` when there
    /// is no such asset.
    fn asset_parts(r: &Running, id: NodeId) -> AppResult<Option<AssetParts>> {
        let Some(entry) =
            r.read(|c| c.local_node(id))?.filter(|e| e.present && e.parent == LIBRARY_ROOT)
        else {
            return Ok(None);
        };
        let m = Self::meta_view(r, id)?;
        if !m.contains_key(K_ASSET) {
            return Ok(None);
        }
        let mut resources = Vec::new();
        let children = r.read(|c| c.local_children(id))?;
        for child in children.into_iter().filter(|e| e.present).map(crate::tree::Entry::from) {
            let rm = Self::meta_view(r, child.id)?;
            let info = rm.get(K_RESOURCE).and_then(|v| ResourceInfo::decode(v).ok());
            let uploaded =
                Self::head_version(r, child.id).is_ok_and(|v| super::version_uploaded(&v));
            resources.push(ResourceEntry {
                id: child.id,
                role: info.as_ref().map_or(ResourceRole::Other, |i| i.role),
                size: child.size,
                digest: info.as_ref().map(|i| i.digest),
                uti: info.and_then(|i| i.uti),
                uploaded,
            });
        }
        resources.sort_by_key(|x| (x.role, x.id));
        Ok(Some((entry, m, resources)))
    }

    /// Of `assets`, those the library has, with their resources: whether each is uploaded and
    /// whether the asset still has changes of this device pending. Local only (no network), one
    /// call per page of an importer's queue: it recognises photos already in the library
    /// without reading (or downloading) their originals. Assets the library does not have are
    /// left out.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn photo_asset_states(&self, assets: &[NodeId]) -> AppResult<Vec<AssetState>> {
        let r = self.inner.running()?;
        let pending = self.photo_assets_with_pending_changes(assets)?;
        let mut out = Vec::new();
        for &id in assets {
            if let Some((entry, _, resources)) = Self::asset_parts(&r, id)? {
                out.push(AssetState {
                    id,
                    trashed: entry.trashed,
                    pending: pending.contains(&id),
                    resources,
                });
            }
        }
        Ok(out)
    }

    /// Whether this device has caught up with the account's library since it opened (its
    /// changes fetched, the storage's checkpoints read): before that, "not in the library" may
    /// only mean "not fetched yet" (a fresh sign-in).
    pub async fn photo_library_ready(&self) -> bool {
        let Ok(r) = self.inner.running() else { return false };
        r.driver.with_engine(|e| e.session_ready()).await
    }

    fn albums_containing(&self, r: &Running, asset: NodeId) -> AppResult<Vec<NodeId>> {
        let key = photo::member_key(asset);
        let mut out: Vec<NodeId> = r.read(|c| -> AppResult<Vec<NodeId>> {
            let mut st = c
                .prepare_cached("SELECT node FROM r_meta WHERE key = ?1")
                .map_err(tcore_meta::MetaError::from)?;
            let rows = st
                .query_map([key.as_str()], |row| row.get::<_, Vec<u8>>(0))
                .map_err(tcore_meta::MetaError::from)?
                .filter_map(Result::ok)
                .filter_map(|b| <[u8; 16]>::try_from(b.as_slice()).ok().map(NodeId))
                .collect();
            Ok(rows)
        })?;
        for row in r.read(|c| c.outbox_containing(key.as_bytes()))? {
            if let TreeOp::SetMeta { node, key: k, value } = row.op
                && k == key
            {
                out.retain(|n| *n != node);
                if value.is_some() {
                    out.push(node);
                }
            }
        }
        out.retain(|a| {
            r.read(|c| c.local_node(*a)).ok().flatten().is_some_and(|e| e.present && !e.trashed)
        });
        out.sort();
        out.dedup();
        let _ = self;
        Ok(out)
    }

    fn check_asset(&self, r: &Running, id: NodeId) -> AppResult<()> {
        let _ = self;
        let e = r.read(|c| c.local_node(id))?.filter(|e| e.present).ok_or(AppError::NotFound)?;
        if e.parent != LIBRARY_ROOT || photo::is_reserved(id) {
            return Err(AppError::NotFound);
        }
        Ok(())
    }

    async fn set_asset_attr(&self, id: NodeId, key: &str, value: Option<Vec<u8>>) -> AppResult<()> {
        let r = self.inner.running()?;
        self.check_asset(&r, id)?;
        self.submit_photo(&r, vec![Intent::SetMeta { node: id, key: key.into(), value }]).await
    }

    /// One attribute of an asset as this device sees it (pending changes included); the Takeout
    /// import reads what an existing asset already has before it adds what it knows.
    ///
    /// # Errors
    ///
    /// Not signed in, database failures.
    pub fn photo_asset_attr(&self, id: NodeId, key: &str) -> AppResult<Option<Vec<u8>>> {
        let r = self.inner.running()?;
        Ok(Self::meta_view(&r, id)?.remove(key))
    }

    /// Sets or clears an asset's recorded location ([`photo::K_LOCATION`]).
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], [`AppError::Rejected`].
    pub async fn set_photo_location(
        &self,
        id: NodeId,
        location: Option<photo::GeoPoint>,
    ) -> AppResult<()> {
        self.ensure_writable()?;
        self.set_asset_attr(id, photo::K_LOCATION, location.map(|g| g.encode())).await
    }

    /// Links an asset to the one kept in its place (`p.same`).
    pub(crate) async fn set_photo_same_as(&self, id: NodeId, kept: NodeId) -> AppResult<()> {
        self.set_asset_attr(id, photo::K_SAME_AS, Some(kept.as_bytes().to_vec())).await
    }

    /// Assets (trash and hidden included) captured between `from_ms` and `to_ms`.
    ///
    /// # Errors
    ///
    /// Not signed in, database failures.
    pub fn photo_rows_in_time_window(
        &self,
        from_ms: i64,
        to_ms: i64,
    ) -> AppResult<Vec<pdb::IndexRow>> {
        let r = self.inner.running()?;
        r.read_index(|c| -> AppResult<Vec<pdb::IndexRow>> {
            pdb::refresh_index(c)?;
            Ok(pdb::in_time_window(c, from_ms, to_ms)?)
        })
    }

    /// Marks or unmarks an asset as a favourite (last change in log order wins).
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], [`AppError::Rejected`].
    pub async fn set_photo_favorite(&self, id: NodeId, favorite: bool) -> AppResult<()> {
        self.ensure_writable()?;
        self.set_asset_attr(id, K_FAVORITE, favorite.then(|| vec![1])).await
    }

    /// Hides or shows an asset.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], [`AppError::Rejected`].
    pub async fn set_photo_hidden(&self, id: NodeId, hidden: bool) -> AppResult<()> {
        self.ensure_writable()?;
        self.set_asset_attr(id, K_HIDDEN, hidden.then(|| vec![1])).await
    }

    /// Sets or clears an asset's caption.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] (too long), [`AppError::NotFound`].
    pub async fn set_photo_caption(&self, id: NodeId, caption: Option<&str>) -> AppResult<()> {
        self.ensure_writable()?;
        let v = caption.map(str::trim).filter(|c| !c.is_empty()).map(|c| c.as_bytes().to_vec());
        if v.as_ref().is_some_and(|c| c.len() > photo::MAX_CAPTION) {
            return Err(AppError::InvalidInput("caption too long".into()));
        }
        self.set_asset_attr(id, K_CAPTION, v).await
    }

    /// Replaces an asset's keywords (the whole list is one value: last change wins).
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] (too many or too long), [`AppError::NotFound`].
    pub async fn set_photo_keywords(&self, id: NodeId, keywords: &[String]) -> AppResult<()> {
        self.ensure_writable()?;
        let mut k: Vec<String> =
            keywords.iter().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect();
        k.sort();
        k.dedup();
        if k.len() > photo::MAX_KEYWORDS || k.iter().any(|s| s.len() > photo::MAX_KEYWORD) {
            return Err(AppError::InvalidInput("keywords".into()));
        }
        self.set_asset_attr(id, K_KEYWORDS, (!k.is_empty()).then(|| photo::encode_keywords(&k)))
            .await
    }

    /// Sets the capture time (provenance [`TimeSource::User`]).
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`].
    pub async fn set_photo_capture_time(
        &self,
        id: NodeId,
        utc_ms: i64,
        tz_offset_min: Option<i16>,
    ) -> AppResult<()> {
        self.ensure_writable()?;
        let t = CaptureTime { utc_ms, tz_offset_min, source: TimeSource::User };
        self.set_asset_attr(id, K_TIME, Some(t.encode())).await
    }

    /// Moves assets to the trash.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], [`AppError::Rejected`].
    pub async fn trash_photos(&self, ids: &[NodeId]) -> AppResult<()> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        for id in ids {
            self.check_asset(&r, *id)?;
        }
        self.submit_photo(&r, ids.iter().map(|n| Intent::Trash { node: *n }).collect()).await
    }

    /// Takes assets out of the trash.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], [`AppError::Rejected`].
    pub async fn restore_photos(&self, ids: &[NodeId]) -> AppResult<()> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        self.submit_photo(&r, ids.iter().map(|n| Intent::Restore { node: *n }).collect()).await
    }

    /// Deletes assets in the trash permanently (with their resources; an edit another device
    /// made that this device had not seen keeps the asset, META-MODEL §4).
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`] if one is not in the trash.
    pub async fn delete_photos(&self, ids: &[NodeId]) -> AppResult<()> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        self.submit_photo(&r, ids.iter().map(|n| Intent::Delete { node: *n }).collect()).await
    }

    // ------------------------------------------------------------------------------------
    // Albums

    /// Albums and album folders inside `parent` (`None`: the top level; a folder; or an album:
    /// its sub-albums), in their order.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn photo_albums(&self, parent: Option<NodeId>) -> AppResult<Vec<AlbumEntry>> {
        let r = self.inner.running()?;
        self.albums_in(&r, parent.unwrap_or(ALBUMS_ROOT))
    }

    fn sibling_key(&self, siblings: &[AlbumEntry], after: Option<NodeId>) -> AppResult<String> {
        let _ = self;
        let pos = match after {
            None => 0,
            Some(a) => siblings.iter().position(|s| s.id == a).map_or(siblings.len(), |p| p + 1),
        };
        let before = pos.checked_sub(1).and_then(|p| siblings.get(p)).map(|s| s.order.as_str());
        let next = siblings.get(pos).map(|s| s.order.as_str());
        order_key(before, next)
    }

    /// Creates an album (or, with `folder`, a folder of albums) in `parent` (`None`: top
    /// level; an album: a sub-album, never a folder), placed after `after` (`None`: first).
    /// Returns its id.
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`].
    pub async fn create_photo_album(
        &self,
        parent: Option<NodeId>,
        name: &str,
        folder: bool,
        after: Option<NodeId>,
    ) -> AppResult<NodeId> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let parent = parent.unwrap_or(ALBUMS_ROOT);
        if Self::album_kind(&r, parent)? == Some(1) {
            if folder {
                return Err(AppError::InvalidInput("a folder cannot go inside an album".into()));
            }
            return self.create_sub_album(&r, parent, album_name(name)?, after).await;
        }
        Self::check_folder(&r, parent)?;
        if Self::album_depth(&r, parent)? + 1 > photo::MAX_ALBUM_DEPTH {
            return Err(AppError::Rejected("albums nest at most five levels deep".into()));
        }
        let name = album_name(name)?;
        let siblings = self.photo_albums(Some(parent))?;
        let order = self.sibling_key(&siblings, after)?;
        let id = NodeId::random(&mut OsRandom).map_err(|e| AppError::Internal(e.to_string()))?;
        let mut intents = self.library_roots(&r)?;
        intents.push(Intent::CreateFolderAt { node: id, parent, name: hex(id.as_bytes()) });
        intents.push(Intent::SetMeta {
            node: id,
            key: K_ALBUM.into(),
            value: Some(vec![if folder { 2 } else { 1 }]),
        });
        intents.push(Intent::SetMeta {
            node: id,
            key: K_NAME.into(),
            value: Some(name.into_bytes()),
        });
        intents.push(Intent::SetMeta {
            node: id,
            key: K_ORDER.into(),
            value: Some(order.into_bytes()),
        });
        self.submit_photo(&r, intents).await?;
        Ok(id)
    }

    /// `parent` is the albums root or a folder of albums.
    fn check_folder(r: &Running, parent: NodeId) -> AppResult<()> {
        if parent == ALBUMS_ROOT {
            return Ok(());
        }
        let m = Self::meta_view(r, parent)?;
        if m.get(K_ALBUM).and_then(|v| v.first().copied()) == Some(2) {
            Ok(())
        } else {
            Err(AppError::InvalidInput("not a folder of albums".into()))
        }
    }

    /// Levels from the albums root down to `node` (the root is 0).
    fn album_depth(r: &Running, node: NodeId) -> AppResult<usize> {
        let mut at = node;
        for depth in 0..64 {
            if at == ALBUMS_ROOT {
                return Ok(depth);
            }
            at = r.read(|c| c.local_node(at))?.ok_or(AppError::NotFound)?.parent;
        }
        Err(AppError::InvalidInput("not an album".into()))
    }

    /// Levels of `node`'s subtree (an album is 1).
    fn album_height(r: &Running, node: NodeId) -> AppResult<usize> {
        let children = r.read(|c| c.local_children(node))?;
        let mut h = 0;
        for c in
            children.into_iter().filter(|e| e.present && e.kind == tcore_meta::NodeKind::Folder)
        {
            h = h.max(Self::album_height(r, c.id)?);
        }
        Ok(h + 1)
    }

    /// Renames an album or folder (names may repeat; last rename in log order wins).
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`], [`AppError::Rejected`].
    pub async fn rename_photo_album(&self, album: NodeId, name: &str) -> AppResult<()> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let name = album_name(name)?;
        self.submit_photo(
            &r,
            vec![Intent::SetMeta {
                node: album,
                key: K_NAME.into(),
                value: Some(name.into_bytes()),
            }],
        )
        .await
    }

    /// Moves an album or folder into `parent` (`None`: top level) after `after` (`None`:
    /// first). Moving a folder into itself is refused (and a concurrent cycle is a no-op in
    /// the log). An album may go into another album (with its sub-albums; not into itself or
    /// one of its sub-albums); a folder may not.
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`].
    pub async fn move_photo_album(
        &self,
        album: NodeId,
        parent: Option<NodeId>,
        after: Option<NodeId>,
    ) -> AppResult<()> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let parent = parent.unwrap_or(ALBUMS_ROOT);
        match Self::album_kind(&r, album)? {
            Some(1) => return self.move_album_tree(&r, album, parent, after).await,
            Some(_) => {}
            None => return Err(AppError::NotFound),
        }
        Self::check_folder(&r, parent)?;
        if Self::album_depth(&r, parent)? + Self::album_height(&r, album)? > photo::MAX_ALBUM_DEPTH
        {
            return Err(AppError::Rejected("albums nest at most five levels deep".into()));
        }
        let siblings: Vec<AlbumEntry> =
            self.photo_albums(Some(parent))?.into_iter().filter(|s| s.id != album).collect();
        let order = self.sibling_key(&siblings, after)?;
        let current = r.read(|c| c.local_node(album))?.ok_or(AppError::NotFound)?;
        let mut intents = Vec::new();
        if current.parent != parent {
            intents.push(Intent::Move { node: album, parent, name: None });
        }
        intents.push(Intent::SetMeta {
            node: album,
            key: K_ORDER.into(),
            value: Some(order.into_bytes()),
        });
        self.submit_photo(&r, intents).await
    }

    /// Deletes an album (the photos stay in the library; its sub-albums move up one level) or
    /// a folder (its albums and folders move up to the folder's parent)
    /// permanently.
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`].
    pub async fn delete_photo_album(&self, album: NodeId) -> AppResult<()> {
        self.delete_photo_album_with(album, false).await
    }

    /// [`Profile::delete_photo_album`], choosing what happens to an album's sub-albums: they
    /// move up one level (`delete_sub_albums` false) or are deleted with it. Photos always
    /// stay in the library.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], [`AppError::Rejected`].
    pub async fn delete_photo_album_with(
        &self,
        album: NodeId,
        delete_sub_albums: bool,
    ) -> AppResult<()> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        self.delete_album_node(&r, album, delete_sub_albums).await
    }

    /// Members of an album in their order.
    ///
    /// # Errors
    ///
    /// Database failures.
    pub fn photo_album_members(&self, album: NodeId) -> AppResult<Vec<NodeId>> {
        let r = self.inner.running()?;
        Ok(Self::members(&r, album)?.into_iter().map(|(_, a)| a).collect())
    }

    /// How many photos of `album` have not arrived: another device added them, and their
    /// content is not on the storage yet (its uploads wait, or its storage is full). Such a
    /// photo is in the album at once, but without a file. Photos in the trash or deleted since
    /// do not count. The device that has the content shows it and counts none.
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`]; database failures.
    pub fn photo_album_waiting(&self, album: NodeId) -> AppResult<u64> {
        let r = self.inner.running()?;
        let meta = Self::meta_view(&r, album)?;
        r.read(|c| {
            let tree = SqlTree::new(c, None);
            let mut waiting = 0;
            for photo in meta.keys().filter_map(|k| photo::member_of_key(k)) {
                let waits = match c.local_node(photo)? {
                    None => tree.tomb(photo)?.is_none(),
                    Some(e) if !e.present || e.trashed => false,
                    Some(_) => c
                        .local_children(photo)?
                        .iter()
                        .all(|f| f.kind == tcore_meta::NodeKind::Folder),
                };
                waiting += u64::from(waits);
            }
            Ok(waiting)
        })
    }

    fn members(r: &Running, album: NodeId) -> AppResult<Vec<(String, NodeId)>> {
        let m = Self::meta_view(r, album)?;
        let mut v: Vec<(String, NodeId)> = m
            .iter()
            .filter_map(|(k, val)| {
                photo::member_of_key(k).map(|a| (String::from_utf8_lossy(val).into_owned(), a))
            })
            .filter(|(_, a)| {
                r.read(|c| c.local_node(*a)).ok().flatten().is_some_and(|e| e.present && !e.trashed)
            })
            .collect();
        v.sort();
        Ok(v)
    }

    /// Adds assets to an album after `after` (`None`: at the end), in the given order.
    /// Assets already in it are moved there.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], [`AppError::Rejected`].
    pub async fn add_to_photo_album(
        &self,
        album: NodeId,
        assets: &[NodeId],
        after: Option<NodeId>,
    ) -> AppResult<()> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let m = Self::meta_view(&r, album)?;
        if m.get(K_ALBUM).and_then(|v| v.first().copied()) != Some(1) {
            return Err(AppError::InvalidInput("not an album".into()));
        }
        for a in assets {
            self.check_asset(&r, *a)?;
        }
        let members: Vec<(String, NodeId)> =
            Self::members(&r, album)?.into_iter().filter(|(_, a)| !assets.contains(a)).collect();
        let pos = match after {
            None => members.len(),
            Some(x) => members.iter().position(|(_, a)| *a == x).map_or(members.len(), |p| p + 1),
        };
        let before = pos.checked_sub(1).and_then(|p| members.get(p)).map(|(k, _)| k.as_str());
        let next = members.get(pos).map(|(k, _)| k.as_str());
        // All keys at once (bisection): one after another, ~450 photos used up the order keys
        // and the whole add failed (album sync of a large phone folder, 2026-12-22).
        let keys = photo::order_keys_between(before, next, assets.len(), &mut OsRandom)
            .map_err(|e| AppError::Internal(e.to_string()))?
            .ok_or_else(|| AppError::Internal("no order key between neighbours".into()))?;
        let intents = assets
            .iter()
            .zip(keys)
            .map(|(a, k)| Intent::SetMeta {
                node: album,
                key: photo::member_key(*a),
                value: Some(k.into_bytes()),
            })
            .collect();
        self.submit_photo(&r, intents).await
    }

    /// Removes assets from an album.
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`].
    pub async fn remove_from_photo_album(&self, album: NodeId, assets: &[NodeId]) -> AppResult<()> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let intents = assets
            .iter()
            .map(|a| Intent::SetMeta { node: album, key: photo::member_key(*a), value: None })
            .collect();
        self.submit_photo(&r, intents).await
    }
}

impl Profile {
    // ------------------------------------------------------------------------------------
    // Changes, thumbnails

    /// A stream that yields whenever the library may have changed (an op applied, an own
    /// change made): re-read the sections and pages shown. The first call yields at once.
    #[must_use]
    pub fn watch_photos(&self) -> PhotoWatch {
        PhotoWatch { rx: self.inner.generations.subscribe(), first: true }
    }

    /// The asset's primary resource (edited rendition if any, else the original, else the
    /// first by role and id, as [`Profile::photo_asset`] orders them): where its thumbnail and
    /// preview live. Reads only the asset's files and their roles (a grid asks this for every
    /// tile).
    fn primary_resource(&self, asset: NodeId) -> AppResult<NodeId> {
        let r = self.inner.running()?;
        let entry =
            r.read(|c| c.local_node(asset))?.filter(|e| e.present).ok_or(AppError::NotFound)?;
        if entry.parent != LIBRARY_ROOT || !Self::meta_view(&r, asset)?.contains_key(K_ASSET) {
            return Err(AppError::NotFound);
        }
        let mut resources: Vec<(ResourceRole, NodeId)> = Vec::new();
        for child in r.read(|c| c.local_children(asset))?.into_iter().filter(|e| e.present) {
            let role = Self::meta_view(&r, child.id)?
                .get(K_RESOURCE)
                .and_then(|v| ResourceInfo::decode(v).ok())
                .map_or(ResourceRole::Other, |i| i.role);
            resources.push((role, child.id));
        }
        resources.sort();
        resources
            .iter()
            .find(|(role, _)| *role == ResourceRole::Edited)
            .or_else(|| resources.iter().find(|(role, _)| *role == ResourceRole::Original))
            .or_else(|| resources.first())
            .map(|(_, id)| *id)
            .ok_or(AppError::NotFound)
    }

    /// Stores the thumbnail (or preview) the app rendered for an asset (encrypted, synced,
    /// bound to the asset's primary resource version: a new edit makes it stale).
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], as [`Profile::put_thumbnail`].
    pub async fn put_photo_thumbnail(&self, asset: NodeId, image: &[u8]) -> AppResult<()> {
        self.ensure_writable()?;
        let res = self.primary_resource(asset)?;
        self.put_thumbnail(res, image).await
    }

    /// An asset's thumbnail, if one was stored (ciphertext cached locally, bounded).
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], as [`Profile::thumbnail`].
    pub async fn photo_thumbnail(
        &self,
        asset: NodeId,
    ) -> AppResult<Option<crate::thumbs::Thumbnail>> {
        let res = self.primary_resource(asset)?;
        self.thumbnail(res).await
    }
}

impl Profile {
    /// Deletes thumbnails and previews on the storage that no item names any more (for
    /// example those of permanently deleted photos) and that are older than a week. Runs only
    /// while this device is caught up with the log and allowed to delete (verification not
    /// halted or unsettled, the same gate as garbage collection). Returns how many were
    /// deleted. A thumbnail is regenerable: the worst case of a device offline for over a week
    /// with an unsent thumbnail is a missing thumbnail, never missing photo content.
    ///
    /// # Errors
    ///
    /// [`AppError::Halted`], storage and database failures.
    pub async fn collect_thumbnail_garbage(&self) -> AppResult<u64> {
        self.ensure_writable()?;
        self.collect_thumbnail_garbage_older_than(super::THUMB_GARBAGE_AGE).await
    }

    /// Tests: [`Profile::collect_thumbnail_garbage`] with another minimum age.
    ///
    /// # Errors
    ///
    /// As [`Profile::collect_thumbnail_garbage`].
    #[cfg(feature = "test-util")]
    pub async fn collect_thumbnail_garbage_for_tests(&self, min_age: Duration) -> AppResult<u64> {
        self.ensure_writable()?;
        self.collect_thumbnail_garbage_older_than(min_age).await
    }

    async fn collect_thumbnail_garbage_older_than(&self, min_age: Duration) -> AppResult<u64> {
        let r = self.inner.running()?;
        let gate = |r: &Running| {
            let d = Arc::clone(&r.driver);
            async move { d.with_engine(|e| e.deletion_safe()).await.unwrap_or(false) }
        };
        let st = self.status();
        if !gate(&r).await || st.applied_seq < st.server_head {
            return Ok(0);
        }
        let garbage = self.thumbnail_garbage_older_than(&r, min_age).await?;
        let mut deleted = 0u64;
        for chunk in garbage.paths.chunks(32) {
            if !gate(&r).await {
                break;
            }
            let paths: Vec<BlobPath> =
                chunk.iter().filter_map(|p| BlobPath::new(p.clone()).ok()).collect();
            for res in r.store.delete_many(Lane::Bulk, &paths).await {
                match res {
                    Ok(()) => deleted += 1,
                    Err(StoreError::NotFound) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(deleted)
    }
}

/// Library changes (see [`Profile::watch_photos`]).
#[derive(Debug)]
pub struct PhotoWatch {
    rx: tokio::sync::watch::Receiver<u64>,
    first: bool,
}

impl PhotoWatch {
    /// The next change generation; `None` when the profile is gone.
    pub async fn next(&mut self) -> Option<u64> {
        if self.first {
            self.first = false;
            return Some(*self.rx.borrow_and_update());
        }
        self.rx.changed().await.ok()?;
        Some(*self.rx.borrow_and_update())
    }
}

/// Failed transfers in a row after which an upload counts as trouble for an importer
/// ([`Profile::photo_assets_with_upload_trouble`]).
pub const UPLOAD_TROUBLE_FAILURES: u64 = 3;

fn album_name(name: &str) -> AppResult<String> {
    let n: String = name.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_owned();
    if n.is_empty() || n.len() > 255 {
        return Err(AppError::InvalidInput("album name".into()));
    }
    Ok(n)
}

fn order_key(before: Option<&str>, after: Option<&str>) -> AppResult<String> {
    photo::order_between(before, after, &mut OsRandom)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or_else(|| AppError::Internal("no order key between neighbours".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_inbox_of_a_storage_root_is_below_it() {
        use super::super::inbox_path_for_root as inbox;
        let account = crate::account_root(tcore_api::AccountId([0xab; 16]));
        for (root, want) in [
            (account.as_str(), format!("{account}/inbox")),
            ("tdrive/v1", "tdrive/v1/inbox".to_owned()),
            ("tdrive/v1/", "tdrive/v1/inbox".to_owned()),
            ("/home/u/tdrive/v1", "/home/u/tdrive/v1/inbox".to_owned()),
            ("", "inbox".to_owned()),
            ("/", "inbox".to_owned()),
        ] {
            assert_eq!(inbox(root), want, "{root:?}");
            // What adoption needs: the inbox is found below the drive's root.
            assert_eq!(inbox_relative(root, &want), Some("inbox".into()), "{root:?}");
        }
    }

    #[test]
    fn inbox_paths() {
        assert_eq!(inbox_relative("tdrive/v1", "tdrive/v1/inbox"), Some("inbox".into()));
        assert_eq!(
            inbox_relative("/home/u/tdrive/v1/", "/home/u/tdrive/v1/inbox/"),
            Some("inbox".into())
        );
        assert_eq!(inbox_relative("tdrive/v1", "other/inbox"), None);
        assert_eq!(inbox_relative("tdrive/v1", "tdrive/v1"), None);
        assert_eq!(inbox_relative("tdrive/v1", "tdrive/v10/inbox"), None);
    }

    #[test]
    fn requests_round_trip() {
        let r = AdoptionRequest {
            name: [7; 16],
            upload_id: Some(UploadId([1; 16])),
            mode: UploadMode::Ciphertext,
            expected_digest: Some([2; 32]),
            expected_blobs: Some(1),
            expected_plaintext: None,
            asset: AssetDraft {
                source_key: Some("A/1".into()),
                role: Some(ResourceRole::LiveVideo),
                capture: Some(CaptureTime {
                    utc_ms: 5,
                    tz_offset_min: Some(60),
                    source: TimeSource::Embedded,
                }),
                kind: 3,
                width: 1,
                height: 2,
                duration_ms: 3,
                favorite: true,
                uti: Some("public.mov".into()),
                hidden: true,
            },
        };
        assert_eq!(AdoptionRequest::decode(&r.encode()), Some(r.clone()));
        // A record written before the hidden flag (version 1) still decodes, as not hidden.
        let mut old = r.encode();
        old[0] = 1;
        old.pop();
        let decoded = AdoptionRequest::decode(&old).unwrap();
        assert!(!decoded.asset.hidden);
        assert_eq!(decoded.asset.uti.as_deref(), Some("public.mov"));
        let (a, res) = r.ids();
        assert_eq!(a, photo::asset_for_source("A/1"));
        assert_eq!(res, photo::resource_for_upload(&[7; 16]));
    }
}
