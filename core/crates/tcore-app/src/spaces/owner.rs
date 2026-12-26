// SPDX-License-Identifier: Apache-2.0
//! The owner's side: album storage access for the server, sharing a library album, publishing
//! its items (hard links, re-encrypted thumbnails and small files, 0x05 wraps), invites, joins,
//! members, the contribution limit, signed heads, delete propagation and closing.

use bytes::Bytes;
use tcore_api::spaces::SpaceBoxTarget;
use tcore_api::{CancelToken, Password};
use tcore_crypto::rng::random_array;
use tcore_crypto::wrap::unwrap_file_key;
use tcore_crypto::{FileId, FileKey, ObjectId, OsRandom};
use tcore_meta::NodeId;
use tcore_meta::op::{Content, Version};
use tcore_space::body::{
    FileEntry, FileRole, InfoBody, ItemManifest, ItemRefBody, Location, SegmentEntry,
};
use tcore_space::entry::{Kind, SignedHead};
use tcore_space::invite::{InviteLink, InviteSecret};
use tcore_space::state::SpaceState;
use tcore_space::{SpaceId, names};
use tcore_store::sftp::KeyInstallAuth;
use tcore_store::{BlobPath, Lane, PutManyOptions, StoreError};
use zeroize::Zeroizing;

use super::local::{LocalInvite, LocalSpace, Store};
use super::{Me, SharedInvite, hex, unhex16};
use crate::error::{AppError, AppResult};
use crate::profile::{Profile, Running};

/// Age after which a contribution that no item names is deleted from the inbox.
pub(crate) const ORPHAN_AGE_SECS: u64 = 3 * 86_400;

/// Content parameters of objects written for albums (re-encrypted thumbnails and small files,
/// contributions): 1 MiB blocks, 8 blocks per segment, so every segment fits one request.
pub(crate) fn album_params() -> tcore_format::content::ContentParams {
    tcore_format::content::ContentParams::new(1 << 20, 8).expect("valid parameters")
}

fn internal(e: impl std::fmt::Display) -> AppError {
    AppError::Internal(e.to_string())
}

fn path(p: impl Into<String>) -> AppResult<BlobPath> {
    BlobPath::new(p).map_err(internal)
}

/// Encrypts `plain` as a content object under a fresh key and id; returns (file id, key,
/// segments as (bytes, sha256)).
pub(crate) fn encrypt_object(
    plain: &[u8],
) -> AppResult<([u8; 16], FileKey, Vec<(Vec<u8>, [u8; 32])>)> {
    let mut rng = OsRandom;
    let fid: [u8; 16] = random_array(&mut rng).map_err(internal)?;
    let key = FileKey::generate(&mut rng).map_err(internal)?;
    let mut enc =
        tcore_format::content::StreamEncryptor::new(key.clone(), FileId(fid), album_params());
    let mut chunks = enc.update(plain, &mut rng).map_err(internal)?;
    chunks.extend(enc.finish(&mut rng).map_err(internal)?);
    let mut segments: Vec<Vec<u8>> = Vec::new();
    for c in chunks {
        let i = c.segment as usize;
        if segments.len() <= i {
            segments.resize(i + 1, Vec::new());
        }
        segments[i].extend_from_slice(&c.bytes);
    }
    Ok((
        fid,
        key,
        segments
            .into_iter()
            .map(|s| {
                let h = tcore_crypto::hash::sha256(&[&s]);
                (s, h)
            })
            .collect(),
    ))
}

/// As long as the server leaves a set-up that does not move before it takes it over itself.
const PREPARING_STALE_MS: i64 = 10 * 60 * 1000;

#[derive(serde::Serialize, serde::Deserialize)]
struct Preparing {
    state: String,
    since_ms: i64,
}

impl Profile {
    /// The item id of a library asset in an album: keyed by the account's metadata key, the same
    /// on every device of the owner, unlinkable to the asset for anyone else.
    pub(crate) fn space_item_id(&self, space: &SpaceId, asset: NodeId) -> AppResult<[u8; 16]> {
        let mk = self.inner.master_key()?;
        let oid = tcore_crypto::hash::sha256(&[b"tdrive/v1/space/item-of", space, &asset.0]);
        let mut id = [0u8; 16];
        id.copy_from_slice(&oid[..16]);
        let key = mk.metadata_key().blob_key(&ObjectId(id));
        let mut out = [0u8; 16];
        out.copy_from_slice(&key.expose_secret()[..16]);
        Ok(out)
    }

    /// Whether the server can read and write this drive's album folder.
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn shared_album_storage_ready(&self) -> AppResult<bool> {
        Ok(self.shared_album_storage().await? == SharedAlbumStorage::Ready)
    }

    /// Where album storage stands, and on Tyron storage sets it up by itself (nothing is asked
    /// of the person: the server creates restricted access on the box). Only an own Storage Box
    /// needs [`Self::set_up_shared_album_storage`] once (the account password).
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn shared_album_storage(&self) -> AppResult<SharedAlbumStorage> {
        let cancel = CancelToken::new();
        let record = self.inner.connection()?.ok_or(AppError::StorageNotConnected)?;
        let key = match self.inner.api.space_box_key(&cancel).await {
            Ok(k) => k,
            Err(tcore_api::ApiError::NotFound) => None,
            Err(e) => return Err(e.into()),
        };
        if let Some(k) = &key {
            if k.mode != "own" && k.verified_at.is_some() && k.managed.as_deref() == Some("ready") {
                return Ok(SharedAlbumStorage::Ready);
            }
            if k.mode == "own"
                && k.verified_at.is_some()
                && k.host == record.location.host
                && k.username == record.location.user
            {
                return Ok(SharedAlbumStorage::Ready);
            }
        }
        // Tyron storage: the server is at it (about two minutes once per account). Only the state is
        // read then: every start counts against a limit of ten an hour. A server that was
        // restarted in the middle may have forgotten it: started again after a while.
        let state = key.as_ref().and_then(|k| k.managed.as_deref());
        if let Some(s) = state.filter(|s| *s != "ready" && *s != "error")
            && !self.preparing_is_stale(s)
        {
            return Ok(SharedAlbumStorage::Preparing);
        }
        // The server does it: the first time, and again after an error.
        let shares_dir = super::super::shares::shares_dir_for_root(&record.location.root, "")?;
        let spaces_dir = format!("{}spaces", shares_dir.trim_end_matches("shares"));
        match self.inner.api.start_managed_space_box_key(&spaces_dir, &cancel).await {
            Ok(Some(state)) if state == "ready" => Ok(SharedAlbumStorage::Ready),
            // Started too often lately: the server tries again by itself.
            Ok(Some(_)) | Err(tcore_api::ApiError::RateLimited { .. }) => {
                self.note_preparing(state.unwrap_or("provisioning"));
                Ok(SharedAlbumStorage::Preparing)
            }
            Ok(None) => Ok(SharedAlbumStorage::NeedsPassword),
            Err(e) => Err(e.into()),
        }
    }

    fn preparing_file(&self) -> std::path::PathBuf {
        self.directory().join("spaces").join("preparing.json")
    }

    /// Remembers since when the server says `state` (or when it was last started). Kept on disk: the
    /// app may be closed while the person waits.
    fn note_preparing(&self, state: &str) {
        let file = self.preparing_file();
        let seen = Preparing { state: state.to_owned(), since_ms: super::folders::now_ms() };
        if let Some(dir) = file.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(file, serde_json::to_vec(&seen).unwrap_or_default());
    }

    /// The server has said `state` for longer than it works on it.
    fn preparing_is_stale(&self, state: &str) -> bool {
        let seen: Option<Preparing> =
            std::fs::read(self.preparing_file()).ok().and_then(|b| serde_json::from_slice(&b).ok());
        let age = seen.filter(|s| s.state == state).map(|s| super::folders::now_ms() - s.since_ms);
        match age {
            Some(a) if a >= 0 => a >= PREPARING_STALE_MS,
            // First seen, another state, or the clock was set back.
            _ => {
                self.note_preparing(state);
                false
            }
        }
    }

    /// Tests: as if the preparation had last moved `ms` earlier.
    ///
    /// # Panics
    ///
    /// When none is remembered.
    #[cfg(feature = "test-util")]
    pub fn age_storage_preparation_for_tests(&self, ms: i64) {
        let file = self.preparing_file();
        let mut seen: Preparing = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        seen.since_ms -= ms;
        std::fs::write(file, serde_json::to_vec(&seen).unwrap()).unwrap();
    }

    /// Lets the server read `spaces/` and write album inboxes on this drive's storage (password
    /// re-check, key installed on the box, probe verified). Needed once before sharing.
    ///
    /// # Errors
    ///
    /// [`AppError::PasswordRequired`], [`AppError::InvalidCredentials`],
    /// [`AppError::StorageUnreachable`], network errors.
    pub async fn set_up_shared_album_storage(&self, password: Option<String>) -> AppResult<()> {
        self.ensure_writable()?;
        self.set_up_shared_album_storage_in(password, "").await
    }

    /// Tests: as [`Self::set_up_shared_album_storage`] for a test sshd whose home is `home`.
    ///
    /// # Errors
    ///
    /// As [`Self::set_up_shared_album_storage`].
    #[cfg(feature = "test-util")]
    pub async fn set_up_shared_album_storage_for_tests(
        &self,
        password: Option<String>,
        home: &str,
    ) -> AppResult<()> {
        self.set_up_shared_album_storage_in(password, home).await
    }

    async fn set_up_shared_album_storage_in(
        &self,
        password: Option<String>,
        home: &str,
    ) -> AppResult<()> {
        let password = Password::new(password.ok_or(AppError::PasswordRequired)?)?;
        let r = self.inner.running()?;
        let record = self.inner.connection()?.ok_or(AppError::StorageNotConnected)?;
        let cancel = CancelToken::new();
        let shares_dir = super::super::shares::shares_dir_for_root(&record.location.root, home)?;
        let spaces_dir = format!("{}spaces", shares_dir.trim_end_matches("shares"));
        let target = SpaceBoxTarget {
            host: record.location.host.clone(),
            port: record.location.port,
            username: record.location.user.clone(),
            spaces_dir,
            host_key_fingerprint: record.host_key.clone(),
        };
        // A new key replaces the old one on the server; its line must not stay on the box.
        let old = self.inner.api.space_box_key(&cancel).await?;
        let line = self.inner.api.enable_space_box_key(&password, &target, &cancel).await?;
        self.remember_server_key(old.map(Into::into), &line);
        crate::storage::install_line(
            &record.location,
            &record.host_key,
            KeyInstallAuth::Key(record.key()?),
            &line,
            home,
        )
        .await?;
        // The old line goes last, and never fails the set-up: it is remembered until it is gone.
        let _ = self.retire_server_keys(None, home).await;
        let dir = path("spaces")?;
        r.store.create_dir_all(Lane::Interactive, &dir).await?;
        let id: [u8; 16] = random_array(&mut OsRandom).map_err(internal)?;
        let bytes: [u8; 32] = random_array(&mut OsRandom).map_err(internal)?;
        let name = format!("probe-{}", hex(&id));
        let probe = dir.join(&name).map_err(internal)?;
        let put = r
            .store
            .put_many(
                Lane::Interactive,
                vec![(probe.clone(), Bytes::copy_from_slice(&bytes))],
                PutManyOptions::default(),
            )
            .await;
        put.into_iter().next().unwrap_or(Ok(()))?;
        let verified = self
            .inner
            .api
            .verify_space_box_key(&name, &tcore_crypto::hash::sha256(&[&bytes]), &cancel)
            .await;
        let _ = r.store.delete(Lane::Interactive, &probe).await;
        let (ok, detail) = verified?;
        if ok {
            Ok(())
        } else {
            Err(AppError::StorageUnreachable(format!(
                "the server cannot use the album folder ({detail})"
            )))
        }
    }

    /// Shares a library album: creates the shared album (genesis, title, contribution limit) and
    /// publishes its photos. Returns the shared album id (32 hex). The album keeps following the
    /// library album at every sync of the owner's devices.
    ///
    /// # Errors
    ///
    /// [`AppError::Rejected`] when the album storage is not set up
    /// ([`Self::set_up_shared_album_storage`]), storage and network errors.
    pub async fn share_photo_album(
        &self,
        album: NodeId,
        title: &str,
        contribution_limit: u64,
    ) -> AppResult<String> {
        self.ensure_writable()?;
        // On Tyron storage the server may still be setting up: wait a little for it.
        let mut ready = false;
        for _ in 0..30 {
            match self.shared_album_storage().await? {
                SharedAlbumStorage::Ready => {
                    ready = true;
                    break;
                }
                SharedAlbumStorage::Preparing => {
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                }
                SharedAlbumStorage::NeedsPassword => break,
            }
        }
        if !ready {
            return Err(AppError::Rejected("set up album storage first".into()));
        }
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        let space: SpaceId = random_array(&mut OsRandom).map_err(internal)?;
        // The background upkeep sees the album as soon as the server has it: it waits until
        // the share has written its record and published the photos (`Store::owner_lock`).
        let _owner = store.owner_lock(&space).await;
        let (mut state, genesis) = SpaceState::genesis(space, &me.sk, me.device, &mut OsRandom)
            .map_err(super::space_error)?;
        let mut pins = store.pins()?;
        state.apply(&genesis, &me.id, &mut pins).map_err(super::space_error)?;
        self.inner.api.create_space(&genesis.encode(), &cancel).await?;
        let mut local = LocalSpace::new(me.account, me.sk.public_key().0);
        local.album = Some(hex(&album.0));
        store.save_local(&space, &local)?;
        store.append_entry(&space, &genesis)?;
        store.save_pins(&pins)?;
        self.set_shared_album_info(&hex(&space), title, contribution_limit).await?;
        // The first publish needs the library to be current (see `space_publish`); right after
        // a change on this device that takes a moment.
        for _ in 0..20 {
            if self.space_library_current(&cancel).await {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        self.space_owner_sync_locked(&store, &space, &me, &cancel).await?;
        Ok(hex(&space))
    }

    /// Title and members' contribution limit (owner).
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn set_shared_album_info(
        &self,
        id: &str,
        title: &str,
        contribution_limit: u64,
    ) -> AppResult<()> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        let local = store.local(&space)?;
        let owner_ref = if let Some(album) = local.as_ref().and_then(|l| l.album.as_deref()) {
            Some(self.seal_album_ref(&space, &unhex16(album)?)?)
        } else {
            let (state, _) = self.space_state(&store, &space, &me)?;
            state.info().owner_ref.clone()
        };
        let info =
            InfoBody { title: title.chars().take(200).collect(), contribution_limit, owner_ref };
        self.space_append(&store, &space, &me, &cancel, |s| {
            s.encrypted(Kind::SetInfo, &me.sk, me.device, &info, &mut OsRandom)
        })
        .await?;
        self.inner.api.set_space_limit(&space, contribution_limit, &cancel).await?;
        Ok(())
    }

    /// Creates an invite (owner): a link with a fresh secret, valid `days` days (1–7). Anyone
    /// who opens it can only *ask* to join: the owner allows each request with one tap on any
    /// of its devices ([`Self::allow_shared_album_join`]).
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn create_shared_album_invite(&self, id: &str, days: u32) -> AppResult<SharedInvite> {
        self.create_space_invite_with(id, days, None).await
    }

    /// [`Self::create_shared_album_invite`] for any space; in a shared folder `perm` is the
    /// permission the member gets when the owner allows its request (sealed with the invite
    /// secret, so the server cannot change it). The link is `/s/` for a folder, `/a/` for an
    /// album.
    pub(crate) async fn create_space_invite_with(
        &self,
        id: &str,
        days: u32,
        perm: Option<tcore_space::body::Perm>,
    ) -> AppResult<SharedInvite> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let mut local = store.local(&space)?.ok_or(AppError::NotFound)?;
        if !local.owner_is(&me.account) {
            return Err(AppError::Rejected("only the owner invites".into()));
        }
        let cancel = CancelToken::new();
        let secret = InviteSecret::generate(&mut OsRandom).map_err(super::space_error)?;
        let invite: [u8; 16] = random_array(&mut OsRandom).map_err(internal)?;
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        )
        .unwrap_or(0);
        let expires_at = invite_expiry(now, days);
        let kind = self
            .space_state(&store, &space, &me)
            .map_or_else(|_| tcore_space::body::SpaceKind::Album, |(s, _)| s.kind());
        let perm = (kind == tcore_space::body::SpaceKind::Folder)
            .then(|| perm.unwrap_or(tcore_space::body::Perm::Edit));
        let sealed = self.seal_invite(&space, &invite, &secret, perm)?;
        self.inner
            .api
            .create_space_invite(
                &space,
                &invite,
                &secret.token_hash(&space),
                expires_at,
                &sealed,
                &cancel,
            )
            .await?;
        local.invites.retain(|i| i.expires_at > now);
        local.invites.push(LocalInvite {
            id: hex(&invite),
            sealed: sealed.iter().map(|b| format!("{b:02x}")).collect(),
            expires_at,
        });
        store.save_local(&space, &local)?;
        // The link goes to the share host (it serves the /a/ page and opens the app through
        // universal links / App Links); the API origin when the server has none.
        let origin = match self.share_public_url().await {
            Ok(u) => u.trim_end_matches('/').to_owned(),
            Err(_) => self.inner.api.config().server.origin(),
        };
        let link =
            InviteLink { origin, space, secret, owner: me.account, owner_key: me.sk.public_key() };
        Ok(SharedInvite { url: link.to_url_of(kind).to_string(), expires_at })
    }

    fn album_ref_key(&self, space: &SpaceId) -> AppResult<tcore_crypto::AeadKey> {
        let mk = self.inner.master_key()?;
        let oid = tcore_crypto::hash::sha256(&[b"tdrive/v1/space/album-ref", space]);
        let mut id = [0u8; 16];
        id.copy_from_slice(&oid[..16]);
        let k = mk.metadata_key().blob_key(&ObjectId(id));
        Ok(tcore_crypto::AeadKey::from_bytes(*k.expose_secret()))
    }

    fn seal_album_ref(&self, space: &SpaceId, album: &[u8; 16]) -> AppResult<String> {
        let nonce: [u8; 24] = random_array(&mut OsRandom).map_err(internal)?;
        let ct = self
            .album_ref_key(space)?
            .seal(&nonce, b"tdrive/v1/space/album-ref", album)
            .map_err(internal)?;
        Ok([nonce.to_vec(), ct].concat().iter().map(|b| format!("{b:02x}")).collect())
    }

    /// The library album an album publishes, from its info (any device of the owner).
    pub(crate) fn open_album_ref(&self, space: &SpaceId, sealed: &str) -> Option<NodeId> {
        let raw = super::joins::unhex(sealed)?;
        let nonce: [u8; 24] = raw.get(..24)?.try_into().ok()?;
        let plain = self
            .album_ref_key(space)
            .ok()?
            .open(&nonce, b"tdrive/v1/space/album-ref", &raw[24..])
            .ok()?;
        Some(NodeId(plain.as_slice().try_into().ok()?))
    }

    fn invite_key(&self, invite: &[u8; 16]) -> AppResult<tcore_crypto::AeadKey> {
        let mk = self.inner.master_key()?;
        let k = mk.metadata_key().blob_key(&ObjectId(*invite));
        Ok(tcore_crypto::AeadKey::from_bytes(*k.expose_secret()))
    }

    /// `nonce ‖ AEAD(blob_key(invite id), AAD = label ‖ space ‖ invite, secret)`: kept locally
    /// and on the server with the invite; only devices with the account's master key open it,
    /// and a blob moved to another invite or album does not.
    fn seal_invite(
        &self,
        space: &SpaceId,
        invite: &[u8; 16],
        secret: &InviteSecret,
        perm: Option<tcore_space::body::Perm>,
    ) -> AppResult<Vec<u8>> {
        let nonce: [u8; 24] = random_array(&mut OsRandom).map_err(internal)?;
        let aad = [&b"tdrive/v1/space/local-invite"[..], space, invite].concat();
        // Shared folders: one more byte, the permission of whoever joins with it (0 read, 1 edit).
        let mut plain = Zeroizing::new(secret.expose_secret().to_vec());
        if let Some(p) = perm {
            plain.push(u8::from(p == tcore_space::body::Perm::Edit));
        }
        let ct = self.invite_key(invite)?.seal(&nonce, &aad, &plain).map_err(internal)?;
        Ok([nonce.to_vec(), ct].concat())
    }

    /// The invite secret and, for a shared folder's invite, the permission it gives.
    pub(crate) fn open_invite_full(
        &self,
        space: &SpaceId,
        invite: &[u8; 16],
        raw: &[u8],
    ) -> AppResult<(InviteSecret, Option<tcore_space::body::Perm>)> {
        if raw.len() < 24 {
            return Err(AppError::Internal("invite".into()));
        }
        let nonce: [u8; 24] = raw[..24].try_into().map_err(internal)?;
        let aad = [&b"tdrive/v1/space/local-invite"[..], space, invite].concat();
        let plain = Zeroizing::new(
            self.invite_key(invite)?.open(&nonce, &aad, &raw[24..]).map_err(internal)?,
        );
        let perm = match plain.get(32..) {
            Some([]) => None,
            Some([0]) => Some(tcore_space::body::Perm::Read),
            Some([1]) => Some(tcore_space::body::Perm::Edit),
            _ => return Err(internal("invite")),
        };
        let bytes: [u8; 32] =
            plain.get(..32).and_then(|b| b.try_into().ok()).ok_or_else(|| internal("invite"))?;
        Ok((InviteSecret::from_bytes(bytes), perm))
    }

    pub(crate) fn open_invite(
        &self,
        space: &SpaceId,
        inv: &LocalInvite,
    ) -> AppResult<(InviteSecret, Option<tcore_space::body::Perm>)> {
        let raw = super::joins::unhex(&inv.sealed).ok_or_else(|| internal("invite"))?;
        self.open_invite_full(space, &unhex16(&inv.id)?, &raw)
    }

    /// Removes a member (owner): access ends at once on the server, a new album key goes to the
    /// remaining members, new items are unreadable for the removed one. Items it already had stay
    /// readable to it (the same as share links).
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn remove_shared_album_member(&self, id: &str, account: &str) -> AppResult<()> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let account = unhex16(account)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        self.space_append(&store, &space, &me, &cancel, |s| {
            s.rotate(&me.sk, me.device, Some(account), &mut OsRandom)
        })
        .await?;
        self.space_sign_head(&store, &space, &me, &cancel).await
    }

    /// Deletes a shared album (owner): closed for everyone, removed from the server, the album
    /// folder (links and re-encrypted copies only) deleted from the box. The library is untouched.
    ///
    /// # Errors
    ///
    /// Network and storage errors.
    pub async fn delete_shared_album(&self, id: &str) -> AppResult<()> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        // A shared folder's files exist only in its space (the drive children were removed
        // when it was shared): deleting the space here would delete the owner's files. A
        // share of a folder is stopped with `unshare_shared_folder`, which writes them back
        // into the drive first.
        // Decided on the newest log this device can get (what it has stored when the server
        // cannot be reached or the folder is blocked).
        let known = match self.space_pull(&store, &space, &me, &CancelToken::new()).await {
            Ok(known) => Ok(known),
            Err(_) => self.space_state(&store, &space, &me),
        };
        // Anything that says "folder" is enough to refuse: the verified log, the kind this device
        // recorded, or a drive folder linked to it (whose content the space is).
        let linked = self.drive_space_links().is_ok_and(|l| l.iter().any(|(_, s)| s == id));
        let recorded_folder =
            store.local(&space).ok().flatten().is_some_and(|l| l.kind.as_deref() == Some("folder"));
        let refuse = linked
            || match known {
                Ok((state, _)) => {
                    state.kind() == tcore_space::body::SpaceKind::Folder
                        && state.is_owner()
                        && state.items().values().any(|it| !it.manifest.files.is_empty())
                }
                Err(_) => recorded_folder,
            };
        if refuse {
            return Err(AppError::Rejected(
                "shared folder: stop sharing writes its files back to the drive first".into(),
            ));
        }
        self.delete_space_for_good(id).await
    }

    /// Closes and deletes a space on the server, its objects on the box and its local state.
    pub(crate) async fn delete_space_for_good(&self, id: &str) -> AppResult<()> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        match self.space_append(&store, &space, &me, &cancel, |s| s.close(&me.sk, me.device)).await
        {
            Ok(_) | Err(AppError::NotFound) => {}
            // An album that is blocked on this device (a rollback, a changed key, an entry the
            // verifier refuses) takes no closing entry. The owner must still be able to delete
            // it: deleting it on the server ends it for every member.
            Err(AppError::Rejected(_) | AppError::Integrity(_)) => {}
            Err(e) => return Err(e),
        }
        match self.inner.api.delete_space(&space, &cancel).await {
            Ok(()) | Err(tcore_api::ApiError::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
        let r = self.inner.running()?;
        for folder in [names::folder(&space), names::inbox_folder(&space)] {
            match tcore_store::delete_tree(r.store.as_ref(), Lane::Bulk, &path(folder)?).await {
                Ok(_) | Err(StoreError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
        }
        store.forget(&space)
    }

    pub(crate) async fn space_sign_head(
        &self,
        store: &Store,
        space: &SpaceId,
        me: &Me,
        cancel: &CancelToken,
    ) -> AppResult<()> {
        let (state, mut local) = self.space_state(store, space, me)?;
        let Some((seq, hash)) = state.head() else { return Ok(()) };
        if local.signed_seq == Some(seq) {
            return Ok(());
        }
        let now = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis()),
        )
        .unwrap_or(0)
        .max(state.head_floor() + 1);
        let head = SignedHead::sign(*space, seq, hash, now, &me.sk);
        self.inner.api.put_space_head(space, &head.encode(), cancel).await?;
        // The same head on the box, beside the album's objects.
        if let Ok(r) = self.inner.running() {
            let p = path(format!("{}/{}", names::folder(space), names::HEAD))?;
            let _ = r
                .store
                .put_many(
                    Lane::Interactive,
                    vec![(p, Bytes::copy_from_slice(&head.encode()))],
                    PutManyOptions::default(),
                )
                .await;
        }
        local.signed_seq = Some(seq);
        local.head_floor = now;
        store.save_local(space, &local)
    }

    /// The owner's part of a sync (any of the owner's devices, also in the background when the
    /// library changes): removes members whose account is gone, rotates the album key after a
    /// member left, adopts contributions into the library album, publishes the library album's
    /// new photos and purges the ones removed or deleted there, signs the head. Joins are never
    /// added here: each waits for the owner's Allow.
    pub(crate) async fn space_owner_sync(
        &self,
        store: &Store,
        space: &SpaceId,
        me: &Me,
        cancel: &CancelToken,
    ) -> AppResult<()> {
        let _owner = store.owner_lock(space).await;
        self.space_owner_sync_locked(store, space, me, cancel).await
    }

    /// [`Self::space_owner_sync`] for a caller that holds [`Store::owner_lock`] of the album.
    pub(crate) async fn space_owner_sync_locked(
        &self,
        store: &Store,
        space: &SpaceId,
        me: &Me,
        cancel: &CancelToken,
    ) -> AppResult<()> {
        let (state, local) = self.space_pull(store, space, me, cancel).await?;
        if local.blocked.is_some() || local.gone || state.closed() || !state.is_owner() {
            return Ok(());
        }
        self.space_remove_gone_members(store, space, me, &state, cancel).await?;
        let (state, _) = self.space_state(store, space, me)?;
        if state.needs_rotation() {
            // A member left: new items must be unreadable to it (R5).
            self.space_append(store, space, me, cancel, |s| {
                s.rotate(&me.sk, me.device, None, &mut OsRandom)
            })
            .await?;
        }
        // The device that shared it knows the library album; the owner's other devices read it
        // from the album info (sealed for the owner).
        let album = match local.album.as_deref() {
            Some(a) => Some(NodeId(unhex16(a)?)),
            None => state.info().owner_ref.as_deref().and_then(|r| self.open_album_ref(space, r)),
        };
        self.space_release_orphans(store, space, me, cancel).await;
        if let Some(album) = album {
            self.space_adopt(store, space, me, album, cancel).await?;
            self.space_publish(store, space, me, album, cancel).await?;
            self.space_finish_adoption(store, space, me, cancel).await?;
        }
        self.space_sign_head(store, space, me, cancel).await
    }

    /// Deletes contributions that no item of the log names once they are older than
    /// [`ORPHAN_AGE_SECS`] — an upload whose announcement failed, or a member that uploaded and
    /// never announced — which releases them from the members' limit. The grace
    /// period covers a contribution still being uploaded (its segments go first, the signed
    /// item after the last one). Errors are left for the next sync.
    async fn space_release_orphans(
        &self,
        store: &Store,
        space: &SpaceId,
        me: &Me,
        cancel: &CancelToken,
    ) {
        // Every contribution, page by page (by name): in a shared folder the members' files
        // stay in the inbox, so the oldest thousand alone would hide later orphans for good.
        let mut listed = Vec::new();
        let mut after = String::new();
        for _ in 0..500 {
            let Ok(page) = self.inner.api.space_own_inbox(space, Some(&after), cancel).await else {
                return;
            };
            let Some(last) = page.last().map(|o| o.name.clone()) else { break };
            let full = page.len() >= 1000;
            listed.extend(page);
            let next = last.strip_prefix("inbox/").unwrap_or(&last).to_owned();
            if !full || next == after {
                break; // the last page (or a server that does not page for the owner)
            }
            after = next;
        }
        // A file is uploaded segment by segment and announced after the last one; a resumed
        // upload continues after segments that may be days old. While any segment of a file is
        // young, the upload may still be going on: none of its segments is released, or the
        // file would be announced with segments that are gone.
        let file_of = |name: &str| name.rsplit_once(".s").map_or(name, |(f, _)| f).to_owned();
        let young: std::collections::BTreeSet<String> = listed
            .iter()
            .filter(|o| o.age_secs < ORPHAN_AGE_SECS)
            .map(|o| file_of(&o.name))
            .collect();
        let old: Vec<_> = listed
            .into_iter()
            .filter(|o| o.age_secs >= ORPHAN_AGE_SECS && !young.contains(&file_of(&o.name)))
            .collect();
        if old.is_empty() {
            return;
        }
        // Fresh state: an item announced since the last pull keeps its bytes.
        let Ok((state, local)) = self.space_pull(store, space, me, cancel).await else { return };
        if local.blocked.is_some() || local.gone {
            return;
        }
        let named: std::collections::BTreeSet<&str> = state
            .items()
            .values()
            .flat_map(|it| it.manifest.files.iter().chain(&it.history))
            .flat_map(|f| f.segments.iter().map(|s| s.name.as_str()))
            .collect();
        let Ok(objects) = self.inner.api.space_objects() else { return };
        for o in old {
            if named.contains(o.name.as_str()) {
                continue;
            }
            if let Some(seg) = o.name.strip_prefix("inbox/") {
                let _ = objects.delete_inbox(space, seg, cancel).await;
            }
        }
    }

    /// Members whose account was deleted are still active in the log: remove them (a new key
    /// version, so no later grant goes to a dead account).
    async fn space_remove_gone_members(
        &self,
        store: &Store,
        space: &SpaceId,
        me: &Me,
        state: &SpaceState,
        cancel: &CancelToken,
    ) -> AppResult<()> {
        let Ok(listed) = self.inner.api.space_members(space, cancel).await else {
            return Ok(()); // next time
        };
        let alive: std::collections::BTreeSet<[u8; 16]> =
            listed.iter().map(|m| m.account).collect();
        let gone: Vec<[u8; 16]> = state
            .members()
            .iter()
            .filter(|(a, m)| m.active && **a != me.account && !alive.contains(*a))
            .map(|(a, _)| *a)
            .collect();
        for account in gone {
            // The server accepts the removal only when the account no longer exists.
            let r = self
                .space_append(store, space, me, cancel, |s| {
                    s.rotate(&me.sk, me.device, Some(account), &mut OsRandom)
                })
                .await;
            // Refused while the account still exists (only listed late): next sync.
            drop(r);
        }
        Ok(())
    }

    /// Whether this device's library holds every change of the account: it caught up in this
    /// session and has applied the newest change the server holds. A device that was off for a
    /// while, or a new one still loading the library, is not there yet and leaves the album to
    /// a later upkeep.
    async fn space_library_current(&self, cancel: &CancelToken) -> bool {
        let Ok(r) = self.inner.running() else { return false };
        if !r.driver.with_engine(|e| e.session_ready()).await {
            return false;
        }
        let Ok(position) = self.inner.api.op_log_position(cancel).await else { return false };
        let now = tcore_sync::driver::now_ms();
        let applied = r.driver.with_engine(|e| e.status(now).map(|s| s.applied_seq)).await;
        if applied.is_ok_and(|a| a >= position.head) {
            return true;
        }
        r.driver.nudge();
        false
    }

    async fn space_publish(
        &self,
        store: &Store,
        space: &SpaceId,
        me: &Me,
        album: NodeId,
        cancel: &CancelToken,
    ) -> AppResult<()> {
        // A library that is behind the account must not read as "these photos left the
        // album" (they would be purged for all members) nor as "these are still in it" (photos
        // removed on another device would be published again): wait for it, else next time.
        if !self.space_library_current(cancel).await {
            return Ok(());
        }
        // An error (profile not running yet, database) must not read as "the album is empty":
        // that would purge every item for all members.
        let members = self.photo_album_members(album)?;
        let mut wanted = std::collections::BTreeMap::new();
        for asset in members {
            wanted.insert(self.space_item_id(space, asset)?, asset);
        }
        let (state, _) = self.space_state(store, space, me)?;
        // Removed from the album or deleted in the library: gone for everyone.
        let stale: Vec<[u8; 16]> = state
            .items()
            .iter()
            .filter(|(id, it)| it.added_by == me.account && !wanted.contains_key(*id))
            .map(|(id, _)| *id)
            .collect();
        for item in stale {
            self.purge_item(store, space, me, &item, cancel).await?;
        }
        let (mut current, local) = self.space_state(store, space, me)?;
        // Adopted contributions: asset → (contributor, contribution item).
        let adopted: std::collections::BTreeMap<String, [u8; 16]> = local
            .adopted
            .iter()
            .filter_map(|(item, asset)| Some((asset.clone(), unhex16(item).ok()?)))
            .collect();
        for (item, asset) in wanted {
            if current.items().contains_key(&item) {
                continue;
            }
            let from = adopted
                .get(&hex(&asset.0))
                .and_then(|c| current.items().get(c).map(|it| (it.added_by, *c)));
            let manifest = match self.space_manifest(&current, space, item, asset, from).await {
                Ok(Some(m)) => m,
                Ok(None) => continue, // still uploading: next sync
                Err(_) => continue,   // retried at the next sync
            };
            current = self
                .space_append(store, space, me, cancel, |s| {
                    s.encrypted(Kind::AddItem, &me.sk, me.device, &manifest, &mut OsRandom)
                })
                .await?;
        }
        Ok(())
    }

    pub(crate) async fn purge_item(
        &self,
        store: &Store,
        space: &SpaceId,
        me: &Me,
        item: &[u8; 16],
        cancel: &CancelToken,
    ) -> AppResult<()> {
        let (state, _) = self.space_state(store, space, me)?;
        let names: Vec<String> = state
            .items()
            .get(item)
            .map(|it| {
                it.manifest
                    .files
                    .iter()
                    .chain(&it.history)
                    .flat_map(|f| f.segments.iter().map(|s| s.name.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let body = ItemRefBody { item: *item };
        self.space_append(store, space, me, cancel, |s| {
            s.encrypted(Kind::PurgeItem, &me.sk, me.device, &body, &mut OsRandom)
        })
        .await?;
        let objects = self.inner.api.space_objects().ok();
        if let Ok(r) = self.inner.running() {
            for n in names {
                if let Some(seg) = n.strip_prefix("inbox/") {
                    // Contributions go through the server: it releases them from the
                    // members' limit (and on Tyron storage only its inbox access may delete).
                    if let Some(o) = &objects
                        && o.delete_inbox(space, seg, cancel).await.is_ok()
                    {
                        continue;
                    }
                }
                if let Some(p) = names::physical(space, &n) {
                    let _ = r.store.delete(Lane::Bulk, &path(p)?).await;
                }
            }
        }
        Ok(())
    }

    /// Owner: removes an item for everyone (also from the album trash) and deletes its copies in
    /// the album folder. The library photo stays.
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn purge_shared_album_item(&self, id: &str, item: &str) -> AppResult<()> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        self.purge_item(&store, &space, &me, &unhex16(item)?, &CancelToken::new()).await
    }

    async fn space_manifest(
        &self,
        state: &SpaceState,
        space: &SpaceId,
        item: [u8; 16],
        asset: NodeId,
        from: Option<([u8; 16], [u8; 16])>,
    ) -> AppResult<Option<ItemManifest>> {
        let detail = self.photo_asset(asset)?;
        if detail.trashed {
            return Ok(None);
        }
        let r = self.inner.running()?;
        let folder = names::folder(space);
        let mut files = Vec::new();
        for res in &detail.resources {
            let role = match res.role {
                tcore_meta::photo::ResourceRole::Original => FileRole::Original,
                tcore_meta::photo::ResourceRole::Edited => FileRole::Edited,
                tcore_meta::photo::ResourceRole::LiveVideo => FileRole::Motion,
                _ => continue,
            };
            let Ok(version) = Profile::head_version(&r, res.id) else { return Ok(None) };
            match self
                .space_file(&r, state, &folder, &item, role, &version, res.uti.clone())
                .await?
            {
                Some(f) => files.push(f),
                None => return Ok(None),
            }
        }
        if files.is_empty() {
            return Ok(None);
        }
        let from = from.map(|(contributor, contribution)| (hex(&contributor), contribution));
        let thumb = match self.photo_thumbnail(asset).await {
            Ok(Some(t)) => Some(t.bytes),
            // An adopted contribution: the library may have no thumbnail yet; the member's is
            // the same picture.
            _ => match &from {
                Some((_, c)) => {
                    self.shared_album_thumbnail(&hex(space), &hex(c)).await.ok().flatten()
                }
                None => None,
            },
        };
        if let Some(thumb) = thumb {
            files.push(
                self.space_put_new(
                    &r,
                    state,
                    &folder,
                    &item,
                    FileRole::Thumb,
                    &thumb,
                    Some("image/jpeg".into()),
                )
                .await?,
            );
        }
        let k = detail.facts.kind;
        let kind = if k & tcore_meta::photo::kind::LIVE != 0 {
            "live"
        } else if k & tcore_meta::photo::kind::VIDEO != 0 {
            "video"
        } else {
            "photo"
        };
        let loc = self
            .photo_asset_attr(asset, tcore_meta::photo::K_LOCATION)?
            .and_then(|b| tcore_meta::photo::GeoPoint::decode(&b).ok())
            .map(|g| Location { lat: g.lat, lon: g.lon });
        Ok(Some(ItemManifest {
            item,
            kind: kind.into(),
            taken_ms: detail.capture.map(|c| c.utc_ms),
            loc,
            caption: detail.caption.clone(),
            name: None,
            width: (detail.facts.width > 0).then_some(detail.facts.width),
            height: (detail.facts.height > 0).then_some(detail.facts.height),
            files,
            from: from.map(|(f, _)| f),
            ..ItemManifest::default()
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn space_file(
        &self,
        r: &Running,
        state: &SpaceState,
        folder: &str,
        item: &[u8; 16],
        role: FileRole,
        version: &Version,
        mime: Option<String>,
    ) -> AppResult<Option<FileEntry>> {
        let key = unwrap_file_key(&r.collection, &version.id, &version.key.wrapped)
            .map_err(|e| AppError::Integrity(format!("file key: {e}")))?;
        match &version.content {
            Content::Segments { block_size, segment_blocks, segments } => {
                if segments.iter().any(|s| s.sha256 == [0; 32]) {
                    return Ok(None); // still uploading: never link a blob that may resume
                }
                let mut out = Vec::new();
                for (k, seg) in segments.iter().enumerate() {
                    let src = path(tcore_meta::sealed::segment_blob_path(seg.blob))?;
                    let name = names::segment(&version.id.0, u32::try_from(k).map_err(internal)?);
                    let dst = path(format!("{folder}/{name}"))?;
                    let size = r.store.stat(Lane::Bulk, &src).await?.size;
                    match r.store.stat(Lane::Bulk, &dst).await {
                        Ok(_) => {}
                        Err(StoreError::NotFound) => {
                            r.store.create_dir_all(Lane::Bulk, &path(folder)?).await?;
                            match r.store.hard_link(Lane::Bulk, &src, &dst).await {
                                Ok(()) => {}
                                Err(StoreError::Unsupported(_)) => {
                                    // Stores without links (tests in memory): a byte copy.
                                    let bytes = r
                                        .store
                                        .read_range(
                                            Lane::Bulk,
                                            &src,
                                            tcore_store::ByteRange::new(0, size),
                                        )
                                        .await?;
                                    let put = r
                                        .store
                                        .put_many(
                                            Lane::Bulk,
                                            vec![(dst, bytes)],
                                            PutManyOptions::default(),
                                        )
                                        .await;
                                    put.into_iter().next().unwrap_or(Ok(()))?;
                                }
                                Err(e) => return Err(e.into()),
                            }
                        }
                        Err(e) => return Err(e.into()),
                    }
                    out.push(SegmentEntry { name, sha256: seg.sha256, size });
                }
                let (kv, wrapped) = state
                    .wrap_file_key(item, &version.id.0, &key, &mut OsRandom)
                    .map_err(super::space_error)?;
                Ok(Some(FileEntry {
                    role,
                    file_id: version.id.0,
                    size: version.size,
                    mime,
                    block_size: *block_size,
                    segment_blocks: *segment_blocks,
                    segments: out,
                    kv,
                    key: wrapped,
                }))
            }
            Content::Packed { pack, offset, length } => {
                // Never hard-link a pack (other entries in it): re-encrypt the small file.
                let src = path(tcore_meta::sealed::pack_blob_path(*pack))?;
                let entry = r
                    .store
                    .read_range(
                        Lane::Bulk,
                        &src,
                        tcore_store::ByteRange::new(*offset, u64::from(*length)),
                    )
                    .await?;
                let plain = Zeroizing::new(
                    tcore_format::pack::open_entry(&key, &ObjectId(version.id.0), &entry)
                        .map_err(|e| AppError::Integrity(e.to_string()))?,
                );
                Ok(Some(self.space_put_new(r, state, folder, item, role, &plain, mime).await?))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn space_put_new(
        &self,
        r: &Running,
        state: &SpaceState,
        folder: &str,
        item: &[u8; 16],
        role: FileRole,
        plain: &[u8],
        mime: Option<String>,
    ) -> AppResult<FileEntry> {
        let (fid, key, segments) = encrypt_object(plain)?;
        let mut out = Vec::new();
        let mut puts = Vec::new();
        for (k, (bytes, sha)) in segments.into_iter().enumerate() {
            let name = names::segment(&fid, u32::try_from(k).map_err(internal)?);
            out.push(SegmentEntry { name: name.clone(), sha256: sha, size: bytes.len() as u64 });
            puts.push((path(format!("{folder}/{name}"))?, Bytes::from(bytes)));
        }
        r.store.create_dir_all(Lane::Bulk, &path(folder)?).await?;
        for res in r
            .store
            .put_many(
                Lane::Bulk,
                puts,
                PutManyOptions { atomic: true, ..PutManyOptions::default() },
            )
            .await
        {
            res?;
        }
        let (kv, wrapped) =
            state.wrap_file_key(item, &fid, &key, &mut OsRandom).map_err(super::space_error)?;
        let p = album_params();
        Ok(FileEntry {
            role,
            file_id: fid,
            size: plain.len() as u64,
            mime,
            block_size: p.block_size(),
            segment_blocks: p.segment_blocks(),
            segments: out,
            kv,
            key: wrapped,
        })
    }
}

/// Where the album storage of this drive stands ([`Profile::shared_album_storage`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedAlbumStorage {
    /// The server can read and write the album folder.
    Ready,
    /// Tyron storage: the server is setting it up by itself; ask again in a moment.
    Preparing,
    /// An own Storage Box: the account password once ([`Profile::set_up_shared_album_storage`]).
    NeedsPassword,
}

/// How much earlier than "now + days" an invite expires: the server accepts at most its own
/// now + 7 days, and this device's clock may run a little ahead of the server's.
const INVITE_CLOCK_MARGIN_SECS: i64 = 5 * 60;

/// The expiry of a `days`-day invite (1–7) created at `now` by this device's clock.
fn invite_expiry(now: i64, days: u32) -> i64 {
    now + i64::from(days.clamp(1, 7)) * 86_400 - INVITE_CLOCK_MARGIN_SECS
}

#[cfg(test)]
mod invite_expiry_tests {
    use super::invite_expiry;

    /// The server's limit for a 7-day invite: its own now + 7 days.
    const SERVER_LIMIT: i64 = 7 * 86_400;

    #[test]
    fn seven_day_invite_fits_a_server_clock_up_to_five_minutes_behind() {
        let server_now = 1_000_000;
        for ahead in [0, 4 * 60] {
            let e = invite_expiry(server_now + ahead, 7);
            assert!(e > server_now && e <= server_now + SERVER_LIMIT, "{ahead} s ahead");
        }
        // Behind by 4 minutes: still valid, a little shorter.
        let e = invite_expiry(server_now - 4 * 60, 7);
        assert!(e > server_now && e <= server_now + SERVER_LIMIT);
        // Ten minutes ahead overshoots an unchanged server (the server itself allows 5 minutes).
        assert!(invite_expiry(server_now + 10 * 60, 7) > server_now + SERVER_LIMIT);
    }

    #[test]
    fn days_are_clamped_to_one_to_seven() {
        assert_eq!(invite_expiry(0, 0), 86_400 - 300);
        assert_eq!(invite_expiry(0, 30), 7 * 86_400 - 300);
    }
}
