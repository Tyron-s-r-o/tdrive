// SPDX-License-Identifier: Apache-2.0
//! Shared albums between accounts (`docs/format/shared-albums.md`).
//!
//! Every device keeps, per album, the verified log (`<profile>/spaces/<id>.log`) and a small
//! local record (`<id>.json`: owner key pinned from the invite, this device's invites, the signed
//! head floor, a block reason). The state is rebuilt by replaying the log through
//! `tcore_space::state::SpaceState`, which checks signatures, the chain, owner-only kinds, key
//! versions and the profile's pinned keys (`<profile>/spaces/pins`, TOFU with a hard stop).
//!
//! The owner publishes a library album: segments of the originals are hard-linked into
//! `spaces/<id>/` on its box (never moved, never re-encrypted), thumbnails and small files are
//! re-encrypted there, file keys are wrapped under the album key (purpose 0x05). Members read the
//! ciphertext through the server and contribute into `spaces/<id>/inbox/` within the owner's
//! limit. Deleting a photo (or removing it from the album) on the owner's side purges it for
//! everyone at the owner's next sync.

#![allow(
    clippy::match_same_arms,
    clippy::similar_names,
    clippy::unused_self,
    clippy::type_complexity,
    clippy::format_collect,
    clippy::needless_pass_by_value,
    clippy::too_many_lines
)]

mod adopt;
mod folders;
mod folders_io;
mod folders_link;
mod joins;
mod local;
mod news;
mod owner;
mod read;

use std::collections::BTreeMap;

use tcore_api::CancelToken;
use tcore_api::spaces::is_log_conflict;
use tcore_crypto::OsRandom;
use tcore_space::entry::{Entry, SignedHead};
use tcore_space::identity::{AccountSigningKey, IdentityCard, safety_code};
use tcore_space::invite::InviteLink;
use tcore_space::state::{Applied, SpaceState};
use tcore_space::{SpaceError, SpaceId};

use self::local::{LocalSpace, Store};
use super::Profile;
use crate::error::{AppError, AppResult};

pub use self::folders::{
    FolderProgress, SharedFolder, SharedFolderChanges, SharedFolderEntry, SharedFolderMember,
    SharedFolderPermission, SharedFolderVersion, SharedFolderWrite, conflict_name,
};
pub use self::folders_io::{CheckedFolderWrite, FolderSource};
pub use self::joins::{SharedInviteInfo, SharedJoinRequest, SharedKeyChange};
pub use self::news::{
    SharedFolderNews, SharedFolderNewsItem, SharedFolderNewsList, SharedFolderPosition,
};
pub use self::owner::SharedAlbumStorage;
pub use self::read::ContributionInput;

/// Where an album stands on this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SharedAlbumStatus {
    /// Asked to join; the owner's device has not added this account yet.
    Pending,
    /// A member (or the owner).
    Active,
    /// Removed by the owner, or left.
    Removed,
    /// Closed or deleted by the owner (also when the owner deleted the account).
    Closed,
    /// Stopped for safety: a pinned key changed, the server rolled the log back or sent an
    /// invalid entry. Nothing more is read or written until a person looks at it.
    Blocked {
        /// Why.
        reason: String,
    },
    /// Could not be synced this time (a network or server error for this album, a local file
    /// error). The other albums are listed as usual; the next refresh tries again.
    Unavailable {
        /// Why (English, for the "i").
        reason: String,
    },
}

/// One shared album as the apps list it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedAlbum {
    /// Album id (32 hex).
    pub id: String,
    /// Title.
    pub title: String,
    /// This account owns it.
    pub is_owner: bool,
    /// Owner account (32 hex).
    pub owner: String,
    /// Items (not in the album trash).
    pub item_count: u64,
    /// Items in the album trash.
    pub trashed_count: u64,
    /// Active members, owner included.
    pub member_count: u64,
    /// Status.
    pub status: SharedAlbumStatus,
    /// Members' contribution limit in bytes (0 = no contributions).
    pub contribution_limit: u64,
    /// Bytes contributed so far.
    pub contributed_bytes: u64,
    /// The owner's library album it publishes (32 hex), on the owner's devices.
    pub library_album: Option<String>,
    /// Owner: join requests waiting for Allow or Decline.
    pub pending_joins: u32,
}

/// One item of a shared album.
#[derive(Debug, Clone, PartialEq)]
pub struct SharedAlbumItem {
    /// Item id (32 hex).
    pub id: String,
    /// `photo`, `video` or `live`.
    pub kind: String,
    /// Capture time (Unix ms).
    pub taken_ms: Option<i64>,
    /// Latitude.
    pub lat: Option<f64>,
    /// Longitude.
    pub lon: Option<f64>,
    /// Caption.
    pub caption: Option<String>,
    /// Original file name.
    pub name: Option<String>,
    /// Pixel width.
    pub width: Option<u32>,
    /// Pixel height.
    pub height: Option<u32>,
    /// Who added it (32 hex).
    pub added_by: String,
    /// This account added it.
    pub mine: bool,
    /// In the album trash.
    pub trashed: bool,
    /// Size of the original (plaintext bytes).
    pub size: u64,
    /// Has a thumbnail.
    pub has_thumbnail: bool,
}

/// A member as the apps show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedMember {
    /// Account (32 hex).
    pub account: String,
    /// E-mail (from the server; the keys come from the verified log).
    pub email: String,
    /// The owner.
    pub is_owner: bool,
    /// This account.
    pub is_me: bool,
    /// 60-digit safety code of this account and that one (empty for oneself).
    pub safety_code: String,
    /// A person compared this safety code and marked it verified (optional; a changed key is
    /// not verified any more).
    pub verified: bool,
}

/// A created invite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedInvite {
    /// The link (also the QR code's text). Contains the secret: show it, never log it.
    pub url: String,
    /// Expiry (Unix seconds).
    pub expires_at: i64,
}

/// What accepting an invite found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedInvite {
    /// Album id (32 hex).
    pub id: String,
    /// The owner's half of the safety code (compare with the owner's screen).
    pub owner_fingerprint: String,
    /// 60-digit safety code of the two accounts, once the owner's card is known (after the
    /// owner's device added this account); empty before.
    pub safety_code: String,
}

pub(crate) const fn kind_text(kind: tcore_space::body::SpaceKind) -> &'static str {
    match kind {
        tcore_space::body::SpaceKind::Album => "album",
        tcore_space::body::SpaceKind::Folder => "folder",
    }
}

pub(crate) fn hex(b: &[u8]) -> String {
    tcore_meta::sealed::id_hex(&b.try_into().unwrap_or([0; 16]))
}

pub(crate) fn unhex16(s: &str) -> AppResult<[u8; 16]> {
    // ASCII only: the slices below would panic inside a multi-byte character.
    if s.len() != 32 || !s.is_ascii() {
        return Err(AppError::InvalidInput("id".into()));
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| AppError::InvalidInput("id".into()))?;
    }
    Ok(out)
}

fn space_error(e: SpaceError) -> AppError {
    match e {
        SpaceError::Crypto(_) | SpaceError::BadSignature => {
            AppError::Integrity(format!("shared album: {e}"))
        }
        other => AppError::Rejected(format!("shared album: {other}")),
    }
}

/// Whether a verifier error must stop the album (hard stop).
fn blocks(e: &SpaceError) -> bool {
    matches!(
        e,
        SpaceError::KeyChanged { .. }
            | SpaceError::Rollback
            | SpaceError::BadSignature
            | SpaceError::BrokenChain { .. }
            | SpaceError::NotAllowed { .. }
            | SpaceError::Invalid { .. }
    )
}

/// The device's identity for albums.
pub(crate) struct Me {
    pub account: [u8; 16],
    pub device: [u8; 16],
    pub sk: AccountSigningKey,
    pub id: tcore_crypto::IdentityKeyPair,
}

impl Profile {
    pub(crate) fn space_me(&self) -> AppResult<Me> {
        let session = self.inner.api.session()?.ok_or(AppError::NotSignedIn)?;
        let mk = self.inner.master_key()?;
        let account = *session.account_id.as_bytes();
        Ok(Me {
            account,
            device: *session.device_id.as_bytes(),
            sk: AccountSigningKey::derive(&mk, account),
            id: mk.identity(),
        })
    }

    pub(crate) fn space_store(&self) -> AppResult<Store> {
        Store::open(self.directory())
    }

    /// This account's code as an invite link shows it to the person who opens it (30 digits;
    /// they may compare it with this one, optional).
    ///
    /// # Errors
    ///
    /// [`AppError::NotSignedIn`].
    pub fn shared_album_fingerprint(&self) -> AppResult<String> {
        let me = self.space_me()?;
        Ok(fingerprint_of(&me.account, &me.sk.public_key()))
    }

    /// Replays the stored log of an album.
    pub(crate) fn space_state(
        &self,
        store: &Store,
        space: &SpaceId,
        me: &Me,
    ) -> AppResult<(SpaceState, LocalSpace)> {
        let local = store.local(space)?.ok_or(AppError::NotFound)?;
        let seal = self.space_state_key(space)?;
        let state = store.state(space, &local, &me.account, &me.id, &seal)?;
        Ok((state, local))
    }

    /// Seals the kept state of an album on disk (it holds the album keys): a key derived from
    /// the account's master key, per album.
    fn space_state_key(&self, space: &SpaceId) -> AppResult<tcore_crypto::AeadKey> {
        let mk = self.inner.master_key()?;
        let oid = tcore_crypto::hash::sha256(&[b"tdrive/v1/space/state-cache", space]);
        let mut id = [0u8; 16];
        id.copy_from_slice(&oid[..16]);
        let k = mk.metadata_key().blob_key(&tcore_crypto::ObjectId(id));
        Ok(tcore_crypto::AeadKey::from_bytes(*k.expose_secret()))
    }

    /// Fetches and verifies new entries. On a security failure the album is blocked.
    pub(crate) async fn space_pull(
        &self,
        store: &Store,
        space: &SpaceId,
        me: &Me,
        cancel: &CancelToken,
    ) -> AppResult<(SpaceState, LocalSpace)> {
        let _one_writer = store.lock().await;
        self.space_pull_locked(store, space, me, cancel).await
    }

    /// [`Self::space_pull`] for a caller that holds [`Store::lock`].
    async fn space_pull_locked(
        &self,
        store: &Store,
        space: &SpaceId,
        me: &Me,
        cancel: &CancelToken,
    ) -> AppResult<(SpaceState, LocalSpace)> {
        store.repair_log(space)?;
        let (mut state, mut local) = self.space_state(store, space, me)?;
        if local.blocked.is_some() {
            return Ok((state, local));
        }
        let mut pins = store.pins()?;
        loop {
            let after = state.head().map(|(s, _)| s);
            let page = match self.inner.api.space_log(space, after, cancel).await {
                Ok(p) => p,
                Err(tcore_api::ApiError::NotFound) => {
                    local.gone = true;
                    store.save_local(space, &local)?;
                    return Ok((state, local));
                }
                Err(e) => return Err(e.into()),
            };
            if local.gone {
                // Served again (a pending join was accepted, or a re-invite).
                local.gone = false;
                store.save_local(space, &local)?;
            }
            let n = page.entries.len();
            for bytes in &page.entries {
                let applied = Entry::decode(bytes)
                    .and_then(|e| state.apply(&e, &me.id, &mut pins).map(|a| (e, a)));
                match applied {
                    Ok((entry, _)) => store.append_entry(space, &entry)?,
                    Err(e) if blocks(&e) => {
                        local.blocked = Some(e.to_string());
                        if let SpaceError::KeyChanged { account } = e {
                            local.blocked_card = offending_card(bytes, &account);
                        }
                        store.save_local(space, &local)?;
                        return Ok((state, local));
                    }
                    Err(e) => return Err(space_error(e)),
                }
            }
            store.save_pins(&pins)?;
            // A page may be cut short by size: fetch on while the server reports more entries.
            let behind = state.head().is_none_or(|(s, _)| s < page.head_seq);
            if n < 500 && !(n > 0 && behind) {
                if let Err(e) = state.check_server_head(Some(page.head_seq), Some(page.head_hash)) {
                    local.blocked = Some(e.to_string());
                    store.save_local(space, &local)?;
                    return Ok((state, local));
                }
                if let Some(h) = page.signed_head.as_deref() {
                    let checked = SignedHead::decode(h).and_then(|h| state.check_signed_head(&h));
                    match checked {
                        Ok(true) | Err(_) => {
                            let why = checked.err().map_or_else(
                                || "the server withholds entries the owner signed".to_owned(),
                                |e| e.to_string(),
                            );
                            local.blocked = Some(why);
                            store.save_local(space, &local)?;
                            return Ok((state, local));
                        }
                        Ok(false) => {
                            local.head_floor = state.head_floor();
                            store.save_local(space, &local)?;
                        }
                    }
                }
                return Ok((state, local));
            }
        }
    }

    /// Builds an entry on the newest head and appends it, retrying on a concurrent writer.
    pub(crate) async fn space_append(
        &self,
        store: &Store,
        space: &SpaceId,
        me: &Me,
        cancel: &CancelToken,
        build: impl Fn(&SpaceState) -> Result<Entry, SpaceError>,
    ) -> AppResult<SpaceState> {
        for _ in 0..6 {
            // Fetch, build, send and store as one step: a fetch by another call in between
            // would store this entry a second time.
            let _one_writer = store.lock().await;
            let (mut state, local) = self.space_pull_locked(store, space, me, cancel).await?;
            if let Some(why) = local.blocked {
                return Err(AppError::Rejected(format!("shared album blocked: {why}")));
            }
            if local.gone {
                return Err(AppError::NotFound);
            }
            let entry = build(&state).map_err(space_error)?;
            let pins = store.pins()?;
            match state.check(&entry, &me.id, &pins).map_err(space_error)? {
                Applied::Ignored(e) => return Err(space_error(e)),
                Applied::Done | Applied::Deferred => {}
            }
            match self.inner.api.append_space_entry(space, &entry.encode(), cancel).await {
                Ok(_) => {
                    let mut pins = pins;
                    state.apply(&entry, &me.id, &mut pins).map_err(space_error)?;
                    store.append_entry(space, &entry)?;
                    store.save_pins(&pins)?;
                    self.bump_shared_folders();
                    return Ok(state);
                }
                Err(e) if is_log_conflict(&e) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(AppError::Rejected("the shared album changed too often; try again".into()))
    }

    /// Accepts an invite link (scanned QR or opened link): pins the owner's key from the link,
    /// sends this account's card with the join MAC. The owner's device adds the account at its
    /// next sync; until then the album is [`SharedAlbumStatus::Pending`].
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] for another text, [`AppError::Rejected`] when the owner's key
    /// differs from the one pinned earlier (hard stop) or the link is this account's own,
    /// [`AppError::NotFound`] for an unknown or expired invite, network errors.
    pub async fn accept_shared_album_invite(&self, link: &str) -> AppResult<AcceptedInvite> {
        self.accept_space_invite(link, tcore_space::body::SpaceKind::Album).await
    }

    /// Accepts an invite link of `kind` (an album's `/a/` or a shared folder's `/s/`).
    pub(crate) async fn accept_space_invite(
        &self,
        link: &str,
        want: tcore_space::body::SpaceKind,
    ) -> AppResult<AcceptedInvite> {
        self.ensure_writable()?;
        let (link, kind) = InviteLink::parse_any(link)
            .map_err(|_| AppError::InvalidInput("invite link".into()))?;
        if kind != want {
            return Err(AppError::InvalidInput("invite link".into()));
        }
        let me = self.space_me()?;
        if link.owner == me.account {
            return Err(AppError::Rejected("this is your own album".into()));
        }
        let store = self.space_store()?;
        let pins = store.pins()?;
        if let Some(pinned) = pins.get(&link.owner)
            && pinned.ed25519 != link.owner_key
        {
            return Err(AppError::Rejected(
                "the album owner's key changed: check the safety code with them".into(),
            ));
        }
        let cancel = CancelToken::new();
        let card = me.sk.card();
        let join = link.join_request(&card);
        let owner = self
            .inner
            .api
            .join_space(
                &link.space,
                &link.secret.token(&link.space),
                &join.card,
                &join.mac,
                &cancel,
            )
            .await?;
        if owner != link.owner {
            return Err(AppError::ServerMisbehaved("the server names another album owner".into()));
        }
        if store.local(&link.space)?.is_none() {
            let mut local = LocalSpace::new(link.owner, link.owner_key.0);
            local.kind = Some(kind_text(kind).into());
            store.save_local(&link.space, &local)?;
        }
        let owner_fingerprint = fingerprint_of(&link.owner, &link.owner_key);
        Ok(AcceptedInvite { id: hex(&link.space), owner_fingerprint, safety_code: String::new() })
    }

    /// Every shared album of this account (owned, joined, pending), after syncing each.
    ///
    /// # Errors
    ///
    /// Network and server errors (an album that fails is reported in its status).
    pub async fn shared_albums(&self) -> AppResult<Vec<SharedAlbum>> {
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        let list = self.inner.api.list_spaces(&cancel).await?;
        let mut waiting: BTreeMap<SpaceId, u32> = BTreeMap::new();
        if list.spaces.iter().any(|s| s.is_owner) {
            for j in self.inner.api.all_space_joins(&cancel).await.unwrap_or_default() {
                *waiting.entry(j.space).or_default() += 1;
            }
        }
        let mut out = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for s in &list.spaces {
            seen.insert(s.space);
            if s.kind == "folder" {
                continue; // tDrive's shared folders (`shared_folders`)
            }
            if matches!(store.local(&s.space), Ok(Some(l)) if l.kind.as_deref() == Some("folder")) {
                continue; // this device joined or created it as a folder, whatever the server says
            }
            // One album that fails (network, server, a local file) must not fail the list: it
            // is listed as unavailable with the reason, the others as usual.
            let synced = async {
                // Not while this device is sharing the album (`Store::owner_lock`).
                let _owner = if s.is_owner { Some(store.owner_lock(&s.space).await) } else { None };
                if s.is_owner && store.local(&s.space)?.is_none() {
                    // Another device of the owner created it: pin our own key.
                    store
                        .save_local(&s.space, &LocalSpace::new(me.account, me.sk.public_key().0))?;
                }
                if store.local(&s.space)?.is_none() {
                    return Ok(None); // joined on another device: the link pinned the owner there
                }
                if s.is_owner {
                    let _ = self.space_owner_sync_locked(&store, &s.space, &me, &cancel).await;
                }
                self.space_pull(&store, &s.space, &me, &cancel).await.map(Some)
            }
            .await;
            let mut album = match synced {
                Ok(None) => continue,
                // What the space is comes from its verified genesis, not from the server's
                // list: a server calling a shared folder an album must not put the folder
                // (its files as "photos", with the album's delete) into tPhotos.
                Ok(Some((state, _))) if state.kind() == tcore_space::body::SpaceKind::Folder => {
                    continue;
                }
                Ok(Some((state, local))) => {
                    summary(&state, &local, s.contribution_limit, s.contributed_bytes)
                }
                Err(e) => unavailable(self, &store, &s.space, &me, s, &e),
            };
            album.pending_joins = waiting.get(&s.space).copied().unwrap_or(0);
            out.push(album);
        }
        for p in &list.pending {
            seen.insert(*p);
            if let Ok(Some(local)) = store.local(p)
                && local.kind.as_deref() != Some("folder")
            {
                out.push(SharedAlbum {
                    id: hex(p),
                    title: String::new(),
                    is_owner: false,
                    owner: local.owner().map(|o| hex(&o)).unwrap_or_default(),
                    item_count: 0,
                    trashed_count: 0,
                    member_count: 0,
                    status: SharedAlbumStatus::Pending,
                    contribution_limit: 0,
                    contributed_bytes: 0,
                    library_album: None,
                    pending_joins: 0,
                });
            }
        }
        // Albums this device knew that the server no longer lists: removed, left or deleted.
        for space in store.known().unwrap_or_default() {
            if seen.contains(&space) {
                continue;
            }
            if let Ok((state, local)) = self.space_state(&store, &space, &me) {
                if state.kind() == tcore_space::body::SpaceKind::Folder
                    || local.kind.as_deref() == Some("folder")
                {
                    continue;
                }
                let mut s = summary(&state, &local, 0, 0);
                if !matches!(s.status, SharedAlbumStatus::Blocked { .. }) {
                    s.status = if state.closed() || state.is_owner() {
                        SharedAlbumStatus::Closed
                    } else {
                        SharedAlbumStatus::Removed
                    };
                }
                out.push(s);
            }
        }
        Ok(out)
    }

    /// Syncs one album and returns its items (album trash included, flagged).
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], network errors.
    pub async fn shared_album_items(&self, id: &str) -> AppResult<Vec<SharedAlbumItem>> {
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        if store.local(&space)?.is_some_and(|l| l.owner_is(&me.account)) {
            let _ = self.space_owner_sync(&store, &space, &me, &cancel).await;
        }
        let (state, _) = self.space_pull(&store, &space, &me, &cancel).await?;
        let mut items: Vec<SharedAlbumItem> = state
            .items()
            .iter()
            .map(|(id, it)| {
                let m = &it.manifest;
                let original =
                    m.files.iter().find(|f| f.role != tcore_space::body::FileRole::Thumb);
                SharedAlbumItem {
                    id: hex(id),
                    kind: m.kind.clone(),
                    taken_ms: m.taken_ms,
                    lat: m.loc.map(|l| l.lat),
                    lon: m.loc.map(|l| l.lon),
                    caption: m.caption.clone(),
                    name: m.name.clone(),
                    width: m.width,
                    height: m.height,
                    // An adopted contribution names its contributor.
                    added_by: m.from.clone().unwrap_or_else(|| hex(&it.added_by)),
                    mine: m
                        .from
                        .as_deref()
                        .map_or(it.added_by == me.account, |f| f == hex(&me.account)),
                    trashed: it.trashed,
                    size: original.map_or(0, |f| f.size),
                    has_thumbnail: m
                        .files
                        .iter()
                        .any(|f| f.role == tcore_space::body::FileRole::Thumb),
                }
            })
            .collect();
        items.sort_by_key(|i| std::cmp::Reverse(i.taken_ms.unwrap_or(0)));
        Ok(items)
    }

    /// Members of an album with safety codes.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], network errors.
    pub async fn shared_album_members(&self, id: &str) -> AppResult<Vec<SharedMember>> {
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        let (state, _) = self.space_pull(&store, &space, &me, &cancel).await?;
        let emails: BTreeMap<[u8; 16], String> = self
            .inner
            .api
            .space_members(&space, &cancel)
            .await
            .map(|m| m.into_iter().map(|m| (m.account, m.email)).collect())
            .unwrap_or_default();
        remember_emails(&store, &space, emails.iter().map(|(a, e)| (*a, e.as_str())))?;
        let my_card = me.sk.card();
        let verified = store.verified()?;
        Ok(state
            .members()
            .iter()
            .filter(|(_, m)| m.active)
            .map(|(a, m)| SharedMember {
                account: hex(a),
                email: emails.get(a).cloned().or_else(|| m.label.clone()).unwrap_or_default(),
                is_owner: *a == state.owner(),
                is_me: *a == me.account,
                safety_code: if *a == me.account {
                    String::new()
                } else {
                    safety_code(&my_card, &m.card)
                },
                verified: *a != me.account && verified.contains(&verified_key(&m.card)),
            })
            .collect())
    }

    /// Moves an item to the album trash (any member).
    ///
    /// # Errors
    ///
    /// As [`Self::shared_album_items`]; [`AppError::Rejected`] when not allowed.
    pub async fn trash_shared_album_item(&self, id: &str, item: &str) -> AppResult<()> {
        self.space_item_op(id, item, tcore_space::entry::Kind::TrashItem).await
    }

    /// Restores an item from the album trash (owner).
    ///
    /// # Errors
    ///
    /// As [`Self::trash_shared_album_item`].
    pub async fn restore_shared_album_item(&self, id: &str, item: &str) -> AppResult<()> {
        self.space_item_op(id, item, tcore_space::entry::Kind::RestoreItem).await
    }

    async fn space_item_op(
        &self,
        id: &str,
        item: &str,
        kind: tcore_space::entry::Kind,
    ) -> AppResult<()> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let item = unhex16(item)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        let body = tcore_space::body::ItemRefBody { item };
        self.space_append(&store, &space, &me, &cancel, |s| {
            s.encrypted(kind, &me.sk, me.device, &body, &mut OsRandom)
        })
        .await
        .map(drop)
    }

    /// Edits an item's caption (any member; a new entry, nothing is overwritten).
    ///
    /// # Errors
    ///
    /// As [`Self::trash_shared_album_item`].
    pub async fn set_shared_album_caption(
        &self,
        id: &str,
        item: &str,
        caption: &str,
    ) -> AppResult<()> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let item = unhex16(item)?;
        if caption.len() > 2048 {
            return Err(AppError::InvalidInput("caption".into()));
        }
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        let body = tcore_space::body::EditBody {
            item,
            caption: Some(caption.to_owned()),
            taken_ms: None,
            loc: None,
            files: vec![],
            ..tcore_space::body::EditBody::default()
        };
        self.space_append(&store, &space, &me, &cancel, |s| {
            s.encrypted(tcore_space::entry::Kind::EditItem, &me.sk, me.device, &body, &mut OsRandom)
        })
        .await
        .map(drop)
    }

    /// Leaves an album (member): a signed leave entry, then the local copy is forgotten. Items
    /// already saved stay where they were saved.
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn leave_shared_album(&self, id: &str) -> AppResult<()> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        let result =
            self.space_append(&store, &space, &me, &cancel, |s| s.leave(&me.sk, me.device)).await;
        match result {
            Ok(_) | Err(AppError::NotFound) => store.forget(&space),
            Err(e) => Err(e),
        }
    }

    /// Forgets an album that was removed, closed or blocked on this device.
    ///
    /// # Errors
    ///
    /// Local file errors.
    pub fn forget_shared_album(&self, id: &str) -> AppResult<()> {
        self.space_store()?.forget(&unhex16(id)?)
    }

    /// Clears a block. With `accept_new_key_of`, a person compared the safety code computed
    /// from the **new** key ([`Self::shared_album_key_change`]) and accepted it: the new card
    /// is pinned (and marked verified) in place of the old one. Without it only blocks that are
    /// not a key change are cleared (a rollback seen once, a transient invalid entry): a key
    /// change stays blocked until a person accepts the new key.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], [`AppError::Rejected`] when the account is not the one whose key
    /// changed, local file errors.
    pub fn unblock_shared_album(&self, id: &str, accept_new_key_of: Option<&str>) -> AppResult<()> {
        let space = unhex16(id)?;
        let store = self.space_store()?;
        let Some(mut local) = store.local(&space)? else { return Err(AppError::NotFound) };
        let changed = local
            .blocked_card
            .as_deref()
            .and_then(joins::unhex)
            .and_then(|b| IdentityCard::decode(&b).ok());
        match (accept_new_key_of, changed) {
            (Some(account), Some(card)) => {
                if hex(&card.account) != account {
                    return Err(AppError::Rejected("another account's key changed".into()));
                }
                let mut pins = store.pins()?;
                pins.forget(&card.account);
                pins.check(&card).map_err(space_error)?;
                store.save_pins(&pins)?;
                store.drop_all_states(); // kept states were verified against the old pin
                if local.owner_is(&card.account) {
                    // The owner's key pinned from the invite link is replaced too.
                    local.set_owner_key(card.ed25519.0);
                }
                let mut verified = store.verified()?;
                verified.retain(|v| !v.starts_with(&format!("{account}:")));
                verified.insert(verified_key(&card));
                store.save_verified(&verified)?;
            }
            (Some(account), None) => {
                // A block from before this version stored the card: the old behaviour.
                let mut pins = store.pins()?;
                pins.forget(&unhex16(account)?);
                store.save_pins(&pins)?;
                store.drop_all_states();
            }
            (None, Some(_)) => {
                return Err(AppError::Rejected(
                    "a key changed: compare the new safety code first".into(),
                ));
            }
            (None, None) => {}
        }
        local.blocked = None;
        local.blocked_card = None;
        store.save_local(&space, &local)
    }

    /// Marks the safety code of `account` as compared (or not). Optional: albums work the same
    /// either way; a key change later is never verified.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`] for an account not pinned on this device, local file errors.
    pub fn set_shared_album_member_verified(&self, account: &str, verified: bool) -> AppResult<()> {
        let store = self.space_store()?;
        let card = *store.pins()?.get(&unhex16(account)?).ok_or(AppError::NotFound)?;
        let mut set = store.verified()?;
        set.retain(|v| !v.starts_with(&format!("{account}:")));
        if verified {
            set.insert(verified_key(&card));
        }
        store.save_verified(&set)
    }
}

/// The verified-set entry of a card.
pub(crate) fn verified_key(card: &IdentityCard) -> String {
    format!("{}:{}", hex(&card.account), card.fingerprint())
}

/// Keeps members' e-mail addresses in the album's local record on this device (never in the
/// log). Saves only when something changed; an album without a local record is left alone.
pub(crate) fn remember_emails<'a>(
    store: &Store,
    space: &SpaceId,
    emails: impl IntoIterator<Item = ([u8; 16], &'a str)>,
) -> AppResult<()> {
    let Some(mut local) = store.local(space)? else { return Ok(()) };
    let mut changed = false;
    for (account, email) in emails {
        if email.is_empty() {
            continue;
        }
        let old = local.emails.insert(hex(&account), email.to_owned());
        changed |= old.as_deref() != Some(email);
    }
    if changed {
        store.save_local(space, &local)?;
    }
    Ok(())
}

/// The card of `account` in a membership entry (genesis or add) that failed with a key change.
fn offending_card(bytes: &[u8], account: &[u8; 16]) -> Option<String> {
    let entry = Entry::decode(bytes).ok()?;
    let body: tcore_space::body::MemberBody = serde_json::from_slice(&entry.body).ok()?;
    let card = IdentityCard::decode(&body.card).ok()?;
    (card.account == *account).then(|| body.card.iter().map(|b| format!("{b:02x}")).collect())
}

/// The list entry of an album whose sync failed: what this device last verified (title, counts)
/// when its stored log still replays, with the reason; otherwise only what the server listed.
fn unavailable(
    profile: &Profile,
    store: &Store,
    space: &SpaceId,
    me: &Me,
    listed: &tcore_api::spaces::SpaceSummary,
    error: &AppError,
) -> SharedAlbum {
    let reason = error.to_string();
    let mut album = match profile.space_state(store, space, me) {
        Ok((state, local)) => {
            summary(&state, &local, listed.contribution_limit, listed.contributed_bytes)
        }
        Err(_) => SharedAlbum {
            id: hex(space),
            title: String::new(),
            is_owner: listed.is_owner,
            owner: hex(&listed.owner),
            item_count: 0,
            trashed_count: 0,
            member_count: 0,
            status: SharedAlbumStatus::Active,
            contribution_limit: listed.contribution_limit,
            contributed_bytes: listed.contributed_bytes,
            library_album: None,
            pending_joins: 0,
        },
    };
    // A block is the stronger statement (a person must look at it); keep it.
    if !matches!(album.status, SharedAlbumStatus::Blocked { .. }) {
        album.status = SharedAlbumStatus::Unavailable { reason };
    }
    album
}

fn summary(state: &SpaceState, local: &LocalSpace, limit: u64, used: u64) -> SharedAlbum {
    let status = if let Some(why) = &local.blocked {
        SharedAlbumStatus::Blocked { reason: why.clone() }
    } else if state.closed() || (local.gone && state.is_owner()) {
        SharedAlbumStatus::Closed
    } else if state.removed() || local.gone {
        SharedAlbumStatus::Removed
    } else if state.head().is_none() {
        SharedAlbumStatus::Pending
    } else {
        SharedAlbumStatus::Active
    };
    let trashed = state.items().values().filter(|i| i.trashed).count() as u64;
    SharedAlbum {
        id: hex(&state.space()),
        title: state.info().title.clone(),
        is_owner: state.is_owner(),
        owner: hex(&state.owner()),
        item_count: state.items().len() as u64 - trashed,
        trashed_count: trashed,
        member_count: state.members().values().filter(|m| m.active).count() as u64,
        status,
        contribution_limit: if limit > 0 { limit } else { state.info().contribution_limit },
        contributed_bytes: if used > 0 { used } else { state.contributed_bytes() },
        library_album: local.album.clone(),
        pending_joins: 0,
    }
}

/// The owner's half of the safety code as the invite link shows it (its X25519 key is not in
/// the link, so it is over the account and the signing key): 30 digits, six 5-byte numbers
/// `mod 100000` like a card's fingerprint. The owner's apps show the same number as "your code".
pub(crate) fn fingerprint_of(account: &[u8; 16], key: &tcore_space::SigningPublicKey) -> String {
    let digest = tcore_crypto::hash::sha256(&[b"tdrive/v1/space/link-fp", account, &key.0]);
    digest[..30]
        .chunks(5)
        .map(|c| {
            let n = c.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
            format!("{:05}", n % 100_000)
        })
        .collect()
}
