// SPDX-License-Identifier: Apache-2.0
//! Join requests the owner allows with one tap, the owner's open invites, and what a
//! key change shows.
//!
//! Nobody joins before the owner taps Allow on one of its devices. Any of the owner's full
//! devices can check a request: the invite secret travels with the invite on the server, sealed
//! under a key every device of the owner derives from the account's master key (the server
//! cannot open it). A request whose MAC does not verify with the invite's secret (a card the
//! server substituted, another invite) is declined automatically and never shown.

use tcore_api::CancelToken;
use tcore_crypto::OsRandom;
use tcore_space::SpaceId;
use tcore_space::identity::{IdentityCard, safety_code};
use tcore_space::invite::JoinRequest;

use super::local::LocalSpace;
use super::{Me, hex, space_error, unhex16, verified_key};
use crate::error::{AppError, AppResult};
use crate::profile::Profile;

/// Someone asked to join an album this account owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedJoinRequest {
    /// Album id (32 hex).
    pub album_id: String,
    /// Album title.
    pub album_title: String,
    /// Account asking (32 hex).
    pub account: String,
    /// Its e-mail (as the server knows it).
    pub email: String,
    /// The 60-digit safety code of the owner and that account (comparing it is optional).
    pub safety_code: String,
    /// When it asked (Unix seconds).
    pub requested_at: i64,
    /// This device has seen another key for that account before: a person must compare the
    /// safety code before Allow (the hard stop of R1).
    pub key_changed: bool,
}

/// An open invite link of an album (owner).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedInviteInfo {
    /// Invite id (32 hex).
    pub id: String,
    /// Created (Unix seconds).
    pub created_at: i64,
    /// Expires (Unix seconds).
    pub expires_at: i64,
    /// Requests made with it that wait for the owner.
    pub pending: u32,
}

/// What blocked an album when a key changed: the safety code computed from the new key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedKeyChange {
    /// Account whose key changed (32 hex).
    pub account: String,
    /// Its e-mail or label.
    pub email: String,
    /// Safety code of this account and the **new** key: compare this one.
    pub new_safety_code: String,
    /// Safety code of the key pinned before (for reference).
    pub old_safety_code: String,
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()).collect()
}

/// A request checked against its invite: the verified card, or why it is refused.
enum Checked {
    /// The card, and the permission a shared folder's invite gives.
    Card(IdentityCard, Option<tcore_space::body::Perm>),
    Refused,
    Unknown,
}

impl Profile {
    fn check_join(&self, local: &LocalSpace, join: &tcore_api::spaces::SpaceJoin) -> Checked {
        let secret = match &join.sealed_secret {
            Some(sealed) => self.open_invite_full(&join.space, &join.invite, sealed),
            None => local
                .invites
                .iter()
                .find(|i| unhex16(&i.id).ok() == Some(join.invite))
                .ok_or(AppError::NotFound)
                .and_then(|i| self.open_invite(&join.space, i)),
        };
        let Ok((secret, perm)) = secret else { return Checked::Unknown };
        let req = JoinRequest { space: join.space, card: join.card.clone(), mac: join.mac };
        match secret.verify_join(&req) {
            Ok(card) if card.account == join.account => Checked::Card(card, perm),
            _ => Checked::Refused,
        }
    }

    fn owned_local(&self, me: &Me, space: &SpaceId) -> AppResult<LocalSpace> {
        let store = self.space_store()?;
        if let Some(l) = store.local(space)? {
            return Ok(l);
        }
        // Created on another device of the owner: pin our own key.
        let l = LocalSpace::new(me.account, me.sk.public_key().0);
        store.save_local(space, &l)?;
        Ok(l)
    }

    /// Requests to join the albums this account owns, waiting for Allow or Decline. Requests
    /// that do not match their invite (a substituted key) are declined here and not listed.
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn shared_album_join_requests(&self) -> AppResult<Vec<SharedJoinRequest>> {
        self.space_join_requests(false).await
    }

    /// Requests to join the shared folders this account owns (as
    /// [`Self::shared_album_join_requests`] for albums; `album_id` is the folder's id).
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn shared_folder_join_requests(&self) -> AppResult<Vec<SharedJoinRequest>> {
        self.space_join_requests(true).await
    }

    async fn space_join_requests(&self, folders: bool) -> AppResult<Vec<SharedJoinRequest>> {
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        let joins = self.inner.api.all_space_joins(&cancel).await?;
        // tPhotos must not see requests for folders, tDrive not for albums: by the server's kind
        // here (only a list), and by the verified genesis below.
        let kinds: std::collections::BTreeMap<SpaceId, String> =
            match self.inner.api.list_spaces(&cancel).await {
                Ok(l) => l.spaces.into_iter().map(|s| (s.space, s.kind)).collect(),
                Err(_) => std::collections::BTreeMap::new(),
            };
        let joins: Vec<_> = joins
            .into_iter()
            .filter(|j| kinds.get(&j.space).is_none_or(|k| (k == "folder") == folders))
            .collect();
        let pins = store.pins()?;
        let my_card = me.sk.card();
        let mut out = Vec::new();
        for join in joins {
            let local = self.owned_local(&me, &join.space)?;
            let card = match self.check_join(&local, &join) {
                Checked::Card(c, _) => c,
                Checked::Refused => {
                    let _ =
                        self.inner.api.reject_space_join(&join.space, &join.account, &cancel).await;
                    continue;
                }
                Checked::Unknown => continue,
            };
            let title = match self.space_pull(&store, &join.space, &me, &cancel).await {
                Ok((state, _)) => {
                    if (state.kind() == tcore_space::body::SpaceKind::Folder) != folders {
                        continue;
                    }
                    state.info().title.clone()
                }
                Err(_) => String::new(),
            };
            out.push(SharedJoinRequest {
                album_id: hex(&join.space),
                album_title: title,
                account: hex(&join.account),
                email: join.email.clone(),
                safety_code: safety_code(&my_card, &card),
                requested_at: join.created_at,
                key_changed: pins.check_only(&card).is_err(),
            });
        }
        Ok(out)
    }

    /// Allows a join request (owner, one tap): the account becomes a member and gets the album
    /// keys. `accept_changed_key`: required when [`SharedJoinRequest::key_changed`] — a person
    /// compared the new safety code.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`] (no such request any more: withdrawn, revoked or expired link),
    /// [`AppError::Rejected`] (a changed key without `accept_changed_key`, or a request that
    /// does not match its invite), network errors.
    pub async fn allow_shared_album_join(
        &self,
        id: &str,
        account: &str,
        accept_changed_key: bool,
    ) -> AppResult<()> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let account = unhex16(account)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let cancel = CancelToken::new();
        let local = self.owned_local(&me, &space)?;
        let join = self
            .inner
            .api
            .space_joins(&space, &cancel)
            .await?
            .into_iter()
            // Only a request for this album: one made for another album of this account (with
            // that album's invite) must not be approved into this one, whatever the server
            // lists here.
            .find(|j| j.account == account && j.space == space)
            .ok_or(AppError::NotFound)?;
        let (card, perm) = match self.check_join(&local, &join) {
            Checked::Card(c, p) => (c, p),
            Checked::Refused => {
                let _ = self.inner.api.reject_space_join(&space, &account, &cancel).await;
                return Err(AppError::Rejected("the request does not match the invite".into()));
            }
            Checked::Unknown => return Err(AppError::NotFound),
        };
        let mut pins = store.pins()?;
        if pins.check_only(&card).is_err() {
            if !accept_changed_key {
                return Err(AppError::Rejected(
                    "this account's key changed: compare the safety code first".into(),
                ));
            }
            pins.forget(&card.account);
            pins.check(&card).map_err(space_error)?;
            store.save_pins(&pins)?;
            store.drop_all_states(); // kept states were verified against the old pin
            let mut verified = store.verified()?;
            verified.retain(|v| !v.starts_with(&format!("{}:", hex(&card.account))));
            verified.insert(verified_key(&card));
            store.save_verified(&verified)?;
        }
        // No label: the address would sit in the clear body of the log entry on the server and
        // on every member's device until the album is deleted, also after the member left or
        // deleted the account. Apps show the server's member list; this
        // device keeps the address locally for the offline key-change screen.
        super::remember_emails(&store, &space, [(card.account, join.email.as_str())])?;
        self.space_append(&store, &space, &me, &cancel, |s| {
            // A shared folder's member gets the permission its invite carries (an invite without
            // one: read, the safer side); an album's members carry none.
            let perm = (s.kind() == tcore_space::body::SpaceKind::Folder)
                .then(|| perm.unwrap_or(tcore_space::body::Perm::Read));
            s.add_member_with(&me.sk, me.device, &card, None, perm, &mut OsRandom)
        })
        .await?;
        self.space_sign_head(&store, &space, &me, &cancel).await
    }

    /// Declines a join request (owner). Nothing was granted; the account may ask again with a
    /// valid link.
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn decline_shared_album_join(&self, id: &str, account: &str) -> AppResult<()> {
        let space = unhex16(id)?;
        let account = unhex16(account)?;
        self.inner.api.reject_space_join(&space, &account, &CancelToken::new()).await?;
        Ok(())
    }

    /// Open invite links of an album (owner).
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn shared_album_invites(&self, id: &str) -> AppResult<Vec<SharedInviteInfo>> {
        let space = unhex16(id)?;
        let list = self.inner.api.space_invites(&space, &CancelToken::new()).await?;
        Ok(list
            .into_iter()
            .map(|i| SharedInviteInfo {
                id: hex(&i.invite),
                created_at: i.created_at,
                expires_at: i.expires_at,
                pending: i.pending,
            })
            .collect())
    }

    /// Revokes an invite link (owner): it stops working at once and requests made with it are
    /// dropped. Members already in stay.
    ///
    /// # Errors
    ///
    /// Network errors.
    pub async fn revoke_shared_album_invite(&self, id: &str, invite: &str) -> AppResult<()> {
        self.ensure_writable()?;
        let space = unhex16(id)?;
        let invite = unhex16(invite)?;
        self.inner.api.delete_space_invite(&space, &invite, &CancelToken::new()).await?;
        let store = self.space_store()?;
        if let Some(mut local) = store.local(&space)? {
            local.invites.retain(|i| unhex16(&i.id).ok() != Some(invite));
            store.save_local(&space, &local)?;
        }
        Ok(())
    }

    /// The key change that blocked an album: the safety code computed from the new key, to
    /// compare before [`Self::unblock_shared_album`] accepts it. `None` when the album is not
    /// blocked by a key change.
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`], local file errors.
    pub fn shared_album_key_change(&self, id: &str) -> AppResult<Option<SharedKeyChange>> {
        let space = unhex16(id)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let local = store.local(&space)?.ok_or(AppError::NotFound)?;
        let Some(card) = local
            .blocked_card
            .as_deref()
            .and_then(unhex)
            .and_then(|b| IdentityCard::decode(&b).ok())
        else {
            return Ok(None);
        };
        let my_card = me.sk.card();
        let old = store.pins()?.get(&card.account).map(|c| safety_code(&my_card, c));
        let email = self
            .space_state(&store, &space, &me)
            .ok()
            .and_then(|(s, _)| s.members().get(&card.account).and_then(|m| m.label.clone()))
            .or_else(|| local.emails.get(&hex(&card.account)).cloned())
            .unwrap_or_default();
        Ok(Some(SharedKeyChange {
            account: hex(&card.account),
            email,
            new_safety_code: safety_code(&my_card, &card),
            old_safety_code: old.unwrap_or_default(),
        }))
    }
}
