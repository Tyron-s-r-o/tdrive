// SPDX-License-Identifier: Apache-2.0
//! Shared albums on the server (byte formats in `docs/format/shared-albums.md`).
//!
//! JSON calls on [`ApiClient`] for albums, the signed log, members, invites and join requests and
//! the owner's album box key; `SpaceObjects` for the ciphertext objects (binary bodies, its own
//! small HTTP client with the same TLS set-up, the device session in `Authorization`).
//!
//! The server is not trusted: the caller verifies every entry with `tcore-space` (signatures,
//! chain, owner-only kinds, pinned keys, rollback); this module only bounds and decodes.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::client::{Auth, Call};
use crate::codec::{b64, unb64};
use crate::transport::{CLIENT_HEADER, Method};
use crate::{ApiClient, ApiError, CancelToken, Password, ServerCode, Violation};

/// Largest entry (`shared-albums.md` §5).
const MAX_ENTRY: usize = 118 + 256 * 1024 + 64;
/// One log page: 500 entries at most.
const LOG_PAGE_MAX_BYTES: usize = 64 << 20;
/// Largest object read or written in one request.
pub const MAX_OBJECT: usize = 16 * 1024 * 1024;

fn bad(field: &'static str) -> ApiError {
    ApiError::violation(Violation::InvalidField(field))
}

fn id16(field: &'static str, text: &str) -> Result<[u8; 16], ApiError> {
    unb64(text, 16, false).and_then(|b| b.try_into().ok()).ok_or_else(|| bad(field))
}

/// Whether an error is the log's compare-and-swap failure (`409 log_conflict`): fetch, re-apply,
/// rebuild the entry on the new head and try again.
#[must_use]
pub fn is_log_conflict(e: &ApiError) -> bool {
    matches!(e, ApiError::UnknownServerError { status: 409, code } if code.as_str() == "log_conflict")
}

/// Whether an error is the server's `403 read_only` (a shared folder's member with read-only
/// access wrote).
#[must_use]
pub fn is_read_only(e: &ApiError) -> bool {
    matches!(e, ApiError::UnknownServerError { status: 403, code } if code.as_str() == "read_only")
}

/// Whether an error is the server's `507 contribution_limit_reached`.
#[must_use]
pub fn is_contribution_limit(e: &ApiError) -> bool {
    matches!(e, ApiError::UnknownServerError { status: 507, .. })
}

/// One album of the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceSummary {
    /// Album id.
    pub space: [u8; 16],
    /// Owner account.
    pub owner: [u8; 16],
    /// The caller owns it.
    pub is_owner: bool,
    /// Head sequence on the server (to be checked against the verified log).
    pub head_seq: u64,
    /// Closed by the owner.
    pub closed: bool,
    /// Members' contribution limit (bytes).
    pub contribution_limit: u64,
    /// `album` or `folder` (`album` from a server without folders).
    pub kind: String,
    /// The caller's permission: `read` or `edit` (always `edit` in albums).
    pub permission: String,
    /// Bytes contributed so far.
    pub contributed_bytes: u64,
}

/// `GET /v1/spaces`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpaceList {
    /// Albums the caller is in.
    pub spaces: Vec<SpaceSummary>,
    /// Albums the caller asked to join (waiting for the owner).
    pub pending: Vec<[u8; 16]>,
}

/// One page of the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceLogPage {
    /// Encoded entries, in order.
    pub entries: Vec<Vec<u8>>,
    /// Server's head sequence.
    pub head_seq: u64,
    /// Server's head hash.
    pub head_hash: [u8; 32],
    /// The owner's latest signed head.
    pub signed_head: Option<Vec<u8>>,
}

/// An active member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceMember {
    /// Account.
    pub account: [u8; 16],
    /// E-mail (shown to the other members).
    pub email: String,
    /// Identity card as registered (verify it against the log!).
    pub card: Vec<u8>,
    /// The owner.
    pub is_owner: bool,
    /// `read` or `edit` (shared folders; the server's record — the verified log decides).
    pub permission: String,
}

/// A pending join request (owner).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceJoin {
    /// Album.
    pub space: [u8; 16],
    /// Account.
    pub account: [u8; 16],
    /// Its e-mail.
    pub email: String,
    /// Which invite.
    pub invite: [u8; 16],
    /// Card.
    pub card: Vec<u8>,
    /// Join MAC.
    pub mac: [u8; 32],
    /// The invite secret as the owner's device sealed it (opaque to the server), if any.
    pub sealed_secret: Option<Vec<u8>>,
    /// When it was asked (Unix seconds).
    pub created_at: i64,
}

/// An open invite (owner).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceInvite {
    /// Invite id.
    pub invite: [u8; 16],
    /// Expiry (Unix seconds).
    pub expires_at: i64,
    /// Created (Unix seconds).
    pub created_at: i64,
    /// Pending requests made with it.
    pub pending: u32,
}

/// Where the album box key reads and writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceBoxTarget {
    /// Box host.
    pub host: String,
    /// Port.
    pub port: u16,
    /// User.
    pub username: String,
    /// `<root>/spaces`, relative to the login directory.
    pub spaces_dir: String,
    /// Pinned host key.
    pub host_key_fingerprint: String,
}

/// The album box key's state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpaceBoxKey {
    /// Box host.
    pub host: String,
    /// Port.
    pub port: u16,
    /// User.
    pub username: String,
    /// Spaces folder.
    pub spaces_dir: String,
    /// OpenSSH public key line.
    pub ssh_public_key: String,
    /// Verified.
    pub verified_at: Option<i64>,
    /// `own` (own Storage Box), `managed` (Tyron storage: restricted sub-accounts the server
    /// set up) or `managed_slot`.
    pub mode: String,
    /// On Tyron storage: the server's set-up state (`provisioning`, `ready`, `error`).
    pub managed: Option<String>,
}

#[derive(Serialize)]
struct EntryBody<'a> {
    entry: &'a str,
}

#[derive(Deserialize)]
struct AppendOut {
    seq: u64,
    hash: String,
}

#[derive(Deserialize)]
struct SpaceOut {
    space_id: String,
    owner_id: String,
    role: String,
    head_seq: u64,
    closed: bool,
    contribution_limit: u64,
    contributed_bytes: u64,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    permission: Option<String>,
}

fn kind_of(k: Option<&str>) -> String {
    if k == Some("folder") { "folder".into() } else { "album".into() }
}

fn perm_of(p: Option<&str>) -> String {
    if p == Some("read") { "read".into() } else { "edit".into() }
}

#[derive(Deserialize)]
struct ListOut {
    spaces: Vec<SpaceOut>,
    pending: Vec<String>,
}

#[derive(Deserialize)]
struct LogOut {
    entries: Vec<String>,
    head_seq: u64,
    head_hash: String,
    signed_head: Option<String>,
}

#[derive(Deserialize)]
struct MemberOut {
    account_id: String,
    email: String,
    card: String,
    role: String,
    #[serde(default)]
    permission: Option<String>,
}

#[derive(Deserialize)]
struct InboxOut {
    objects: Vec<InboxObjectOut>,
}

#[derive(Deserialize)]
struct InboxObjectOut {
    name: String,
    uploader_id: String,
    size: i64,
    age_secs: i64,
}

/// One contribution held in an album's inbox (`GET /v1/spaces/{id}/inbox`, owner).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxObject {
    /// `inbox/c-<32 hex>.s<k>`.
    pub name: String,
    /// The member that uploaded it.
    pub uploader: [u8; 16],
    /// Stored bytes (counted against the members' limit).
    pub size: u64,
    /// Seconds since the upload (the server's clock).
    pub age_secs: u64,
}

#[derive(Deserialize)]
struct MembersOut {
    members: Vec<MemberOut>,
}

#[derive(Deserialize)]
struct JoinOut {
    space_id: String,
    account_id: String,
    email: String,
    invite_id: String,
    card: String,
    mac: String,
    #[serde(default)]
    sealed_secret: Option<String>,
    #[serde(default)]
    created_at: i64,
}

#[derive(Deserialize)]
struct InviteOut {
    invite_id: String,
    expires_at: i64,
    created_at: i64,
    pending: u32,
}

#[derive(Deserialize)]
struct InvitesOut {
    invites: Vec<InviteOut>,
}

#[derive(Deserialize)]
struct JoinsOut {
    joins: Vec<JoinOut>,
}

#[derive(Deserialize)]
struct BoxKeyOut {
    #[serde(default)]
    host: String,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    username: String,
    #[serde(default)]
    spaces_dir: String,
    #[serde(default)]
    ssh_public_key: String,
    verified_at: Option<i64>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    managed: Option<String>,
}

fn join_from(j: JoinOut) -> Result<SpaceJoin, ApiError> {
    Ok(SpaceJoin {
        space: id16("space_id", &j.space_id)?,
        account: id16("account_id", &j.account_id)?,
        email: j.email.chars().take(320).collect(),
        invite: id16("invite_id", &j.invite_id)?,
        card: unb64(&j.card, 144, false).ok_or_else(|| bad("card"))?,
        mac: unb64(&j.mac, 32, false).and_then(|b| b.try_into().ok()).ok_or_else(|| bad("mac"))?,
        sealed_secret: match j.sealed_secret {
            Some(t) => Some(unb64(&t, 128, false).ok_or_else(|| bad("sealed_secret"))?),
            None => None,
        },
        created_at: j.created_at,
    })
}

#[derive(Deserialize)]
struct NewKeyOut {
    ssh_public_key: String,
}

#[derive(Deserialize)]
struct VerifyOut {
    ok: bool,
    detail: String,
}

fn appended(out: &AppendOut) -> Result<(u64, [u8; 32]), ApiError> {
    let hash =
        unb64(&out.hash, 32, false).and_then(|b| b.try_into().ok()).ok_or_else(|| bad("hash"))?;
    Ok((out.seq, hash))
}

impl ApiClient {
    fn json_limit(&self) -> usize {
        self.inner.config.limits.json_bytes
    }

    /// `POST /v1/spaces`: registers a new album with its genesis entry. Returns the head.
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn create_space(
        &self,
        genesis: &[u8],
        cancel: &CancelToken,
    ) -> Result<(u64, [u8; 32]), ApiError> {
        if genesis.len() > MAX_ENTRY {
            return Err(ApiError::InvalidInput("entry size"));
        }
        let entry = b64(genesis);
        let call = Call::send(
            Method::Post,
            "/spaces",
            Auth::Session,
            &EntryBody { entry: &entry },
            self.json_limit(),
        )?;
        appended(&self.call(&call, cancel).await?.json()?)
    }

    /// `GET /v1/spaces`.
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn list_spaces(&self, cancel: &CancelToken) -> Result<SpaceList, ApiError> {
        let out: ListOut = self.call(&Call::get("/spaces", 4 << 20), cancel).await?.json()?;
        let mut list = SpaceList::default();
        for s in out.spaces {
            list.spaces.push(SpaceSummary {
                space: id16("space_id", &s.space_id)?,
                owner: id16("owner_id", &s.owner_id)?,
                is_owner: s.role == "owner",
                head_seq: s.head_seq,
                closed: s.closed,
                contribution_limit: s.contribution_limit,
                contributed_bytes: s.contributed_bytes,
                kind: kind_of(s.kind.as_deref()),
                permission: perm_of(s.permission.as_deref()),
            });
        }
        for p in out.pending {
            list.pending.push(id16("pending", &p)?);
        }
        Ok(list)
    }

    /// `GET /v1/spaces/{id}/log?after=`.
    ///
    /// # Errors
    ///
    /// [`ApiError::NotFound`] when the caller is not (or no longer) a member, server, session and
    /// transport errors.
    pub async fn space_log(
        &self,
        space: &[u8; 16],
        after: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<SpaceLogPage, ApiError> {
        let path = match after {
            Some(a) => format!("/spaces/{}/log?after={a}", b64(space)),
            None => format!("/spaces/{}/log", b64(space)),
        };
        let out: LogOut = self.call(&Call::get(path, LOG_PAGE_MAX_BYTES), cancel).await?.json()?;
        if out.entries.len() > 500 {
            return Err(bad("entries"));
        }
        let entries = out
            .entries
            .iter()
            .map(|e| unb64(e, MAX_ENTRY, false).ok_or_else(|| bad("entries")))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(SpaceLogPage {
            entries,
            head_seq: out.head_seq,
            head_hash: unb64(&out.head_hash, 32, false)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| bad("head_hash"))?,
            signed_head: match out.signed_head {
                Some(h) => Some(unb64(&h, 256, false).ok_or_else(|| bad("signed_head"))?),
                None => None,
            },
        })
    }

    /// `POST /v1/spaces/{id}/log`: appends one entry. A `409` that [`is_log_conflict`] means
    /// another writer was first.
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn append_space_entry(
        &self,
        space: &[u8; 16],
        entry: &[u8],
        cancel: &CancelToken,
    ) -> Result<(u64, [u8; 32]), ApiError> {
        if entry.len() > MAX_ENTRY {
            return Err(ApiError::InvalidInput("entry size"));
        }
        let text = b64(entry);
        let call = Call::send(
            Method::Post,
            format!("/spaces/{}/log", b64(space)),
            Auth::Session,
            &EntryBody { entry: &text },
            self.json_limit(),
        )?;
        appended(&self.call(&call, cancel).await?.json()?)
    }

    /// `PUT /v1/spaces/{id}/head` (owner): the signed head.
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn put_space_head(
        &self,
        space: &[u8; 16],
        head: &[u8],
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        #[derive(Serialize)]
        struct Body {
            head: String,
        }
        let call = Call::send(
            Method::Put,
            format!("/spaces/{}/head", b64(space)),
            Auth::Session,
            &Body { head: b64(head) },
            self.json_limit(),
        )?
        .retrying();
        self.call(&call, cancel).await.map(drop)
    }

    /// `GET /v1/spaces/{id}/members`.
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn space_members(
        &self,
        space: &[u8; 16],
        cancel: &CancelToken,
    ) -> Result<Vec<SpaceMember>, ApiError> {
        let out: MembersOut = self
            .call(&Call::get(format!("/spaces/{}/members", b64(space)), 1 << 20), cancel)
            .await?
            .json()?;
        out.members
            .into_iter()
            .map(|m| {
                Ok(SpaceMember {
                    account: id16("account_id", &m.account_id)?,
                    email: m.email.chars().take(320).collect(),
                    card: unb64(&m.card, 144, false).ok_or_else(|| bad("card"))?,
                    is_owner: m.role == "owner",
                    permission: perm_of(m.permission.as_deref()),
                })
            })
            .collect()
    }

    /// `GET /v1/spaces/{id}/inbox?after=` (a member): this account's own uploads in a
    /// space's inbox, by name after `after` (a segment name without `inbox/`), one page.
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn space_own_inbox(
        &self,
        space: &[u8; 16],
        after: Option<&str>,
        cancel: &CancelToken,
    ) -> Result<Vec<InboxObject>, ApiError> {
        let path = match after {
            Some(a) => format!("/spaces/{}/inbox?after={a}", b64(space)),
            None => format!("/spaces/{}/inbox", b64(space)),
        };
        let out: InboxOut = self.call(&Call::get(path, 1 << 20), cancel).await?.json()?;
        out.objects
            .into_iter()
            .map(|o| {
                Ok(InboxObject {
                    name: o.name,
                    uploader: id16("uploader_id", &o.uploader_id)?,
                    size: u64::try_from(o.size).map_err(|_| bad("size"))?,
                    age_secs: u64::try_from(o.age_secs).unwrap_or(0),
                })
            })
            .collect()
    }

    /// `GET /v1/spaces/{id}/inbox` (owner): contributions held in the album inbox, oldest
    /// first, at most 1,000 per call.
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn space_inbox(
        &self,
        space: &[u8; 16],
        cancel: &CancelToken,
    ) -> Result<Vec<InboxObject>, ApiError> {
        let out: InboxOut = self
            .call(&Call::get(format!("/spaces/{}/inbox", b64(space)), 1 << 20), cancel)
            .await?
            .json()?;
        out.objects
            .into_iter()
            .map(|o| {
                Ok(InboxObject {
                    name: o.name,
                    uploader: id16("uploader_id", &o.uploader_id)?,
                    size: u64::try_from(o.size).map_err(|_| bad("size"))?,
                    age_secs: u64::try_from(o.age_secs).unwrap_or(0),
                })
            })
            .collect()
    }

    /// `POST /v1/spaces/{id}/invites` (owner).
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn create_space_invite(
        &self,
        space: &[u8; 16],
        invite: &[u8; 16],
        token_hash: &[u8; 32],
        expires_at: i64,
        sealed_secret: &[u8],
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        #[derive(Serialize)]
        struct Body {
            invite_id: String,
            token_hash: String,
            expires_at: i64,
            sealed_secret: String,
        }
        let call = Call::send(
            Method::Post,
            format!("/spaces/{}/invites", b64(space)),
            Auth::Session,
            &Body {
                invite_id: b64(invite),
                token_hash: b64(token_hash),
                expires_at,
                sealed_secret: b64(sealed_secret),
            },
            self.json_limit(),
        )?;
        self.call(&call, cancel).await.map(drop)
    }

    /// `GET /v1/spaces/{id}/invites` (owner): open invites.
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn space_invites(
        &self,
        space: &[u8; 16],
        cancel: &CancelToken,
    ) -> Result<Vec<SpaceInvite>, ApiError> {
        let out: InvitesOut = self
            .call(&Call::get(format!("/spaces/{}/invites", b64(space)), 1 << 20), cancel)
            .await?
            .json()?;
        out.invites
            .into_iter()
            .take(500)
            .map(|i| {
                Ok(SpaceInvite {
                    invite: id16("invite_id", &i.invite_id)?,
                    expires_at: i.expires_at,
                    created_at: i.created_at,
                    pending: i.pending,
                })
            })
            .collect()
    }

    /// `GET /v1/spaces/joins`: pending join requests of every album the caller owns.
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn all_space_joins(&self, cancel: &CancelToken) -> Result<Vec<SpaceJoin>, ApiError> {
        let out: JoinsOut =
            self.call(&Call::get("/spaces/joins", 4 << 20), cancel).await?.json()?;
        out.joins.into_iter().take(500).map(join_from).collect()
    }

    /// `DELETE /v1/spaces/{id}/invites/{invite}` (owner).
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn delete_space_invite(
        &self,
        space: &[u8; 16],
        invite: &[u8; 16],
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let call = Call::empty(
            Method::Delete,
            format!("/spaces/{}/invites/{}", b64(space), b64(invite)),
            self.json_limit(),
        );
        self.call(&call, cancel).await.map(drop)
    }

    /// `POST /v1/spaces/join`: a join request with the invite's token, the caller's card and MAC.
    /// Returns the owner account the server names (compare it with the link's).
    ///
    /// # Errors
    ///
    /// [`ApiError::NotFound`] for an unknown or expired invite, server, session and transport
    /// errors.
    pub async fn join_space(
        &self,
        space: &[u8; 16],
        token: &[u8; 32],
        card: &[u8],
        mac: &[u8; 32],
        cancel: &CancelToken,
    ) -> Result<[u8; 16], ApiError> {
        #[derive(Serialize)]
        struct Body {
            space_id: String,
            token: String,
            card: String,
            mac: String,
        }
        #[derive(Deserialize)]
        struct Out {
            owner_id: String,
        }
        let call = Call::send(
            Method::Post,
            "/spaces/join",
            Auth::Session,
            &Body { space_id: b64(space), token: b64(token), card: b64(card), mac: b64(mac) },
            self.json_limit(),
        )?;
        let out: Out = self.call(&call, cancel).await?.json()?;
        id16("owner_id", &out.owner_id)
    }

    /// `GET /v1/spaces/{id}/joins` (owner).
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn space_joins(
        &self,
        space: &[u8; 16],
        cancel: &CancelToken,
    ) -> Result<Vec<SpaceJoin>, ApiError> {
        let out: JoinsOut = self
            .call(&Call::get(format!("/spaces/{}/joins", b64(space)), 1 << 20), cancel)
            .await?
            .json()?;
        out.joins.into_iter().take(500).map(join_from).collect()
    }

    /// `DELETE /v1/spaces/{id}/joins/{account}` (owner).
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn reject_space_join(
        &self,
        space: &[u8; 16],
        account: &[u8; 16],
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let call = Call::empty(
            Method::Delete,
            format!("/spaces/{}/joins/{}", b64(space), b64(account)),
            self.json_limit(),
        );
        self.call(&call, cancel).await.map(drop)
    }

    /// `PATCH /v1/spaces/{id}` (owner): the members' contribution limit.
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn set_space_limit(
        &self,
        space: &[u8; 16],
        limit: u64,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        #[derive(Serialize)]
        struct Body {
            contribution_limit: u64,
        }
        let call = Call::send(
            Method::Patch,
            format!("/spaces/{}", b64(space)),
            Auth::Session,
            &Body { contribution_limit: limit },
            self.json_limit(),
        )?
        .retrying();
        self.call(&call, cancel).await.map(drop)
    }

    /// `DELETE /v1/spaces/{id}` (owner).
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn delete_space(
        &self,
        space: &[u8; 16],
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let call =
            Call::empty(Method::Delete, format!("/spaces/{}", b64(space)), self.json_limit());
        self.call(&call, cancel).await.map(drop)
    }

    /// `GET /v1/spaces/box-key`; `None` without one.
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn space_box_key(
        &self,
        cancel: &CancelToken,
    ) -> Result<Option<SpaceBoxKey>, ApiError> {
        let out: BoxKeyOut = match self.call(&Call::get("/spaces/box-key", 64 << 10), cancel).await
        {
            Ok(r) => r.json()?,
            Err(ApiError::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(Some(SpaceBoxKey {
            host: out.host,
            port: out.port,
            username: out.username,
            spaces_dir: out.spaces_dir,
            ssh_public_key: out.ssh_public_key,
            verified_at: out.verified_at,
            mode: out.mode.unwrap_or_else(|| "own".into()),
            managed: out.managed,
        }))
    }

    /// `POST /v1/spaces/box-key/managed`: on Tyron storage, the server sets up the album access
    /// by itself. `Ok(None)` when the account is not on Tyron storage (`404 not_managed`), else
    /// the state (`provisioning`, `ready`).
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn start_managed_space_box_key(
        &self,
        spaces_dir: &str,
        cancel: &CancelToken,
    ) -> Result<Option<String>, ApiError> {
        #[derive(Serialize)]
        struct Body<'a> {
            spaces_dir: &'a str,
        }
        #[derive(Deserialize)]
        struct Out {
            state: String,
        }
        let call = Call::send(
            Method::Post,
            "/spaces/box-key/managed",
            Auth::Session,
            &Body { spaces_dir },
            self.json_limit(),
        )?;
        match self.call(&call, cancel).await {
            Ok(r) => Ok(Some(r.json::<Out>()?.state.chars().take(32).collect())),
            // The server answers `404 not_managed` (own Storage Box) or `503 managed_storage_disabled`
            // (no Tyron storage on this server): both mean "set it up with the password", as in
            // `managed.rs`. Matching only `NotFound` made sharing fail on an own Storage Box.
            Err(
                ApiError::NotFound
                | ApiError::NotManaged
                | ApiError::ManagedStorageDisabled
                | ApiError::UnknownServerError { status: 404, .. },
            ) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `POST /v1/spaces/box-key` after re-authentication: a new key for the album folder; returns
    /// its OpenSSH public key line.
    ///
    /// # Errors
    ///
    /// [`ApiError::InvalidCredentials`], server, session and transport errors.
    pub async fn enable_space_box_key(
        &self,
        password: &Password,
        target: &SpaceBoxTarget,
        cancel: &CancelToken,
    ) -> Result<String, ApiError> {
        #[derive(Serialize)]
        struct Body<'a> {
            reauth_ticket: &'a str,
            host: &'a str,
            port: u16,
            username: &'a str,
            spaces_dir: &'a str,
            host_key_fingerprint: &'a str,
        }
        let ticket = self.reauthenticate(password, cancel).await?;
        let body = Body {
            reauth_ticket: &ticket.ticket.0,
            host: &target.host,
            port: target.port,
            username: &target.username,
            spaces_dir: &target.spaces_dir,
            host_key_fingerprint: &target.host_key_fingerprint,
        };
        let call =
            Call::send(Method::Post, "/spaces/box-key", Auth::Session, &body, self.json_limit())?;
        let out: NewKeyOut = self.call(&call, cancel).await?.json()?;
        if !out.ssh_public_key.starts_with("ssh-ed25519 ") || out.ssh_public_key.len() > 1024 {
            return Err(bad("ssh_public_key"));
        }
        Ok(out.ssh_public_key)
    }

    /// `POST /v1/spaces/box-key/verify`: `(ok, detail)`.
    ///
    /// # Errors
    ///
    /// Server, session and transport errors.
    pub async fn verify_space_box_key(
        &self,
        probe_name: &str,
        probe_sha256: &[u8; 32],
        cancel: &CancelToken,
    ) -> Result<(bool, String), ApiError> {
        #[derive(Serialize)]
        struct Body<'a> {
            probe_name: &'a str,
            probe_sha256: String,
        }
        let mut call = Call::send(
            Method::Post,
            "/spaces/box-key/verify",
            Auth::Session,
            &Body { probe_name, probe_sha256: b64(probe_sha256) },
            self.json_limit(),
        )?;
        call.timeout = Some(Duration::from_secs(120));
        let out: VerifyOut = self.call(&call, cancel).await?.json()?;
        Ok((out.ok, out.detail.chars().take(64).collect()))
    }

    /// A client for album objects with this client's server and session.
    ///
    /// # Errors
    ///
    /// [`ApiError::Tls`] / [`ApiError::Internal`] if the HTTP client cannot be built.
    pub fn space_objects(&self) -> Result<SpaceObjects, ApiError> {
        let tls = crate::tls::client_config()?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured((*tls).clone())
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(Duration::from_secs(60))
            .user_agent(concat!("tdrive-core/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| ApiError::Internal("HTTP client configuration"))?;
        Ok(SpaceObjects { http, api: self.clone() })
    }
}

/// Album objects over the main API with the device session (binary bodies).
#[derive(Clone)]
pub struct SpaceObjects {
    http: reqwest::Client,
    api: ApiClient,
}

impl std::fmt::Debug for SpaceObjects {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpaceObjects").finish_non_exhaustive()
    }
}

impl SpaceObjects {
    fn request(
        &self,
        method: reqwest::Method,
        path: &str,
    ) -> Result<reqwest::RequestBuilder, ApiError> {
        let session = self.api.stored_session()?;
        let config = &self.api.inner.config;
        Ok(self
            .http
            .request(method, config.server.endpoint(path))
            .header(CLIENT_HEADER, config.client.header())
            .bearer_auth(session.token.expose_secret()))
    }

    async fn run(
        &self,
        request: reqwest::RequestBuilder,
        cancel: &CancelToken,
    ) -> Result<reqwest::Response, ApiError> {
        let fut = tokio::time::timeout(Duration::from_secs(120), request.send());
        match cancel.run(fut).await {
            None => Err(ApiError::Cancelled),
            Some(Err(_)) => Err(ApiError::Timeout),
            Some(Ok(Err(_))) => Err(ApiError::ConnectionLost),
            Some(Ok(Ok(r))) => Ok(r),
        }
    }

    fn fail(status: u16) -> ApiError {
        match status {
            404 => ApiError::NotFound,
            429 => ApiError::RateLimited { retry_after: Duration::from_secs(2) },
            409 => ApiError::UnknownServerError { status, code: ServerCode::sanitize("conflict") },
            507 => ApiError::UnknownServerError {
                status,
                code: ServerCode::sanitize("contribution_limit_reached"),
            },
            503 => ApiError::ServerUnavailable { retry_after: Some(Duration::from_secs(30)) },
            s => ApiError::UnknownServerError { status: s, code: ServerCode::sanitize("object") },
        }
    }

    /// `GET /v1/spaces/{id}/o/{name}`: an object whole (at most [`MAX_OBJECT`] bytes), or the
    /// range `offset .. offset + len`.
    ///
    /// # Errors
    ///
    /// [`ApiError::NotFound`] (not a member any more, or no such object), transport errors.
    pub async fn read(
        &self,
        space: &[u8; 16],
        name: &str,
        range: Option<(u64, u64)>,
        cancel: &CancelToken,
    ) -> Result<Vec<u8>, ApiError> {
        let mut req =
            self.request(reqwest::Method::GET, &format!("/spaces/{}/o/{name}", b64(space)))?;
        if let Some((offset, len)) = range {
            if len == 0 || len > MAX_OBJECT as u64 {
                return Err(ApiError::InvalidInput("range"));
            }
            req =
                req.header(reqwest::header::RANGE, format!("bytes={offset}-{}", offset + len - 1));
        }
        let expected = range.map(|(_, len)| len);
        // The whole exchange (head and body) has one deadline, and the body is read chunk by
        // chunk with a cap: a server that streams forever or sends more than it should is cut
        // off.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        let resp = self.run(req, cancel).await?;
        if !resp.status().is_success() {
            return Err(Self::fail(resp.status().as_u16()));
        }
        let cap = expected.map_or(MAX_OBJECT, |n| usize::try_from(n).unwrap_or(MAX_OBJECT));
        if resp.content_length().is_some_and(|n| n > cap as u64) {
            return Err(bad("length"));
        }
        let mut resp = resp;
        let mut body = Vec::with_capacity(
            resp.content_length().map_or(0, |n| usize::try_from(n).unwrap_or(0).min(cap)),
        );
        loop {
            let next = tokio::time::timeout_at(deadline, resp.chunk());
            let chunk = match cancel.run(next).await {
                None => return Err(ApiError::Cancelled),
                Some(Err(_)) => return Err(ApiError::Timeout),
                Some(Ok(Err(_))) => return Err(ApiError::ConnectionLost),
                Some(Ok(Ok(c))) => c,
            };
            let Some(chunk) = chunk else { break };
            if body.len() + chunk.len() > cap {
                return Err(bad("length"));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// `DELETE /v1/spaces/{id}/inbox/{name}` (owner): removes a contributed segment and releases
    /// it from the members' limit. Missing is fine.
    ///
    /// # Errors
    ///
    /// [`ApiError::NotFound`] (not the owner), transport errors.
    pub async fn delete_inbox(
        &self,
        space: &[u8; 16],
        name: &str,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        let req =
            self.request(reqwest::Method::DELETE, &format!("/spaces/{}/inbox/{name}", b64(space)))?;
        let resp = self.run(req, cancel).await?;
        if !resp.status().is_success() {
            return Err(Self::fail(resp.status().as_u16()));
        }
        Ok(())
    }

    /// `PUT /v1/spaces/{id}/inbox/{name}`: one contributed segment.
    ///
    /// # Errors
    ///
    /// [`is_contribution_limit`], [`is_read_only`], `409` (name exists), [`ApiError::NotFound`],
    /// transport errors.
    pub async fn write_inbox(
        &self,
        space: &[u8; 16],
        name: &str,
        bytes: Vec<u8>,
        cancel: &CancelToken,
    ) -> Result<(), ApiError> {
        if bytes.is_empty() || bytes.len() > MAX_OBJECT {
            return Err(ApiError::InvalidInput("object size"));
        }
        let req = self
            .request(reqwest::Method::PUT, &format!("/spaces/{}/inbox/{name}", b64(space)))?
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(bytes);
        let resp = self.run(req, cancel).await?;
        match resp.status().as_u16() {
            // The only refusal of an upload by a member: read-only access.
            403 => Err(ApiError::UnknownServerError {
                status: 403,
                code: ServerCode::sanitize("read_only"),
            }),
            s if !resp.status().is_success() => Err(Self::fail(s)),
            _ => Ok(()),
        }
    }
}
