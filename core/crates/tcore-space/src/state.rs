// SPDX-License-Identifier: Apache-2.0
//! The verifier of an album's shared log (`shared-albums.md` §5.3) and the entry builders.
//!
//! Every device — the owner's too — replays the log through [`SpaceState::apply`]. An entry is
//! accepted only if all of these hold, otherwise nothing changes:
//!
//! - it belongs to this album, has `seq = head + 1` and `prev_hash = hash(head)` (no reorder,
//!   replay, drop or fork), and the album is not closed;
//! - its author is an active member and the signature verifies with the author's pinned key;
//!   genesis must be signed by the owner key the member pinned from the invite link;
//! - owner-only kinds come from the owner; membership rules hold (`subject`, key versions,
//!   one grant per remaining member on rotation);
//! - every card is checked against the profile's [`Pins`]: a different key for an account seen
//!   before is [`SpaceError::KeyChanged`] (hard stop);
//! - encrypted bodies authenticate under the album key of the entry's version, bound to the
//!   header; item files use the current key version; members' new files live in the inbox.
//!
//! Rollback: the device keeps every verified entry; [`SpaceState::check_server_head`] and
//! [`SpaceState::check_signed_head`] refuse a head below or beside what it already verified.

use std::collections::BTreeMap;

use tcore_crypto::rng::SecureRandom;
use tcore_crypto::wrap::{SpaceWrapContext, unwrap_file_key_for_space, wrap_file_key_for_space};
use tcore_crypto::{FileId, FileKey, IdentityKeyPair, SpaceKey};

use crate::body::{
    self, EditBody, FileEntry, Grant, InfoBody, ItemManifest, ItemRefBody, MemberBody, Perm,
    PermBody, RotateBody, SpaceKind,
};
use crate::entry::{Entry, Header, Kind, SignedHead};
use crate::identity::{AccountSigningKey, IdentityCard, SigningPublicKey};
use crate::{ItemId, SpaceError, SpaceId, names};

mod snapshot;
pub mod tree;

/// Most members of one album (owner included).
pub const MAX_MEMBERS: usize = 32;

/// Trust-on-first-use pins of other accounts' keys, kept per profile across albums.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pins(BTreeMap<[u8; 16], IdentityCard>);

impl Pins {
    /// Empty.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks a card against the pin of its account; pins it when new.
    ///
    /// # Errors
    ///
    /// [`SpaceError::KeyChanged`] if the account was pinned with other keys.
    pub fn check(&mut self, card: &IdentityCard) -> Result<(), SpaceError> {
        self.check_only(card)?;
        self.0.entry(card.account).or_insert(*card);
        Ok(())
    }

    /// As [`Pins::check`] without pinning.
    ///
    /// # Errors
    ///
    /// [`SpaceError::KeyChanged`].
    pub fn check_only(&self, card: &IdentityCard) -> Result<(), SpaceError> {
        match self.0.get(&card.account) {
            Some(pinned) if !pinned.same_keys(card) => {
                Err(SpaceError::KeyChanged { account: card.account })
            }
            _ => Ok(()),
        }
    }

    /// The pinned card of an account.
    #[must_use]
    pub fn get(&self, account: &[u8; 16]) -> Option<&IdentityCard> {
        self.0.get(account)
    }

    /// Forgets a pin (only after a person confirmed the new safety code).
    pub fn forget(&mut self, account: &[u8; 16]) {
        self.0.remove(account);
    }

    /// Storage encoding: concatenated cards.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.0.values().flat_map(IdentityCard::encode).collect()
    }

    /// Decodes and re-verifies stored pins.
    ///
    /// # Errors
    ///
    /// Card errors.
    pub fn decode(bytes: &[u8]) -> Result<Self, SpaceError> {
        let mut pins = Self::new();
        if !bytes.len().is_multiple_of(crate::identity::CARD_LEN) {
            return Err(SpaceError::Invalid { what: "pins" });
        }
        for chunk in bytes.chunks(crate::identity::CARD_LEN) {
            let card = IdentityCard::decode(chunk)?;
            pins.0.insert(card.account, card);
        }
        Ok(pins)
    }
}

/// Stored bytes a manifest claims for `files` (a member's numbers: never overflowing).
fn claimed(files: &[FileEntry]) -> u64 {
    files.iter().flat_map(|f| &f.segments).fold(0, |sum: u64, s| sum.saturating_add(s.size))
}

/// A member as the log describes it.
#[derive(Debug, Clone)]
pub struct Member {
    /// Card.
    pub card: IdentityCard,
    /// Label the owner gave.
    pub label: Option<String>,
    /// Still a member.
    pub active: bool,
    /// Shared folders: the member's current permission (the owner and album members: `edit`).
    pub perm: Perm,
}

/// An item as the log describes it.
#[derive(Debug, Clone)]
pub struct Item {
    /// Current manifest (edits applied).
    pub manifest: ItemManifest,
    /// Who added it.
    pub added_by: [u8; 16],
    /// Who changed it last.
    pub edited_by: Option<[u8; 16]>,
    /// In the album trash.
    pub trashed: bool,
    /// Files replaced by edits (kept: the owner can go back to them).
    pub history: Vec<FileEntry>,
    /// Log position of the entry that created the item.
    pub added_seq: u64,
    /// Shared folders: log position of the entry that gave the item its current name and parent
    /// (the later of two items with one name in one folder is shown with a number, D7).
    pub placed_seq: u64,
    /// Log position of the last change that affects how the item is shown (change feed, D10).
    pub changed_seq: u64,
    /// Who wrote the current content (the adder until a new version).
    pub version_by: [u8; 16],
    /// Log position of the entry that gave the item its current content.
    pub version_seq: u64,
    /// For each file in `history`: who wrote it and its modification time.
    pub history_by: Vec<([u8; 16], Option<i64>)>,
}

/// What [`SpaceState::apply`] did with a valid entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    /// Applied.
    Done,
    /// Chained and signed correctly, but its encrypted body is not valid on the current state
    /// (an edit of a purged item, a contribution over the limit, a name outside the inbox, an
    /// undecryptable body). It stays in the chain and has no effect — the same on every device —
    /// so one bad member entry cannot block the album for everyone.
    Ignored(SpaceError),
    /// Encrypted under a key version this device does not hold yet (entries before this account
    /// joined are opened when its grants arrive).
    Deferred,
}

/// The verified state of one album on one device.
#[derive(Debug, Clone)]
pub struct SpaceState {
    space: SpaceId,
    owner: [u8; 16],
    owner_key: SigningPublicKey,
    me: [u8; 16],
    members: BTreeMap<[u8; 16], Member>,
    keys: BTreeMap<u32, SpaceKey>,
    key_version: u32,
    hashes: Vec<[u8; 32]>,
    closed: bool,
    removed: bool,
    info: InfoBody,
    items: BTreeMap<ItemId, Item>,
    last_head_ms: u64,
    pending: Vec<Entry>,
    ignored: u64,
    needs_rotation: bool,
    /// What the space is, from its genesis (album until then).
    kind: SpaceKind,
    /// The kind the invite link announced: a genesis of another kind is refused (D1).
    expected_kind: Option<SpaceKind>,
    /// Shared folders: every member's permission with the log position it took effect at, so an
    /// entry is judged by the permission at its own position even when it is opened later.
    perms: BTreeMap<[u8; 16], Vec<(u64, Perm)>>,
    /// Items purged, with the log position (change feed, D10).
    tombstones: BTreeMap<ItemId, u64>,
    /// Children, name groups and contributed bytes of `items` (derived).
    index: tree::Index,
}

impl SpaceState {
    /// An empty state expecting a genesis signed by `owner_key` (pinned from the invite link, or
    /// the owner's own key).
    #[must_use]
    pub fn new(space: SpaceId, owner: [u8; 16], owner_key: SigningPublicKey, me: [u8; 16]) -> Self {
        Self {
            space,
            owner,
            owner_key,
            me,
            members: BTreeMap::new(),
            keys: BTreeMap::new(),
            key_version: 0,
            hashes: Vec::new(),
            closed: false,
            removed: false,
            info: InfoBody::default(),
            items: BTreeMap::new(),
            last_head_ms: 0,
            pending: Vec::new(),
            ignored: 0,
            needs_rotation: false,
            kind: SpaceKind::Album,
            expected_kind: None,
            perms: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            index: tree::Index::default(),
        }
    }

    /// Refuses a genesis whose kind is not `kind` (the kind the invite link announced, D1). Call
    /// it before the genesis is applied.
    pub fn expect_kind(&mut self, kind: Option<SpaceKind>) {
        self.expected_kind = kind;
    }

    /// What the space is (fixed by its genesis).
    #[must_use]
    pub const fn kind(&self) -> SpaceKind {
        self.kind
    }

    /// A member's current permission (the owner: `edit`; unknown accounts: `read`).
    #[must_use]
    pub fn perm_of(&self, account: &[u8; 16]) -> Perm {
        if *account == self.owner {
            return Perm::Edit;
        }
        self.members.get(account).filter(|m| m.active).map_or(Perm::Read, |m| m.perm)
    }

    /// This account's current permission.
    #[must_use]
    pub fn my_perm(&self) -> Perm {
        self.perm_of(&self.me)
    }

    /// The permission `account` had at log position `seq`.
    fn perm_at(&self, account: &[u8; 16], seq: u64) -> Perm {
        if *account == self.owner || self.kind == SpaceKind::Album {
            return Perm::Edit;
        }
        self.perms
            .get(account)
            .and_then(|list| list.iter().rev().find(|(s, _)| *s <= seq))
            .map_or(Perm::Read, |(_, p)| *p)
    }

    /// Items purged, with the log position of the purge.
    #[must_use]
    pub const fn tombstones(&self) -> &BTreeMap<ItemId, u64> {
        &self.tombstones
    }

    /// Album id.
    #[must_use]
    pub const fn space(&self) -> SpaceId {
        self.space
    }
    /// Owner account.
    #[must_use]
    pub const fn owner(&self) -> [u8; 16] {
        self.owner
    }
    /// Owner's signing key.
    #[must_use]
    pub const fn owner_key(&self) -> SigningPublicKey {
        self.owner_key
    }
    /// Whether this device's account owns the album.
    #[must_use]
    pub fn is_owner(&self) -> bool {
        self.me == self.owner
    }
    /// Current key version.
    #[must_use]
    pub const fn key_version(&self) -> u32 {
        self.key_version
    }
    /// Members (active and former).
    #[must_use]
    pub const fn members(&self) -> &BTreeMap<[u8; 16], Member> {
        &self.members
    }
    /// Items (trashed included).
    #[must_use]
    pub const fn items(&self) -> &BTreeMap<ItemId, Item> {
        &self.items
    }
    /// Album info.
    #[must_use]
    pub const fn info(&self) -> &InfoBody {
        &self.info
    }
    /// Closed by the owner.
    #[must_use]
    pub const fn closed(&self) -> bool {
        self.closed
    }
    /// This account was removed or left.
    #[must_use]
    pub const fn removed(&self) -> bool {
        self.removed
    }
    /// Head: sequence and chain hash of the last verified entry.
    #[must_use]
    pub fn head(&self) -> Option<(u64, [u8; 32])> {
        let last = self.hashes.last()?;
        Some(((self.hashes.len() - 1) as u64, *last))
    }
    /// Next sequence number.
    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.hashes.len() as u64
    }
    /// The album key of a version, if this device holds it.
    #[must_use]
    pub fn key(&self, v: u32) -> Option<&SpaceKey> {
        self.keys.get(&v)
    }
    /// A member left since the last key rotation: the owner should rotate (`Rotate`), so the
    /// leaver cannot read items added afterwards (R5).
    #[must_use]
    pub const fn needs_rotation(&self) -> bool {
        self.needs_rotation
    }
    /// Stored bytes of the files members other than the owner contributed (the inbox).
    #[must_use]
    pub fn contributed_bytes(&self) -> u64 {
        self.index.contributed()
    }

    fn author_key(&self, h: &Header) -> Result<SigningPublicKey, SpaceError> {
        if h.kind == Kind::Genesis {
            return Ok(self.owner_key);
        }
        match self.members.get(&h.author) {
            Some(m) if m.active => Ok(m.card.ed25519),
            _ => Err(SpaceError::NotAllowed { what: "author is not a member" }),
        }
    }

    /// The issue time of the newest signed head accepted before (kept by the device across
    /// replays of the log): an older one is then a rollback.
    pub fn set_head_floor(&mut self, issued_ms: u64) {
        self.last_head_ms = self.last_head_ms.max(issued_ms);
    }

    /// The newest signed head time accepted.
    #[must_use]
    pub const fn head_floor(&self) -> u64 {
        self.last_head_ms
    }

    /// Entries ignored so far (see [`Applied::Ignored`]).
    #[must_use]
    pub const fn ignored(&self) -> u64 {
        self.ignored
    }

    /// Encrypted entries waiting for a key.
    #[must_use]
    pub fn deferred(&self) -> usize {
        self.pending.len()
    }

    /// What applying `entry` would do, without changing anything (writers check their entry
    /// before sending it).
    ///
    /// # Errors
    ///
    /// As [`SpaceState::apply`].
    pub fn check(
        &self,
        entry: &Entry,
        me: &IdentityKeyPair,
        pins: &Pins,
    ) -> Result<Applied, SpaceError> {
        let h = &entry.header;
        if self.kind == SpaceKind::Folder && h.kind.encrypted() && h.kind != Kind::SetInfo {
            // Without a copy of the folder: the same steps as `apply`, the
            // item entry planned on the state as it is. Sharing a folder checks one entry per
            // item, so a copy per check made that quadratic.
            self.verify_entry(entry)?;
            if h.key_version != self.key_version {
                return Ok(Applied::Ignored(SpaceError::Invalid { what: "key version" }));
            }
            if !(self.pending.is_empty() && self.keys.contains_key(&h.key_version)) {
                return Ok(Applied::Deferred);
            }
            let planned = self.open_folder_entry(entry).and_then(|json| {
                let view = tree::View {
                    items: &self.items,
                    idx: &self.index,
                    info: &self.info,
                    tombstones: &self.tombstones,
                };
                self.plan_folder(h, &json, &view)
            });
            return Ok(match planned {
                Ok(_) => Applied::Done,
                Err(e) => Applied::Ignored(e),
            });
        }
        self.clone().apply(entry, me, &mut pins.clone())
    }

    /// The checks of [`Self::apply`] that need no decryption: chain, signature, author.
    fn verify_entry(&self, entry: &Entry) -> Result<(), SpaceError> {
        let h = &entry.header;
        if h.space != self.space {
            return Err(SpaceError::BrokenChain { what: "another album" });
        }
        if h.seq != self.next_seq() {
            return Err(SpaceError::BrokenChain { what: "sequence" });
        }
        let prev = self.head().map_or([0; 32], |(_, hash)| hash);
        if h.prev_hash != prev {
            return Err(SpaceError::BrokenChain { what: "previous hash" });
        }
        if self.closed {
            return Err(SpaceError::NotAllowed { what: "album closed" });
        }
        if (h.seq == 0) != (h.kind == Kind::Genesis) {
            return Err(SpaceError::BrokenChain { what: "genesis" });
        }
        if h.kind == Kind::Genesis
            && let Ok(b) = body::from_json::<MemberBody>(&entry.body)
            && let Ok(card) = IdentityCard::decode(&b.card)
            && card.account == self.owner
            && card.ed25519 != self.owner_key
            && entry.verify(&card.ed25519).is_ok()
        {
            // A genesis the owner account signed with another key than the one pinned (from the
            // invite link): a key change, reported as such so a person can compare its code.
            return Err(SpaceError::KeyChanged { account: self.owner });
        }
        entry.verify(&self.author_key(h)?)?;
        if h.kind.owner_only() && h.author != self.owner {
            return Err(SpaceError::NotAllowed { what: "owner only" });
        }
        if !h.kind.membership() && h.subject != [0; 16] {
            return Err(SpaceError::Invalid { what: "subject" });
        }
        Ok(())
    }

    /// The decrypted body of a folder's item entry, after the permission check.
    fn open_folder_entry(&self, entry: &Entry) -> Result<Vec<u8>, SpaceError> {
        let h = entry.header;
        if matches!(h.kind, Kind::AddItem | Kind::EditItem | Kind::TrashItem)
            && self.perm_at(&h.author, h.seq) == Perm::Read
        {
            // The server refuses these too; one that slipped through has no effect anywhere.
            return Err(SpaceError::NotAllowed { what: "read only" });
        }
        let key = self
            .keys
            .get(&h.key_version)
            .ok_or(SpaceError::MissingKey { version: h.key_version })?;
        body::decrypt(&h, &entry.header_bytes(), key, &entry.body)
    }

    /// Verifies and applies the next entry. Nothing changes on error.
    ///
    /// # Errors
    ///
    /// See the module documentation.
    pub fn apply(
        &mut self,
        entry: &Entry,
        me: &IdentityKeyPair,
        pins: &mut Pins,
    ) -> Result<Applied, SpaceError> {
        let h = &entry.header;
        self.verify_entry(entry)?;
        let mut next_pins = pins.clone();
        let outcome = if h.kind.encrypted() {
            if h.key_version != self.key_version {
                // The server cannot check the key version, so any member can put such an entry
                // in the chain: it has no effect (the same on every device). Refusing it would
                // stop the album for everyone for good.
                self.ignored += 1;
                Applied::Ignored(SpaceError::Invalid { what: "key version" })
            } else if self.pending.is_empty() && self.keys.contains_key(&h.key_version) {
                self.run_encrypted(entry)
            } else {
                self.pending.push(entry.clone());
                Applied::Deferred
            }
        } else {
            self.apply_body(entry, me, &mut next_pins)?;
            self.drain_pending();
            Applied::Done
        };
        *pins = next_pins;
        self.hashes.push(entry.hash());
        Ok(outcome)
    }

    fn run_encrypted(&mut self, entry: &Entry) -> Applied {
        // In place: `apply_encrypted` changes `items` and `info` only after its last check, so
        // an invalid entry leaves both as they were (tested). Copying every item for every
        // entry made replaying a log quadratic in its length.
        let mut items = std::mem::take(&mut self.items);
        let mut info = std::mem::take(&mut self.info);
        let mut tombstones = std::mem::take(&mut self.tombstones);
        let mut index = std::mem::take(&mut self.index);
        let result =
            self.apply_encrypted(entry, &mut items, &mut info, &mut tombstones, &mut index);
        self.items = items;
        self.info = info;
        self.tombstones = tombstones;
        self.index = index;
        match result {
            Ok(()) => Applied::Done,
            Err(e) => {
                self.ignored += 1;
                Applied::Ignored(e)
            }
        }
    }

    fn drain_pending(&mut self) {
        let ready = self
            .pending
            .iter()
            .take_while(|e| self.keys.contains_key(&e.header.key_version))
            .count();
        if ready == 0 {
            return;
        }
        let rest = self.pending.split_off(ready);
        let run = std::mem::replace(&mut self.pending, rest);
        for entry in &run {
            let _ = self.run_encrypted(entry);
        }
    }

    /// Applies a run of entries, stopping at the first error.
    ///
    /// # Errors
    ///
    /// The first entry's error.
    pub fn apply_all(
        &mut self,
        entries: &[Entry],
        me: &IdentityKeyPair,
        pins: &mut Pins,
    ) -> Result<(), SpaceError> {
        entries.iter().try_for_each(|e| self.apply(e, me, pins).map(|_| ()))
    }

    fn open_grants(
        &self,
        grants: &[Grant],
        me: &IdentityKeyPair,
    ) -> Result<Vec<(u32, SpaceKey)>, SpaceError> {
        grants
            .iter()
            .filter(|g| g.account == self.me)
            .map(|g| Ok((g.v, g.open(&self.space, me, &self.owner_key)?)))
            .collect()
    }

    #[allow(clippy::too_many_lines)]
    fn apply_body(
        &mut self,
        entry: &Entry,
        me: &IdentityKeyPair,
        pins: &mut Pins,
    ) -> Result<(), SpaceError> {
        let h = entry.header;
        let active = |s: &Self, a: &[u8; 16]| s.members.get(a).is_some_and(|m| m.active);
        match h.kind {
            Kind::Genesis | Kind::AddMember => {
                let b: MemberBody = body::from_json(&entry.body)?;
                let card = IdentityCard::decode(&b.card)?;
                if card.account != h.subject {
                    return Err(SpaceError::Invalid { what: "card is not the subject's" });
                }
                let kind = if h.kind == Kind::Genesis {
                    if h.author != self.owner || h.subject != self.owner || h.key_version != 0 {
                        return Err(SpaceError::Invalid { what: "genesis header" });
                    }
                    if card.ed25519 != self.owner_key {
                        return Err(SpaceError::KeyChanged { account: self.owner });
                    }
                    let kind = b.space_kind.unwrap_or_default();
                    if self.expected_kind.is_some_and(|k| k != kind) {
                        return Err(SpaceError::Invalid { what: "space kind" });
                    }
                    if b.perm.is_some() {
                        return Err(SpaceError::Invalid { what: "genesis permission" });
                    }
                    kind
                } else {
                    if b.space_kind.is_some() {
                        return Err(SpaceError::Invalid { what: "space kind" });
                    }
                    if self.kind == SpaceKind::Album && b.perm.is_some() {
                        return Err(SpaceError::Invalid { what: "permission in an album" });
                    }
                    if active(self, &h.subject) {
                        return Err(SpaceError::NotAllowed { what: "already a member" });
                    }
                    if h.key_version != self.key_version {
                        return Err(SpaceError::Invalid { what: "key version" });
                    }
                    if self.members.values().filter(|m| m.active).count() >= MAX_MEMBERS {
                        return Err(SpaceError::NotAllowed { what: "too many members" });
                    }
                    if let Some(old) = self.members.get(&h.subject)
                        && !old.card.same_keys(&card)
                    {
                        return Err(SpaceError::KeyChanged { account: h.subject });
                    }
                    self.kind
                };
                pins.check(&card)?;
                // One grant per key version so far, all to the subject.
                let want: Vec<u32> = (0..=h.key_version).collect();
                let got: Vec<u32> = b.grants.iter().map(|g| g.v).collect();
                if got != want || b.grants.iter().any(|g| g.account != h.subject) {
                    return Err(SpaceError::Invalid { what: "grants" });
                }
                let keys = self.open_grants(&b.grants, me)?;
                let perm = b.perm.unwrap_or_default();
                self.kind = kind;
                self.members.insert(h.subject, Member { card, label: b.label, active: true, perm });
                self.perms.entry(h.subject).or_default().push((h.seq, perm));
                self.keys.extend(keys);
                if h.subject == self.me {
                    self.removed = false;
                }
            }
            Kind::RemoveMember | Kind::Rotate => {
                if h.key_version != self.key_version + 1 {
                    return Err(SpaceError::Invalid { what: "key version" });
                }
                if h.kind == Kind::RemoveMember {
                    if h.subject == self.owner || !active(self, &h.subject) {
                        return Err(SpaceError::Invalid { what: "subject" });
                    }
                } else if h.subject != [0; 16] {
                    return Err(SpaceError::Invalid { what: "subject" });
                }
                let b: RotateBody = body::from_json(&entry.body)?;
                let mut remaining: Vec<[u8; 16]> = self
                    .members
                    .iter()
                    .filter(|(a, m)| m.active && **a != h.subject)
                    .map(|(a, _)| *a)
                    .collect();
                remaining.sort_unstable();
                let mut granted: Vec<[u8; 16]> = b.grants.iter().map(|g| g.account).collect();
                granted.sort_unstable();
                if granted != remaining || b.grants.iter().any(|g| g.v != h.key_version) {
                    return Err(SpaceError::Invalid { what: "rotation grants" });
                }
                let keys = self.open_grants(&b.grants, me)?;
                if h.kind == Kind::RemoveMember {
                    if let Some(m) = self.members.get_mut(&h.subject) {
                        m.active = false;
                    }
                    if h.subject == self.me {
                        self.removed = true;
                    }
                }
                self.keys.extend(keys);
                self.key_version = h.key_version;
                self.needs_rotation = false;
            }
            Kind::Leave => {
                // The header's key version is not checked: the server takes the member out
                // when it accepts the entry and cannot know the version, so a leave with a
                // wrong one must not stop the album.
                if h.subject != h.author || h.author == self.owner {
                    return Err(SpaceError::Invalid { what: "leave" });
                }
                if let Some(m) = self.members.get_mut(&h.subject) {
                    m.active = false;
                }
                if h.subject == self.me {
                    self.removed = true;
                }
                self.needs_rotation = true;
            }
            Kind::Close => {
                if h.subject != [0; 16] {
                    return Err(SpaceError::Invalid { what: "subject" });
                }
                self.closed = true;
            }
            Kind::SetPermission => {
                // Like a leave, the header's key version is not checked: the server applies the
                // permission when it accepts the entry and cannot know the version.
                if self.kind != SpaceKind::Folder {
                    return Err(SpaceError::Invalid { what: "permission in an album" });
                }
                if h.subject == self.owner || !active(self, &h.subject) {
                    return Err(SpaceError::Invalid { what: "subject" });
                }
                let b: PermBody = body::from_json(&entry.body)?;
                if let Some(m) = self.members.get_mut(&h.subject) {
                    m.perm = b.perm;
                }
                self.perms.entry(h.subject).or_default().push((h.seq, b.perm));
            }
            _ => return Err(SpaceError::Invalid { what: "kind" }),
        }
        Ok(())
    }

    fn check_files(
        &self,
        author: &[u8; 16],
        v: u32,
        files: &[FileEntry],
    ) -> Result<(), SpaceError> {
        for f in files {
            if f.kv != v || f.segments.is_empty() {
                return Err(SpaceError::Invalid { what: "item file" });
            }
            for s in &f.segments {
                let ok = if *author == self.owner {
                    names::is_readable(&s.name) && s.name != names::HEAD
                } else {
                    names::is_inbox(&s.name)
                };
                if !ok {
                    return Err(SpaceError::NotAllowed { what: "object name" });
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn apply_encrypted(
        &self,
        entry: &Entry,
        items: &mut BTreeMap<ItemId, Item>,
        info: &mut InfoBody,
        tombstones: &mut BTreeMap<ItemId, u64>,
        index: &mut tree::Index,
    ) -> Result<(), SpaceError> {
        let h = entry.header;
        if self.kind == SpaceKind::Folder && h.kind != Kind::SetInfo {
            let json = self.open_folder_entry(entry)?;
            let view = tree::View { items, idx: index, info, tombstones };
            let op = self.plan_folder(&h, &json, &view)?;
            Self::commit_folder(&h, op, items, index, tombstones);
            return Ok(());
        }
        let key = self
            .keys
            .get(&h.key_version)
            .ok_or(SpaceError::MissingKey { version: h.key_version })?;
        let json = body::decrypt(&h, &entry.header_bytes(), key, &entry.body)?;
        match h.kind {
            Kind::SetInfo => *info = body::from_json(&json)?,
            Kind::AddItem => {
                let m: ItemManifest = body::from_json(&json)?;
                if m.from.is_some() && h.author != self.owner {
                    return Err(SpaceError::NotAllowed { what: "contributor of another" });
                }
                if items.contains_key(&m.item) {
                    return Err(SpaceError::Invalid { what: "item exists" });
                }
                self.check_files(&h.author, h.key_version, &m.files)?;
                if h.author != self.owner
                    && index.contributed().saturating_add(claimed(&m.files))
                        > info.contribution_limit
                {
                    return Err(SpaceError::NotAllowed { what: "contribution limit" });
                }
                let id = m.item;
                let item = Item {
                    manifest: m,
                    added_by: h.author,
                    edited_by: None,
                    trashed: false,
                    history: vec![],
                    added_seq: h.seq,
                    placed_seq: h.seq,
                    changed_seq: h.seq,
                    version_by: h.author,
                    version_seq: h.seq,
                    history_by: vec![],
                };
                index.insert(&id, &item);
                items.insert(id, item);
            }
            Kind::EditItem => {
                let e: EditBody = body::from_json(&json)?;
                self.check_files(&h.author, h.key_version, &e.files)?;
                if h.author != self.owner
                    && !e.files.is_empty()
                    && index.contributed().saturating_add(claimed(&e.files))
                        > info.contribution_limit
                {
                    return Err(SpaceError::NotAllowed { what: "contribution limit" });
                }
                let item =
                    items.get_mut(&e.item).ok_or(SpaceError::Invalid { what: "no such item" })?;
                if item.trashed {
                    return Err(SpaceError::Invalid { what: "item in trash" });
                }
                index.remove(&e.item, item);
                if let Some(c) = e.caption {
                    item.manifest.caption = (!c.is_empty()).then_some(c);
                }
                if e.taken_ms.is_some() {
                    item.manifest.taken_ms = e.taken_ms;
                }
                if e.loc.is_some() {
                    item.manifest.loc = e.loc;
                }
                let new_version = !e.files.is_empty();
                for f in e.files {
                    if let Some(pos) = item.manifest.files.iter().position(|o| o.role == f.role) {
                        let old = std::mem::replace(&mut item.manifest.files[pos], f);
                        item.history.push(old);
                        item.history_by.push((item.version_by, item.manifest.modified_ms));
                    } else {
                        item.manifest.files.push(f);
                    }
                }
                if new_version {
                    item.version_by = h.author;
                    item.version_seq = h.seq;
                }
                item.edited_by = Some(h.author);
                item.changed_seq = h.seq;
                index.insert(&e.item, item);
            }
            Kind::TrashItem | Kind::RestoreItem | Kind::PurgeItem => {
                let r: ItemRefBody = body::from_json(&json)?;
                let item =
                    items.get_mut(&r.item).ok_or(SpaceError::Invalid { what: "no such item" })?;
                match h.kind {
                    Kind::TrashItem if !item.trashed => {
                        item.trashed = true;
                        item.changed_seq = h.seq;
                    }
                    Kind::RestoreItem if item.trashed => {
                        item.trashed = false;
                        item.changed_seq = h.seq;
                    }
                    Kind::PurgeItem => {
                        if let Some(it) = items.remove(&r.item) {
                            index.remove(&r.item, &it);
                        }
                        tombstones.insert(r.item, h.seq);
                    }
                    _ => return Err(SpaceError::Invalid { what: "item state" }),
                }
            }
            _ => return Err(SpaceError::Invalid { what: "kind" }),
        }
        Ok(())
    }

    /// Refuses a head the server reports that is behind or beside this device's head.
    ///
    /// # Errors
    ///
    /// [`SpaceError::Rollback`].
    pub fn check_server_head(
        &self,
        seq: Option<u64>,
        hash: Option<[u8; 32]>,
    ) -> Result<(), SpaceError> {
        let Some((mine, my_hash)) = self.head() else { return Ok(()) };
        match (seq, hash) {
            (Some(s), Some(_)) if s > mine => Ok(()),
            (Some(s), Some(h)) if s == mine && h == my_hash => Ok(()),
            _ => Err(SpaceError::Rollback),
        }
    }

    /// Checks the owner's signed head. Returns `true` if the device is behind it (it must fetch
    /// more entries; if the server cannot deliver them, that is a rollback).
    ///
    /// # Errors
    ///
    /// [`SpaceError::BadSignature`], [`SpaceError::Rollback`] for a head that contradicts the
    /// verified log or is older than one accepted before.
    pub fn check_signed_head(&mut self, head: &SignedHead) -> Result<bool, SpaceError> {
        if head.space != self.space {
            return Err(SpaceError::Invalid { what: "head of another album" });
        }
        head.verify(&self.owner_key)?;
        if head.issued_ms < self.last_head_ms {
            return Err(SpaceError::Rollback);
        }
        let behind = match self.hashes.get(usize::try_from(head.seq).unwrap_or(usize::MAX)) {
            Some(h) if *h == head.hash => false,
            Some(_) => return Err(SpaceError::Rollback),
            None => true,
        };
        self.last_head_ms = head.issued_ms;
        Ok(behind)
    }

    /// The file key of an item's file.
    ///
    /// # Errors
    ///
    /// [`SpaceError::MissingKey`], [`SpaceError::Crypto`].
    pub fn file_key(&self, item: &ItemId, file: &FileEntry) -> Result<FileKey, SpaceError> {
        let key = self.keys.get(&file.kv).ok_or(SpaceError::MissingKey { version: file.kv })?;
        let fid = FileId(file.file_id);
        let ctx = SpaceWrapContext {
            space_id: &self.space,
            key_version: file.kv,
            item_id: item,
            file_id: &fid,
        };
        Ok(unwrap_file_key_for_space(key, &ctx, &file.key)?)
    }

    /// Wraps a file key for an item under the current key version (purpose 0x05).
    ///
    /// # Errors
    ///
    /// [`SpaceError::MissingKey`], [`SpaceError::Crypto`].
    pub fn wrap_file_key(
        &self,
        item: &ItemId,
        file_id: &[u8; 16],
        file_key: &FileKey,
        rng: &mut impl SecureRandom,
    ) -> Result<(u32, Vec<u8>), SpaceError> {
        let v = self.key_version;
        let key = self.keys.get(&v).ok_or(SpaceError::MissingKey { version: v })?;
        let fid = FileId(*file_id);
        let ctx = SpaceWrapContext {
            space_id: &self.space,
            key_version: v,
            item_id: item,
            file_id: &fid,
        };
        Ok((v, wrap_file_key_for_space(key, &ctx, file_key, rng)?))
    }

    // ---- builders ----

    fn header(
        &self,
        kind: Kind,
        me: &AccountSigningKey,
        device: [u8; 16],
        subject: [u8; 16],
        v: u32,
    ) -> Header {
        Header {
            kind,
            space: self.space,
            seq: self.next_seq(),
            key_version: v,
            author: me.account(),
            device,
            subject,
            prev_hash: self.head().map_or([0; 32], |(_, h)| h),
        }
    }

    /// The genesis entry of a new album and its first key. The owner then applies it.
    ///
    /// # Errors
    ///
    /// Crypto errors.
    pub fn genesis(
        space: SpaceId,
        owner: &AccountSigningKey,
        device: [u8; 16],
        rng: &mut impl SecureRandom,
    ) -> Result<(Self, Entry), SpaceError> {
        Self::genesis_of(space, SpaceKind::Album, owner, device, rng)
    }

    /// The genesis entry of a new space of `kind` (an album's genesis carries no kind, as
    /// before shared folders existed).
    ///
    /// # Errors
    ///
    /// Crypto errors.
    pub fn genesis_of(
        space: SpaceId,
        kind: SpaceKind,
        owner: &AccountSigningKey,
        device: [u8; 16],
        rng: &mut impl SecureRandom,
    ) -> Result<(Self, Entry), SpaceError> {
        let mut state = Self::new(space, owner.account(), owner.public_key(), owner.account());
        state.expected_kind = Some(kind);
        let key = SpaceKey::generate(rng)?;
        let card = owner.card();
        let grant =
            Grant::seal(&space, 0, &key, owner.account(), &card.x25519, &owner.public_key(), rng)?;
        let b = MemberBody {
            card: card.encode().to_vec(),
            grants: vec![grant],
            space_kind: (kind == SpaceKind::Folder).then_some(kind),
            ..MemberBody::default()
        };
        let h = state.header(Kind::Genesis, owner, device, owner.account(), 0);
        let entry = Entry::sign(h, body::to_json(&b)?, owner)?;
        Ok((state, entry))
    }

    /// Adds a member whose card was verified with the invite ([`crate::InviteSecret::verify_join`]).
    ///
    /// # Errors
    ///
    /// [`SpaceError::MissingKey`] if this device lacks a version, crypto errors.
    pub fn add_member(
        &self,
        owner: &AccountSigningKey,
        device: [u8; 16],
        card: &IdentityCard,
        label: Option<String>,
        rng: &mut impl SecureRandom,
    ) -> Result<Entry, SpaceError> {
        self.add_member_with(owner, device, card, label, None, rng)
    }

    /// [`Self::add_member`] with a permission (shared folders; `None` = `edit`, and always `None`
    /// in an album).
    ///
    /// # Errors
    ///
    /// As [`Self::add_member`].
    pub fn add_member_with(
        &self,
        owner: &AccountSigningKey,
        device: [u8; 16],
        card: &IdentityCard,
        label: Option<String>,
        perm: Option<Perm>,
        rng: &mut impl SecureRandom,
    ) -> Result<Entry, SpaceError> {
        let mut grants = Vec::new();
        for v in 0..=self.key_version {
            let key = self.keys.get(&v).ok_or(SpaceError::MissingKey { version: v })?;
            grants.push(Grant::seal(
                &self.space,
                v,
                key,
                card.account,
                &card.x25519,
                &owner.public_key(),
                rng,
            )?);
        }
        let b = MemberBody {
            card: card.encode().to_vec(),
            grants,
            label,
            perm,
            ..MemberBody::default()
        };
        let h = self.header(Kind::AddMember, owner, device, card.account, self.key_version);
        Entry::sign(h, body::to_json(&b)?, owner)
    }

    /// Removes a member (or, with `None`, rotates for everyone) with a fresh key version.
    ///
    /// # Errors
    ///
    /// Crypto errors.
    pub fn rotate(
        &self,
        owner: &AccountSigningKey,
        device: [u8; 16],
        remove: Option<[u8; 16]>,
        rng: &mut impl SecureRandom,
    ) -> Result<Entry, SpaceError> {
        let v = self.key_version + 1;
        let key = SpaceKey::generate(rng)?;
        let mut grants = Vec::new();
        for (a, m) in &self.members {
            if m.active && Some(*a) != remove {
                grants.push(Grant::seal(
                    &self.space,
                    v,
                    &key,
                    *a,
                    &m.card.x25519,
                    &owner.public_key(),
                    rng,
                )?);
            }
        }
        let b = RotateBody { grants };
        let (kind, subject) = remove.map_or((Kind::Rotate, [0; 16]), |a| (Kind::RemoveMember, a));
        let h = self.header(kind, owner, device, subject, v);
        Entry::sign(h, body::to_json(&b)?, owner)
    }

    /// A member leaves.
    ///
    /// # Errors
    ///
    /// Encoding errors.
    pub fn leave(&self, me: &AccountSigningKey, device: [u8; 16]) -> Result<Entry, SpaceError> {
        let h = self.header(Kind::Leave, me, device, me.account(), self.key_version);
        Entry::sign(h, b"{}".to_vec(), me)
    }

    /// The owner sets a member's permission in a shared folder.
    ///
    /// # Errors
    ///
    /// Encoding errors.
    pub fn set_permission(
        &self,
        owner: &AccountSigningKey,
        device: [u8; 16],
        subject: [u8; 16],
        perm: Perm,
    ) -> Result<Entry, SpaceError> {
        let h = self.header(Kind::SetPermission, owner, device, subject, self.key_version);
        Entry::sign(h, body::to_json(&PermBody { perm })?, owner)
    }

    /// The owner closes the album.
    ///
    /// # Errors
    ///
    /// Encoding errors.
    pub fn close(&self, owner: &AccountSigningKey, device: [u8; 16]) -> Result<Entry, SpaceError> {
        let h = self.header(Kind::Close, owner, device, [0; 16], self.key_version);
        Entry::sign(h, b"{}".to_vec(), owner)
    }

    /// An encrypted entry (`SetInfo`, item kinds) with a JSON body.
    ///
    /// # Errors
    ///
    /// [`SpaceError::MissingKey`], crypto errors.
    pub fn encrypted<T: serde::Serialize>(
        &self,
        kind: Kind,
        me: &AccountSigningKey,
        device: [u8; 16],
        value: &T,
        rng: &mut impl SecureRandom,
    ) -> Result<Entry, SpaceError> {
        if !kind.encrypted() {
            return Err(SpaceError::Invalid { what: "kind is not encrypted" });
        }
        let v = self.key_version;
        let key = self.keys.get(&v).ok_or(SpaceError::MissingKey { version: v })?;
        let h = self.header(kind, me, device, [0; 16], v);
        let ct = body::encrypt(&h, key, &body::to_json(value)?, rng)?;
        Entry::sign(h, ct, me)
    }
}
