// SPDX-License-Identifier: Apache-2.0
//! A verified [`SpaceState`] as bytes, so a device does not verify a long log again on every
//! call or after every start.
//!
//! The snapshot holds the album keys: the caller stores it only sealed (AEAD under a key from
//! the account's master key), which also authenticates it. It describes exactly the entries it
//! was taken after; the caller applies the newer ones of its stored log on top.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tcore_crypto::SpaceKey;

use super::{Item, Member, SpaceState};
use crate::SpaceError;
use crate::body::{FileEntry, InfoBody, ItemManifest, Perm, SpaceKind};
use crate::entry::Entry;
use crate::identity::{IdentityCard, SigningPublicKey};
use crate::text::{b64, hex, unb64, unhex};

/// Format version of the snapshot.
const VERSION: u32 = 3;

#[derive(Serialize, Deserialize)]
struct Snap {
    v: u32,
    space: String,
    owner: String,
    owner_key: String,
    me: String,
    members: Vec<SnapMember>,
    keys: Vec<(u32, String)>,
    key_version: u32,
    /// Chain hashes of every entry, concatenated (base64url).
    hashes: String,
    closed: bool,
    removed: bool,
    info: InfoBody,
    items: Vec<SnapItem>,
    last_head_ms: u64,
    pending: Vec<String>,
    ignored: u64,
    needs_rotation: bool,
    kind: SpaceKind,
    expected_kind: Option<SpaceKind>,
    tombstones: Vec<(String, u64)>,
}

#[derive(Serialize, Deserialize)]
struct SnapMember {
    card: String,
    label: Option<String>,
    active: bool,
    perm: Perm,
    perms: Vec<(u64, Perm)>,
}

#[derive(Serialize, Deserialize)]
struct SnapItem {
    id: String,
    manifest: ItemManifest,
    added_by: String,
    edited_by: Option<String>,
    trashed: bool,
    history: Vec<FileEntry>,
    added_seq: u64,
    placed_seq: u64,
    changed_seq: u64,
    version_by: String,
    version_seq: u64,
    history_by: Vec<(String, Option<i64>)>,
}

const fn bad() -> SpaceError {
    SpaceError::Invalid { what: "state snapshot" }
}

impl SpaceState {
    /// The state as bytes (album keys included: seal them before storing).
    #[must_use]
    pub fn to_snapshot(&self) -> Vec<u8> {
        let snap = Snap {
            v: VERSION,
            space: hex(&self.space),
            owner: hex(&self.owner),
            owner_key: hex(&self.owner_key.0),
            me: hex(&self.me),
            members: self
                .members
                .values()
                .map(|m| SnapMember {
                    card: b64(&m.card.encode()),
                    label: m.label.clone(),
                    active: m.active,
                    perm: m.perm,
                    perms: self.perms.get(&m.card.account).cloned().unwrap_or_default(),
                })
                .collect(),
            keys: self.keys.iter().map(|(v, k)| (*v, b64(k.expose_secret()))).collect(),
            key_version: self.key_version,
            hashes: b64(&self.hashes.concat()),
            closed: self.closed,
            removed: self.removed,
            info: self.info.clone(),
            items: self
                .items
                .iter()
                .map(|(id, it)| SnapItem {
                    id: hex(id),
                    manifest: it.manifest.clone(),
                    added_by: hex(&it.added_by),
                    edited_by: it.edited_by.map(|e| hex(&e)),
                    trashed: it.trashed,
                    history: it.history.clone(),
                    added_seq: it.added_seq,
                    placed_seq: it.placed_seq,
                    changed_seq: it.changed_seq,
                    version_by: hex(&it.version_by),
                    version_seq: it.version_seq,
                    history_by: it.history_by.iter().map(|(a, m)| (hex(a), *m)).collect(),
                })
                .collect(),
            last_head_ms: self.last_head_ms,
            pending: self.pending.iter().map(|e| b64(&e.encode())).collect(),
            ignored: self.ignored,
            needs_rotation: self.needs_rotation,
            kind: self.kind,
            expected_kind: self.expected_kind,
            tombstones: self.tombstones.iter().map(|(id, s)| (hex(id), *s)).collect(),
        };
        serde_json::to_vec(&snap).unwrap_or_default()
    }

    /// A state from [`SpaceState::to_snapshot`] bytes (authenticated by the caller).
    ///
    /// # Errors
    ///
    /// [`SpaceError::Invalid`] for bytes that are not a snapshot of this version.
    pub fn from_snapshot(bytes: &[u8]) -> Result<Self, SpaceError> {
        let s: Snap = serde_json::from_slice(bytes).map_err(|_| bad())?;
        if s.v != VERSION {
            return Err(bad());
        }
        let mut members = BTreeMap::new();
        let mut perms = BTreeMap::new();
        for m in s.members {
            let card = IdentityCard::decode(&unb64(&m.card).ok_or_else(bad)?)?;
            if !m.perms.is_empty() {
                perms.insert(card.account, m.perms);
            }
            members.insert(
                card.account,
                Member { card, label: m.label, active: m.active, perm: m.perm },
            );
        }
        let mut tombstones = BTreeMap::new();
        for (id, seq) in s.tombstones {
            tombstones.insert(unhex::<16>(&id).ok_or_else(bad)?, seq);
        }
        let mut keys = BTreeMap::new();
        for (v, k) in s.keys {
            let raw = unb64(&k).ok_or_else(bad)?;
            keys.insert(v, SpaceKey::from_slice(&raw).map_err(|_| bad())?);
        }
        let raw = unb64(&s.hashes).ok_or_else(bad)?;
        if !raw.len().is_multiple_of(32) {
            return Err(bad());
        }
        let hashes = raw
            .chunks(32)
            .map(|c| c.try_into().map_err(|_| bad()))
            .collect::<Result<Vec<[u8; 32]>, _>>()?;
        let mut items = BTreeMap::new();
        for it in s.items {
            items.insert(
                unhex::<16>(&it.id).ok_or_else(bad)?,
                Item {
                    manifest: it.manifest,
                    added_by: unhex::<16>(&it.added_by).ok_or_else(bad)?,
                    edited_by: match it.edited_by {
                        Some(e) => Some(unhex::<16>(&e).ok_or_else(bad)?),
                        None => None,
                    },
                    trashed: it.trashed,
                    history: it.history,
                    added_seq: it.added_seq,
                    placed_seq: it.placed_seq,
                    changed_seq: it.changed_seq,
                    version_by: unhex::<16>(&it.version_by).ok_or_else(bad)?,
                    version_seq: it.version_seq,
                    history_by: it
                        .history_by
                        .iter()
                        .map(|(a, m)| Ok((unhex::<16>(a).ok_or_else(bad)?, *m)))
                        .collect::<Result<_, SpaceError>>()?,
                },
            );
        }
        let pending = s
            .pending
            .iter()
            .map(|e| Entry::decode(&unb64(e).ok_or_else(bad)?))
            .collect::<Result<Vec<_>, _>>()?;
        let index = super::tree::Index::build(&items);
        Ok(Self {
            space: unhex::<16>(&s.space).ok_or_else(bad)?,
            owner: unhex::<16>(&s.owner).ok_or_else(bad)?,
            owner_key: SigningPublicKey(unhex::<32>(&s.owner_key).ok_or_else(bad)?),
            me: unhex::<16>(&s.me).ok_or_else(bad)?,
            members,
            keys,
            key_version: s.key_version,
            hashes,
            closed: s.closed,
            removed: s.removed,
            info: s.info,
            items,
            last_head_ms: s.last_head_ms,
            pending,
            ignored: s.ignored,
            needs_rotation: s.needs_rotation,
            kind: s.kind,
            expected_kind: s.expected_kind,
            perms,
            tombstones,
            index,
        })
    }
}
