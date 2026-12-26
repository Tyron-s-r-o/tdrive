// SPDX-License-Identifier: Apache-2.0
//! The device's files of shared albums: `<profile>/spaces/{pins, <id>.log, <id>.json}`.
//!
//! The log holds only verified entries (length-prefixed); it is public material (the server has
//! it too) and is replayed on every load. Invite secrets in the record are sealed under a key
//! derived from the account's metadata key.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tcore_space::entry::Entry;
use tcore_space::state::{Pins, SpaceState};
use tcore_space::{SigningPublicKey, SpaceId};

use super::hex;
use crate::error::{AppError, AppResult};

/// An invite this device created (the secret sealed).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct LocalInvite {
    pub id: String,
    pub sealed: String,
    pub expires_at: i64,
}

/// Per-album record.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(crate) struct LocalSpace {
    owner: String,
    owner_key: String,
    /// The owner's library album it publishes.
    #[serde(default)]
    pub album: Option<String>,
    #[serde(default)]
    pub invites: Vec<LocalInvite>,
    #[serde(default)]
    pub blocked: Option<String>,
    #[serde(default)]
    pub head_floor: u64,
    /// The server no longer serves it to this account (removed, left, deleted).
    #[serde(default)]
    pub gone: bool,
    /// Last head this device signed (owner).
    #[serde(default)]
    pub signed_seq: Option<u64>,
    /// The card (hex) whose key change blocked the album: its safety code is what a person
    /// compares before accepting it.
    #[serde(default)]
    pub blocked_card: Option<String>,
    /// Owner: contributions adopted into the library, item (hex) → library asset (hex).
    #[serde(default)]
    pub adopted: std::collections::BTreeMap<String, String>,
    /// Members' e-mail addresses (account hex → address) as the server last listed them or as a
    /// join request carried them. Kept on this device only: new `AddMember` entries carry no
    /// label, so the address is not written into the album's log. Used
    /// where the server cannot be asked (a key change seen offline).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub emails: std::collections::BTreeMap<String, String>,
    /// What the space is: `album` or `folder`. A member records the kind its invite
    /// link announced and refuses a genesis of another kind; absent on records from before
    /// shared folders (any kind is accepted then, as the genesis is the owner's signed word).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

impl LocalSpace {
    pub fn new(owner: [u8; 16], owner_key: [u8; 32]) -> Self {
        Self {
            owner: hex(&owner),
            owner_key: owner_key.iter().map(|b| format!("{b:02x}")).collect(),
            ..Self::default()
        }
    }

    /// The kind this device expects the genesis to announce.
    pub fn expected_kind(&self) -> Option<tcore_space::body::SpaceKind> {
        match self.kind.as_deref() {
            Some("folder") => Some(tcore_space::body::SpaceKind::Folder),
            Some("album") => Some(tcore_space::body::SpaceKind::Album),
            _ => None,
        }
    }

    pub fn owner(&self) -> AppResult<[u8; 16]> {
        super::unhex16(&self.owner)
    }

    pub fn owner_is(&self, account: &[u8; 16]) -> bool {
        self.owner == hex(account)
    }

    pub fn set_owner_key(&mut self, key: [u8; 32]) {
        self.owner_key = key.iter().map(|b| format!("{b:02x}")).collect();
    }

    pub fn owner_key(&self) -> AppResult<SigningPublicKey> {
        let s = &self.owner_key;
        if s.len() != 64 || !s.is_ascii() {
            return Err(AppError::Internal("owner key".into()));
        }
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .map_err(|_| AppError::Internal("owner key".into()))?;
        }
        Ok(SigningPublicKey(out))
    }
}

/// The folder.
pub(crate) struct Store {
    dir: PathBuf,
}

/// One writer at a time per profile folder ([`Store::lock`]).
type WriteLocks =
    std::sync::Mutex<std::collections::HashMap<PathBuf, std::sync::Arc<tokio::sync::Mutex<()>>>>;
static WRITE_LOCKS: std::sync::OnceLock<WriteLocks> = std::sync::OnceLock::new();

/// One owner sync at a time per album ([`Store::owner_lock`]).
type OwnerLocks = std::sync::Mutex<
    std::collections::HashMap<(PathBuf, SpaceId), std::sync::Arc<tokio::sync::Mutex<()>>>,
>;
static OWNER_LOCKS: std::sync::OnceLock<OwnerLocks> = std::sync::OnceLock::new();

/// Write a sealed snapshot of an album's state after this many new entries (a snapshot of a
/// large album is megabytes; writing one per entry would cost more than it saves).
const PERSIST_EVERY: u64 = 256;

/// An album's verified state kept in memory ([`Store::state`]).
struct Cached {
    /// Bytes of the stored log it describes.
    len: u64,
    owner: [u8; 16],
    owner_key: [u8; 32],
    /// Entries covered by the snapshot on disk.
    persisted: u64,
    state: SpaceState,
}

/// Kept states, per profile folder and album.
#[derive(Default)]
struct States(
    std::sync::Mutex<std::collections::HashMap<(PathBuf, SpaceId), std::sync::Arc<Cached>>>,
);

impl States {
    fn map(
        &self,
    ) -> std::sync::MutexGuard<
        '_,
        std::collections::HashMap<(PathBuf, SpaceId), std::sync::Arc<Cached>>,
    > {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    fn get(&self, key: &(PathBuf, SpaceId)) -> Option<std::sync::Arc<Cached>> {
        self.map().get(key).cloned()
    }
    /// Keeps the newer of two states of one album (calls without the write lock may finish in
    /// any order).
    fn put(&self, key: (PathBuf, SpaceId), c: Cached) {
        let mut map = self.map();
        if map.get(&key).is_none_or(|old| old.len <= c.len || old.owner_key != c.owner_key) {
            map.insert(key, std::sync::Arc::new(c));
        }
    }
    fn remove(&self, key: &(PathBuf, SpaceId)) {
        self.map().remove(key);
    }
}

static STATES: std::sync::OnceLock<States> = std::sync::OnceLock::new();

fn states() -> &'static States {
    STATES.get_or_init(States::default)
}

/// Entries a state has verified.
fn state_seq(state: &SpaceState) -> u64 {
    state.next_seq()
}

fn io(e: std::io::Error) -> AppError {
    AppError::LocalFile(format!("shared albums: {e}"))
}

impl Store {
    pub fn open(profile: &Path) -> AppResult<Self> {
        let dir = profile.join("spaces");
        std::fs::create_dir_all(&dir).map_err(io)?;
        Ok(Self { dir })
    }

    /// Serialises the steps that fetch entries (or append one) and then write them to the log
    /// file. Two calls at once — the background upkeep and a screen, or two screens — would
    /// otherwise both fetch the same new entries and both append them: the stored log then has
    /// them twice, no longer replays, and the album is unusable on this device. A profile is
    /// open in one process at a time (`Profile::open` holds a file lock), so a lock in memory
    /// is enough.
    pub async fn lock(&self) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut map = WRITE_LOCKS
                .get_or_init(WriteLocks::default)
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::sync::Arc::clone(map.entry(self.dir.clone()).or_default())
        };
        lock.lock_owned().await
    }

    /// Serialises the owner's work on one album: sharing it (create, info, first publish) and
    /// the owner sync the background upkeep and screens run. Two at once both publish the same
    /// new photos and the second gets "item exists" (the share then failed although the album
    /// was created), and the upkeep could save its own copy of the album's local record over
    /// the one the share just wrote. Held across network calls, so never inside [`Self::lock`].
    pub async fn owner_lock(&self, space: &SpaceId) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut map = OWNER_LOCKS
                .get_or_init(OwnerLocks::default)
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::sync::Arc::clone(map.entry((self.dir.clone(), *space)).or_default())
        };
        lock.lock_owned().await
    }

    fn path(&self, space: &SpaceId, ext: &str) -> PathBuf {
        self.dir.join(format!("{}.{ext}", hex(space)))
    }

    fn write_atomic(path: &Path, bytes: &[u8]) -> AppResult<()> {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, bytes).map_err(io)?;
        std::fs::rename(&tmp, path).map_err(io)
    }

    pub fn pins(&self) -> AppResult<Pins> {
        match std::fs::read(self.dir.join("pins")) {
            Ok(b) => Pins::decode(&b).map_err(|e| AppError::Integrity(format!("pins: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Pins::new()),
            Err(e) => Err(io(e)),
        }
    }

    pub fn save_pins(&self, pins: &Pins) -> AppResult<()> {
        Self::write_atomic(&self.dir.join("pins"), &pins.encode())
    }

    pub fn local(&self, space: &SpaceId) -> AppResult<Option<LocalSpace>> {
        match std::fs::read(self.path(space, "json")) {
            Ok(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|_| AppError::Internal("shared album record".into())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(e)),
        }
    }

    pub fn save_local(&self, space: &SpaceId, local: &LocalSpace) -> AppResult<()> {
        let bytes = serde_json::to_vec(local)
            .map_err(|_| AppError::Internal("shared album record".into()))?;
        Self::write_atomic(&self.path(space, "json"), &bytes)
    }

    #[cfg(test)]
    pub fn entries(&self, space: &SpaceId) -> AppResult<Vec<Entry>> {
        let bytes = match std::fs::read(self.path(space, "log")) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(io(e)),
        };
        let mut out = Vec::new();
        let mut rest = bytes.as_slice();
        while rest.len() >= 4 {
            let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
            if rest.len() < 4 + len {
                break; // a torn last write: the entry is fetched again
            }
            out.push(
                Entry::decode(&rest[4..4 + len])
                    .map_err(|e| AppError::Integrity(format!("stored entry: {e}")))?,
            );
            rest = &rest[4 + len..];
        }
        Ok(out)
    }

    /// Cuts a torn last write off the log (the app was killed while appending), so that the
    /// next append starts at an entry boundary. Without it the next entry would be written
    /// after the fragment and the log would no longer parse. Call it holding [`Store::lock`].
    pub fn repair_log(&self, space: &SpaceId) -> AppResult<()> {
        let path = self.path(space, "log");
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(io(e)),
        };
        let mut rest = bytes.as_slice();
        while rest.len() >= 4 {
            let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
            if rest.len() < 4 + len {
                break;
            }
            rest = &rest[4 + len..];
        }
        if rest.is_empty() {
            return Ok(());
        }
        let whole = (bytes.len() - rest.len()) as u64;
        let f = std::fs::OpenOptions::new().write(true).open(&path).map_err(io)?;
        f.set_len(whole).map_err(io)?;
        f.sync_data().map_err(io)
    }

    pub fn append_entry(&self, space: &SpaceId, entry: &Entry) -> AppResult<()> {
        use std::io::Write as _;
        let bytes = entry.encode();
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.path(space, "log"))
            .map_err(io)?;
        let len = u32::try_from(bytes.len()).map_err(|_| AppError::Internal("entry".into()))?;
        let mut buf = len.to_be_bytes().to_vec();
        buf.extend_from_slice(&bytes);
        f.write_all(&buf).map_err(io)?;
        f.sync_data().map_err(io)
    }

    /// The complete entries of the stored log from byte `offset` on, and the offset after the
    /// last of them (a torn last write is left out). `None` when the log is shorter than
    /// `offset` (it was forgotten and started again).
    fn entries_from(&self, space: &SpaceId, offset: u64) -> AppResult<Option<(Vec<Entry>, u64)>> {
        use std::io::{Read as _, Seek as _};
        let mut f = match std::fs::File::open(self.path(space, "log")) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((offset == 0).then(|| (vec![], 0)));
            }
            Err(e) => return Err(io(e)),
        };
        let len = f.metadata().map_err(io)?.len();
        if len < offset {
            return Ok(None);
        }
        f.seek(std::io::SeekFrom::Start(offset)).map_err(io)?;
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes).map_err(io)?;
        let mut out = Vec::new();
        let mut rest = bytes.as_slice();
        while rest.len() >= 4 {
            let n = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
            if rest.len() < 4 + n {
                break; // a torn last write: fetched again
            }
            out.push(
                Entry::decode(&rest[4..4 + n])
                    .map_err(|e| AppError::Integrity(format!("stored entry: {e}")))?,
            );
            rest = &rest[4 + n..];
        }
        Ok(Some((out, offset + (bytes.len() - rest.len()) as u64)))
    }

    /// The verified state of an album. Replaying the whole log on every call (the
    /// list, each thumbnail, each save) cost about 32 µs per entry each time — minutes of CPU
    /// for the grid of a large album. The state is kept per album, in memory and sealed on
    /// disk (`<id>.state`, it holds the album keys), together with the length of the stored
    /// log it describes; a call applies only the entries stored after that. The stored log
    /// only grows (entries are appended after they were verified), so that is the same state a
    /// full replay gives. Anything unexpected — a shorter log, another owner key, a snapshot
    /// that does not open, an error in the newer entries — falls back to a full replay.
    pub fn state(
        &self,
        space: &SpaceId,
        local: &LocalSpace,
        me: &[u8; 16],
        id: &tcore_crypto::IdentityKeyPair,
        seal: &tcore_crypto::AeadKey,
    ) -> AppResult<SpaceState> {
        let owner = local.owner()?;
        let owner_key = local.owner_key()?;
        let expected = local.expected_kind();
        let fresh = || {
            let mut s = SpaceState::new(*space, owner, owner_key, *me);
            s.expect_kind(expected);
            s
        };
        let key = (self.dir.clone(), *space);
        let cached = states().get(&key).filter(|c| c.owner == owner && c.owner_key == owner_key.0);
        let base = match cached {
            Some(c) => Some((c.len, c.state.clone(), c.persisted)),
            None => self.load_snapshot(space, &owner, &owner_key, seal).map(|(len, state)| {
                let seq = state_seq(&state);
                (len, state, seq)
            }),
        };
        let mut pins = self.pins()?;
        let (mut state, len, persisted) = match base {
            Some((len, mut state, persisted)) => match self.entries_from(space, len)? {
                Some((tail, end))
                    if tail
                        .iter()
                        .try_for_each(|e| state.apply(e, id, &mut pins).map(drop))
                        .is_ok() =>
                {
                    (state, end, persisted)
                }
                // Not a continuation of what was kept: replay from the start.
                _ => self.replay(space, fresh(), id)?,
            },
            None => self.replay(space, fresh(), id)?,
        };
        let persisted = if state_seq(&state).saturating_sub(persisted) >= PERSIST_EVERY {
            self.save_snapshot(space, &owner, &owner_key, seal, len, &state);
            state_seq(&state)
        } else {
            persisted
        };
        let keep = Cached { len, owner, owner_key: owner_key.0, persisted, state: state.clone() };
        states().put(key, keep);
        state.set_head_floor(local.head_floor);
        Ok(state)
    }

    /// A full replay of the stored log; `persisted` 0 (nothing kept on disk yet).
    fn replay(
        &self,
        space: &SpaceId,
        mut state: SpaceState,
        id: &tcore_crypto::IdentityKeyPair,
    ) -> AppResult<(SpaceState, u64, u64)> {
        let mut pins = self.pins()?;
        let (entries, end) = self.entries_from(space, 0)?.unwrap_or_default();
        for entry in &entries {
            state.apply(entry, id, &mut pins).map_err(super::space_error)?;
        }
        Ok((state, end, 0))
    }

    fn state_aad(space: &SpaceId, owner: &[u8; 16], owner_key: &SigningPublicKey) -> Vec<u8> {
        [&b"tdrive/v1/space/state-cache"[..], space, owner, &owner_key.0].concat()
    }

    fn load_snapshot(
        &self,
        space: &SpaceId,
        owner: &[u8; 16],
        owner_key: &SigningPublicKey,
        seal: &tcore_crypto::AeadKey,
    ) -> Option<(u64, SpaceState)> {
        let raw = std::fs::read(self.path(space, "state")).ok()?;
        let nonce: [u8; 24] = raw.get(..24)?.try_into().ok()?;
        let plain =
            seal.open(&nonce, &Self::state_aad(space, owner, owner_key), &raw[24..]).ok()?;
        let len = u64::from_be_bytes(plain.get(..8)?.try_into().ok()?);
        let state = SpaceState::from_snapshot(&plain[8..]).ok()?;
        (state.space() == *space && state.owner() == *owner && state.owner_key() == *owner_key)
            .then_some((len, state))
    }

    /// Best effort: a snapshot that is not written is replayed next time.
    fn save_snapshot(
        &self,
        space: &SpaceId,
        owner: &[u8; 16],
        owner_key: &SigningPublicKey,
        seal: &tcore_crypto::AeadKey,
        len: u64,
        state: &SpaceState,
    ) {
        let Ok(nonce) = tcore_crypto::rng::random_array::<24>(&mut tcore_crypto::OsRandom) else {
            return;
        };
        let plain = [&len.to_be_bytes()[..], &state.to_snapshot()].concat();
        let Ok(ct) = seal.seal(&nonce, &Self::state_aad(space, owner, owner_key), &plain) else {
            return;
        };
        let path = self.path(space, "state");
        // Not `<id>.tmp`: that name belongs to the record's atomic write.
        let tmp = self.dir.join(format!("{}.state-tmp", hex(space)));
        if std::fs::write(&tmp, [&nonce[..], &ct].concat()).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }

    /// Forgets the kept state of one album (memory and disk).
    pub fn drop_state(&self, space: &SpaceId) {
        states().remove(&(self.dir.clone(), *space));
        let _ = std::fs::remove_file(self.path(space, "state"));
    }

    /// Forgets the kept state of every album of this profile: after a pin was replaced, the
    /// next call replays each log against the new pins, as before the state was kept.
    pub fn drop_all_states(&self) {
        if let Ok(known) = self.known() {
            for space in known {
                self.drop_state(&space);
            }
        }
    }

    /// Safety codes a person marked as compared: `<account hex>:<card fingerprint>` (a changed
    /// key has another fingerprint, so it is not verified any more).
    pub fn verified(&self) -> AppResult<std::collections::BTreeSet<String>> {
        match std::fs::read(self.dir.join("verified.json")) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|_| AppError::Internal("shared album verified codes".into())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(std::collections::BTreeSet::default())
            }
            Err(e) => Err(io(e)),
        }
    }

    pub fn save_verified(&self, set: &std::collections::BTreeSet<String>) -> AppResult<()> {
        let bytes = serde_json::to_vec(set)
            .map_err(|_| AppError::Internal("shared album verified codes".into()))?;
        Self::write_atomic(&self.dir.join("verified.json"), &bytes)
    }

    pub fn known(&self) -> AppResult<Vec<SpaceId>> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(&self.dir).map_err(io)? {
            let name = e.map_err(io)?.file_name().to_string_lossy().into_owned();
            if let Some(id) = name.strip_suffix(".json")
                && let Ok(id) = super::unhex16(id)
            {
                out.push(id);
            }
        }
        Ok(out)
    }

    pub fn forget(&self, space: &SpaceId) -> AppResult<()> {
        self.drop_state(space);
        for ext in ["json", "log", "state"] {
            match std::fs::remove_file(self.path(space, ext)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io(e)),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tcore_crypto::{MasterKey, OsRandom};

    /// Ids come back from the apps as text (an item's `added_by` is whatever the album's owner
    /// wrote in a manifest): 32 bytes that are not 32 hex digits are an error, never a panic.
    #[test]
    fn adversarial_ids_that_are_not_hex_are_refused_without_a_panic() {
        for bad in ["€€€€€€€€€€ab", "ééééééééééééééééé", &"g".repeat(32), &"a".repeat(31), ""]
        {
            assert!(super::super::unhex16(bad).is_err(), "{bad}");
        }
        assert_eq!("€€€€€€€€€€ab".len(), 32);
        assert_eq!(super::super::unhex16(&"0a".repeat(16)).unwrap(), [10; 16]);
        let mut local = LocalSpace::new([1; 16], [2; 32]);
        assert!(local.owner_key().is_ok());
        local.owner_key = format!("{}ab", "€".repeat(20)) + "cd";
        assert_eq!(local.owner_key.len(), 64);
        assert!(local.owner_key().is_err());
    }

    use tcore_space::identity::AccountSigningKey;
    use tcore_space::state::SpaceState;

    use super::*;

    /// The app is killed in the middle of appending an entry. The fragment is cut off before the
    /// next append; the log still parses and the entry that was torn is simply fetched again.
    #[test]
    fn adversarial_a_torn_append_does_not_break_the_stored_log() {
        let dir = std::env::temp_dir().join(format!(
            "tdrive-space-local-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let store = Store::open(&dir).unwrap();
        let space: SpaceId = [7; 16];
        let owner = AccountSigningKey::derive(&MasterKey::from_bytes([1; 32]), [1; 16]);
        let (mut state, genesis) =
            SpaceState::genesis(space, &owner, [2; 16], &mut OsRandom).unwrap();
        let id = MasterKey::from_bytes([1; 32]).identity();
        state.apply(&genesis, &id, &mut Pins::new()).unwrap();
        let close = state.close(&owner, [2; 16]).unwrap();
        store.append_entry(&space, &genesis).unwrap();
        // Half of the next entry reaches the disk.
        let whole = close.encode();
        let mut torn = u32::try_from(whole.len()).unwrap().to_be_bytes().to_vec();
        torn.extend_from_slice(&whole[..whole.len() / 2]);
        let path = store.path(&space, "log");
        let good_len = std::fs::metadata(&path).unwrap().len();
        {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(&torn).unwrap();
        }
        assert_eq!(
            store.entries(&space).unwrap(),
            vec![genesis.clone()],
            "the fragment is skipped"
        );
        // Appending after the fragment (what happened before the repair existed) loses the log.
        let broken = std::fs::read(&path).unwrap();
        store.append_entry(&space, &close).unwrap();
        assert_ne!(store.entries(&space).ok(), Some(vec![genesis.clone(), close.clone()]));
        std::fs::write(&path, &broken).unwrap();
        // The next sync repairs the file, fetches the entry again and appends it.
        store.repair_log(&space).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), good_len);
        store.append_entry(&space, &close).unwrap();
        assert_eq!(store.entries(&space).unwrap(), vec![genesis.clone(), close.clone()]);
        // A whole log is left alone; fragments shorter than a length prefix are cut too.
        store.repair_log(&space).unwrap();
        assert_eq!(store.entries(&space).unwrap().len(), 2);
        {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(&[0, 0]).unwrap();
        }
        store.repair_log(&space).unwrap();
        store.append_entry(&space, &close).unwrap();
        assert_eq!(store.entries(&space).unwrap().len(), 3);
        store.repair_log(&[9; 16]).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod state_cache_tests {
    use std::time::{Duration, Instant};

    use tcore_crypto::{AeadKey, FileKey, MasterKey, OsRandom};
    use tcore_space::body::{FileEntry, FileRole, ItemManifest, SegmentEntry};
    use tcore_space::entry::Kind;
    use tcore_space::identity::AccountSigningKey;
    use tcore_space::names;

    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "tdrive-space-cache-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ))
    }

    fn add_item(state: &SpaceState, sk: &AccountSigningKey, i: u64) -> Entry {
        let mut item = [0u8; 16];
        item[..8].copy_from_slice(&i.to_be_bytes());
        let mut fid = item;
        fid[15] = 1;
        let key = FileKey::generate(&mut OsRandom).unwrap();
        let (kv, wrapped) = state.wrap_file_key(&item, &fid, &key, &mut OsRandom).unwrap();
        let manifest = ItemManifest {
            item,
            kind: "photo".into(),
            taken_ms: Some(1_700_000_000_000 + i64::try_from(i).unwrap()),
            loc: None,
            caption: None,
            name: Some(format!("IMG_{i:05}.HEIC")),
            width: Some(4032),
            height: Some(3024),
            files: vec![FileEntry {
                role: FileRole::Original,
                file_id: fid,
                size: 3 << 20,
                mime: Some("image/heic".into()),
                block_size: 1 << 20,
                segment_blocks: 8,
                segments: vec![SegmentEntry {
                    name: names::segment(&fid, 0),
                    sha256: [7; 32],
                    size: 3 << 20,
                }],
                kv,
                key: wrapped,
            }],
            from: None,
            ..ItemManifest::default()
        };
        state.encrypted(Kind::AddItem, sk, [2; 16], &manifest, &mut OsRandom).unwrap()
    }

    /// The verified state is kept, as a benchmark with a generous bound. An album of 10,000 photos: the first
    /// call verifies the stored log once; every later call (the list, each thumbnail of the
    /// grid, each save) must not verify it again, nor after a restart of the app (the sealed
    /// snapshot), and a new entry costs one entry. Replaying per call — or quadratic work —
    /// makes 200 calls cost 200 replays and fails the bound by two orders of magnitude.
    #[test]
    fn a_large_album_is_verified_once_not_on_every_call() {
        const N: u64 = 10_000;
        let dir = scratch("bench");
        let store = Store::open(&dir).unwrap();
        let space: SpaceId = [0x42; 16];
        let mk = MasterKey::from_bytes([3; 32]);
        let me = [3u8; 16];
        let sk = AccountSigningKey::derive(&mk, me);
        let id = mk.identity();
        let seal = AeadKey::from_bytes([9; 32]);
        let local = LocalSpace::new(me, sk.public_key().0);
        store.save_local(&space, &local).unwrap();
        // The log, written as `append_entry` writes it (without 10,000 fsyncs).
        let (mut built, genesis) = SpaceState::genesis(space, &sk, [2; 16], &mut OsRandom).unwrap();
        built.apply(&genesis, &id, &mut Pins::new()).unwrap();
        let mut file = Vec::new();
        let mut push = |e: &Entry| {
            let b = e.encode();
            file.extend_from_slice(&u32::try_from(b.len()).unwrap().to_be_bytes());
            file.extend_from_slice(&b);
        };
        push(&genesis);
        for i in 0..N {
            let e = add_item(&built, &sk, i);
            built.apply(&e, &id, &mut Pins::new()).unwrap();
            push(&e);
        }
        std::fs::write(store.path(&space, "log"), &file).unwrap();
        let key = (store.dir.clone(), space);

        let started = Instant::now();
        let first = store.state(&space, &local, &me, &id, &seal).unwrap();
        let replay = started.elapsed();
        assert_eq!(first.items().len() as u64, N);
        assert!(store.path(&space, "state").exists(), "a snapshot is kept on disk");

        // 200 more calls: one replay's time is plenty for all of them together.
        let started = Instant::now();
        for _ in 0..200 {
            let s = store.state(&space, &local, &me, &id, &seal).unwrap();
            assert_eq!(s.head(), first.head());
        }
        let calls = started.elapsed();
        eprintln!("10,000 items: first call {replay:?}, 200 calls after it {calls:?}");
        assert!(
            calls < replay.max(Duration::from_millis(200)),
            "200 calls took {calls:?}, one full verification {replay:?}: the log is replayed again"
        );

        // After a restart of the app: the sealed snapshot, not a replay.
        states().remove(&key);
        let started = Instant::now();
        let restarted = store.state(&space, &local, &me, &id, &seal).unwrap();
        let cold = started.elapsed();
        eprintln!("after a restart {cold:?}");
        assert_eq!(restarted.to_snapshot(), first.to_snapshot());
        assert!(
            cold < replay / 2,
            "a restart verified the whole log again: {cold:?} vs {replay:?}"
        );

        // A new entry: applied on top, seen at once.
        let e = add_item(&first, &sk, N);
        store.append_entry(&space, &e).unwrap();
        let s = store.state(&space, &local, &me, &id, &seal).unwrap();
        assert_eq!(s.items().len() as u64, N + 1);
        assert_eq!(s.head().unwrap().1, e.hash());

        // A snapshot that does not open (changed on disk, or another account's key) is not
        // used: a full replay gives the same state.
        states().remove(&key);
        let path = store.path(&space, "state");
        let mut raw = std::fs::read(&path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        std::fs::write(&path, &raw).unwrap();
        let s = store.state(&space, &local, &me, &id, &seal).unwrap();
        assert_eq!(s.items().len() as u64, N + 1);
        states().remove(&key);
        let other = store.state(&space, &local, &me, &id, &AeadKey::from_bytes([8; 32])).unwrap();
        assert_eq!(other.head(), s.head());

        // The album forgotten and joined again: a shorter log is replayed from the start.
        store.forget(&space).unwrap();
        assert!(!store.path(&space, "state").exists());
        store.save_local(&space, &local).unwrap();
        store.append_entry(&space, &genesis).unwrap();
        let s = store.state(&space, &local, &me, &id, &seal).unwrap();
        assert_eq!((s.items().len(), s.next_seq()), (0, 1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The kept state follows what a full replay of the stored log gives, also when a pin is
    /// replaced (a person accepted a changed key): then every kept state is dropped.
    #[test]
    fn kept_states_are_dropped_with_the_album_or_all_at_once() {
        let dir = scratch("drop");
        let store = Store::open(&dir).unwrap();
        let mk = MasterKey::from_bytes([4; 32]);
        let me = [4u8; 16];
        let sk = AccountSigningKey::derive(&mk, me);
        let id = mk.identity();
        let seal = AeadKey::from_bytes([1; 32]);
        let local = LocalSpace::new(me, sk.public_key().0);
        for space in [[1u8; 16], [2u8; 16]] {
            store.save_local(&space, &local).unwrap();
            let (mut st, genesis) =
                SpaceState::genesis(space, &sk, [2; 16], &mut OsRandom).unwrap();
            st.apply(&genesis, &id, &mut Pins::new()).unwrap();
            store.append_entry(&space, &genesis).unwrap();
            for i in 0..PERSIST_EVERY {
                let e = add_item(&st, &sk, i);
                st.apply(&e, &id, &mut Pins::new()).unwrap();
                store.append_entry(&space, &e).unwrap();
            }
            store.state(&space, &local, &me, &id, &seal).unwrap();
            assert!(store.path(&space, "state").exists());
            assert!(states().get(&(store.dir.clone(), space)).is_some());
        }
        store.drop_all_states();
        for space in [[1u8; 16], [2u8; 16]] {
            assert!(!store.path(&space, "state").exists());
            assert!(states().get(&(store.dir.clone(), space)).is_none());
            let s = store.state(&space, &local, &me, &id, &seal).unwrap();
            assert_eq!(s.items().len() as u64, PERSIST_EVERY);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
