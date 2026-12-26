// SPDX-License-Identifier: Apache-2.0
//! The module's state and operations in safe Rust over slices; `ffi` only turns pointers into
//! slices and calls these (the pattern of `tcore-share-wasm`).
//!
//! Every operation returns an `i32`: `≥ 0` on success (a handle, a length of the result
//! buffer, or 0), negative on failure (the codes below). The failure's message is kept for
//! `last_error`. Results (JSON, plaintext, a wrapped key) are copied into one result buffer,
//! which is zeroised whenever it is replaced or cleared.
//!
//! The master key lives only in [`State`]; no operation returns it.

use tcore_crypto::{AccountId, CollectionId, CollectionKeyId, IdentityPublicKey, MasterKey};
use tcore_format::envelope::{self, ObjectContext};
use tcore_meta::codec::Reader;
use tcore_meta::photo::ResourceRole;
use tcore_meta::{Node, NodeKind};
use zeroize::{Zeroize, Zeroizing};

use crate::content::{ContentError, Source};
use crate::entropy::Pool;
use crate::json::Json;
use crate::library::{self, LibError, Library, THUMB_ATTR};
use crate::pairing::{Pairing, PairingError};
use crate::passkey::{self, PasskeyError};

/// Bad argument (unknown handle, bad number, invalid UTF-8, wrong length).
pub const BAD_ARGUMENT: i32 = -1;
/// No master key in memory (locked).
pub const LOCKED: i32 = -2;
/// Authentication failed (wrong passkey, tampered or foreign ciphertext).
pub const AUTHENTICATION: i32 = -3;
/// Malformed object or format failure.
pub const FORMAT: i32 = -4;
/// The op log or a snapshot failed verification (fail closed).
pub const VERIFY: i32 = -5;
/// No such item.
pub const NOT_FOUND: i32 = -6;
/// The master key does not match the key bundle's identity.
pub const IDENTITY: i32 = -7;
/// The entropy pool is empty (`entropy_add` first).
pub const RANDOM: i32 = -8;
/// Not available in this build (kept for compatibility; no operation returns it now).
pub const UNAVAILABLE: i32 = -9;
/// No library loaded (`snapshot_load` first).
pub const NO_LIBRARY: i32 = -10;
/// A whole segment does not match its pinned length or SHA-256.
pub const HASH: i32 = -11;

/// Content variants of `plan_open`.
pub mod variant {
    /// The file itself; for a photo the original resource.
    pub const ORIGINAL: i32 = 0;
    /// The file itself; for a photo the primary resource (edited, else original).
    pub const PREVIEW: i32 = 1;
    /// The stored thumbnail.
    pub const THUMB: i32 = 2;
    /// The paired video of a Live Photo (edited if there is one).
    pub const LIVE: i32 = 3;
}

struct Failure(i32, String);

impl From<LibError> for Failure {
    fn from(e: LibError) -> Self {
        match e {
            LibError::Input(w) => Self(BAD_ARGUMENT, format!("argument: {w}")),
            LibError::Verify(m) => Self(VERIFY, format!("verification failed: {m}")),
            LibError::Format(m) => Self(FORMAT, format!("format: {m}")),
            LibError::NotFound => Self(NOT_FOUND, "not found".into()),
        }
    }
}

impl From<ContentError> for Failure {
    fn from(e: ContentError) -> Self {
        match e {
            ContentError::Input(w) => Self(BAD_ARGUMENT, format!("argument: {w}")),
            ContentError::Format(m) => Self(FORMAT, format!("content: {m}")),
            ContentError::Hash => Self(HASH, "segment does not match its pinned hash".into()),
        }
    }
}

impl From<PasskeyError> for Failure {
    fn from(e: PasskeyError) -> Self {
        match e {
            PasskeyError::Input(w) => Self(BAD_ARGUMENT, format!("argument: {w}")),
            PasskeyError::Version => Self(FORMAT, "passkey blob: unknown version".into()),
            PasskeyError::Authentication => {
                Self(AUTHENTICATION, "passkey blob does not open".into())
            }
            PasskeyError::IdentityMismatch => {
                Self(IDENTITY, "master key does not match the key bundle".into())
            }
            PasskeyError::Random => Self(RANDOM, "entropy pool empty".into()),
        }
    }
}

impl From<PairingError> for Failure {
    fn from(e: PairingError) -> Self {
        match e {
            PairingError::Input(w) => Self(BAD_ARGUMENT, format!("argument: {w}")),
            PairingError::NoKeys => Self(BAD_ARGUMENT, "argument: call pairing_keys first".into()),
            PairingError::Random => Self(RANDOM, "entropy pool empty".into()),
            PairingError::Authentication => Self(AUTHENTICATION, "grant does not open".into()),
            PairingError::Format => Self(FORMAT, "grant: malformed plaintext".into()),
            PairingError::IdentityMismatch => {
                Self(IDENTITY, "master key does not match the key bundle".into())
            }
        }
    }
}

type R<T> = Result<T, Failure>;

fn bad(what: &str) -> Failure {
    Failure(BAD_ARGUMENT, format!("argument: {what}"))
}

fn text(bytes: &[u8]) -> R<&str> {
    std::str::from_utf8(bytes).map_err(|_| bad("text is not UTF-8"))
}

fn number(v: f64) -> R<u64> {
    // Integers in 0 … 2^53 − 1 (JavaScript numbers).
    if v.is_finite() && v >= 0.0 && v.fract() == 0.0 && v <= 9_007_199_254_740_991.0 {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Ok(v as u64)
    } else {
        Err(bad("not an integer in 0 … 2^53 − 1"))
    }
}

fn index(v: i32) -> R<u32> {
    u32::try_from(v).map_err(|_| bad("negative index"))
}

fn account_id(bytes: &[u8]) -> R<AccountId> {
    AccountId::from_slice(bytes).map_err(|_| bad("account id must be 16 bytes"))
}

fn public_key(bytes: &[u8]) -> R<IdentityPublicKey> {
    IdentityPublicKey::from_slice(bytes).map_err(|_| bad("public key must be 32 bytes"))
}

/// The drive's collection (tcore-sync `DRIVE_COLLECTION`): thumbnails are wrapped under it.
const DRIVE: CollectionKeyId = CollectionKeyId { collection: CollectionId([0; 16]), epoch: 0 };

struct Session {
    account: AccountId,
    mk: MasterKey,
}

/// All state of the module.
pub struct State {
    result: Vec<u8>,
    error: String,
    pool: Pool,
    session: Option<Session>,
    pairing: Option<Pairing>,
    library: Option<Library>,
    handles: Vec<Option<Source>>,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("unlocked", &self.session.is_some())
            .field("library", &self.library.as_ref().map(Library::seq))
            .field("handles", &self.handles.iter().filter(|h| h.is_some()).count())
            .finish_non_exhaustive()
    }
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

impl State {
    /// An empty, locked state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            result: Vec::new(),
            error: String::new(),
            pool: Pool::new(),
            session: None,
            pairing: None,
            library: None,
            handles: Vec::new(),
        }
    }

    /// The result buffer.
    #[must_use]
    pub fn result(&self) -> &[u8] {
        &self.result
    }

    /// Zeroises and empties the result buffer.
    pub fn clear_result(&mut self) {
        self.result.zeroize();
        self.result.clear();
    }

    /// Puts the last error message into the result buffer; returns its length.
    pub fn last_error(&mut self) -> i32 {
        let message = std::mem::take(&mut self.error);
        let n = self.set_result(message.as_bytes());
        self.error = message;
        n
    }

    fn set_result(&mut self, bytes: &[u8]) -> i32 {
        self.clear_result();
        if let Ok(n) = i32::try_from(bytes.len()) {
            self.result.extend_from_slice(bytes);
            n
        } else {
            self.error = "result too large".into();
            BAD_ARGUMENT
        }
    }

    #[allow(clippy::needless_pass_by_value)]
    fn finish(&mut self, r: R<i32>) -> i32 {
        match r {
            Ok(n) => n,
            Err(Failure(code, message)) => {
                self.clear_result();
                self.error = message;
                code
            }
        }
    }

    fn session(&self) -> R<&Session> {
        self.session.as_ref().ok_or_else(|| Failure(LOCKED, "locked".into()))
    }

    fn library(&mut self) -> R<&mut Library> {
        self.library.as_mut().ok_or_else(|| Failure(NO_LIBRARY, "no library loaded".into()))
    }

    fn insert(&mut self, s: Source) -> R<i32> {
        if let Some(i) = self.handles.iter().position(Option::is_none) {
            self.handles[i] = Some(s);
            return i32::try_from(i + 1).map_err(|_| bad("too many handles"));
        }
        if self.handles.len() >= 4096 {
            return Err(bad("too many open handles"));
        }
        self.handles.push(Some(s));
        i32::try_from(self.handles.len()).map_err(|_| bad("too many handles"))
    }

    fn source(&self, h: i32) -> R<&Source> {
        usize::try_from(h)
            .ok()
            .and_then(|h| h.checked_sub(1))
            .and_then(|i| self.handles.get(i))
            .and_then(Option::as_ref)
            .ok_or_else(|| bad("unknown handle"))
    }

    /// Frees a content handle (its file key is zeroised on drop).
    pub fn handle_free(&mut self, h: i32) -> i32 {
        let r = (|| {
            let i = usize::try_from(h)
                .ok()
                .and_then(|h| h.checked_sub(1))
                .ok_or_else(|| bad("unknown handle"))?;
            match self.handles.get_mut(i) {
                Some(slot) if slot.is_some() => {
                    *slot = None;
                    Ok(0)
                }
                _ => Err(bad("unknown handle")),
            }
        })();
        self.finish(r)
    }

    /// Adds random bytes (from `crypto.getRandomValues`) to the pool.
    pub fn entropy_add(&mut self, bytes: &[u8]) -> i32 {
        let r = if self.pool.add(bytes) { Ok(0) } else { Err(bad("entropy pool full")) };
        self.finish(r)
    }

    /// Wipes the master key, the pairing secrets, the library, every handle and the pool.
    pub fn lock(&mut self) -> i32 {
        self.session = None;
        self.pairing = None;
        self.library = None;
        self.handles.clear();
        self.pool.clear();
        self.clear_result();
        self.error.clear();
        0
    }

    /// 1 if a master key is in memory, else 0.
    #[must_use]
    pub fn unlocked(&self) -> i32 {
        i32::from(self.session.is_some())
    }

    // --- Pairing -------------------------------------------------------------------------

    /// Fresh link keys; result: `tv_public_key` (32 bytes).
    pub fn pairing_keys(&mut self) -> i32 {
        let r = (|| {
            self.pairing = None;
            let p = Pairing::new(&mut self.pool)?;
            let pk = p.public_key;
            self.pairing = Some(p);
            Ok(self.set_result(&pk))
        })();
        self.finish(r)
    }

    /// Result: the QR text for `link_id` (16 bytes), `origin`, `name`.
    pub fn pairing_qr(&mut self, link: &[u8], origin: &[u8], name: &[u8]) -> i32 {
        let r = (|| {
            let (origin, name) = (text(origin)?, text(name)?);
            let p = self.pairing.as_mut().ok_or(PairingError::NoKeys)?;
            let qr = p.qr(link, origin, name)?;
            Ok(self.set_result(qr.as_bytes()))
        })();
        self.finish(r)
    }

    /// Result: the six-digit code for the phone's hello nonce (`origin` empty = the QR's).
    pub fn pairing_code(&mut self, hello_nonce: &[u8], origin: &[u8]) -> i32 {
        let r = (|| {
            let origin = text(origin)?;
            let p = self.pairing.as_ref().ok_or(PairingError::NoKeys)?;
            let code = p.code(hello_nonce, origin)?;
            Ok(self.set_result(code.as_bytes()))
        })();
        self.finish(r)
    }

    /// Opens the grant, checks the identity, unlocks and wipes the pairing secrets. Result:
    /// JSON `{floors:{keyBundleVersion, storageConnectionVersion, opHead, compactedThrough},
    /// email, approverDeviceId, issuedAt}` (the caller requires the server's answer to be at or
    /// above the floors and `GET /v1/account`'s e-mail to equal `email`, §1.10.6 step 5).
    pub fn pairing_finish(&mut self, grant: &[u8], account: &[u8], bundle_pk: &[u8]) -> i32 {
        let r = (|| {
            let account = account_id(account)?;
            let bundle = public_key(bundle_pk)?;
            let p = self.pairing.as_ref().ok_or(PairingError::NoKeys)?;
            let g = p.finish(grant, &account, &bundle)?;
            let mut j = Json::new();
            j.obj_start();
            j.key("floors");
            j.obj_start();
            j.key_u64("keyBundleVersion", g.floors.key_bundle_version);
            j.key_u64("storageConnectionVersion", g.floors.storage_connection_version);
            j.key_u64("opHead", g.floors.op_head);
            j.key_u64("compactedThrough", g.floors.compacted_through);
            j.obj_end();
            j.key_str("email", &g.email);
            j.key_str(
                "approverDeviceId",
                &tcore_meta::sealed::id_hex(g.approver_device_id.as_bytes()),
            );
            j.key_u64("issuedAt", g.issued_at);
            j.obj_end();
            let mk = MasterKey::from_bytes(*g.master_key.expose_secret());
            drop(g);
            self.pairing = None;
            self.unlock(account, mk);
            Ok(self.set_result(j.finish().as_bytes()))
        })();
        self.finish(r)
    }

    // --- Passkey ---------------------------------------------------------------------------

    /// Wraps the master key in memory under a passkey's PRF output; result: the 73-byte blob.
    pub fn passkey_wrap(&mut self, prf: &[u8], credential_id: &[u8]) -> i32 {
        let r = (|| {
            let s = self.session.as_ref().ok_or_else(|| Failure(LOCKED, "locked".into()))?;
            let blob = passkey::wrap(&s.mk, prf, credential_id, &s.account, &mut self.pool)?;
            Ok(self.set_result(&blob))
        })();
        self.finish(r)
    }

    /// Unwraps a passkey blob, checks it against the key bundle's public key and unlocks.
    pub fn passkey_unwrap(
        &mut self,
        blob: &[u8],
        prf: &[u8],
        credential_id: &[u8],
        account: &[u8],
        bundle_pk: &[u8],
    ) -> i32 {
        let r = (|| {
            let account = account_id(account)?;
            let mk = passkey::unwrap(blob, prf, credential_id, &account, &public_key(bundle_pk)?)?;
            self.unlock(account, mk);
            Ok(0)
        })();
        self.finish(r)
    }

    fn unlock(&mut self, account: AccountId, mk: MasterKey) {
        if self.session.as_ref().is_some_and(|s| s.account != account) {
            self.library = None;
            self.handles.clear();
        }
        self.session = Some(Session { account, mk });
    }

    // --- Library ---------------------------------------------------------------------------

    /// Opens the sealed storage connection (version = the server's); result: JSON without the
    /// private key `{provider, host, port, user, root, hostKey}`.
    pub fn storage_open(&mut self, blob: &[u8], version: f64) -> i32 {
        let r = (|| {
            let version = number(version)?;
            let s = self.session()?;
            let plain = Zeroizing::new(
                envelope::open(
                    &s.mk.metadata_key(),
                    &ObjectContext::StorageConnection { account: s.account, version },
                    blob,
                )
                .map_err(|e| Failure(AUTHENTICATION, format!("storage connection: {e}")))?,
            );
            let json = parse_connection(&plain)?;
            Ok(self.set_result(json.as_bytes()))
        })();
        self.finish(r)
    }

    /// Opens a snapshot locator; result: JSON `{seq, class:"meta", name}`.
    pub fn snapshot_locate(&mut self, seq: f64, locator: &[u8]) -> i32 {
        let r = (|| {
            let seq = number(seq)?;
            let s = self.session()?;
            let object = library::open_locator(&s.mk, s.account, seq, locator)?;
            let mut j = Json::new();
            j.obj_start();
            j.key_u64("seq", seq);
            j.key_str("class", "meta");
            j.key_str("name", &library::snapshot_name(seq, object));
            j.obj_end();
            Ok(self.set_result(j.finish().as_bytes()))
        })();
        self.finish(r)
    }

    /// Loads a snapshot (`name` = `snapshot-<seq>-<id>`, with or without `meta/`); an empty
    /// name and no bytes start an empty library at the genesis. Result: JSON `{seq, nodes}`.
    pub fn snapshot_load(&mut self, name: &[u8], bytes: &[u8]) -> i32 {
        let r = (|| {
            let name = text(name)?;
            let s = self.session()?;
            let lib = if name.is_empty() && bytes.is_empty() {
                Library::empty(&s.mk, s.account)
            } else {
                Library::from_snapshot(&s.mk, s.account, name, bytes)?
            };
            self.handles.clear();
            let json = status(lib.seq(), lib.node_count(), None);
            self.library = Some(lib);
            Ok(self.set_result(json.as_bytes()))
        })();
        self.finish(r)
    }

    /// Verifies and applies a frame of ops; result: JSON `{seq, nodes, applied, duplicates}`.
    /// A verification failure stops at the failing op (`VERIFY`); the library keeps what was
    /// verified before it.
    pub fn ops_apply(&mut self, frame: &[u8]) -> i32 {
        let r = (|| {
            let ops = library::parse_frame(frame)?;
            let lib = self.library()?;
            let rep = lib.apply_ops(&ops)?;
            let json = status(rep.seq, lib.node_count(), Some((rep.applied, rep.duplicates)));
            Ok(self.set_result(json.as_bytes()))
        })();
        self.finish(r)
    }

    /// Result: JSON `{seq, nodes}` of the loaded library.
    pub fn library_status(&mut self) -> i32 {
        let r = (|| {
            let lib = self.library()?;
            let json = status(lib.seq(), lib.node_count(), None);
            Ok(self.set_result(json.as_bytes()))
        })();
        self.finish(r)
    }

    /// Result: a folder listing (JSON array); empty id = the drive root.
    pub fn list_folder(&mut self, id: &[u8]) -> i32 {
        let r = (|| {
            let id = library::parse_node(text(id)?)?;
            let json = self.library()?.list_folder(id)?;
            Ok(self.set_result(json.as_bytes()))
        })();
        self.finish(r)
    }

    /// Result: a page of the photo timeline (JSON `{items, next, total}`).
    pub fn photos(&mut self, cursor: f64, limit: i32) -> i32 {
        let r = (|| {
            let cursor = usize::try_from(number(cursor)?).map_err(|_| bad("cursor"))?;
            let limit = usize::try_from(index(limit)?).map_err(|_| bad("limit"))?.min(2000);
            let json = self.library()?.photos(cursor, limit);
            Ok(self.set_result(json.as_bytes()))
        })();
        self.finish(r)
    }

    /// Result: details of one item (JSON).
    pub fn item_info(&mut self, id: &[u8]) -> i32 {
        let r = (|| {
            let id = library::parse_node(text(id)?)?;
            let json = self.library()?.item_info(id)?;
            Ok(self.set_result(json.as_bytes()))
        })();
        self.finish(r)
    }

    // --- Content ---------------------------------------------------------------------------

    fn target(&mut self, id: &str, which: i32) -> R<(Node, Source)> {
        let session = self.session.as_ref().ok_or_else(|| Failure(LOCKED, "locked".into()))?;
        let lib =
            self.library.as_ref().ok_or_else(|| Failure(NO_LIBRARY, "no library loaded".into()))?;
        let node = lib.node(library::parse_node(id)?)?;
        let file = if lib.is_asset(&node) {
            match which {
                variant::ORIGINAL => lib
                    .resource_in(node.id, ResourceRole::Original)
                    .or_else(|| lib.primary_resource(node.id)),
                variant::PREVIEW | variant::THUMB => lib.primary_resource(node.id),
                variant::LIVE => lib
                    .resource_in(node.id, ResourceRole::EditedLiveVideo)
                    .or_else(|| lib.resource_in(node.id, ResourceRole::LiveVideo)),
                _ => return Err(bad("variant")),
            }
        } else if node.kind == NodeKind::File && which != variant::LIVE {
            Some(node)
        } else {
            None
        };
        let file = file.ok_or(LibError::NotFound)?;
        let source = if which == variant::THUMB {
            let value = lib.meta_value(file.id, THUMB_ATTR).ok_or(LibError::NotFound)?;
            Source::thumb(&session.mk, DRIVE, value)?
        } else {
            let v = lib.head_version(&file).ok_or(LibError::NotFound)?;
            Source::version(&session.mk, &v)?
        };
        Ok((file, source))
    }

    /// Opens a content object of item `id` (`variant`: 0 original, 1 preview, 2 thumb, 3 live);
    /// returns its handle; result: the plan JSON (`content::Source::plan_json` plus `handle`,
    /// `name`, `mime`).
    pub fn plan_open(&mut self, id: &[u8], which: i32) -> i32 {
        let r = (|| {
            let (file, source) = self.target(text(id)?, which)?;
            let mime = if which == variant::THUMB {
                "image/jpeg"
            } else {
                self.library.as_ref().map_or("application/octet-stream", |l| l.mime(&file))
            };
            let mut j = Json::new();
            j.obj_start();
            source.plan_json(&mut j)?;
            j.key_str("name", &file.name);
            j.key_str("mime", mime);
            let h = self.insert(source)?;
            j.key_u64("handle", u64::try_from(h).unwrap_or(0));
            j.obj_end();
            self.set_result(j.finish().as_bytes());
            Ok(h)
        })();
        self.finish(r)
    }

    /// Result: the block reads for plaintext `start .. end` (JSON).
    pub fn range_plan(&mut self, h: i32, start: f64, end: f64) -> i32 {
        let r = (|| {
            let json = self.source(h)?.range_plan(number(start)?, number(end)?)?;
            Ok(self.set_result(json.as_bytes()))
        })();
        self.finish(r)
    }

    /// Result: plaintext of block `block` of segment `k`.
    pub fn block_decrypt(
        &mut self,
        h: i32,
        k: i32,
        header: &[u8],
        block: i32,
        ciphertext: &[u8],
    ) -> i32 {
        let r = (|| {
            let plain =
                self.source(h)?.block_decrypt(index(k)?, header, index(block)?, ciphertext)?;
            Ok(self.set_result(&plain))
        })();
        self.finish(r)
    }

    /// Result: plaintext of consecutive blocks of segment `k` from block `first`.
    pub fn blocks_decrypt(
        &mut self,
        h: i32,
        k: i32,
        header: &[u8],
        first: i32,
        ciphertext: &[u8],
    ) -> i32 {
        let r = (|| {
            let plain =
                self.source(h)?.blocks_decrypt(index(k)?, header, index(first)?, ciphertext)?;
            Ok(self.set_result(&plain))
        })();
        self.finish(r)
    }

    /// Result: plaintext of a whole segment (length and SHA-256 checked first).
    pub fn segment_open(&mut self, h: i32, k: i32, blob: &[u8]) -> i32 {
        let r = (|| {
            let plain = self.source(h)?.segment_open(index(k)?, blob)?;
            Ok(self.set_result(&plain))
        })();
        self.finish(r)
    }

    /// Result: plaintext of a packed file or a thumbnail.
    pub fn entry_open(&mut self, h: i32, bytes: &[u8]) -> i32 {
        let r = (|| {
            let plain = self.source(h)?.entry_open(bytes)?;
            Ok(self.set_result(&plain))
        })();
        self.finish(r)
    }

    /// Result: the source in binary form for another instance (holds the file key only).
    pub fn source_export(&mut self, h: i32) -> i32 {
        let r = (|| {
            let bytes = self.source(h)?.export();
            Ok(self.set_result(&bytes))
        })();
        self.finish(r)
    }

    /// Imports a source from `source_export` (no master key needed); returns its handle;
    /// result: its plan JSON.
    pub fn source_import(&mut self, bytes: &[u8]) -> i32 {
        let r = (|| {
            let source = Source::import(bytes)?;
            let mut j = Json::new();
            j.obj_start();
            source.plan_json(&mut j)?;
            let h = self.insert(source)?;
            j.key_u64("handle", u64::try_from(h).unwrap_or(0));
            j.obj_end();
            self.set_result(j.finish().as_bytes());
            Ok(h)
        })();
        self.finish(r)
    }
}

fn status(seq: u64, nodes: usize, replay: Option<(u32, u32)>) -> String {
    let mut j = Json::new();
    j.obj_start();
    j.key_u64("seq", seq);
    j.key_u64("nodes", nodes as u64);
    if let Some((applied, duplicates)) = replay {
        j.key_u64("applied", u64::from(applied));
        j.key_u64("duplicates", u64::from(duplicates));
    }
    j.obj_end();
    j.finish()
}

/// `u8 1 ‖ str provider ‖ str host ‖ u32 port ‖ str user ‖ str root ‖ str host_key ‖ str
/// private_key` (tcore-app `storage.rs`), `str` = u16 length ‖ UTF-8. The private key is read
/// past and never returned.
fn parse_connection(plain: &[u8]) -> R<String> {
    let err = |_| Failure(FORMAT, "storage connection: malformed".into());
    let mut r = Reader::new(plain);
    if r.u8().map_err(err)? != 1 {
        return Err(Failure(FORMAT, "storage connection: unknown version".into()));
    }
    let provider = r.str(64).map_err(err)?;
    let host = r.str(1024).map_err(err)?;
    let port = r.u32().map_err(err)?;
    let user = r.str(1024).map_err(err)?;
    let root = r.str(4096).map_err(err)?;
    let host_key = r.str(16 * 1024).map_err(err)?;
    let mut private_key = Zeroizing::new(r.str(64 * 1024).map_err(err)?);
    private_key.zeroize();
    let mut j = Json::new();
    j.obj_start();
    j.key_str("provider", &provider);
    j.key_str("host", &host);
    j.key_u64("port", u64::from(port));
    j.key_str("user", &user);
    j.key_str("root", &root);
    j.key_str("hostKey", &host_key);
    j.obj_end();
    Ok(j.finish())
}
