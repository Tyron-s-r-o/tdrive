// SPDX-License-Identifier: Apache-2.0
//! Engine-level value types: keys, configuration, intents, actions, inputs, upload specs.

use std::fmt;

use tcore_crypto::rng::SecureRandom;
use tcore_crypto::{
    AccountId, BlobId, CollectionId, CollectionKey, CollectionKeyId, DeviceId, FileId, MasterKey,
    MetadataKey, ObjectId,
};
use tcore_format::content::ContentParams;
use tcore_meta::codec::{CodecError, CodecResult, Reader, Writer};
use tcore_meta::db::HaltRecord;
use tcore_meta::{MetaError, NodeId, WrappedFileKey};

use crate::transport::{FetchResult, HeadInfo, OutgoingOp, SubmitResponse, TransportError};

/// The collection of the whole drive in v1 (one account, no sharing).
pub const DRIVE_COLLECTION: CollectionId = CollectionId([0; 16]);

/// Keys the engine needs, derived from the master key once.
pub struct EngineKeys {
    /// Account.
    pub account: AccountId,
    /// This device.
    pub device: DeviceId,
    metadata: MetadataKey,
    collection: CollectionKey,
}

impl fmt::Debug for EngineKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineKeys")
            .field("account", &self.account)
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

impl EngineKeys {
    /// Derives the metadata key and the drive's collection key.
    #[must_use]
    pub fn from_master(account: AccountId, device: DeviceId, master: &MasterKey) -> Self {
        Self {
            account,
            device,
            metadata: master.metadata_key(),
            collection: master
                .collection_key(CollectionKeyId { collection: DRIVE_COLLECTION, epoch: 0 }),
        }
    }

    /// The metadata key.
    #[must_use]
    pub const fn metadata(&self) -> &MetadataKey {
        &self.metadata
    }

    /// The drive's collection key.
    #[must_use]
    pub const fn collection(&self) -> &CollectionKey {
        &self.collection
    }
}

/// Tunables. Defaults follow the server's protocol; tests shrink them.
#[derive(Debug, Clone)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent write switches; all off on a viewer device (META-MODEL §11)"
)]
pub struct EngineConfig {
    /// Ops per fetch page.
    pub page_limit: u32,
    /// Ops per submission.
    pub batch_limit: usize,
    /// Fetch at least this often even without a head signal.
    pub poll_interval_ms: u64,
    /// Write the own checkpoint at most this often (unless leases must be published).
    pub checkpoint_interval_ms: u64,
    /// Read all checkpoints at least this often.
    pub checkpoint_read_interval_ms: u64,
    /// Write a snapshot after this many applied ops.
    pub snapshot_every_ops: u64,
    /// Trash retention.
    pub trash_retention_ms: u64,
    /// How often to look for expired trash.
    pub purge_interval_ms: u64,
    /// How often to collect garbage (0 = never). The time of the last collection is kept in the
    /// database: a relaunch does not start another one.
    pub gc_interval_ms: u64,
    /// A collection starts only after this device had nothing of its own to upload or send for
    /// this long, and its listing of the storage stops as soon as an upload starts (it is
    /// tried again after the next quiet period): a whole-storage listing never runs alongside an
    /// import. 0: no such wait.
    pub gc_quiet_ms: u64,
    /// Blobs younger than this are never collected (defence in depth; unknown ages pass).
    pub gc_min_age_ms: u64,
    /// Units of the storage listing (`blobs/<ab>`, `packs/<ab>`: 512 at most) one
    /// [`Action::ListBlobs`] lists. What each step listed is kept in the database, so a listing
    /// that stops (uploads started, a failure, the app quit) continues where it stopped.
    pub gc_list_units: u32,
    /// A collection pass whose listing started longer ago than this starts over (what it
    /// listed is dropped): its listing would be too stale to be worth finishing.
    pub gc_pass_max_age_ms: u64,
    /// Abandoned `<name>.part` files (interrupted uploads) older than this are deleted by
    /// garbage collection, if `<name>` is a name this client writes and no lease or own upload
    /// protects it. Unknown ages are kept.
    pub part_max_age_ms: u64,
    /// Snapshot files kept on the box.
    pub snapshots_kept: usize,
    /// Uploads at once (the SFTP pool's bulk streams: 2 connections × 3 channels).
    pub max_uploads: usize,
    /// Content parameters of new files.
    pub content_params: ContentParams,
    /// Files below this size are packed.
    pub pack_threshold: u64,
    /// Packs are closed at this size.
    pub max_pack_size: u64,
    /// First retry delay after a failure; doubles up to `max_backoff_ms`.
    pub min_backoff_ms: u64,
    /// Longest retry delay.
    pub max_backoff_ms: u64,
    /// Write this device's checkpoint (`meta/heads/<device>-<revision>`). Off on a viewer
    /// (read-only) device (META-MODEL §11): it never publishes leases or a position, so it is
    /// not in the garbage-collection acknowledgement set, and it cannot seal ops either (an op
    /// needs the checkpoint that publishes its leases and commits its counter).
    pub write_checkpoints: bool,
    /// Write snapshots to the storage and register them with the server. Off on a viewer.
    pub write_snapshots: bool,
    /// Delete expired trash (seals `Delete` ops). Off on a viewer.
    pub purge_trash: bool,
    /// Seal and submit ops. Off on a viewer: intents are refused with
    /// [`EngineError::ReadOnly`] before anything is recorded, and nothing in the outbox is ever
    /// sealed (defence in depth). The engine is read-only when this or
    /// [`write_checkpoints`](Self::write_checkpoints) is off.
    pub seal_ops: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            page_limit: 1000,
            batch_limit: 500,
            poll_interval_ms: 5 * 60_000,
            checkpoint_interval_ms: 5 * 60_000,
            checkpoint_read_interval_ms: 60 * 60_000,
            snapshot_every_ops: 10_000,
            trash_retention_ms: 30 * 86_400_000,
            purge_interval_ms: 3_600_000,
            gc_interval_ms: 86_400_000,
            gc_quiet_ms: 10 * 60_000,
            gc_min_age_ms: 86_400_000,
            gc_list_units: 8,
            gc_pass_max_age_ms: 7 * 86_400_000,
            part_max_age_ms: 7 * 86_400_000,
            snapshots_kept: 3,
            max_uploads: 6,
            content_params: ContentParams::V1,
            pack_threshold: tcore_format::PACK_THRESHOLD,
            max_pack_size: tcore_format::pack::TARGET_PACK_SIZE,
            min_backoff_ms: 1_000,
            max_backoff_ms: 300_000,
            write_checkpoints: true,
            write_snapshots: true,
            purge_trash: true,
            seal_ops: true,
        }
    }
}

/// The content of a new file version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileContent {
    /// A small file (below the pack threshold), read by the caller: encrypted at once.
    Small(Vec<u8>),
    /// A large file, read from `path` when it is uploaded. The caller pins its content with
    /// [`pin_source`] (SHA-256 of every plaintext block, in order) and should hand over a private
    /// copy: every block is checked against its digest before it is encrypted, so a changed
    /// source never produces ciphertext (the upload fails with "source changed" instead).
    Large {
        /// Local path.
        path: String,
        /// Size in bytes.
        size: u64,
        /// SHA-256 of each plaintext block of the content parameters the engine uses
        /// ([`pin_source`]).
        block_digests: Vec<[u8; 32]>,
        /// SHA-256 of the whole plaintext ([`pin_source`], same read as the block digests).
        digest: [u8; 32],
    },
}

pub use tcore_meta::db::CONTENT_DIGEST_ATTR;

/// Layout version of the [`CONTENT_DIGEST_ATTR`] value.
const CONTENT_DIGEST_V1: u8 = 1;

/// The [`CONTENT_DIGEST_ATTR`] value for `version` with plaintext digest `digest`.
#[must_use]
pub fn encode_content_digest(version: FileId, digest: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(49);
    v.push(CONTENT_DIGEST_V1);
    v.extend_from_slice(version.as_bytes());
    v.extend_from_slice(digest);
    v
}

/// Reads a [`CONTENT_DIGEST_ATTR`] value: the version it is bound to and the digest; `None` for
/// another layout version or a malformed value (readers ignore those).
#[must_use]
pub fn decode_content_digest(value: &[u8]) -> Option<(FileId, [u8; 32])> {
    let (&tag, rest) = value.split_first()?;
    if tag != CONTENT_DIGEST_V1 || rest.len() != 48 {
        return None;
    }
    let mut version = [0u8; 16];
    version.copy_from_slice(&rest[..16]);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&rest[16..]);
    Some((FileId(version), digest))
}

impl FileContent {
    /// SHA-256 of the whole plaintext: computed for a small file, pinned for a large one.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        match self {
            Self::Small(b) => tcore_crypto::hash::sha256(&[b]),
            Self::Large { digest, .. } => *digest,
        }
    }

    /// Plaintext size.
    #[must_use]
    pub fn size(&self) -> u64 {
        match self {
            Self::Small(b) => b.len() as u64,
            Self::Large { size, .. } => *size,
        }
    }
}

/// The reason an intent is rejected with when its name is taken in the target folder (by a
/// present child without its own trash mark, pending changes included). Stable: callers read
/// it back with [`name_taken_in`].
#[must_use]
pub fn name_taken_reason(name: &str) -> String {
    format!("a node named \"{name}\" exists")
}

/// The (sanitized) name of a [`name_taken_reason`], `None` for any other reason.
#[must_use]
pub fn name_taken_in(reason: &str) -> Option<&str> {
    reason.strip_prefix("a node named \"")?.strip_suffix("\" exists")
}

/// The reason [`crate::Engine::replace_file`] refuses with when the file to replace is no longer
/// what the caller read: gone, in the trash, not a file, or at another head version.
pub const CHANGED: &str = "the item changed since it was read";

/// A file replaced by new content under a new node: the old one goes to the trash (or, when it
/// is this device's own upload that has not reached the storage, its pending change is
/// dropped), the new one is created in the same folder, all or nothing
/// ([`crate::Engine::replace_file`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplaceFile {
    /// The file to replace.
    pub existing: NodeId,
    /// Its head version the decision was made on; `None` accepts any.
    pub expected: Option<FileId>,
    /// Name of the new file (`None`: the existing name).
    pub name: Option<String>,
    /// Content.
    pub content: FileContent,
    /// Source modification time (unix ms).
    pub modified_ms: u64,
    /// Plaintext SHA-256 to record with the version ([`CONTENT_DIGEST_ATTR`]).
    pub digest: Option<[u8; 32]>,
}

/// A change the user makes on this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Intent {
    /// New folder.
    CreateFolder {
        /// Parent folder.
        parent: NodeId,
        /// Name.
        name: String,
    },
    /// New file.
    CreateFile {
        /// Parent folder.
        parent: NodeId,
        /// Name.
        name: String,
        /// Content.
        content: FileContent,
        /// Source modification time (unix ms).
        modified_ms: u64,
        /// Plaintext SHA-256 to record with the version ([`CONTENT_DIGEST_ATTR`]); `None` records
        /// none (as clients before format revision 5).
        digest: Option<[u8; 32]>,
    },
    /// New content for a file.
    UpdateFile {
        /// The file.
        node: NodeId,
        /// Content.
        content: FileContent,
        /// Source modification time (unix ms).
        modified_ms: u64,
        /// Plaintext SHA-256 to record with the version ([`CONTENT_DIGEST_ATTR`]).
        digest: Option<[u8; 32]>,
    },
    /// Rename.
    Rename {
        /// Node.
        node: NodeId,
        /// New name.
        name: String,
    },
    /// Move (optionally renaming).
    Move {
        /// Node.
        node: NodeId,
        /// New parent folder.
        parent: NodeId,
        /// New name.
        name: Option<String>,
    },
    /// Move to the trash.
    Trash {
        /// Node.
        node: NodeId,
    },
    /// Take out of the trash.
    Restore {
        /// Node.
        node: NodeId,
    },
    /// Delete permanently (must be in the trash).
    Delete {
        /// Node.
        node: NodeId,
    },
    /// New folder with an id the caller derived (the photo library: ids two devices must agree
    /// on without talking, so a race creates the same id and the later create is a no-op).
    /// Refused if the id exists in the local view (alive or deleted).
    CreateFolderAt {
        /// The id.
        node: NodeId,
        /// Parent folder.
        parent: NodeId,
        /// Name.
        name: String,
    },
    /// New file with an id the caller derived (see [`Intent::CreateFolderAt`]).
    CreateFileAt {
        /// The id.
        node: NodeId,
        /// Parent folder.
        parent: NodeId,
        /// Name.
        name: String,
        /// Content.
        content: FileContent,
        /// Source modification time (unix ms).
        modified_ms: u64,
    },
    /// Set or clear a metadata attribute.
    SetMeta {
        /// Node.
        node: NodeId,
        /// Key.
        key: String,
        /// Value.
        value: Option<Vec<u8>>,
    },
}

/// An accepted intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accepted {
    /// The node the intent created or changed.
    pub node: NodeId,
    /// The version it created, if any.
    pub version: Option<FileId>,
    /// Its op.
    pub op_id: tcore_crypto::OpId,
}

/// How to produce one content segment blob (encrypt from the source at upload time).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentSpec {
    /// Local source file.
    pub path: String,
    /// Plaintext offset of the segment in the file.
    pub offset: u64,
    /// Plaintext bytes in the segment.
    pub len: u64,
    /// Segment index.
    pub index: u32,
    /// Version id (file id).
    pub file_id: FileId,
    /// Wrapped file key.
    pub key: WrappedFileKey,
    /// SHA-256 of each plaintext block of this segment, pinned when the change was made. The
    /// segment's header salt is *not* part of the spec: it is drawn fresh whenever the segment
    /// is written from its beginning and read back from the stored object on resume
    /// (`docs/format/content.md` §4), and a block is encrypted only if its plaintext matches
    /// its pinned digest — so one (file key, salt) pair never encrypts two different
    /// plaintexts.
    pub block_digests: Vec<[u8; 32]>,
    /// Block size.
    pub block_size: u32,
    /// Blocks per segment.
    pub segment_blocks: u32,
    /// Whole file size (decides the last block).
    pub file_size: u64,
    /// Ciphertext size of this segment blob.
    pub ciphertext_len: u64,
}

impl SegmentSpec {
    /// Encoding for the upload table.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(2);
        w.bytes(self.path.as_bytes());
        w.u64(self.offset);
        w.u64(self.len);
        w.u32(self.index);
        w.raw(self.file_id.as_bytes());
        w.raw(self.key.collection.as_bytes());
        w.u32(self.key.epoch);
        w.bytes(&self.key.wrapped);
        w.count(self.block_digests.len());
        for d in &self.block_digests {
            w.raw(d);
        }
        w.u32(self.block_size);
        w.u32(self.segment_blocks);
        w.u64(self.file_size);
        w.u64(self.ciphertext_len);
        w.finish()
    }

    /// Decodes [`SegmentSpec::encode`].
    ///
    /// # Errors
    ///
    /// [`CodecError`].
    pub fn decode(b: &[u8]) -> CodecResult<Self> {
        let mut r = Reader::new(b);
        // Version 1 (fixed salt, no digests) is refused: such an upload must be re-imported.
        if r.u8()? != 2 {
            return Err(CodecError::Invalid("segment spec version"));
        }
        let path = String::from_utf8(r.bytes(1 << 16)?).map_err(|_| CodecError::Invalid("path"))?;
        let s = Self {
            path,
            offset: r.u64()?,
            len: r.u64()?,
            index: r.u32()?,
            file_id: FileId(r.array()?),
            key: WrappedFileKey {
                collection: CollectionId(r.array()?),
                epoch: r.u32()?,
                wrapped: r.bytes(256)?,
            },
            block_digests: {
                let n = r.count(1 << 16)?;
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    v.push(r.array()?);
                }
                v
            },
            block_size: r.u32()?,
            segment_blocks: r.u32()?,
            file_size: r.u64()?,
            ciphertext_len: r.u64()?,
        };
        r.finish()?;
        Ok(s)
    }
}

/// What an upload writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadSource {
    /// A complete pack blob (header and encrypted entries).
    Pack(Vec<u8>),
    /// A content segment, encrypted from the source file.
    Segment(SegmentSpec),
}

/// A blob listed on the box (garbage collection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedBlob {
    /// Path relative to the storage root.
    pub path: String,
    /// Last modification (unix ms), if known.
    pub modified_ms: Option<u64>,
}

/// One step of a garbage collection's storage listing ([`Action::ListBlobs`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListedPage {
    /// Files of the units listed completely in this step.
    pub blobs: Vec<ListedBlob>,
    /// The last unit listed completely (the next step continues after it); `None`: none.
    pub last_unit: Option<String>,
    /// Every unit is listed: the pass's listing is complete, and `metadata` holds the
    /// snapshots and checkpoints as they are now.
    pub done: bool,
    /// Snapshots and checkpoints (only when `done`).
    pub metadata: Vec<ListedBlob>,
    /// Stopped early because this device started uploading.
    pub yielded: bool,
}

/// What the engine asks its driver to do. Every action is idempotent; after a restart the
/// engine re-derives what is still needed from the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Fetch ops after `after`.
    Fetch {
        /// Cursor.
        after: u64,
        /// Page size.
        limit: u32,
    },
    /// Fetch the server head.
    Head,
    /// Submit sealed ops (in counter order).
    Submit {
        /// Batch id (echo it in [`Input::Submitted`]).
        batch: u64,
        /// The ops.
        ops: Vec<OutgoingOp>,
    },
    /// Upload a blob (write to `<path>.part`, verify, rename), then report its SHA-256.
    Upload {
        /// Blob.
        blob: BlobId,
        /// Final path.
        path: String,
        /// Bytes to write.
        source: UploadSource,
    },
    /// Write a checkpoint: this device's own, or the retired one of a device the user
    /// removed (atomic replace).
    WriteCheckpoint {
        /// Whose checkpoint it is (echo it): only this device's own write is "its newest
        /// confirmed revision"; a removed device's retired one is written far above it.
        device: tcore_crypto::DeviceId,
        /// Path.
        path: String,
        /// Sealed checkpoint.
        bytes: Vec<u8>,
        /// Its revision (echo it).
        revision: u64,
        /// The leases it publishes (echo them).
        leases: Vec<BlobId>,
    },
    /// Read every checkpoint under `meta/heads/`.
    ReadCheckpoints,
    /// Write a snapshot (atomic), then register it with the server.
    WriteSnapshot {
        /// Path.
        path: String,
        /// Encrypted snapshot.
        bytes: Vec<u8>,
        /// Position.
        seq: u64,
        /// Sealed locator for the server.
        locator: Vec<u8>,
    },
    /// Register a written snapshot with the server.
    RegisterSnapshot {
        /// Position.
        seq: u64,
        /// Sealed locator.
        locator: Vec<u8>,
    },
    /// Find the newest snapshot on the box with `seq ≥ min_seq` and read it.
    ReadSnapshot {
        /// Lowest acceptable position.
        min_seq: u64,
    },
    /// List the next part of the storage for a garbage collection: the units (directories
    /// `blobs/<ab>` and `packs/<ab>`, in byte order of their paths) after `after`, at most
    /// `max_units` of them; once every unit is listed, also the snapshots and checkpoints
    /// (listed fresh at the end of every pass). Stops early, keeping what it listed, as soon as
    /// this device uploads.
    ListBlobs {
        /// The last unit listed by an earlier step of this pass (`None`: from the start).
        after: Option<String>,
        /// Units to list at most.
        max_units: u32,
    },
    /// Delete these paths (garbage).
    DeleteBlobs {
        /// Paths.
        paths: Vec<String>,
    },
}

/// Storage failures as the engine sees them (retry with backoff).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageFailure(pub String);

/// The failure a deletion reports when the driver paused it because verification stopped
/// being settled ([`Engine::deletion_safe`](crate::Engine::deletion_safe)); not a storage
/// failure (no backoff).
pub const DELETION_PAUSED: &str = "deletion paused: verification not settled";

/// An upload the uploader did not run because uploads of its kind are paused (not a failure:
/// the engine does not ask for it again until [`Engine::release_held_uploads`](crate::Engine::release_held_uploads)).
pub const UPLOAD_HELD: &str = "upload held: uploads paused";

/// The storage listing of a garbage collection stopped because this device started uploading
/// (not a storage failure: the collection is tried again after the next quiet period).
pub const LISTING_YIELDED: &str = "listing stopped: uploads started";

/// What happened, fed back into the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// Time passed.
    Tick,
    /// Network connectivity changed.
    Online(bool),
    /// The server signalled a new head.
    HeadHint(u64),
    /// Result of [`Action::Fetch`].
    Fetched(Result<FetchResult, TransportError>),
    /// Result of [`Action::Head`].
    HeadFetched(Result<HeadInfo, TransportError>),
    /// Result of [`Action::Submit`].
    Submitted {
        /// Batch id.
        batch: u64,
        /// Result.
        result: Result<SubmitResponse, TransportError>,
    },
    /// Result of [`Action::Upload`]: SHA-256 and size of the blob on storage.
    Uploaded {
        /// Blob.
        blob: BlobId,
        /// Result.
        result: Result<([u8; 32], u64), StorageFailure>,
    },
    /// Result of [`Action::WriteCheckpoint`].
    CheckpointWritten {
        /// Whose checkpoint (see [`Action::WriteCheckpoint`]).
        device: tcore_crypto::DeviceId,
        /// Revision.
        revision: u64,
        /// Leases published.
        leases: Vec<BlobId>,
        /// Result.
        result: Result<(), StorageFailure>,
    },
    /// Result of [`Action::ReadCheckpoints`]: `(file name, bytes)`.
    CheckpointsRead(Result<Vec<(String, Vec<u8>)>, StorageFailure>),
    /// Result of [`Action::WriteSnapshot`].
    SnapshotWritten {
        /// Position.
        seq: u64,
        /// Sealed locator.
        locator: Vec<u8>,
        /// Result.
        result: Result<(), StorageFailure>,
    },
    /// Result of [`Action::RegisterSnapshot`].
    SnapshotRegistered(Result<(), TransportError>),
    /// Result of [`Action::ReadSnapshot`]: `(seq, object id, bytes)` of the newest one.
    SnapshotRead(Result<Option<(u64, ObjectId, Vec<u8>)>, StorageFailure>),
    /// Result of [`Action::ListBlobs`].
    BlobsListed(Result<ListedPage, StorageFailure>),
    /// Result of [`Action::DeleteBlobs`].
    BlobsDeleted(Result<(), StorageFailure>),
}

/// Coarse state for display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Phase {
    /// Nothing to do.
    Idle,
    /// Working.
    Syncing,
    /// Server or storage unreachable; changes are kept.
    Offline,
    /// Op-log verification failed; remote changes are not applied. Needs a user decision.
    Halted,
}

/// Engine status for the apps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Coarse state.
    pub phase: Phase,
    /// Verified and applied position.
    pub applied_seq: u64,
    /// Highest head the server reported.
    pub server_head: u64,
    /// Ops in the outbox.
    pub pending_ops: usize,
    /// Uploads not durable yet.
    pub pending_uploads: usize,
    /// Why the engine halted, if it did.
    pub halt: Option<HaltRecord>,
}

/// Engine failures. Verification failures are not errors: they halt the engine (see
/// [`Status::halt`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    /// The database failed (or a test crash hook fired): treat as a crash, reopen.
    Meta(MetaError),
    /// The intent is not valid in the local view.
    Rejected(String),
    /// This engine is read-only (a viewer device, [`EngineConfig::seal_ops`]): nothing was
    /// recorded.
    ReadOnly,
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Meta(e) => e.fmt(f),
            Self::Rejected(m) => write!(f, "rejected: {m}"),
            Self::ReadOnly => f.write_str("read-only device: changes are not possible"),
        }
    }
}

impl std::error::Error for EngineError {}

impl From<MetaError> for EngineError {
    fn from(e: MetaError) -> Self {
        Self::Meta(e)
    }
}

impl From<tcore_crypto::CryptoError> for EngineError {
    fn from(e: tcore_crypto::CryptoError) -> Self {
        Self::Meta(MetaError::Crypto(e))
    }
}

impl From<tcore_format::FormatError> for EngineError {
    fn from(e: tcore_format::FormatError) -> Self {
        Self::Meta(MetaError::Format(e))
    }
}

/// Random source used by the engine (`OsRandom` in production, deterministic in tests).
pub trait EngineRng: SecureRandom + Send {}
impl<T: SecureRandom + Send> EngineRng for T {}

/// Pins the content of a large file for [`FileContent::Large`]: the SHA-256 of every plaintext
/// block under `params` and of the whole file, reading the file once. Blocking; run it off the
/// async workers.
///
/// # Errors
///
/// Read failures; [`std::io::ErrorKind::InvalidData`] if the file's size is not `size`.
pub fn pin_source(
    path: &std::path::Path,
    size: u64,
    params: ContentParams,
) -> std::io::Result<(Vec<[u8; 32]>, [u8; 32])> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    if f.metadata()?.len() != size {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "the file size changed"));
    }
    let block = usize::try_from(params.block_size()).unwrap_or(usize::MAX);
    let blocks = size.div_ceil(u64::from(params.block_size())).max(1);
    let mut out = Vec::with_capacity(usize::try_from(blocks).unwrap_or(0));
    let mut buf = vec![0u8; block];
    let mut whole = tcore_crypto::hash::Sha256Hasher::new();
    let mut left = size;
    for _ in 0..blocks {
        let n = usize::try_from(left.min(block as u64)).unwrap_or(block);
        f.read_exact(&mut buf[..n])?;
        out.push(tcore_crypto::hash::sha256(&[&buf[..n]]));
        whole.update(&buf[..n]);
        left -= n as u64;
    }
    Ok((out, whole.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tcore-sync-pin-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn pin_source_digests_the_whole_file_for_every_size_class() {
        let params = ContentParams::V1;
        let block = u64::from(params.block_size());
        let threshold = tcore_format::PACK_THRESHOLD;
        let dir = scratch("sizes");
        for size in [0, 1, threshold - 1, threshold, (1 << 20) + 1, 3 * block + 17] {
            let data: Vec<u8> = (0..size).map(|i| (i * 7 % 251) as u8).collect();
            let path = dir.join(format!("f{size}"));
            std::fs::write(&path, &data).unwrap();
            let (blocks, digest) = pin_source(&path, size, params).unwrap();
            assert_eq!(digest, tcore_crypto::hash::sha256(&[&data]), "size {size}");
            // Block digests are as before: one per block (at least one), each of its bytes.
            let expected: Vec<[u8; 32]> = if data.is_empty() {
                vec![tcore_crypto::hash::sha256(&[&[]])]
            } else {
                data.chunks(usize::try_from(block).unwrap())
                    .map(|c| tcore_crypto::hash::sha256(&[c]))
                    .collect()
            };
            assert_eq!(blocks, expected, "size {size}");
            assert_eq!(FileContent::Small(data.clone()).digest(), digest);
            let large = FileContent::Large {
                path: path.to_string_lossy().into_owned(),
                size,
                block_digests: blocks,
                digest,
            };
            assert_eq!(large.digest(), digest);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn name_taken_reasons_read_back() {
        for n in ["a.txt", "with \"quotes\" exists", "", "é"] {
            assert_eq!(name_taken_in(&name_taken_reason(n)), Some(n));
        }
        assert_eq!(name_taken_in("not a folder"), None);
        assert_eq!(name_taken_in(CHANGED), None);
    }

    #[test]
    fn pin_source_refuses_a_file_that_changed_size() {
        let dir = scratch("changed");
        let path = dir.join("f");
        std::fs::write(&path, b"hello").unwrap();
        let err = pin_source(&path, 4, ContentParams::V1).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
