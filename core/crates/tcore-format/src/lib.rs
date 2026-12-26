//! The versioned on-storage format of tDrive / tPhotos — the reference implementation of
//! the public specification in `docs/format/`.
//!
//! # Responsibility
//!
//! How plaintext becomes the bytes that live on the storage provider and the server:
//!
//! - [`content`]: file content as segments (one blob each, 256 MiB) of 1 MiB AEAD blocks,
//!   with streaming, random access, resume and a pure offset mapping;
//! - [`pack`]: small files (< 128 KiB) and thumbnails packed into one blob, each entry
//!   independently decryptable at (pack id, offset, length);
//! - [`envelope`]: small encrypted metadata objects — op-log operations, box checkpoints,
//!   the storage connection — and [`oplog`], the chain hash clients use to verify the log;
//! - [`upload`]: the "seal on arrival" output of the upload gateway (usable with
//!   `default-features = false`, without the manifest's JSON dependencies);
//! - `manifest` (feature `manifest`): the authenticated `meta/format.json` and version
//!   negotiation.
//!
//! # Rules
//!
//! No I/O: callers pass bytes in and write the returned bytes where the API says. Explicit
//! error enums; no panics on untrusted input; memory bounded by one block per stream.

#![forbid(unsafe_code)]

pub mod content;
pub mod envelope;
#[cfg(feature = "manifest")]
pub mod manifest;
pub mod oplog;
pub mod pack;
pub mod upload;

mod error;

pub use error::FormatError;
pub use tcore_crypto::header::{FORMAT_MAJOR, FORMAT_MINOR, ObjectHeader, ObjectKind};
pub use tcore_crypto::ids::{
    AccountId, BlobId, CollectionId, DeviceId, FileId, ID_LEN, ObjectId, OpId, StorageId,
};

/// Format major version written and read by this build (`FORMAT_MAJOR`).
pub const FORMAT_VERSION: u32 = FORMAT_MAJOR as u32;

/// Plaintext bytes per AEAD block (1 MiB).
pub const BLOCK_SIZE: u32 = content::BLOCK_SIZE;

/// Plaintext bytes per segment (256 MiB); every segment is a separate blob.
pub const SEGMENT_SIZE: u64 = content::ContentParams::V1.segment_size();

/// Files smaller than this go into pack blobs.
pub const PACK_THRESHOLD: u64 = pack::SMALL_FILE_THRESHOLD;
// SPDX-License-Identifier: Apache-2.0
