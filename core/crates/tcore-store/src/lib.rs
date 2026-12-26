// SPDX-License-Identifier: Apache-2.0
//! Storage access for tDrive / tPhotos.
//!
//! # Responsibility
//!
//! Moves opaque ciphertext blobs to and from the user's storage. This crate
//! knows nothing about keys, files or folders: only [`BlobPath`]s and bytes.
//! It deliberately does not depend on `tcore-crypto` or `tcore-format`.
//!
//! # Public API
//!
//! - [`BlobStore`]: the provider-neutral, object-safe async trait (`Arc<dyn
//!   BlobStore>`). Stat, paged list, directories, delete (also pipelined in
//!   bulk), rename with or without replace, free space, optional remote
//!   SHA-256, pipelined small writes, and [`BlobWriter`] / [`BlobReader`]
//!   handles for streaming. [`Capabilities`] tell callers what a provider can
//!   do (remote hash, offset writes, atomic replace, …).
//! - [`StoreError`] with an [`ErrorClass`] that drives retry decisions.
//! - Providers: [`MemoryStore`] and [`LocalDirStore`] (tests and upper
//!   layers), [`sftp::SftpStore`] (Hetzner Storage Box over SFTP, port 23,
//!   with its connection pool and lanes).
//! - [`CancelToken`]: cancellation with the same semantics as the FFI token.
//! - `testing` (feature `test-support`): local `sshd` harness, TCP fault
//!   proxy and a fault-injecting store wrapper.
//!
//! # Lanes
//!
//! Every call names a [`Lane`]. Pooled providers keep interactive work
//! (browsing, thumbnails, metadata) on its own connection so bulk transfers
//! never delay it; stores without a pool ignore the lane.

#![forbid(unsafe_code)]

mod backoff;
mod cancel;
mod error;
mod local;
mod memory;
mod path;
mod registry;
mod store;
mod types;

pub mod sftp;

#[cfg(feature = "test-support")]
pub mod testing;

pub use backoff::{Backoff, jitter_fraction};
pub use cancel::CancelToken;
pub use error::{ErrorClass, StoreError, StoreResult};
pub use local::LocalDirStore;
pub use memory::{MemoryConfig, MemoryStore};
pub use path::BlobPath;
pub use store::{BlobReader, BlobStore, BlobWriter, delete_tree, list_all};
pub use types::{
    BlobStat, ByteRange, Capabilities, EntryKind, Lane, ListCursor, ListEntry, ListPage,
    PutManyOptions, RenameMode, Sha256Digest, SpaceInfo, WriteMode,
};

/// Re-exported so callers can name chunk and payload types without a direct dependency.
pub use bytes::Bytes;
