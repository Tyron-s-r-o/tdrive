// SPDX-License-Identifier: Apache-2.0
//! Metadata for tDrive / tPhotos: the operation schema, the deterministic tree rules, op-log
//! verification and the local SQLite database.
//!
//! # Responsibility
//!
//! - [`op`]: every change to the tree is a [`TreeOp`] inside an [`OpRecord`] (schema v1, a
//!   canonical binary encoding, [`codec`]), sealed with the `tcore-format` envelope
//!   ([`sealed::seal_op`]). The server only orders sealed ops.
//! - [`mod@apply`]: the one deterministic function every device applies the verified log with.
//!   Rules and the tree model: `docs/format/META-MODEL.md`.
//! - [`verify`]: the client side of the threat model: chain hash, device
//!   counters, causal bases, own ops, head and checkpoint checks; fail closed.
//! - [`sealed`]: checkpoints with blob leases (`meta/heads/<device>`) and snapshots
//!   (`meta/snapshot-<seq>-<object id>`) in the `tcore-format` format.
//! - [`db`]: the local database (SQLite, bundled): remote tree, local view overlay,
//!   verification state, outbox, uploads, leases, cache, the transfer queue.
//!
//! Nothing here talks to the network or to storage; `tcore-sync` drives it.

#![forbid(unsafe_code)]

pub mod apply;
pub mod codec;
#[cfg(feature = "db")]
pub mod db;
pub mod ids;
pub mod name;
pub mod op;
pub mod overlay;
pub mod photo;
pub mod sealed;
pub mod tree;
pub mod verify;

mod error;

pub use apply::{ApplyCtx, ApplyReport, NoOpReason, Outcome, apply};
pub use error::{MetaError, MetaResult};
pub use ids::{NodeId, PENDING_SEQ, Stamp};
pub use op::{Content, OpHeader, OpRecord, SegmentRef, TreeOp, Version, WrappedFileKey};
pub use tree::{MemTree, Node, NodeKind, Tomb, TrashMark, TreeRead, TreeWrite, VersionRec};
pub use verify::{RemoteOp, VerifyError};
