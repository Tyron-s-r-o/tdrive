// SPDX-License-Identifier: Apache-2.0
//! Sync engine for tDrive / tPhotos.
//!
//! # Responsibility
//!
//! Keeps one account profile converged with the server-ordered, client-verified op log:
//!
//! - [`Engine`]: a deterministic state machine without I/O. Inputs are local intents
//!   ([`Intent`]) and results of earlier actions ([`Input`]); outputs are [`Action`]s (fetch,
//!   submit, upload, checkpoint, snapshot, garbage collection). Remote ops are verified
//!   (`tcore_meta::verify`) and applied with the deterministic rules (`tcore_meta::apply`);
//!   local intents wait in the outbox and are shown through the local view.
//! - [`driver`]: runs an engine on the core's Tokio runtime against an [`OpLogTransport`]
//!   (implemented by `tcore-api`) and a `tcore_store::BlobStore`, honours the `CancelToken`
//!   convention and reports through [`driver::SyncObserver`].
//! - [`transport`]: the narrow server interface and an honest in-memory server.
//!
//! The model and its rules: `docs/format/META-MODEL.md`.

#![forbid(unsafe_code)]

pub mod driver;
pub mod engine;
pub mod spec;
pub mod transport;

pub use engine::Engine;
pub use spec::{
    Accepted, Action, CHANGED, CONTENT_DIGEST_ATTR, DELETION_PAUSED, DRIVE_COLLECTION,
    EngineConfig, EngineError, EngineKeys, FileContent, Input, Intent, ListedBlob, ListedPage,
    Phase, ReplaceFile, SegmentSpec, Status, StorageFailure, UPLOAD_HELD, UploadSource,
    decode_content_digest, encode_content_digest, name_taken_in, name_taken_reason, pin_source,
};
pub use transport::{
    FetchResult, HeadInfo, MemoryTransport, OpLogTransport, OpsPage, OutgoingOp, SnapshotRef,
    SubmitAck, SubmitResponse, TransportError,
};
