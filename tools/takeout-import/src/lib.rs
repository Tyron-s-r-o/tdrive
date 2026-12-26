// SPDX-License-Identifier: Apache-2.0
//! Turns a Google Photos Takeout export into a clean, deduplicated import plan.
//!
//! ```no_run
//! use takeout_import::{Scanner, source::discover};
//! let found = discover(&["/path/to/takeout-20240101T000000Z-001.zip".into()]).unwrap();
//! let out = Scanner::default().scan_simple(found.archives, None).unwrap();
//! println!("{} items", out.plan.stats.items_found);
//! ```
//!
//! The pipeline: [`source`] lists the entries of ZIP parts and directories as
//! one logical tree; the sweep hashes every media file once (SHA-256, streaming)
//! and parses every JSON file; matching pairs sidecars, edits and Live Photo
//! halves per logical folder; resolution merges identical content into
//! [`plan::Item`]s with album memberships and resolved metadata. Nothing is
//! extracted to disk and inputs are never modified.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod datetime;
pub mod error;
#[cfg(feature = "fixture")]
pub mod fixture;
pub mod hooks;
pub mod locale;
mod matching;
pub mod names;
pub mod plan;
mod resolve;
pub mod scan;
pub mod sidecar;
pub mod source;
pub mod state;
mod tree;

pub use error::{ArchiveError, Error, Result};
pub use hooks::{
    EmbeddedMetadata, EmbeddedReader, Fingerprinter, NoEmbedded, NoHooks, Progress, ScanHooks,
};
pub use plan::Plan;
pub use scan::{ScanOptions, ScanOutput, Scanner, add_unsupported_inputs};
pub use state::State;
