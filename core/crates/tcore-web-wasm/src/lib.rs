// SPDX-License-Identifier: Apache-2.0
//! The web client's core as a WebAssembly module. The
//! web client itself (`server/web-app/`) is not part of this repository.
//!
//! Like `tcore-share-wasm` the module has **no imports** (no wasm-bindgen): a dedicated Worker
//! instantiates it with an empty import object and calls raw C-ABI exports over linear memory.
//! The Worker owns the instance, so the master key never reaches the page.
//!
//! - [`api`]: the operations in safe Rust (also what the native tests exercise);
//! - [`ffi`]: the exports — the only `unsafe` code;
//! - [`library`]: snapshot plus verified op replay into an in-memory tree; listings, timeline;
//! - [`content`]: plans and decryption of file versions, packed files and thumbnails;
//! - [`passkey`]: the master key wrapped under a passkey's PRF output (keys.md §7);
//! - [`pairing`]: the viewer side of QR pairing (primitives and QR codec);
//! - [`entropy`]: randomness supplied by the Worker, used once, failing closed.
//!
//! Build: `cargo build -p tcore-web-wasm --target wasm32-unknown-unknown --profile wasm`.

pub mod api;
pub mod content;
pub mod entropy;
pub mod ffi;
pub mod json;
pub mod library;
pub mod pairing;
pub mod passkey;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

#[cfg(test)]
mod tests;
