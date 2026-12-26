//! `tcore-share` as a WebAssembly module for the share viewer (`server/share-viewer/`).
//!
//! The module has **no imports** (no wasm-bindgen, no JavaScript glue): the viewer instantiates
//! it with an empty import object and calls raw C-ABI exports over linear memory. The format
//! code is the same crate the apps' core runs, so the browser does not carry a second
//! implementation of XChaCha20-Poly1305, HKDF, Ed25519 or the manifest rules.
//!
//! - [`api`]: the operations in safe Rust (also what the native tests exercise);
//! - [`ffi`]: the exports — the only `unsafe` code, pointer/length to slice and back.
//!
//! Build: `make share-wasm` (writes `server/share-viewer/wasm/tshare.wasm` and its SHA-256 and
//! fails if the module lists any import).

pub mod api;
pub mod ffi;

#[cfg(test)]
mod tests;
// SPDX-License-Identifier: Apache-2.0
