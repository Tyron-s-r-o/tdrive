// SPDX-License-Identifier: Apache-2.0
//! UniFFI facade of `tcore`.
//!
//! # Responsibility
//!
//! The only crate the native apps link against. It re-exposes the core as a
//! small, stable, app-shaped API and is built as a `staticlib` (Apple
//! `XCFramework`, input of binding generation) and a `cdylib` (Android and
//! Windows later). It also owns the core's async runtime. Bindings are
//! generated with the workspace's own `uniffi-bindgen` for Swift now, Kotlin
//! and C# later.
//!
//! # Public API intent
//!
//! Coarse-grained objects (account profile, file browser, transfer queue) with
//! foreign traits for change and progress notifications. Internal types of the
//! other crates do not leak through; every exported type is defined or wrapped
//! here. Swift 6 strict-concurrency facades live on the Swift side.
//!
//! # Conventions
//!
//! - Every exported `async fn` runs its body through `runtime::spawn`, on the
//!   core's single Tokio runtime.
//! - Long-running calls take a [`CancelToken`] as their last argument and fail
//!   with their error enum's `Cancelled` variant.
//! - Errors are enums deriving `uniffi::Error`; errors that foreign callbacks
//!   can return implement `From<uniffi::UnexpectedUniFFICallbackError>`.
//!   Exports that do real work return `Result`, so a panic reaches Swift as an
//!   error instead of crashing the app.
//! - Callbacks into the app are foreign traits (`#[uniffi::export(foreign)]`),
//!   not the deprecated callback interfaces.
//!
//! # Surface
//!
//! - [`drive`]: [`drive::DriveProfile`] (account, storage, photo gateway, tree, files,
//!   transfers, thumbnails, status) with its streams and file reader, generated from
//!   `tcore-app`; the keychain is the foreign trait [`drive::SecretStore`];
//!   [`drive::parse_gateway_upload_result`] for the photo-upload extension.
//! - [`diagnostics`]: Argon2id cost and SFTP throughput for a test app on a device.
//! - [`core_version`], [`format_version`].

// Linked so that every core crate is cross-compiled for every app target.
use tcore_crypto as _;
use tcore_meta as _;
use tcore_store as _;
use tcore_sync as _;
use tcore_transfer as _;

#[cfg(target_os = "android")]
mod android;
mod cancel;
pub mod diagnostics;
pub mod drive;
mod runtime;

pub use cancel::CancelToken;

uniffi::setup_scaffolding!();

/// Version of the core library, e.g. `"0.0.0"`.
#[uniffi::export]
#[must_use]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Version of the storage format this build reads and writes.
#[uniffi::export]
#[must_use]
pub fn format_version() -> u32 {
    tcore_format::FORMAT_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_version_matches_the_package() {
        assert_eq!(core_version(), env!("CARGO_PKG_VERSION"));
        assert!(!core_version().is_empty());
    }

    #[test]
    fn format_version_comes_from_the_format_crate() {
        assert_eq!(format_version(), tcore_format::FORMAT_VERSION);
    }
}
