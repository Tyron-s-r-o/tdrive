// SPDX-License-Identifier: Apache-2.0
//! Workspace-local `uniffi-bindgen` binary.
//!
//! UniFFI requires the bindings generator to be the exact same version as the
//! `uniffi` crate the library was built with, so it is built from the workspace
//! instead of being installed globally. Used by `scripts/build-apple.sh`.

fn main() {
    uniffi::uniffi_bindgen_main();
}
