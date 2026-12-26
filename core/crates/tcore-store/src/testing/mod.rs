// SPDX-License-Identifier: Apache-2.0
//! Test support (feature `test-support`): never part of an app build.
//!
//! - [`LocalSshd`]: a throwaway OpenSSH server run as the current user on a
//!   random localhost port with temporary keys (no system settings touched,
//!   no root). [`LocalSshd::start`] returns `Err(reason)` when it cannot run;
//!   tests print the reason and skip instead of failing.
//! - [`FaultProxy`]: a TCP proxy that can refuse new connections, cap them,
//!   cut every connection (also after N bytes) or stall them silently.
//! - [`FaultyStore`]: wraps any [`BlobStore`](crate::BlobStore) and injects
//!   lost connections, refusals, short writes and wrong remote hashes.
//! - [`pattern`]: deterministic, position-addressable test bytes.

mod data;
mod faulty;
mod proxy;
mod sshd;

pub use data::{pattern, pattern_into};
pub use faulty::{Faults, FaultyStore};
pub use proxy::FaultProxy;
pub use sshd::LocalSshd;

/// Prints a skip notice for a test that needs an unavailable facility.
pub fn skip(test: &str, reason: &str) {
    eprintln!("SKIPPED {test}: {reason}");
}
