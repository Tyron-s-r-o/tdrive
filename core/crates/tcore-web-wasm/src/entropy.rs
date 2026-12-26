// SPDX-License-Identifier: Apache-2.0
//! Randomness without imports.
//!
//! The module imports nothing, so it cannot call `crypto.getRandomValues` itself. The worker
//! puts fresh bytes from `crypto.getRandomValues` into a pool (`entropy_add`) right before every
//! call that draws randomness; [`Pool`] hands them out once each and fails closed when the pool
//! is empty. Bytes are zeroised as they are consumed. On wasm32, getrandom's `custom` source is
//! registered to fail (see `ffi`), so nothing can reach a weak or missing source by accident.

use tcore_crypto::CryptoError;
use tcore_crypto::rng::SecureRandom;
use zeroize::Zeroize;

/// Most bytes the pool holds; `entropy_add` beyond it is refused.
pub const POOL_MAX: usize = 4096;

/// A pool of caller-supplied random bytes, each used once.
#[derive(Default)]
pub struct Pool {
    bytes: Vec<u8>,
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool").field("len", &self.bytes.len()).finish()
    }
}

impl Pool {
    /// An empty pool.
    #[must_use]
    pub const fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    /// Adds bytes; `false` if the pool would exceed [`POOL_MAX`].
    pub fn add(&mut self, bytes: &[u8]) -> bool {
        if self.bytes.len() + bytes.len() > POOL_MAX {
            return false;
        }
        self.bytes.extend_from_slice(bytes);
        true
    }

    /// Bytes available.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the pool is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Zeroises and empties the pool.
    pub fn clear(&mut self) {
        self.bytes.zeroize();
        self.bytes.clear();
    }
}

impl SecureRandom for Pool {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), CryptoError> {
        if dest.len() > self.bytes.len() {
            return Err(CryptoError::RandomSource);
        }
        let start = self.bytes.len() - dest.len();
        dest.copy_from_slice(&self.bytes[start..]);
        self.bytes[start..].zeroize();
        self.bytes.truncate(start);
        Ok(())
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}
