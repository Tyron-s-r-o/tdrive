//! Randomness.
//!
//! Every operation that needs random bytes takes a `&mut impl SecureRandom`. Production code
//! passes [`OsRandom`] (the operating system CSPRNG through `getrandom`: `getentropy` /
//! `CCRandomGenerateBytes` on Apple platforms). Tests and test-vector generators pass a
//! deterministic source, which makes every output of the format reproducible.

use crate::CryptoError;

/// A cryptographically secure source of random bytes.
pub trait SecureRandom {
    /// Fills `dest` with random bytes.
    ///
    /// # Errors
    ///
    /// [`CryptoError::RandomSource`] if no randomness is available.
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), CryptoError>;
}

/// The operating system CSPRNG.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRandom;

impl SecureRandom for OsRandom {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), CryptoError> {
        getrandom::getrandom(dest).map_err(|_| CryptoError::RandomSource)
    }
}

impl<R: SecureRandom + ?Sized> SecureRandom for &mut R {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), CryptoError> {
        (**self).fill(dest)
    }
}

/// Fills a fixed-size array from `rng`.
///
/// # Errors
///
/// [`CryptoError::RandomSource`] if the source fails.
pub fn random_array<const N: usize>(rng: &mut impl SecureRandom) -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    rng.fill(&mut out)?;
    Ok(out)
}

/// Deterministic sources for tests and test vectors. **Not secure.**
#[cfg(any(test, feature = "test-util"))]
pub mod testing {
    use std::collections::VecDeque;

    use super::SecureRandom;
    use crate::{CryptoError, hash};

    /// Expands a seed with SHA-256 in counter mode. Reproducible, not secure.
    #[derive(Debug, Clone)]
    pub struct DeterministicRandom {
        seed: Vec<u8>,
        counter: u64,
    }

    impl DeterministicRandom {
        /// A source whose output depends only on `seed`.
        #[must_use]
        pub fn new(seed: &[u8]) -> Self {
            Self { seed: seed.to_vec(), counter: 0 }
        }
    }

    impl SecureRandom for DeterministicRandom {
        fn fill(&mut self, dest: &mut [u8]) -> Result<(), CryptoError> {
            for chunk in dest.chunks_mut(32) {
                let block = hash::sha256(&[b"test-rng", &self.seed, &self.counter.to_be_bytes()]);
                self.counter += 1;
                chunk.copy_from_slice(&block[..chunk.len()]);
            }
            Ok(())
        }
    }

    /// Returns pre-recorded byte strings, one per `fill` call, in order. A call whose length
    /// differs from the next recorded value fails, so a test vector cannot silently consume
    /// its random inputs in a different order than documented.
    #[derive(Debug, Clone, Default)]
    pub struct ScriptedRandom {
        queue: VecDeque<Vec<u8>>,
    }

    impl ScriptedRandom {
        /// A source that will return `values` in order.
        #[must_use]
        pub fn new<I, V>(values: I) -> Self
        where
            I: IntoIterator<Item = V>,
            V: AsRef<[u8]>,
        {
            Self { queue: values.into_iter().map(|v| v.as_ref().to_vec()).collect() }
        }

        /// Number of values not consumed yet.
        #[must_use]
        pub fn remaining(&self) -> usize {
            self.queue.len()
        }
    }

    impl SecureRandom for ScriptedRandom {
        fn fill(&mut self, dest: &mut [u8]) -> Result<(), CryptoError> {
            match self.queue.pop_front() {
                Some(next) if next.len() == dest.len() => {
                    dest.copy_from_slice(&next);
                    Ok(())
                }
                _ => Err(CryptoError::RandomSource),
            }
        }
    }
}
// SPDX-License-Identifier: Apache-2.0
