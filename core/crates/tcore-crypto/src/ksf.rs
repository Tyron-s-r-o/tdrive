//! Argon2id parameters of the OPAQUE key-stretching function.
//!
//! Argon2id runs only inside OPAQUE, which the authentication code links through
//! `opaque-ke`'s `argon2` feature (the `RustCrypto` `argon2` crate); this crate does not link
//! it. What is fixed here is the client-side policy: parameters come from a hard-coded suite id, never
//! from the server, and are bounded so a malicious server cannot make the client allocate
//! without limit (a finding in the published audit of Ente).
//!
//! The KSF runs in the app at login, never in an extension (an iOS extension has about
//! 20 MB of memory; 256 MiB of Argon2 memory would not fit). Extensions read the unwrapped
//! master key from the shared keychain.

/// OPAQUE key-exchange context of suite 1 (`ClientLoginFinishParameters` context).
pub const AKE_CONTEXT: &[u8] = b"tdrive/v1";
/// Salt the KSF uses: OPAQUE has none (the OPRF output is already unique per user and
/// server); `opaque-ke` 4.0.1 passes 16 zero bytes to Argon2id.
pub const KSF_SALT: [u8; 16] = [0; 16];
/// Length of the KSF output and of the OPRF output it stretches (SHA-512, `Nh`).
pub const KSF_OUTPUT_LEN: usize = 64;

/// Argon2id v1.3 cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2idParams {
    /// Memory in KiB (`m`).
    pub memory_kib: u32,
    /// Passes (`t`).
    pub iterations: u32,
    /// Lanes (`p`).
    pub parallelism: u32,
}

/// Suite 1: m = 256 MiB, t = 3, p = 1 — part of format version 1. `export_key`, and so the
/// KEK, depends on these exact values, so they never change within suite 1. Pending the
/// benchmark on the oldest supported iPhone (target ≤ 1.5 s; 0.7 s on an M-series Mac); a
/// slower result leads to a suite 2.
pub const SUITE_1: Argon2idParams =
    Argon2idParams { memory_kib: 256 * 1024, iterations: 3, parallelism: 1 };

/// Lowest cost a client accepts for any suite (OWASP's Argon2id floor: 46 MiB, t = 1, raised
/// to 64 MiB, t = 2).
pub const MIN: Argon2idParams =
    Argon2idParams { memory_kib: 64 * 1024, iterations: 2, parallelism: 1 };

/// Highest cost a client accepts for any suite: caps memory at 1 GiB and time at 10 passes.
pub const MAX: Argon2idParams =
    Argon2idParams { memory_kib: 1024 * 1024, iterations: 10, parallelism: 4 };

/// Parameters of a suite id from `/v1/meta` or `login/start`, if this build knows the suite
/// and its cost is within [`MIN`]..=[`MAX`].
#[must_use]
pub fn suite(id: u32) -> Option<Argon2idParams> {
    let params = match id {
        1 => SUITE_1,
        _ => return None,
    };
    params.within_bounds().then_some(params)
}

impl Argon2idParams {
    /// Whether every parameter lies within [`MIN`]..=[`MAX`].
    #[must_use]
    pub const fn within_bounds(&self) -> bool {
        self.memory_kib >= MIN.memory_kib
            && self.memory_kib <= MAX.memory_kib
            && self.iterations >= MIN.iterations
            && self.iterations <= MAX.iterations
            && self.parallelism >= MIN.parallelism
            && self.parallelism <= MAX.parallelism
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_1_is_known_and_in_bounds() {
        assert_eq!(suite(1), Some(SUITE_1));
        assert_eq!(suite(0), None);
        assert_eq!(suite(2), None);
        assert!(!Argon2idParams { memory_kib: 4096, ..SUITE_1 }.within_bounds());
        assert!(!Argon2idParams { memory_kib: 4 * 1024 * 1024, ..SUITE_1 }.within_bounds());
    }

    /// Timing of suite 1 on this machine (phones are slower).
    /// Run with `cargo test -p tcore-crypto --release -- --ignored --nocapture ksf`.
    #[test]
    #[ignore = "benchmark; allocates 256 MiB"]
    fn suite_1_timing() {
        use argon2::{Algorithm, Argon2, ParamsBuilder, Version};
        let params = ParamsBuilder::new()
            .m_cost(SUITE_1.memory_kib)
            .t_cost(SUITE_1.iterations)
            .p_cost(SUITE_1.parallelism)
            .output_len(KSF_OUTPUT_LEN)
            .build()
            .unwrap();
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; KSF_OUTPUT_LEN];
        let start = std::time::Instant::now();
        argon.hash_password_into(&[7; KSF_OUTPUT_LEN], &KSF_SALT, &mut out).unwrap();
        println!("Argon2id suite 1: {:?}", start.elapsed());
    }
}
// SPDX-License-Identifier: Apache-2.0
