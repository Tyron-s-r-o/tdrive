//! Hashes clients use to verify the op log.
//!
//! ```text
//! payload_hash(p) = SHA-256(p)                     p = the sealed op as stored by the server
//! C_0             = SHA-256("tdrive-chain-v1" ‖ account_id)
//! C_n             = SHA-256(C_{n-1} ‖ n (u64 little-endian) ‖ client_op_id ‖ SHA-256(p_n))
//! ```
//!
//! `payload_hash` is the value the server stores for idempotency and the value an op records
//! as `prev_device_op_hash` of its device's previous op. The little-endian `n` is
//! what the server and all clients use; it is the only little-endian integer of the format.

use tcore_crypto::{AccountId, OpId, hash};

/// Length of a chain hash.
pub const CHAIN_HASH_LEN: usize = 32;

/// SHA-256 of a sealed op.
#[must_use]
pub fn payload_hash(payload: &[u8]) -> [u8; CHAIN_HASH_LEN] {
    hash::sha256(&[payload])
}

/// `C_0` of an account's log.
#[must_use]
pub fn genesis(account: &AccountId) -> [u8; CHAIN_HASH_LEN] {
    hash::sha256(&[b"tdrive-chain-v1", account.as_bytes()])
}

/// `C_n` from `C_{n-1}` and op `n`.
#[must_use]
pub fn next(
    previous: &[u8; CHAIN_HASH_LEN],
    seq: u64,
    op: &OpId,
    payload: &[u8],
) -> [u8; CHAIN_HASH_LEN] {
    hash::sha256(&[previous, &seq.to_le_bytes(), op.as_bytes(), &payload_hash(payload)])
}
// SPDX-License-Identifier: Apache-2.0
