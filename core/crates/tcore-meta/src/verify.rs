// SPDX-License-Identifier: Apache-2.0
//! Client-side verification of the op log. The server is not trusted:
//! every check that fails is a typed, fail-closed [`VerifyError`]. The engine stops applying
//! remote operations, persists the error and needs an explicit user decision to continue.
//!
//! Checks per fetched op, in order:
//!
//! 1. **Contiguity**: `seq = applied + 1` ([`VerifyError::Gap`], [`VerifyError::UnexpectedSeq`]).
//! 2. **Authenticity**: AEAD under the metadata key with AAD = account ‖ outer device ‖ outer op
//!    id ([`VerifyError::Forged`]); then the plaintext must decode ([`VerifyError::Malformed`],
//!    [`VerifyError::UnsupportedSchema`]).
//! 3. **Header**: inner account and device equal the expected / outer values.
//! 4. **Device chain**: `counter = last + 1` and `prev_hash = H(previous op of that device)`;
//!    an exact duplicate of a known op is ignored (a stale retry after server compaction), a
//!    different op under a known counter is equivocation ([`VerifyError::DeviceFork`]), an
//!    unknown older counter is a replay ([`VerifyError::Replay`]), a skipped counter is
//!    withholding ([`VerifyError::DeviceGap`]).
//! 5. **Causal base**: `base_seq < seq` and `base_chain = C_base_seq` (the author saw the same
//!    history) — [`VerifyError::BaseChainMismatch`]. Bases older than the oldest chain hash this
//!    device holds (it bootstrapped from a snapshot) cannot be checked; they are accepted and
//!    counted (documented gap).
//! 6. **Own ops**: an op of this device must be one it sealed, with the same id and payload,
//!    at the seq the server acknowledged ([`VerifyError::OwnOpMismatch`]); an own op this
//!    device has no record of means its local state was restored from an older copy
//!    ([`VerifyError::LocalStateRolledBack`]).
//! 7. **Chain**: `C_seq = H(C_{seq−1} ‖ seq_le ‖ op_id ‖ H(payload))`.
//!
//! Head and checkpoint checks ([`check_head`], `check_checkpoint`) detect rollback,
//! freezing and forks that no op crosses.

use std::fmt;

use tcore_crypto::{AccountId, DeviceId, MetadataKey, OpId};
use tcore_format::envelope::{self, ObjectContext};
use tcore_format::oplog;

use crate::codec::CodecError;
use crate::error::{MetaError, MetaResult};
use crate::op::{Hash32, OpRecord};

/// A verification failure. Every variant halts remote application for the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VerifyError {
    /// The server skipped sequence numbers (withholding or unexpected compaction).
    Gap {
        /// Sequence expected next.
        expected: u64,
        /// Sequence received.
        got: u64,
    },
    /// The server sent a sequence number at or below what was already applied.
    UnexpectedSeq {
        /// Sequence expected next.
        expected: u64,
        /// Sequence received.
        got: u64,
    },
    /// The payload failed authentication (forged, tampered, or re-attributed op).
    Forged {
        /// Position.
        seq: u64,
    },
    /// An authentic payload that does not decode.
    Malformed {
        /// Position.
        seq: u64,
    },
    /// An authentic payload of a newer schema: this build must be updated.
    UnsupportedSchema {
        /// Position.
        seq: u64,
        /// Schema found.
        schema: u8,
    },
    /// The op belongs to another account.
    AccountMismatch {
        /// Position.
        seq: u64,
    },
    /// The inner device id differs from the outer one.
    DeviceMismatch {
        /// Position.
        seq: u64,
    },
    /// A device's counter skipped values: one of its ops was withheld.
    DeviceGap {
        /// Position.
        seq: u64,
        /// The device.
        device: DeviceId,
        /// Counter expected.
        expected: u64,
        /// Counter received.
        got: u64,
    },
    /// Two different ops under one device counter, or a broken `prev_hash` link: the server
    /// showed different histories (equivocation / fork).
    DeviceFork {
        /// Position.
        seq: u64,
        /// The device.
        device: DeviceId,
        /// The counter.
        counter: u64,
    },
    /// An older op of a device re-inserted at a new position that cannot be matched against
    /// the history this device holds.
    Replay {
        /// Position.
        seq: u64,
        /// The device.
        device: DeviceId,
        /// The counter.
        counter: u64,
    },
    /// `base_seq` is not below the op's position.
    BaseInvalid {
        /// Position.
        seq: u64,
    },
    /// The author's chain hash at its base differs from this device's: the server showed the
    /// author a different history (fork).
    BaseChainMismatch {
        /// Position.
        seq: u64,
        /// The base.
        base_seq: u64,
    },
    /// An own op is not what this device sealed, or not at the acknowledged position.
    OwnOpMismatch {
        /// Position.
        seq: u64,
        /// The own counter.
        counter: u64,
    },
    /// The log or the box holds own ops or checkpoints this device has no record of: its local
    /// state was restored from an older copy. Continuing would reuse device counters.
    LocalStateRolledBack {
        /// The highest own counter seen elsewhere.
        counter: u64,
    },
    /// The server reported a head or compaction point below what this device has verified.
    HeadRollback {
        /// Head reported.
        reported: u64,
        /// Head verified here.
        verified: u64,
    },
    /// A device checkpoint on the box shows a position the server does not serve
    /// (freezing, withholding or rollback).
    Withheld {
        /// Device whose checkpoint is ahead.
        device: DeviceId,
        /// Position in the checkpoint.
        checkpoint_seq: u64,
        /// Server head.
        server_head: u64,
    },
    /// A device checkpoint's chain hash differs from this device's at the same position
    /// (fork without crossing ops).
    CheckpointFork {
        /// Device.
        device: DeviceId,
        /// Position.
        seq: u64,
    },
    /// A device checkpoint went backwards (the box served an older file).
    CheckpointRollback {
        /// Device.
        device: DeviceId,
    },
    /// A checkpoint failed authentication or decoding, or names another account/device.
    CheckpointInvalid {
        /// Device.
        device: DeviceId,
    },
    /// The server acknowledged an own op at a position that contradicts verified history.
    AckInvalid {
        /// Position acknowledged.
        seq: u64,
    },
    /// A snapshot failed authentication or does not match the expected account / position.
    SnapshotInvalid {
        /// Position claimed.
        seq: u64,
    },
    /// The server answered something its protocol does not allow (the API client's checks:
    /// malformed or inconsistent pages, a head or version going backwards, an answer that does
    /// not match the request). Fail closed like every other verification failure.
    ServerViolation,
    /// A snapshot cannot be linked to what this device has verified: it does not attest this
    /// device's chain hash at its applied position, or a pending checkpoint commitment it
    /// covers. Importing it could silently move the device onto another
    /// history.
    SnapshotUnverifiable {
        /// The snapshot's position.
        seq: u64,
    },
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gap { expected, got } => {
                write!(f, "gap in the log: expected {expected}, got {got}")
            }
            Self::UnexpectedSeq { expected, got } => {
                write!(f, "unexpected position {got} (expected {expected})")
            }
            Self::Forged { seq } => write!(f, "op {seq} failed authentication"),
            Self::Malformed { seq } => write!(f, "op {seq} is malformed"),
            Self::UnsupportedSchema { seq, schema } => {
                write!(f, "op {seq} uses schema {schema}; update the app")
            }
            Self::AccountMismatch { seq } => write!(f, "op {seq} belongs to another account"),
            Self::DeviceMismatch { seq } => {
                write!(f, "op {seq} was re-attributed to another device")
            }
            Self::DeviceGap { seq, expected, got, .. } => {
                write!(f, "op {seq}: device counter {got}, expected {expected} (withheld op)")
            }
            Self::DeviceFork { seq, counter, .. } => {
                write!(f, "op {seq}: two histories for device counter {counter}")
            }
            Self::Replay { seq, counter, .. } => {
                write!(f, "op {seq}: replay of device counter {counter}")
            }
            Self::BaseInvalid { seq } => write!(f, "op {seq}: base not before its position"),
            Self::BaseChainMismatch { seq, base_seq } => {
                write!(f, "op {seq}: author saw a different history at {base_seq} (fork)")
            }
            Self::OwnOpMismatch { seq, counter } => {
                write!(f, "op {seq}: own op {counter} does not match")
            }
            Self::LocalStateRolledBack { counter } => {
                write!(f, "local state is older than own op {counter} (restored from backup?)")
            }
            Self::HeadRollback { reported, verified } => {
                write!(f, "server head {reported} is below verified head {verified} (rollback)")
            }
            Self::Withheld { checkpoint_seq, server_head, .. } => {
                write!(f, "a device checkpoint is at {checkpoint_seq}, server serves {server_head}")
            }
            Self::CheckpointFork { seq, .. } => {
                write!(f, "a device checkpoint disagrees at {seq} (fork)")
            }
            Self::CheckpointRollback { .. } => f.write_str("a device checkpoint went backwards"),
            Self::CheckpointInvalid { .. } => f.write_str("a device checkpoint is invalid"),
            Self::AckInvalid { seq } => {
                write!(f, "server acknowledged an op at impossible position {seq}")
            }
            Self::SnapshotInvalid { seq } => write!(f, "snapshot {seq} is invalid"),
            Self::ServerViolation => f.write_str("the server broke its protocol"),
            Self::SnapshotUnverifiable { seq } => {
                write!(f, "snapshot {seq} cannot be linked to the verified history")
            }
        }
    }
}

impl std::error::Error for VerifyError {}

impl VerifyError {
    /// Stable code (persisted, shown to support, matched by tests).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Gap { .. } => "gap",
            Self::UnexpectedSeq { .. } => "unexpected_seq",
            Self::Forged { .. } => "forged",
            Self::Malformed { .. } => "malformed",
            Self::UnsupportedSchema { .. } => "unsupported_schema",
            Self::AccountMismatch { .. } => "account_mismatch",
            Self::DeviceMismatch { .. } => "device_mismatch",
            Self::DeviceGap { .. } => "device_gap",
            Self::DeviceFork { .. } => "device_fork",
            Self::Replay { .. } => "replay",
            Self::BaseInvalid { .. } => "base_invalid",
            Self::BaseChainMismatch { .. } => "base_chain_mismatch",
            Self::OwnOpMismatch { .. } => "own_op_mismatch",
            Self::LocalStateRolledBack { .. } => "local_state_rolled_back",
            Self::HeadRollback { .. } => "head_rollback",
            Self::Withheld { .. } => "withheld",
            Self::CheckpointFork { .. } => "checkpoint_fork",
            Self::CheckpointRollback { .. } => "checkpoint_rollback",
            Self::CheckpointInvalid { .. } => "checkpoint_invalid",
            Self::AckInvalid { .. } => "ack_invalid",
            Self::SnapshotInvalid { .. } => "snapshot_invalid",
            Self::ServerViolation => "server_violation",
            Self::SnapshotUnverifiable { .. } => "snapshot_unverifiable",
        }
    }
}

/// An op as the server delivers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteOp {
    /// Server-assigned position.
    pub seq: u64,
    /// Outer device id (from the server's session).
    pub device: DeviceId,
    /// Outer `client_op_id`.
    pub op_id: OpId,
    /// Sealed payload.
    pub payload: Vec<u8>,
}

/// What a device's chain looks like after its latest op.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceChain {
    /// Last counter seen.
    pub counter: u64,
    /// `payload_hash` of that op.
    pub last_hash: Hash32,
}

/// An own op this device sealed and has not seen confirmed yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnSealed {
    /// Its `client_op_id`.
    pub op_id: OpId,
    /// Its `payload_hash`.
    pub payload_hash: Hash32,
    /// The position the server acknowledged, once known.
    pub acked_seq: Option<u64>,
}

/// The verification state a check needs to read.
pub trait ChainView {
    /// `C_seq`, if this device holds it (`C_0` is the genesis).
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn chain_hash(&self, seq: u64) -> MetaResult<Option<Hash32>>;

    /// Lowest position whose chain hash this device holds.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn chain_floor(&self) -> MetaResult<u64>;

    /// A device's chain.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn device_chain(&self, device: DeviceId) -> MetaResult<Option<DeviceChain>>;

    /// `payload_hash` of a device's op by counter, if remembered.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn device_op_hash(&self, device: DeviceId, counter: u64) -> MetaResult<Option<Hash32>>;

    /// An own sealed, unconfirmed op by counter.
    ///
    /// # Errors
    ///
    /// Storage failures.
    fn own_sealed(&self, counter: u64) -> MetaResult<Option<OwnSealed>>;
}

/// Static facts of the verifying device.
#[derive(Debug, Clone, Copy)]
pub struct VerifyContext<'a> {
    /// Account.
    pub account: AccountId,
    /// This device.
    pub device: DeviceId,
    /// Metadata key.
    pub key: &'a MetadataKey,
    /// Highest position applied and verified.
    pub applied_seq: u64,
    /// `C_applied_seq`.
    pub chain: Hash32,
}

/// A verified op, ready to apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOp {
    /// Position.
    pub seq: u64,
    /// The `client_op_id`.
    pub op_id: OpId,
    /// `payload_hash`.
    pub payload_hash: Hash32,
    /// `C_seq`.
    pub chain: Hash32,
    /// The decoded record.
    pub record: OpRecord,
    /// An exact duplicate of an op applied before: chained, not applied again.
    pub duplicate: bool,
    /// Its base could not be checked (older than this device's chain history).
    pub base_unverified: bool,
    /// It is one of this device's own ops.
    pub own: bool,
}

/// Verifies the next op. Pure: the caller records the result (chain hash, device chain,
/// own-op confirmation) and applies it.
///
/// # Errors
///
/// [`MetaError::Verify`] for any failed check; storage failures.
pub fn verify_next<V: ChainView + ?Sized>(
    view: &V,
    ctx: &VerifyContext<'_>,
    op: &RemoteOp,
) -> MetaResult<VerifiedOp> {
    let fail = |e: VerifyError| Err(MetaError::Verify(e));
    let expected = ctx.applied_seq + 1;
    if op.seq > expected {
        return fail(VerifyError::Gap { expected, got: op.seq });
    }
    if op.seq < expected {
        return fail(VerifyError::UnexpectedSeq { expected, got: op.seq });
    }
    let seq = op.seq;
    let context = ObjectContext::Op { account: ctx.account, device: op.device, op: op.op_id };
    let Ok(plain) = envelope::open(ctx.key, &context, &op.payload) else {
        return fail(VerifyError::Forged { seq });
    };
    let record = match OpRecord::decode(&plain) {
        Ok(r) => r,
        Err(CodecError::UnsupportedSchema(schema)) => {
            return fail(VerifyError::UnsupportedSchema { seq, schema });
        }
        Err(_) => return fail(VerifyError::Malformed { seq }),
    };
    let h = &record.header;
    if h.account != ctx.account {
        return fail(VerifyError::AccountMismatch { seq });
    }
    if h.device != op.device {
        return fail(VerifyError::DeviceMismatch { seq });
    }
    let payload_hash = oplog::payload_hash(&op.payload);
    let chain = oplog::next(&ctx.chain, seq, &op.op_id, &op.payload);
    let own = h.device == ctx.device;
    let dc = view.device_chain(h.device)?;
    let next_counter = dc.map_or(1, |d| d.counter + 1);
    if h.counter < next_counter {
        return match view.device_op_hash(h.device, h.counter)? {
            Some(known) if known == payload_hash => Ok(VerifiedOp {
                seq,
                op_id: op.op_id,
                payload_hash,
                chain,
                record,
                duplicate: true,
                base_unverified: false,
                own,
            }),
            Some(_) => fail(VerifyError::DeviceFork { seq, device: h.device, counter: h.counter }),
            None => fail(VerifyError::Replay { seq, device: h.device, counter: h.counter }),
        };
    }
    if h.counter > next_counter {
        return fail(VerifyError::DeviceGap {
            seq,
            device: h.device,
            expected: next_counter,
            got: h.counter,
        });
    }
    let prev = dc.map_or([0u8; 32], |d| d.last_hash);
    if h.prev_hash != prev {
        return fail(VerifyError::DeviceFork { seq, device: h.device, counter: h.counter });
    }
    if h.base_seq >= seq {
        return fail(VerifyError::BaseInvalid { seq });
    }
    let mut base_unverified = false;
    if h.base_seq >= view.chain_floor()? {
        match view.chain_hash(h.base_seq)? {
            Some(c) if c == h.base_chain => {}
            Some(_) => return fail(VerifyError::BaseChainMismatch { seq, base_seq: h.base_seq }),
            None => base_unverified = true,
        }
    } else {
        base_unverified = true;
    }
    if own {
        match view.own_sealed(h.counter)? {
            Some(o)
                if o.op_id == op.op_id
                    && o.payload_hash == payload_hash
                    && o.acked_seq.is_none_or(|s| s == seq) => {}
            Some(_) => return fail(VerifyError::OwnOpMismatch { seq, counter: h.counter }),
            None => return fail(VerifyError::LocalStateRolledBack { counter: h.counter }),
        }
    }
    Ok(VerifiedOp {
        seq,
        op_id: op.op_id,
        payload_hash,
        chain,
        record,
        duplicate: false,
        base_unverified,
        own,
    })
}

/// Checks a head (and compaction point) reported by the server against the verified head.
///
/// # Errors
///
/// [`VerifyError::HeadRollback`].
pub const fn check_head(
    reported_head: u64,
    compacted_through: u64,
    verified: u64,
) -> Result<(), VerifyError> {
    if reported_head < verified {
        return Err(VerifyError::HeadRollback { reported: reported_head, verified });
    }
    if compacted_through > reported_head {
        return Err(VerifyError::HeadRollback {
            reported: reported_head,
            verified: compacted_through,
        });
    }
    Ok(())
}
