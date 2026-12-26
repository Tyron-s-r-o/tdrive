// SPDX-License-Identifier: Apache-2.0
//! Progress hooks of the engines.

/// Phase of one engine run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Phase {
    /// Bytes are moving.
    Transferring,
    /// All bytes are written; the remote copy is being checked.
    Verifying,
}

/// Receives progress from an engine. Called on the engine's task, in order;
/// implementations must return quickly and must not block.
pub trait EngineObserver: Send + Sync {
    /// `done` of `total` bytes are transferred (including a resumed prefix).
    fn on_bytes(&self, done: u64, total: u64);

    /// The engine entered `phase`.
    fn on_phase(&self, phase: Phase) {
        let _ = phase;
    }
}

/// An observer that ignores everything.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoObserver;

impl EngineObserver for NoObserver {
    fn on_bytes(&self, _done: u64, _total: u64) {}
}
