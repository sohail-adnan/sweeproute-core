//! Declared effects (clause CORE-17): what a unit of work needs from
//! the outside world, and how it can fail, stated in its types.
//!
//! Core stays pure: nothing here performs IO, reads a clock, or opens
//! a socket. These are capability traits (ports) that adapters in the
//! node/cloud repos implement, and that tests replace with fakes. A
//! unit of work declares its needs with [`DeclaredEffects::NEEDS`] and
//! its failure modes with [`DeclaredEffects::FAILS`], so a reviewer
//! can see every side effect from the signature instead of hunting
//! for hidden globals. Pure logic declares [`Pure`]: no needs, no
//! failure modes.
//!
//! The hidden-effect gate (`scripts/check_no_hidden_effects.py`)
//! fails the build if core source reaches for filesystem, network,
//! process, environment or clock APIs directly, so the only way to
//! touch the outside world from core-shaped code is through a port
//! like these, implemented outside core.

use alloc::vec::Vec;

/// One kind of outside-world capability a unit of work may need.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Effect {
    /// Reading chain state (block height, balances, receipts).
    Chain,
    /// Reading or writing durable storage.
    Database,
    /// Reading the current time.
    Clock,
    /// Delivering an outbound webhook.
    Webhook,
}

impl Effect {
    /// Stable lowercase name, for logs and configuration text.
    pub const fn name(self) -> &'static str {
        match self {
            Effect::Chain => "chain",
            Effect::Database => "database",
            Effect::Clock => "clock",
            Effect::Webhook => "webhook",
        }
    }
}

/// Typed declaration of a unit of work's effects.
///
/// `NEEDS` lists every capability the work requires; `FAILS` names
/// every way it can fail, one short label per failure mode. Both are
/// part of the type, so adding an effect is a visible, reviewable
/// change to the declaration, never a hidden call.
pub trait DeclaredEffects {
    /// Every outside-world capability this work needs.
    const NEEDS: &'static [Effect];
    /// Every named way this work can fail.
    const FAILS: &'static [&'static str];

    /// Whether this work declares a need for `effect`.
    fn needs(effect: Effect) -> bool {
        Self::NEEDS.contains(&effect)
    }
}

/// Marker for pure work: no needs, no failure modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pure;

impl DeclaredEffects for Pure {
    const NEEDS: &'static [Effect] = &[];
    const FAILS: &'static [&'static str] = &[];
}

/// Capability: read the current time. Adapters own the real clock;
/// core code receives timestamps through this port or as arguments.
pub trait ClockPort {
    /// Adapter-specific failure type.
    type Error;
    /// Current Unix time in seconds.
    fn now_unix_seconds(&self) -> Result<u64, Self::Error>;
}

/// Capability: read chain state. Read-only by design; submitting
/// transactions stays in adapters, never behind a core port.
pub trait ChainPort {
    /// Adapter-specific failure type.
    type Error;
    /// Latest block number for `chain_id`.
    fn block_number(&self, chain_id: u64) -> Result<u64, Self::Error>;
}

/// Capability: durable key/value storage.
///
/// Methods take `&self` so adapters choose their own interior
/// mutability (connection pool, lock, or test fake) instead of core
/// dictating ownership.
pub trait DatabasePort {
    /// Adapter-specific failure type.
    type Error;
    /// Value stored under `key`, or `None` when absent.
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, Self::Error>;
    /// Store `value` under `key`, replacing any previous value.
    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), Self::Error>;
}

/// Capability: deliver one outbound webhook payload.
///
/// Signing and SSRF policy stay in the `webhook` and `ssrf` modules;
/// this port is only the delivery effect itself.
pub trait WebhookPort {
    /// Adapter-specific failure type.
    type Error;
    /// Deliver `payload` to `url` exactly once per call. Retries are
    /// the caller's declared policy, not hidden inside the port.
    fn deliver(&self, url: &str, payload: &[u8]) -> Result<(), Self::Error>;
}
