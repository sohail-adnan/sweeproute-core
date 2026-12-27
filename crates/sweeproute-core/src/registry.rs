//! Modular feature registry (clause CORE-13).
//!
//! This module is the single list of the optional modules in this crate.
//! Each optional module has one Cargo feature with the same name as the
//! module, and a module whose feature is off is not compiled and does
//! not pull its external dependencies into the build.
//!
//! The foundation modules `constants`, `errors` and `registry` are
//! always compiled, because every optional module depends on them and
//! they carry no optional dependency beyond `thiserror`.
//!
//! Runtime configuration follows one rule in both directions. It can
//! disable a compiled module, and it can never enable a module that was
//! not compiled in, because [`RuntimeModules::enable`] returns
//! [`CoreError::ModuleNotCompiled`] for an absent module and leaves it
//! disabled. Consumers must check [`RuntimeModules::is_enabled`] before
//! mounting a route, spawning a worker or running a migration for a
//! module, so a disabled module exposes no surface at all.

use crate::errors::CoreError;

/// One optional module in this crate.
///
/// The variant order is the registry order and never changes silently,
/// because consumers may persist the module name from configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Module {
    /// Fee quote mathematics, clause CORE-1.
    Fees,
    /// EVM salt, CREATE2, EIP-55 and ABI encoding, clause CORE-2.
    Evm,
    /// SSRF policy for outbound webhook targets, clause CORE-3.
    Ssrf,
    /// Webhook signing, verification and retry policy, clause CORE-4.
    Webhook,
    /// Merchant and invoice state vocabulary, clause CORE-5.
    State,
    /// Fixed-window rate-limit policy mathematics, clause CORE-8.
    RateLimit,
    /// Signed config, licence, heartbeat, catch-up, clause CORE-16.
    SignedConfig,
    /// Declared effects and capability ports, clause CORE-17.
    Effects,
}

/// Every optional module, listed exactly once.
pub const MODULES: [Module; 8] = [
    Module::Fees,
    Module::Evm,
    Module::Ssrf,
    Module::Webhook,
    Module::State,
    Module::RateLimit,
    Module::SignedConfig,
    Module::Effects,
];

impl Module {
    /// The module name, which is also its Cargo feature name and the
    /// name used in runtime configuration text.
    pub const fn name(self) -> &'static str {
        match self {
            Module::Fees => "fees",
            Module::Evm => "evm",
            Module::Ssrf => "ssrf",
            Module::Webhook => "webhook",
            Module::State => "state",
            Module::RateLimit => "ratelimit",
            Module::SignedConfig => "signedconfig",
            Module::Effects => "effects",
        }
    }

    /// The Cargo feature that compiles this module in.
    pub const fn feature(self) -> &'static str {
        self.name()
    }

    /// The contract clause that governs this module.
    pub const fn clause(self) -> &'static str {
        match self {
            Module::Fees => "CORE-1",
            Module::Evm => "CORE-2",
            Module::Ssrf => "CORE-3",
            Module::Webhook => "CORE-4",
            Module::State => "CORE-5",
            Module::RateLimit => "CORE-8",
            Module::SignedConfig => "CORE-16",
            Module::Effects => "CORE-17",
        }
    }

    /// The external crates this module needs.
    ///
    /// When the module feature is off, none of these crates may appear
    /// in the build on account of this module. The feature-matrix gate
    /// proves that exclusion with `cargo tree`.
    pub const fn dependencies(self) -> &'static [&'static str] {
        match self {
            Module::Fees => &[],
            Module::Evm => &["tiny-keccak", "hex"],
            Module::Ssrf => &[],
            Module::Webhook => &["hmac", "sha2", "subtle", "hex"],
            Module::State => &[],
            Module::RateLimit => &[],
            Module::SignedConfig => &["ed25519-dalek", "subtle"],
            Module::Effects => &[],
        }
    }

    /// Whether this module was compiled into the current build.
    pub const fn is_compiled(self) -> bool {
        match self {
            Module::Fees => cfg!(feature = "fees"),
            Module::Evm => cfg!(feature = "evm"),
            Module::Ssrf => cfg!(feature = "ssrf"),
            Module::Webhook => cfg!(feature = "webhook"),
            Module::State => cfg!(feature = "state"),
            Module::RateLimit => cfg!(feature = "ratelimit"),
            Module::SignedConfig => cfg!(feature = "signedconfig"),
            Module::Effects => cfg!(feature = "effects"),
        }
    }

    /// Parses a module name from configuration text.
    ///
    /// The match is exact and case-sensitive, and an unknown name is an
    /// error rather than a silent no-op, so a misspelled module in
    /// configuration fails closed at startup.
    pub fn from_name(name: &str) -> Result<Self, CoreError> {
        MODULES
            .iter()
            .copied()
            .find(|module| module.name() == name)
            .ok_or_else(|| CoreError::UnknownModule(alloc::string::String::from(name)))
    }

    const fn index(self) -> usize {
        match self {
            Module::Fees => 0,
            Module::Evm => 1,
            Module::Ssrf => 2,
            Module::Webhook => 3,
            Module::State => 4,
            Module::RateLimit => 5,
            Module::SignedConfig => 6,
            Module::Effects => 7,
        }
    }
}

/// Runtime enable and disable state for the optional modules.
///
/// A fresh value enables exactly the modules that were compiled in.
/// Disabling always works. Enabling an absent module always fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeModules {
    disabled: [bool; MODULES.len()],
}

impl Default for RuntimeModules {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeModules {
    /// A runtime state with every compiled module enabled.
    pub const fn new() -> Self {
        Self {
            disabled: [false; MODULES.len()],
        }
    }

    /// Whether the module is both compiled in and not disabled at
    /// runtime. Consumers mount routes and spawn workers only for
    /// modules where this returns true.
    pub const fn is_enabled(&self, module: Module) -> bool {
        module.is_compiled() && !self.disabled[module.index()]
    }

    /// Disables a module at runtime. This always succeeds, including
    /// for a module that was never compiled in, because disabling is
    /// the fail-closed direction.
    pub fn disable(&mut self, module: Module) {
        self.disabled[module.index()] = true;
    }

    /// Enables a module at runtime.
    ///
    /// This succeeds only when the module was compiled in. Runtime
    /// configuration can never enable an absent module, so an absent
    /// module returns [`CoreError::ModuleNotCompiled`] and stays
    /// disabled.
    pub fn enable(&mut self, module: Module) -> Result<(), CoreError> {
        if !module.is_compiled() {
            return Err(CoreError::ModuleNotCompiled(module.name()));
        }
        self.disabled[module.index()] = false;
        Ok(())
    }
}
