//! SweepRoute shared pure core (CONTRACTS.md is the clause-first spec).
//!
//! One home for the logic previously duplicated between `sweeproute-node`
//! and `sweeproute-cloud`: fee quotes, EVM CREATE2/salt/EIP-55/ABI encoding,
//! SSRF policy, webhook HMAC signing, fixed-window rate limiting, and the
//! merchant/invoice state vocabulary.
//!
//! Pure by construction: no IO, no network, no clock, no randomness, and no
//! secret storage — callers pass secrets/timestamps in and own all effects.
//! `no_std` + `alloc` friendly; the only `std` surface is the optional
//! `url`-crate webhook URL validator (feature `ssrf-url`, reached through
//! the legacy `std` alias, on by default).
//!
//! Modular by feature (clause CORE-13): each optional module has a Cargo
//! feature with the same name as the module (`fees`, `evm`, `ssrf`,
//! `webhook`, `state`, `ratelimit`, `signedconfig`, `effects`), and a module whose feature is off is
//! not compiled and does not pull its dependencies into the build. The
//! foundation modules `constants`, `errors` and `registry` are always
//! compiled. The default feature set enables every module, so existing
//! consumers keep the same API, and a consumer that wants a smaller build
//! uses `--no-default-features` and names only the modules it wants.
//! Testnet scope only; nothing here moves money.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod constants;
#[cfg(feature = "effects")]
pub mod effects;
pub mod errors;
#[cfg(feature = "evm")]
pub mod evm;
#[cfg(feature = "fees")]
pub mod fees;
#[cfg(feature = "ratelimit")]
pub mod ratelimit;
pub mod registry;
#[cfg(feature = "signedconfig")]
pub mod signedconfig;
#[cfg(feature = "ssrf")]
pub mod ssrf;
#[cfg(feature = "state")]
pub mod state;
#[cfg(feature = "webhook")]
pub mod webhook;

pub use constants::VERIFIED_INIT_CODE_HASH;
pub use errors::CoreError;
