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
//! `url`-crate webhook URL validator (feature `std`, on by default).
//! Testnet scope only; nothing here moves money.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod constants;
pub mod errors;
pub mod evm;
pub mod fees;
pub mod ratelimit;
pub mod ssrf;
pub mod state;
pub mod webhook;

pub use constants::VERIFIED_INIT_CODE_HASH;
pub use errors::CoreError;
