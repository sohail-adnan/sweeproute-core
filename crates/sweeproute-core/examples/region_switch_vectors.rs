//! Test-only generator for pre-signed `WireConfig` region-switch test vectors.
//!
//! Uses the shared throwaway test signing key (`[7u8; 32]`) whose public key
//! matches `PUBLIC_KEY_HEX` in `sweeproute-node/src/signed_config/tests.rs`.
//! Run with:
//! `cargo run -p sweeproute-core --example region_switch_vectors`

use ed25519_dalek::{Signer, SigningKey};
use sweeproute_core::signedconfig::wire::WireConfig;
use sweeproute_core::signedconfig::{
    canonical_bytes, FeePolicy, RailRegion, RegionSwitches, RevocationMode, SignedConfig,
};

const KEY_ID: &str = "platform-test";
const OPERATOR_ID: &str = "op-A";

fn base_config(epoch: u64, region_switches: RegionSwitches) -> SignedConfig {
    SignedConfig {
        key_id: KEY_ID.to_string(),
        operator_id: OPERATOR_ID.to_string(),
        epoch,
        issued_at: 1_000,
        expires_at: 10_000,
        grace_secs: 1_000,
        revoked_at: 0,
        revocation_mode: RevocationMode::Grace,
        revocation_grace_days: 0,
        revocation_reason_code: 0,
        revocation_effective_at: 0,
        revocation_requested_by: String::new(),
        revocation_second_approver: String::new(),
        fee_policy: FeePolicy::platform_default(),
        flags: 0,
        region_switches,
    }
}

fn sign_wire(sk: &SigningKey, cfg: &SignedConfig) -> WireConfig {
    let sig = sk.sign(&canonical_bytes(cfg)).to_bytes();
    WireConfig::from_signed(cfg, &sig)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Test-only throwaway key, never a real key.
    let sk = SigningKey::from_bytes(&[7u8; 32]);

    let epoch_9 = base_config(9, RegionSwitches::empty().with(RailRegion::Upi, false));
    let epoch_10 = base_config(10, RegionSwitches::empty().with(RailRegion::Upi, true));

    let vectors = vec![sign_wire(&sk, &epoch_9), sign_wire(&sk, &epoch_10)];
    let json = serde_json::to_string_pretty(&vectors)?;
    println!("{json}");
    Ok(())
}
