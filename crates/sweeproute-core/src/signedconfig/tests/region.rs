//! CORE-16.E10 tests: per-region fiat rail switches in the
//! signed config. Clause first, failing first: these failed to
//! compile before the region policy existed.
use super::super::*;
use super::{cfg, signed};

/// Canonical bytes of the shared test config carrying two region
/// decisions (UPI on, Gulf off): decided mask 0x0041, enabled
/// mask 0x0001, appended after the flags word.
const GOLDEN_EXTENDED_HEX: &str = "7377656570726f7574653a7369676e65642d636f6e6669673a76310000000d706c6174666f726d2d74657374000000046f702d410000000000000000000000000000000700000000000003e800000000000007d00000000000278d000000000000000000000000000000000002000000000000000f42400064000000000000000000000005dc000000000000000000410001";

/// Canonical bytes of the same config deciding no region: the
/// exact byte string this config had before CORE-16.E10 existed.
/// Signatures issued over this form must keep verifying forever.
const GOLDEN_LEGACY_HEX: &str = "7377656570726f7574653a7369676e65642d636f6e6669673a76310000000d706c6174666f726d2d74657374000000046f702d410000000000000000000000000000000700000000000003e800000000000007d00000000000278d000000000000000000000000000000000002000000000000000f42400064000000000000000000000005dc0000000000000000";

fn decided_cfg() -> SignedConfig {
    let mut c = cfg();
    c.region_switches = RegionSwitches::empty()
        .with(RailRegion::Upi, true)
        .with(RailRegion::Gulf, false);
    c
}

#[test]
fn core16_region_switches_canonical_golden_vector() {
    let c = decided_cfg();
    assert_eq!(hex::encode(canonical_bytes(&c)), GOLDEN_EXTENDED_HEX);
    // The decided config verifies over the extended bytes, and
    // the same signature fails once the region field is stripped:
    // removing a cloud decision can never pass as the old form.
    let (sig, pk) = signed(&c);
    let pin = |id: &str| (id == "platform-test").then_some(pk);
    assert_eq!(verify_config(&c, &sig, &pin, "op-A", 6), Ok(()));
    let mut stripped = c.clone();
    stripped.region_switches = RegionSwitches::empty();
    assert_eq!(
        verify_config(&stripped, &sig, &pin, "op-A", 6),
        Err(ConfigError::BadSignature)
    );
}

#[test]
fn core16_region_switches_absent_keeps_legacy_canonical_bytes() {
    let c = cfg();
    assert!(c.region_switches.is_empty());
    assert_eq!(hex::encode(canonical_bytes(&c)), GOLDEN_LEGACY_HEX);
    // A signature made over the legacy bytes (every config issued
    // before this field existed) still verifies unchanged.
    let (sig, pk) = signed(&c);
    let pin = |id: &str| (id == "platform-test").then_some(pk);
    assert_eq!(verify_config(&c, &sig, &pin, "op-A", 6), Ok(()));
    // The legacy form is a strict prefix of the extended form:
    // the field only ever appends.
    assert!(GOLDEN_EXTENDED_HEX.starts_with(GOLDEN_LEGACY_HEX));
}

#[test]
fn core16_region_switches_resolution_authority() {
    let c = decided_cfg();
    // Cloud off is a hard off: a local on cannot override it.
    let d = resolve_region(Some(&c), RailRegion::Gulf, Some(true));
    assert_eq!(
        d,
        RegionDecision {
            enabled: false,
            source: SwitchSource::Cloud
        }
    );
    // Cloud on is equally final: a local off cannot override it.
    let d = resolve_region(Some(&c), RailRegion::Upi, Some(false));
    assert_eq!(
        d,
        RegionDecision {
            enabled: true,
            source: SwitchSource::Cloud
        }
    );
    // A cached config that does not decide a region retires the
    // local fallback entirely: the region is on by default.
    let d = resolve_region(Some(&c), RailRegion::Spei, Some(false));
    assert_eq!(
        d,
        RegionDecision {
            enabled: true,
            source: SwitchSource::Default
        }
    );
    // Before any config arrives, the local fallback applies.
    let d = resolve_region(None, RailRegion::Gulf, Some(false));
    assert_eq!(
        d,
        RegionDecision {
            enabled: false,
            source: SwitchSource::Local
        }
    );
    let d = resolve_region(None, RailRegion::Gulf, Some(true));
    assert_eq!(
        d,
        RegionDecision {
            enabled: true,
            source: SwitchSource::Local
        }
    );
    // With neither authority, the default is on: an upgrade never
    // silently turns a working rail off.
    let d = resolve_region(None, RailRegion::Gulf, None);
    assert_eq!(
        d,
        RegionDecision {
            enabled: true,
            source: SwitchSource::Default
        }
    );
    // Every region has a distinct bit inside the known mask, and
    // its wire name round-trips.
    let mut seen = 0u16;
    for region in RailRegion::ALL {
        assert_eq!(KNOWN_REGION_MASK & region.bit(), region.bit());
        assert_eq!(seen & region.bit(), 0);
        seen |= region.bit();
        assert_eq!(RailRegion::from_wire(region.wire()), Some(region));
    }
    assert_eq!(seen, KNOWN_REGION_MASK);
}

#[test]
fn core16_region_switches_policy_limits() {
    // An unknown region bit is rejected even when signed.
    let mut c = cfg();
    c.region_switches = RegionSwitches {
        decided_mask: 1 << 15,
        enabled_mask: 0,
    };
    assert_eq!(
        validate_policy(&c),
        Err(PolicyError::UnknownRegionFlag),
        "unknown region bit must be refused"
    );
    // A region marked on without being decided is rejected: the
    // map must have exactly one meaning.
    let mut c = cfg();
    c.region_switches = RegionSwitches {
        decided_mask: 0,
        enabled_mask: RailRegion::Gulf.bit(),
    };
    assert_eq!(
        validate_policy(&c),
        Err(PolicyError::RegionSwitchInconsistent)
    );
    // A well-formed map passes, and a tampered map fails
    // verification like any other signed field.
    let c = decided_cfg();
    assert_eq!(validate_policy(&c), Ok(()));
    let (sig, pk) = signed(&c);
    let pin = |id: &str| (id == "platform-test").then_some(pk);
    let mut tampered = c.clone();
    tampered.region_switches = tampered.region_switches.with(RailRegion::Gulf, true);
    assert_eq!(
        verify_config(&tampered, &sig, &pin, "op-A", 6),
        Err(ConfigError::BadSignature)
    );
    // The full cache path accepts the decided config and exposes
    // it for enforcement.
    let mut cache = CachedConfig::new("op-A");
    assert_eq!(cache.apply(c.clone(), &sig, &pin, 1500), Ok(()));
    let cached = cache.config().expect("cached config");
    assert_eq!(
        cached.region_switches.cloud_value(RailRegion::Gulf),
        Some(false)
    );
    assert_eq!(cached.region_switches.cloud_value(RailRegion::Spei), None);
}
