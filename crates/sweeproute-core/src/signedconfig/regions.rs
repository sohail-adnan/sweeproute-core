//! Per-region fiat rail switches inside the signed config
//! (clause CORE-16.E10, Sohail, 2026-12-30).
//!
//! Each region is one rail family an operator may run: the cloud
//! admin sets the switch per operator, the value travels inside the
//! signed config, and the node enforces it at instruction creation
//! only. A switch can never trap funds: instructions already
//! created keep claiming and confirming in every switch state,
//! exactly like a revocation pause touches only new work.
//!
//! Authority is one-directional. A value decided by the signed
//! config is final for that region: the node cannot override it
//! locally in either direction. Local central-config values are a
//! bootstrap fallback for a node that has never received a signed
//! config; the moment a verified config is cached, local switch
//! values stop applying at all. A region nobody has decided about
//! is on, subject to the rail's own gates, so an upgrade never
//! silently turns a working rail off.

use super::SignedConfig;

/// One fiat rail region with a cloud-controlled switch. The bit
/// position is part of the signed canonical form and never moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RailRegion {
    /// India, UPI rail.
    Upi,
    /// SEPA transfers (EPC QR plus statement matching).
    Sepa,
    /// Cambodia, KHQR.
    Khqr,
    /// Europe QR pack (SPAYD, PAY by square, UPN, ZBP).
    Europe,
    /// Mexico, SPEI.
    Spei,
    /// Egypt, IPN.
    Egypt,
    /// Gulf pack (Aani, Fawran, WAMD, sarie').
    Gulf,
    /// Thailand, PromptPay (EMVCo family).
    PromptPay,
    /// Vietnam, VietQR (EMVCo family).
    VietQr,
    /// Singapore, PayNow over SGQR (EMVCo family).
    PayNow,
    /// Malaysia, DuitNow QR (EMVCo family).
    DuitNow,
    /// Philippines, QR Ph (EMVCo family).
    QrPh,
    /// Indonesia, QRIS (EMVCo family).
    Qris,
}

/// Every region bit this build knows. A signed config naming a
/// bit outside this mask is rejected like an unknown module flag:
/// a newer cloud must never silently steer an older node.
pub const KNOWN_REGION_MASK: u16 = 0x1FFF;

impl RailRegion {
    /// All regions, in canonical bit order.
    pub const ALL: [RailRegion; 13] = [
        RailRegion::Upi,
        RailRegion::Sepa,
        RailRegion::Khqr,
        RailRegion::Europe,
        RailRegion::Spei,
        RailRegion::Egypt,
        RailRegion::Gulf,
        RailRegion::PromptPay,
        RailRegion::VietQr,
        RailRegion::PayNow,
        RailRegion::DuitNow,
        RailRegion::QrPh,
        RailRegion::Qris,
    ];

    /// This region's bit in the switch masks.
    pub const fn bit(self) -> u16 {
        match self {
            RailRegion::Upi => 1 << 0,
            RailRegion::Sepa => 1 << 1,
            RailRegion::Khqr => 1 << 2,
            RailRegion::Europe => 1 << 3,
            RailRegion::Spei => 1 << 4,
            RailRegion::Egypt => 1 << 5,
            RailRegion::Gulf => 1 << 6,
            RailRegion::PromptPay => 1 << 7,
            RailRegion::VietQr => 1 << 8,
            RailRegion::PayNow => 1 << 9,
            RailRegion::DuitNow => 1 << 10,
            RailRegion::QrPh => 1 << 11,
            RailRegion::Qris => 1 << 12,
        }
    }

    /// Stable wire name inside the signed config JSON.
    pub const fn wire(self) -> &'static str {
        match self {
            RailRegion::Upi => "upi",
            RailRegion::Sepa => "sepa",
            RailRegion::Khqr => "khqr",
            RailRegion::Europe => "europe",
            RailRegion::Spei => "spei",
            RailRegion::Egypt => "egypt",
            RailRegion::Gulf => "gulf",
            RailRegion::PromptPay => "promptpay",
            RailRegion::VietQr => "vietqr",
            RailRegion::PayNow => "paynow",
            RailRegion::DuitNow => "duitnow",
            RailRegion::QrPh => "qrph",
            RailRegion::Qris => "qris",
        }
    }

    /// Parses a wire name; unknown names are refused, never
    /// ignored, on a money policy document.
    pub fn from_wire(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|region| region.wire() == name)
            .copied()
    }
}

/// The per-region switch map carried by one signed config.
///
/// Two masks keep three states per region apart: decided on,
/// decided off, and not decided. `enabled_mask` may only carry
/// bits that `decided_mask` carries; `validate_policy` rejects
/// anything else, so the pair has exactly one meaning.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegionSwitches {
    /// Regions the signed config decides about.
    pub decided_mask: u16,
    /// Of the decided regions, the ones switched on.
    pub enabled_mask: u16,
}

impl RegionSwitches {
    /// No region decided; every region falls back to the
    /// resolution defaults.
    pub const fn empty() -> Self {
        Self {
            decided_mask: 0,
            enabled_mask: 0,
        }
    }

    /// True when the config decides no region at all. Such a
    /// config keeps the exact canonical bytes it had before this
    /// field existed, so older signatures still verify.
    pub const fn is_empty(&self) -> bool {
        self.decided_mask == 0
    }

    /// Records one cloud decision, replacing any earlier decision
    /// for the same region.
    #[must_use]
    pub fn with(mut self, region: RailRegion, on: bool) -> Self {
        self.decided_mask |= region.bit();
        if on {
            self.enabled_mask |= region.bit();
        } else {
            self.enabled_mask &= !region.bit();
        }
        self
    }

    /// The signed value for one region, or `None` when this
    /// config does not decide that region.
    pub fn cloud_value(&self, region: RailRegion) -> Option<bool> {
        if self.decided_mask & region.bit() == 0 {
            return None;
        }
        Some(self.enabled_mask & region.bit() != 0)
    }
}

/// Where the effective switch value for a region came from, so
/// the operator can see why a region is on or off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchSource {
    /// Decided by the cached signed config from the cloud.
    Cloud,
    /// Local central-config fallback, used only before the first
    /// signed config arrives.
    Local,
    /// Nobody decided; the default (on) applies.
    Default,
}

impl SwitchSource {
    /// Stable wire value for node read surfaces.
    pub const fn wire(self) -> &'static str {
        match self {
            SwitchSource::Cloud => "cloud",
            SwitchSource::Local => "local",
            SwitchSource::Default => "default",
        }
    }
}

/// One region's effective state after resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionDecision {
    /// Whether new instructions may be created on this region.
    pub enabled: bool,
    /// Where the value came from.
    pub source: SwitchSource,
}

/// Resolves one region's effective switch (CORE-16.E10).
///
/// `signed` is the node's cached verified config, when one
/// exists. Once it exists it is the only authority: a region it
/// decides takes the signed value, and a region it does not
/// decide is on by default — local values no longer apply.
/// Before any config arrives, a local fallback value applies;
/// with neither, the region is on by default.
pub fn resolve_region(
    signed: Option<&SignedConfig>,
    region: RailRegion,
    local_fallback: Option<bool>,
) -> RegionDecision {
    if let Some(config) = signed {
        return match config.region_switches.cloud_value(region) {
            Some(on) => RegionDecision {
                enabled: on,
                source: SwitchSource::Cloud,
            },
            None => RegionDecision {
                enabled: true,
                source: SwitchSource::Default,
            },
        };
    }
    match local_fallback {
        Some(on) => RegionDecision {
            enabled: on,
            source: SwitchSource::Local,
        },
        None => RegionDecision {
            enabled: true,
            source: SwitchSource::Default,
        },
    }
}
