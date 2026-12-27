//! Signed fee policy (CORE-16.E9): platform default USD 1.00 plus
//! 1.00 percent, weekly-volume tiers, per-operator and per-merchant
//! overrides, operator markup separate, rate locked at invoice.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use super::{PolicyError, SignedConfig};
use crate::constants::{MAX_OPERATOR_FEE_BPS, MAX_PLATFORM_FEE_BPS, MAX_PLATFORM_FLAT_USD_MICROS};

/// Platform default fee: USD 1.00 flat plus 1.00 percent
/// (Sohail, 2026-12-27). This is also the CORE-1 cap pair, so tiers
/// and overrides can only discount from it.
pub const PLATFORM_DEFAULT_TERMS: FeeTerms = FeeTerms {
    flat_micros: MAX_PLATFORM_FLAT_USD_MICROS,
    platform_bps: MAX_PLATFORM_FEE_BPS,
};
/// Most weekly-volume tiers a signed policy may carry.
pub const MAX_VOLUME_TIERS: usize = 16;
/// Most per-merchant overrides a signed policy may carry.
pub const MAX_MERCHANT_OVERRIDES: usize = 256;

/// Platform fee terms: flat USD micros plus basis points. Operator
/// markup is separate and never mixed into these fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeTerms {
    /// Flat platform fee in USD micros.
    pub flat_micros: u32,
    /// Platform fee in basis points.
    pub platform_bps: u16,
}

/// One weekly-volume tier. At or above the threshold, these terms
/// replace the default unless an override applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VolumeTier {
    /// Minimum weekly volume in USD micros.
    pub min_weekly_volume_usd_micros: u64,
    /// Discounted platform terms at this tier.
    pub terms: FeeTerms,
}

/// Per-merchant override, only where the signed mapping allows: a
/// merchant not listed here can never receive override terms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerchantOverride {
    /// Merchant identifier in the signed mapping.
    pub merchant_id: String,
    /// Platform terms for this merchant.
    pub terms: FeeTerms,
}

/// The signed fee policy carried in every config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeePolicy {
    /// Platform default, exactly USD 1.00 plus 1.00 percent.
    pub default_terms: FeeTerms,
    /// Weekly-volume tiers, thresholds strictly increasing, terms
    /// only ever discounting.
    pub tiers: Vec<VolumeTier>,
    /// Per-operator override terms, if the panel set them.
    pub operator_override: Option<FeeTerms>,
    /// Per-merchant overrides from the signed mapping.
    pub merchant_overrides: Vec<MerchantOverride>,
    /// Operator markup in basis points, separate from platform fee.
    pub operator_markup_bps: u16,
    /// Cap on operator markup, inside the CORE-1 operator cap.
    pub operator_bps_cap: u16,
}

impl FeePolicy {
    /// The plain platform policy: USD 1.00 plus 1.00 percent, no
    /// tiers, no overrides, no operator markup.
    pub fn platform_default() -> Self {
        Self {
            default_terms: PLATFORM_DEFAULT_TERMS,
            tiers: Vec::new(),
            operator_override: None,
            merchant_overrides: Vec::new(),
            operator_markup_bps: 0,
            operator_bps_cap: MAX_OPERATOR_FEE_BPS,
        }
    }
}

fn validate_terms(terms: &FeeTerms) -> Result<(), PolicyError> {
    if terms.flat_micros > MAX_PLATFORM_FLAT_USD_MICROS
        || terms.platform_bps > MAX_PLATFORM_FEE_BPS
        || (terms.flat_micros == 0 && terms.platform_bps == 0)
    {
        return Err(PolicyError::FeeCapExceeded);
    }
    Ok(())
}

/// Bounds for the whole signed fee policy. Any breach rejects the
/// signed config in the node, even when correctly signed.
pub fn validate_fee_policy(policy: &FeePolicy) -> Result<(), PolicyError> {
    if policy.default_terms != PLATFORM_DEFAULT_TERMS {
        return Err(PolicyError::FeeCapExceeded);
    }
    if policy.tiers.len() > MAX_VOLUME_TIERS
        || policy.merchant_overrides.len() > MAX_MERCHANT_OVERRIDES
        || policy.operator_bps_cap > MAX_OPERATOR_FEE_BPS
        || policy.operator_markup_bps > policy.operator_bps_cap
    {
        return Err(PolicyError::FeeCapExceeded);
    }
    let mut prev_threshold = 0u64;
    let mut prev_terms = policy.default_terms;
    for tier in &policy.tiers {
        validate_terms(&tier.terms)?;
        if tier.min_weekly_volume_usd_micros <= prev_threshold
            || tier.terms.flat_micros > prev_terms.flat_micros
            || tier.terms.platform_bps > prev_terms.platform_bps
        {
            return Err(PolicyError::FeeCapExceeded);
        }
        prev_threshold = tier.min_weekly_volume_usd_micros;
        prev_terms = tier.terms;
    }
    if let Some(terms) = &policy.operator_override {
        validate_terms(terms)?;
    }
    let mut seen = BTreeSet::new();
    for over in &policy.merchant_overrides {
        validate_terms(&over.terms)?;
        if over.merchant_id.is_empty() || !seen.insert(over.merchant_id.as_str()) {
            return Err(PolicyError::FeeCapExceeded);
        }
    }
    Ok(())
}

/// Where resolved fee terms came from, for preview and audit display.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeSource {
    /// Platform default USD 1.00 plus 1.00 percent.
    Default,
    /// Weekly-volume tier.
    VolumeTier,
    /// Per-operator override.
    OperatorOverride,
    /// Per-merchant override from the signed mapping.
    MerchantOverride,
}

/// Fee terms resolved for one invoice, operator markup separate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedFeeTerms {
    /// Platform flat fee in USD micros.
    pub flat_micros: u32,
    /// Platform fee in basis points.
    pub platform_bps: u16,
    /// Operator markup in basis points.
    pub operator_markup_bps: u16,
    /// Which policy layer supplied the platform terms.
    pub source: FeeSource,
}

/// Resolves terms with precedence merchant override, then operator
/// override, then best weekly-volume tier, then platform default.
/// Pure and local, so the cached signed policy enforces fees during
/// a cloud outage with no cloud call.
pub fn resolve_fee_terms(
    policy: &FeePolicy,
    weekly_volume_usd_micros: u64,
    merchant_id: Option<&str>,
) -> ResolvedFeeTerms {
    let (terms, source) = if let Some(id) = merchant_id {
        match policy
            .merchant_overrides
            .iter()
            .find(|over| over.merchant_id == id)
        {
            Some(over) => (over.terms, FeeSource::MerchantOverride),
            None => resolve_without_merchant(policy, weekly_volume_usd_micros),
        }
    } else {
        resolve_without_merchant(policy, weekly_volume_usd_micros)
    };
    ResolvedFeeTerms {
        flat_micros: terms.flat_micros,
        platform_bps: terms.platform_bps,
        operator_markup_bps: policy.operator_markup_bps,
        source,
    }
}

fn resolve_without_merchant(
    policy: &FeePolicy,
    weekly_volume_usd_micros: u64,
) -> (FeeTerms, FeeSource) {
    if let Some(terms) = policy.operator_override {
        return (terms, FeeSource::OperatorOverride);
    }
    let mut best = (policy.default_terms, FeeSource::Default);
    for tier in &policy.tiers {
        if weekly_volume_usd_micros >= tier.min_weekly_volume_usd_micros {
            best = (tier.terms, FeeSource::VolumeTier);
        }
    }
    best
}

/// Preview split for resolved terms, reusing the CORE-1 quote math
/// exactly. This is the same math the sweep uses, never a copy.
pub fn preview_split(
    terms: &ResolvedFeeTerms,
    amount: u128,
    token_decimals: u8,
    has_operator: bool,
    customer_pays: bool,
) -> Result<crate::fees::SplitQuote, crate::errors::CoreError> {
    crate::fees::quote_split(&crate::fees::SplitRequest {
        amount,
        token_decimals,
        flat_fee_usd_micros: terms.flat_micros,
        platform_fee_bps: terms.platform_bps,
        operator_fee_bps: if has_operator {
            terms.operator_markup_bps
        } else {
            0
        },
        has_operator,
        customer_pays,
    })
}

/// Rate locked at invoice creation. The node copies these values
/// into the deposit terms committed in the CREATE2 salt, so a newer
/// signed config can never reprice an old deposit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockedFeeTerms {
    /// Resolved terms at creation time.
    pub terms: ResolvedFeeTerms,
    /// Signed config epoch the rate was locked under.
    pub config_epoch: u64,
}

/// Locks the current resolved rate for a new invoice.
pub fn lock_fee_terms(
    config: &SignedConfig,
    weekly_volume_usd_micros: u64,
    merchant_id: Option<&str>,
) -> LockedFeeTerms {
    LockedFeeTerms {
        terms: resolve_fee_terms(&config.fee_policy, weekly_volume_usd_micros, merchant_id),
        config_epoch: config.epoch,
    }
}
