//! Fee quote math (clause CORE-1), byte-for-byte with
//! `SweepFactory.quoteSplit` / `computeFlatFee` / `_ceilBpsFee`.
//!
//! Rounding is CEILING, matching Solidity: a non-zero bps fee on a non-zero
//! amount is at least 1 smallest token unit, and a non-zero flat fee is
//! never zeroed by low token decimals. NOTE: the pre-core Rust copies in
//! sweeproute-node (`compute_stablecoin_split`) and sweeproute-cloud
//! (`quote_split`) used floor division; they agree with this module only
//! when `amount * bps` is divisible by 10_000 (true for every golden
//! vector). On a remainder this module is 1 unit higher per bps fee —
//! that is the Solidity behaviour and the intended correction.

use crate::constants::{
    BPS_DENOMINATOR, MAX_OPERATOR_FEE_BPS, MAX_PLATFORM_FEE_BPS, MAX_PLATFORM_FLAT_USD_MICROS,
    USD_MICROS_SCALE,
};
use crate::errors::CoreError;

/// Valid-range newtypes (clause CORE-17): an out-of-range fee or a
/// zero amount cannot be constructed, so callers fail at the boundary
/// instead of deep inside the quote. Bounds are the existing CORE-1
/// caps in `constants`; the raw fields on [`SplitRequest`] stay for
/// existing consumers, and [`SplitRequest::from_validated`] is the
/// checked construction path.
macro_rules! capped_newtype {
    ($name:ident, $inner:ty, $cap:expr, $err:expr) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name($inner);

        impl $name {
            pub fn new(value: $inner) -> Result<Self, CoreError> {
                if value > $cap {
                    return Err($err(value));
                }
                Ok(Self(value))
            }

            pub const fn get(self) -> $inner {
                self.0
            }
        }
    };
}

capped_newtype!(PlatformFeeBps, u16, MAX_PLATFORM_FEE_BPS, |provided| {
    CoreError::PlatformBpsExceedsCap {
        provided,
        max_cap: MAX_PLATFORM_FEE_BPS,
    }
});
capped_newtype!(OperatorFeeBps, u16, MAX_OPERATOR_FEE_BPS, |provided| {
    CoreError::OperatorBpsExceedsCap {
        provided,
        max_cap: MAX_OPERATOR_FEE_BPS,
    }
});
capped_newtype!(
    FlatFeeUsdMicros,
    u32,
    MAX_PLATFORM_FLAT_USD_MICROS,
    |provided| CoreError::FlatFeeExceedsCap {
        provided,
        max_cap: MAX_PLATFORM_FLAT_USD_MICROS,
    }
);

/// A token amount in smallest units that is known to be > 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PositiveTokenAmount(u128);

impl PositiveTokenAmount {
    pub fn new(value: u128) -> Result<Self, CoreError> {
        if value == 0 {
            return Err(CoreError::ZeroTokenAmount);
        }
        Ok(Self(value))
    }

    pub const fn get(self) -> u128 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitRequest {
    /// Gross deposit amount in smallest token units (or, with
    /// `customer_pays`, the net amount the merchant must receive).
    pub amount: u128,
    pub token_decimals: u8,
    pub flat_fee_usd_micros: u32,
    pub platform_fee_bps: u16,
    pub operator_fee_bps: u16,
    /// False means the operator collector is the zero address; then
    /// `operator_fee_bps` must be 0 (Solidity `OperatorFeeWithoutCollector`).
    pub has_operator: bool,
    /// Gross-up mode (node): quote a gross amount whose split still nets
    /// at least `amount` to the merchant.
    pub customer_pays: bool,
}

impl SplitRequest {
    /// Checked construction from valid-range newtypes (CORE-17). The
    /// one cross-field rule, an operator fee without a collector,
    /// still fails here instead of at quote time.
    pub fn from_validated(
        amount: PositiveTokenAmount,
        token_decimals: u8,
        flat_fee_usd_micros: FlatFeeUsdMicros,
        platform_fee_bps: PlatformFeeBps,
        operator_fee_bps: OperatorFeeBps,
        has_operator: bool,
        customer_pays: bool,
    ) -> Result<Self, CoreError> {
        let req = Self {
            amount: amount.get(),
            token_decimals,
            flat_fee_usd_micros: flat_fee_usd_micros.get(),
            platform_fee_bps: platform_fee_bps.get(),
            operator_fee_bps: operator_fee_bps.get(),
            has_operator,
            customer_pays,
        };
        check_caps(&req)?;
        Ok(req)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitQuote {
    pub gross_amount: u128,
    pub platform_flat_fee: u128,
    pub platform_bps_fee: u128,
    pub platform_fee: u128,
    pub operator_fee: u128,
    pub net_amount: u128,
    /// False when the deposit must not be swept: zero amount, zero-fee
    /// terms, or fees would seize 100% (merchant net must be > 0).
    pub sweepable: bool,
}

fn check_caps(req: &SplitRequest) -> Result<(), CoreError> {
    if req.flat_fee_usd_micros > MAX_PLATFORM_FLAT_USD_MICROS {
        return Err(CoreError::FlatFeeExceedsCap {
            provided: req.flat_fee_usd_micros,
            max_cap: MAX_PLATFORM_FLAT_USD_MICROS,
        });
    }
    if req.platform_fee_bps > MAX_PLATFORM_FEE_BPS {
        return Err(CoreError::PlatformBpsExceedsCap {
            provided: req.platform_fee_bps,
            max_cap: MAX_PLATFORM_FEE_BPS,
        });
    }
    if req.operator_fee_bps > MAX_OPERATOR_FEE_BPS {
        return Err(CoreError::OperatorBpsExceedsCap {
            provided: req.operator_fee_bps,
            max_cap: MAX_OPERATOR_FEE_BPS,
        });
    }
    if !req.has_operator && req.operator_fee_bps != 0 {
        return Err(CoreError::OperatorFeeWithoutCollector);
    }
    Ok(())
}

/// Solidity `computeFlatFee`: ceiling, so a non-zero flat fee is at least
/// 1 smallest token unit. Decomposes `token_decimals >= 6` vs `< 6` so
/// decimals up to 36 (Solidity MAX_DECIMALS) never overflow intermediate
/// multiplication.
pub fn compute_flat_fee(flat_fee_usd_micros: u32, token_decimals: u8) -> Result<u128, CoreError> {
    if flat_fee_usd_micros > MAX_PLATFORM_FLAT_USD_MICROS {
        return Err(CoreError::FlatFeeExceedsCap {
            provided: flat_fee_usd_micros,
            max_cap: MAX_PLATFORM_FLAT_USD_MICROS,
        });
    }
    if flat_fee_usd_micros == 0 {
        return Ok(0);
    }
    if token_decimals >= 6 {
        let scale = 10u128
            .checked_pow(u32::from(token_decimals - 6))
            .ok_or(CoreError::MathOverflow)?;
        return u128::from(flat_fee_usd_micros)
            .checked_mul(scale)
            .ok_or(CoreError::MathOverflow);
    }
    let scale = 10u128.pow(u32::from(token_decimals));
    let scaled = u128::from(flat_fee_usd_micros) * scale;
    Ok(scaled.div_ceil(USD_MICROS_SCALE))
}

/// Solidity `_ceilBpsFee`, computed overflow-free for any `u128` amount by
/// splitting `amount = q * 10_000 + r` (cloud's decomposition, ceiling form).
/// Exact whenever the result fits in `u128`; saturates to `u128::MAX` on
/// adversarial `fee_bps` rather than panicking or wrapping.
pub fn ceil_bps_fee(amount: u128, fee_bps: u16) -> u128 {
    if amount == 0 || fee_bps == 0 {
        return 0;
    }
    let bps = u128::from(fee_bps);
    let q = amount / BPS_DENOMINATOR;
    let r = amount % BPS_DENOMINATOR;
    // r < 10_000 and bps <= 65_535, so r * bps never overflows u128.
    q.saturating_mul(bps)
        .saturating_add((r * bps).div_ceil(BPS_DENOMINATOR))
}

fn quote_gross(req: &SplitRequest, gross: u128) -> Result<SplitQuote, CoreError> {
    let platform_flat_fee = compute_flat_fee(req.flat_fee_usd_micros, req.token_decimals)?;
    let platform_bps_fee = ceil_bps_fee(gross, req.platform_fee_bps);
    let platform_fee = platform_flat_fee
        .checked_add(platform_bps_fee)
        .ok_or(CoreError::MathOverflow)?;
    let operator_fee = ceil_bps_fee(gross, req.operator_fee_bps);
    let total_fees = platform_fee
        .checked_add(operator_fee)
        .ok_or(CoreError::MathOverflow)?;
    // Solidity C7.E2: zero-fee terms are never a successful zero-fee split.
    let zero_fee_terms = (req.flat_fee_usd_micros == 0 && req.platform_fee_bps == 0)
        || (req.has_operator && req.operator_fee_bps == 0);
    let (net_amount, sweepable) = if gross == 0 || zero_fee_terms || total_fees >= gross {
        (0, false)
    } else {
        (gross - total_fees, true)
    };
    Ok(SplitQuote {
        gross_amount: gross,
        platform_flat_fee,
        platform_bps_fee,
        platform_fee,
        operator_fee,
        net_amount,
        sweepable,
    })
}

/// Exact split matching `SweepFactory.quoteSplit`, plus node gross-up mode.
pub fn quote_split(req: &SplitRequest) -> Result<SplitQuote, CoreError> {
    check_caps(req)?;
    if !req.customer_pays || req.amount == 0 {
        return quote_gross(req, req.amount);
    }
    // Gross-up: start from node's closed form, then walk up until the
    // ceiling-fee split really nets >= amount (ceil fees can leave the
    // closed form 1-2 units short; the walk is a handful of steps).
    let flat = compute_flat_fee(req.flat_fee_usd_micros, req.token_decimals)?;
    let total_bps = u128::from(req.platform_fee_bps) + u128::from(req.operator_fee_bps);
    let denom = BPS_DENOMINATOR - total_bps; // caps keep total_bps <= 1_600
    let num = req
        .amount
        .checked_add(flat)
        .and_then(|v| v.checked_mul(BPS_DENOMINATOR))
        .ok_or(CoreError::MathOverflow)?;
    let mut gross = num.div_ceil(denom);
    for _ in 0..100_000 {
        let quote = quote_gross(req, gross)?;
        if quote.sweepable && quote.net_amount >= req.amount {
            return Ok(quote);
        }
        // Zero-fee terms stay unsweepable at any gross; fee-equal gross
        // just needs a few more units.
        let zero_fee_terms = (req.flat_fee_usd_micros == 0 && req.platform_fee_bps == 0)
            || (req.has_operator && req.operator_fee_bps == 0);
        if zero_fee_terms {
            return Ok(quote);
        }
        gross = gross.checked_add(1).ok_or(CoreError::MathOverflow)?;
    }
    Err(CoreError::MathOverflow)
}

fn parse_decimal_amount_inner(
    text: &str,
    fraction_digits: u8,
    allow_zero: bool,
) -> Result<u128, CoreError> {
    if text.is_empty() {
        return Err(CoreError::InvalidDecimalAmount(
            alloc::string::String::from("amount cannot be empty"),
        ));
    }
    let (int_part, frac_part) = match text.split_once('.') {
        Some((int_part, frac_part)) => {
            if int_part.is_empty() || frac_part.is_empty() || frac_part.contains('.') {
                return Err(CoreError::InvalidDecimalAmount(
                    alloc::string::String::from(text),
                ));
            }
            (int_part, frac_part)
        }
        None => (text, ""),
    };
    if frac_part.len() > usize::from(fraction_digits) {
        return Err(CoreError::InvalidDecimalAmount(alloc::format!(
            "too many fraction digits (max {fraction_digits}): {text}"
        )));
    }
    let mut minor: u128 = 0;
    for byte in int_part.bytes().chain(frac_part.bytes()) {
        if !byte.is_ascii_digit() {
            return Err(CoreError::InvalidDecimalAmount(
                alloc::string::String::from(text),
            ));
        }
        minor = minor
            .checked_mul(10)
            .and_then(|v| v.checked_add(u128::from(byte - b'0')))
            .ok_or(CoreError::MathOverflow)?;
    }
    for _ in 0..(usize::from(fraction_digits) - frac_part.len()) {
        minor = minor.checked_mul(10).ok_or(CoreError::MathOverflow)?;
    }
    if !allow_zero && minor == 0 {
        return Err(CoreError::ZeroTokenAmount);
    }
    Ok(minor)
}

/// Parses a strictly positive decimal amount string into `u128` minor units.
///
/// Refuses empty text, signs, whitespace, exponents, multiple dots, more
/// fraction digits than `fraction_digits`, zero values, and `u128` overflow.
pub fn parse_positive_decimal_amount(text: &str, fraction_digits: u8) -> Result<u128, CoreError> {
    parse_decimal_amount_inner(text, fraction_digits, false)
}

/// Parses a non-negative decimal amount string into `u128` minor units.
///
/// Shares the exact format and overflow rules of
/// [`parse_positive_decimal_amount`], while allowing zero for settings surfaces.
pub fn parse_nonnegative_decimal_amount(
    text: &str,
    fraction_digits: u8,
) -> Result<u128, CoreError> {
    parse_decimal_amount_inner(text, fraction_digits, true)
}
