//! EVM derivation/encoding (clause CORE-2): keccak256, CREATE2 (EIP-1014),
//! DepositTerms salt, EIP-55, and `sweepMany` ABI calldata.
//!
//! Byte-for-byte with `SweepFactory.deriveSalt` / OpenZeppelin
//! `Create2.computeAddress` and with both pre-core Rust copies (node Alloy,
//! cloud tiny-keccak hand-packed) on every golden vector. Amounts are
//! `u128`; Solidity `uint256` values above `u128::MAX` are out of scope
//! and must be rejected by callers before encoding.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use tiny_keccak::{Hasher, Keccak};

use crate::constants::MAX_BATCH_SIZE;
use crate::errors::CoreError;

pub type Address = [u8; 20];
pub type Bytes32 = [u8; 32];
pub const ZERO_ADDRESS: Address = [0u8; 20];

pub const SWEEP_TERMS_SIG: &str =
    "(address,address,bytes32,address,uint8,uint32,uint16,uint16,uint256)";

pub fn keccak256(data: &[u8]) -> Bytes32 {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

fn strip_0x(input: &str) -> &str {
    input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
        .unwrap_or(input)
}

/// Parses an EVM address (`0x` optional). Mixed-case input must carry a
/// valid EIP-55 checksum (node behaviour, stricter than cloud's pre-core
/// parser); all-lower / all-upper input is accepted per EIP-55 convention.
pub fn parse_address(input: &str) -> Result<Address, CoreError> {
    let hex_part = strip_0x(input.trim());
    if hex_part.len() != 40 {
        return Err(CoreError::InvalidAddress(format!(
            "expected 40 hex chars, got {}",
            hex_part.len()
        )));
    }
    let bytes = hex::decode(hex_part)
        .map_err(|e| CoreError::InvalidAddress(format!("invalid hex: {e}")))?;
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    let has_lower = hex_part.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = hex_part.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper && format_eip55(&out) != format!("0x{hex_part}") {
        return Err(CoreError::InvalidChecksum);
    }
    Ok(out)
}

/// Parses a 32-byte hash/word (`0x` optional).
pub fn parse_bytes32(input: &str) -> Result<Bytes32, CoreError> {
    let hex_part = strip_0x(input.trim());
    if hex_part.len() != 64 {
        return Err(CoreError::InvalidBytes32(format!(
            "expected 64 hex chars, got {}",
            hex_part.len()
        )));
    }
    let bytes = hex::decode(hex_part)
        .map_err(|e| CoreError::InvalidBytes32(format!("invalid hex: {e}")))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// EIP-55 checksummed display form.
pub fn format_eip55(addr: &Address) -> String {
    let lower = hex::encode(addr);
    let hash = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, ch) in lower.chars().enumerate() {
        let nibble = if i % 2 == 0 {
            hash[i / 2] >> 4
        } else {
            hash[i / 2] & 0x0f
        };
        if ch.is_ascii_alphabetic() && nibble >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn format_bytes32(value: &Bytes32) -> String {
    format!("0x{}", hex::encode(value))
}

/// `0x` + 64 hex chars pass through as bytes32; anything else is hashed.
pub fn normalize_order_id(input: &str) -> Result<Bytes32, CoreError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CoreError::EmptyOrderId);
    }
    if (trimmed.starts_with("0x") || trimmed.starts_with("0X")) && trimmed.len() == 66 {
        return parse_bytes32(trimmed);
    }
    Ok(keccak256(trimmed.as_bytes()))
}

/// Binds merchant + invoice-scope + order id into the `bytes32` orderId
/// committed in the CREATE2 salt, so two scopes can never derive the same
/// deposit address even with identical orderId/recipient/fees. Byte layout
/// is node's `derive_project_order_id` (`sweeproute:v1:` prefix, then the
/// two 16-byte ids, then the trimmed order id) — only the vocabulary
/// changed (tenant/project -> merchant/invoice-scope), never the bytes.
pub fn derive_invoice_order_id(
    merchant_id: &[u8; 16],
    invoice_scope_id: &[u8; 16],
    order_id: &str,
) -> Result<Bytes32, CoreError> {
    let trimmed = order_id.trim();
    if trimmed.is_empty() {
        return Err(CoreError::EmptyOrderId);
    }
    let mut buf = Vec::with_capacity(14 + 16 + 16 + trimmed.len());
    buf.extend_from_slice(b"sweeproute:v1:");
    buf.extend_from_slice(merchant_id);
    buf.extend_from_slice(invoice_scope_id);
    buf.extend_from_slice(trimmed.as_bytes());
    Ok(keccak256(&buf))
}

/// Immutable v1 deposit terms committed in the CREATE2 salt.
/// `recipient` is the merchant; `operator_collector` may be zero only when
/// `operator_fee_bps == 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepositTerms {
    pub recipient: Address,
    pub operator_collector: Address,
    pub order_id: Bytes32,
    pub token: Address,
    pub expected_decimals: u8,
    pub flat_fee_usd_micros: u32,
    pub platform_fee_bps: u16,
    pub operator_fee_bps: u16,
    pub min_gross_amount: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepItem {
    pub terms: DepositTerms,
    pub min_net_amount: u128,
}

fn push_addr(buf: &mut Vec<u8>, addr: &Address) {
    buf.extend_from_slice(&[0u8; 12]);
    buf.extend_from_slice(addr);
}

fn push_u64(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&[0u8; 24]);
    buf.extend_from_slice(&value.to_be_bytes());
}

fn push_u128(buf: &mut Vec<u8>, value: u128) {
    buf.extend_from_slice(&[0u8; 16]);
    buf.extend_from_slice(&value.to_be_bytes());
}

/// Exact match of `SweepFactory.deriveSalt(DepositTerms)`:
/// `keccak256(abi.encode(chainId, factory, recipient, operatorCollector,
/// orderId, token, expectedDecimals, flatFeeUsdMicros, platformFeeBps,
/// operatorFeeBps, minGrossAmount))`. Narrow ints ABI-encode to the same
/// 32-byte word as uint256, so widening is byte-identical.
pub fn derive_salt(chain_id: u64, factory: &Address, terms: &DepositTerms) -> Bytes32 {
    let mut buf = Vec::with_capacity(11 * 32);
    push_u64(&mut buf, chain_id);
    push_addr(&mut buf, factory);
    push_addr(&mut buf, &terms.recipient);
    push_addr(&mut buf, &terms.operator_collector);
    buf.extend_from_slice(&terms.order_id);
    push_addr(&mut buf, &terms.token);
    push_u64(&mut buf, u64::from(terms.expected_decimals));
    push_u64(&mut buf, u64::from(terms.flat_fee_usd_micros));
    push_u64(&mut buf, u64::from(terms.platform_fee_bps));
    push_u64(&mut buf, u64::from(terms.operator_fee_bps));
    push_u128(&mut buf, terms.min_gross_amount);
    keccak256(&buf)
}

/// Exact match of OpenZeppelin `Create2.computeAddress(salt, initCodeHash, factory)`.
pub fn compute_create2_address(
    factory: &Address,
    salt: &Bytes32,
    init_code_hash: &Bytes32,
) -> Address {
    let mut buf = [0u8; 85];
    buf[0] = 0xff;
    buf[1..21].copy_from_slice(factory);
    buf[21..53].copy_from_slice(salt);
    buf[53..85].copy_from_slice(init_code_hash);
    let digest = keccak256(&buf);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&digest[12..32]);
    addr
}

/// Salt + CREATE2 deposit address for one invoice's terms.
pub fn derive_deposit_address(
    chain_id: u64,
    factory: &Address,
    init_code_hash: &Bytes32,
    terms: &DepositTerms,
) -> (Bytes32, Address) {
    let salt = derive_salt(chain_id, factory, terms);
    (
        salt,
        compute_create2_address(factory, &salt, init_code_hash),
    )
}

fn selector(sig: &str) -> [u8; 4] {
    let hash = keccak256(sig.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn push_sweep_item_static(buf: &mut Vec<u8>, item: &SweepItem) {
    let t = &item.terms;
    push_addr(buf, &t.recipient);
    push_addr(buf, &t.operator_collector);
    buf.extend_from_slice(&t.order_id);
    push_addr(buf, &t.token);
    push_u64(buf, u64::from(t.expected_decimals));
    push_u64(buf, u64::from(t.flat_fee_usd_micros));
    push_u64(buf, u64::from(t.platform_fee_bps));
    push_u64(buf, u64::from(t.operator_fee_bps));
    push_u128(buf, t.min_gross_amount);
    push_u128(buf, item.min_net_amount);
}

/// Pure ABI encoding of `SweepFactory.sweepMany((DepositTerms,uint256)[])`.
/// Encoding never refuses (the contracts/cloud golden vector encodes
/// `min_net_amount = 0`); call [`validate_sweep_batch`] first for the
/// node dispatch guard.
pub fn encode_sweep_many_calldata(items: &[SweepItem]) -> String {
    let sig = format!("sweepMany(({SWEEP_TERMS_SIG},uint256)[])");
    let mut out = Vec::with_capacity(4 + 64 + items.len() * 10 * 32);
    out.extend_from_slice(&selector(&sig));
    push_u64(&mut out, 32);
    push_u64(&mut out, items.len() as u64);
    for item in items {
        push_sweep_item_static(&mut out, item);
    }
    format!("0x{}", hex::encode(out))
}

/// Pure ABI encoding of `SweepFactory.sweep((DepositTerms,uint256))`.
pub fn encode_sweep_calldata(item: &SweepItem) -> String {
    let sig = format!("sweep(({SWEEP_TERMS_SIG},uint256))");
    let mut out = Vec::with_capacity(4 + 10 * 32);
    out.extend_from_slice(&selector(&sig));
    push_sweep_item_static(&mut out, item);
    format!("0x{}", hex::encode(out))
}

/// Dispatch guard (node): non-empty, at most `MAX_BATCH_SIZE`, and every
/// `min_net_amount > 0` so a sweep can never settle for zero net.
pub fn validate_sweep_batch(items: &[SweepItem]) -> Result<(), CoreError> {
    if items.is_empty() {
        return Err(CoreError::EmptyBatch);
    }
    if items.len() > MAX_BATCH_SIZE {
        return Err(CoreError::BatchTooLarge {
            size: items.len(),
            max_size: MAX_BATCH_SIZE,
        });
    }
    if items.iter().any(|item| item.min_net_amount == 0) {
        return Err(CoreError::ZeroMinNetAmount);
    }
    Ok(())
}
