//! One error vocabulary (clause CORE-6), `thiserror`-derived, `no_std`.

use alloc::string::String;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoreError {
    #[error("flat fee {provided} exceeds cap {max_cap} ($1.00 = 1_000_000 micros)")]
    FlatFeeExceedsCap { provided: u32, max_cap: u32 },
    #[error("platform fee {provided} bps exceeds cap {max_cap} bps (1.00%)")]
    PlatformBpsExceedsCap { provided: u16, max_cap: u16 },
    #[error("operator fee {provided} bps exceeds cap {max_cap} bps (15.00%)")]
    OperatorBpsExceedsCap { provided: u16, max_cap: u16 },
    #[error("operator fee requires a non-zero operatorCollector")]
    OperatorFeeWithoutCollector,
    #[error("integer overflow during fee computation")]
    MathOverflow,
    #[error("invalid integer input: {0}")]
    InvalidInteger(String),
    #[error("unsupported chainId: {0}")]
    UnsupportedChain(u64),
    #[error("batch size {size} exceeds MAX_BATCH_SIZE {max_size}")]
    BatchTooLarge { size: usize, max_size: usize },
    #[error("empty sweep batch")]
    EmptyBatch,
    #[error("min_net_amount must be > 0 for every sweep item")]
    ZeroMinNetAmount,
    #[error("invalid address: {0}")]
    InvalidAddress(String),
    #[error("invalid EIP-55 checksum")]
    InvalidChecksum,
    #[error("invalid bytes32: {0}")]
    InvalidBytes32(String),
    #[error("orderId cannot be empty")]
    EmptyOrderId,
    #[error("invalid webhook URL: {0}")]
    InvalidWebhookUrl(String),
    #[error("blocked webhook URL: {0}")]
    BlockedWebhookUrl(String),
    #[error("unknown status: {0}")]
    UnknownStatus(String),
    #[error("module {0} was not compiled into this build and cannot be enabled at runtime")]
    ModuleNotCompiled(&'static str),
    #[error("unknown module: {0}")]
    UnknownModule(String),
    #[error("token amount must be > 0")]
    ZeroTokenAmount,
    #[error("invalid decimal amount: {0}")]
    InvalidDecimalAmount(String),
    #[error("fx rate cannot value this payment in USD: {0}")]
    FxRateMismatch(String),
    #[error("operator id cannot be empty or whitespace-padded")]
    EmptyOperatorId,
    #[error("merchant id cannot be empty or whitespace-padded")]
    EmptyMerchantId,
    #[error("illegal invoice transition: {from} -> {to}")]
    IllegalInvoiceTransition {
        from: &'static str,
        to: &'static str,
    },
}
