//! Single pin for protocol constants (clause CORE-7). Consumers must not
//! re-declare these values; a change here is a protocol change.

/// `keccak256(type(DepositForwarder).creationCode)` — the ONE final pin.
///
/// Source of truth: `sweeproute-contracts` main `4b05fcb`,
/// `CONTRACTS.md` clause `C2.I1` and `test/SweepFactoryGolden.t.sol`
/// (`assertEq(f.INIT_CODE_HASH(), …)`), after the DepositForwarder
/// extraction (#27) and blacklisted-payee escrow integration (#25).
/// The stale pre-extraction pin `0x676b5e0c…b072` still present in
/// sweeproute-node `9bc2d7a` / sweeproute-cloud `79db2b8` is superseded;
/// do not use it. Golden deposit address under this pin:
/// `0xd236E1DC5e7Af453357ba92711b7f58C319b909E` (contracts golden test).
pub const VERIFIED_INIT_CODE_HASH: &str =
    "0x546f5b5cfb1555857b797e65f501e94e08a7437872a57de88f7156b3673493f2";

/// Same pin as bytes, for CREATE2 derivation without parsing.
pub const VERIFIED_INIT_CODE_HASH_BYTES: [u8; 32] = [
    0x54, 0x6f, 0x5b, 0x5c, 0xfb, 0x15, 0x55, 0x85, 0x7b, 0x79, 0x7e, 0x65, 0xf5, 0x01, 0xe9, 0x4e,
    0x08, 0xa7, 0x43, 0x78, 0x72, 0xa5, 0x7d, 0xe8, 0x8f, 0x71, 0x56, 0xb3, 0x67, 0x34, 0x93, 0xf2,
];

pub const BPS_DENOMINATOR: u128 = 10_000;
pub const USD_MICROS_SCALE: u128 = 1_000_000;

/// Hard protocol caps mirrored in `SweepFactory.sol`.
pub const MAX_PLATFORM_FLAT_USD_MICROS: u32 = 1_000_000; // $1.00
pub const MAX_PLATFORM_FEE_BPS: u16 = 100; // 1.00%
pub const MAX_OPERATOR_FEE_BPS: u16 = 1_500; // 15.00%
pub const MAX_BATCH_SIZE: usize = 50;

pub const BASE_MAINNET_USDC: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
pub const BASE_SEPOLIA_USDC: &str = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
pub const BSC_MAINNET_USDT: &str = "0x55d398326f99059fF775485246999027B3197955";
/// BSC testnet (chain 97) faucet USDT, 18 decimals (CORE-7). Source:
/// official BNB Chain listing (bnbchain.org opBNB guide, L1 token table:
/// "USDT Token | USDT | 18 | 0x3376…4dDd"); on-chain symbol/name/decimals
/// verified 2026-12-26. Testnet only — never a mainnet token. Pinning it
/// enables nothing alone: the factory stays env-pinned and unset/zero
/// until deployed and proven on chain 97.
pub const BSC_TESTNET_USDT: &str = "0x337610d27c682E347C9cD60BD4b3b107C9d34dDd";

/// One pinned v1 chain/token pair. Every v1 chain pins its token here;
/// factories stay env-pinned per deployment (`factory_env_var`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainConfig {
    pub chain_id: u64,
    pub name: &'static str,
    pub standard: &'static str,
    pub token_symbol: &'static str,
    pub token_address: &'static str,
    pub token_decimals: u8,
    pub factory_env_var: &'static str,
}

/// Strictly pinned v1 stablecoin scope: Base USDC (6 dec) + BSC USDT (18 dec).
pub const SUPPORTED_CHAINS: &[ChainConfig] = &[
    ChainConfig {
        chain_id: 8453,
        name: "Base Mainnet",
        standard: "ERC-20",
        token_symbol: "USDC",
        token_address: BASE_MAINNET_USDC,
        token_decimals: 6,
        factory_env_var: "BASE_FACTORY",
    },
    ChainConfig {
        chain_id: 84532,
        name: "Base Sepolia",
        standard: "ERC-20",
        token_symbol: "USDC",
        token_address: BASE_SEPOLIA_USDC,
        token_decimals: 6,
        factory_env_var: "BASE_SEPOLIA_FACTORY",
    },
    ChainConfig {
        chain_id: 56,
        name: "BNB Smart Chain Mainnet",
        standard: "BEP-20",
        token_symbol: "USDT",
        token_address: BSC_MAINNET_USDT,
        token_decimals: 18,
        factory_env_var: "BSC_FACTORY",
    },
    ChainConfig {
        chain_id: 97,
        name: "BNB Smart Chain Testnet",
        standard: "BEP-20",
        token_symbol: "USDT",
        token_address: BSC_TESTNET_USDT,
        token_decimals: 18,
        factory_env_var: "BSC_TESTNET_FACTORY",
    },
];

pub fn find_chain(chain_id: u64) -> Option<&'static ChainConfig> {
    SUPPORTED_CHAINS.iter().find(|c| c.chain_id == chain_id)
}

/// Strictly allowlisted `(token_address, symbol, decimals)` for a v1 chain.
/// `None` only for unsupported chains.
pub fn pinned_token_for_chain(chain_id: u64) -> Option<(&'static str, &'static str, u8)> {
    let chain = find_chain(chain_id)?;
    if chain.token_address.is_empty() {
        return None;
    }
    Some((
        chain.token_address,
        chain.token_symbol,
        chain.token_decimals,
    ))
}
