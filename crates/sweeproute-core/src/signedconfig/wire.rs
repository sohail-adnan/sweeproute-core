//! The one shared wire JSON form of a signed config (clause CORE-16).
//! Node and cloud both consume this type; neither may copy it, so the
//! publish shape and the sync shape can never drift apart again.
//! Conversion only; verification stays in `super::verify_config`.
//! Unknown fields are rejected at every level: a field this build
//! does not understand must never be silently ignored on a money
//! policy document.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use serde::{Deserialize, Serialize};

use super::{FeePolicy, FeeTerms, MerchantOverride, RevocationMode, SignedConfig, VolumeTier};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireFeeTerms {
    pub flat_micros: u32,
    pub platform_bps: u16,
}

impl From<&FeeTerms> for WireFeeTerms {
    fn from(terms: &FeeTerms) -> Self {
        Self {
            flat_micros: terms.flat_micros,
            platform_bps: terms.platform_bps,
        }
    }
}

impl From<WireFeeTerms> for FeeTerms {
    fn from(terms: WireFeeTerms) -> Self {
        Self {
            flat_micros: terms.flat_micros,
            platform_bps: terms.platform_bps,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireVolumeTier {
    pub min_weekly_volume_usd_micros: u64,
    pub terms: WireFeeTerms,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireMerchantOverride {
    pub merchant_id: String,
    pub terms: WireFeeTerms,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireFeePolicy {
    pub default_terms: WireFeeTerms,
    pub tiers: Vec<WireVolumeTier>,
    #[serde(default)]
    pub operator_override: Option<WireFeeTerms>,
    #[serde(default)]
    pub merchant_overrides: Vec<WireMerchantOverride>,
    pub operator_markup_bps: u16,
    pub operator_bps_cap: u16,
}

impl From<&FeePolicy> for WireFeePolicy {
    fn from(policy: &FeePolicy) -> Self {
        Self {
            default_terms: WireFeeTerms::from(&policy.default_terms),
            tiers: policy
                .tiers
                .iter()
                .map(|tier| WireVolumeTier {
                    min_weekly_volume_usd_micros: tier.min_weekly_volume_usd_micros,
                    terms: WireFeeTerms::from(&tier.terms),
                })
                .collect(),
            operator_override: policy.operator_override.as_ref().map(WireFeeTerms::from),
            merchant_overrides: policy
                .merchant_overrides
                .iter()
                .map(|over| WireMerchantOverride {
                    merchant_id: over.merchant_id.clone(),
                    terms: WireFeeTerms::from(&over.terms),
                })
                .collect(),
            operator_markup_bps: policy.operator_markup_bps,
            operator_bps_cap: policy.operator_bps_cap,
        }
    }
}

impl From<WireFeePolicy> for FeePolicy {
    fn from(policy: WireFeePolicy) -> Self {
        Self {
            default_terms: FeeTerms::from(policy.default_terms),
            tiers: policy
                .tiers
                .into_iter()
                .map(|tier| VolumeTier {
                    min_weekly_volume_usd_micros: tier.min_weekly_volume_usd_micros,
                    terms: FeeTerms::from(tier.terms),
                })
                .collect(),
            operator_override: policy.operator_override.map(FeeTerms::from),
            merchant_overrides: policy
                .merchant_overrides
                .into_iter()
                .map(|over| MerchantOverride {
                    merchant_id: over.merchant_id,
                    terms: FeeTerms::from(over.terms),
                })
                .collect(),
            operator_markup_bps: policy.operator_markup_bps,
            operator_bps_cap: policy.operator_bps_cap,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireConfig {
    pub key_id: String,
    pub operator_id: String,
    pub epoch: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub grace_secs: u64,
    pub revoked_at: u64,
    pub revocation_mode: String,
    pub revocation_grace_days: u32,
    pub revocation_reason_code: u16,
    pub revocation_effective_at: u64,
    pub revocation_requested_by: String,
    pub revocation_second_approver: String,
    pub fee_policy: WireFeePolicy,
    pub flags: u64,
    pub signature_hex: String,
}

impl WireConfig {
    /// Wire producer half of the contract (cloud side / tests); the
    /// node itself only consumes wire configs.
    #[allow(dead_code)]
    #[must_use]
    pub fn from_signed(cfg: &SignedConfig, signature: &[u8]) -> Self {
        Self {
            key_id: cfg.key_id.clone(),
            operator_id: cfg.operator_id.clone(),
            epoch: cfg.epoch,
            issued_at: cfg.issued_at,
            expires_at: cfg.expires_at,
            grace_secs: cfg.grace_secs,
            revoked_at: cfg.revoked_at,
            revocation_mode: match cfg.revocation_mode {
                RevocationMode::Immediate => "immediate",
                RevocationMode::Grace => "grace",
            }
            .to_string(),
            revocation_grace_days: cfg.revocation_grace_days,
            revocation_reason_code: cfg.revocation_reason_code,
            revocation_effective_at: cfg.revocation_effective_at,
            revocation_requested_by: cfg.revocation_requested_by.clone(),
            revocation_second_approver: cfg.revocation_second_approver.clone(),
            fee_policy: WireFeePolicy::from(&cfg.fee_policy),
            flags: cfg.flags,
            signature_hex: hex::encode(signature),
        }
    }

    pub fn to_signed(&self) -> Result<SignedConfig, String> {
        let revocation_mode = match self.revocation_mode.as_str() {
            "immediate" => RevocationMode::Immediate,
            "grace" => RevocationMode::Grace,
            other => return Err(format!("unknown revocationMode '{other}'")),
        };
        Ok(SignedConfig {
            key_id: self.key_id.clone(),
            operator_id: self.operator_id.clone(),
            epoch: self.epoch,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            grace_secs: self.grace_secs,
            revoked_at: self.revoked_at,
            revocation_mode,
            revocation_grace_days: self.revocation_grace_days,
            revocation_reason_code: self.revocation_reason_code,
            revocation_effective_at: self.revocation_effective_at,
            revocation_requested_by: self.revocation_requested_by.clone(),
            revocation_second_approver: self.revocation_second_approver.clone(),
            fee_policy: FeePolicy::from(self.fee_policy.clone()),
            flags: self.flags,
        })
    }

    pub fn signature_bytes(&self) -> Result<Vec<u8>, String> {
        let raw = self.signature_hex.trim();
        if raw.is_empty() {
            return Err("unsigned: empty signatureHex".to_string());
        }
        hex::decode(raw).map_err(|e| format!("invalid signatureHex: {e}"))
    }

    pub fn decode(&self) -> Result<(SignedConfig, Vec<u8>), String> {
        Ok((self.to_signed()?, self.signature_bytes()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> WireConfig {
        WireConfig {
            operator_id: String::from("op-1"),
            key_id: String::from("platform-1"),
            epoch: 5,
            issued_at: 1_700_000_000,
            expires_at: 1_800_000_000,
            grace_secs: 604_800,
            fee_policy: WireFeePolicy {
                default_terms: WireFeeTerms {
                    flat_micros: 1_000_000,
                    platform_bps: 100,
                },
                tiers: alloc::vec![WireVolumeTier {
                    min_weekly_volume_usd_micros: 100_000_000_000,
                    terms: WireFeeTerms {
                        flat_micros: 1_000_000,
                        platform_bps: 90
                    },
                }],
                operator_override: None,
                merchant_overrides: alloc::vec![WireMerchantOverride {
                    merchant_id: String::from("m-1"),
                    terms: WireFeeTerms {
                        flat_micros: 1_000_000,
                        platform_bps: 80
                    },
                }],
                operator_markup_bps: 0,
                operator_bps_cap: 1500,
            },
            revoked_at: 0,
            revocation_mode: String::from("grace"),
            revocation_grace_days: 0,
            revocation_reason_code: 0,
            revocation_effective_at: 0,
            revocation_requested_by: String::new(),
            revocation_second_approver: String::new(),
            flags: 0,
            signature_hex: "00".repeat(64),
        }
    }

    #[test]
    fn wire_round_trips_through_signed() {
        let wire = sample();
        let (cfg, sig) = wire.decode().expect("decode");
        assert_eq!(sig, alloc::vec![0u8; 64]);
        let back = WireConfig::from_signed(&cfg, &sig);
        assert_eq!(back, wire);
    }

    #[test]
    fn unknown_json_fields_rejected_at_every_level() {
        let json = serde_json::to_string(&sample()).expect("serialize");
        assert!(
            json.contains("\"keyId\":\"platform-1\""),
            "camelCase pinned: {json}"
        );
        let cases = [
            json.replacen("\"flags\":0", "\"flags\":0,\"surprise\":1", 1),
            json.replacen(
                "\"platformBps\":100",
                "\"platformBps\":100,\"surprise\":1",
                1,
            ),
            json.replacen("\"feePolicy\":{", "\"feePolicy\":{\"surprise\":1,", 1),
            json.replacen(
                "\"minWeeklyVolumeUsdMicros\":100000000000",
                "\"minWeeklyVolumeUsdMicros\":100000000000,\"surprise\":1",
                1,
            ),
            json.replacen(
                "\"merchantId\":\"m-1\"",
                "\"merchantId\":\"m-1\",\"surprise\":1",
                1,
            ),
        ];
        for bad in cases {
            assert!(
                serde_json::from_str::<WireConfig>(&bad).is_err(),
                "unknown field must be rejected: {bad}"
            );
        }
        let bad_mode = json.replace(
            "\"revocationMode\":\"grace\"",
            "\"revocationMode\":\"later\"",
        );
        let parsed: WireConfig = serde_json::from_str(&bad_mode).expect("shape parses");
        assert!(
            parsed.to_signed().is_err(),
            "unknown revocationMode rejected"
        );
        let empty_sig = json.replace(&"00".repeat(64), "");
        let parsed: WireConfig = serde_json::from_str(&empty_sig).expect("shape parses");
        assert!(
            parsed.signature_bytes().is_err(),
            "empty signature rejected"
        );
    }
}
