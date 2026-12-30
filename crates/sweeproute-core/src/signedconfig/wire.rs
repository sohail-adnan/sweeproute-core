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

use super::collector::PlatformCollectorChange;
use super::{
    FeePolicy, FeeTerms, MerchantOverride, RailRegion, RegionSwitches, RevocationMode,
    SignedConfig, VolumeTier,
};
use crate::evm::{format_eip55, parse_address};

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
    /// Per-region fiat rail switches decided for this operator
    /// (CORE-16.E10). Only decided regions are listed; the field
    /// is absent when the config decides none, so wire documents
    /// written before this field existed still parse unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub region_switches: Vec<WireRegionSwitch>,
    /// Optional signed platform collector change (CORE-18). Absent
    /// on ordinary configs; when present the node verifies it first
    /// and a rejection refuses the whole wire fail-closed. It is
    /// signed separately over its own canonical bytes, so it never
    /// changes the signed-config canonical form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collector_change: Option<WireCollectorChange>,
    pub signature_hex: String,
}

/// One decided region switch on the wire. The region is named,
/// never numbered, so an admin reading the document sees exactly
/// what the cloud decided; unknown or repeated names are refused
/// by `WireConfig::to_signed`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireRegionSwitch {
    pub region: String,
    pub enabled: bool,
}

/// Wire JSON form of one signed platform collector change
/// (CORE-18). Conversion only; `collector::CollectorPolicy` and the
/// policy decide. The signing key is named by secret manager
/// reference only, never a value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireCollectorChange {
    pub key_id: String,
    pub operator_id: String,
    pub chain_id: u64,
    pub epoch: u64,
    pub issued_at: u64,
    pub effective_at: u64,
    pub old_factory: String,
    pub old_collector: String,
    pub new_factory: String,
    pub new_collector: String,
    pub flat_micros: u32,
    pub platform_bps: u16,
    pub requested_by: String,
    pub second_approver: String,
    pub signing_key_ref: String,
    pub signature_hex: String,
}

impl WireCollectorChange {
    pub fn decode(&self) -> Result<(PlatformCollectorChange, Vec<u8>), String> {
        let change = self.to_change()?;
        if self.signature_hex.trim().is_empty() {
            return Err("unsigned: empty signatureHex".to_string());
        }
        let sig = hex::decode(self.signature_hex.trim())
            .map_err(|e| format!("invalid signatureHex: {e}"))?;
        Ok((change, sig))
    }

    pub fn to_change(&self) -> Result<PlatformCollectorChange, String> {
        let addr = |raw: &str| parse_address(raw).map_err(|e| e.to_string());
        Ok(PlatformCollectorChange {
            key_id: self.key_id.clone(),
            operator_id: self.operator_id.clone(),
            chain_id: self.chain_id,
            epoch: self.epoch,
            issued_at: self.issued_at,
            effective_at: self.effective_at,
            old_factory: addr(&self.old_factory)?,
            old_collector: addr(&self.old_collector)?,
            new_factory: addr(&self.new_factory)?,
            new_collector: addr(&self.new_collector)?,
            flat_micros: self.flat_micros,
            platform_bps: self.platform_bps,
            requested_by: self.requested_by.clone(),
            second_approver: self.second_approver.clone(),
            signing_key_ref: self.signing_key_ref.clone(),
        })
    }

    /// Persisted-form producer: a restored pending change needs no
    /// signature again, it was verified before it was persisted and
    /// core restore drops it if it no longer matches current state.
    #[must_use]
    pub fn from_change(change: &PlatformCollectorChange) -> Self {
        Self {
            key_id: change.key_id.clone(),
            operator_id: change.operator_id.clone(),
            chain_id: change.chain_id,
            epoch: change.epoch,
            issued_at: change.issued_at,
            effective_at: change.effective_at,
            old_factory: format_eip55(&change.old_factory),
            old_collector: format_eip55(&change.old_collector),
            new_factory: format_eip55(&change.new_factory),
            new_collector: format_eip55(&change.new_collector),
            flat_micros: change.flat_micros,
            platform_bps: change.platform_bps,
            requested_by: change.requested_by.clone(),
            second_approver: change.second_approver.clone(),
            signing_key_ref: change.signing_key_ref.clone(),
            signature_hex: String::new(),
        }
    }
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
            region_switches: RailRegion::ALL
                .iter()
                .filter_map(|region| {
                    cfg.region_switches
                        .cloud_value(*region)
                        .map(|enabled| WireRegionSwitch {
                            region: region.wire().to_string(),
                            enabled,
                        })
                })
                .collect(),
            collector_change: None,
            signature_hex: hex::encode(signature),
        }
    }

    pub fn to_signed(&self) -> Result<SignedConfig, String> {
        let revocation_mode = match self.revocation_mode.as_str() {
            "immediate" => RevocationMode::Immediate,
            "grace" => RevocationMode::Grace,
            other => return Err(format!("unknown revocationMode '{other}'")),
        };
        let mut region_switches = RegionSwitches::empty();
        for entry in &self.region_switches {
            let region = RailRegion::from_wire(&entry.region)
                .ok_or_else(|| format!("unknown region '{}'", entry.region))?;
            if region_switches.cloud_value(region).is_some() {
                return Err(format!("duplicate region '{}'", entry.region));
            }
            region_switches = region_switches.with(region, entry.enabled);
        }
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
            region_switches,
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
            region_switches: alloc::vec![],
            collector_change: None,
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

    #[test]
    fn region_switches_ride_wire_and_decode() {
        // Absent when nothing is decided: old JSON still parses
        // and the field stays out of the serialized form.
        let plain = serde_json::to_string(&sample()).expect("serialize");
        assert!(!plain.contains("regionSwitches"), "{plain}");
        let parsed: WireConfig = serde_json::from_str(&plain).expect("parse");
        assert_eq!(parsed.region_switches.len(), 0);
        assert!(parsed
            .to_signed()
            .expect("signed")
            .region_switches
            .is_empty());

        // Decided regions ride by name and decode to the masks.
        let mut wire = sample();
        wire.region_switches = alloc::vec![
            WireRegionSwitch {
                region: String::from("upi"),
                enabled: true,
            },
            WireRegionSwitch {
                region: String::from("gulf"),
                enabled: false,
            },
        ];
        let json = serde_json::to_string(&wire).expect("serialize");
        assert!(json.contains("\"regionSwitches\""), "{json}");
        let back: WireConfig = serde_json::from_str(&json).expect("parse");
        assert_eq!(back, wire);
        let signed = back.to_signed().expect("signed");
        assert_eq!(
            signed.region_switches.cloud_value(RailRegion::Upi),
            Some(true)
        );
        assert_eq!(
            signed.region_switches.cloud_value(RailRegion::Gulf),
            Some(false)
        );
        assert_eq!(signed.region_switches.cloud_value(RailRegion::Spei), None);
        // And back out: from_signed reproduces the same wire list.
        let out = WireConfig::from_signed(&signed, &[0u8; 64]);
        assert_eq!(out.region_switches, wire.region_switches);

        // Unknown and repeated region names are refused.
        let mut bad = sample();
        bad.region_switches = alloc::vec![WireRegionSwitch {
            region: String::from("atlantis"),
            enabled: true,
        }];
        assert!(bad.to_signed().is_err(), "unknown region refused");
        let mut dup = sample();
        dup.region_switches = alloc::vec![
            WireRegionSwitch {
                region: String::from("upi"),
                enabled: true,
            },
            WireRegionSwitch {
                region: String::from("upi"),
                enabled: false,
            },
        ];
        assert!(dup.to_signed().is_err(), "duplicate region refused");
        // Unknown fields inside a region entry are rejected.
        let bad_json = json.replacen("\"region\":\"upi\"", "\"region\":\"upi\",\"surprise\":1", 1);
        assert!(serde_json::from_str::<WireConfig>(&bad_json).is_err());
    }

    fn sample_collector() -> WireCollectorChange {
        WireCollectorChange {
            key_id: String::from("platform-1"),
            operator_id: String::from("op-1"),
            chain_id: 84532,
            epoch: 3,
            issued_at: 1_700_000_000,
            effective_at: 1_700_604_800,
            old_factory: String::from("0x1111111111111111111111111111111111111111"),
            old_collector: String::from("0x2222222222222222222222222222222222222222"),
            new_factory: String::from("0x3333333333333333333333333333333333333333"),
            new_collector: String::from("0x4444444444444444444444444444444444444444"),
            flat_micros: 1_000_000,
            platform_bps: 100,
            requested_by: String::from("admin-a"),
            second_approver: String::from("admin-b"),
            signing_key_ref: String::from("secret://file/platform-signing"),
            signature_hex: "11".repeat(64),
        }
    }

    #[test]
    fn collector_change_rides_wire_and_decodes() {
        // Absent on ordinary configs: old JSON still parses, field
        // stays out of the serialized form.
        let plain = serde_json::to_string(&sample()).expect("serialize");
        assert!(!plain.contains("collectorChange"), "{plain}");
        let parsed: WireConfig = serde_json::from_str(&plain).expect("parse");
        assert_eq!(parsed.collector_change, None);

        let mut wire = sample();
        wire.collector_change = Some(sample_collector());
        let json = serde_json::to_string(&wire).expect("serialize");
        assert!(json.contains("\"collectorChange\""), "{json}");
        let back: WireConfig = serde_json::from_str(&json).expect("parse");
        assert_eq!(back, wire);

        let (change, sig) = sample_collector().decode().expect("decode");
        assert_eq!(sig, alloc::vec![0x11u8; 64]);
        assert_eq!(change.chain_id, 84532);
        assert_eq!(change.new_collector, [0x44; 20]);
        // from_change round-trips every field except the signature,
        // which a restored pending change no longer carries.
        let restored = WireCollectorChange::from_change(&change);
        assert_eq!(restored.signature_hex, "");
        assert_eq!(restored.new_factory, sample_collector().new_factory);

        // Unknown fields inside the collector change are rejected.
        let bad = json.replacen("\"chainId\":84532", "\"chainId\":84532,\"surprise\":1", 1);
        assert!(serde_json::from_str::<WireConfig>(&bad).is_err());

        // Unsigned or bad-address changes refuse to decode.
        let mut unsigned = sample_collector();
        unsigned.signature_hex = String::new();
        assert!(unsigned.decode().is_err());
        let mut bad_addr = sample_collector();
        bad_addr.new_collector = String::from("not-an-address");
        assert!(bad_addr.decode().is_err());
    }
}
