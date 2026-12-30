//! Signed config, licence grace, heartbeat, catch-up and per-operator
//! identity policy (clause CORE-16, SR-GAP-04/05, SR-ADD-05/06/07/10).
//!
//! Pure and verify-only: no signing key, no secret storage, no IO and
//! no clock. The cloud signs one config per operator; the node pins the
//! platform public key, verifies with the native `ed25519-dalek`
//! library, caches the last verified config and keeps using it through
//! any cloud or Cloudflare outage. Existing paid deposits always
//! settle; only new invoice creation can pause. The admin panel controls both
//! revocation modes per operator (Sohail, 2026-12-27): immediate
//! pauses new invoices on receipt with a second approver, grace
//! pauses at the signed effective time. The admin can never trap
//! funds, change old deposit terms, enable an absent module, or
//! reach operator or merchant secrets through this policy;
//! a cloud outage or heartbeat failure alone is never revocation.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use ed25519_dalek::{Signature, VerifyingKey};
use subtle::ConstantTimeEq;

/// Domain separator for the signed canonical bytes.
pub const DOMAIN: &[u8] = b"sweeproute:signed-config:v1";
/// Default licence grace after expiry: thirty days.
pub const DEFAULT_GRACE_SECS: u64 = 30 * 86_400;
/// Longest revocation grace the admin panel may set, in days.
pub const MAX_REVOCATION_GRACE_DAYS: u32 = 90;
/// Known module flag bits; signed flags may only name these, and the
/// node checks them against its compiled mask, so the admin can
/// never enable a module that was not compiled in.
pub const KNOWN_MODULE_FLAGS: u64 = 0b111_1111;

/// Per-operator revocation mode, chosen in the cloud admin panel and
/// carried inside the signed config. Both modes exist; the signed
/// policy decides, never the cloud's availability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationMode {
    /// New invoices pause immediately on receipt; second approver
    /// required.
    Immediate,
    /// New invoices pause at the signed effective time after the
    /// signed grace days.
    Grace,
}

impl RevocationMode {
    /// Stable wire value inside the canonical signed bytes.
    pub const fn wire(self) -> u8 {
        match self {
            RevocationMode::Immediate => 1,
            RevocationMode::Grace => 2,
        }
    }
}

/// One signed configuration document for exactly one operator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedConfig {
    /// Pinned platform key identifier, not a secret.
    pub key_id: String,
    /// The one operator this config serves.
    pub operator_id: String,
    /// Strictly increasing; anti-rollback.
    pub epoch: u64,
    /// Issue time, seconds.
    pub issued_at: u64,
    /// Licence expiry time, seconds.
    pub expires_at: u64,
    /// Grace after expiry during which new invoices still work.
    pub grace_secs: u64,
    /// Zero means not revoked. Any non-zero value is a signed
    /// revocation: new invoices pause immediately on receipt.
    pub revoked_at: u64,
    /// Revocation mode chosen per operator in the admin panel.
    pub revocation_mode: RevocationMode,
    /// Grace days for `Grace` mode; zero for `Immediate`.
    pub revocation_grace_days: u32,
    /// Non-zero reason code when revoked, zero otherwise.
    pub revocation_reason_code: u16,
    /// When new invoices pause; zero when not revoked.
    pub revocation_effective_at: u64,
    /// Admin who requested revocation; empty when not revoked.
    pub revocation_requested_by: String,
    /// Second approver, required and distinct for `Immediate`.
    pub revocation_second_approver: String,
    /// Signed fee policy (CORE-16.E9): platform default USD 1.00
    /// plus 1.00 percent, weekly-volume tiers, per-operator and
    /// per-merchant overrides, operator markup separate.
    pub fee_policy: FeePolicy,
    /// Module feature flag bits, default-safe.
    pub flags: u64,
    /// Per-region fiat rail switches decided by the cloud admin
    /// for this operator (CORE-16.E10). Empty means the config
    /// decides no region; see `regions` for the authority rule.
    pub region_switches: RegionSwitches,
}

/// Why a config was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// No signature was presented.
    Unsigned,
    /// Signature does not verify over the canonical bytes.
    BadSignature,
    /// Key identifier is not pinned, or the pinned key is invalid.
    UnknownKey,
    /// Epoch is not newer than the cached epoch.
    EpochRollback,
    /// Config belongs to a different operator.
    WrongOperator,
    /// Signed policy breaks an admin limit.
    InvalidPolicy(PolicyError),
}

/// Deterministic canonical bytes: domain separator, length-prefixed
/// strings and fixed-width big-endian integers. Never sign JSON.
pub fn canonical_bytes(c: &SignedConfig) -> Vec<u8> {
    let mut out = Vec::from(DOMAIN);
    for s in [
        &c.key_id,
        &c.operator_id,
        &c.revocation_requested_by,
        &c.revocation_second_approver,
    ] {
        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    for n in [
        c.epoch,
        c.issued_at,
        c.expires_at,
        c.grace_secs,
        c.revoked_at,
        c.revocation_effective_at,
    ] {
        out.extend_from_slice(&n.to_be_bytes());
    }
    out.push(c.revocation_mode.wire());
    out.extend_from_slice(&c.revocation_grace_days.to_be_bytes());
    out.extend_from_slice(&c.revocation_reason_code.to_be_bytes());
    push_fee_policy(&mut out, &c.fee_policy);
    out.extend_from_slice(&c.flags.to_be_bytes());
    // Region switches (CORE-16.E10) append only when the config
    // decides at least one region. A config that decides none
    // keeps the exact canonical bytes it had before this field
    // existed, so every signature issued earlier still verifies;
    // a config that decides any region signs the extended bytes,
    // so stripping the field from the wire breaks its signature.
    if !c.region_switches.is_empty() {
        out.extend_from_slice(&c.region_switches.decided_mask.to_be_bytes());
        out.extend_from_slice(&c.region_switches.enabled_mask.to_be_bytes());
    }
    out
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn push_terms(out: &mut Vec<u8>, terms: &FeeTerms) {
    out.extend_from_slice(&terms.flat_micros.to_be_bytes());
    out.extend_from_slice(&terms.platform_bps.to_be_bytes());
}

fn push_fee_policy(out: &mut Vec<u8>, policy: &FeePolicy) {
    push_terms(out, &policy.default_terms);
    out.extend_from_slice(&(policy.tiers.len() as u32).to_be_bytes());
    for tier in &policy.tiers {
        out.extend_from_slice(&tier.min_weekly_volume_usd_micros.to_be_bytes());
        push_terms(out, &tier.terms);
    }
    match &policy.operator_override {
        None => out.push(0),
        Some(terms) => {
            out.push(1);
            push_terms(out, terms);
        }
    }
    out.extend_from_slice(&(policy.merchant_overrides.len() as u32).to_be_bytes());
    for over in &policy.merchant_overrides {
        push_str(out, &over.merchant_id);
        push_terms(out, &over.terms);
    }
    out.extend_from_slice(&policy.operator_markup_bps.to_be_bytes());
    out.extend_from_slice(&policy.operator_bps_cap.to_be_bytes());
}

/// Verifies a config against the pinned platform keys.
///
/// `pinned` maps a key identifier to its 32-byte Ed25519 public key.
/// Expiry is not a verify failure: an expired but authentic config
/// still proves identity and drives the grace machine below.
pub fn verify_config(
    c: &SignedConfig,
    sig: &[u8],
    pinned: &dyn Fn(&str) -> Option<[u8; 32]>,
    expect_operator: &str,
    cached_epoch: u64,
) -> Result<(), ConfigError> {
    if sig.is_empty() {
        return Err(ConfigError::Unsigned);
    }
    if c.operator_id != expect_operator {
        return Err(ConfigError::WrongOperator);
    }
    let pk = pinned(&c.key_id).ok_or(ConfigError::UnknownKey)?;
    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| ConfigError::UnknownKey)?;
    let bytes: [u8; 64] = sig.try_into().map_err(|_| ConfigError::BadSignature)?;
    vk.verify_strict(&canonical_bytes(c), &Signature::from_bytes(&bytes))
        .map_err(|_| ConfigError::BadSignature)?;
    if c.epoch <= cached_epoch {
        return Err(ConfigError::EpochRollback);
    }
    validate_policy(c).map_err(ConfigError::InvalidPolicy)?;
    Ok(())
}

/// Licence state derived from the cached config alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LicenceState {
    /// Inside the licence term.
    Active,
    /// Past expiry, inside grace; new invoices still work.
    Grace,
    /// Past expiry plus grace; only new invoices pause.
    Expired,
    /// Signed revocation received; new invoices pause immediately.
    Revoked,
    /// Grace-mode revocation received; new invoices work until the
    /// signed effective time, with a visible warning.
    RevocationGrace,
    /// No verified config has ever been cached.
    NoLicence,
}

/// Pure licence rule. `trusted_now` is the maximum of the wall clock
/// and the latest trusted time seen, so clock rollback cannot extend
/// grace. Revocation needs no time check: receipt is the trigger.
pub fn licence_state(c: Option<&SignedConfig>, trusted_now: u64) -> LicenceState {
    let Some(c) = c else {
        return LicenceState::NoLicence;
    };
    if c.revoked_at != 0 {
        match c.revocation_mode {
            // Receipt is the trigger; no time check.
            RevocationMode::Immediate => return LicenceState::Revoked,
            RevocationMode::Grace => {
                if trusted_now >= c.revocation_effective_at {
                    return LicenceState::Revoked;
                }
                return LicenceState::RevocationGrace;
            }
        }
    }
    if trusted_now <= c.expires_at {
        return LicenceState::Active;
    }
    if trusted_now <= c.expires_at.saturating_add(c.grace_secs) {
        return LicenceState::Grace;
    }
    LicenceState::Expired
}

/// Only new invoice creation can pause, and only in these states.
pub fn may_create_invoice(s: LicenceState) -> bool {
    matches!(
        s,
        LicenceState::Active | LicenceState::Grace | LicenceState::RevocationGrace
    )
}

/// Existing paid deposits always settle: watcher, sweep, manual sweep
/// and webhooks never consult licence state, so funds are never
/// trapped, including after immediate revocation.
pub fn may_settle_existing(_s: LicenceState) -> bool {
    true
}

/// The node's cached last verified config. The node persists this
/// beside its database; this type is the pure policy half. Cloud or
/// heartbeat failure changes nothing here, so an outage alone can
/// never revoke or pause the operator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedConfig {
    operator_id: String,
    config: Option<SignedConfig>,
    highest_epoch: u64,
    last_trusted_time: u64,
}

impl CachedConfig {
    /// An empty cache for one operator.
    pub fn new(operator_id: &str) -> Self {
        Self {
            operator_id: String::from(operator_id),
            config: None,
            highest_epoch: 0,
            last_trusted_time: 0,
        }
    }

    /// Verifies and caches a newer config. A rejected config leaves
    /// the previous verified config untouched.
    pub fn apply(
        &mut self,
        c: SignedConfig,
        sig: &[u8],
        pinned: &dyn Fn(&str) -> Option<[u8; 32]>,
        wall_now: u64,
    ) -> Result<(), ConfigError> {
        verify_config(&c, sig, pinned, &self.operator_id, self.highest_epoch)?;
        self.highest_epoch = c.epoch;
        self.config = Some(c);
        self.observe_time(wall_now);
        Ok(())
    }

    /// Records a trusted time observation; time never moves backward.
    pub fn observe_time(&mut self, wall_now: u64) {
        self.last_trusted_time = self.last_trusted_time.max(wall_now);
    }

    /// Licence state at a wall-clock time, using trusted time.
    pub fn state(&self, wall_now: u64) -> LicenceState {
        licence_state(self.config.as_ref(), self.last_trusted_time.max(wall_now))
    }

    /// The cached verified config, if any.
    pub fn config(&self) -> Option<&SignedConfig> {
        self.config.as_ref()
    }
}

/// Heartbeat field allowlist, by construction. No field can carry
/// funds, keys or secrets.
pub const HEARTBEAT_FIELDS: [&str; 10] = [
    "operator_id",
    "node_version",
    "config_epoch",
    "licence_state",
    "healthy",
    "invoice_count",
    "swept_count",
    "webhook_dead_count",
    "seq",
    "sent_at",
];

/// Operator heartbeat: identity, version, epoch, health and counts
/// only. Heartbeat failure changes nothing locally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heartbeat {
    /// Operator identifier from the operator key, never the body.
    pub operator_id: String,
    /// Node software version.
    pub node_version: String,
    /// Epoch of the cached signed config in use.
    pub config_epoch: u64,
    /// Current licence state.
    pub licence_state: LicenceState,
    /// Node health summary.
    pub healthy: bool,
    /// Invoice count.
    pub invoice_count: u64,
    /// Swept count.
    pub swept_count: u64,
    /// Dead webhook count.
    pub webhook_dead_count: u64,
    /// Per-operator monotonic sequence.
    pub seq: u64,
    /// Send time, seconds.
    pub sent_at: u64,
}

/// Catch-up audit event kinds. Counts and state only, never money
/// movement instructions; the cloud copy is a report, never the
/// source of truth for money.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditKind {
    /// Heartbeat received.
    Heartbeat,
    /// A signed config was applied by the node.
    ConfigApplied,
    /// Licence state changed.
    LicenceStateChanged,
    /// An invoice was created.
    InvoiceCreated,
    /// A deposit was swept.
    Swept,
    /// A webhook went dead.
    WebhookDead,
}

/// One catch-up audit event, deduplicated on operator plus sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    /// Operator identifier.
    pub operator_id: String,
    /// Per-operator monotonic sequence, starting at one.
    pub seq: u64,
    /// Event kind.
    pub kind: AuditKind,
    /// Event time, seconds.
    pub at: u64,
}

/// Cloud-side catch-up inbox policy: replaying a batch after an
/// outage applies nothing twice. Persistence is the adapter's job;
/// its primary key is operator plus sequence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CatchupInbox {
    seen: BTreeSet<(String, u64)>,
    watermarks: BTreeMap<String, u64>,
}

impl CatchupInbox {
    /// An empty inbox.
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies a batch, returning how many events were new.
    pub fn apply_batch(&mut self, events: &[AuditEvent]) -> usize {
        let mut applied = 0;
        for e in events {
            if self.seen.insert((e.operator_id.clone(), e.seq)) {
                applied += 1;
                let wm = self.watermarks.entry(e.operator_id.clone()).or_insert(0);
                while self.seen.contains(&(e.operator_id.clone(), *wm + 1)) {
                    *wm += 1;
                }
            }
        }
        applied
    }

    /// Highest contiguous sequence applied for an operator.
    pub fn watermark(&self, operator_id: &str) -> u64 {
        self.watermarks.get(operator_id).copied().unwrap_or(0)
    }
}

/// Scope bit: send heartbeat and catch-up audit events.
pub const SCOPE_HEARTBEAT: u32 = 1;
/// Scope bit: read the operator's signed config.
pub const SCOPE_CONFIG_READ: u32 = 2;
/// Scope bit: operator administration.
pub const SCOPE_ADMIN: u32 = 4;

/// A per-operator key record. Only the hash of the secret is stored;
/// the secret itself never reaches this crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorKey {
    /// Operator identity, taken from this record only.
    pub operator_id: String,
    /// Key identifier.
    pub key_id: String,
    /// Hash of the key secret, computed by the adapter.
    pub secret_hash: [u8; 32],
    /// Scope bitmask.
    pub scopes: u32,
    /// Revoked keys are rejected at once.
    pub revoked: bool,
}

/// Why an operator request was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthError {
    /// Unknown key or hash mismatch.
    BadKey,
    /// Key has been revoked.
    Revoked,
    /// Key lacks the required scope.
    Scope,
    /// Request claimed a different operator than the key record.
    CrossOperator,
    /// Shared token presented while operator keys are required.
    SharedTokenDisabled,
}

/// Authorizes one operator request. Identity comes from the key
/// record and never from a claimed identifier in the request, so one
/// operator cannot act as another. Revoking one key leaves every
/// other operator working.
pub fn authorize_operator_key<'a>(
    record: Option<&'a OperatorKey>,
    presented_hash: &[u8; 32],
    required_scope: u32,
    claimed_operator: Option<&str>,
) -> Result<&'a str, AuthError> {
    let record = record.ok_or(AuthError::BadKey)?;
    if !bool::from(record.secret_hash.ct_eq(presented_hash)) {
        return Err(AuthError::BadKey);
    }
    if record.revoked {
        return Err(AuthError::Revoked);
    }
    if let Some(claimed) = claimed_operator {
        if claimed != record.operator_id {
            return Err(AuthError::CrossOperator);
        }
    }
    if record.scopes & required_scope != required_scope {
        return Err(AuthError::Scope);
    }
    Ok(&record.operator_id)
}

/// The old shared-token path: allowed only while operator keys are
/// not yet required, so rollout is reversible; rejected after that.
pub fn authorize_shared_token(require_operator_keys: bool) -> Result<(), AuthError> {
    if require_operator_keys {
        Err(AuthError::SharedTokenDisabled)
    } else {
        Ok(())
    }
}

/// Why a signed policy was refused even though it was authentic.
/// These are the admin limits, checked before signing in the cloud
/// and again after verifying in the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// Fee terms exceed the CORE-1 caps, so old deposit terms and
    /// the exact split cannot be rewritten by the panel.
    FeeCapExceeded,
    /// Flags name a module bit that does not exist or was not
    /// compiled into this node.
    UnknownModuleFlag,
    /// Region switches name a region bit this build does not
    /// know.
    UnknownRegionFlag,
    /// Region switches mark a region on without deciding it, so
    /// the map has no single meaning.
    RegionSwitchInconsistent,
    /// Revocation fields are inconsistent with the chosen mode.
    RevocationInconsistent,
    /// Immediate revocation lacks a distinct second approver.
    SecondApprovalMissing,
}

/// Checks the admin limits on a config. No field here can carry a
/// secret, trap existing funds, or block settlement: licence state
/// only ever gates new invoice creation.
pub fn validate_policy(c: &SignedConfig) -> Result<(), PolicyError> {
    validate_fee_policy(&c.fee_policy)?;
    if c.flags & !KNOWN_MODULE_FLAGS != 0 {
        return Err(PolicyError::UnknownModuleFlag);
    }
    if c.region_switches.decided_mask & !KNOWN_REGION_MASK != 0 {
        return Err(PolicyError::UnknownRegionFlag);
    }
    if c.region_switches.enabled_mask & !c.region_switches.decided_mask != 0 {
        return Err(PolicyError::RegionSwitchInconsistent);
    }
    if c.revoked_at == 0 {
        if c.revocation_effective_at != 0 || c.revocation_reason_code != 0 {
            return Err(PolicyError::RevocationInconsistent);
        }
        return Ok(());
    }
    if c.revocation_reason_code == 0 || c.revocation_requested_by.is_empty() {
        return Err(PolicyError::RevocationInconsistent);
    }
    match c.revocation_mode {
        RevocationMode::Immediate => {
            if c.revocation_grace_days != 0 || c.revocation_effective_at != c.revoked_at {
                return Err(PolicyError::RevocationInconsistent);
            }
            if c.revocation_second_approver.is_empty()
                || c.revocation_second_approver == c.revocation_requested_by
            {
                return Err(PolicyError::SecondApprovalMissing);
            }
        }
        RevocationMode::Grace => {
            let effective = u64::from(c.revocation_grace_days)
                .checked_mul(86_400)
                .and_then(|span| c.revoked_at.checked_add(span));
            if c.revocation_grace_days == 0
                || c.revocation_grace_days > MAX_REVOCATION_GRACE_DAYS
                || effective != Some(c.revocation_effective_at)
            {
                return Err(PolicyError::RevocationInconsistent);
            }
        }
    }
    Ok(())
}

/// Checks signed flags against the modules compiled into this node.
/// Admin configuration can disable a compiled module and can never
/// enable an absent one (CORE-13).
pub fn validate_flags_compiled(c: &SignedConfig, compiled_mask: u64) -> Result<(), PolicyError> {
    if c.flags & !compiled_mask != 0 {
        return Err(PolicyError::UnknownModuleFlag);
    }
    Ok(())
}

/// One append-only audit-log entry for a revocation or reactivation
/// decision. The signed config epoch is the version enforced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationAuditEntry {
    /// Operator the policy applies to.
    pub operator_id: String,
    /// Signed config version (epoch) carrying this decision.
    pub config_epoch: u64,
    /// Mode chosen in the admin panel.
    pub mode: RevocationMode,
    /// Grace days chosen (zero for immediate).
    pub grace_days: u32,
    /// Reason code chosen.
    pub reason_code: u16,
    /// Effective time for the new-invoice pause.
    pub effective_at: u64,
    /// Admin who requested it.
    pub requested_by: String,
    /// Second approver (immediate mode).
    pub second_approver: String,
    /// True when this entry reactivates a revoked operator.
    pub reactivation: bool,
}

/// Builds the audit entry for a config. A clean newer config after a
/// revoked one is a reactivation entry; a plain config after a plain
/// config needs no entry.
pub fn audit_entry_for(c: &SignedConfig, was_revoked: bool) -> Option<RevocationAuditEntry> {
    if c.revoked_at == 0 && !was_revoked {
        return None;
    }
    Some(RevocationAuditEntry {
        operator_id: c.operator_id.clone(),
        config_epoch: c.epoch,
        mode: c.revocation_mode,
        grace_days: c.revocation_grace_days,
        reason_code: c.revocation_reason_code,
        effective_at: c.revocation_effective_at,
        requested_by: c.revocation_requested_by.clone(),
        second_approver: c.revocation_second_approver.clone(),
        reactivation: c.revoked_at == 0,
    })
}

#[cfg(test)]
mod tests;

mod fees;
pub use fees::*;
pub mod collector;
mod regions;
pub use regions::*;
#[cfg(feature = "signedconfig-serde")]
pub mod wire;
