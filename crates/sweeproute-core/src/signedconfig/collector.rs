//! Platform fee collector change policy (clause CORE-18).
//!
//! The opposite of a vendor-global fee destination switch: a change
//! is a signed document for exactly one operator and chain, needs a
//! distinct second approver, takes effect only after an operator
//! notice period during which the operator may veto, must stay
//! inside operator-set fee caps, and applies to new invoices only.
//! The platform collector is immutable in a deployed factory, so a
//! change names the new factory and collector pair together; an
//! invoice locks that pair at creation, the factory is committed in
//! its CREATE2 salt, and an existing deposit therefore keeps its
//! old factory, collector and fee terms forever. Pure and
//! verify-only: no signing key, no secret value (only a secret
//! manager reference), no IO and no clock.

use alloc::string::String;
use alloc::vec::Vec;
use ed25519_dalek::{Signature, VerifyingKey};

use crate::constants::{MAX_PLATFORM_FEE_BPS, MAX_PLATFORM_FLAT_USD_MICROS};

/// Domain separator for the signed canonical bytes.
pub const COLLECTOR_DOMAIN: &[u8] = b"sweeproute:platform-collector-change:v1";
/// Default minimum operator notice before a change can take effect.
pub const DEFAULT_MIN_NOTICE_SECS: u64 = 7 * 86_400;

/// A factory and its immutable platform fee collector, as one pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CollectorTarget {
    /// SweepFactory address for new deposits.
    pub factory: [u8; 20],
    /// Platform fee collector immutable in that factory.
    pub collector: [u8; 20],
}

/// One signed platform collector change for one operator and chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformCollectorChange {
    /// Pinned platform key identifier, not a secret.
    pub key_id: String,
    /// The one operator this change serves.
    pub operator_id: String,
    /// The one chain this change serves.
    pub chain_id: u64,
    /// Strictly increasing; anti-rollback and anti-replay.
    pub epoch: u64,
    /// Issue time, seconds.
    pub issued_at: u64,
    /// Earliest time new invoices may use the new target.
    pub effective_at: u64,
    /// Factory the operator must currently be using.
    pub old_factory: [u8; 20],
    /// Collector the operator must currently be using.
    pub old_collector: [u8; 20],
    /// New factory for new invoices only.
    pub new_factory: [u8; 20],
    /// New platform collector, immutable in the new factory.
    pub new_collector: [u8; 20],
    /// Platform flat fee for new invoices, USD micros.
    pub flat_micros: u32,
    /// Platform fee for new invoices, basis points.
    pub platform_bps: u16,
    /// Admin who requested the change.
    pub requested_by: String,
    /// Second approver, required and distinct from the requester.
    pub second_approver: String,
    /// Secret manager reference for the signing key, never a value.
    pub signing_key_ref: String,
}

/// Operator-set limits. These live on the operator node, never in
/// the signed document, so the vendor cannot widen them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperatorCollectorLimits {
    /// Most platform flat fee the operator accepts, USD micros.
    pub max_flat_micros: u32,
    /// Most platform fee the operator accepts, basis points.
    pub max_platform_bps: u16,
    /// Shortest notice the operator accepts, seconds.
    pub min_notice_secs: u64,
    /// Whether the operator keeps a veto during the notice period.
    pub veto_allowed: bool,
}

impl Default for OperatorCollectorLimits {
    fn default() -> Self {
        Self {
            max_flat_micros: MAX_PLATFORM_FLAT_USD_MICROS,
            max_platform_bps: MAX_PLATFORM_FEE_BPS,
            min_notice_secs: DEFAULT_MIN_NOTICE_SECS,
            veto_allowed: true,
        }
    }
}

/// Why a collector change was rejected. Every rejection is
/// fail-closed: current target, pending change and audit log are
/// left exactly as they were.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CollectorError {
    /// No signature was presented.
    Unsigned,
    /// Signature does not verify over the canonical bytes.
    BadSignature,
    /// Key identifier is not pinned, or the pinned key is invalid.
    UnknownKey,
    /// Epoch is not newer than the highest epoch already seen.
    EpochRollback,
    /// Change belongs to a different operator.
    WrongOperator,
    /// Change belongs to a different chain.
    WrongChain,
    /// The named old target is not the operator's current target.
    StaleOldTarget,
    /// New factory or collector is zero or unchanged.
    InvalidTarget,
    /// Requester and second approver are missing or identical.
    SecondApprovalMissing,
    /// Effective time is before issue plus the operator notice.
    NoticeTooShort,
    /// Fee terms exceed the CORE-1 caps or the operator caps.
    CapExceeded,
    /// Signing key field is not a secret manager reference.
    InvalidSecretRef,
    /// Veto named no pending change, or veto is disabled locally.
    NoPendingChange,
}

/// Deterministic canonical bytes: domain separator, length-prefixed
/// strings and fixed-width big-endian integers. Never sign JSON.
pub fn collector_canonical_bytes(c: &PlatformCollectorChange) -> Vec<u8> {
    let mut out = Vec::from(COLLECTOR_DOMAIN);
    for s in [
        &c.key_id,
        &c.operator_id,
        &c.requested_by,
        &c.second_approver,
        &c.signing_key_ref,
    ] {
        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    for n in [c.chain_id, c.epoch, c.issued_at, c.effective_at] {
        out.extend_from_slice(&n.to_be_bytes());
    }
    for a in [
        &c.old_factory,
        &c.old_collector,
        &c.new_factory,
        &c.new_collector,
    ] {
        out.extend_from_slice(a);
    }
    out.extend_from_slice(&c.flat_micros.to_be_bytes());
    out.extend_from_slice(&c.platform_bps.to_be_bytes());
    out
}

/// A secret manager reference only: `secret://<path>` with a short
/// path of plain name characters. Anything else, including a bare
/// key-looking value, is refused so a plaintext secret can never be
/// carried in a signed document, a database row or an audit entry.
fn valid_secret_ref(raw: &str) -> bool {
    let Some(path) = raw.strip_prefix("secret://") else {
        return false;
    };
    !path.is_empty()
        && path.len() <= 128
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        && !path.contains("..")
}

/// Audit event kinds for the append-only collector change log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CollectorAuditKind {
    /// A signed change was accepted into the notice period.
    Proposed,
    /// The operator vetoed the pending change.
    Vetoed,
    /// The pending change took effect for new invoices.
    Activated,
}

/// One append-only audit entry. Addresses and identities only; the
/// signing key appears as its secret manager reference, never a
/// value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectorAuditEntry {
    /// What happened.
    pub kind: CollectorAuditKind,
    /// Operator the change serves.
    pub operator_id: String,
    /// Chain the change serves.
    pub chain_id: u64,
    /// Signed change epoch.
    pub epoch: u64,
    /// Event time, seconds, as passed in by the caller.
    pub at: u64,
    /// Target before the event.
    pub old_target: CollectorTarget,
    /// Target named by the change.
    pub new_target: CollectorTarget,
    /// Admin who requested the change.
    pub requested_by: String,
    /// Distinct second approver.
    pub second_approver: String,
    /// Operator actor for a veto; empty otherwise.
    pub vetoed_by: String,
    /// Secret manager reference for the signing key.
    pub signing_key_ref: String,
}

/// Target locked into one invoice at creation. A copy, never a
/// reference to live policy, so a later change cannot reprice or
/// redirect this deposit; its factory is in the CREATE2 salt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockedCollector {
    /// Factory and collector locked for this invoice.
    pub target: CollectorTarget,
    /// Change epoch in force at creation; zero before any change.
    pub epoch: u64,
}

/// Operator-side collector policy for one chain: current target,
/// at most one pending change in its notice period, and the
/// append-only audit log. Persistence is the adapter's job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectorPolicy {
    operator_id: String,
    chain_id: u64,
    current: CollectorTarget,
    current_epoch: u64,
    highest_epoch: u64,
    pending: Option<PlatformCollectorChange>,
    limits: OperatorCollectorLimits,
    audit: Vec<CollectorAuditEntry>,
}

/// Signature check only, no state: adapters use it to tell exact
/// re-delivery of an already accepted change (idempotent) from a
/// tampered repeat (rejected) without duplicating verification.
pub fn verify_collector_change(
    c: &PlatformCollectorChange,
    sig: &[u8],
    pinned: &dyn Fn(&str) -> Option<[u8; 32]>,
) -> Result<(), CollectorError> {
    if sig.is_empty() {
        return Err(CollectorError::Unsigned);
    }
    let pk = pinned(&c.key_id).ok_or(CollectorError::UnknownKey)?;
    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| CollectorError::UnknownKey)?;
    let bytes: [u8; 64] = sig.try_into().map_err(|_| CollectorError::BadSignature)?;
    vk.verify_strict(
        &collector_canonical_bytes(c),
        &Signature::from_bytes(&bytes),
    )
    .map_err(|_| CollectorError::BadSignature)
}

impl CollectorPolicy {
    /// A policy starting from the operator's pinned factory pair.
    pub fn new(
        operator_id: &str,
        chain_id: u64,
        current: CollectorTarget,
        limits: OperatorCollectorLimits,
    ) -> Self {
        Self {
            operator_id: String::from(operator_id),
            chain_id,
            current,
            current_epoch: 0,
            highest_epoch: 0,
            pending: None,
            limits,
            audit: Vec::new(),
        }
    }

    /// Target new invoices use right now, before any activation
    /// check at a caller-supplied time.
    pub fn current(&self) -> CollectorTarget {
        self.current
    }

    /// Epoch of the change that set the current target; zero before
    /// any change. Adapters persist this with the current target.
    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    /// Highest change epoch ever accepted, including vetoed ones.
    /// Adapters persist this so a restart cannot replay an old or
    /// vetoed change.
    pub fn highest_epoch(&self) -> u64 {
        self.highest_epoch
    }

    /// The pending change in its notice period, if any, so adapters
    /// can persist and restore it across restarts.
    pub fn pending(&self) -> Option<&PlatformCollectorChange> {
        self.pending.as_ref()
    }

    /// Restores a policy persisted by an adapter. The audit log is
    /// the adapter's append-only file; the restored policy starts
    /// with an empty in-memory log and appends from there. A pending
    /// change whose epoch is not the highest, or whose old target
    /// is not current, is dropped fail-closed.
    pub fn restore(
        operator_id: &str,
        chain_id: u64,
        current: CollectorTarget,
        current_epoch: u64,
        highest_epoch: u64,
        pending: Option<PlatformCollectorChange>,
        limits: OperatorCollectorLimits,
    ) -> Self {
        let pending = pending.filter(|c| {
            c.operator_id == operator_id
                && c.chain_id == chain_id
                && c.epoch == highest_epoch
                && c.epoch > current_epoch
                && c.old_factory == current.factory
                && c.old_collector == current.collector
        });
        Self {
            operator_id: String::from(operator_id),
            chain_id,
            current,
            current_epoch,
            highest_epoch: highest_epoch.max(current_epoch),
            pending,
            limits,
            audit: Vec::new(),
        }
    }

    /// The append-only audit log, oldest first.
    pub fn audit_log(&self) -> &[CollectorAuditEntry] {
        &self.audit
    }

    /// Verifies a signed change and puts it into the notice period.
    /// It never takes effect here, however old its effective time:
    /// activation happens only in `lock_for_new_invoice`.
    pub fn propose(
        &mut self,
        c: PlatformCollectorChange,
        sig: &[u8],
        pinned: &dyn Fn(&str) -> Option<[u8; 32]>,
        now: u64,
    ) -> Result<CollectorAuditEntry, CollectorError> {
        if c.operator_id != self.operator_id {
            return Err(CollectorError::WrongOperator);
        }
        if c.chain_id != self.chain_id {
            return Err(CollectorError::WrongChain);
        }
        verify_collector_change(&c, sig, pinned)?;
        if c.epoch <= self.highest_epoch {
            return Err(CollectorError::EpochRollback);
        }
        if c.old_factory != self.current.factory || c.old_collector != self.current.collector {
            return Err(CollectorError::StaleOldTarget);
        }
        if c.new_factory == [0u8; 20]
            || c.new_collector == [0u8; 20]
            || c.new_factory == c.old_factory
            || c.new_collector == c.old_collector
        {
            return Err(CollectorError::InvalidTarget);
        }
        if c.requested_by.is_empty()
            || c.second_approver.is_empty()
            || c.second_approver == c.requested_by
        {
            return Err(CollectorError::SecondApprovalMissing);
        }
        if c.effective_at
            < c.issued_at
                .saturating_add(self.limits.min_notice_secs)
                .max(now.saturating_add(self.limits.min_notice_secs))
        {
            return Err(CollectorError::NoticeTooShort);
        }
        if c.flat_micros > MAX_PLATFORM_FLAT_USD_MICROS.min(self.limits.max_flat_micros)
            || c.platform_bps > MAX_PLATFORM_FEE_BPS.min(self.limits.max_platform_bps)
            || (c.flat_micros == 0 && c.platform_bps == 0)
        {
            return Err(CollectorError::CapExceeded);
        }
        if !valid_secret_ref(&c.signing_key_ref) {
            return Err(CollectorError::InvalidSecretRef);
        }
        let entry = CollectorAuditEntry {
            kind: CollectorAuditKind::Proposed,
            operator_id: c.operator_id.clone(),
            chain_id: c.chain_id,
            epoch: c.epoch,
            at: now,
            old_target: self.current,
            new_target: CollectorTarget {
                factory: c.new_factory,
                collector: c.new_collector,
            },
            requested_by: c.requested_by.clone(),
            second_approver: c.second_approver.clone(),
            vetoed_by: String::new(),
            signing_key_ref: c.signing_key_ref.clone(),
        };
        self.highest_epoch = c.epoch;
        self.pending = Some(c);
        self.audit.push(entry.clone());
        Ok(entry)
    }

    /// Operator veto during the notice period. A vetoed epoch is
    /// burned: the same signed change can never be replayed.
    pub fn veto(
        &mut self,
        epoch: u64,
        vetoed_by: &str,
        now: u64,
    ) -> Result<CollectorAuditEntry, CollectorError> {
        if !self.limits.veto_allowed || vetoed_by.is_empty() {
            return Err(CollectorError::NoPendingChange);
        }
        let pending = self
            .pending
            .as_ref()
            .filter(|c| c.epoch == epoch && now < c.effective_at)
            .ok_or(CollectorError::NoPendingChange)?;
        let entry = CollectorAuditEntry {
            kind: CollectorAuditKind::Vetoed,
            operator_id: pending.operator_id.clone(),
            chain_id: pending.chain_id,
            epoch: pending.epoch,
            at: now,
            old_target: self.current,
            new_target: CollectorTarget {
                factory: pending.new_factory,
                collector: pending.new_collector,
            },
            requested_by: pending.requested_by.clone(),
            second_approver: pending.second_approver.clone(),
            vetoed_by: String::from(vetoed_by),
            signing_key_ref: pending.signing_key_ref.clone(),
        };
        self.pending = None;
        self.audit.push(entry.clone());
        Ok(entry)
    }

    /// Locks the target for one new invoice at `now`, activating a
    /// pending change whose notice period has ended. Existing
    /// locks are copies and never move.
    pub fn lock_for_new_invoice(&mut self, now: u64) -> LockedCollector {
        if let Some(c) = self.pending.take() {
            if now >= c.effective_at {
                let old_target = self.current;
                self.current = CollectorTarget {
                    factory: c.new_factory,
                    collector: c.new_collector,
                };
                self.current_epoch = c.epoch;
                self.audit.push(CollectorAuditEntry {
                    kind: CollectorAuditKind::Activated,
                    operator_id: c.operator_id.clone(),
                    chain_id: c.chain_id,
                    epoch: c.epoch,
                    at: now,
                    old_target,
                    new_target: self.current,
                    requested_by: c.requested_by.clone(),
                    second_approver: c.second_approver.clone(),
                    vetoed_by: String::new(),
                    signing_key_ref: c.signing_key_ref.clone(),
                });
            } else {
                self.pending = Some(c);
            }
        }
        LockedCollector {
            target: self.current,
            epoch: self.current_epoch,
        }
    }
}
