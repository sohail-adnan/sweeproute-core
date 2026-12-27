//! CORE-18 tests. Clause first, failing first: these failed to
//! compile before the collector-change policy existed.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::super::collector::*;
use ed25519_dalek::{Signer, SigningKey};

const OLD_FACTORY: [u8; 20] = [0x11; 20];
const OLD_COLLECTOR: [u8; 20] = [0x22; 20];
const NEW_FACTORY: [u8; 20] = [0x33; 20];
const NEW_COLLECTOR: [u8; 20] = [0x44; 20];
const NOTICE: u64 = 7 * 86_400;

fn change() -> PlatformCollectorChange {
    PlatformCollectorChange {
        key_id: "platform-test".into(),
        operator_id: "op-A".into(),
        chain_id: 84532,
        epoch: 3,
        issued_at: 1_000,
        effective_at: 1_000 + NOTICE,
        old_factory: OLD_FACTORY,
        old_collector: OLD_COLLECTOR,
        new_factory: NEW_FACTORY,
        new_collector: NEW_COLLECTOR,
        flat_micros: 1_000_000,
        platform_bps: 100,
        requested_by: "admin-1".into(),
        second_approver: "admin-2".into(),
        signing_key_ref: "secret://platform/collector-change-signing".into(),
    }
}

fn signed(c: &PlatformCollectorChange) -> (Vec<u8>, [u8; 32]) {
    // Test-only throwaway key, never a real key.
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    (
        sk.sign(&collector_canonical_bytes(c)).to_bytes().to_vec(),
        sk.verifying_key().to_bytes(),
    )
}

fn policy() -> CollectorPolicy {
    CollectorPolicy::new(
        "op-A",
        84532,
        CollectorTarget {
            factory: OLD_FACTORY,
            collector: OLD_COLLECTOR,
        },
        OperatorCollectorLimits::default(),
    )
}

#[test]
fn core18_new_invoices_only_old_deposit_locked() {
    let c = change();
    let (sig, pk) = signed(&c);
    let pin = |id: &str| (id == "platform-test").then_some(pk);
    let mut p = policy();
    // Deposit locked before the change keeps old factory+collector.
    let old_lock = p.lock_for_new_invoice(1_000);
    assert_eq!(old_lock.target.collector, OLD_COLLECTOR);
    let audit = p.propose(c, &sig, &pin, 1_000).unwrap();
    assert_eq!(audit.kind, CollectorAuditKind::Proposed);
    // During notice, new invoices still lock the old target.
    assert_eq!(
        p.lock_for_new_invoice(1_000 + NOTICE - 1).target.collector,
        OLD_COLLECTOR
    );
    // At effective time, only new invoices lock the new target.
    let new_lock = p.lock_for_new_invoice(1_000 + NOTICE);
    assert_eq!(new_lock.target.factory, NEW_FACTORY);
    assert_eq!(new_lock.target.collector, NEW_COLLECTOR);
    assert_eq!(new_lock.epoch, 3);
    // The old lock is a copy and never moves.
    assert_eq!(old_lock.target.factory, OLD_FACTORY);
    assert_eq!(old_lock.target.collector, OLD_COLLECTOR);
    assert_eq!(p.audit_log().len(), 2);
    assert_eq!(p.audit_log()[1].kind, CollectorAuditKind::Activated);
}

#[test]
fn core18_tamper_unsigned_old_wrong_operator_fail_closed() {
    let c = change();
    let (sig, pk) = signed(&c);
    let pin = |id: &str| (id == "platform-test").then_some(pk);
    let mut p = policy();
    let mut t = c.clone();
    t.new_collector = [0x99; 20];
    assert_eq!(
        p.propose(t, &sig, &pin, 1_000),
        Err(CollectorError::BadSignature)
    );
    assert_eq!(
        p.propose(c.clone(), &[], &pin, 1_000),
        Err(CollectorError::Unsigned)
    );
    let mut wrong = c.clone();
    wrong.operator_id = "op-B".into();
    let (wsig, _) = signed(&wrong);
    assert_eq!(
        p.propose(wrong, &wsig, &pin, 1_000),
        Err(CollectorError::WrongOperator)
    );
    let pin_none = |_: &str| None;
    assert_eq!(
        p.propose(c.clone(), &sig, &pin_none, 1_000),
        Err(CollectorError::UnknownKey)
    );
    // Nothing changed and nothing was audited as accepted.
    assert_eq!(p.current().collector, OLD_COLLECTOR);
    assert!(p.audit_log().is_empty());
    // Apply once, then replay (old epoch) is rejected.
    p.propose(c.clone(), &sig, &pin, 1_000).unwrap();
    assert_eq!(
        p.propose(c, &sig, &pin, 1_001),
        Err(CollectorError::EpochRollback)
    );
}

#[test]
fn core18_second_approval_notice_cap_and_secret_ref() {
    let pin_of = |pk: [u8; 32]| move |id: &str| (id == "platform-test").then_some(pk);
    // Same admin twice: no second approval.
    let mut solo = change();
    solo.second_approver = "admin-1".into();
    let (sig, pk) = signed(&solo);
    assert_eq!(
        policy().propose(solo, &sig, &pin_of(pk), 1_000),
        Err(CollectorError::SecondApprovalMissing)
    );
    // Notice shorter than the operator minimum.
    let mut fast = change();
    fast.effective_at = 1_001;
    let (sig, pk) = signed(&fast);
    assert_eq!(
        policy().propose(fast, &sig, &pin_of(pk), 1_000),
        Err(CollectorError::NoticeTooShort)
    );
    // Fee above the operator cap, even though signed.
    let mut capped = CollectorPolicy::new(
        "op-A",
        84532,
        CollectorTarget {
            factory: OLD_FACTORY,
            collector: OLD_COLLECTOR,
        },
        OperatorCollectorLimits {
            max_flat_micros: 500_000,
            ..Default::default()
        },
    );
    let (sig, pk) = signed(&change());
    assert_eq!(
        capped.propose(change(), &sig, &pin_of(pk), 1_000),
        Err(CollectorError::CapExceeded)
    );
    // Plaintext-looking signing material is not a secret reference.
    let mut plain = change();
    plain.signing_key_ref = "abcd1234".into();
    let (sig, pk) = signed(&plain);
    assert_eq!(
        policy().propose(plain, &sig, &pin_of(pk), 1_000),
        Err(CollectorError::InvalidSecretRef)
    );
    // Zero / unchanged / wrong-chain / stale-old targets fail closed.
    for mutate in [
        |c: &mut PlatformCollectorChange| c.new_collector = [0; 20],
        |c: &mut PlatformCollectorChange| c.new_collector = OLD_COLLECTOR,
        |c: &mut PlatformCollectorChange| c.chain_id = 8453,
        |c: &mut PlatformCollectorChange| c.old_collector = [0x55; 20],
    ] {
        let mut bad = change();
        mutate(&mut bad);
        let (sig, pk) = signed(&bad);
        assert!(policy().propose(bad, &sig, &pin_of(pk), 1_000).is_err());
    }
}

#[test]
fn core18_operator_veto_before_effective_blocks_forever() {
    let c = change();
    let (sig, pk) = signed(&c);
    let pin = |id: &str| (id == "platform-test").then_some(pk);
    let mut p = policy();
    p.propose(c.clone(), &sig, &pin, 1_000).unwrap();
    let audit = p.veto(3, "operator-admin", 2_000).unwrap();
    assert_eq!(audit.kind, CollectorAuditKind::Vetoed);
    assert_eq!(
        p.lock_for_new_invoice(1_000 + NOTICE).target.collector,
        OLD_COLLECTOR
    );
    // The vetoed epoch can never be replayed.
    assert_eq!(
        p.propose(c, &sig, &pin, 2_001),
        Err(CollectorError::EpochRollback)
    );
    // Veto after activation is too late and changes nothing.
    let mut p2 = policy();
    let c2 = change();
    let (sig2, _) = signed(&c2);
    p2.propose(c2, &sig2, &pin, 1_000).unwrap();
    assert_eq!(
        p2.lock_for_new_invoice(1_000 + NOTICE).target.collector,
        NEW_COLLECTOR
    );
    assert_eq!(
        p2.veto(3, "operator-admin", 1_000 + NOTICE),
        Err(CollectorError::NoPendingChange)
    );
}

#[test]
fn core18_restore_keeps_veto_and_pending_across_restart() {
    let c = change();
    let (sig, pk) = signed(&c);
    let pin = |id: &str| (id == "platform-test").then_some(pk);
    let mut p = policy();
    p.propose(c.clone(), &sig, &pin, 1_000).unwrap();
    // Restart during notice: pending survives, replay still rejected.
    let mut restored = CollectorPolicy::restore(
        "op-A",
        84532,
        p.current(),
        p.current_epoch(),
        p.highest_epoch(),
        p.pending().cloned(),
        OperatorCollectorLimits::default(),
    );
    assert_eq!(
        restored.propose(c.clone(), &sig, &pin, 1_001),
        Err(CollectorError::EpochRollback)
    );
    assert_eq!(
        restored
            .lock_for_new_invoice(1_000 + NOTICE)
            .target
            .collector,
        NEW_COLLECTOR
    );
    // Restart after veto: highest epoch kept, vetoed change stays dead.
    let mut p2 = policy();
    p2.propose(c.clone(), &sig, &pin, 1_000).unwrap();
    p2.veto(3, "operator-admin", 2_000).unwrap();
    let mut restored2 = CollectorPolicy::restore(
        "op-A",
        84532,
        p2.current(),
        p2.current_epoch(),
        p2.highest_epoch(),
        p2.pending().cloned(),
        OperatorCollectorLimits::default(),
    );
    assert_eq!(
        restored2.propose(c, &sig, &pin, 2_001),
        Err(CollectorError::EpochRollback)
    );
    assert_eq!(
        restored2
            .lock_for_new_invoice(1_000 + NOTICE)
            .target
            .collector,
        OLD_COLLECTOR
    );
}

#[test]
fn core18_canonical_bytes_golden_vector() {
    // Golden vector shared with node/cloud adapters: any field-order
    // or domain change breaks this exact byte string.
    let bytes = collector_canonical_bytes(&change());
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, GOLDEN_CANONICAL_HEX);
}

const GOLDEN_CANONICAL_HEX: &str = "7377656570726f7574653a706c6174666f726d2d636f6c6c6563746f722d6368616e67653a76310000000d706c6174666f726d2d74657374000000046f702d410000000761646d696e2d310000000761646d696e2d320000002a7365637265743a2f2f706c6174666f726d2f636f6c6c6563746f722d6368616e67652d7369676e696e670000000000014a34000000000000000300000000000003e80000000000093e681111111111111111111111111111111111111111222222222222222222222222222222222222222233333333333333333333333333333333333333334444444444444444444444444444444444444444000f42400064";
