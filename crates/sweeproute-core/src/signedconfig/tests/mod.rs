//! CORE-16 tests. Clause first, failing first: these failed to
//! compile before the module existed.
use super::*;
use ed25519_dalek::{Signer, SigningKey};

fn cfg() -> SignedConfig {
    SignedConfig {
        key_id: "platform-test".into(),
        operator_id: "op-A".into(),
        epoch: 7,
        issued_at: 1000,
        expires_at: 2000,
        grace_secs: DEFAULT_GRACE_SECS,
        revoked_at: 0,
        revocation_mode: RevocationMode::Grace,
        revocation_grace_days: 0,
        revocation_reason_code: 0,
        revocation_effective_at: 0,
        revocation_requested_by: String::new(),
        revocation_second_approver: String::new(),
        fee_policy: FeePolicy::platform_default(),
        flags: 0,
        region_switches: RegionSwitches::empty(),
    }
}
fn signed(c: &SignedConfig) -> (Vec<u8>, [u8; 32]) {
    // Test-only throwaway key, never a real key.
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    (
        sk.sign(&canonical_bytes(c)).to_bytes().to_vec(),
        sk.verifying_key().to_bytes(),
    )
}

#[test]
fn core16_tampered_expired_unsigned_rejected() {
    let c = cfg();
    let (sig, pk) = signed(&c);
    let pin = |id: &str| (id == "platform-test").then_some(pk);
    assert_eq!(verify_config(&c, &sig, &pin, "op-A", 6), Ok(()));
    let mut t = c.clone();
    t.fee_policy.default_terms.platform_bps = 0;
    assert_eq!(
        verify_config(&t, &sig, &pin, "op-A", 6),
        Err(ConfigError::BadSignature)
    );
    assert_eq!(
        verify_config(&c, &[], &pin, "op-A", 6),
        Err(ConfigError::Unsigned)
    );
    assert_eq!(
        verify_config(&c, &sig, &pin, "op-B", 6),
        Err(ConfigError::WrongOperator)
    );
    assert_eq!(
        verify_config(&c, &sig, &pin, "op-A", 7),
        Err(ConfigError::EpochRollback)
    );
    let pin_none = |_: &str| None;
    assert_eq!(
        verify_config(&c, &sig, &pin_none, "op-A", 6),
        Err(ConfigError::UnknownKey)
    );
}

#[test]
fn core16_outage_grace_existing_always_settles() {
    let c = cfg();
    let (sig, pk) = signed(&c);
    let pin = |id: &str| (id == "platform-test").then_some(pk);
    let mut cache = CachedConfig::new("op-A");
    cache.apply(c.clone(), &sig, &pin, 1500).unwrap();
    // Cloud unreachable: cached config alone decides, no heartbeat input.
    assert_eq!(cache.state(1500), LicenceState::Active);
    assert_eq!(cache.state(2000 + 86_400), LicenceState::Grace);
    assert!(may_create_invoice(cache.state(2000 + 86_400)));
    assert_eq!(
        cache.state(2000 + DEFAULT_GRACE_SECS + 1),
        LicenceState::Expired
    );
    assert!(!may_create_invoice(LicenceState::Expired));
    for s in [
        LicenceState::Active,
        LicenceState::Grace,
        LicenceState::Expired,
        LicenceState::Revoked,
        LicenceState::NoLicence,
    ] {
        assert!(
            may_settle_existing(s),
            "existing paid deposits always sweep: {s:?}"
        );
    }
    // A valid newer config resumes new invoices by itself.
    let mut c2 = cfg();
    c2.epoch = 8;
    c2.expires_at = 2000 + DEFAULT_GRACE_SECS + 100_000;
    let (sig2, _) = signed(&c2);
    cache
        .apply(c2, &sig2, &pin, 2000 + DEFAULT_GRACE_SECS + 2)
        .unwrap();
    assert_eq!(
        cache.state(2000 + DEFAULT_GRACE_SECS + 2),
        LicenceState::Active
    );
}

#[test]
fn core16_revocation_both_modes_and_reactivation() {
    let pin_of = |pk: [u8; 32]| move |id: &str| (id == "platform-test").then_some(pk);
    // Immediate mode: receipt pauses new invoices at once, even with
    // the local clock before revoked_at; old paid deposits sweep.
    let mut c = cfg();
    c.epoch = 9;
    c.revoked_at = 1600;
    c.revocation_mode = RevocationMode::Immediate;
    c.revocation_reason_code = 3;
    c.revocation_effective_at = 1600;
    c.revocation_requested_by = "admin-1".into();
    c.revocation_second_approver = "admin-2".into();
    let (sig, pk) = signed(&c);
    let pin = pin_of(pk);
    let mut cache = CachedConfig::new("op-A");
    cache.apply(c.clone(), &sig, &pin, 1500).unwrap();
    assert_eq!(cache.state(1500), LicenceState::Revoked);
    assert!(!may_create_invoice(LicenceState::Revoked));
    assert!(may_settle_existing(LicenceState::Revoked));
    let entry = audit_entry_for(&c, false).unwrap();
    assert_eq!(entry.config_epoch, 9);
    assert_eq!(entry.mode, RevocationMode::Immediate);
    assert_eq!(entry.second_approver, "admin-2");
    assert!(!entry.reactivation);
    // Reactivation: clean signed config at a newer epoch.
    let mut back = cfg();
    back.epoch = 10;
    back.expires_at = 100_000;
    let (sig_back, _) = signed(&back);
    cache.apply(back.clone(), &sig_back, &pin, 1700).unwrap();
    assert_eq!(cache.state(1700), LicenceState::Active);
    assert!(audit_entry_for(&back, true).unwrap().reactivation);
    // Replaying the old revocation after reactivation is rejected.
    assert_eq!(
        cache.apply(c, &sig, &pin, 1800),
        Err(ConfigError::EpochRollback)
    );
    // Grace mode: warning state, new invoices work until effective
    // time, then pause; existing deposits sweep throughout, and the
    // cached policy enforces this during a cloud outage.
    let mut g = cfg();
    g.epoch = 9;
    g.revoked_at = 1600;
    g.revocation_mode = RevocationMode::Grace;
    g.revocation_grace_days = 7;
    g.revocation_reason_code = 5;
    g.revocation_effective_at = 1600 + 7 * 86_400;
    g.revocation_requested_by = "admin-1".into();
    let (gsig, _) = signed(&g);
    let mut gcache = CachedConfig::new("op-A");
    gcache.apply(g.clone(), &gsig, &pin, 1600).unwrap();
    assert_eq!(gcache.state(1600), LicenceState::RevocationGrace);
    assert!(may_create_invoice(LicenceState::RevocationGrace));
    assert_eq!(
        gcache.state(1600 + 7 * 86_400 - 1),
        LicenceState::RevocationGrace
    );
    assert_eq!(gcache.state(1600 + 7 * 86_400), LicenceState::Revoked);
    assert!(may_settle_existing(gcache.state(1600 + 7 * 86_400)));
    assert_eq!(audit_entry_for(&g, false).unwrap().grace_days, 7);
    // Tampering with the mode breaks the signature.
    let mut tampered = g.clone();
    tampered.revocation_mode = RevocationMode::Immediate;
    assert_eq!(
        verify_config(&tampered, &gsig, &pin, "op-A", 8),
        Err(ConfigError::BadSignature)
    );
    // Outage / heartbeat failure alone is NOT revocation.
    let c2 = cfg();
    let (sig2, _) = signed(&c2);
    let mut cache2 = CachedConfig::new("op-A");
    cache2.apply(c2, &sig2, &pin, 1500).unwrap();
    assert_eq!(cache2.state(1500), LicenceState::Active);
    assert_eq!(cache2.state(2000 + 86_400), LicenceState::Grace);
}

#[test]
fn core16_admin_limits_cannot_trap_or_exceed() {
    let (_, pk) = signed(&cfg());
    let pin = |id: &str| (id == "platform-test").then_some(pk);
    // Correctly signed but over the CORE-1 fee cap: rejected.
    let mut over = cfg();
    over.fee_policy.tiers.push(VolumeTier {
        min_weekly_volume_usd_micros: 1,
        terms: FeeTerms {
            flat_micros: 0,
            platform_bps: 101,
        },
    });
    let (sig, _) = signed(&over);
    assert_eq!(
        verify_config(&over, &sig, &pin, "op-A", 6),
        Err(ConfigError::InvalidPolicy(PolicyError::FeeCapExceeded))
    );
    // Unknown module flag, and a known flag not compiled in.
    let mut flagged = cfg();
    flagged.flags = 1 << 20;
    let (sig, _) = signed(&flagged);
    assert_eq!(
        verify_config(&flagged, &sig, &pin, "op-A", 6),
        Err(ConfigError::InvalidPolicy(PolicyError::UnknownModuleFlag))
    );
    let mut known = cfg();
    known.flags = 0b10;
    assert_eq!(
        validate_flags_compiled(&known, 0b01),
        Err(PolicyError::UnknownModuleFlag)
    );
    assert_eq!(validate_flags_compiled(&known, 0b11), Ok(()));
    // Immediate revocation without a distinct second approver.
    let mut solo = cfg();
    solo.revoked_at = 1600;
    solo.revocation_mode = RevocationMode::Immediate;
    solo.revocation_reason_code = 3;
    solo.revocation_effective_at = 1600;
    solo.revocation_requested_by = "admin-1".into();
    solo.revocation_second_approver = "admin-1".into();
    let (sig, _) = signed(&solo);
    assert_eq!(
        verify_config(&solo, &sig, &pin, "op-A", 6),
        Err(ConfigError::InvalidPolicy(
            PolicyError::SecondApprovalMissing
        ))
    );
    // Grace mode with a lying effective time.
    let mut lying = cfg();
    lying.revoked_at = 1600;
    lying.revocation_grace_days = 7;
    lying.revocation_reason_code = 5;
    lying.revocation_effective_at = 1600;
    lying.revocation_requested_by = "admin-1".into();
    assert_eq!(
        validate_policy(&lying),
        Err(PolicyError::RevocationInconsistent)
    );
}

#[test]
fn core16_heartbeat_allowlist_no_secrets() {
    let h = Heartbeat {
        operator_id: "op-A".into(),
        node_version: "0.1.0".into(),
        config_epoch: 7,
        licence_state: LicenceState::Active,
        healthy: true,
        invoice_count: 3,
        swept_count: 2,
        webhook_dead_count: 0,
        seq: 1,
        sent_at: 1500,
    };
    assert_eq!(h.operator_id, "op-A");
    for banned in [
        "fund", "key", "secret", "token", "amount", "address", "merchant",
    ] {
        assert!(
            !HEARTBEAT_FIELDS.iter().any(|f| f.contains(banned)),
            "{banned}"
        );
    }
}

#[test]
fn core16_duplicate_catchup_no_duplicate() {
    let ev = |seq: u64| AuditEvent {
        operator_id: "op-A".into(),
        seq,
        kind: AuditKind::Swept,
        at: 1500 + seq,
    };
    let mut inbox = CatchupInbox::new();
    assert_eq!(inbox.apply_batch(&[ev(1), ev(2), ev(3)]), 3);
    assert_eq!(inbox.watermark("op-A"), 3);
    assert_eq!(inbox.apply_batch(&[ev(1), ev(2), ev(3)]), 0);
    assert_eq!(inbox.watermark("op-A"), 3);
    // Another operator's sequence is independent.
    let mut other = ev(1);
    other.operator_id = "op-B".into();
    assert_eq!(inbox.apply_batch(&[other]), 1);
    assert_eq!(inbox.watermark("op-B"), 1);
}

#[test]
fn core16_clock_rollback_no_grace_extension() {
    let c = cfg();
    let (sig, pk) = signed(&c);
    let pin = |id: &str| (id == "platform-test").then_some(pk);
    let mut cache = CachedConfig::new("op-A");
    cache
        .apply(c, &sig, &pin, 2000 + DEFAULT_GRACE_SECS + 10)
        .unwrap();
    // Wall clock rolled back into grace: trusted time does not follow.
    assert_eq!(cache.state(2100), LicenceState::Expired);
}

#[test]
fn core16_outage_within_licence_term_stays_active() {
    let mut c = cfg();
    c.expires_at = 1000 + 365 * 86_400;
    let (sig, pk) = signed(&c);
    let pin = |id: &str| (id == "platform-test").then_some(pk);
    let mut cache = CachedConfig::new("op-A");
    cache.apply(c.clone(), &sig, &pin, 1500).unwrap();
    // No newer config or heartbeat arrives during a long outage.
    assert_eq!(cache.state(c.expires_at), LicenceState::Active);
    assert!(may_create_invoice(cache.state(c.expires_at)));
    assert_eq!(cache.config(), Some(&c));
}

#[test]
fn core16_revocation_grace_still_settles_existing() {
    // The other LicenceState variants are covered by
    // core16_outage_grace_existing_always_settles.
    assert!(may_settle_existing(LicenceState::RevocationGrace));
}

#[test]
fn core16_rejected_apply_keeps_previous_config_and_state() {
    let c = cfg();
    let (sig, pk) = signed(&c);
    let pin = |id: &str| (id == "platform-test").then_some(pk);
    let mut cache = CachedConfig::new("op-A");
    cache.apply(c.clone(), &sig, &pin, 1500).unwrap();
    // Unsigned newer revocation config is rejected and changes nothing.
    let mut unsigned = c.clone();
    unsigned.epoch = 8;
    unsigned.revoked_at = 1600;
    unsigned.revocation_mode = RevocationMode::Immediate;
    unsigned.revocation_reason_code = 3;
    unsigned.revocation_effective_at = 1600;
    unsigned.revocation_requested_by = "admin-1".into();
    unsigned.revocation_second_approver = "admin-2".into();
    assert_eq!(
        cache.apply(unsigned, &[], &pin, 1600),
        Err(ConfigError::Unsigned)
    );
    assert_eq!(cache.config(), Some(&c));
    assert_eq!(cache.state(1600), LicenceState::Active);
    // Signed but invalid policy at a newer epoch is also rejected.
    let mut bad = c.clone();
    bad.epoch = 8;
    bad.flags = 1 << 20;
    let (bad_sig, _) = signed(&bad);
    assert_eq!(
        cache.apply(bad, &bad_sig, &pin, 1600),
        Err(ConfigError::InvalidPolicy(PolicyError::UnknownModuleFlag))
    );
    assert_eq!(cache.config(), Some(&c));
    assert_eq!(cache.state(1600), LicenceState::Active);
}

#[test]
fn core16_operator_key_isolation_and_shared_token() {
    let hash_a = [1u8; 32];
    let hash_b = [2u8; 32];
    let key_a = OperatorKey {
        operator_id: "op-A".into(),
        key_id: "k1".into(),
        secret_hash: hash_a,
        scopes: SCOPE_HEARTBEAT | SCOPE_CONFIG_READ,
        revoked: false,
    };
    assert_eq!(
        authorize_operator_key(Some(&key_a), &hash_a, SCOPE_HEARTBEAT, None),
        Ok("op-A")
    );
    // Claimed identity in the request can never override the key record.
    assert_eq!(
        authorize_operator_key(Some(&key_a), &hash_a, SCOPE_HEARTBEAT, Some("op-B")),
        Err(AuthError::CrossOperator)
    );
    assert_eq!(
        authorize_operator_key(Some(&key_a), &hash_b, SCOPE_HEARTBEAT, None),
        Err(AuthError::BadKey)
    );
    assert_eq!(
        authorize_operator_key(Some(&key_a), &hash_a, SCOPE_ADMIN, None),
        Err(AuthError::Scope)
    );
    assert_eq!(
        authorize_operator_key(None, &hash_a, SCOPE_HEARTBEAT, None),
        Err(AuthError::BadKey)
    );
    let mut revoked = key_a.clone();
    revoked.revoked = true;
    assert_eq!(
        authorize_operator_key(Some(&revoked), &hash_a, SCOPE_HEARTBEAT, None),
        Err(AuthError::Revoked)
    );
    // Revoking A leaves B working.
    let key_b = OperatorKey {
        operator_id: "op-B".into(),
        key_id: "k2".into(),
        secret_hash: hash_b,
        scopes: SCOPE_HEARTBEAT,
        revoked: false,
    };
    assert_eq!(
        authorize_operator_key(Some(&key_b), &hash_b, SCOPE_HEARTBEAT, None),
        Ok("op-B")
    );
    assert_eq!(
        authorize_shared_token(true),
        Err(AuthError::SharedTokenDisabled)
    );
    assert_eq!(authorize_shared_token(false), Ok(()));
}

#[test]
fn core16_fee_policy_preview_bounds_and_locking() {
    let pin_of = |pk: [u8; 32]| move |id: &str| (id == "platform-test").then_some(pk);
    // Policy: default $1+1%, tier at $10k/week -> $0.50+0.50%,
    // operator override $0.80+0.80%, merchant m-1 $0.10+0.10%,
    // operator markup 2.50% separate.
    let mut c = cfg();
    c.fee_policy.tiers.push(VolumeTier {
        min_weekly_volume_usd_micros: 10_000_000_000,
        terms: FeeTerms {
            flat_micros: 500_000,
            platform_bps: 50,
        },
    });
    c.fee_policy.operator_markup_bps = 250;
    // Preview vector, default terms, $100 at 6 decimals: platform
    // $1 flat + $1 bps, operator $2.50, merchant net $95.50.
    let terms = resolve_fee_terms(&c.fee_policy, 0, None);
    assert_eq!(terms.source, FeeSource::Default);
    let q = preview_split(&terms, 100_000_000, 6, true, false).unwrap();
    assert_eq!(q.platform_fee, 2_000_000);
    assert_eq!(q.operator_fee, 2_500_000);
    assert_eq!(q.net_amount, 95_500_000);
    // Weekly-volume tier applies at the threshold.
    let terms = resolve_fee_terms(&c.fee_policy, 10_000_000_000, None);
    assert_eq!(terms.source, FeeSource::VolumeTier);
    let q = preview_split(&terms, 100_000_000, 6, true, false).unwrap();
    assert_eq!(q.platform_fee, 1_000_000);
    assert_eq!(q.net_amount, 96_500_000);
    // Operator override beats tier; merchant override beats both,
    // and only for a merchant in the signed mapping.
    c.fee_policy.operator_override = Some(FeeTerms {
        flat_micros: 800_000,
        platform_bps: 80,
    });
    c.fee_policy.merchant_overrides.push(MerchantOverride {
        merchant_id: "m-1".into(),
        terms: FeeTerms {
            flat_micros: 100_000,
            platform_bps: 10,
        },
    });
    assert_eq!(
        resolve_fee_terms(&c.fee_policy, 99_000_000_000, None).source,
        FeeSource::OperatorOverride
    );
    let m = resolve_fee_terms(&c.fee_policy, 0, Some("m-1"));
    assert_eq!(m.source, FeeSource::MerchantOverride);
    assert_eq!(
        preview_split(&m, 100_000_000, 6, true, false)
            .unwrap()
            .platform_fee,
        200_000
    );
    assert_eq!(
        resolve_fee_terms(&c.fee_policy, 0, Some("m-unknown")).source,
        FeeSource::OperatorOverride
    );
    // Signed, cached, then enforced locally during a cloud outage:
    // no cloud call exists in resolve or preview.
    let (sig, pk) = signed(&c);
    let pin = pin_of(pk);
    let mut cache = CachedConfig::new("op-A");
    cache.apply(c.clone(), &sig, &pin, 1500).unwrap();
    let locked = lock_fee_terms(cache.config().unwrap(), 0, Some("m-1"));
    assert_eq!(locked.config_epoch, 7);
    // Tampering with a tier breaks the signature.
    let mut tampered = c.clone();
    tampered.fee_policy.tiers[0].terms.platform_bps = 0;
    assert_eq!(
        verify_config(&tampered, &sig, &pin, "op-A", 6),
        Err(ConfigError::BadSignature)
    );
    // Out-of-bounds signed policy is rejected even when signed:
    // markup above its cap, and a non-default default.
    let mut over = cfg();
    over.fee_policy.operator_markup_bps = 1501;
    let (osig, _) = signed(&over);
    assert_eq!(
        verify_config(&over, &osig, &pin, "op-A", 6),
        Err(ConfigError::InvalidPolicy(PolicyError::FeeCapExceeded))
    );
    let mut wrong_default = cfg();
    wrong_default.fee_policy.default_terms.platform_bps = 50;
    assert_eq!(
        validate_fee_policy(&wrong_default.fee_policy),
        Err(PolicyError::FeeCapExceeded)
    );
    // A newer config reprices new invoices only. The locked old
    // deposit terms are unchanged, and replaying the old config
    // version is rejected.
    let mut newer = cfg();
    newer.epoch = 8;
    newer.fee_policy.operator_markup_bps = 500;
    let (nsig, _) = signed(&newer);
    cache.apply(newer, &nsig, &pin, 1600).unwrap();
    assert_eq!(
        cache.apply(c, &sig, &pin, 1700),
        Err(ConfigError::EpochRollback)
    );
    assert_eq!(locked.terms.operator_markup_bps, 250);
    assert_eq!(
        preview_split(&locked.terms, 100_000_000, 6, true, false)
            .unwrap()
            .operator_fee,
        2_500_000
    );
    let relocked = lock_fee_terms(cache.config().unwrap(), 0, None);
    assert_eq!(relocked.terms.operator_markup_bps, 500);
    assert_eq!(relocked.config_epoch, 8);
}

#[cfg(feature = "evm")]
#[test]
fn core16_locked_rate_committed_in_salt() {
    // The locked rate goes into DepositTerms, which the CREATE2
    // salt commits: same locked terms, same salt, whatever a newer
    // config says; different rate, different deposit address scope.
    use crate::evm::{derive_salt, DepositTerms};
    let terms = |markup: u16| DepositTerms {
        recipient: [2u8; 20],
        operator_collector: [4u8; 20],
        order_id: [1u8; 32],
        token: [6u8; 20],
        expected_decimals: 6,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 100,
        operator_fee_bps: markup,
        min_gross_amount: 0,
    };
    let factory = [9u8; 20];
    assert_eq!(
        derive_salt(84532, &factory, &terms(250)),
        derive_salt(84532, &factory, &terms(250))
    );
    assert_ne!(
        derive_salt(84532, &factory, &terms(250)),
        derive_salt(84532, &factory, &terms(500))
    );
}

mod collector;
mod region;
