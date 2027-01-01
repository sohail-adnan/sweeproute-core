//! Golden vectors imported from BOTH pre-core sides plus contracts.
//! Sources (read 2026-12-26): sweeproute-node 9bc2d7a
//! `crates/sweeproute-evm` + `src/webhooks.rs` + `src/auth.rs`;
//! sweeproute-cloud 79db2b8 `crates/evm`, `crates/core` (lib, webhook_url,
//! payment_plane); sweeproute-contracts 4b05fcb
//! `test/SweepFactoryGolden.t.sol` + `CONTRACTS.md` C2.I1.
//! Where the sides disagreed, the test asserts the CONTRACTS.md decision
//! and names the disagreement — nothing was picked silently.

use sweeproute_core::constants::*;
use sweeproute_core::errors::CoreError;
use sweeproute_core::evm::*;
use sweeproute_core::fees::*;
use sweeproute_core::ratelimit::RateLimiter;
use sweeproute_core::ssrf::*;
use sweeproute_core::state::*;
use sweeproute_core::webhook::*;

fn golden_terms() -> DepositTerms {
    DepositTerms {
        recipient: parse_address("0x000000000000000000000000000000000000A001").unwrap(),
        operator_collector: parse_address("0x00000000000000000000000000000000000009E2").unwrap(),
        order_id: normalize_order_id("golden-order-1").unwrap(),
        token: parse_address("0xa0Cb889707d426A7A386870A03bc70d1b0697598").unwrap(),
        expected_decimals: 6,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 100,
        operator_fee_bps: 200,
        min_gross_amount: 50_000_000,
    }
}

const GOLDEN_CALLDATA_MIN_NET_0: &str = "0xde7b466200000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000a00100000000000000000000000000000000000000000000000000000000000009e2f6abcee61f40318133e4923c1b9779e013fcc05f3b827ed187b2989b744ec146000000000000000000000000a0cb889707d426a7a386870a03bc70d1b0697598000000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000f4240000000000000000000000000000000000000000000000000000000000000006400000000000000000000000000000000000000000000000000000000000000c80000000000000000000000000000000000000000000000000000000002faf0800000000000000000000000000000000000000000000000000000000000000000";

#[test]
fn core2_salt_and_calldata_agree_node_cloud_contracts() {
    let factory = parse_address("0x1d1499e622D69689cdf9004d05Ec547d650Ff211").unwrap();
    let salt = derive_salt(8453, &factory, &golden_terms());
    // Asserted identically by node, cloud, and contracts golden tests.
    assert_eq!(
        format_bytes32(&salt),
        "0x545cb0d85983f3ccbbac5736bf40fd8b61c46400a8399acedcb56044105cdfa5"
    );
    // Cloud + contracts calldata (min_net = 0); encoder is pure.
    let item = SweepItem {
        terms: golden_terms(),
        min_net_amount: 0,
    };
    assert_eq!(
        encode_sweep_many_calldata(&[item]),
        GOLDEN_CALLDATA_MIN_NET_0
    );
    // Node dispatch guard refuses that same item (min_net must be > 0).
    assert_eq!(
        validate_sweep_batch(&[item]),
        Err(CoreError::ZeroMinNetAmount)
    );
    assert_eq!(validate_sweep_batch(&[]), Err(CoreError::EmptyBatch));
}

#[test]
fn core7_deposit_address_under_final_contracts_hash_pin() {
    // Final pin from contracts 4b05fcb C2.I1 / golden test — NOT the stale
    // 0x676b5e0c… pin both Rust repos still carried (their shared golden
    // deposit 0x886720A2…97AB belongs to that stale pin).
    assert_eq!(
        VERIFIED_INIT_CODE_HASH,
        "0x546f5b5cfb1555857b797e65f501e94e08a7437872a57de88f7156b3673493f2"
    );
    assert_eq!(
        parse_bytes32(VERIFIED_INIT_CODE_HASH).unwrap(),
        VERIFIED_INIT_CODE_HASH_BYTES
    );
    let factory = parse_address("0x1d1499e622D69689cdf9004d05Ec547d650Ff211").unwrap();
    let (salt, deposit) = derive_deposit_address(
        8453,
        &factory,
        &VERIFIED_INIT_CODE_HASH_BYTES,
        &golden_terms(),
    );
    assert_eq!(
        format_bytes32(&salt),
        "0x545cb0d85983f3ccbbac5736bf40fd8b61c46400a8399acedcb56044105cdfa5"
    );
    // Contracts golden `pred` under the final pin.
    assert_eq!(
        format_eip55(&deposit),
        "0xd236E1DC5e7Af453357ba92711b7f58C319b909E"
    );
    // Stale-pin parity check: proves CREATE2 itself matches both Rust
    // sides; only the pin moved.
    let stale = parse_bytes32("0x676b5e0c561dedc9e794f256bead8c50e099a00ec6b19424a6e0d69baf7db072")
        .unwrap();
    let (_, stale_deposit) = derive_deposit_address(8453, &factory, &stale, &golden_terms());
    assert_eq!(
        format_eip55(&stale_deposit),
        "0x886720A23dB65B9bB1bc49E7CC6096F024cb97AB"
    );
}

#[test]
fn core2_eip55_checksum_enforced_node_strictness() {
    assert!(parse_address("0x1d1499e622D69689cdf9004d05Ec547d650Ff211").is_ok());
    assert!(parse_address("0x1d1499e622d69689cdf9004d05ec547d650ff211").is_ok()); // all-lower
                                                                                  // One case flipped: cloud pre-core accepted this, node rejected it.
    assert_eq!(
        parse_address("0x1D1499e622D69689cdf9004d05Ec547d650Ff211"),
        Err(CoreError::InvalidChecksum)
    );
    assert!(parse_address("0x1234").is_err());
    assert!(parse_bytes32("0xabcd").is_err());
    assert!(normalize_order_id("   ").is_err());
}

#[test]
fn core2_invoice_order_id_binds_merchant_and_scope() {
    let merchant = [7u8; 16];
    let a = derive_invoice_order_id(&merchant, &[1u8; 16], "inv-1").unwrap();
    let b = derive_invoice_order_id(&merchant, &[2u8; 16], "inv-1").unwrap();
    assert_ne!(a, b);
    assert!(derive_invoice_order_id(&merchant, &[1u8; 16], " ").is_err());
}

fn req(amount: u128, decimals: u8, flat: u32, plat: u16, oper: u16) -> SplitRequest {
    SplitRequest {
        amount,
        token_decimals: decimals,
        flat_fee_usd_micros: flat,
        platform_fee_bps: plat,
        operator_fee_bps: oper,
        has_operator: oper != 0,
        customer_pays: false,
    }
}

#[test]
fn core1_fee_golden_vectors_agree_both_sides() {
    // Cloud: Base $50, flat $1 + 100bps -> platform 1_500_000, net 48_500_000.
    let q = quote_split(&req(50_000_000, 6, 1_000_000, 100, 0)).unwrap();
    assert!(q.sweepable);
    assert_eq!(q.platform_fee, 1_500_000);
    assert_eq!(q.net_amount, 48_500_000);
    // Cloud: BSC $100 (18 dec), flat $1 + 100bps, operator 250bps.
    let q = quote_split(&req(100_000_000_000_000_000_000, 18, 1_000_000, 100, 250)).unwrap();
    assert_eq!(q.platform_fee, 2_000_000_000_000_000_000);
    assert_eq!(q.operator_fee, 2_500_000_000_000_000_000);
    assert_eq!(q.net_amount, 95_500_000_000_000_000_000);
    // Both sides: $0.50 against $1 flat is never seized.
    let q = quote_split(&req(500_000, 6, 1_000_000, 100, 0)).unwrap();
    assert!(!q.sweepable);
    assert_eq!(q.net_amount, 0);
}

#[test]
fn core1_fee_ceil_matches_solidity_not_rust_floor() {
    // DISAGREEMENT (documented): node/cloud floor would quote
    // platform_bps_fee = 9 for 999 units at 100bps; Solidity
    // _ceilBpsFee quotes 10. Core follows Solidity.
    assert_eq!(ceil_bps_fee(999, 100), 10);
    assert_eq!(ceil_bps_fee(1, 100), 1);
    assert_eq!(ceil_bps_fee(10_000, 100), 100);
    assert_eq!(ceil_bps_fee(0, 100), 0);
    assert_eq!(ceil_bps_fee(999, 0), 0);
    // Flat fee ceiling: 1 micro at 0 decimals is 1 unit, never 0.
    assert_eq!(compute_flat_fee(1, 0).unwrap(), 1);
    assert_eq!(compute_flat_fee(1_000_000, 6).unwrap(), 1_000_000);
    // Zero-fee terms never sweepable (Solidity C7.E2; cloud/node quoted
    // them sweepable — second documented disagreement).
    let q = quote_split(&req(50_000_000, 6, 0, 0, 0)).unwrap();
    assert!(!q.sweepable);
    let mut r = req(50_000_000, 6, 1_000_000, 100, 0);
    r.has_operator = true; // operator present but 0 bps
    assert!(!quote_split(&r).unwrap().sweepable);
}

#[test]
fn core1_fee_caps_and_operator_guard() {
    assert_eq!(
        quote_split(&req(50_000_000, 6, 1_000_001, 100, 0)).unwrap_err(),
        CoreError::FlatFeeExceedsCap {
            provided: 1_000_001,
            max_cap: 1_000_000
        }
    );
    assert!(matches!(
        quote_split(&req(50_000_000, 6, 1_000_000, 101, 0)),
        Err(CoreError::PlatformBpsExceedsCap { .. })
    ));
    assert!(matches!(
        quote_split(&req(50_000_000, 6, 1_000_000, 100, 1_501)),
        Err(CoreError::OperatorBpsExceedsCap { .. })
    ));
    let mut r = req(50_000_000, 6, 1_000_000, 100, 100);
    r.has_operator = false;
    assert_eq!(
        quote_split(&r).unwrap_err(),
        CoreError::OperatorFeeWithoutCollector
    );
    // Exact at u128::MAX (node errored, cloud decomposed; core exact).
    assert!(quote_split(&req(u128::MAX, 6, 0, 100, 200)).is_ok());
    // Issue #2 defect 1: ceil_bps_fee must not panic/wrap on adversarial bps.
    assert_eq!(ceil_bps_fee(u128::MAX, u16::MAX), u128::MAX);
    // Issue #2 defect 2: compute_flat_fee supports decimals 32/33/36 (Solidity MAX 36).
    assert_eq!(
        compute_flat_fee(1_000_000, 32).unwrap(),
        100_000_000_000_000_000_000_000_000_000_000u128
    );
    assert_eq!(
        compute_flat_fee(1_000_000, 33).unwrap(),
        1_000_000_000_000_000_000_000_000_000_000_000u128
    );
    assert_eq!(
        compute_flat_fee(1_000_000, 36).unwrap(),
        1_000_000_000_000_000_000_000_000_000_000_000_000u128
    );
}

#[test]
fn core1_customer_pays_gross_up_nets_full_amount() {
    let mut r = req(50_000_000, 6, 1_000_000, 100, 0);
    r.customer_pays = true;
    let q = quote_split(&r).unwrap();
    assert!(q.sweepable);
    assert!(q.net_amount >= 50_000_000);
    assert_eq!(
        q.gross_amount,
        q.platform_fee + q.operator_fee + q.net_amount
    );
    // Remainder-heavy amounts still net in full under ceiling fees.
    for amount in [1u128, 999, 12_345, 999_999, 50_000_001] {
        let mut r = req(amount, 6, 1_000_000, 100, 200);
        r.customer_pays = true;
        let q = quote_split(&r).unwrap();
        assert!(
            q.sweepable && q.net_amount >= amount,
            "amount {amount}: {q:?}"
        );
    }
    // Issue #2 defect 4: customer_pays with amount=0 must be zero and unsweepable.
    let mut r = req(0, 6, 1_000_000, 100, 0);
    r.customer_pays = true;
    let q = quote_split(&r).unwrap();
    assert!(!q.sweepable);
    assert_eq!(q.gross_amount, 0);
    assert_eq!(q.net_amount, 0);
}

#[test]
fn core3_ssrf_blocked_vectors_cloud_set() {
    for bad in [
        "http://merchant.example.com/hook",
        "https://user:pass@merchant.example.com/hook",
        "https://localhost/hook",
        "https://localhost./hook",
        "https://sub.localhost./hook",
        "https://metadata.google.internal./computeMetadata/v1/",
        "https://127.0.0.1/hook",
        "https://127.1/hook",
        "https://0177.0.0.1/hook",
        "https://0x7f000001/hook",
        "https://2130706433/hook",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/hook",
        "https://100.64.0.1/hook",
        "https://192.0.2.1/hook",
        "https://198.18.0.1/hook",
        "https://224.0.0.1/hook",
        "https://[::1]/hook",
        "https://[::ffff:127.0.0.1]/hook",
        "https://[64:ff9b::7f00:1]/hook",
        "https://[2002:7f00:1::]/hook",
        "https://[fe80::1]/hook",
        "https://[fc00::1]/hook",
        "https://[2001:db8::1]/hook",
        "https://127.0.0.1./hook",
        "https://metadata/hook",
        "https://host.corp/hook",
        "https://host.onion/hook",
        // DISAGREEMENT: node pre-core ALLOWED mapped/compatible public
        // IPv4; cloud blocked it. Core blocks (fail-closed).
        "https://[::ffff:93.184.216.34]/hook",
        "https://[::93.184.216.34]/hook",
        "https://[2001:2::1]/hook",
        "https://[3fff::1]/hook",
        "https://[5f00::1]/hook",
        "https://192.88.99.1/hook",
    ] {
        assert!(validate_webhook_url(bad).is_err(), "expected block: {bad}");
    }
    for good in [
        "https://merchant.example.com/webhooks/localhost-test",
        "https://merchant.example.com./hook",
        "https://93.184.216.34/webhook",
        "https://[2606:2800:220:1:248:1893:25c8:1946]/hook",
        "https://[2001:4860:4860::8888]/hook",
    ] {
        assert!(validate_webhook_url(good).is_ok(), "expected allow: {good}");
    }
    // Node vectors + resolved-IP guard.
    assert!(!validate_resolved_ips(&[]));
    assert!(validate_resolved_ips(&["93.184.216.34".parse().unwrap()]));
    assert!(!validate_resolved_ips(&[
        "93.184.216.34".parse().unwrap(),
        "10.0.0.1".parse().unwrap()
    ]));
    assert_eq!(normalize_webhook_host("Example.COM."), "example.com");
    // Explicit dev opt-in only.
    assert!(validate_webhook_url_with_policy("http://merchant.example.com/hook", true).is_ok());
}

#[test]
fn core4_webhook_sign_verify_both_sides() {
    let body = br#"{"event":"payment.complete"}"#;
    let sig = sign_webhook(b"whsec_test", 1_700_000_000, body);
    assert!(sig.starts_with("t=1700000000,v1="));
    assert_eq!(sig.len(), "t=1700000000,v1=".len() + 64);
    assert!(verify_webhook(
        b"whsec_test",
        &sig,
        body,
        1_700_000_100,
        300
    ));
    assert!(!verify_webhook(
        b"whsec_test",
        &sig,
        br#"{"event":"payment.complete","paymentId":"p2"}"#,
        1_700_000_100,
        300
    ));
    assert!(!verify_webhook(
        b"whsec_other",
        &sig,
        body,
        1_700_000_100,
        300
    ));
    assert!(!verify_webhook(
        b"whsec_test",
        &sig,
        body,
        1_700_000_301,
        300
    ));
    assert!(!verify_webhook(
        b"whsec_test",
        "garbage",
        body,
        1_700_000_100,
        300
    ));
    assert!(ct_eq(b"abcdef", b"abcdef"));
    assert!(!ct_eq(b"abcdef", b"abcdeg"));
    assert_eq!(next_retry_delay_secs(1), 30);
    assert_eq!(next_retry_delay_secs(99), 21600);
    assert_eq!(
        classify_delivery_outcome(0, Some(200), false),
        DeliveryOutcome::Delivered
    );
    assert_eq!(
        classify_delivery_outcome(0, Some(500), false),
        DeliveryOutcome::Retry
    );
    assert_eq!(
        classify_delivery_outcome(5, Some(500), false),
        DeliveryOutcome::DeadLetter
    );
    assert_eq!(
        classify_delivery_outcome(0, None, true),
        DeliveryOutcome::DeadLetter
    );
}

#[test]
fn core5_state_vocabulary_round_trips() {
    for (status, wire) in [
        (InvoiceStatus::Pending, "pending"),
        (InvoiceStatus::Confirming, "confirming"),
        (InvoiceStatus::Confirmed, "confirmed"),
        (InvoiceStatus::Swept, "swept"),
    ] {
        assert_eq!(status.as_str(), wire);
        assert_eq!(InvoiceStatus::parse_status(wire).unwrap(), status);
    }
    assert!(InvoiceStatus::Pending.can_transition_to(InvoiceStatus::Confirmed));
    assert!(!InvoiceStatus::Swept.can_transition_to(InvoiceStatus::Pending));
    assert!(!InvoiceStatus::Confirmed.can_transition_to(InvoiceStatus::Confirming));
    assert_eq!(
        BatchStatus::parse_status("submission_unknown").unwrap(),
        BatchStatus::SubmissionUnknown
    );
    assert!(BatchStatus::parse_status("nope").is_err());
    for code in 0..=5u8 {
        assert_eq!(SweepItemStatus::from_code(code).unwrap().code(), code);
    }
    assert!(SweepItemStatus::from_code(6).is_err());
}

#[test]
fn core8_rate_limit_vectors_both_sides() {
    // Node: limit 3 / 60s.
    let mut rl = RateLimiter::new(3, 60);
    assert!(rl.allow("login:1.2.3.4", 1000));
    assert!(rl.allow("login:1.2.3.4", 1001));
    assert!(rl.allow("login:1.2.3.4", 1002));
    assert!(!rl.allow("login:1.2.3.4", 1003));
    assert!(rl.allow("login:5.6.7.8", 1003));
    assert!(rl.allow("login:1.2.3.4", 1060));
    // Cloud: limit 2 / 60s.
    let mut rl = RateLimiter::new(2, 60);
    assert!(rl.allow("client-1", 100));
    assert!(rl.allow("client-1", 101));
    assert!(!rl.allow("client-1", 102));
    assert!(rl.allow("client-2", 102));
    assert!(rl.allow("client-1", 160));
    // Node eviction: stale buckets do not grow without bound.
    let mut rl = RateLimiter::new(60, 60);
    for i in 0..10_000 {
        assert!(rl.allow(&format!("k{i}"), 1000));
    }
    assert!(rl.allow("fresh", 1000 + 3600));
    assert!(rl.tracked_keys() < 10_001);
    // Issue #2 defect 3: same-window new keys past cap are refused fail-closed,
    // while already-tracked keys continue to be evaluated.
    let mut rl = RateLimiter::new(2, 60);
    for i in 0..10_000 {
        assert!(rl.allow(&format!("s{i}"), 1000));
    }
    assert!(!rl.allow("overflow-new-key", 1000));
    assert_eq!(rl.tracked_keys(), 10_000);
    assert!(rl.allow("s0", 1000));
    assert!(!rl.allow("s0", 1000));
}

#[test]
fn core8_rate_limit_wait_report_vectors() {
    // Node shape: limit 3 / 60s. Window covering 1000..=1019 ends at 1020.
    let mut rl = RateLimiter::new(3, 60);
    // A key never seen has a slot now.
    assert_eq!(rl.retry_after_secs("login:1.2.3.4", 1003), 0);
    assert!(rl.allow("login:1.2.3.4", 1000));
    assert!(rl.allow("login:1.2.3.4", 1001));
    // Partially filled: still a slot, report stays 0.
    assert_eq!(rl.retry_after_secs("login:1.2.3.4", 1002), 0);
    assert!(rl.allow("login:1.2.3.4", 1002));
    // Full: the report is the exact remainder of the window.
    assert_eq!(rl.retry_after_secs("login:1.2.3.4", 1003), 17);
    assert_eq!(rl.retry_after_secs("login:1.2.3.4", 1019), 1);
    // Reporting is not a hit: allow still refuses inside the window...
    assert!(!rl.allow("login:1.2.3.4", 1019));
    // ...and the rollover opens a fresh slot with a zero report.
    assert_eq!(rl.retry_after_secs("login:1.2.3.4", 1020), 0);
    assert!(rl.allow("login:1.2.3.4", 1020));
    // Cloud shape: limit 2 / 60s. Window covering 100..=119 ends at 120.
    let mut rl = RateLimiter::new(2, 60);
    assert!(rl.allow("client-1", 100));
    assert!(rl.allow("client-1", 101));
    assert_eq!(rl.retry_after_secs("client-1", 102), 18);
    assert_eq!(rl.retry_after_secs("client-2", 102), 0);
    assert_eq!(rl.retry_after_secs("client-1", 120), 0);
    // Fail-closed cap: an unseen key at the tracked-key cap reports the
    // window remainder, matching the refusal allow gives it.
    let mut rl = RateLimiter::new(2, 60);
    for i in 0..10_000 {
        assert!(rl.allow(&format!("s{i}"), 1000));
    }
    assert_eq!(rl.retry_after_secs("overflow-new-key", 1000), 20);
    // A tracked key under its own limit still reports a free slot.
    assert_eq!(rl.retry_after_secs("s0", 1000), 0);
}

#[test]
fn core8_rate_limit_wait_report_boundary_and_one_sec_window() {
    // Window [960..1020) of length 60: exact remainder at multiple offsets
    // and exact boundary rollover at 1019 -> 1020.
    let mut rl = RateLimiter::new(2, 60);
    assert_eq!(rl.retry_after_secs("never-seen", 960), 0);
    assert_eq!(rl.tracked_keys(), 0);

    assert!(rl.allow("k", 960));
    assert_eq!(rl.retry_after_secs("k", 960), 0);
    assert!(rl.allow("k", 960));

    // At limit: exact seconds to window end (1020) at several offsets.
    for (now, expected_wait) in [(960, 60), (961, 59), (990, 30), (1018, 2), (1019, 1)] {
        assert_eq!(rl.retry_after_secs("k", now), expected_wait);
        assert!(!rl.allow("k", now));
    }
    // Exact boundary second when the window rolls over.
    assert_eq!(rl.retry_after_secs("k", 1020), 0);
    assert!(rl.allow("k", 1020));

    // Window length of 1 second: remainder is always 1 when full, 0 at next second.
    let mut rl_1s = RateLimiter::new(2, 1);
    assert_eq!(rl_1s.retry_after_secs("one-sec", 500), 0);
    assert!(rl_1s.allow("one-sec", 500));
    assert_eq!(rl_1s.retry_after_secs("one-sec", 500), 0);
    assert!(rl_1s.allow("one-sec", 500));
    assert_eq!(rl_1s.retry_after_secs("one-sec", 500), 1);
    assert!(!rl_1s.allow("one-sec", 500));
    assert_eq!(rl_1s.retry_after_secs("one-sec", 501), 0);
    assert!(rl_1s.allow("one-sec", 501));

    // Zero window_secs clamps to 1 second.
    let mut rl_0s = RateLimiter::new(1, 0);
    assert!(rl_0s.allow("clamped", 77));
    assert_eq!(rl_0s.retry_after_secs("clamped", 77), 1);
    assert!(!rl_0s.allow("clamped", 77));
    assert_eq!(rl_0s.retry_after_secs("clamped", 78), 0);
    assert!(rl_0s.allow("clamped", 78));
}

#[test]
fn core8_rate_limit_wait_report_independent_keys_and_zero_limit() {
    // Two keys at different fill levels + an unseen key report independently.
    let mut rl = RateLimiter::new(3, 30);
    // Window [90..120)
    assert!(rl.allow("full", 95));
    assert!(rl.allow("full", 96));
    assert!(rl.allow("full", 97));
    assert!(rl.allow("partial", 97));

    assert_eq!(rl.retry_after_secs("full", 100), 20);
    assert_eq!(rl.retry_after_secs("partial", 100), 0);
    assert_eq!(rl.retry_after_secs("unseen", 100), 0);
    // Reporting on unseen must not insert a bucket.
    assert_eq!(rl.tracked_keys(), 2);

    // Zero limit: fail-closed at every offset, report never under-states refusal.
    let mut rl_zero = RateLimiter::new(0, 10);
    assert_eq!(rl_zero.retry_after_secs("any", 0), 10);
    assert_eq!(rl_zero.retry_after_secs("any", 9), 1);
    assert!(!rl_zero.allow("any", 9));
    assert_eq!(rl_zero.retry_after_secs("any", 10), 10);
    assert!(!rl_zero.allow("any", 10));
}

#[test]
fn core8_rate_limit_wait_report_allow_consistency_sweep() {
    // Sweep every second across a window and its rollover boundary:
    // retry_after_secs reaches 0 at the exact second allow() starts succeeding again.
    let window_secs = 15u64;
    let mut rl = RateLimiter::new(2, window_secs);
    let w0 = 30u64; // covers [30..45)
    let w1 = w0 + window_secs; // 45

    assert_eq!(rl.retry_after_secs("k", w0), 0);
    assert!(rl.allow("k", w0));
    assert_eq!(rl.retry_after_secs("k", w0 + 1), 0);
    assert!(rl.allow("k", w0 + 1));

    for now in (w0 + 2)..w1 {
        let wait = rl.retry_after_secs("k", now);
        assert_eq!(wait, w1 - now, "at now={now}");
        assert!(wait > 0);
        assert!(!rl.allow("k", now), "allow must refuse at now={now}");
    }

    assert_eq!(rl.retry_after_secs("k", w1), 0);
    assert!(rl.allow("k", w1));
}

#[test]
fn core7_chain_registry_pins() {
    let ids: Vec<u64> = SUPPORTED_CHAINS.iter().map(|c| c.chain_id).collect();
    assert_eq!(ids, vec![8453, 84532, 56, 97]);
    assert_eq!(
        pinned_token_for_chain(8453),
        Some((BASE_MAINNET_USDC, "USDC", 6))
    );
    assert_eq!(
        pinned_token_for_chain(56),
        Some((BSC_MAINNET_USDT, "USDT", 18))
    );
    assert_eq!(
        pinned_token_for_chain(97),
        Some((BSC_TESTNET_USDT, "USDT", 18))
    );
    assert_eq!(
        BSC_TESTNET_USDT,
        "0x337610d27c682E347C9cD60BD4b3b107C9d34dDd"
    );
    assert_eq!(pinned_token_for_chain(1), None);
    assert_eq!(MAX_BATCH_SIZE, 50);
}

#[test]
fn core14_u128_bounds_exact_and_overflow_fails_closed() {
    // Exact at the bound: capped terms split u128::MAX with no loss.
    let q = quote_split(&req(u128::MAX, 6, 0, 100, 200)).unwrap();
    assert!(q.sweepable);
    assert_eq!(q.platform_fee + q.operator_fee + q.net_amount, u128::MAX);
    assert_eq!(q.platform_bps_fee, u128::MAX.div_ceil(100));
    assert_eq!(q.operator_fee, u128::MAX.div_ceil(50));
    // A flat fee at the Solidity decimals cap still fits at the bound.
    let q = quote_split(&req(u128::MAX, 36, 1_000_000, 100, 200)).unwrap();
    assert_eq!(q.platform_fee + q.operator_fee + q.net_amount, u128::MAX);
    // Basis-point helper: exact at one hundred percent, documented
    // saturation only above it, which capped quotes cannot reach.
    assert_eq!(ceil_bps_fee(u128::MAX, 10_000), u128::MAX);
    assert_eq!(ceil_bps_fee(u128::MAX, 10_001), u128::MAX);
    assert_eq!(ceil_bps_fee(0, 10_000), 0);
    // Overflow fails closed, never wraps or panics.
    assert_eq!(
        compute_flat_fee(1_000_000, 39),
        Err(CoreError::MathOverflow)
    );
    let mut r = req(u128::MAX, 6, 1_000_000, 100, 200);
    r.customer_pays = true;
    assert_eq!(quote_split(&r), Err(CoreError::MathOverflow));
}

#[test]
fn core1_positive_decimal_amount_parser() {
    for bad in [
        "-1.00", "0", "0.00", "000", "", "abc", "1.2.3", " 1.00", "1.00 ", "+1.00", "1e2", ".",
        ".5", "5.", "1.005",
    ] {
        assert!(
            parse_positive_decimal_amount(bad, 2).is_err(),
            "expected {bad:?} to be refused"
        );
    }
    assert_eq!(parse_positive_decimal_amount("0.01", 2), Ok(1));
    assert_eq!(parse_positive_decimal_amount("1", 2), Ok(100));
    assert_eq!(parse_positive_decimal_amount("0.001", 3), Ok(1));
    assert!(parse_positive_decimal_amount("0.001", 2).is_err());
    let forty_digits = format!("1{}", "0".repeat(39));
    assert_eq!(
        parse_positive_decimal_amount(&forty_digits, 0),
        Err(CoreError::MathOverflow)
    );
    assert_eq!(parse_positive_decimal_amount("5", 0), Ok(5));
}

#[test]
fn core1_nonnegative_decimal_amount_parser() {
    assert_eq!(parse_nonnegative_decimal_amount("0", 2), Ok(0));
    assert_eq!(parse_nonnegative_decimal_amount("0.00", 2), Ok(0));
    assert_eq!(parse_nonnegative_decimal_amount("0.01", 2), Ok(1));
    assert!(parse_nonnegative_decimal_amount("-5", 2).is_err());
    assert!(parse_nonnegative_decimal_amount("abc", 2).is_err());
    let forty_digits = format!("1{}", "0".repeat(39));
    assert_eq!(
        parse_nonnegative_decimal_amount(&forty_digits, 0),
        Err(CoreError::MathOverflow)
    );
}

#[test]
fn core1_fx_valuation_golden_vectors() {
    // Family B fiat valuation (CORE-1): the USD micros a
    // rail payment is worth, from its own confirmed amount
    // and its stored FX rate. Expected values computed
    // independently (exact decimal arithmetic, ceiling).
    // EUR 155.42 at ECB EUR/USD 1.0842 (base = payment ccy).
    let eur_usd = FxPairRate::new("EUR", "USD", "1.0842").expect("rate");
    assert_eq!(
        usd_value_micros(15_542, 2, "EUR", Some(&eur_usd)),
        Ok(168_506_364)
    );
    // MXN 1,000.00 at Frankfurter USD/MXN 17.05 (base = USD).
    let usd_mxn = FxPairRate::new("USD", "MXN", "17.05").expect("rate");
    assert_eq!(
        usd_value_micros(100_000, 2, "MXN", Some(&usd_mxn)),
        Ok(58_651_027)
    );
    // KHR 410,000 whole riels (exponent 0) at USD/KHR 4100.
    let usd_khr = FxPairRate::new("USD", "KHR", "4100").expect("rate");
    assert_eq!(
        usd_value_micros(410_000, 0, "KHR", Some(&usd_khr)),
        Ok(100_000_000)
    );
    // KWD 100.000 (exponent 3) at USD/KWD 0.3080.
    let usd_kwd = FxPairRate::new("USD", "KWD", "0.3080").expect("rate");
    assert_eq!(
        usd_value_micros(100_000, 3, "KWD", Some(&usd_kwd)),
        Ok(324_675_325)
    );
    // VND 250,000 whole dong (exponent 0) at USD/VND 25000.
    let usd_vnd = FxPairRate::new("USD", "VND", "25000").expect("rate");
    assert_eq!(
        usd_value_micros(250_000, 0, "VND", Some(&usd_vnd)),
        Ok(10_000_000)
    );
    // USD needs no rate at all: USD 100.00 exactly.
    assert_eq!(usd_value_micros(10_000, 2, "USD", None), Ok(100_000_000));
}

#[test]
fn core1_fx_valuation_fails_closed_without_a_usd_rate() {
    // No stored rate for a non-USD payment: refused, so the
    // caller parks the payment in fee_owed instead of
    // confirming it ungated.
    assert!(matches!(
        usd_value_micros(15_542, 2, "EUR", None),
        Err(CoreError::FxRateMismatch(_))
    ));
    // A stored rate with no USD leg cannot value the payment
    // from that single fact (no invented cross rate).
    let eur_gbp = FxPairRate::new("EUR", "GBP", "0.8546").expect("rate");
    assert!(matches!(
        usd_value_micros(15_542, 2, "EUR", Some(&eur_gbp)),
        Err(CoreError::FxRateMismatch(_))
    ));
    // A rate for a different currency is a mismatch, and a
    // zero amount or a zero rate never values.
    let usd_mxn = FxPairRate::new("USD", "MXN", "17.05").expect("rate");
    assert!(matches!(
        usd_value_micros(15_542, 2, "EUR", Some(&usd_mxn)),
        Err(CoreError::FxRateMismatch(_))
    ));
    assert_eq!(
        usd_value_micros(0, 2, "EUR", Some(&eur_gbp)),
        Err(CoreError::ZeroTokenAmount)
    );
    assert!(FxPairRate::new("EUR", "USD", "0").is_err());
    assert!(FxPairRate::new("EUR", "USD", "1.08421234567").is_err());
    assert!(FxPairRate::new("eur", "USD", "1.0842").is_err());
}

#[test]
fn core1_platform_fee_on_usd_value_matches_family_a_amounts() {
    // The Family A gate's proven amount: USD 1.20 valued
    // payment -> USD 1.00 flat + 1% = 1_012_000 micros.
    assert_eq!(
        platform_fee_for_usd_value(1_200_000, 1_000_000, 100),
        Ok(1_012_000)
    );
    // Ceiling bps (CORE-1), not the floor: 1% of the EUR
    // golden value above is 1_685_064 micros exactly when
    // ceiling-rounded (168_506_364 * 100 / 10_000 = 1_685_063.64).
    assert_eq!(
        platform_fee_for_usd_value(168_506_364, 1_000_000, 100),
        Ok(2_685_064)
    );
    // Caps still bind on this path.
    assert!(platform_fee_for_usd_value(1_200_000, 1_000_001, 100).is_err());
    assert!(platform_fee_for_usd_value(1_200_000, 1_000_000, 101).is_err());
}
