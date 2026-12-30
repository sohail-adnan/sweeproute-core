//! Property-style / invariant tests for `sweeproute-core` (clauses CORE-3..CORE-5, CORE-8).

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use sweeproute_core::ratelimit::RateLimiter;
use sweeproute_core::ssrf::{
    is_safe_ip, normalize_webhook_host, validate_resolved_ips, validate_webhook_url,
    validate_webhook_url_with_policy,
};
use sweeproute_core::state::{BatchStatus, InvoiceStatus, SweepItemStatus};
use sweeproute_core::webhook::{
    classify_delivery_outcome, ct_eq, sign_webhook, verify_webhook, DeliveryOutcome,
    MAX_WEBHOOK_ATTEMPTS,
};
use sweeproute_core::CoreError;

struct Lcg(u64);

impl Lcg {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }

    fn range_u64(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        debug_assert!(lo <= hi_inclusive);
        let span = hi_inclusive - lo;
        if span == u64::MAX {
            return self.next_u64();
        }
        lo + (self.next_u64() % (span + 1))
    }

    fn next_bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        let mut i = 0;
        while i < N {
            let chunk = self.next_u64().to_le_bytes();
            let take = (N - i).min(8);
            out[i..i + take].copy_from_slice(&chunk[..take]);
            i += take;
        }
        out
    }

    fn next_vec(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let chunk = self.next_u64().to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&chunk[..take]);
        }
        out
    }
}

fn non_zero_bytes<const N: usize>(rng: &mut Lcg) -> [u8; N] {
    let mut b = rng.next_bytes::<N>();
    if b.iter().all(|&x| x == 0) {
        b[0] = 1;
    }
    b
}

fn ref_is_public_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    !(a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224)
}

#[test]
fn core3_prop_is_safe_ip_blocks_all_non_global_v4_and_v6() {
    let mut rng = Lcg::new(0xC0DE_0007);

    for _ in 0..2_000 {
        let v4 = Ipv4Addr::from(rng.next_u64() as u32);
        assert_eq!(is_safe_ip(IpAddr::V4(v4)), ref_is_public_ipv4(v4), "{v4}");
        assert!(!is_safe_ip(IpAddr::V6(v4.to_ipv6_mapped())));
        #[allow(deprecated)]
        let compat = v4.to_ipv6_compatible();
        assert!(!is_safe_ip(IpAddr::V6(compat)));
    }
    for _ in 0..500 {
        let hi = rng.next_u64();
        let lo = rng.next_u64();
        let s = [
            (hi >> 48) as u16,
            (hi >> 32) as u16,
            (hi >> 16) as u16,
            hi as u16,
            (lo >> 48) as u16,
            (lo >> 32) as u16,
            (lo >> 16) as u16,
            lo as u16,
        ];
        let v6 = |a: u16, b: u16| Ipv6Addr::new(a, b, s[2], s[3], s[4], s[5], s[6], s[7]);
        let blocked_v6 = [
            Ipv6Addr::UNSPECIFIED,
            Ipv6Addr::LOCALHOST,
            v6(0xff00 | (s[0] & 0x00ff), s[1]),
            v6(0xfe80 | (s[0] & 0x003f), s[1]),
            v6(0xfc00 | (s[0] & 0x01ff), s[1]),
            v6(0xfec0 | (s[0] & 0x003f), s[1]),
            Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, s[6], s[7]),
            Ipv6Addr::new(0x0064, 0xff9b, 1, s[3], s[4], s[5], s[6], s[7]),
            v6(0x2002, s[1]),
            v6(0x2001, 0x0000),
            v6(0x2001, 0x0db8),
            v6(0x2001, s[1] & 0x01ff),
            v6(0x3fff, s[1] & 0x0fff),
            Ipv6Addr::new(0x0100, 0, 0, 0, s[4], s[5], s[6], s[7]),
            v6(0x5f00, s[1]),
        ];
        for addr in blocked_v6 {
            assert!(!is_safe_ip(IpAddr::V6(addr)), "blocked v6 accepted: {addr}");
        }

        for addr in [v6(0x2606, 0x4700), v6(0x2a00, 0x1450), v6(0x2400, 0xcb00)] {
            assert!(is_safe_ip(IpAddr::V6(addr)), "public v6 rejected: {addr}");
        }
    }
}

#[test]
fn core3_prop_webhook_url_policy_and_resolved_ips() {
    let mut rng = Lcg::new(0xC0DE_0008);
    assert!(!validate_resolved_ips(&[]));

    let bad_ips = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];

    for _ in 0..200 {
        let len = rng.range_u64(1, 5) as usize;
        let mut ips: Vec<IpAddr> = (0..len)
            .map(|_| loop {
                let v4 = Ipv4Addr::from(rng.next_u64() as u32);
                if ref_is_public_ipv4(v4) {
                    break IpAddr::V4(v4);
                }
            })
            .collect();
        assert!(validate_resolved_ips(&ips));
        let idx = rng.range_u64(0, (len - 1) as u64) as usize;
        let bad = bad_ips[rng.range_u64(0, (bad_ips.len() - 1) as u64) as usize];
        ips[idx] = bad;
        assert!(!validate_resolved_ips(&ips));
    }

    let blocked_urls = [
        "http://webhooks.example.org/hook",
        "https://user:pass@webhooks.example.org/hook",
        "https://metadata/computeMetadata/v1/",
        "https://metadata.google.internal./computeMetadata/v1/",
        "https://service.home.arpa/hook",
        "https://127.1/hook",
        "https://0177.0.0.1/hook",
        "https://0x7f.0.0.1/hook",
        "https://2130706433/hook",
        "https://[::ffff:8.8.8.8]/hook",
    ];
    for url in blocked_urls {
        assert!(
            matches!(
                validate_webhook_url(url),
                Err(CoreError::BlockedWebhookUrl(_))
            ),
            "expected blocked URL: {url}"
        );
    }

    assert!(validate_webhook_url_with_policy("http://webhooks.example.org/hook", true).is_ok());
    assert!(validate_webhook_url("https://webhooks.example.org/hook").is_ok());
    assert_eq!(
        normalize_webhook_host("WebHooks.Example.ORG."),
        "webhooks.example.org"
    );
}

// CORE-4: Webhook signing invariants

#[test]
fn core4_prop_webhook_sign_verify_tamper_and_window() {
    let mut rng = Lcg::new(0xC0DE_0009);
    for _ in 0..500 {
        let secret_len = rng.range_u64(1, 64) as usize;
        let secret = rng.next_vec(secret_len);
        let body_len = rng.range_u64(0, 256) as usize;
        let body = rng.next_vec(body_len);
        let ts = rng.range_u64(1_000_000, 2_000_000_000);
        let tol = rng.range_u64(0, 600);

        let header = sign_webhook(&secret, ts, &body);
        assert!(verify_webhook(&secret, &header, &body, ts, tol));
        assert!(verify_webhook(&secret, &header, &body, ts + tol, tol));
        assert!(verify_webhook(
            &secret,
            &header,
            &body,
            ts.saturating_sub(tol),
            tol
        ));
        assert!(!verify_webhook(&secret, &header, &body, ts + tol + 1, tol));
        if ts > tol {
            assert!(!verify_webhook(&secret, &header, &body, ts - tol - 1, tol));
        }

        // Body tamper (single-bit flip or append).
        let mut bad_body = body.clone();
        if bad_body.is_empty() {
            bad_body.push(1);
        } else {
            let idx = rng.range_u64(0, (bad_body.len() - 1) as u64) as usize;
            bad_body[idx] ^= 1;
        }
        assert!(!verify_webhook(&secret, &header, &bad_body, ts, tol));

        // Secret tamper.
        let mut bad_secret = secret.clone();
        let sidx = rng.range_u64(0, (bad_secret.len() - 1) as u64) as usize;
        bad_secret[sidx] ^= 1;
        assert!(!verify_webhook(&bad_secret, &header, &body, ts, tol));

        // Signature hex tamper.
        let mut hdr_bytes = header.as_bytes().to_vec();
        let last = hdr_bytes.len() - 1;
        hdr_bytes[last] = if hdr_bytes[last] == b'0' { b'1' } else { b'0' };
        let bad_hdr = String::from_utf8(hdr_bytes).expect("ascii hex");
        assert!(!verify_webhook(&secret, &bad_hdr, &body, ts, tol));

        // Malformed header forms.
        assert!(!verify_webhook(&secret, "malformed", &body, ts, tol));
        assert!(!verify_webhook(&secret, &format!("t={ts}"), &body, ts, tol));
        assert!(!verify_webhook(
            &secret,
            "t=notanint,v1=abcd",
            &body,
            ts,
            tol
        ));
    }

    // Constant-time equality and delivery outcome classification.
    let a = non_zero_bytes::<32>(&mut rng);
    assert!(ct_eq(&a, &a));
    let mut b = a;
    b[31] ^= 1;
    assert!(!ct_eq(&a, &b));

    for prior in 0..=8 {
        assert_eq!(
            classify_delivery_outcome(prior, Some(200), false),
            DeliveryOutcome::Delivered
        );
        assert_eq!(
            classify_delivery_outcome(prior, Some(200), true),
            DeliveryOutcome::DeadLetter
        );
        let expected_fail = if prior + 1 >= MAX_WEBHOOK_ATTEMPTS {
            DeliveryOutcome::DeadLetter
        } else {
            DeliveryOutcome::Retry
        };
        assert_eq!(
            classify_delivery_outcome(prior, Some(500), false),
            expected_fail
        );
        assert_eq!(classify_delivery_outcome(prior, None, false), expected_fail);
    }
}

// CORE-8: Rate-limit policy invariants

#[test]
fn core8_prop_rate_limiter_admits_refuses_recovers_and_isolates() {
    let mut rng = Lcg::new(0xC0DE_000A);
    for _ in 0..200 {
        let limit = rng.range_u64(1, 25) as u32;
        let window_secs = rng.range_u64(1, 300);
        let mut rl = RateLimiter::new(limit, window_secs);

        let w0 = rng.range_u64(1, 10_000) * window_secs;
        let key_a = format!("k-{}", rng.next_u64());
        let key_b = format!("k-{}", rng.next_u64());

        for hit in 0..limit {
            let offset = rng.range_u64(0, window_secs - 1);
            assert!(rl.allow(&key_a, w0 + offset), "hit {hit} under limit");
        }
        for _ in 0..5 {
            let offset = rng.range_u64(0, window_secs - 1);
            assert!(!rl.allow(&key_a, w0 + offset), "must refuse past limit");
        }

        // Independent key has its own full quota in the same window.
        for _ in 0..limit {
            assert!(rl.allow(&key_b, w0));
        }
        assert!(!rl.allow(&key_b, w0));

        // Next window restores full quota.
        let w1 = w0 + window_secs;
        for _ in 0..limit {
            assert!(rl.allow(&key_a, w1));
        }
        assert!(!rl.allow(&key_a, w1));
    }

    // Stale-bucket eviction and fail-closed cap at `MAX_TRACKED_KEYS` (10_000).
    // `ratelimit.rs` retains entries with `bucket_window >= window.saturating_sub(1)`
    // and refuses new keys once `buckets.len() >= 10_000` in the same window.
    let mut rl = RateLimiter::new(5, 60);
    for i in 0..10_000 {
        assert!(rl.allow(&format!("ip-{i}"), 0));
    }
    assert_eq!(rl.tracked_keys(), 10_000);
    // New key in the same window is refused fail-closed at the cap.
    assert!(!rl.allow("ip-10000", 0));
    assert_eq!(rl.tracked_keys(), 10_000);
    // Existing key in the same window is still admitted under its limit.
    assert!(rl.allow("ip-0", 0));
    // Advancing to window 2 (120s / 60s) makes window 0 stale (0 < 2 - 1),
    // so stale buckets are evicted and the fresh key is admitted.
    assert!(rl.allow("fresh", 120));
    assert_eq!(rl.tracked_keys(), 1);
}

#[test]
fn core8_prop_wait_report_matches_allow_and_is_pure() {
    let mut rng = Lcg::new(0xC0DE_000C);
    for _ in 0..200 {
        let limit = rng.range_u64(1, 10) as u32;
        let window_secs = rng.range_u64(1, 120);
        let mut rl = RateLimiter::new(limit, window_secs);

        let w0 = rng.range_u64(0, 10_000) * window_secs;
        let w1 = w0 + window_secs;
        let key_full = format!("full-{}", rng.next_u64());
        let key_open = format!("open-{}", rng.next_u64());
        let key_unseen = format!("unseen-{}", rng.next_u64());

        // Never-seen key reports 0 and does not mutate tracked_keys.
        assert_eq!(rl.retry_after_secs(&key_unseen, w0), 0);
        assert_eq!(rl.tracked_keys(), 0);

        // Fill `key_full` up to `limit - 1`, checking report stays 0.
        for _ in 0..(limit - 1) {
            assert_eq!(rl.retry_after_secs(&key_full, w0), 0);
            assert!(rl.allow(&key_full, w0));
        }
        assert_eq!(rl.retry_after_secs(&key_full, w0), 0);
        assert!(rl.allow(&key_full, w0));

        // Open key has 0 hits (or 1 hit if limit > 1), still reports 0.
        if limit > 1 {
            assert!(rl.allow(&key_open, w0));
        }
        assert_eq!(rl.retry_after_secs(&key_open, w0), 0);

        let tracked_before = rl.tracked_keys();
        // Check multiple offsets inside [w0 .. w1) and exact rollover at w1.
        for offset in [0, 1, window_secs / 2, window_secs - 1] {
            let now = w0 + offset;
            assert_eq!(rl.retry_after_secs(&key_full, now), w1 - now);
            assert_eq!(rl.retry_after_secs(&key_open, now), 0);
            assert_eq!(rl.retry_after_secs(&key_unseen, now), 0);
            assert_eq!(rl.tracked_keys(), tracked_before);
            assert!(!rl.allow(&key_full, now));
        }

        // Exact rollover second: report reaches 0 and allow succeeds again.
        assert_eq!(rl.retry_after_secs(&key_full, w1), 0);
        assert!(rl.allow(&key_full, w1));
    }
}

// CORE-5: State vocabulary invariants

#[test]
fn core5_prop_state_transitions_and_roundtrips() {
    let mut rng = Lcg::new(0xC0DE_000B);
    use InvoiceStatus::{Confirmed, Confirming, Pending, Swept};
    let statuses = [Pending, Confirming, Confirmed, Swept];

    for &from in &statuses {
        assert_eq!(InvoiceStatus::parse_status(from.as_str()), Ok(from));
        for &to in &statuses {
            let expected = matches!(
                (from, to),
                (Pending, Pending | Confirming | Confirmed)
                    | (Confirming, Confirming | Confirmed)
                    | (Confirmed, Confirmed | Swept)
                    | (Swept, Swept)
            );
            assert_eq!(from.can_transition_to(to), expected, "{from:?} -> {to:?}");
        }
    }

    let batches = [
        BatchStatus::Claiming,
        BatchStatus::Queued,
        BatchStatus::Submitting,
        BatchStatus::Submitted,
        BatchStatus::SubmissionUnknown,
        BatchStatus::Confirmed,
        BatchStatus::Failed,
    ];
    for &b in &batches {
        assert_eq!(BatchStatus::parse_status(b.as_str()), Ok(b));
    }

    for _ in 0..100 {
        let bogus = format!("unknown_{}", rng.next_u64());
        assert!(matches!(
            InvoiceStatus::parse_status(&bogus),
            Err(CoreError::UnknownStatus(_))
        ));
        assert!(matches!(
            BatchStatus::parse_status(&bogus),
            Err(CoreError::UnknownStatus(_))
        ));
    }

    for code in 0u8..=255u8 {
        match SweepItemStatus::from_code(code) {
            Ok(s) => {
                assert!(code <= 5);
                assert_eq!(s.code(), code);
            }
            Err(CoreError::UnknownStatus(_)) => assert!(code > 5),
            Err(other) => panic!("unexpected error for code {code}: {other:?}"),
        }
    }
}
