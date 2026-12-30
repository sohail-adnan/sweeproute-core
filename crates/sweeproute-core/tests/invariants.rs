//! Property-style / invariant tests for `sweeproute-core` (clauses CORE-1..CORE-2).

use sweeproute_core::constants::{
    BPS_DENOMINATOR, MAX_OPERATOR_FEE_BPS, MAX_PLATFORM_FEE_BPS, MAX_PLATFORM_FLAT_USD_MICROS,
    VERIFIED_INIT_CODE_HASH_BYTES,
};
use sweeproute_core::evm::{
    compute_create2_address, derive_deposit_address, derive_invoice_order_id, derive_salt,
    encode_sweep_many_calldata, format_eip55, parse_address, validate_sweep_batch, Address,
    DepositTerms, SweepItem,
};
use sweeproute_core::fees::{ceil_bps_fee, compute_flat_fee, quote_split, SplitRequest};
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

    fn next_u128(&mut self) -> u128 {
        (u128::from(self.next_u64()) << 64) | u128::from(self.next_u64())
    }

    fn range_u64(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        debug_assert!(lo <= hi_inclusive);
        let span = hi_inclusive - lo;
        if span == u64::MAX {
            return self.next_u64();
        }
        lo + (self.next_u64() % (span + 1))
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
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
}

#[test]
fn core1_prop_ceil_bps_fee_exact_and_monotone() {
    let mut rng = Lcg::new(0xC0DE_0001);
    for i in 0..2_000 {
        let amount = match i % 5 {
            0 => 0,
            1 => u128::from(rng.range_u64(1, 50_000)),
            2 => rng.next_u128() % 10_000_000_000_000_000_000u128,
            3 => u128::MAX - u128::from(rng.range_u64(0, 50_000)),
            _ => rng.next_u128(),
        };
        let bps = rng.range_u64(0, u64::from(MAX_OPERATOR_FEE_BPS)) as u16;
        let fee = ceil_bps_fee(amount, bps);

        if amount == 0 || bps == 0 {
            assert_eq!(fee, 0, "zero input must give zero fee");
        } else {
            assert!(fee >= 1, "non-zero bps on non-zero amount must be >= 1");
            assert!(fee <= amount, "bps <= 15% must never exceed amount");

            let q = amount / BPS_DENOMINATOR;
            let r = amount % BPS_DENOMINATOR;
            let expected = q * u128::from(bps) + (r * u128::from(bps)).div_ceil(BPS_DENOMINATOR);
            assert_eq!(fee, expected);

            if amount <= u128::MAX / BPS_DENOMINATOR {
                let exact_num = amount * u128::from(bps);
                assert!(fee * BPS_DENOMINATOR >= exact_num);
                assert!((fee - 1) * BPS_DENOMINATOR < exact_num);
            }
        }
        let higher_amount = amount.saturating_add(u128::from(rng.range_u64(1, 10_000)));
        assert!(ceil_bps_fee(higher_amount, bps) >= fee);
        if bps < MAX_OPERATOR_FEE_BPS {
            assert!(ceil_bps_fee(amount, bps + 1) >= fee);
        }
    }
}

#[test]
fn core1_prop_quote_split_conservation_never_seize_and_caps() {
    let mut rng = Lcg::new(0xC0DE_0002);
    let decimals_pool = [0u8, 2, 6, 8, 18];

    for i in 0..2_000 {
        let token_decimals = decimals_pool[i % decimals_pool.len()];
        let flat_fee_usd_micros = if i % 7 == 0 {
            0
        } else {
            rng.range_u64(1, u64::from(MAX_PLATFORM_FLAT_USD_MICROS)) as u32
        };
        let platform_fee_bps = if i % 11 == 0 {
            0
        } else {
            rng.range_u64(1, u64::from(MAX_PLATFORM_FEE_BPS)) as u16
        };
        let has_operator = rng.next_bool();
        let operator_fee_bps = if i % 13 == 0 {
            0
        } else {
            rng.range_u64(1, u64::from(MAX_OPERATOR_FEE_BPS)) as u16
        };
        let amount = match i % 5 {
            0 => 0,
            1 => u128::from(rng.range_u64(1, 2_000_000)),
            2 => u128::from(rng.range_u64(1, 1_000_000_000_000)),
            3 => rng.next_u128() >> 32,
            _ => u128::MAX - u128::from(rng.range_u64(0, 10_000)),
        };

        let req = SplitRequest {
            amount,
            token_decimals,
            flat_fee_usd_micros,
            platform_fee_bps,
            operator_fee_bps,
            has_operator,
            customer_pays: false,
        };

        if !has_operator && operator_fee_bps != 0 {
            assert_eq!(
                quote_split(&req),
                Err(CoreError::OperatorFeeWithoutCollector)
            );
            continue;
        }

        let q = quote_split(&req).expect("valid non-overflowing split request");
        assert_eq!(q.gross_amount, amount);
        assert_eq!(q.platform_fee, q.platform_flat_fee + q.platform_bps_fee);

        if flat_fee_usd_micros > 0 {
            assert!(q.platform_flat_fee >= 1);
        } else {
            assert_eq!(q.platform_flat_fee, 0);
        }

        let total_fees = q.platform_fee + q.operator_fee;
        let zero_fee_terms = (flat_fee_usd_micros == 0 && platform_fee_bps == 0)
            || (has_operator && operator_fee_bps == 0);

        if amount == 0 || zero_fee_terms || total_fees >= amount {
            assert!(!q.sweepable, "must not sweep zero/zero-fee/100%-seized");
            assert_eq!(q.net_amount, 0);
        } else {
            assert!(q.sweepable);
            assert!(q.net_amount > 0);
            assert_eq!(q.net_amount + total_fees, q.gross_amount);
            assert!(q.net_amount.saturating_add(total_fees) <= q.gross_amount);
        }
    }

    assert!(matches!(
        compute_flat_fee(MAX_PLATFORM_FLAT_USD_MICROS + 1, 6),
        Err(CoreError::FlatFeeExceedsCap { .. })
    ));
    let base_req = SplitRequest {
        amount: 1_000_000,
        token_decimals: 6,
        flat_fee_usd_micros: 100_000,
        platform_fee_bps: 50,
        operator_fee_bps: 0,
        has_operator: false,
        customer_pays: false,
    };
    assert!(matches!(
        quote_split(&SplitRequest {
            platform_fee_bps: MAX_PLATFORM_FEE_BPS + 1,
            ..base_req
        }),
        Err(CoreError::PlatformBpsExceedsCap { .. })
    ));
    assert!(matches!(
        quote_split(&SplitRequest {
            has_operator: true,
            operator_fee_bps: MAX_OPERATOR_FEE_BPS + 1,
            ..base_req
        }),
        Err(CoreError::OperatorBpsExceedsCap { .. })
    ));
}

#[test]
fn core1_prop_customer_pays_gross_up_nets_requested_amount() {
    let mut rng = Lcg::new(0xC0DE_0003);
    let decimals_pool = [6u8, 8, 18];

    for i in 0..1_000 {
        let token_decimals = decimals_pool[i % decimals_pool.len()];
        let flat_fee_usd_micros = rng.range_u64(0, u64::from(MAX_PLATFORM_FLAT_USD_MICROS)) as u32;
        let platform_fee_bps = rng.range_u64(1, u64::from(MAX_PLATFORM_FEE_BPS)) as u16;
        let has_operator = rng.next_bool();
        let operator_fee_bps = if has_operator {
            rng.range_u64(1, u64::from(MAX_OPERATOR_FEE_BPS)) as u16
        } else {
            0
        };
        let amount = match i % 3 {
            0 => u128::from(rng.range_u64(1, 10_000)),
            1 => u128::from(rng.range_u64(1, 10_000_000_000_000)),
            _ => u128::from(rng.next_u64()) * 1_000_000,
        };

        let req = SplitRequest {
            amount,
            token_decimals,
            flat_fee_usd_micros,
            platform_fee_bps,
            operator_fee_bps,
            has_operator,
            customer_pays: true,
        };

        let q = quote_split(&req).expect("gross-up for positive amount");
        assert!(q.sweepable);
        assert!(q.net_amount >= amount);
        assert_eq!(
            q.net_amount + q.platform_fee + q.operator_fee,
            q.gross_amount
        );
        let prev = quote_split(&SplitRequest {
            amount: q.gross_amount - 1,
            customer_pays: false,
            ..req
        })
        .expect("gross - 1 split");
        assert!(!prev.sweepable || prev.net_amount < amount);
    }
}

#[test]
fn core2_prop_salt_and_deposit_address_bind_every_field() {
    let mut rng = Lcg::new(0xC0DE_0004);
    for _ in 0..250 {
        let chain_id = rng.next_u64();
        let factory: Address = rng.next_bytes();
        let terms = DepositTerms {
            recipient: rng.next_bytes(),
            operator_collector: rng.next_bytes(),
            order_id: rng.next_bytes(),
            token: rng.next_bytes(),
            expected_decimals: rng.next_u64() as u8,
            flat_fee_usd_micros: rng.next_u64() as u32,
            platform_fee_bps: rng.next_u64() as u16,
            operator_fee_bps: rng.next_u64() as u16,
            min_gross_amount: rng.next_u128(),
        };

        let (base_salt, base_addr) =
            derive_deposit_address(chain_id, &factory, &VERIFIED_INIT_CODE_HASH_BYTES, &terms);
        assert_eq!(base_salt, derive_salt(chain_id, &factory, &terms));
        assert_eq!(
            base_addr,
            compute_create2_address(&factory, &base_salt, &VERIFIED_INIT_CODE_HASH_BYTES)
        );

        let check_diff = |c: u64, f: &Address, t: &DepositTerms, label: &str| {
            let (s, a) = derive_deposit_address(c, f, &VERIFIED_INIT_CODE_HASH_BYTES, t);
            assert_ne!(s, base_salt, "salt must bind {label}");
            assert_ne!(a, base_addr, "deposit address must bind {label}");
        };
        let check_terms = |label: &str, mutate: fn(&mut DepositTerms)| {
            let mut t = terms;
            mutate(&mut t);
            check_diff(chain_id, &factory, &t, label);
        };

        check_diff(chain_id ^ 1, &factory, &terms, "chain_id");
        let mut f2 = factory;
        f2[0] ^= 0x01;
        check_diff(chain_id, &f2, &terms, "factory");
        check_terms("recipient", |t| t.recipient[19] ^= 0x01);
        check_terms("operator_collector", |t| t.operator_collector[0] ^= 0x80);
        check_terms("order_id", |t| t.order_id[15] ^= 0x01);
        check_terms("token", |t| t.token[10] ^= 0x01);
        check_terms("expected_decimals", |t| {
            t.expected_decimals = t.expected_decimals.wrapping_add(1);
        });
        check_terms("flat_fee_usd_micros", |t| {
            t.flat_fee_usd_micros = t.flat_fee_usd_micros.wrapping_add(1);
        });
        check_terms("platform_fee_bps", |t| {
            t.platform_fee_bps = t.platform_fee_bps.wrapping_add(1);
        });
        check_terms("operator_fee_bps", |t| {
            t.operator_fee_bps = t.operator_fee_bps.wrapping_add(1);
        });
        check_terms("min_gross_amount", |t| {
            t.min_gross_amount = t.min_gross_amount.wrapping_add(1);
        });
    }
}

#[test]
fn core2_prop_eip55_round_trip_and_order_id_binding() {
    let mut rng = Lcg::new(0xC0DE_0005);
    for _ in 0..500 {
        let addr: Address = rng.next_bytes();
        let checksummed = format_eip55(&addr);
        assert_eq!(checksummed.len(), 42);
        assert_eq!(parse_address(&checksummed), Ok(addr));
        assert_eq!(parse_address(&checksummed.to_ascii_lowercase()), Ok(addr));
        assert_eq!(parse_address(&checksummed.to_ascii_uppercase()), Ok(addr));
        assert_eq!(
            parse_address(&checksummed[2..].to_ascii_lowercase()),
            Ok(addr)
        );

        // Flip one alpha character's case; if still mixed-case, checksum must fail.
        let mut bytes = checksummed.as_bytes().to_vec();
        if let Some(pos) = bytes[2..].iter().position(|b| b.is_ascii_alphabetic()) {
            let idx = pos + 2;
            bytes[idx] = if bytes[idx].is_ascii_lowercase() {
                bytes[idx].to_ascii_uppercase()
            } else {
                bytes[idx].to_ascii_lowercase()
            };
            let mutated = String::from_utf8(bytes).expect("valid ascii");
            let body = &mutated[2..];
            if body.bytes().any(|b| b.is_ascii_lowercase())
                && body.bytes().any(|b| b.is_ascii_uppercase())
            {
                assert_eq!(parse_address(&mutated), Err(CoreError::InvalidChecksum));
            }
        }
    }

    for i in 0..200 {
        let m: [u8; 16] = rng.next_bytes();
        let s: [u8; 16] = rng.next_bytes();
        let ord = format!("inv-{i}-{}", rng.next_u64());
        let id = derive_invoice_order_id(&m, &s, &ord).expect("non-empty order id");
        assert_eq!(
            derive_invoice_order_id(&m, &s, &format!("  {ord}  ")),
            Ok(id)
        );
        let mut m2 = m;
        m2[0] ^= 1;
        assert_ne!(derive_invoice_order_id(&m2, &s, &ord).unwrap(), id);
        let mut s2 = s;
        s2[15] ^= 1;
        assert_ne!(derive_invoice_order_id(&m, &s2, &ord).unwrap(), id);
        assert_ne!(
            derive_invoice_order_id(&m, &s, &format!("{ord}x")).unwrap(),
            id
        );
    }
    assert_eq!(
        derive_invoice_order_id(&[1; 16], &[2; 16], "   "),
        Err(CoreError::EmptyOrderId)
    );
}

#[test]
fn core2_prop_validate_sweep_batch_bounds() {
    let mut rng = Lcg::new(0xC0DE_0006);
    assert_eq!(validate_sweep_batch(&[]), Err(CoreError::EmptyBatch));

    let make_item = |rng: &mut Lcg, min_net: u128| SweepItem {
        terms: DepositTerms {
            recipient: rng.next_bytes(),
            operator_collector: [0u8; 20],
            order_id: rng.next_bytes(),
            token: rng.next_bytes(),
            expected_decimals: 6,
            flat_fee_usd_micros: 10_000,
            platform_fee_bps: 25,
            operator_fee_bps: 0,
            min_gross_amount: 1_000_000,
        },
        min_net_amount: min_net,
    };

    for len in 1..=50 {
        let mut items: Vec<SweepItem> = (0..len)
            .map(|_| {
                let min_net = u128::from(rng.range_u64(1, 1_000_000));
                make_item(&mut rng, min_net)
            })
            .collect();
        assert_eq!(validate_sweep_batch(&items), Ok(()));
        let zero_idx = rng.range_u64(0, (len - 1) as u64) as usize;
        items[zero_idx].min_net_amount = 0;
        assert_eq!(
            validate_sweep_batch(&items),
            Err(CoreError::ZeroMinNetAmount)
        );
        assert!(encode_sweep_many_calldata(&items).starts_with("0x"));
    }

    let too_many: Vec<SweepItem> = (0..51).map(|_| make_item(&mut rng, 1)).collect();
    assert!(matches!(
        validate_sweep_batch(&too_many),
        Err(CoreError::BatchTooLarge {
            size: 51,
            max_size: 50
        })
    ));
}
