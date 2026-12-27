//! CORE-17: declared effects, valid-range newtypes, distinct identity
//! types and legal invoice transitions. Compiles only when the modules
//! under test are compiled in; the feature on/off proof lives in
//! `tests/modular.rs`, which compiles under every feature combination.
#![cfg(all(feature = "effects", feature = "fees", feature = "state"))]

use std::cell::RefCell;
use std::collections::BTreeMap;

use sweeproute_core::effects::{
    ChainPort, ClockPort, DatabasePort, DeclaredEffects, Effect, Pure, WebhookPort,
};
use sweeproute_core::errors::CoreError;
use sweeproute_core::fees::{
    quote_split, FlatFeeUsdMicros, OperatorFeeBps, PlatformFeeBps, PositiveTokenAmount,
    SplitRequest,
};
use sweeproute_core::state::{InvoiceStatus, MerchantId, OperatorId};

// --- Test doubles (fakes): every effect is explicit and can fail. ---

#[derive(Debug, PartialEq, Eq)]
struct FakeError(&'static str);

struct FakeClock(Result<u64, FakeError>);
impl ClockPort for FakeClock {
    type Error = FakeError;
    fn now_unix_seconds(&self) -> Result<u64, Self::Error> {
        match &self.0 {
            Ok(v) => Ok(*v),
            Err(e) => Err(FakeError(e.0)),
        }
    }
}

struct FakeChain(Result<u64, FakeError>);
impl ChainPort for FakeChain {
    type Error = FakeError;
    fn block_number(&self, chain_id: u64) -> Result<u64, Self::Error> {
        assert_eq!(chain_id, 84532); // Base Sepolia, testnet only.
        match &self.0 {
            Ok(v) => Ok(*v),
            Err(e) => Err(FakeError(e.0)),
        }
    }
}

#[derive(Default)]
struct FakeDb {
    rows: RefCell<BTreeMap<Vec<u8>, Vec<u8>>>,
    fail: bool,
}
impl DatabasePort for FakeDb {
    type Error = FakeError;
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, Self::Error> {
        if self.fail {
            return Err(FakeError("db down"));
        }
        Ok(self.rows.borrow().get(key).cloned())
    }
    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), Self::Error> {
        if self.fail {
            return Err(FakeError("db down"));
        }
        self.rows.borrow_mut().insert(key.to_vec(), value.to_vec());
        Ok(())
    }
}

#[derive(Default)]
struct FakeWebhook {
    sent: RefCell<Vec<(String, Vec<u8>)>>,
    fail: bool,
}
impl WebhookPort for FakeWebhook {
    type Error = FakeError;
    fn deliver(&self, url: &str, payload: &[u8]) -> Result<(), Self::Error> {
        if self.fail {
            return Err(FakeError("webhook down"));
        }
        self.sent
            .borrow_mut()
            .push((url.to_string(), payload.to_vec()));
        Ok(())
    }
}

/// A unit of work that declares exactly what it needs and how it fails,
/// instead of reaching for hidden globals.
struct RecordObservation;
impl DeclaredEffects for RecordObservation {
    const NEEDS: &'static [Effect] = &[Effect::Clock, Effect::Chain, Effect::Database];
    const FAILS: &'static [&'static str] = &["clock", "chain", "database"];
}

fn record_observation(
    clock: &impl ClockPort<Error = FakeError>,
    chain: &impl ChainPort<Error = FakeError>,
    db: &impl DatabasePort<Error = FakeError>,
) -> Result<(), FakeError> {
    let now = clock.now_unix_seconds()?;
    let block = chain.block_number(84532)?;
    db.put(b"observation", format!("{now}:{block}").as_bytes())
}

#[test]
fn core17_effects_are_declared_and_fakes_can_fail() {
    // Pure code declares no needs and no failure modes.
    assert!(Pure::NEEDS.is_empty());
    assert!(Pure::FAILS.is_empty());
    assert!(!Pure::needs(Effect::Clock));

    // The observation unit declares its three effects, and no webhook.
    assert_eq!(
        RecordObservation::NEEDS,
        [Effect::Clock, Effect::Chain, Effect::Database]
    );
    assert!(RecordObservation::needs(Effect::Database));
    assert!(!RecordObservation::needs(Effect::Webhook));
    assert_eq!(RecordObservation::FAILS, ["clock", "chain", "database"]);
    assert_eq!(Effect::Webhook.name(), "webhook");

    // Happy path through fakes only: no real clock, chain or database.
    let db = FakeDb::default();
    record_observation(&FakeClock(Ok(1_700_000_000)), &FakeChain(Ok(42)), &db).unwrap();
    assert_eq!(
        db.get(b"observation").unwrap(),
        Some(b"1700000000:42".to_vec())
    );

    // Each declared failure propagates; nothing is swallowed.
    assert_eq!(
        record_observation(&FakeClock(Err(FakeError("clock"))), &FakeChain(Ok(1)), &db),
        Err(FakeError("clock"))
    );
    assert_eq!(
        record_observation(&FakeClock(Ok(1)), &FakeChain(Err(FakeError("chain"))), &db),
        Err(FakeError("chain"))
    );
    let down = FakeDb {
        fail: true,
        ..FakeDb::default()
    };
    assert_eq!(
        record_observation(&FakeClock(Ok(1)), &FakeChain(Ok(1)), &down),
        Err(FakeError("db down"))
    );

    // Webhook delivery is an explicit port too, with a failing fake.
    let hook = FakeWebhook::default();
    hook.deliver("https://example.invalid/hook", b"{}").unwrap();
    assert_eq!(hook.sent.borrow().len(), 1);
    let down = FakeWebhook {
        fail: true,
        ..FakeWebhook::default()
    };
    assert_eq!(
        down.deliver("https://example.invalid/hook", b"{}"),
        Err(FakeError("webhook down"))
    );
}

#[test]
fn core17_money_and_fee_newtypes_enforce_valid_ranges() {
    // Bounds are the existing CORE-1 caps, checked at construction.
    assert_eq!(PlatformFeeBps::new(0).unwrap().get(), 0);
    assert_eq!(PlatformFeeBps::new(100).unwrap().get(), 100);
    assert_eq!(
        PlatformFeeBps::new(101),
        Err(CoreError::PlatformBpsExceedsCap {
            provided: 101,
            max_cap: 100
        })
    );
    assert_eq!(OperatorFeeBps::new(1_500).unwrap().get(), 1_500);
    assert!(matches!(
        OperatorFeeBps::new(1_501),
        Err(CoreError::OperatorBpsExceedsCap { .. })
    ));
    assert_eq!(FlatFeeUsdMicros::new(1_000_000).unwrap().get(), 1_000_000);
    assert!(matches!(
        FlatFeeUsdMicros::new(1_000_001),
        Err(CoreError::FlatFeeExceedsCap { .. })
    ));
    assert_eq!(PositiveTokenAmount::new(1).unwrap().get(), 1);
    assert_eq!(PositiveTokenAmount::new(0), Err(CoreError::ZeroTokenAmount));

    // Validated values build a request whose quote matches the raw path.
    let req = SplitRequest::from_validated(
        PositiveTokenAmount::new(50_000_000).unwrap(),
        6,
        FlatFeeUsdMicros::new(1_000_000).unwrap(),
        PlatformFeeBps::new(100).unwrap(),
        OperatorFeeBps::new(0).unwrap(),
        false,
        false,
    )
    .unwrap();
    let quote = quote_split(&req).unwrap();
    assert!(quote.sweepable);
    assert_eq!(quote.net_amount, 48_500_000);

    // The cross-field rule still fails closed at construction.
    assert_eq!(
        SplitRequest::from_validated(
            PositiveTokenAmount::new(50_000_000).unwrap(),
            6,
            FlatFeeUsdMicros::new(1_000_000).unwrap(),
            PlatformFeeBps::new(100).unwrap(),
            OperatorFeeBps::new(250).unwrap(),
            false,
            false,
        ),
        Err(CoreError::OperatorFeeWithoutCollector)
    );
}

fn operator_only(id: &OperatorId) -> &str {
    id.as_str()
}

#[test]
fn core17_operator_and_merchant_ids_are_distinct_types() {
    // Same raw text, different types: a MerchantId cannot be passed
    // where an OperatorId is required (that would not compile), and
    // there is no conversion between the two.
    let operator = OperatorId::new("acct-1").unwrap();
    let merchant = MerchantId::new("acct-1").unwrap();
    assert_eq!(operator_only(&operator), "acct-1");
    assert_eq!(merchant.as_str(), "acct-1");
    assert_eq!(operator, OperatorId::new("acct-1").unwrap());
    assert_ne!(merchant, MerchantId::new("acct-2").unwrap());

    // Empty and whitespace-padded identifiers are rejected, not trimmed
    // silently into a different identity.
    assert_eq!(OperatorId::new(""), Err(CoreError::EmptyOperatorId));
    assert_eq!(OperatorId::new("  "), Err(CoreError::EmptyOperatorId));
    assert_eq!(OperatorId::new(" acct-1"), Err(CoreError::EmptyOperatorId));
    assert_eq!(MerchantId::new(""), Err(CoreError::EmptyMerchantId));
    assert_eq!(MerchantId::new("acct-1 "), Err(CoreError::EmptyMerchantId));
}

#[test]
fn core17_invoice_transitions_reject_illegal_jumps() {
    use InvoiceStatus::{Confirmed, Confirming, Pending, Swept};
    let all = [Pending, Confirming, Confirmed, Swept];
    // Exhaustive 4x4 table: forward-only, swept terminal, same-state ok.
    let legal = [
        [true, true, true, false],
        [false, true, true, false],
        [false, false, true, true],
        [false, false, false, true],
    ];
    for (i, from) in all.iter().enumerate() {
        for (j, to) in all.iter().enumerate() {
            assert_eq!(from.can_transition_to(*to), legal[i][j], "{from:?}->{to:?}");
            match from.transition_to(*to) {
                Ok(next) => {
                    assert!(legal[i][j], "{from:?}->{to:?} must be rejected");
                    assert_eq!(next, *to);
                }
                Err(CoreError::IllegalInvoiceTransition { from: f, to: t }) => {
                    assert!(!legal[i][j], "{from:?}->{to:?} must be legal");
                    assert_eq!(f, from.as_str());
                    assert_eq!(t, to.as_str());
                }
                Err(other) => panic!("unexpected error {from:?}->{to:?}: {other:?}"),
            }
        }
    }
    // The headline illegal jumps, named plainly.
    assert!(Swept.transition_to(Pending).is_err());
    assert!(Pending.transition_to(Swept).is_err());
    assert!(Confirmed.transition_to(Confirming).is_err());
}
