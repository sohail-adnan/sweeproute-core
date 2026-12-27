//! CORE-13 modular feature registry tests.
//!
//! These tests compile under every feature combination, including the
//! minimal build with no optional module, because each assertion about a
//! compiled module is gated on that module's own feature.

use sweeproute_core::errors::CoreError;
use sweeproute_core::registry::{Module, RuntimeModules, MODULES};

#[test]
fn core13_registry_lists_every_module_once() {
    let names: Vec<&str> = MODULES.iter().map(|m| m.name()).collect();
    assert_eq!(
        names,
        [
            "fees",
            "evm",
            "ssrf",
            "webhook",
            "state",
            "ratelimit",
            "signedconfig",
            "effects"
        ]
    );
    for module in MODULES {
        // The Cargo feature has the same name as the module, and every
        // module names the clause that governs it.
        assert_eq!(module.feature(), module.name());
        assert!(module.clause().starts_with("CORE-"));
        // No module is listed twice.
        assert_eq!(MODULES.iter().filter(|m| **m == module).count(), 1);
    }
    // External dependencies are declared per module, so an off module's
    // dependencies can be proven excluded from the build.
    assert!(Module::Fees.dependencies().is_empty());
    assert_eq!(Module::Evm.dependencies(), ["tiny-keccak", "hex"]);
    assert_eq!(
        Module::Webhook.dependencies(),
        ["hmac", "sha2", "subtle", "hex"]
    );
    assert!(Module::Ssrf.dependencies().is_empty());
    assert!(Module::State.dependencies().is_empty());
    assert!(Module::RateLimit.dependencies().is_empty());
    assert_eq!(
        Module::SignedConfig.dependencies(),
        ["ed25519-dalek", "subtle"]
    );
    assert!(Module::Effects.dependencies().is_empty());
    // Compiled flags match the features this test binary was built with.
    assert_eq!(Module::Fees.is_compiled(), cfg!(feature = "fees"));
    assert_eq!(Module::Evm.is_compiled(), cfg!(feature = "evm"));
    assert_eq!(Module::Ssrf.is_compiled(), cfg!(feature = "ssrf"));
    assert_eq!(Module::Webhook.is_compiled(), cfg!(feature = "webhook"));
    assert_eq!(Module::State.is_compiled(), cfg!(feature = "state"));
    assert_eq!(Module::RateLimit.is_compiled(), cfg!(feature = "ratelimit"));
    assert_eq!(
        Module::SignedConfig.is_compiled(),
        cfg!(feature = "signedconfig")
    );
    assert_eq!(Module::Effects.is_compiled(), cfg!(feature = "effects"));
}

#[test]
fn core13_runtime_disable_never_enables_absent() {
    let mut runtime = RuntimeModules::new();
    for module in MODULES {
        // A fresh runtime enables exactly the compiled modules.
        assert_eq!(runtime.is_enabled(module), module.is_compiled());
        // Disabling always works and always wins.
        runtime.disable(module);
        assert!(!runtime.is_enabled(module));
        // Enabling works only when the module was compiled in. Runtime
        // configuration can never enable an absent module.
        match runtime.enable(module) {
            Ok(()) => {
                assert!(module.is_compiled());
                assert!(runtime.is_enabled(module));
            }
            Err(CoreError::ModuleNotCompiled(name)) => {
                assert!(!module.is_compiled());
                assert_eq!(name, module.name());
                assert!(!runtime.is_enabled(module));
            }
            Err(other) => panic!("unexpected error enabling {module:?}: {other:?}"),
        }
    }
    // Parsing a module name from configuration text is exact, and an
    // unknown name is an error rather than a silent no-op.
    assert_eq!(Module::from_name("fees"), Ok(Module::Fees));
    assert_eq!(Module::from_name("ratelimit"), Ok(Module::RateLimit));
    assert_eq!(Module::from_name("signedconfig"), Ok(Module::SignedConfig));
    assert_eq!(Module::from_name("effects"), Ok(Module::Effects));
    assert!(Module::from_name("Fees").is_err());
    assert!(Module::from_name("").is_err());
    assert!(Module::from_name("graphql").is_err());
}

#[cfg(feature = "fees")]
#[test]
fn core13_fees_only_golden_vector() {
    use sweeproute_core::fees::{ceil_bps_fee, quote_split, SplitRequest};
    // Contracts golden-vectors.json fee_vectors, asserted exactly so a
    // fees-only build proves the money rules did not move.
    let quote = quote_split(&SplitRequest {
        amount: 50_000_000,
        token_decimals: 6,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 100,
        operator_fee_bps: 0,
        has_operator: false,
        customer_pays: false,
    })
    .unwrap();
    assert!(quote.sweepable);
    assert_eq!(quote.platform_fee, 1_500_000);
    assert_eq!(quote.operator_fee, 0);
    assert_eq!(quote.net_amount, 48_500_000);

    let quote = quote_split(&SplitRequest {
        amount: 100_000_000_000_000_000_000,
        token_decimals: 18,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 100,
        operator_fee_bps: 250,
        has_operator: true,
        customer_pays: false,
    })
    .unwrap();
    assert!(quote.sweepable);
    assert_eq!(quote.platform_fee, 2_000_000_000_000_000_000);
    assert_eq!(quote.operator_fee, 2_500_000_000_000_000_000);
    assert_eq!(quote.net_amount, 95_500_000_000_000_000_000);

    // Small payment is never seized, and ceiling rounding never zeroes
    // a non-zero basis-point fee.
    let quote = quote_split(&SplitRequest {
        amount: 500_000,
        token_decimals: 6,
        flat_fee_usd_micros: 1_000_000,
        platform_fee_bps: 100,
        operator_fee_bps: 0,
        has_operator: false,
        customer_pays: false,
    })
    .unwrap();
    assert!(!quote.sweepable);
    assert_eq!(quote.net_amount, 0);
    assert_eq!(ceil_bps_fee(999, 100), 10);
    assert_eq!(ceil_bps_fee(1, 100), 1);
}

#[cfg(not(feature = "fees"))]
#[test]
fn core13_fees_only_golden_vector() {
    // Without the fees feature the money module is absent, and the
    // registry says so instead of pretending it is available.
    assert!(!Module::Fees.is_compiled());
    let mut runtime = RuntimeModules::new();
    assert_eq!(
        runtime.enable(Module::Fees),
        Err(CoreError::ModuleNotCompiled("fees"))
    );
}

#[cfg(feature = "effects")]
#[test]
fn core17_effects_feature_on_exposes_declared_ports() {
    use sweeproute_core::effects::{DeclaredEffects, Effect, Pure};
    assert!(Module::Effects.is_compiled());
    let mut runtime = RuntimeModules::new();
    assert!(runtime.is_enabled(Module::Effects));
    runtime.disable(Module::Effects);
    assert!(!runtime.is_enabled(Module::Effects));
    runtime.enable(Module::Effects).unwrap();
    assert!(runtime.is_enabled(Module::Effects));
    // Pure work declares no needs and no failure modes.
    assert!(Pure::NEEDS.is_empty() && Pure::FAILS.is_empty());
    assert!(!Pure::needs(Effect::Webhook));
}

#[cfg(not(feature = "effects"))]
#[test]
fn core17_effects_feature_on_exposes_declared_ports() {
    // Off means excluded: the module is absent and runtime
    // configuration cannot enable it.
    assert!(!Module::Effects.is_compiled());
    let mut runtime = RuntimeModules::new();
    assert!(!runtime.is_enabled(Module::Effects));
    assert_eq!(
        runtime.enable(Module::Effects),
        Err(CoreError::ModuleNotCompiled("effects"))
    );
    assert!(!runtime.is_enabled(Module::Effects));
}

#[cfg(feature = "signedconfig")]
#[test]
fn core18_collector_feature_on_exposes_policy() {
    // The collector-change policy rides the signedconfig module flag:
    // on exposes it, runtime disable wins, enable restores it.
    assert!(Module::SignedConfig.is_compiled());
    let mut runtime = RuntimeModules::new();
    runtime.disable(Module::SignedConfig);
    assert!(!runtime.is_enabled(Module::SignedConfig));
    runtime.enable(Module::SignedConfig).unwrap();
    assert!(runtime.is_enabled(Module::SignedConfig));
    let limits = sweeproute_core::signedconfig::collector::OperatorCollectorLimits::default();
    assert!(limits.veto_allowed);
}

#[cfg(not(feature = "signedconfig"))]
#[test]
fn core18_collector_feature_on_exposes_policy() {
    // Off: the signedconfig module and its collector policy are not
    // compiled, and runtime configuration cannot enable them.
    assert!(!Module::SignedConfig.is_compiled());
    let mut runtime = RuntimeModules::new();
    assert_eq!(
        runtime.enable(Module::SignedConfig),
        Err(CoreError::ModuleNotCompiled("signedconfig"))
    );
}
