#!/usr/bin/env python3
"""CORE-13 modular registry gate for sweeproute-core. Stdlib only.

Fails closed if the Cargo features, the registry list and the lib.rs
module gates drift apart, because a module without a feature or a
registry entry would silently become always-compiled again. The CI
feature-matrix step proves dependency exclusion with cargo tree; this
script proves the three lists name exactly the same modules.
"""
import copy
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
MODULES = ["fees", "evm", "ssrf", "webhook", "state", "ratelimit", "signedconfig", "effects"]
OPTIONAL_DEPS = ["subtle", "sha2", "hmac", "tiny-keccak", "hex", "serde", "url", "ed25519-dalek"]

# Exact feature graph — order-insensitive value comparison via sorted lists.
# Any deviation (missing key, extra key, different values) is rejected.
EXPECTED_FEATURES = {
    "default": ["full"],
    "fees": [],
    "full": [
        "fees",
        "evm",
        "ssrf",
        "webhook",
        "state",
        "ratelimit",
        "signedconfig",
        "signedconfig-serde",
        "effects",
        "std",
        "serde",
    ],
    "serde": ["state-serde"],
    "ssrf": [],
    "ssrf-url": ["ssrf", "dep:url"],
    "state": [],
    "state-serde": ["state", "dep:serde"],
    "std": ["ssrf-url"],
    "signedconfig": ["dep:ed25519-dalek", "dep:subtle", "fees"],
    "signedconfig-serde": ["signedconfig", "evm", "dep:serde", "dep:hex"],
    "ratelimit": [],
    "evm": ["dep:tiny-keccak", "dep:hex"],
    "webhook": ["dep:hmac", "dep:sha2", "dep:subtle", "dep:hex"],
    "effects": [],
}


def check(features, dependencies, registry_names, lib_text):
    errors = []
    if registry_names != MODULES:
        errors.append(f"registry modules {registry_names} != {MODULES}")
    for module in MODULES:
        if module not in features:
            errors.append(f"module {module}: no Cargo feature with its name")
        gate = f'#[cfg(feature = "{module}")]\npub mod {module};'
        if gate not in lib_text:
            errors.append(f"module {module}: lib.rs has no feature gate for it")
    for foundation in ("constants", "errors", "registry"):
        if f"pub mod {foundation};" not in lib_text:
            errors.append(f"foundation module {foundation}: missing from lib.rs")
        if f'#[cfg(feature = "{foundation}")]' in lib_text:
            errors.append(f"foundation module {foundation}: must stay always compiled")
    if features.get("default") != ["full"]:
        errors.append("default feature must be exactly [full] so the API is unchanged")
    full = set(features.get("full", []))
    for module in MODULES:
        if module not in full:
            errors.append(f"full feature does not enable module {module}")
    if features.get("std") != ["ssrf-url"]:
        errors.append("legacy std alias must enable exactly ssrf-url")
    if features.get("serde") != ["state-serde"]:
        errors.append("legacy serde alias must enable exactly state-serde")
    # --- exact feature-graph gate -------------------------------------------
    _exp_keys = set(EXPECTED_FEATURES)
    _feat_keys = set(features)
    for miss in sorted(_exp_keys - _feat_keys):
        errors.append(f"feature {miss!r}: missing from Cargo.toml")
    for extra in sorted(_feat_keys - _exp_keys):
        errors.append(f"feature {extra!r}: unexpected, not in expected graph")
    for feat_name in sorted(_exp_keys & _feat_keys):
        got = sorted(features[feat_name])
        want = sorted(EXPECTED_FEATURES[feat_name])
        if got != want:
            bad = [v for v in got if v not in want]
            missing = [v for v in want if v not in got]
            detail_parts = []
            if bad:
                detail_parts.append(f"extra={bad}")
            if missing:
                detail_parts.append(f"missing={missing}")
            errors.append(
                f"feature {feat_name!r} values differ ({', '.join(detail_parts)})"
            )
    for dep in OPTIONAL_DEPS:
        spec = dependencies.get(dep)
        if not isinstance(spec, dict) or spec.get("optional") is not True:
            errors.append(f"dependency {dep}: must be optional so off modules exclude it")
    return errors


def load():
    manifest = tomllib.loads(
        (ROOT / "crates/sweeproute-core/Cargo.toml").read_text(encoding="utf-8")
    )
    registry = (ROOT / "crates/sweeproute-core/src/registry.rs").read_text(
        encoding="utf-8"
    )
    names = re.findall(r'Module::\w+ => "([a-z]+)"', registry.split("pub const fn clause")[0])
    lib_text = (ROOT / "crates/sweeproute-core/src/lib.rs").read_text(encoding="utf-8")
    return manifest.get("features", {}), manifest.get("dependencies", {}), names, lib_text


def self_test():
    features, dependencies, names, lib_text = load()
    assert check(features, dependencies, names, lib_text) == [], "clean tree must pass"

    def expect_rejected(label, mutate):
        f, d, n, lib = copy.deepcopy(features), copy.deepcopy(dependencies), list(names), lib_text
        f, d, n, lib = mutate(f, d, n, lib)
        errors = check(f, d, n, lib)
        assert errors, f"{label}: expected rejection, got no errors"

    expect_rejected("module feature removed",
                    lambda f, d, n, lib: (f.pop("fees"), d, n, lib) and (f, d, n, lib))
    expect_rejected("registry entry removed",
                    lambda f, d, n, lib: (f, d, n[:-1], lib))
    expect_rejected("lib gate removed",
                    lambda f, d, n, lib: (f, d, n, lib.replace(
                        '#[cfg(feature = "webhook")]\npub mod webhook;', "pub mod webhook;")))
    expect_rejected("dependency made mandatory",
                    lambda f, d, n, lib: (f, {**d, "hmac": {"workspace": True}}, n, lib))
    expect_rejected("default shrunk",
                    lambda f, d, n, lib: ({**f, "default": ["fees"]}, d, n, lib))
    # New exact-graph fixtures ------------------------------------------------
    expect_rejected("exact: extra feature admin=[]",
                    lambda f, d, n, lib: (f.__setitem__("admin", []), d, n, lib) and (f, d, n, lib))
    expect_rejected("exact: signedconfig missing fees",
                    lambda f, d, n, lib: (f.__setitem__(
                        "signedconfig", [x for x in f["signedconfig"] if x != "fees"]), d, n, lib) and (f, d, n, lib))
    print("[PASS] check_modular.py --self-test (drift + exact-graph fixtures rejected)")


def main():
    if "--self-test" in sys.argv:
        self_test()
        return 0
    errors = check(*load())
    if errors:
        print("FAIL modular registry gate (CORE-13):")
        for error in errors:
            print(f"  - {error}")
        return 1
    print("OK: modular registry, Cargo features and lib.rs gates agree (CORE-13)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
