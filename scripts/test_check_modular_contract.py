#!/usr/bin/env python3
"""CORE-13 contract test: pins the exact feature graph so silent drift is impossible.

Uses importlib so scripts/check_modular.py main() (guarded by __name__) never runs.
Stdlib-only. load() = clean-tree snapshot; copy.deepcopy() = mutation harness.

Run:  python3 scripts/test_check_modular_contract.py -v
"""
import copy
import importlib.util
import pathlib
import re
import sys

# --- bootstrap check.check() via importlib -----------------------------------
_SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "check_modular", _SCRIPT_DIR / "check_modular.py"
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
check = mod.check


# --- mutation helpers --------------------------------------------------------
def _load():
    """Mirror scripts/check_modular.py::load()."""
    root = pathlib.Path(__file__).resolve().parent.parent
    import tomllib

    manifest = tomllib.loads(
        (root / "crates/sweeproute-core/Cargo.toml").read_text(encoding="utf-8")
    )
    registry_text = (
        root / "crates/sweeproute-core/src/registry.rs"
    ).read_text(encoding="utf-8")
    names = re.findall(
        r'Module::\w+ => "([a-z]+)"',
        registry_text.split("pub const fn clause")[0],
    )
    lib_text = (root / "crates/sweeproute-core/src/lib.rs").read_text(
        encoding="utf-8"
    )
    return (
        manifest.get("features", {}),
        manifest.get("dependencies", {}),
        list(names),
        lib_text,
    )


FEES_MUTATIONS = [
    ("extra feature admin=[]", lambda f, *_: (f.__setitem__("admin", []), f)),
    ("feats[\"fees\"] gains [\"evm\"]", lambda f, *_: (f.__setitem__("fees", ["evm"]), f)),
    ('webhook + ["dep:url"]', lambda f, *_: (f["webhook"].append("dep:url"), f)),
    ('full gains extra entry ["admin"]', lambda f, *_: (f["full"].append("admin"), f)),
    ('ssrf-url=["dep:url"] (drops ssrf)', lambda f, *_: (f.__setitem__("ssrf-url", ["dep:url"]), f)),
    ('state-serde=["dep:serde"] (drops state)', lambda f, *_: (f.__setitem__("state-serde", ["dep:serde"]), f)),
    ('signedconfig without "fees"', lambda f, *_: (
        f.__setitem__("signedconfig", [d for d in f["signedconfig"] if d != "fees"]),
        f,
    )),
    ('signedconfig-serde=["dep:serde"] (drops signedconfig)', lambda f, *_: (f.__setitem__("signedconfig-serde", ["dep:serde"]), f)),
    ('evm without "dep:hex"', lambda f, *_: (
        f.__setitem__("evm", [d for d in f["evm"] if d != "dep:hex"]),
        f,
    )),
]


# --- tests -------------------------------------------------------------------
def __main__():
    import traceback

    features, deps, names, lib_text = _load()

    passed = 0
    failed = 0
    total = len(FEES_MUTATIONS) + 1  # mutations + clean tree

    print(f"Running {total} contract test(s)...\n")

    # Test 1: clean tree passes
    try:
        errs = check(features, deps, names, lib_text)
        assert errs == [], f"clean tree expected zero errors, got {errs}"
        print("[PASS] clean tree reports zero errors")
        passed += 1
    except AssertionError as e:
        print(f"[FAIL] clean tree: {e}")
        traceback.print_exc()
        failed += 1

    # Test 2-N: each mutation must be rejected
    for label, mutate_fn in FEES_MUTATIONS:
        f, d, n, l = copy.deepcopy(features), copy.deepcopy(deps), list(names), lib_text
        _, new_f = mutate_fn(f, d, n, l)
        errs = check(new_f, d, n, l)
        if errs:
            print(f"[PASS] {label} -> rejected ({len(errs)} error(s))")
            passed += 1
        else:
            print(f"[FAIL] {label} -> NOT detected!")
            failed += 1

    print(f"\n{passed}/{total} passed, {failed}/{total} failed.")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(__main__())
