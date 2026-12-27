#!/usr/bin/env python3
"""CORE-10/CORE-11 gate-presence contract tests for check_standard.py.

Loads scripts/check_standard.py by file location and proves that
check_ci_gates(ci_text) fails closed when any required quality or secrets
gate is removed or weakened in .github/workflows/ci.yml.
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CHECK_STANDARD = ROOT / "scripts" / "check_standard.py"
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"


def load_check_standard():
    spec = importlib.util.spec_from_file_location(
        "check_standard_under_test", CHECK_STANDARD)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def remove_line(text, needle):
    lines = text.splitlines(keepends=True)
    kept = [line for line in lines if needle not in line]
    if len(kept) == len(lines):
        raise AssertionError(f"mutation fixture did not find {needle!r}")
    return "".join(kept)


def replace_all(text, old, new):
    if old not in text:
        raise AssertionError(f"mutation fixture did not find {old!r}")
    return text.replace(old, new)


# (needle, mutation kind); each mutation weakens exactly one gate.
MUTATIONS = [
    ("dtolnay/rust-toolchain@1.95.0", "replace", "dtolnay/rust-toolchain@1.95.0",
     "dtolnay/rust-toolchain@stable"),
    ("cargo fmt --all -- --check", "remove", None, None),
    ("-D warnings", "replace", "-D warnings", "-W warnings"),
    ("cargo test --workspace --locked", "remove", None, None),
    ("ci_wasm32_check", "remove", None, None),
    ("ci_wasm32_no_std_check", "remove", None, None),
    ("cargo deny --locked check licenses advisories bans sources",
     "remove", None, None),
    ("ci_modular_feature_matrix", "remove", None, None),
    ("ci_secret_scan_gitleaks", "remove", None, None),
    ("v8.30.1", "replace", "v8.30.1", "v8.30.0"),
    ("sha256sum -c", "replace", "sha256sum -c", "sha256sum"),
    ("--redact=100", "replace", "--redact=100", "--redact=50"),
    ("fetch-depth: 0", "replace", "fetch-depth: 0", "fetch-depth: 1"),
    ("ci_standard_gate", "remove", None, None),
    ("ci_verify_contract_clauses", "remove", None, None),
    ("ci_no_hidden_effects_gate", "remove", None, None),
    # Clippy scope narrowing: dropping individual flags shrinks coverage silently
    ("cargo clippy --workspace --all-targets --locked -- -D warnings",
     "replace", "cargo clippy --workspace --all-targets --locked -- -D warnings",
     "cargo clippy --all-targets --locked -- -D warnings"),
    ("cargo clippy --workspace --all-targets --locked -- -D warnings",
     "replace", "cargo clippy --workspace --all-targets --locked -- -D warnings",
     "cargo clippy --workspace --locked -- -D warnings"),
    ("cargo clippy --workspace --all-targets --locked -- -D warnings",
     "replace", "cargo clippy --workspace --all-targets --locked -- -D warnings",
     "cargo clippy --workspace --all-targets -- -D warnings"),
]


class CheckCiGatesContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.module = load_check_standard()
        cls.ci_text = CI_YML.read_text()
        if not hasattr(cls.module, "check_ci_gates"):
            raise AssertionError("check_ci_gates(ci_text) missing from check_standard.py")

    def test_real_ci_passes(self):
        self.assertEqual(self.module.check_ci_gates(self.ci_text), [])

    def test_single_gate_removal_or_weakening_fails(self):
        for needle, kind, old, new in MUTATIONS:
            with self.subTest(needle=needle, kind=kind):
                if kind == "remove":
                    mutated = remove_line(self.ci_text, needle)
                else:
                    mutated = replace_all(self.ci_text, old, new)
                errors = self.module.check_ci_gates(mutated)
                self.assertTrue(errors, f"mutated ci.yml missing {needle!r} passed")
                self.assertTrue(
                    any(needle in err for err in errors),
                    f"error must name missing {needle!r}: {errors!r}",
                )
                self.assertTrue(
                    any("ci.yml" in err for err in errors),
                    f"error must name ci.yml: {errors!r}",
                )

    def test_clippy_allow_override_rejected(self):
        """Appending `-A clippy::all` to the clippy line must be rejected."""
        # Replace `-- -D warnings` with `-- -D warnings -A clippy::all`
        mutated = self.ci_text.replace(
            "-- -D warnings",
            "-- -D warnings -A clippy::all",
        )
        errors = self.module.check_ci_gates(mutated)
        self.assertTrue(errors, "appending -A clippy::all must be rejected")
        self.assertTrue(
            any("clippy" in err.lower() for err in errors),
            f"error must mention clippy: {errors!r}",
        )
        self.assertTrue(
            any("ci.yml" in err for err in errors),
            f"error must name ci.yml: {errors!r}",
        )

class SymbolsContractTest(unittest.TestCase):
    """SYMBOLS exactly-once list covers audited money/security symbols."""

    def test_symbols_cover_new_and_existing(self):
        import ast
        tree = ast.parse(CHECK_STANDARD.read_text())
        syms = None
        for node in ast.iter_child_nodes(tree):
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "SYMBOLS" for t in node.targets
            ) and isinstance(node.value, ast.List):
                syms = [e.value for e in node.value.elts if isinstance(e, ast.Constant)]
        self.assertIsNotNone(syms, "could not parse SYMBOLS list")
        new = {"ct_eq", "is_safe_ipv4", "encode_sweep_calldata", "keccak256",
               "parse_bytes32", "format_bytes32", "normalize_order_id",
               "derive_invoice_order_id", "validate_resolved_ips",
               "normalize_webhook_host", "next_retry_delay_secs",
               "classify_delivery_outcome", "validate_sweep_batch",
               "MAX_PLATFORM_FEE_BPS", "BPS_DENOMINATOR"}
        existing = {"quote_split", "ceil_bps_fee", "compute_flat_fee", "derive_salt",
                    "compute_create2_address", "derive_deposit_address", "parse_address",
                    "format_eip55", "encode_sweep_many_calldata", "is_safe_ip",
                    "validate_webhook_url", "sign_webhook", "verify_webhook",
                    "RateLimiter", "VERIFIED_INIT_CODE_HASH"}
        self.assertEqual(new - set(syms), set())
        self.assertEqual(existing - set(syms), set())
        self.assertEqual(len(syms), len(set(syms)), "duplicate SYMBOLS entries")


if __name__ == "__main__":
    unittest.main()
