#!/usr/bin/env python3
"""CORE-10 standard gate for sweeproute-core. Stdlib only; fails closed.

- File-size cap: every .rs file <= 800 lines (aligned sibling standard).
- Duplication ratchet zero inside core: each core symbol is defined
  exactly once in crates/sweeproute-core/src. Consumer repos must run
  the mirror gate (zero reimplementations/re-declarations outside core).
"""
import pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SYMBOLS = [
    "quote_split", "ceil_bps_fee", "compute_flat_fee", "derive_salt",
    "compute_create2_address", "derive_deposit_address", "parse_address",
    "format_eip55", "encode_sweep_many_calldata", "is_safe_ip",
    "validate_webhook_url", "sign_webhook", "verify_webhook",
    "RateLimiter", "VERIFIED_INIT_CODE_HASH",
]
errors = []
rs_files = sorted(ROOT.glob("crates/**/*.rs"))
for f in rs_files:
    n = len(f.read_text().splitlines())
    if n > 800:
        errors.append(f"{f.relative_to(ROOT)}: {n} lines > 800 cap (split module)")
src = "\n".join(
    f.read_text() for f in rs_files if "/src/" in str(f)
)
for sym in SYMBOLS:
    defs = len(re.findall(rf"\b(?:pub\s+)?(?:fn|struct|const)\s+{sym}\b", src))
    if defs != 1:
        errors.append(f"core symbol {sym}: {defs} definitions in src (must be exactly 1)")
contracts = (ROOT / "CONTRACTS.md").read_text()
for needle in ["CORE-10", "Same-rev consumption", "ratchet zero",
               "merchant / invoice / operator", "WASM waiver",
               "Quality gates aligned"]:
    if needle not in contracts:
        errors.append(f"CONTRACTS.md missing standard clause text: {needle!r}")


def check_toolchain_and_ci(toolchain_text: str | None, ci_text: str) -> list[str]:
    """Validate rust-toolchain.toml and pinned CI audit/deny installs."""
    errs = []
    if toolchain_text is None:
        errs.append("rust-toolchain.toml missing")
    else:
        if not re.search(r'^\s*channel\s*=\s*"1\.95\.0"\s*$', toolchain_text, re.M):
            errs.append('rust-toolchain.toml must pin channel = "1.95.0"')
        for comp in ("rustfmt", "clippy"):
            if f'"{comp}"' not in toolchain_text:
                errs.append(f"rust-toolchain.toml missing component {comp!r}")
        if '"wasm32-unknown-unknown"' not in toolchain_text:
            errs.append('rust-toolchain.toml missing target "wasm32-unknown-unknown"')
    if not re.search(r"cargo install --locked cargo-audit --version \d+\.\d+\.\d+", ci_text):
        errs.append("ci.yml must pin cargo-audit with --version X.Y.Z")
    if not re.search(r"cargo install --locked cargo-deny --version \d+\.\d+\.\d+", ci_text):
        errs.append("ci.yml must pin cargo-deny with --version X.Y.Z")
    if not re.search(r"cargo audit --deny warnings", ci_text):
        errs.append("ci.yml must run cargo audit --deny warnings")
    return errs


# Self-test fixtures: fail if toolchain missing/mismatched or CI unpinned.
assert check_toolchain_and_ci(None, "") != [], "self-test failed: missing toolchain"
assert check_toolchain_and_ci('channel = "1.94.0"', "") != [], "self-test failed: mismatched channel"
assert check_toolchain_and_ci(
    'channel = "1.95.0"\ncomponents = ["rustfmt", "clippy"]\ntargets = ["wasm32-unknown-unknown"]',
    "cargo install --locked cargo-audit\ncargo audit\ncargo install --locked cargo-deny",
) != [], "self-test failed: unpinned CI installs"

tc_path = ROOT / "rust-toolchain.toml"
tc_text = tc_path.read_text() if tc_path.exists() else None
ci_text = (ROOT / ".github/workflows/ci.yml").read_text()
errors.extend(check_toolchain_and_ci(tc_text, ci_text))

if errors:
    print("\n".join(errors)); sys.exit(1)
print(f"standard gate OK: {len(rs_files)} .rs files <=800 lines, "
      f"{len(SYMBOLS)} core symbols defined exactly once, CORE-10 present")
