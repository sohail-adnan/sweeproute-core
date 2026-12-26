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
if errors:
    print("\n".join(errors)); sys.exit(1)
print(f"standard gate OK: {len(rs_files)} .rs files <=800 lines, "
      f"{len(SYMBOLS)} core symbols defined exactly once, CORE-10 present")
