#!/usr/bin/env python3
"""CORE-10/STD standard gate for sweeproute-core. Stdlib only; fails closed.

- File-size cap: every .rs file <= 800 lines (aligned sibling standard).
- Duplication ratchet zero inside core: each core symbol is defined
  exactly once in crates/sweeproute-core/src. Consumer repos must run
  the mirror gate (zero reimplementations/re-declarations outside core).
- Standard parity (STD-8/STD-9): docs/STANDARD.md carries every
  STD-1..STD-10 heading; rustfmt.toml/clippy.toml/quality-baseline.json
  exist (byte-identical rustfmt/clippy to sibling repos at adoption);
  production unwrap/expect/panic/todo/unsafe counts and duplicate
  10-line windows never exceed quality-baseline.json (ratchet down only,
  same counting method as the cloud/node quality gates).
"""
import hashlib, json, pathlib, re, subprocess, sys, tempfile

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
for req in ("docs/STANDARD.md", "docs/SHARED-VERIFIER-PLAN.md",
            "docs/VOCABULARY.md", "rustfmt.toml", "clippy.toml",
            "quality-baseline.json"):
    if not (ROOT / req).is_file():
        errors.append(f"missing {req} (STD-8/STD-9 standard parity)")
# CORE-15: canonical plan/vocabulary docs must keep their substance,
# not just exist as empty shells.
for doc, needles in (
    ("docs/SHARED-VERIFIER-PLAN.md",
     ("SR-DUP-05", "134,197", "hash", "both engines live",
      "no repository may claim")),
    ("docs/VOCABULARY.md",
     ("SR-STD-03", "merchant", "invoice", "operator",
      "tenants", "projects", "never renamed")),
):
    doc_path = ROOT / doc
    if doc_path.is_file():
        doc_text = doc_path.read_text()
        for needle in needles:
            if needle not in doc_text:
                errors.append(f"{doc}: missing CORE-15 text {needle!r}")
std_path = ROOT / "docs/STANDARD.md"
if std_path.is_file():
    std_text = std_path.read_text()
    for n in range(1, 11):
        if f"## STD-{n} " not in std_text and f"## STD-{n} —" not in std_text:
            errors.append(f"docs/STANDARD.md: missing STD-{n} heading (STD-8)")

PATTERNS = {"unwrap": r"\.unwrap\(\)", "expect": r"\.expect\(",
            "panic": r"\bpanic!\(", "todo": r"\b(?:todo|unimplemented)!\(",
            "unsafe": r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b)"}


def quality_errors(root, baseline):
    """Counts/dup windows vs baseline; production = src files, inline
    #[cfg(test)] tail excluded, comments/strings stripped (cloud method)."""
    errs, tot, windows = [], {k: 0 for k in PATTERNS}, {}
    for f in sorted(root.glob("crates/**/*.rs")):
        if "tests" in f.relative_to(root).parts:
            continue
        text, lines = f.read_text(errors="replace"), None
        lines = text.splitlines()
        cap = baseline.get("file_line_caps", {}).get(
            str(f.relative_to(root)), 800)
        if len(lines) > cap:
            errs.append(f"{f.relative_to(root)}: {len(lines)} lines > cap {cap}")
        prod = text.split("#[cfg(test)]", 1)[0]
        prod = re.sub(r"//.*", "", prod)
        prod = re.sub(r'"(?:\\.|[^"\\])*"', '""', prod)
        for k, pat in PATTERNS.items():
            tot[k] += len(re.findall(pat, prod))
        norm = [re.sub(r"\s+", "", l) for l in lines]
        norm = [l for l in norm if len(l) > 12 and not l.startswith("//")]
        for i in range(max(0, len(norm) - 9)):
            h = hashlib.sha256("\n".join(norm[i:i + 10]).encode()).hexdigest()
            windows[h] = windows.get(h, 0) + 1
    dup = sum(v - 1 for v in windows.values() if v > 1)
    for k, v in tot.items():
        cap = baseline.get("production_counts", {}).get(k, 0)
        if v > cap:
            errs.append(f"production {k}: {v} > baseline {cap} (STD-7 ratchet)")
    cap = baseline.get("duplicate_10line_windows", 0)
    if dup > cap:
        errs.append(f"duplicate_10line_windows: {dup} > baseline {cap} (STD-7)")
    return errs, tot, dup


# Self-test on a synthetic fixture (never the live tree: ratcheting the
# real counts to zero must not break this gate): a baseline below actual
# counts must fail, at/above must pass.
with tempfile.TemporaryDirectory() as _td:
    _src = pathlib.Path(_td) / "crates" / "fixture" / "src"
    _src.mkdir(parents=True)
    (_src / "lib.rs").write_text(
        'pub fn f() { let _ = Some(1).expect("x"); let _ = Some(2).unwrap(); }\n')
    assert quality_errors(pathlib.Path(_td),
                          {"production_counts": {}, "duplicate_10line_windows": 0})[0], \
        "self-test failed: zero baseline must flag fixture expect/unwrap"
    assert not quality_errors(pathlib.Path(_td), {
        "production_counts": {"unwrap": 1, "expect": 1},
        "duplicate_10line_windows": 0})[0], \
        "self-test failed: adequate baseline must pass fixture"
_base_path = ROOT / "quality-baseline.json"
if _base_path.is_file():
    _baseline = json.loads(_base_path.read_text())
    _errs, _tot, _dup = quality_errors(ROOT, _baseline)
    errors.extend(_errs)
    print(f"quality baseline: {_tot}, duplicate_10line_windows={_dup}")
    # Ratchet down only (STD-7): when CI passes --base-ref, no baseline
    # count/cap may exceed the base branch value. Adoption PR (no baseline
    # on base) is exempt; raising later needs clause+gate change (STD-7).
    if "--base-ref" in sys.argv:
        _ref = sys.argv[sys.argv.index("--base-ref") + 1]
        _show = subprocess.run(
            ["git", "show", f"{_ref}:quality-baseline.json"],
            cwd=ROOT, capture_output=True, text=True)
        if _show.returncode == 0:
            _old = json.loads(_show.stdout)
            for _k, _v in _baseline.get("production_counts", {}).items():
                if _v > _old.get("production_counts", {}).get(_k, 0):
                    errors.append(
                        f"quality-baseline {_k} raised {_old.get('production_counts', {}).get(_k, 0)}"
                        f" -> {_v} vs base (STD-7 ratchet down only)")
            if _baseline.get("duplicate_10line_windows", 0) > _old.get("duplicate_10line_windows", 0):
                errors.append("quality-baseline duplicate windows raised vs base (STD-7)")
            for _f, _cap in _baseline.get("file_line_caps", {}).items():
                if _cap > _old.get("file_line_caps", {}).get(_f, 800):
                    errors.append(f"quality-baseline cap {_f} raised vs base (STD-7)")

contracts = (ROOT / "CONTRACTS.md").read_text()
for needle in ["CORE-10", "Same-rev consumption", "ratchet zero",
               "merchant / invoice / operator", "WASM waiver",
               "Quality gates aligned", "CORE-15",
               "docs/SHARED-VERIFIER-PLAN.md", "docs/VOCABULARY.md"]:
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
