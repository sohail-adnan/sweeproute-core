#!/usr/bin/env python3
"""CORE-17 hidden side-effect gate for sweeproute-core. Stdlib only.

Core is pure: it declares effects as capability traits (src/effects.rs)
and adapters outside core perform them. This gate fails closed if core
source reaches for a hidden effect directly -- filesystem, network,
process, environment, clock, randomness or threads -- instead of
declaring it. There are no allowed adapter modules inside core today;
if one is ever added, it must be named in ALLOWED with its clause, and
every other module stays gated.

Comments and string literals are stripped before scanning, so prose
about effects does not trip the gate; only code does.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "crates/sweeproute-core/src"

# Relative paths (from SRC) allowed to touch the outside world, each
# with the clause that allows it. Empty: core has no adapter module.
ALLOWED = {}

FORBIDDEN = {
    "filesystem": r"\bstd::fs\b|\bFile::(?:open|create)\b|\bOpenOptions\b",
    "network": r"\bstd::net\b|\bTcpStream\b|\bTcpListener\b|\bUdpSocket\b|\breqwest\b|\bureq\b|\bhyper\b",
    "process": r"\bstd::process\b|\bCommand::new\b",
    "environment": r"\bstd::env\b|\benv::var\b",
    "clock": r"\bSystemTime\b|\bInstant::now\b|\bstd::time\b",
    "randomness": r"\brand::|\bgetrandom\b|\bthread_rng\b",
    "threads": r"\bstd::thread\b|\bthread::spawn\b",
    "io": r"\bstd::io\b|\bprintln!|\beprintln!",
}


def strip_comments_and_strings(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    return text


def scan_text(rel_path, text):
    """Return one error string per forbidden effect found in code."""
    if rel_path in ALLOWED:
        return []
    code = strip_comments_and_strings(text)
    errors = []
    for label, pattern in FORBIDDEN.items():
        for match in re.finditer(pattern, code):
            line = code[: match.start()].count("\n") + 1
            errors.append(
                f"{rel_path}:{line}: hidden {label} effect {match.group(0)!r}; "
                "declare it as a port in src/effects.rs and implement it "
                "in an adapter outside core (CORE-17)"
            )
    return errors


def scan_tree(src=SRC):
    errors = []
    for path in sorted(src.rglob("*.rs")):
        rel = str(path.relative_to(src))
        errors.extend(scan_text(rel, path.read_text(encoding="utf-8")))
    return errors


def self_test():
    # Clean pure code and prose about effects pass.
    assert scan_text("fees.rs", "pub fn f(x: u128) -> u128 { x + 1 }") == []
    assert scan_text("effects.rs", "// never call SystemTime::now here\n") == []
    assert scan_text("x.rs", 'pub const S: &str = "std::fs";') == []
    # Each hidden effect is rejected and named.
    fixtures = {
        "filesystem": "use std::fs;",
        "network": "let s = TcpStream::connect(a);",
        "process": "std::process::exit(1);",
        "environment": "let v = std::env::var(\"X\");",
        "clock": "let t = SystemTime::now();",
        "randomness": "let r = rand::random::<u64>();",
        "threads": "std::thread::spawn(f);",
        "io": "println!(\"hi\");",
    }
    for label, code in fixtures.items():
        errors = scan_text("bad.rs", code)
        assert errors and label in errors[0], (label, errors)
    print("[PASS] check_no_hidden_effects.py --self-test (hidden-effect fixtures rejected)")


def main():
    if "--self-test" in sys.argv:
        self_test()
        return 0
    errors = scan_tree()
    if errors:
        print("FAIL hidden side-effect gate (CORE-17):")
        for error in errors:
            print(f"  - {error}")
        return 1
    print("OK: no hidden side effects in core source; effects are declared ports (CORE-17)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
