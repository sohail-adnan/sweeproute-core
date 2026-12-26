#!/usr/bin/env python3
"""Contract verifier for sweeproute-core (CORE-12 gate split).

PR gate (--gate pr, required CI check): OPEN clauses reported, not
failing; weakening/orphan/regression vs base still fail. Done gate
(--gate done, separate done-gate workflow on main/schedule/manual):
red while any OPEN clause remains. Default is the strict done gate.
A CORE section is an orphan if it maps to no proof; a proof counts only
as a real asserting #[test] in crates/ or a named CI step with a real
run body. Name existence alone does not prove clause semantics.
Safety: no shell, no network; only argv-form `git show` for the base.
"""
import argparse
import os
import pathlib
import re
import subprocess
import sys


# --- Verifier gate split: PR gate vs Done gate (owner-approved 2026-12-26) ---
# PR gate (--gate pr, required CI check): OPEN clauses are reported, not
# failing, so a PR can go green while work remains; weakening, orphan
# (unmapped/missing proof) and regression checks still fail the PR.
# Done gate (--gate done, separate done-gate workflow on main/schedule/
# manual, never a PR trigger): red while any OPEN clause remains.
GATE_ID_RE = re.compile(r"\b(?:C\d+\.[A-Z]\d+|STD-\d+|CORE-\d+(?:\.[A-Z]\d+)?)\b")
GATE_REF_RE = re.compile(r"`([a-z][a-z0-9_]+)`")
GATE_SECTION_RE = re.compile(r"^#{2,3}\s+(C\d+|STD|CORE-\d+)\b(.*)$")


def gate_clause_map(text):
    """First-id-per-bullet map: id -> {refs, words, open}; plus section opens."""
    clauses, sections, section_open, cur = {}, {}, False, None
    bullets = []
    for line in text.splitlines():
        hm = GATE_SECTION_RE.match(line)
        if hm:
            section_open = "[OPEN]" in line
            sections.setdefault(hm.group(1), section_open)
            cur = None
            continue
        if re.match(r"^#{1,6}\s", line):
            section_open, cur = False, None
            continue
        if re.match(r"^\s*-\s+", line):
            cur = ([line], section_open)
            bullets.append(cur)
        elif cur is not None and line.strip() and line[0] in " \t":
            cur[0].append(line)
        elif not line.strip():
            cur = None
    for lines, sec_open in bullets:
        joined = " ".join(x.strip() for x in lines)
        head = re.split(r"→|->", joined)[0] if "→" not in joined and "->" not in joined else joined.rsplit("→", 1)[0].rsplit("->", 1)[0] if joined.rfind("→") > joined.rfind("->") else joined.rsplit("->", 1)[0]
        ids = GATE_ID_RE.findall(head)
        if not ids:
            continue
        refs = set()
        tail = joined.rsplit("→", 1)[-1].rsplit("->", 1)[-1] if ("→" in joined or "->" in joined) else ""
        if tail:
            refs = set(GATE_REF_RE.findall(tail))
        entry = {"refs": refs, "words": len(head.split()),
                 "open": sec_open or "[OPEN]" in joined}
        if ids[0] not in clauses or (not clauses[ids[0]]["refs"] and refs):
            clauses[ids[0]] = entry
    return clauses, sections


def gate_approved(text):
    approved = set()
    for m in re.finditer(r"owner-approved-(?:removal|weakening):\s*([A-Za-z0-9.,\s-]+)", text, re.I):
        approved.update(GATE_ID_RE.findall(m.group(1)))
    return approved


def gate_regressions(base_text, current_text, approved=()):
    """Weakening/regression vs base: deletion, proof-ref drop, normative
    text shrink >20% (>=8 words), or a closed clause/section reopening.
    Owner-approved removal/weakening markers exempt the named clause."""
    approved = set(approved) | gate_approved(current_text)
    base, base_sec = gate_clause_map(base_text)
    cur, cur_sec = gate_clause_map(current_text)
    failures = []
    for cid, b in sorted(base.items()):
        if cid in approved:
            continue
        c = cur.get(cid)
        if c is None:
            failures.append(f"{cid}: clause deleted/renamed vs base (weakening)")
            continue
        dropped = sorted(b["refs"] - c["refs"])
        if dropped:
            failures.append(f"{cid}: proof ref(s) dropped vs base {dropped} (weakening)")
        if b["words"] - c["words"] >= 8 and c["words"] < 0.8 * b["words"]:
            failures.append(f"{cid}: clause text shrank {b['words']}->{c['words']} words vs base (weakening)")
        if c["open"] and not b["open"]:
            failures.append(f"{cid}: closed clause reopened vs base (regression)")
    for sec, was_open in sorted(base_sec.items()):
        if sec in cur_sec and cur_sec[sec] and not was_open:
            failures.append(f"section {sec}: closed section reopened vs base (regression)")
    return failures


def gate_orphan_ids(text):
    clauses, _ = gate_clause_map(text)
    return sorted(cid for cid, c in clauses.items() if not c["refs"])


def gate_open_fails(open_count, gate):
    return gate == "done" and open_count > 0


def gate_workflow_failures(root):
    """The split itself is gated: PR CI must run the PR gate; the Done gate
    must exist, run the done gate, and never trigger on pull_request."""
    failures = []
    wf = pathlib.Path(root) / ".github" / "workflows"
    ci_path, done_path = wf / "ci.yml", wf / "done-gate.yml"
    ci = ci_path.read_text(encoding="utf-8") if ci_path.is_file() else ""
    if not re.search(r"(?m)^\s*(?:-\s+)?(?:run:\s*)?python3\s+scripts/verify_contracts\.py[^\n]*--gate pr\b", ci):
        failures.append("ci.yml does not run verify_contracts.py --gate pr (PR gate missing)")
    if "--allow-open" in ci:
        failures.append("ci.yml invokes verify_contracts.py with --allow-open (forbidden)")
    if not done_path.is_file():
        failures.append(".github/workflows/done-gate.yml missing (Done gate deleted = weakening)")
        return failures
    done = done_path.read_text(encoding="utf-8")
    if re.search(r"\bpull_request(_target)?\b", done):
        failures.append("done-gate.yml mentions a pull-request trigger (must not block PR merge)")
    if not re.search(r"(?m)^\s*push\s*:|^on:.*\bpush\b", done):
        failures.append("done-gate.yml lacks a push trigger")
    push_m = re.search(r"(?m)^\s*push\s*:(.*)$", done)
    push_block = done[push_m.start():push_m.start() + 300] if push_m else ""
    if not re.search(r"branches:\s*(\[\s*main\s*\]|\n\s*-\s*main\b)", push_block):
        failures.append("done-gate.yml push trigger is not restricted to main")
    if not re.search(r"(?m)^\s*(?:-\s+)?(?:run:\s*)?python3\s+scripts/verify_contracts\.py[^\n]*--gate done\b", done) or "--gate pr" in done or "--allow-open" in done:
        failures.append("done-gate.yml does not run verify_contracts.py --gate done exclusively")
    if "workflow_dispatch" not in done or "schedule" not in done:
        failures.append("done-gate.yml lacks schedule/workflow_dispatch triggers")
    return failures


def gate_base_text(root, base_ref):
    ref = base_ref or "HEAD~1"
    if not ref or set(ref) == {"0"}:
        return None
    try:
        proc = subprocess.run(["git", "-C", str(root), "show", f"{ref}:CONTRACTS.md"],
                              capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout.decode("utf-8", "replace") if proc.returncode == 0 else None


def gate_self_test():
    base = ("### C1. Closed thing\n"
            "- **Ensures:** `C1.E1`: the widget always pays the merchant in full "
            "and never redirects funds to any other address at any time "
            "→ `test_widget_pays`, `ci_widget_probe`\n"
            "### C2. Unfinished thing `[OPEN]`\n"
            "- **Ensures:** `C2.E1`: the unfinished thing works end to end "
            "→ `test_unfinished`\n")
    checks = []
    checks.append(("pr gate passes with OPEN present",
                   not gate_open_fails(1, "pr") and gate_regressions(base, base) == []))
    checks.append(("done gate fails with OPEN present", gate_open_fails(1, "done")))
    checks.append(("done gate passes with no OPEN", not gate_open_fails(0, "done")))
    checks.append(("weakening: proof ref dropped fails",
                   bool(gate_regressions(base, base.replace(", `ci_widget_probe`", "")))))
    checks.append(("weakening: clause deleted fails",
                   bool(gate_regressions(base, base.split("### C2")[0]))))
    checks.append(("weakening: clause text gutted fails",
                   bool(gate_regressions(base, base.replace(
                       "the widget always pays the merchant in full and never "
                       "redirects funds to any other address at any time", "it pays")))))
    checks.append(("regression: closed section reopened fails",
                   bool(gate_regressions(base, base.replace("### C1. Closed thing",
                                                            "### C1. Closed thing `[OPEN]`")))))
    checks.append(("orphan clause fixture is rejected as orphan",
                   gate_orphan_ids("- **Ensures:** `C9.E1`: no proof named here at all\n") == ["C9.E1"]
                   and gate_orphan_ids(base) == []))
    failed = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print(f"  self-test {'ok' if ok else 'FAIL'}: {name}")
    if failed:
        print(f"FAIL: verify_contracts self-test: {failed}", file=sys.stderr)
        return 1
    print("verify_contracts self-test OK: PR gate green-able with OPEN, "
          "Done gate red with OPEN, weakening/regression/orphan fixtures fail.")
    return 0



SECTION_RE = re.compile(r"^## (CORE-\d+)\b(.*)$")
REF_LINE_RE = re.compile(r"Test|CI probe|→|->")


def rust_tests(root):
    tests = {}
    for path in sorted((root / "crates").rglob("*.rs")):
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r"#\[test\]\s*(?:#\[[^\]]*\]\s*)*fn\s+([a-z0-9_]+)\s*\(", text):
            tail = text[m.end():]
            nxt = tail.find("#[test]")
            body = tail if nxt < 0 else tail[:nxt]
            if re.search(r"assert(_eq|_ne|_matches)?!\s*\(", body) and "assert!(true" not in body:
                tests[m.group(1)] = str(path.relative_to(root))
    return tests


def ci_probes(root):
    probes = {}
    ci = root / ".github" / "workflows" / "ci.yml"
    if not ci.is_file():
        return probes
    lines = ci.read_text(encoding="utf-8").splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"^\s*-\s+name:\s*(ci_[a-z0-9_]+)\s*$", line)
        if not m:
            continue
        block = []
        for nxt in lines[i + 1:]:
            if re.match(r"^\s*-\s+name:", nxt):
                break
            block.append(nxt)
        joined = "\n".join(block)
        run = re.search(r"run:\s*\|?\s*\n?((?:.*\n?)*)", joined)
        body = run.group(1) if run else ""
        real = [ln.strip() for ln in body.splitlines()
                if ln.strip() and not ln.strip().startswith("#")
                and not re.match(r"(echo|printf|true|:|exit 0)\b", ln.strip())]
        if real and "continue-on-error: true" not in joined:
            probes[m.group(1)] = True
    return probes


def parse_sections(text):
    sections, current, open_markers, in_refs = [], None, [], False
    for line in text.splitlines():
        m = SECTION_RE.match(line)
        if m:
            current = {"id": m.group(1), "refs": [], "open": "[OPEN]" in line}
            sections.append(current)
            if current["open"]:
                open_markers.append(f"section {m.group(1)}")
            continue
        if re.match(r"^#{1,6}\s", line):
            current, in_refs = None, False
            continue
        if current is not None:
            if "[OPEN]" in line and line.lstrip().startswith("-"):
                current["open"] = True
                open_markers.append(f"clause in {current['id']}: {line.strip()[:100]}")
            if line.lstrip().startswith("- ") and not REF_LINE_RE.search(line):
                in_refs = False
            if REF_LINE_RE.search(line) or (in_refs and line.startswith((" ", "\t"))):
                in_refs = True
                for ref in GATE_REF_RE.findall(line):
                    if ref not in current["refs"]:
                        current["refs"].append(ref)
    return sections, open_markers


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=None)
    parser.add_argument("--base-ref", default=None)
    parser.add_argument("--base-contracts", default=None)
    parser.add_argument("--gate", choices=("pr", "done"), default="done",
                        help="pr: OPEN reported, not failing; done: OPEN fails (default)")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--allow-open", action="store_true",
                        help="local only: report OPEN without failing (refused in CI)")
    args = parser.parse_args(argv)
    if args.self_test:
        return gate_self_test()
    if args.allow_open and (os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS")):
        print("FAIL: --allow-open is local-only and is refused in CI", file=sys.stderr)
        return 2
    root = (pathlib.Path(args.root).resolve() if args.root
            else pathlib.Path(__file__).resolve().parent.parent)
    text = (root / "CONTRACTS.md").read_text(encoding="utf-8")
    sections, open_markers = parse_sections(text)
    tests, probes = rust_tests(root), ci_probes(root)
    failures = gate_workflow_failures(root)
    if not sections:
        failures.append("no CORE sections found in CONTRACTS.md")
    seen = set()
    for sec in sections:
        if sec["id"] in seen:
            failures.append(f"{sec['id']}: duplicate section")
        seen.add(sec["id"])
        if not sec["refs"]:
            failures.append(f"{sec['id']}: orphan clause section, no proof mapped")
        for ref in sec["refs"]:
            if ref.startswith("ci_"):
                if ref not in probes:
                    failures.append(f"{sec['id']} -> {ref}: no real CI step with that name")
            elif ref not in tests:
                failures.append(f"{sec['id']} -> {ref}: no asserting #[test] with that name")
        print(f"  {'OPEN' if sec['open'] else 'ok'} {sec['id']} -> {', '.join(sec['refs']) or '(orphan)'}")
    base_text = None
    if args.base_contracts:
        base_text = pathlib.Path(args.base_contracts).read_text(encoding="utf-8")
    else:
        base_text = gate_base_text(root, args.base_ref)
    if base_text is not None:
        failures.extend(gate_regressions(base_text, text))
    elif args.base_ref and set(args.base_ref) != {"0"}:
        failures.append(f"base CONTRACTS.md unreadable at --base-ref {args.base_ref}; "
                        "weakening check cannot be skipped")
    else:
        print("NOTE: no base CONTRACTS.md available; weakening check not performed.")
    if open_markers:
        print(f"[OPEN] markers: {len(open_markers)}")
        for marker in open_markers:
            print(f"  - {marker}")
        if args.allow_open:
            print("NOTE: --allow-open given (local only); OPEN still blocks Done.")
        elif gate_open_fails(len(open_markers), args.gate):
            failures.append(f"{len(open_markers)} [OPEN] clause(s) remain; Done is blocked")
        else:
            print("NOTE: PR gate: OPEN above blocks Done (done-gate workflow), not this PR check.")
    print(f"Summary: {len(sections)} CORE sections, {len(tests)} asserting tests, "
          f"{len(probes)} CI probes, {len(open_markers)} [OPEN] marker(s), gate={args.gate}.")
    if failures:
        print("FAIL:", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    print("OK: every CORE section maps to a real proof; gate result above. "
          "(Semantics of each proof are not proven by this checker.)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
