# Shared verifier plan (SR-DUP-05, SR-DUP-06, SR-BLOAT-02)

Clause: CORE-15 in `CONTRACTS.md`. This is a plan, not proof. The shared
verifier does not exist yet, and no repository may claim "no duplication"
for the verifier until the hash check in step 2 is green in all four
repositories at their exact heads.

## Problem, measured

Measured 2026-12-27 with `gh api` on each repository's
`scripts/verify_contracts.py`. Four copies exist, all different:

| Repository | Bytes |
| --- | --- |
| sweeproute-contracts | 32,031 |
| sweeproute-core | 15,892 |
| sweeproute-cloud | 38,085 |
| sweeproute-node | 48,189 |
| Total | 134,197 |

No two hashes are equal. The same clause-verification engine (clause
parsing, open-clause handling, test-name mapping, quality-baseline
checks) is maintained four times and has already drifted four ways.
That contradicts the shared-core standard (CORE-10, STD-7): logic that
exists once in core must not be reimplemented outside it, and a new
duplicate is a red build, not a tolerated copy.

## Plan, one slice at a time, clause first in each repository

1. Extract the shared engine (clause parsing, open-clause handling,
   test-name mapping, quality-baseline checks) into `sweeproute-core`
   `scripts/` as the single implementation, with a version constant.
   The extraction pull request is clause-first in core and keeps the
   PR-gate / Done-gate split (CORE-12) exactly as it is.
2. Each consumer repository (contracts, cloud, node) keeps only a thin
   configuration: clause file path, test globs, baseline path. It gets
   the engine as a pinned copy fetched by exact core revision, or as a
   vendored copy whose hash continuous integration compares to the core
   pin. A hash mismatch fails continuous integration. Until that hash
   check is green in all four repositories, every "no duplication"
   claim for the verifier is false and must not be made (SR-DUP-06
   claim correction).
3. Golden self-test fixtures move with the engine into core. Each
   consumer repository keeps only its repository-specific clause
   fixtures.
4. Delete each old copy in the same pull request that switches that
   repository to the shared engine. Never leave both engines live in
   one repository.

## Proof required before this plan is called done

- Continuous integration green in all four repositories on the exact
  heads that carry the switch.
- The single implementation hash reported by each continuous
  integration run, identical in all four.
- Line counts before and after, per repository.
- The old copies deleted, not merely unused.

## Not in scope

- Changing clause semantics.
- Weakening any open-clause gate, the PR gate, or the Done gate
  (CORE-12).
- Changing any money, salt, webhook, or state-vocabulary rule. Those
  already live once in core (CORE-10); this plan is about the verifier
  tooling only.
