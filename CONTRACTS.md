# SweepRoute Core — Contracts

Clause-first spec for the shared pure core. Every clause maps to asserting
tests in `crates/sweeproute-core/tests/golden.rs`; a clause without a test
is not done. Sources audited 2026-12-26: sweeproute-node `9bc2d7a`,
sweeproute-cloud `79db2b8`, sweeproute-contracts `4b05fcb`.

Vocabulary (one, everywhere): **merchant** (receives net), **invoice**
(one payment obligation / deposit address), **operator** (optional fee
collector). Node tenant/project/payment and cloud invoice wording map
onto these names; stored wire strings do not change.

## CORE-1 — Fees match Solidity, ceiling rounding

- `quote_split` equals `SweepFactory.quoteSplit`: caps flat ≤ 1_000_000
  micros ($1.00), platform ≤ 100 bps, operator ≤ 1_500 bps; operator bps
  without a collector is an error.
- Bps fees use Solidity `_ceilBpsFee` (ceiling, min 1 unit when amount and
  bps are non-zero); flat fee uses `computeFlatFee` ceiling.
- Never seize 100%: zero amount, zero-fee terms (flat = 0 and platform
  bps = 0, or operator present with 0 operator bps — Solidity C7.E2), or
  total fees ≥ gross ⇒ `sweepable = false`, `net = 0`.
- `customer_pays` gross-up (node) quotes a gross whose ceiling-fee split
  still nets ≥ the requested amount.
- Exact for any `u128` amount (decomposed multiply, no wrap, no panic).
- Fiat valuation for the native rails (Family B fee gate, 2027-01-01):
  `usd_value_micros` values a rail payment from its own confirmed
  amount and its stored FX rate (`FxPairRate`: the exact scaled
  integer of the provider's decimal text, never a float). A USD
  payment needs no rate; any other currency requires a stored rate
  whose pair is exactly {payment currency, USD} — a missing rate or
  a rate with no USD leg is `FxRateMismatch`, and the caller fails
  closed (the payment parks in `fee_owed`) rather than confirming
  ungated or pricing on an invented cross rate. Division rounds up
  so the fee base is never understated. `platform_fee_for_usd_value`
  is the one platform-fee quote on a valued amount (flat + ceiling
  bps via `quote_split` at six decimals).
- Tests: `core1_fee_golden_vectors_agree_both_sides`,
  `core1_fee_ceil_matches_solidity_not_rust_floor`,
  `core1_fee_caps_and_operator_guard`,
  `core1_customer_pays_gross_up_nets_full_amount`,
  `core1_fx_valuation_golden_vectors`,
  `core1_fx_valuation_fails_closed_without_a_usd_rate`,
  `core1_platform_fee_on_usd_value_matches_family_a_amounts`.

## CORE-2 — Salt / CREATE2 / EIP-55 / ABI deterministic

- `derive_salt` = `keccak256(abi.encode(chainId, factory, recipient,
  operatorCollector, orderId, token, expectedDecimals, flatFeeUsdMicros,
  platformFeeBps, operatorFeeBps, minGrossAmount))`, identical to
  `SweepFactory.deriveSalt`.
- CREATE2 = EIP-1014 / OpenZeppelin `computeAddress`. Golden salt
  `0x545cb0d8…cdfa5`; golden deposit under the CORE-7 pin
  `0xd236E1DC5e7Af453357ba92711b7f58C319b909E`; `sweepMany` calldata
  golden bytes asserted exactly.
- Mixed-case addresses must carry a valid EIP-55 checksum; all-lower /
  all-upper accepted. `0x` prefix optional for address/bytes32 parsing.
- `derive_invoice_order_id` binds merchant + invoice-scope + order id
  with node's exact `sweeproute:v1:` byte layout (renamed, not rehashed).
- ABI encoding is pure and never refuses; `validate_sweep_batch` is the
  separate dispatch guard (non-empty, ≤ 50, every `min_net_amount > 0`).
- Amounts are `u128`; `uint256` values above `u128::MAX` are out of
  scope and must be rejected by callers before encoding.
- Tests: `core2_salt_and_calldata_agree_node_cloud_contracts`,
  `core2_eip55_checksum_enforced_node_strictness`,
  `core2_invoice_order_id_binds_merchant_and_scope`,
  `core7_deposit_address_under_final_contracts_hash_pin`.

## CORE-3 — SSRF blocked-IP/host vectors

- `is_safe_ip`: only globally routable unicast. Blocks loopback, RFC1918,
  link-local/metadata, CGNAT, multicast, documentation, benchmarking,
  reserved, this-net, IETF-protocol, 6to4-relay, IPv4-mapped/compatible
  (even wrapping a public IPv4), NAT64, 6to4, Teredo, ULA, site-local,
  discard, SRv6, IANA-special `2001::/23`, documentation `3fff::/20`.
- `validate_webhook_url` (feature `std`, `url` crate): HTTPS only,
  no userinfo, no single-label/internal-TLD/trailing-dot-internal hosts,
  no obfuscated/shorthand/hex/octal IPv4. HTTP only via explicit
  `allow_http` local-testnet opt-in, never a default.
- Callers must validate every DNS result with `validate_resolved_ips`
  (non-empty, all safe) and pin connections to those IPs; core does no
  DNS or IO. Host canonicalisation via `normalize_webhook_host`.
- Test: `core3_ssrf_blocked_vectors_cloud_set`.

## CORE-4 — Webhook sign/verify

- Header `t=<unix>,v1=<hex HMAC-SHA256>` over `<timestamp>.<raw body>`;
  verify is constant-time (`subtle`), rejects tamper/wrong secret/
  malformed headers and timestamps outside tolerance (default 300 s).
- Retry schedule 30/120/600/3600/21600 s, max 6 attempts, permanent
  failure dead-letters immediately. Secrets are caller inputs, never stored.
- Test: `core4_webhook_sign_verify_both_sides`.

## CORE-5 — State enums, one vocabulary

- `InvoiceStatus`: pending → confirming → confirmed → swept (forward
  only, swept terminal, same-state idempotent).
- `BatchStatus`: claiming/queued/submitting/submitted/
  submission_unknown/confirmed/failed.
- `SweepItemStatus` codes 0–5 mirror `SweepFactory` `STATUS_*` exactly.
- Wire strings are the already-persisted cloud/Solidity spellings.
- Test: `core5_state_vocabulary_round_trips`.

## CORE-6 — Errors

- One `CoreError` (`thiserror`, `no_std`); no `String` errors, no panics
  on adversarial input in the money/parse paths.
- Tests: `core1_fee_caps_and_operator_guard`,
  `core2_eip55_checksum_enforced_node_strictness`.

## CORE-7 — Constants, single hash pin

- `VERIFIED_INIT_CODE_HASH =
  0x546f5b5cfb1555857b797e65f501e94e08a7437872a57de88f7156b3673493f2`
  from sweeproute-contracts `4b05fcb` `CONTRACTS.md` C2.I1 and
  `test/SweepFactoryGolden.t.sol` (post-#27 extraction, post-#25 escrow).
  Consumers must not re-declare it or the caps/token pins.
- Chain/token registry: Base 8453 USDC 6, Base Sepolia 84532 USDC 6,
  BSC 56 USDT 18, BSC testnet 97 USDT 18 pinned
  `0x337610d27c682E347C9cD60BD4b3b107C9d34dDd` (official BNB Chain
  listing, bnbchain.org opBNB guide L1 table; on-chain symbol `USDT`,
  name `USDT Token`, 18 decimals verified 2026-12-26, chain 97).
  Pinning the token enables nothing by itself: the BSC testnet factory
  stays env-pinned (`BSC_TESTNET_FACTORY`) and zero/unset until the
  factory is deployed and proven, so no invoice can be created or
  swept on chain 97 from this pin alone. Consumers take the pin from
  core at the same rev; they must not re-declare it.
- Tests: `core7_deposit_address_under_final_contracts_hash_pin`,
  `core7_chain_registry_pins`.

## CORE-8 — Rate-limit policy math

- Fixed-window per-key limiter, caller-supplied clock, stale-bucket
  eviction past 10_000 keys (node) so keys cannot grow memory unbounded.
- Test: `core8_rate_limit_vectors_both_sides`.
- Wait report for refused keys: `RateLimiter::retry_after_secs(key,
  now_secs)` reports how long a refused key waits: 0 while a slot is
  available at `now_secs` (unseen key, stale bucket, or count under the
  limit), otherwise the whole seconds until the key's current window
  ends. The fail-closed cases (zero limit; unseen key at the tracked-key
  cap) also report the window remainder, so the report never
  under-states a refusal.
- The report is pure: it counts no hit, inserts no bucket, and mutates
  nothing; `allow` semantics are unchanged and eviction stays in
  `allow`. Consumers may wait on the report (node invoice creation) and
  carry it on refusals as the `Retry-After` value.
- Tests: `core8_rate_limit_wait_report_vectors`,
  `wait_report_zero_for_unseen_key_and_open_window`,
  `wait_report_is_exact_window_remainder_when_full`,
  `wait_report_zero_after_window_rollover`.

## CORE-9 — Pure, WASM-safe, no secrets/IO

- `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`; native libraries
  only (`thiserror`, `subtle`, `sha2`/`hmac`, `tiny-keccak`, `hex`,
  optional `serde`, optional `url` under `std`). No IO, network, clock,
  randomness, key material, or custody anywhere in the crate.
- CI proves the CORE-10 aligned gates: fmt, clippy `-D warnings`, tests,
  `wasm32-unknown-unknown` check (default and `--no-default-features`),
  `cargo audit`, `cargo deny`, file-size cap, and the standard gate
  (`scripts/check_standard.py`).
- Testnet scope only; nothing here moves money or authorises live use.
- CI probes: `ci_wasm32_check`, `ci_wasm32_no_std_check`.

## CORE-10 — Shared-core standard (Sohail, 2026-12-26)

This crate is the single standard source for SweepRoute money/security
logic. Platform adapters (node Axum/Postgres, cloud Worker/D1) may differ;
adapters never contain money rules.

- **Exists exactly once here:** fee math (CORE-1), salt/CREATE2/hash pin
  (CORE-2/CORE-7), SSRF policy (CORE-3), webhook signing (CORE-4), state
  vocabulary (CORE-5), rate-limit policy (CORE-8). Contracts constants and
  golden vectors are the Solidity side of the same standard.
- **Same-rev consumption:** `sweeproute-node` and `sweeproute-cloud` pin
  the identical core git revision, bump it in paired PRs, and run the
  golden-vector tests in both CIs. A rev skew between node and cloud is a
  red build, never a tolerated drift. Never track `main`.
- **One vocabulary:** merchant / invoice / operator everywhere (CORE-5);
  tenant/project/payment wording maps onto these names, stored wire
  strings do not change.
- **Duplication gate, ratchet zero:** node and cloud CI must fail if a
  core symbol (`quote_split`, `ceil_bps_fee`, `compute_flat_fee`,
  `derive_salt`, `compute_create2_address`, `derive_deposit_address`,
  `parse_address`, `format_eip55`, `encode_sweep_many_calldata`,
  `is_safe_ip`, `validate_webhook_url`, `sign_webhook`, `verify_webhook`,
  `RateLimiter`, `VERIFIED_INIT_CODE_HASH`) is reimplemented or
  re-declared outside this crate; the allowed count is zero, not a
  baseline that can grow. A new duplicate is a red build, same as clause
  weakening. Core CI proves each symbol is defined exactly once here
  (`scripts/check_standard.py`).
- **Clause wording aligned:** CORE-1…CORE-10 wording here is canonical.
  Node/cloud/contracts clauses covering the same behaviour cite the
  CORE-n id and must not weaken it; a wording or behaviour change lands
  in core first, then consumers re-pin.
- **Native-library matrix parity or explicit WASM waiver:** every core
  dependency must build `no_std`+`alloc` and `wasm32-unknown-unknown`, or
  carry an explicit waiver below and be feature-gated off the WASM path.
  Current matrix: `thiserror`, `subtle`, `sha2`, `hmac`, `tiny-keccak`,
  `hex`, optional `serde` — all WASM/no-std clean. Waiver: `url`
  (webhook URL validator) is `std`-only behind the `std` feature; the
  pure policy math builds and is tested without it. Node and cloud use
  the same matrix for shared logic; a platform-only library stays in the
  adapter, never in a copied money rule.
- **Quality gates aligned** across core/node/cloud/contracts: fmt,
  clippy `-D warnings`, tests, WASM check where applicable,
  `cargo audit --deny warnings`, `cargo deny` (licenses/advisories/bans/sources,
  `deny.toml`), `rust-toolchain.toml` pinning `1.95.0` with `rustfmt`,
  `clippy`, and `wasm32-unknown-unknown` target, version-pinned
  `cargo-audit` and `cargo-deny` installs in CI, and a file-size cap
  (`.rs` files ≤ 800 lines, ratchet down only). Core CI runs all of them;
  removing or weakening a gate is a clause change requiring owner approval.

- CI probes: `ci_standard_gate`, `ci_verify_contract_clauses`.

## CORE-11 — Secrets standard (STD secrets, Sohail 2026-12-26)

Canonical text: `docs/SECRETS.md`, adopted verbatim in all four repos;
contracts/cloud/node cite this clause (C13/C14/C22) and must not weaken it.

- **Vault only:** all four repos are public; a secret value never appears
  in code, config, docs, tests, prompts, or logs. Homes are GitHub
  Actions secrets / GitHub Environments (deploy), Cloudflare secrets
  (Worker), or the operator's own secret manager (node; database holds
  references/fingerprints only). `.env.example`/`wrangler.toml` carry
  placeholders only; missing secrets fail closed; logs/errors name the
  reference only.
- **Scan gate, identical everywhere:** GitHub secret scanning + push
  protection enabled on every repo, and CI step
  `ci_secret_scan_gitleaks` runs pinned checksum-verified gitleaks
  v8.30.1 over full history and the working tree, `--redact=100`,
  failing on any finding. `.gitleaks.toml` is byte-identical in every
  repo; its allowlist holds only documented false positives (public
  token contract addresses, the public Anvil dev key, one prose
  comment), matched by narrow line shape, never a whole path.
- **Exposure = rotation:** a secret that touches the repo or a log is
  compromised; rotate/revoke first, then remove, report redacted.
  Deleting a line/commit never substitutes for rotation.


- CI probe: `ci_secret_scan_gitleaks`.

## CORE-12 — Verifier gate split: PR gate green-able, Done gate red while OPEN (Sohail, 2026-12-26)

- **Ensures:** `CORE-12.E1`: the required PR check runs
  `scripts/verify_contracts.py` in PR-gate mode, which reports OPEN
  clauses without failing on them, so a pull request can go green while
  clauses remain open; clause weakening (deletion or rename, dropped
  proof refs, normative text shrink), orphan clauses (a CORE section
  with no mapped proof, or a missing/trivial proof) and regressions (a
  closed clause or section reopening) still fail the PR gate against
  the PR base
  → `ci_verify_contract_clauses`
- **Ensures:** `CORE-12.E2`: a separate Done-gate workflow runs the
  verifier in done-gate mode on pushes to main, on a daily schedule
  and on manual dispatch, never on pull requests and never as a
  required merge check; it is red while any OPEN clause remains and
  green only when no OPEN clause remains, so Done stays blocked
  without blocking merges
  → `ci_verify_contract_clauses`
- **Ensures:** `CORE-12.E3`: the verifier self-test fixtures prove the
  split at the exact head: PR gate passes with an OPEN clause present,
  Done gate fails with an OPEN clause present, and weakening,
  regression and orphan fixtures fail; the verifier also fails if the
  PR workflow stops running PR-gate mode or the Done-gate workflow is
  deleted, weakened or given a pull-request trigger
  → `ci_verify_contract_clauses`
- **Failure/Rollback:** `CORE-12.F1`: weakening either gate, deleting
  the Done-gate workflow, or removing an OPEN marker without proof at
  the exact head to make a check pass is a contract failure; restore
  the gate and the marker, and only an explicit owner-approved removal
  or weakening marker naming the clause exempts it
  → `ci_verify_contract_clauses`

## CORE-13 — Modular feature registry, off means excluded (Sohail, 2026-12-27)

Every optional module in this crate has one Cargo feature with the same
name as the module, and the registry in `src/registry.rs` is the single
list of those modules. The foundation modules `constants`, `errors` and
`registry` are always compiled because every optional module depends on
them and they carry no optional dependency beyond `thiserror`.

- **Ensures:** `CORE-13.E1`: the optional modules are exactly `fees`
  (CORE-1), `evm` (CORE-2), `ssrf` (CORE-3), `webhook` (CORE-4),
  `state` (CORE-5), `ratelimit` (CORE-8), `signedconfig` (CORE-16)
  and `effects` (CORE-17), each listed once in the
  registry with its feature name, its clause and its external
  dependencies, and the registry never lists a module twice
  → `core13_registry_lists_every_module_once`
- **Ensures:** `CORE-13.E2`: a module whose feature is off is not
  compiled and its external dependencies are excluded from the build,
  so a `fees`-only build contains no `hmac`, `sha2`, `subtle`,
  `tiny-keccak`, `hex`, `url`, `serde` or `ed25519-dalek`, a `webhook`-only build
  contains no `tiny-keccak` or `url`, and the minimal build contains
  no optional dependency at all; the default build still enables every
  module so existing consumers keep the same API
  → `ci_modular_feature_matrix`
- **Ensures:** `CORE-13.E3`: runtime configuration can disable a
  compiled module and can never enable a module that was not compiled,
  because enabling an absent module returns
  `CoreError::ModuleNotCompiled` and leaves the module disabled
  → `core13_runtime_disable_never_enables_absent`
- **Ensures:** `CORE-13.E4`: the money rules still exist exactly once
  in `fees` and a `fees`-only build still reproduces the contracts
  golden fee vectors exactly, so turning other modules off changes no
  fee result
  → `core13_fees_only_golden_vector`
- **Ensures:** `CORE-13.E5`: the legacy feature names keep working as
  documented aliases, where `std` enables the `ssrf-url` validator and
  `serde` enables the `state-serde` derives, `signedconfig-serde`
  enables the one shared signed-config wire JSON shape
  (`signedconfig::wire`, strict unknown-field rejection, including
  the optional CORE-18 collector change whose address conversion
  reuses `evm` instead of a second parser) so node and
  cloud never copy it, and a consumer that wants
  a module off builds with `--no-default-features` and names only the
  modules it wants
  → `ci_modular_feature_matrix`
- **Failure/Rollback:** `CORE-13.F1`: adding a module without a feature
  and a registry entry, letting an off module pull its dependencies
  back in, or letting runtime configuration enable an absent module is
  a contract failure; the registry gate fails the build and the fix is
  to restore the feature gate, never to weaken this clause
  → `ci_modular_feature_matrix`

## CORE-14 — u128 amount bounds and hand-packed encoding decision (Sohail, 2026-12-27)

Every amount in this crate is a `u128` count of smallest token units, so
the largest representable amount is `u128::MAX`, which is
340282366920938463463374607431768211455 smallest units. At six token
decimals that bound is about 3.4e32 whole tokens, and at eighteen token
decimals it is about 3.4e20 whole tokens, so no real stablecoin payment
can reach it. A Solidity `uint256` amount above that bound cannot enter
this crate at all, and every adapter that reads a chain amount must
reject a value above `u128::MAX` instead of truncating it.

- **Ensures:** `CORE-14.E1`: fee mathematics is exact at the bound, so a
  quote at `u128::MAX` with capped fee terms splits into platform,
  operator, and merchant parts that sum back to `u128::MAX` exactly, and
  a basis-point fee at the bound never panics and never wraps
  → `core14_u128_bounds_exact_and_overflow_fails_closed`
- **Ensures:** `CORE-14.E2`: arithmetic that cannot fit in `u128` fails
  closed with `CoreError::MathOverflow` instead of wrapping, saturating
  silently in a quote, or panicking, and the one documented saturation
  is the standalone basis-point helper on adversarial fee input above
  one hundred percent, which no capped quote can reach
  → `core14_u128_bounds_exact_and_overflow_fails_closed`
- **Ensures:** `CORE-14.E3`: the hand-packed ABI, CREATE2, address, and
  EIP-55 encoding in the `evm` module stays, because the evaluation in
  `docs/NATIVE-LIBRARY-EVALUATION.md` shows that a native Ethereum
  library would add a new dependency and audit surface to a fixed
  encoding layout that the golden vectors already pin byte for byte,
  and any future replacement must first prove golden-vector parity in
  this crate and in both consumers at the same core revision
  → `core2_salt_and_calldata_agree_node_cloud_contracts`
- **Failure/Rollback:** `CORE-14.F1`: truncating a chain amount above
  `u128::MAX`, wrapping fee arithmetic at the bound, or replacing the
  hand-packed encoding without golden-vector parity proof is a contract
  failure; restore the checked arithmetic and the pinned encoding
  → `core14_u128_bounds_exact_and_overflow_fails_closed`


## CORE-15 — Shared verifier plan and one vocabulary (Sohail, 2026-12-27)

Canonical texts: `docs/SHARED-VERIFIER-PLAN.md` (SR-DUP-05, SR-DUP-06,
SR-BLOAT-02) and `docs/VOCABULARY.md` (SR-STD-03). This clause records
the plan and the vocabulary; it does not claim the shared verifier
exists yet. The four verifier copies measured on 2026-12-27
(contracts 32,031 bytes, core 15,892, cloud 38,085, node 48,189;
134,197 total, no two hashes equal) are still four copies until each
switch slice lands.

- **Ensures:** `CORE-15.E1`: the shared-verifier plan is the single
  recorded route to one verifier engine: extract the shared engine
  into core `scripts/` with a version constant, each consumer keeps
  only thin configuration plus a copy pinned by exact core revision
  whose hash continuous integration compares to the core pin, golden
  self-test fixtures move with the engine, and each old copy is
  deleted in the same pull request that switches that repository,
  never leaving both engines live
  → `ci_standard_gate`
- **Ensures:** `CORE-15.E2`: no repository claims "no duplication"
  for the verifier until the hash check is green in all four
  repositories at their exact heads with one identical implementation
  hash reported by each run, and the plan changes no clause semantics
  and weakens no open-clause, PR-gate, or Done-gate rule (CORE-12)
  → `ci_standard_gate`, `ci_verify_contract_clauses`
- **Ensures:** `CORE-15.E3`: one vocabulary, merchant / invoice /
  operator, with the meanings in `docs/VOCABULARY.md`, governs new
  code, routes, documentation, clauses, and issues; legacy stored
  names (node tenants = operator account, projects = merchant
  storefront scope, Solidity recipient field) keep their stored form
  with the mapping stated, stored wire strings, salt byte layouts,
  and historical migrations are never renamed under this clause, and
  cloud prose never describes merchants calling the cloud
  → `ci_standard_gate`, `core5_state_vocabulary_round_trips`
- **Failure/Rollback:** `CORE-15.F1`: deleting or hollowing out either
  canonical document, claiming the verifier is deduplicated before
  the four-repository hash proof, or using tenant/project/recipient
  for new work is a contract failure; restore the document and the
  vocabulary word, and land the switch slices clause-first instead
  → `ci_standard_gate`
## CORE-16 — Signed config, licence grace, heartbeat, catch-up, operator identity (SR-GAP-04, SR-GAP-05, SR-ADD-05, SR-ADD-06, SR-ADD-07, SR-ADD-10)

The cloud is operator control only. It signs one configuration document
per operator with a platform Ed25519 key whose public half is pinned in
the node; the node verifies it, caches the last verified document and
keeps using it while the cloud or Cloudflare is unreachable, because
settlement is on chain. Verification is native-library only
(`ed25519-dalek` `verify_strict`) over deterministic canonical bytes
with a domain separator, never over JSON. The core holds no signing
key, no secret and no clock; callers pass time in. Sohail decided on
2026-12-27 that the cloud admin panel controls both revocation modes
per operator: immediate pauses new invoices on receipt, grace pauses
them at the signed effective time, and old paid deposits always
sweep. A cloud outage or heartbeat failure alone is not revocation:
the cached signed config and licence grace keep the operator working
until expiry plus grace or a signed revocation arrives.

- **Ensures:** `CORE-16.E1`: a tampered, unsigned, unknown-key,
  wrong-operator or epoch-rollback config is rejected, and an expired
  but authentic config still verifies so the grace machine, not the
  signature check, decides behaviour
  → `core16_tampered_expired_unsigned_rejected`
- **Ensures:** `CORE-16.E2`: while the cloud is unreachable the cached
  config keeps existing merchants and invoices settling with no time
  limit in every licence state, new invoice creation continues through
  grace after expiry, and after grace only new invoice creation pauses
  and resumes by itself when a valid newer config is applied to the
  cache → `core16_outage_grace_existing_always_settles`
- **Ensures:** `CORE-16.E3`: the cloud admin panel controls both
  revocation modes per operator inside the signed config, with mode,
  grace days, reason code, effective time, signed config version
  (epoch) and an audit entry; immediate mode pauses new invoices on
  receipt and requires a distinct second approver, grace mode keeps
  new invoices working with a warning until the signed effective
  time and then pauses them, the operator enforces the cached signed
  policy during a cloud outage, existing paid deposits keep watcher,
  sweep, webhook and exact split in both modes so funds are never
  trapped, cloud outage or heartbeat failure alone never revokes,
  and reactivation is a clean signed config at a newer epoch while
  replaying any older config is rejected
  → `core16_revocation_both_modes_and_reactivation`
- **Ensures:** `CORE-16.E4`: the heartbeat carries only operator
  identifier, node version, config epoch, licence state, health,
  counts, sequence and time, with no field that can carry funds, keys
  or secrets, and heartbeat failure changes nothing locally because
  local licence state never reads heartbeat results
  → `core16_heartbeat_allowlist_no_secrets`
- **Ensures:** `CORE-16.E5`: catch-up audit events carry a per-operator
  monotonic sequence, the inbox deduplicates on operator plus
  sequence, and replaying a batch after an outage applies nothing
  twice and does not move the watermark
  → `core16_duplicate_catchup_no_duplicate`
- **Ensures:** `CORE-16.E6`: the cache remembers the highest config
  epoch and the latest trusted time it has seen, so clock rollback
  cannot extend grace → `core16_clock_rollback_no_grace_extension`
- **Ensures:** `CORE-16.E7`: each operator key is scoped and
  revocable, only its hash is stored, operator identity comes from the
  key record and never from a claimed identifier in the request, a
  revoked or wrong-scope key is rejected without affecting other
  operators, and the shared token is rejected when operator keys are
  required → `core16_operator_key_isolation_and_shared_token`
- **Ensures:** `CORE-16.E8`: the admin cannot trap funds, change old
  deposit terms, enable an absent module, or access operator or
  merchant secrets through this policy, because fee terms above the
  CORE-1 caps, unknown or uncompiled module flags, inconsistent
  revocation fields and immediate revocation without a distinct
  second approver are rejected even when correctly signed, and no
  field can carry a secret
  → `core16_admin_limits_cannot_trap_or_exceed`
- **Ensures:** `CORE-16.E9`: the signed config carries the fee policy
  (Sohail, 2026-12-27): platform default exactly USD 1.00 flat plus
  1.00 percent, weekly-volume tiers that only discount, a per-operator
  override, per-merchant overrides where the signed mapping allows,
  and operator markup kept separate from the platform fee, all inside
  the CORE-1 bounds or the signed config is rejected; precedence is
  merchant override, then operator override, then best volume tier,
  then default; preview math reuses the CORE-1 quote exactly; the
  resolved rate is locked at invoice creation into the deposit terms
  committed in the CREATE2 salt, old deposits are never repriced by a
  newer config, and the cached signed policy is enforced locally
  during a cloud outage
  → `core16_fee_policy_preview_bounds_and_locking`
- **Ensures:** `CORE-16.E10`: the signed config carries per-region
  fiat rail switches (Sohail, 2026-12-30): each region (UPI, SEPA,
  KHQR, the Europe QR pack, SPEI, Egypt IPN, the Gulf pack and the
  six EMVCo schemes) is decided per operator in the cloud, travels
  inside the signed config, and is enforced by the node at
  instruction creation only, so an instruction already created
  still claims and confirms after its region is switched off; a
  signed value is final in both directions and no local value can
  override it, local central-config values are only the fallback
  before the first verified config arrives, and a region nobody
  decided is on by default so an upgrade never silently turns a
  working rail off; the canonical bytes append the two switch
  masks only when at least one region is decided, so a config
  deciding none keeps the exact bytes it had before this field
  existed and every earlier signature still verifies, while
  stripping the field from a decided config breaks its signature;
  unknown region bits and a region marked on without being
  decided are rejected even when correctly signed
  → `core16_region_switches_canonical_golden_vector`,
  `core16_region_switches_absent_keeps_legacy_canonical_bytes`,
  `core16_region_switches_resolution_authority`,
  `core16_region_switches_policy_limits`
- **Failure/Rollback:** `CORE-16.F1`: weakening signature verification,
  letting licence state block settlement of existing paid deposits,
  trusting a claimed operator identifier, or adding a funds, key or
  secret field to the heartbeat is a contract failure; restore the
  rule, never weaken this clause
  → `core16_tampered_expired_unsigned_rejected`



## CORE-17 — Declared effects, valid-range types, legal transitions (Sohail, 2026-12-27)

Blood-principle gates applied in Rust; the Blood language itself is
not adopted. Core stays pure and testnet-scoped: nothing here performs
IO or moves money, and no new dependency is added.

- **Ensures:** `CORE-17.E1`: every unit of work declares what it needs
  and how it fails in its types, through `DeclaredEffects::NEEDS` and
  `DeclaredEffects::FAILS`, and the only capabilities are the
  `ChainPort`, `DatabasePort`, `ClockPort` and `WebhookPort` traits
  implemented by adapters outside core and by fakes in tests, while
  pure work declares `Pure` with no needs and no failure modes
  → `core17_effects_are_declared_and_fakes_can_fail`
- **Ensures:** `CORE-17.E2`: money and fee values that must be in range
  are valid-range newtypes checked at construction against the CORE-1
  caps, namely `PlatformFeeBps`, `OperatorFeeBps`, `FlatFeeUsdMicros`
  and `PositiveTokenAmount`, and `SplitRequest::from_validated` still
  rejects an operator fee without a collector
  → `core17_money_and_fee_newtypes_enforce_valid_ranges`
- **Ensures:** `CORE-17.E3`: `OperatorId` and `MerchantId` are distinct
  types with no conversion between them, so one cannot be passed where
  the other is required even when the raw text is identical, and empty
  or whitespace-padded identifiers are rejected
  → `core17_operator_and_merchant_ids_are_distinct_types`
- **Ensures:** `CORE-17.E4`: invoice state changes go through the
  checked `InvoiceStatus::transition_to`, which returns the next state
  for every legal forward or same-state step and an
  `IllegalInvoiceTransition` error naming every illegal jump, proven
  over the exhaustive four-by-four table
  → `core17_invoice_transitions_reject_illegal_jumps`
- **Ensures:** `CORE-17.E5`: the `effects` module follows CORE-13, so
  its feature on exposes the declared ports and runtime disable and
  enable work, and its feature off excludes the module and runtime
  configuration cannot enable it
  → `core17_effects_feature_on_exposes_declared_ports`
- **Ensures:** `CORE-17.E6`: no hidden side effect exists in core
  source, because the gate scans for filesystem, network, process,
  environment, clock, randomness, thread and io access outside an
  explicitly allowed adapter module, of which core has none, and its
  self-test proves each hidden-effect fixture is rejected
  → `ci_no_hidden_effects_gate`
- **Failure/Rollback:** `CORE-17.F1`: adding a hidden effect call,
  widening a newtype bound past the CORE-1 caps, merging the operator
  and merchant identity types, allowing an illegal invoice jump, or
  weakening the hidden-effect gate is a contract failure; the fix is
  to restore the declaration, bound, type separation, transition rule
  or gate, never to weaken this clause, and rollback is reverting this
  change as one unit
  → `ci_no_hidden_effects_gate`

## CORE-18 — Platform fee collector change, operator-safe (Sohail, 2026-12-27)

The opposite of a vendor-global fee destination switch. The platform
collector is immutable in a deployed factory, so a change names the
new factory and collector pair together and is a signed document for
exactly one operator and chain. Pure and verify-only in the
`signedconfig` module: no signing key, no secret value, no clock.

- **Ensures:** `CORE-18.E1`: a change applies to new invoices only;
  an invoice locks its factory and collector pair at creation, the
  factory is committed in its CREATE2 salt, and an existing deposit
  keeps its old factory, collector and fee terms forever, while a
  pending change never affects invoices during its notice period
  → `core18_new_invoices_only_old_deposit_locked`
- **Ensures:** `CORE-18.E2`: a tampered, unsigned, unknown-key,
  wrong-operator or old-epoch (replayed) change is rejected
  fail-closed, leaving the current target and audit log untouched
  → `core18_tamper_unsigned_old_wrong_operator_fail_closed`
- **Ensures:** `CORE-18.E3`: a change needs a distinct second
  approver, an operator notice period, fee terms inside both the
  CORE-1 caps and the operator-set caps, a non-zero changed target
  on the right chain naming the current old target, and a secret
  manager reference for the signing key, never a plaintext value
  → `core18_second_approval_notice_cap_and_secret_ref`
- **Ensures:** `CORE-18.E4`: the operator may veto during the notice
  period, a vetoed epoch can never be replayed, veto after
  activation changes nothing, and proposed, vetoed and activated
  events are append-only audit entries
  → `core18_operator_veto_before_effective_blocks_forever`
- **Ensures:** `CORE-18.E5`: the signed canonical bytes are pinned by
  an exact golden vector shared with the node and cloud adapters,
  and the policy follows the `signedconfig` feature flag on and off
  → `core18_canonical_bytes_golden_vector`,
  `core18_collector_feature_on_exposes_policy`
- **Failure/Rollback:** `CORE-18.F1`: letting a change reprice or
  redirect an existing deposit, take effect without notice, second
  approval or operator caps, survive a veto, or carry a plaintext
  secret is a contract failure; restore the rule, never weaken this
  clause, and rollback is reverting this change as one unit
  → `core18_new_invoices_only_old_deposit_locked`

## STD — Cross-repo standard adoption (STD-1..STD-10)

Full text: `docs/STANDARD.md`, verbatim in all four repos (byte-identical
to node at adoption 2026-12-26; cloud/contracts alignment in their own
PRs of this set). Core is the single implementation the standard points
at (CORE-10); non-adoption by another repo is stated as non-conforming,
never claimed as parity.

- `STD-1` node and cloud pin the same exact core revision, adapters hold
  no money/security rules; a rev skew is a red build in consumers
  → `ci_standard_gate`
- `STD-2` constants and the init-code hash pin are mirrored once here
  from contracts; consumers re-declare none
  → `core7_deposit_address_under_final_contracts_hash_pin`, `core7_chain_registry_pins`
- `STD-3` golden salt, deposit and 388-byte `sweepMany` calldata exact
  and machine-checked from the core production path
  → `core2_salt_and_calldata_agree_node_cloud_contracts`
- `STD-4` Solidity ceiling fees, never-seize zero-fee terms, one state
  vocabulary (CORE-1/CORE-5)
  → `core1_fee_ceil_matches_solidity_not_rust_floor`, `core5_state_vocabulary_round_trips`
- `STD-5` native-library matrix parity, WASM checks both feature sets,
  `url` std-only waiver stated in CORE-10
  → `ci_wasm32_check`, `ci_wasm32_no_std_check`
- `STD-6` one vocabulary merchant/invoice/operator, legacy words mapped,
  stored wire strings unchanged
  → `core5_state_vocabulary_round_trips`
- `STD-7` duplication ratchet: each core symbol defined exactly once,
  duplicate 10-line windows 0, production counts frozen in
  `quality-baseline.json` (expect 1, the HMAC any-key-length expect)
  and only ratcheting down, enforced by the standard gate
  → `ci_standard_gate`
- `STD-8` `docs/STANDARD.md` byte-identical across repos, clause IDs
  cited with their repo, verifier parses STD clauses and fails on a
  deleted STD clause
  → `ci_verify_contract_clauses`, `ci_standard_gate`
- `STD-9` aligned quality gates: pinned toolchain, `rustfmt.toml` and
  `clippy.toml` present (identical to sibling repos at adoption),
  fmt/clippy/tests/audit/deny/WASM in CI, red gate blocks merge.
  Remaining non-conformance, stated plainly: CI clippy is
  `-D warnings` without the pedantic/unwrap/expect/panic deny set;
  the frozen counts are ratcheted by `quality-baseline.json` instead
  → `ci_standard_gate`, `ci_verify_contract_clauses`
- `STD-10` rev-bump procedure contracts to core to node/cloud paired
  consumption PRs at the same rev, independent review at the exact
  head; this adoption moves no golden value and no consumer pin
  → `ci_verify_contract_clauses`

## Mismatch log (node vs cloud vs contracts — decided, not silent)

1. **Init-code hash pin (stale both Rust sides).** Node and cloud both
   pinned `0x676b5e0c…b072`; contracts final is `0x546f5b5c…93f2`
   (C2.I1). Core pins the contracts value; golden deposit moves
   `0x886720A2…97AB` → `0xd236E1DC…909E`. Salt/calldata unchanged.
   Node/cloud must re-pin via core consumption (other lanes).
2. **Fee rounding (both Rust sides vs Solidity).** Node/cloud used floor
   bps/flat division; Solidity ceilings. Golden vectors divide exactly,
   so both passed; on a remainder core is +1 unit per bps fee vs the old
   Rust quotes. Core follows Solidity (CORE-1).
3. **Zero-fee terms.** Solidity quotes them unsweepable (C7.E2);
   node/cloud quoted them sweepable. Core follows Solidity.
4. **SSRF mapped/compatible IPv6.** Node allowed `::ffff:<public>` by
   recursing into the IPv4 check and lacked global-unicast/IETF-special/
   3fff/192.88.99 exclusions; cloud blocked all. Core adopts cloud
   (fail-closed). A merchant webhook on a mapped address will now be
   refused by node once it consumes core — intended.
5. **EIP-55 checksum.** Node rejected bad mixed-case checksums; cloud
   accepted any case. Core adopts node (stricter).
6. **`min_net_amount = 0` calldata.** Cloud/contracts golden vector
   encodes 0; node encoder refused it. Core splits pure encoding from
   the dispatch guard, preserving both behaviours explicitly.
7. **Overflow.** Node errored on `u128::MAX` fee math; cloud decomposed.
   Core decomposes and is exact.
8. **Crate-name collision.** Cloud already has an internal crate named
   `sweeproute-core` (`crates/core`). On consumption it must rename its
   crate or alias this dependency (`package = "sweeproute-core"`).
