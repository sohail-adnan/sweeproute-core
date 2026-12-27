# sweeproute-core

Shared pure core for SweepRoute: fee quotes, EVM CREATE2/salt/EIP-55/ABI
encoding, SSRF policy, webhook HMAC signing, fixed-window rate limiting,
and the merchant/invoice state vocabulary — one implementation instead of
the copies that lived in `sweeproute-node` and `sweeproute-cloud`.

`CONTRACTS.md` is the clause-first spec (CORE-1…CORE-16, plus the STD
cross-repo standard) with the node/cloud/contracts mismatch log.
`docs/SHARED-VERIFIER-PLAN.md` records the plan to replace the four
drifted clause-verifier copies with one shared engine (CORE-15), and
`docs/VOCABULARY.md` is the one merchant / invoice / operator
vocabulary. Golden vectors in
`crates/sweeproute-core/tests/golden.rs` are imported from both Rust
sides and from `sweeproute-contracts`.

Pure by construction: no IO, no network, no clock, no secrets, no
custody. `no_std` + `alloc` friendly, WASM-safe, testnet scope only.

## Consume (pinned git dependency)

Pin an exact reviewed revision; never track `main` for money-path code.
Replace the placeholder below with the current reviewed `main` revision,
and pin that identical revision in both consumers:

```toml
[dependencies]
sweeproute-core = { git = "https://github.com/sohail-adnan/sweeproute-core", rev = "<reviewed-main-revision>" }
```

Standard (CORE-10, Sohail 2026-12-26): this crate is the single source
for SweepRoute money/security logic. Node and cloud must pin the
identical revision, bump it in paired PRs, run the golden tests in both
CIs, and fail their builds on any reimplementation of a core symbol
(ratchet zero). One vocabulary: merchant / invoice / operator. No revision is
hard-coded in this README, because a copied example revision goes stale
and would pin old money-path code; consumers pin the current reviewed
`main` revision, the same one on both sides.

Features (clause CORE-13): each optional module has one feature with
the same name as the module, and a module whose feature is off is not
compiled and does not pull its dependencies into the build. The
registry in `src/registry.rs` is the single list of modules, and
runtime configuration can disable a compiled module but can never
enable a module that was not compiled in.

| Feature | Module | Clause | External dependencies |
| --- | --- | --- | --- |
| `fees` | fee quote mathematics | CORE-1 | none |
| `evm` | salt, CREATE2, EIP-55, ABI encoding | CORE-2 | `tiny-keccak`, `hex` |
| `ssrf` | SSRF policy mathematics | CORE-3 | none |
| `ssrf-url` | `url`-crate webhook URL validator | CORE-3 | `url` |
| `webhook` | webhook signing and retry policy | CORE-4 | `hmac`, `sha2`, `subtle`, `hex` |
| `state` | merchant and invoice state vocabulary | CORE-5 | none |
| `state-serde` | serde derives on the state enums | CORE-5 | `serde` |
| `ratelimit` | fixed-window rate-limit policy | CORE-8 | none |
| `signedconfig` | signed config, licence grace, heartbeat, catch-up, operator identity | CORE-16 | `ed25519-dalek`, `subtle` |
| `effects` | declared effects (`Needs`/`Fails`) and capability ports for chain, database, clock, webhook | CORE-17 | none |
| `full` | every module above | CORE-13 | all of the above |

The foundation modules `constants`, `errors` and `registry` are always
compiled. The default feature set is `full`, so existing consumers keep
the same API. The legacy names `std` and `serde` still work as aliases
for `ssrf-url` and `state-serde`. A smaller build names only the
modules it wants, for example `default-features = false` with
`features = ["fees"]` for the money rules alone.

Note: sweeproute-cloud's internal `crates/core` is also named
`sweeproute-core`; rename it or alias this dependency on consumption
(`sweeproute-shared = { package = "sweeproute-core", git = …, rev = … }`).

## Develop

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p sweeproute-core --target wasm32-unknown-unknown
cargo check -p sweeproute-core --target wasm32-unknown-unknown --no-default-features
```

`publish = false`: this crate is distributed by git revision only.
