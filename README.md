# sweeproute-core

Shared pure core for SweepRoute: fee quotes, EVM CREATE2/salt/EIP-55/ABI
encoding, SSRF policy, webhook HMAC signing, fixed-window rate limiting,
and the merchant/invoice state vocabulary — one implementation instead of
the copies that lived in `sweeproute-node` and `sweeproute-cloud`.

`CONTRACTS.md` is the clause-first spec (CORE-1…CORE-12, plus the STD
cross-repo standard) with the node/cloud/contracts mismatch log. Golden vectors in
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

Features: `std` (default; enables the `url`-crate webhook URL validator)
and `serde` (default; derives on state enums). For a bare WASM/no-std
build: `default-features = false`.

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
