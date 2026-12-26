# sweeproute-core

Shared pure core for SweepRoute: fee quotes, EVM CREATE2/salt/EIP-55/ABI
encoding, SSRF policy, webhook HMAC signing, fixed-window rate limiting,
and the merchant/invoice state vocabulary — one implementation instead of
the copies that lived in `sweeproute-node` and `sweeproute-cloud`.

`CONTRACTS.md` is the clause-first spec (CORE-1…CORE-9) with the
node/cloud/contracts mismatch log. Golden vectors in
`crates/sweeproute-core/tests/golden.rs` are imported from both Rust
sides and from `sweeproute-contracts`.

Pure by construction: no IO, no network, no clock, no secrets, no
custody. `no_std` + `alloc` friendly, WASM-safe, testnet scope only.

## Consume (pinned git dependency)

Pin an exact revision; never track `main` for money-path code. Current bootstrap pin:

```toml
[dependencies]
sweeproute-core = { git = "https://github.com/sohail-adnan/sweeproute-core", rev = "fc7c0a4524d05f302f45ca3f08acc2d9f83d07ad" }
```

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
