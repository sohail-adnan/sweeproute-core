# Native Ethereum library evaluation (2026-12-27)

This document records the decision required by clause CORE-14 in
`CONTRACTS.md`, and the decision is to keep the hand-packed encoding in
the `evm` module for now and to replace it only after a measured spike
proves golden-vector parity.

## What is hand-packed today

The `evm` module hand-packs a fixed and small encoding surface, namely
keccak hashing through the `tiny-keccak` crate, address and bytes32
parsing, EIP-55 checksum formatting, invoice order identifier
derivation, salt derivation, CREATE2 address computation, and the
fixed-layout `sweep` and `sweepMany` calldata encoding. The module has
exactly two external dependencies, `tiny-keccak` and `hex`, and both
are excluded from a build that turns the `evm` feature off. The whole
crate lock file has 54 packages, and most of that count is the optional
uniform resource locator chain behind the `ssrf-url` feature, not the
encoding code.

## What a native library would change

A native Ethereum library such as the Alloy primitives and Solidity
types crates would replace hand-packed words with typed encoding, and
that is a real readability gain. The cost is also real, because every
new dependency is new audit surface in the money path, the crate is
`no_std` and WebAssembly-safe by design, and a library that pulls in a
large transitive tree or a standard-library-only path would break the
minimal build that clause CORE-13 now proves. The exact transitive
package count and minimal-build size change are unknown today, because
no spike has measured them, and unknown is not a pass. The encoding
layout itself is fixed by the immutable contracts, so typed encoding
buys no new capability until a future contract needs a new ABI type.

## Why the current code is safe enough to keep

The golden vectors already pin the salt, the deposit address, and the
388-byte `sweepMany` calldata byte for byte against the contracts, and
the same vectors run in the node and cloud consumers. A hand-packing
error would therefore fail the build in three repositories instead of
moving money quietly. The amount bound is also explicit now, because
clause CORE-14 states that amounts are `u128` smallest units, that
arithmetic at `u128::MAX` is exact, and that overflow fails closed.

## Revisit trigger

Revisit this decision when a new contract needs an ABI type outside
the current fixed layout, or when a spike measures the native library
dependency count, the minimal-build size, and the WebAssembly build,
and proves every golden vector unchanged in this crate and in both
consumers at the same core revision. Until that proof exists, replacing
the encoding is churn in the money path with no measured benefit.
