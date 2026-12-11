# Independent SDK wire differential

This development-only Rust workspace runs the same 40 valid and 80 malformed
legacy/v0/v1 wire cases as the original runtime harness, without linking LiteSVM,
Agave, or the HGUET libraries. The driver invokes the built HGUET CLI in offline
mode with bounded timeouts inside a network namespace that has only loopback.

The Solana SDK constructs each message. Its keypairs sign the fixed synthetic
fixtures in required message order and the SDK verifies the assembled transaction.
These test keys are not used by the shipping CLI, which does not sign.

The parity file captures the SHA-256 of `jq -cS '.cases' differential.json`
(including the trailing newline) reproduced with the original SDK versions at
`65d0171`. Every case ID, outcome, and wire byte matched locally under the
original and new SDK. The CI job checks both the exact case set and this digest.
Intentional changes to the corpus require reviewing and regenerating the baseline
against independent expectations, not simply overwriting a failing digest.

```sh
cargo build --locked -p hguet
cargo build --locked --manifest-path testing/rust-sdk/Cargo.toml
parent_netns="$(readlink /proc/self/ns/net)"
unshare -Urn testing/rust-sdk/target/debug/hguet-sdk-wire \
  "$PWD/target/debug/hguet" "$PWD/testing/reports/sdk-wire.json" "$parent_netns"
```

The `sdk-wire` CI job also runs the unchanged RustSec warning policy and
source/license checks against this separate lockfile. The existing independent
execution, state/rollback, scenario regeneration and audit jobs are not replaced.
A clean SDK wire audit is not a clean execution-runtime audit or release approval.

## Authored scenario regeneration

The same workspace builds the existing `scenario-builder` source without
linking the execution runtime. The check regenerates 60 authored and 167
regression scenarios, requiring exact inventories and JSON equality, including
the wire bytes and deterministic signatures. The benchmark and general Rust
checks use this workspace; the native runtime still runs its separate checks.

```sh
cargo test --locked --manifest-path testing/rust-sdk/Cargo.toml --bin scenario-builder
cargo run --locked --manifest-path testing/rust-sdk/Cargo.toml --bin scenario-builder -- --check
```
