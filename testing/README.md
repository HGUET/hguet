# Verification strategy

Verification serves retained analytical behavior, not a count of tests. Every required suite records exact source and input identity, actual results and failures. Missing/duplicate/unexpected required cases, skipped execution and incomplete evidence do not pass.

| Layer | Purpose |
| --- | --- |
| Rust unit / integration | Parser, crypto, analysis, policy, reports and negative paths |
| Independent SDK differential | Compare supported wire layouts and malformed cases with independent SDK |
| LiteSVM | Isolated test fixtures, actual state transitions, rollback and declarations |
| Local Agave | Independent validator metadata comparison; separate from public RPC |
| Synthetic benchmark | Author-labeled CLI properties; not traffic accuracy or independent audit |
| Mainnet corpus | Planned attributed public examples; offline replay, explicit provider claims |
| Fuzz / performance / distribution | Bounded robustness, raw measurements, packaging and dependency checks |

## Current commands

```sh
cargo test --workspace --locked
cargo test --locked --manifest-path testing/rust-runtime/Cargo.toml
cargo test --locked --manifest-path tools/validation/Cargo.toml
cargo build --locked -p hguet
```

The benchmark now uses the native generator and runner:

```sh
cargo run --locked --manifest-path testing/rust-runtime/Cargo.toml --bin scenario-builder -- --check
cargo run --locked --manifest-path tools/validation/Cargo.toml -- benchmark-run target/debug/hguet /tmp/hguet-benchmark all all
```

Use a fresh output directory. Generate a separate complete corpus with `scenario-builder --write-out EMPTY_DIRECTORY`. The benchmark is Rust-only; use the dedicated workflow for actual network-isolated execution. Linux is the qualification target; new source and workflow changes require their own passing checks. The network-isolated runtime and validator commands are defined by dedicated workflows. Do not use real funds or public transaction submission. Read-only historical checks are separate.

[Native runtime](rust-runtime/README.md) · [Triage](TRIAGE.md) · [Local Agave](validator/README.md) · [Historical](history/README.md) · [Mainnet corpus](../docs/MAINNET_CORPUS.md) · [Rust-only](../docs/release/community-0.1.0/RUST_ONLY.md)

Benchmark report v3 executes only the actual `check` command. Missing `signing_boundary` evidence, including early rejection, is NOT_TESTED for boundary confirmation, not a PASS. Decision scoring remains separate. Do not compare v2 and v3 boundary-confirmation totals without accounting for the changed evidence source.
