# Contributing to HGUET

Start with [product vision](docs/PRODUCT.md), [architecture](docs/architecture/README.md), [roadmap](docs/release/community-0.1.0/ROADMAP.md) and [security](SECURITY.md). Prefer scoped changes in main, preserve contracts and add evidence for changed behavior.

## Development baseline

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --locked -p hguet
cargo test --locked --manifest-path tools/validation/Cargo.toml
cargo test --locked --manifest-path testing/rust-runtime/Cargo.toml
cargo run --locked -p hguet --example dev_tools -- no-python
```

Run workspace-specific fmt/Clippy as well. All retained project tooling is Rust or OS-specific shell/PowerShell orchestration. Independent suites are documented in [testing](testing/README.md) and [runtime](testing/rust-runtime/README.md). Do not add Python artifacts or Python/pip invocations. The strict no-python gate must pass.

## Analytical changes

- Identify source contract, supported program/layout/version, account/asset identity and exact evidence scope.
- Test unknown, malformed, unsupported and conflicting inputs; never substitute zero or a safety verdict.
- Keep wire declarations, signatures, CPI, net balances, temporal state and provider claims separate. Retain proven restrictive violations even when other coverage is missing.
- Preserve exact base-unit arithmetic and deterministic ordering. New decoders need independently constructed fixtures and actual runtime comparisons when relevant.
- Maintain versioned JSON schemas and actual CLI exit semantics. Schema validation must use local references. Test passive HTML escaping and report parity.
- Add a public corpus case only with attributed public inputs and independent expected properties; never use real funds or broadcast lab fixtures.

## Infrastructure and retirement

Do not reintroduce the retired standalone signer or its tooling. Do not delete tests protecting retained behavior or weaken audit/acceptance rules. Test-only SDK, runtime and signing fixtures must not become production dependencies. No hidden network or remote service.

Record exact source SHA, toolchain, lockfiles, failures, skips and artifact hashes. A commit is not release qualification. [Release gates](docs/release/community-0.1.0/RELEASE_GATES.md).
