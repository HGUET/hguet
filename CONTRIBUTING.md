# Contributing to HGUET

Read [roadmap](docs/release/community-0.1.0/ROADMAP.md) and [supported programs](SUPPORTED-PROGRAMS.md). The free MIT toolkit is the primary product.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --locked -p hguet
python -m pip install -r testing/requirements.txt
python testing/tools/build_scenarios.py --check
python -m unittest discover -s testing/tests
python testing/runner/run_benchmark.py --hguet target/debug/hguet --suite all
```

On Windows use the appropriate .exe path. Consult [testing documentation](testing/README.md) for additional contract/platform checks. Record actual failures and skips; do not weaken gates.

Prefer scoped changes and independent fixtures, ground truth, real-runtime comparisons, adversarial tests and integration examples. Preserve existing v1 semantics unless a separately versioned change is documented. Retain hard violations when coverage is incomplete. No signing, custody, hidden network, mandatory remote services or unreviewed safety claims. See [SECURITY.md](SECURITY.md).

## Current priority: Rust-only tooling

Do not add Python code or dependencies. Existing Python commands above are temporary acceptance checks until their Rust replacements pass equivalence tests. Run `cargo run --locked -p hguet --example dev_tools -- migration-guard` and consult [migration plan](docs/release/community-0.1.0/RUST_ONLY.md). The final gate is `no-python`.

## Extended runtime validation

Use the [current architecture](docs/architecture/current.md), [CLI/contract index](docs/README.md) and [release gates](docs/release/community-0.1.0/RELEASE_GATES.md). New declarations must include exact program/layout/role scope, bounded input tests, source provenance and explicit unknowns. Keep wire/CPI/net/state views separate; do not make a declaration a runtime claim. For new report schemas, test success/error envelopes, local URN resolution, backwards compatibility and passive HTML output. Run the [runtime and SDK suites](testing/runtime/README.md) with no live credentials or real funds. Live public historical fixtures must be read-only, source-attributed and not confused with independently verified chain state. Record exact SHA, failures, skips and artifact hashes; do not convert synthetic outcomes into real-world success rates.
