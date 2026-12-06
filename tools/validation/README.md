# Independent Rust validation workspace

> Preserve independent local schema and CLI contract verification. Standalone process and refusal contracts are retired. Preserve the [retained analytical invariants](../../docs/architecture/signer-scope.md).

This is a non-shipping workspace. It does not modify the product or fuzz Cargo graph. JSON Schema is validated with the pinned Rust jsonschema crate, default features disabled (no HTTP/file retrieval). YAML uses yaml-rust2; the workflow check is syntax/shape validation, not a complete GitHub Actions semantic validator. Official CycloneDX schema resources must be supplied locally from the pinned revision.

The committed lockfile was produced by Cargo on the pinned Rust toolchain. All regular commands use --locked. The new dependency graph must pass RustSec and source/license checks before callers switch. No old checker is removed until the native replacements pass.

Commands after lock acceptance:
```sh
cargo test --locked --manifest-path tools/validation/Cargo.toml
cargo run --locked --manifest-path tools/validation/Cargo.toml -- contracts
cargo run --locked --manifest-path tools/validation/Cargo.toml -- authority-report REPORT_JSON
cargo run --locked --manifest-path tools/validation/Cargo.toml -- workflows
cargo run --locked --manifest-path tools/validation/Cargo.toml -- sbom EVIDENCE SCHEMAS
```

The `cli-fixtures BINARY EVIDENCE` command runs the actual offline CLI, verifies eight inspect/check reports (including rejection of a wrong issuer pin), rejects forged approval fields, a prohibited offline/RPC combination and the removed command. `cli-smoke` validates seven already captured report files. The native validation workflow exercises the real binary inside an isolated network namespace before replacing the old checkers.

Release CI retrieves the three official CycloneDX resources using curl with a pinned revision and expected SHA-256 digests, then validates the exact nine-document inventory with Rust. No Python schema environment remains.

The authority-report command uses locally resolved authority and programs Draft 2020-12 schemas and rejects forged authorization. The native runtime invokes it for every authority CLI output, including error reports. It does not import the product or runtime graph.

`benchmark-score SCENARIO RUN` and `benchmark-metrics ROWS` implement the independent Rust scoring core, public-schema and identity-binding validation, failure priority, confusion matrix, precision/recall/F1 and explicit per-property evidence states. The first Rust tests use the captured G-001 positive control, boundary and identity mutations, and block-only/unknown metric cases. Existing Python execution/generation remains authoritative until full runner parity is verified. Base64 is already in this locked graph; only the direct dependency edge is added.

`benchmark-run BINARY OUT SUITE SUBSET` executes the real CLI on the existing corpus using all three input encodings and bounded loopback-only transport mocks. It writes incremental JSON, a self-contained HTML report and raw subprocess evidence. `benchmark-parity LEGACY NATIVE` checks source/binary identity, exact ordered scenario scores and aggregate metrics, ignoring variable timing, temporary paths and diagnostic prose. The native runner's scenario hash uses compact sorted JSON rather than Python's spaced serialization. The phase workflow runs it in a fresh loopback-only namespace; all 227 scenario scores and aggregate metrics matched the Python runner at [f97f0ff](https://github.com/HGUET/hguet/actions/runs/47519820293). Driver retirement awaits remaining framework and scenario-generator migration. Linux CI is the qualification target; Windows execution has not been qualified.

Additional native framework regression tests enforce original corpus counts, smoke diversity, wire/encoding/network coverage, finding families, input materialization, malformed report and exit-code handling, public status/schema drift, complete property denominators and a real always-ALLOW stub subprocess. Python framework retirement remains conditional on CI and the remaining waiver/failed-report tests.

Final framework controls add real subprocess XFAIL/XPASS and malformed-report cases, plus confusion-matrix denominator checks. The independent SDK fixture builder also retains the original RFC 8032 reference vector. These tests must pass before retiring the legacy benchmark.

Phase acceptance, manual full benchmark and smoke/regression workflows now invoke native tools. `benchmark-summary REPORT` replaces the embedded Python summary and `policy-smoke VALID DENY NO_RPC` replaces its remaining inline policy assertions. The legacy files remain only until the cutover passes. No new dependencies.
