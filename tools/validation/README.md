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
