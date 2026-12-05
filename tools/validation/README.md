# Independent Rust validation workspace

> Preserve independent local schema and CLI contract verification. The standalone agent-process schema is retired; in-process refusal checks remain transitional until the [scope review](../../docs/architecture/signer-scope.md) is implemented.

This is a non-shipping workspace. It does not modify the product or fuzz Cargo graph. JSON Schema is validated with the pinned Rust jsonschema crate, default features disabled (no HTTP/file retrieval). YAML uses yaml-rust2; the workflow check is syntax/shape validation, not a complete GitHub Actions semantic validator. Official CycloneDX schema resources must be supplied locally from the pinned revision.

The committed lockfile was produced by Cargo on the pinned Rust toolchain. All regular commands use --locked. The new dependency graph must pass RustSec and source/license checks before callers switch. No old checker is removed until the native replacements pass.

Commands after lock acceptance:
```sh
cargo test --locked --manifest-path tools/validation/Cargo.toml
cargo run --locked --manifest-path tools/validation/Cargo.toml -- contracts
cargo run --locked --manifest-path tools/validation/Cargo.toml -- workflows
cargo run --locked --manifest-path tools/validation/Cargo.toml -- sbom EVIDENCE SCHEMAS
```

The `cli-fixtures BINARY EVIDENCE` command runs the actual offline CLI, verifies seven inspect/check reports, two signer refusals and a prohibited RPC combination. `cli-smoke` and `signer-preflight` validate already captured report files for the existing operating-system acceptance workflow. The native validation workflow exercises the real binary inside an isolated network namespace before replacing the old checkers.

Release CI retrieves the three official CycloneDX resources using curl with a pinned revision and expected SHA-256 digests, then validates the exact 11-document inventory with Rust. No Python schema environment remains.
