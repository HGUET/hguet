# Independent Rust validation workspace

This is a non-shipping workspace. It does not modify the product or fuzz Cargo graph. JSON Schema is validated with the pinned Rust jsonschema crate, default features disabled (no HTTP/file retrieval). YAML uses yaml-rust2; the workflow check is syntax/shape validation, not a complete GitHub Actions semantic validator. Official CycloneDX schema resources must be supplied locally from the pinned revision.

Bootstrap: the native-validation workflow generates a proposed lockfile only when absent and uploads it, along with source and hashes. The bootstrap run is not locked-source acceptance. Once the lockfile is reviewed and committed, all regular commands must use --locked. No old checker is removed until the native replacements pass and the new development-only dependency graph is reviewed.

Commands after lock acceptance:
```sh
cargo test --locked --manifest-path tools/validation/Cargo.toml
cargo run --locked --manifest-path tools/validation/Cargo.toml -- contracts
cargo run --locked --manifest-path tools/validation/Cargo.toml -- workflows
cargo run --locked --manifest-path tools/validation/Cargo.toml -- sbom EVIDENCE SCHEMAS
```
