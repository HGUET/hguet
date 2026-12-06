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

## Native security benchmark

The independent benchmark scorer and runner execute the real CLI and validate its verdict, signing-boundary schema and input bindings. The 227 authored scenarios cover the original 60 and 167 regression cases, generated independently by the native SDK fixture builder. The old Python framework, mock, crypto helper, generator, runner and requirements are retired after exact full-corpus regeneration, score/metrics parity and negative framework controls passed.

- `benchmark-run BINARY OUT SUITE SUBSET` writes incremental JSON, autonomous HTML and raw subprocess evidence. Suite is main, regression or all; subset is all or smoke. Output must be a fresh directory. Phase acceptance runs it in a fresh loopback-only namespace.
- `benchmark-score SCENARIO RUN` validates individual score and response contracts.
- `benchmark-metrics ROWS` computes confusion matrix, precision/recall/F1 and explicit per-property evidence states.
- `benchmark-summary REPORT` prints the source-attributed summary.
- `policy-smoke VALID DENY NO_RPC` checks hard policy DENY and no external RPC disclosure.

The validation suite passed 32 tests (including real maliciously optimistic stub, missing boundary, XFAIL/XPASS and malformed inspection) at [f21b551](https://github.com/HGUET/hguet/actions/runs/47600632850). All 227 score rows and aggregate metrics matched the previous runner at [f97f0ff](https://github.com/HGUET/hguet/actions/runs/47519820293). Current cutover qualification remains separate. Linux CI is the qualification target; Windows execution has not been qualified. No new dependencies.

`supply-chain OUT NEW_DB` is the native source dependency collector: exact pinned tool versions, fresh shared RustSec revision, strict audit and license/source checks, locked workspace/fuzz metadata, dependency trees, nine target-specific BOMs and before/after lock hashes. It resolves workspace members from locked Cargo metadata rather than parsing TOML. Both paths must be new and outside source. Linux-only orchestration uses GNU timeout; incremental status cannot pass before completion. Native collection passed all checks at [ec6ab99](https://github.com/HGUET/hguet/actions/runs/47653999141); both workflows now use Rust. No new dependencies.

`binary-compatibility DIST TARGET` ports the Linux numeric GLIBC 2.35 and dynamic imports gate and the Windows x86-64 PE ordinary/delay import inspection, including external Visual C++ runtime rejection. The PE parser checks bounded file-backed RVA ranges, descriptor termination and architecture. Synthetic malformed-input tests and actual release-build exact report comparison qualify the native replacement. Actual Linux and Windows reports matched exactly at [ec6ab99](https://github.com/HGUET/hguet/actions/runs/47653999150); the Python checker and pefile are retired. No new dependencies.

`crypto-graph EVIDENCE` replaces the embedded Python locked-crypto metadata assertion. It requires the exact two crypto package versions in both graphs, a corresponding unique resolve node and no legacy_compatibility feature. Negative tests cover old versions, missing nodes and forbidden features.

`reproducible-build OUT` requires clean tracked HEAD and exports the exact same commit into two distinct temporary source and target paths, uses committed locks, fixed commit time, Rust/C path remapping and MSVC reproducibility/static CRT flags, then stages only matching binaries and source-attributed BUILD-INFO. Mismatches preserve unverified diagnostics separately. The output must be new. `reproducible-parity LEGACY_DIST NATIVE_DIST` compares both actual binary hashes, checksum manifest and all build metadata on Linux and Windows before retiring the legacy builder. No new dependencies.

`candidate-create DIST SBOM TARGET SOURCE OUTPUT` verifies same-source reproduced binaries, all nine SBOM hashes and before/after lock hashes, compatibility, third-party inventory and the existing native notice generator. It writes deterministic stored ZIP32 (no compression; larger archive), strict local/central metadata, CRC and SHA-256 manifest. `candidate-extract PACKAGE OUT SOURCE` accepts only this bounded profile, rejects path aliases, links, duplicate and overlapping entries, and verifies all content/source before extraction. `candidate-extract-parity` compares the actual extracted file inventory and contents against the independent legacy extractor. Full binary, package and extraction parity and native consumer acceptance passed on Linux and Windows at [544a6d2](https://github.com/HGUET/hguet/actions/runs/47660189360). Legacy Python build/package/extract callers are retired; native-only exact-source qualification remains required. No new dependencies.
