# Rust-only migration — retained scope first

**Incomplete.** No new Python code, dependencies or Python/pip invocations. Shell and PowerShell remain allowed for OS-specific orchestration. The goal is zero project-owned Python in retained product and development infrastructure, not mechanical porting of obsolete subsystems.

## Phase 0 prerequisite

The [signer retirement](../../architecture/signer-scope.md) removed the standalone launcher, sandbox, admission, journal scripts, refusal command and crate in source; do not port them. Keep tests for all retained analytical and no-authorization properties. Remove only tests uniquely tied to an explicitly retired feature; update inventory, contracts, documentation, package manifests and workflows consistently.

## Current inventory

The committed [remaining inventory](../../../testing/rust-migration-remaining.txt) now lists 24 Python sources and two requirements files after standalone process retirement and six validated runtime driver replacements (43 Python sources at the review baseline). Migration guard forbids growth and unrecorded deletion; strict no-python intentionally fails. No Python compatibility layer or embedded interpreter.

## Work packages

1. Native foundation: dev_tools, seed materialization, version/boundary checks, catalogue, performance runner and local distribution checks exist in source. Preserve actual behavior, raw samples and watchdog/failure semantics.
2. Independent runtime: 120 differential and 15 core case IDs pass in native execution; parity review remains before retiring their legacy callers. Authority, Token-2022 Extensions, ALT Lifecycle, Flow and Programs Preview (31 case groups) are native-only after locked build, Clippy and isolated execution passed. Diff (10 groups) is native-only after locked build, Clippy and isolated execution passed. HTML/Report Preview (7 groups) is ported in source. Lab Preview (7 groups) is ported in source. Finish runtime error and core/differential parity review; verify exact IDs and independent properties before switching callers. The strict dependency audit remains a separate unresolved release gate.
3. Historical/Agave: port public read-only smoke and local validator without weakening production HTTPS/genesis boundaries. Keep exact numeric values, independent expectations and explicit unavailable results.
4. Contracts/benchmark: separate native validation workspace is present; finish scenario generator, mocks, scorer and framework. Preserve property denominators and retained negative cases.
5. Release tooling: migrate retained packaging, binary dependency and supply-chain scripts; preserve exact hashes, pinned local schemas, licensing, provenance and reproducibility.
6. Qualify signer retirement: CLI and crate removed; benchmark report v3 and native contract checks replace the obsolete refusal subprocess. Confirm locked builds and current tests.
7. Final acceptance: all retained callers switched, inventories reconciled, no Python/pip active, strict gate and locked independent suites pass.

## Current blockers

See [engineering baseline](ALPHA_CANDIDATE.md). Formatting corrections after signer removal are committed. The independent graph's actual advisories and parent chains are documented in [dependency findings](../../../testing/rust-runtime/DEPENDENCIES.md). Resolve them without weakening the oracle or audit gate. Prior runtime success is not a current supply-chain pass.

## Verification rules

Separate production, fuzz, native-runtime and native-validation Cargo graphs; no test-only signing/runtime dependency in installed analysis. Use Cargo-generated locks. Preserve independent oracles, exact case identities and semantic assertions, including failure/skip behavior. Local schema resolution must not fetch remote references. Compare actual CLI output, not a mock replacement.

No historical migration artifacts need remain in source after completion; exact accepted current evidence is still mandatory. See [release gates](RELEASE_GATES.md).
