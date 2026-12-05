# Signer retirement — Phase 0 implementation map

## Product decision

Community is transaction intelligence, not a wallet or signing gateway. Retire the standalone refusal-only signer subsystem rather than port its process machinery to Rust. Retain the analytical properties of signature, signed intent and restrictive policy checks. This is a staged retirement plan: the current implementation and its gates remain active until actual removal is verified.

The term "signer" also describes Solana transaction required signers and token authority. These are essential analytical concepts and must not be deleted mechanically.

## Stage A — standalone process retired in source

The isolation executable and module, process-specific schema, 13 launcher/test Python scripts, forced-live probe, OS-specific CI steps and obsolete isolation design documents are removed. Distribution builds and binary compatibility checks now target the CLI alone. The migration inventory contains 30 Python files and two requirements manifests. Production and fuzz Cargo graphs are unchanged because the temporary in-process refusal library remains. Existing CLI refusal schema, preflight command, benchmark properties and analytical checks remain active. Exact-source build, contract, benchmark and packaging qualification is required; source removal is not a test result.

## Reviewed dependency map

| Area | Retire / preserve |
| --- | --- |
| Root Cargo.toml, Cargo.lock, crates/hguet-signer, CLI Cargo.toml | Retire crate and CLI dependency; regenerate lock with Cargo |
| CLI main.rs | Retire signer-preflight command, its option validation, execution function and dispatch; preserve inspect/check and explicit offline/RPC constraints |
| hguet-core intent verification, intent_scope, source_limits, token_limits | Preserve exact-message binding, issuer pin, time/network, mint/source caps and unknowns |
| hguet-rpc signing_boundary.rs, CLI lib.rs and report_v2.rs | Preserve existing read-only analytical contract and unconditional no-authorization fields |
| protocol/v1 signer-agent-request and signer-refusal schemas | Retire process-specific schemas; preserve payment-intent, signed-payment-intent, security-verdict and signing-boundary |
| scripts/check_isolated_signer.py, check_protected_signer*.py, check_signer_*.py, run_signer_*.py | Retire 13 process-specific scripts and OS sandbox/admission/journal checks after caller removal |
| scripts/build_release.py, package_candidate.py, check_binary_dependencies.py | Remove standalone isolation binary from build/package/dependency inventories; preserve CLI provenance, hashes and consumer checks |
| rust-ci.yml | Remove retired process and preflight steps; preserve locked build, parser/crypto/intent/policy tests and local-only controls |
| native-validation.yml, tools/validation/src/{contracts,reports,main,signing_guard}.rs | Remove retired schemas, refusal-file and CLI preflight checks; keep real analysis checks, forged-approval rejection and project-wide no-signing/no-broadcast tripwire |
| dev_tools.rs, dev_tools/require_live.rs, dev_tools/phase_checks.rs | Remove signer-only version/forced-live entries and module only after verifying no other retained mandatory checks rely on them |
| testing/runner/run_benchmark.py, testing/tests/test_framework.py | Remove signer_preflight subprocess/property only; preserve gate_blocks and signing_boundary_confirmation from actual retained analysis, with explicit denominator changes and regression tests |
| testing/rust-migration-remaining.txt | Remove precisely retired scripts from migration inventory with the code change |
| Documentation, fixtures and catalogue | Remove retired command/specification references; keep required-signer fixtures used by check, parser and token policy tests |

## Transfer of test properties

Before retirement, verify existing core/RPC/CLI tests or add independent retained checks for each property:

- Signed intent verifies only with independently pinned issuer, exact message, correct network and time; invalid/expired/mismatched intent does not verify.
- Mutated original wire or invalid transaction signatures are not accepted as authenticated original content.
- Missing intent, unresolved accounts, insufficient coverage and provider claims never become signing authorization.
- Retained JSON contracts cannot express signing approval through valid emitted reports; forged approval fields fail contract checks.
- Offline inspect/check do not call RPC; explicit network use remains bounded and selected by operator.
- No key custody, signing or broadcasting code is introduced. Keep project-wide source checks and negative tests; remove only signer-crate-specific allowlist and network restrictions for the deleted crate.

The pure signing-boundary model is used directly by the main analysis pipeline, so it remains in this phase even though its name is inherited. Any later renaming or semantic change requires explicit report versioning and compatibility review.

## Implementation order

1. Establish retained contract/test parity and fix the current native runtime gate.
2. Remove standalone command/process, package payload and callers together, including retired schemas and their validators. Update benchmark properties and denominators; retain analytical fixtures.
3. Reconcile Cargo manifests/locks with the pinned toolchain and migration inventory. Remove only obsolete docs and scripts. Run full-text reference checks distinguishing retired identifiers from ordinary transaction signer concepts.
4. Verify locked build, fmt, Clippy, workspace tests, contract validator, no-signing guard, benchmark, local-only tests, independent runtime, supply chain and package consumers. Do not waive failed or missing checks.
5. Update current architecture and release gates to reflect actual verified removal.

The standalone process removal reduces the intended shipped Linux binary set to one and removes 13 of 43 Python sources. Four-crate production workspace remains a target for Stage B. Measure and qualify the exact lock graph and retained properties after implementation.

[Current architecture](current.md) · [Target architecture](target.md) · [Roadmap](../release/community-0.1.0/ROADMAP.md)
