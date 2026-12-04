# Rust-only development and test infrastructure

Decision: remove all project-owned Python code, Python dependencies and Python/pip CI invocations. Keep shell/PowerShell only for OS-specific orchestration. No Python compatibility layer or embedded interpreter. Work in main; no historical migration evidence retained after completion. Independent official SDK/runtime oracles, strict contracts, refusal and sandbox checks remain mandatory.

Current migration is incomplete. Native dev_tools replaces deterministic seed materialization, locked version verification and local-only guards. Native performance_runner replaces the Python timing orchestration and statistics tests. Existing core dependencies are reused; production manifests and locks are unchanged. The inventory in testing/rust-migration-remaining.txt lists 43 remaining Python files and 2 requirements files. The migration guard forbids inventory growth or unrecorded deletion; the strict no-python gate intentionally fails until the migration is complete.

## Work packages

1. Native tooling foundation: seed materialization, version and boundary guards, regression tests. Validate the same source fixture inventory and both lockfiles; test on hosted runners.
2. Independent test workspace: Rust Solana SDK and LiteSVM as test-only dependencies, outside the production Cargo graph. Port runtime acceptance, differential formats, token/ALT/rollback, local Agave and public read-only history. Keep exact case IDs, counts, expected outputs and failure/skip semantics. Compare independent oracle outcomes before removing legacy drivers.
3. Contracts and security benchmark: use a maintained Rust JSON Schema validator with local reference registry, no remote fetch; preserve catalogue and fixture consistency, 227-case generator/scorer semantics, malformed evidence tests, actual CLI integration and report denominators.
4. Signer system tests: port launcher, sandbox, admission, backend and protected journal tooling with real OS isolation tests. No unsafe degradation or skip-as-pass. No private keys in the installed application.
5. Native release engineering: performance runner/raw samples, binary inspection, supply chain, official CycloneDX schema verification, deterministic packaging, license inventory, archive path/hash validation and smoke. Use separate tooling dependencies so product remains small. Preserve full provenance and reproducibility.
6. Delete remaining Python files and requirements, remove every Python invocation, migrate documentation, run strict no-python gate plus complete exact-source CI. Verify all replaced properties; no public release before acceptance.

A work package is complete only after its Rust implementation passes tests and all callers switch; never simply delete coverage to make a language count zero. The current temporary Python acceptance runner is not the final architecture.

Performance uses the same four inputs, ten engine and six CLI operations, budgets, raw results, nearest-rank percentiles and separate GNU time RSS. CLI measurement now uses Rust process capture and a 20-minute overall watchdog in the isolated CI job, not Python per-invocation timeout; new timings are not directly comparable to old runner timings. A watchdog kill prevents PASS; preserve incomplete evidence. No earlier measurements are claimed as current.

Native license_notices generates the human-readable notice and JSON review record from package inventory and source BOMs. Its temporary caller is the not-yet-migrated packager; remove that caller when the native packager replaces it. Existing legal-review status remains REVIEW_REQUIRED.

Native catalogue checks preserve source, test, fixture, emission and explicit gap validation. Native distribution smoke runs the installed candidate, not a replacement CLI, from a clean profile with a bounded subprocess, and checks original-wire identity. Minimal Linux consumers and native Windows firewall smoke remain independent.

The phase-checks Rust command now orchestrates the current acceptance checks and writes incremental evidence, fails on missing/failed checks or a changed CLI hash, and preserves each log. Three temporary calls to existing Python checks remain until scenario, framework and benchmark migration.

Native validation workspace introduced under tools/validation, separate from product dependencies. It contains independent Draft 2020-12 contract checks, YAML workflow checks and Draft 7 official CycloneDX validation. The independent Cargo-generated lockfile is committed. Native contract, workflow, CLI report and signer preflight checks replace four Python files. RustSec reported zero findings for this graph; the development-only license policy explicitly permits MIT-0 only for borrow-or-share 0.2.4. Release distribution now uses the native official CycloneDX schema validator exclusively. The migration comparison matched every field of the 11-document validation reports. Schema downloads are pinned by revision and SHA-256, with local-only reference resolution. Product and fuzz dependency policies remain unchanged.

The native signing source tripwire uses regex already in the independent validation graph (direct dependency only; no new package versions). It preserves the exact signer dependency allowlist, denied APIs, and existing RPC literal allowlist; it is not proof of no signing. The native require-live probe preserves actual forced skip paths and refuses unexpected subprocess failure or timeout. It temporarily invokes the remaining legacy OS test drivers until their own native ports. No OS isolation check is removed.

The isolated testing/rust-runtime workspace begins the independent SDK/LiteSVM port: the same 120 deterministic differential case IDs plus seven initial actual execution cases. Bootstrap lock generation, build, comparison, and independent source/license/advisory review are mandatory before deleting any old driver. The production workspace remains unchanged.
