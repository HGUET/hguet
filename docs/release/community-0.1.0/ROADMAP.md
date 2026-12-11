# Community Edition development roadmap

**Reviewed 2026-12-07 against [e217397](https://github.com/HGUET/hguet/commit/e217397a582f692053e9ae253d678db59615aba8). Unreleased 0.1.0-alpha.1.**

Mission: the strongest practical free, local-first Rust analytical engine for Solana, with inspectable evidence and reusable interfaces. No HGUET backend, signing, telemetry, proprietary analytical tiers or Python tooling. Work in main with scoped commits. No tag or publication before owner approval.

Status vocabulary: **Implemented** = exists in source; **Partial** = a bounded implementation exists but scope is incomplete; **Open** = remaining work or unverified gate. None implies release qualification.

## Where we are

| Workstream | Source status | Remaining |
| --- | --- | --- |
| Scope / signer retirement | Implemented | Requalify retained no-signing invariants |
| Rust-only cutover | Implemented | Empty migration inventory; confirm strict exact-source gate and every independent graph |
| Crypto | Implemented | Product pins ed25519-dalek 3.0.0 and curve25519-dalek 5.1.0; retain strict regressions; independent runtime audit separate |
| Reusable analysis | Partial | OfflineAnalysis and typed reports exist in hguet library; dedicated crate, typed errors and stable API pending |
| Evidence and graphs | Partial | Offline evidence, asset/authority graphs and unified correlations exist; broader provenance and bounded replay pending |
| Historical / simulation / CPI | Partial | Native/token comparison and CPI links exist; wider identity, fee, rollback and coverage validation pending |
| Multi-source / deployment | Partial | Historical comparison and captured Loader-v3 inspection exist; authenticated provenance, PDA validation and live collection pending |
| DeFi | Partial | Pinned Orca and archived Jupiter v6 layouts exist; real corpus/runtime validation pending |
| Structural diff | Open | Existing positional diff is not semantic alignment |
| Mainnet corpus | Open | 4 of 100 target cases committed (SOL, SPL Token, failed v1, Token-2022 v0 CPI); Devnet fixture is not mainnet coverage |
| Distribution | Partial | Candidate packaging exists; current evidence, Windows 11 consumer and independent review remain open |
| Public preview | Open | No public release or stable SDK |

## Runtime audit follow-up

Concurrent commit [efab6ee](https://github.com/HGUET/hguet/commit/efab6eed76633637f29f749809eaaa6c28dc78a5) preserves independent audit outputs on failure and records an upstream LiteSVM comparison. Review the [dependency findings](../../../testing/rust-runtime/DEPENDENCIES.md) before choosing an oracle upgrade; logging improvements do not close the gate.
The [separately locked SDK wire job](../../../testing/rust-sdk/README.md) retains the 120 cases and their original bytes and outcomes. It removes the SDK-only check’s dependency on the execution runtime, but does not close P0: the existing SDK/LiteSVM job, strict execution-graph audit, and Agave qualification remain mandatory.
The same audited SDK workspace now also drives exact regeneration of 227 authored and regression scenarios in the general Rust checks and benchmark. This does not qualify execution or rollback.

## Prioritized execution

| Priority | Deliverable | Acceptance / exit criteria |
| --- | --- | --- |
| P0 — Restore exact-source confidence | Inspect current failures; resolve runtime dependency graph; preserve product crypto and no-Python checks | Locked fmt, Clippy, tests, audit and independent oracle pass; no advisory suppression, no hand-edited locks, no oracle substitution by HGUET |
| P1 — Mainnet evidence corpus | Collect and review cases, starting with SOL/SPL/Token-2022, failed transactions, Orca and Jupiter | 100 distinct target cases with signature, slot, wire/hash, source/capture metadata and independently derived expected properties; replay offline; report gaps by category |
| P2 — Correctness before breadth | Improve token/CPI, asset and authority correlations from P1 failures; strengthen source and temporal boundaries | Exact integers, no double count, missing vs zero, failed vs successful observations, malformed/conflicting cases; regression fixtures for each defect |
| P3 — Intelligence integration | Stabilize one facade; define typed errors and budgets; incrementally extract pure semantics if useful; integrate advanced reports into explicit CLI/export contracts | Independent Rust consumer, one inventory, no hidden network, CLI compatibility and separately versioned experimental schemas; no duplicated semantics |
| P4 — Advanced analysis | Structural instruction diff; deployment PDA/linkage and broader decoder registry; expand DeFi only on verified layouts | Deterministic alignment including duplicates; independent fixtures; no code identity or execution claims beyond evidence |
| P5 — Release qualification | Full fuzz/performance, dependency/notice review, distribution and consumer smoke; documentation and independent review | All applicable [release gates](RELEASE_GATES.md) pass on exact candidate source; raw evidence and hashes reviewed; Windows 11 and Linux x64; owner approval |

P0 and corpus design/collection can proceed independently. Do not wait for a crate rename to collect evidence. Prioritize a small, well-proven end-to-end investigation over many unsupported program names.

## Release decision

Alpha is a bounded developer preview, not production signing protection. Publish only after P0, applicable P1–P5 acceptance and owner approval; incomplete advanced functionality can be explicitly excluded from the alpha contract if its absence and test impact are documented and approved. No calendar date or performance claim is committed without evidence. The 100-case target is coverage-oriented, not statistical accuracy.

Track the exact source SHA, lockfiles, independent fixture revision, case IDs, raw test/fuzz/performance results and candidate artifact hashes. Prior green runs do not qualify later changes.

## After alpha

Broaden reviewed program coverage, improve performance with comparable raw measurements, evolve API/contract stability and build a separate local Professional Desktop for visual graphs, workspaces, batch analysis and reporting. The free engine remains complete; no desktop or commercial licensing mechanism is required for 0.1.0.

[Product vision](../../PRODUCT.md) · [Implemented architecture](../../architecture/current.md) · [Evidence design](../../architecture/evidence.md) · [Corpus plan](../../MAINNET_CORPUS.md) · [Rust-only plan](RUST_ONLY.md) · [Release gates](RELEASE_GATES.md)
