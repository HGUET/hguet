# Product roadmap

Community Edition is free, open-source and local-first. No HGUET server or remote license enforcement. Professional Desktop is a future separate commercial product using the same engine, not a prerequisite for Community. Only main; no publication until owner approval.

| Priority | Deliverable | Acceptance |
| --- | --- | --- |
| 1 | Local-only consolidation | No proprietary service code or dependency; locked builds; offline/refusal contracts; current docs |
| 2 | Rust-only tooling and tests | Port all Python test runners, generators, runtime/SDK checks, packaging and audit tooling to Rust; no Python or pip in active source or CI; preserve independent evidence and all acceptance properties |
| 3 | Intelligence API and report identity | Separate reusable API, consistent transaction hash and signature state, versioned schemas and regression tests |
| 4 | Real-world mainnet corpus | 100 independently attributed examples as a target; actual results, conflicts and missing coverage |
| 5 | Program intelligence | Loader-v3 metadata and allocated payload digest; verified owner/PDA/linkage, explicit RPC snapshots, local comparisons; no maliciousness oracle |
| 6 | Source-aware evidence | Operator-selected providers, origin grouping, freshness, disagreement/retraction handling; no agreement-as-proof or safety score |
| 7 | Developer experience | Clear CLI, Rust API, typed TypeScript wrapper, tested examples and portable distribution |
| 8 | Community preview | Current exact-source qualification, Windows 11 consumer test, license review, external review, owner approval |
| Later | Professional Desktop | Local visual workspace, investigation graph, batch analysis, case files and professional reports; standalone commercial licensing design |

Program observation, conservative origin comparison and provenance-aware incident correlation are useful design ideas. Implement independently against public specs with bounded local inputs and tests. Do not introduce paid remote services, centralized storage or background ingestion infrastructure. ProgramData payload hash includes allocated padding; it is not proof of executable identity or safety. No claim of live program intelligence until integrated and tested.

[Rust-only migration](RUST_ONLY.md) is a release blocker, not a feature flag. No new Python code.
