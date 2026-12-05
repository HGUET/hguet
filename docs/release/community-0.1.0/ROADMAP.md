# Community Edition development roadmap

Goal: a strong free Rust analytical engine for Solana, with evidence-aware output and a reusable API. Infrastructure serves analytical quality; it is not the product. Work in main with scoped commits; no tag or publication before owner approval. Phases describe planned work, not completed features.

| Phase | Deliverable | Exit criteria |
| --- | --- | --- |
| 0 — Scope and baseline | Native authority subset passed; signer removed from source; resolve independent test-graph advisories and qualify retained checks | Actual failures explained; retained/retired scope decided with caller/test inventory; no security regression |
| 1 — Rust-only | Port retained Python test/runtime/benchmark/release tooling; remove obsolete paths | Zero project-owned Python and pip invocations; locked independent test graphs; parity and explicit failure semantics |
| 2 — Intelligence API | Extract reusable library, typed report models, thin CLI, isolate RPC transport | Independent consumer, CLI/contract parity, deterministic offline analysis, no duplicated semantics |
| 3 — Evidence Engine | Typed source/claim links, unknowns, provenance, origin and conflict handling | Reference integrity, exact amounts, bounded replay, explicit gaps and disagreement |
| 4 — Mainnet corpus | 100 attributed public examples target, independent expected properties | Reproducible offline corpus and measured gaps; no fabricated fixtures or traffic accuracy claims |
| 5 — Advanced intelligence | Decoder registry, authority graph, asset reconciliation, structural diff, deployment observation | Corpus-driven semantics, negative and runtime tests, no double count or safety oracle |
| 6 — Developer experience | Public Rust API, tested integration examples, JSON/HTML, portable distribution | Documented versioning and compatibility; usable installation and examples; optional wrapper only if justified |
| 7 — Public preview | Current exact-source qualification, Windows 11/Linux, reviewed notices, external review, owner approval | All applicable release gates met; transparent known limits |

## Sequencing

The standalone signer is retired in source; do not port its former tooling. Preserve independent checks for every retained feature. Use behavior-preserving extraction commits before introducing new semantics. Corpus design can begin early; expectations must not be generated from the implementation under test. Prefer substantive analysis over new release machinery where both are not needed.

## Future Professional Desktop

Separate local application for visual graphs, investigation workspaces, batch processing, history and reporting. Reuse the same free intelligence engine; no mandatory HGUET backend or paid analytical algorithm. No desktop implementation or licensing mechanism is promised for 0.1.0.

[Product vision](../../PRODUCT.md) · [Target architecture](../../architecture/target.md) · [Evidence design](../../architecture/evidence.md) · [Corpus plan](../../MAINNET_CORPUS.md) · [Rust-only plan](RUST_ONLY.md) · [Release gates](RELEASE_GATES.md)
