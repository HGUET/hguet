# Release gates — Community preview

**OPEN. No public release, tag, or package publication is authorized.** Accepted source SHA, toolchain, lockfiles, fixtures and artifact hashes must match the candidate. A green check on a prior commit is not qualification of new source.

| Gate | Required evidence |
| --- | --- |
| Scope / architecture | No proprietary service dependency; decision on legacy signer; retained properties mapped to tests |
| Rust-only | Zero project-owned Python sources, requirements and Python/pip invocations; strict no-python gate; independent replacements validated |
| Build quality | Locked builds, tests, fmt and strict Clippy for applicable workspaces; unchanged locks |
| Contracts | Versioned schemas, local references, actual CLI success/error/exit-code parity, negative tests, no authorization |
| Offline boundary | No hidden network, keys/signing/broadcast, bounded inputs, explicit opt-in RPC |
| Independent runtime | Exact SDK differential, LiteSVM and applicable Agave IDs/outcomes; missing, skipped or duplicate required cases cannot pass |
| Analytical validation | Reviewed corpus and supported-program matrix, source/claim integrity, documented gaps, no false certainty |
| Fuzz / performance | Bounded ASan runs and actual raw timing/RSS samples with denominators and environment; no synthetic detection claims |
| Supply chain | RustSec, source/license checks for applicable independent graphs, SBOM schema validation, reviewed notices |
| Distribution | Exact package hashes, verified provenance, reproducibility, Linux x64 and Windows smoke plus separate Windows 11 consumer test |
| Documentation | Current commands, scope, privacy, error semantics and install instructions; no planned feature presented as available |
| Independent review | External review status and unresolved findings explicitly recorded and accepted by owner; no invented certification |
| Publication | Owner approves exact scope, SHA and artifacts |

Standalone signer process and OS launcher were retired from source; OS isolation and replay-journal acceptance are no longer product gates for that removed process. The transitional in-process refusal, no-signing guard, retained analysis contracts and benchmark properties remain mandatory until their reviewed migration. Qualify the exact new source and single-binary distribution.

[Engineering baseline](ALPHA_CANDIDATE.md) records the observed starting point, not current qualification. [Roadmap](ROADMAP.md) defines intended deliverables.
