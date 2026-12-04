# Release gates — local-only candidate

All gates require current exact-source evidence. Prior qualification does not qualify this architecture. No tag or public package until explicit owner approval.

- Locked Rust build, tests, fmt and strict Clippy; both lockfiles unchanged; current local-only guard.
- Versioned JSON contracts, catalogue and scenario consistency; refusal-only; no hidden network; negative tests.
- SDK differential, actual LiteSVM and local Agave comparisons; documented program coverage; historical read-only corpus and explicit RPC limitations.
- Bounded ASan fuzzing, synthetic benchmark with tested/applicable denominators, raw performance samples and external reviewer status.
- RustSec, license/source checks, official CycloneDX schema, exact package hashes, same-host reproducible build and verified provenance.
- Linux consumer compatibility, Windows Server smoke and separately tested Windows 11 consumer; final notices reviewed.
- Current installation and limits, no invented guarantees or approval. Owner approves exact scope and artifacts.

Current status: pending fresh CI and manual review. Record only current results after inspection.
- Rust-only migration complete: zero Python sources or dependency manifests, no Python/pip invocation in active workflows or scripts; all replacement suites independently validated. See [RUST_ONLY.md](RUST_ONLY.md).
