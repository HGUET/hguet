# Legacy runtime acceptance — transitional

Existing Python/Solders driver remains mandatory until native replacements are compiled, executed and compared against exact required case IDs and semantic properties. It is not the target architecture. Do not add new Python cases; extend the independent Rust harness and preserve equivalent verification.

Pinned requirements and [runtime-ci workflow](../../.github/workflows/runtime-ci.yml) define the current executable procedure. It covers actual LiteSVM, SDK differential, rollback, Token-2022, ALT, report and demo comparisons. Run inside an isolated Linux network namespace. Acceptance fails on missing, duplicate or unexpected cases; an incomplete run never qualifies. Public read-only historical checks are separate.

[Native Rust harness](../rust-runtime/README.md) · [Migration plan](../../docs/release/community-0.1.0/RUST_ONLY.md) · [Release gates](../../docs/release/community-0.1.0/RELEASE_GATES.md)
