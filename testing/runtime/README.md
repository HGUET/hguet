# Remaining legacy runtime acceptance — transitional

The independent Rust workflow owns Authority Preview, Token-2022 Extensions, ALT Lifecycle, Flow Preview and Programs Preview. Their Python drivers were removed after all corresponding native case groups passed the locked build, strict Clippy and isolated execution step at 2d050d7. The separate native dependency audit remains mandatory and unresolved.

The remaining Python/Solders workflow covers core runtime, SDK differential, rollback, Diff, HTML and Lab comparisons until their retained properties are fully switched. Do not add new Python cases. Both workflows run on main pushes and pull requests; neither a skipped case nor an incomplete report is acceptable. Public read-only historical checks are separate.

[Native Rust harness](../rust-runtime/README.md) · [Migration plan](../../docs/release/community-0.1.0/RUST_ONLY.md) · [Release gates](../../docs/release/community-0.1.0/RELEASE_GATES.md)
