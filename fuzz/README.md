# Fuzzing

> Fuzzing is an independent development check of bounded input robustness, not a real-world detection or security certification. Record exact source, toolchain, execution counts, seeds and crashes.

Independent locked fuzz workspace; wire and reports targets. Run pinned cargo-fuzz workflow for current ASan evidence. The million-execution budget is 500,000 per target, not unique inputs or independent security certification. See .github/workflows/fuzz-smoke.yml for toolchain, seed, bounds and artifact retention.

Generate the deterministic seed corpus with `cargo run --locked -p hguet --example dev_tools -- seeds NEW_DIR`. Both target corpora and the manifest are produced without a separate interpreter.
