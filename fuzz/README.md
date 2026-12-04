# Fuzzing

Independent locked fuzz workspace; wire and reports targets. Run pinned cargo-fuzz workflow for current ASan evidence. The million-execution budget is 500,000 per target, not unique inputs or independent security certification. See .github/workflows/fuzz-smoke.yml for toolchain, seed, bounds and artifact retention.
