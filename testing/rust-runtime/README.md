# Independent native Rust runtime migration

Development-only workspace, independent from the product and fuzz dependency graphs. LiteSVM 0.15.2 matches the backend family of Solders 0.29.0; Solana message/transaction 4.x supports legacy, v0 and v1. Wincode is required for v1 wire roundtrips. No shipping dependency on signing or runtime packages.

Bootstrap is NOT acceptance. Cargo generates a proposed lockfile, which must be reviewed and committed before regular locked execution. Audit the separate graph, and verify exact case identities and semantic outcomes against the existing independent Python driver before replacing it. The native suite includes 120 deterministic SDK cases (40 valid, 80 malformed) and seven initial local execution cases. It is not the complete former runtime matrix; keep the existing legacy driver active until all required properties are replaced. Test keys are ephemeral or deterministic test-only, never used against a live cluster. Network namespace isolation is mandatory.

After lock acceptance, use cargo test --locked --manifest-path testing/rust-runtime/Cargo.toml and the native-runtime workflow. The suite validates actual CLI responses; INCOMPLETE/FAIL never qualifies as PASS. SDK cases preserve wire evidence for comparison, including the seed and original bytes.
