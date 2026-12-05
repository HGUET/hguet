# Independent native Rust runtime migration

> **Transition status:** this workspace is not full release qualification. See the [engineering baseline](../../docs/release/community-0.1.0/ALPHA_CANDIDATE.md) for the observed formatting and dependency-audit failures. Keep the existing driver until retained cases pass.

Development-only workspace, independent from the product and fuzz dependency graphs. LiteSVM 0.15.2 matches the backend family of Solders 0.29.0; Solana message/transaction 4.x supports legacy, v0 and v1. Wincode is required for v1 wire roundtrips. No shipping dependency on signing or runtime packages.

The exact Cargo-generated lockfile is committed. All regular runs require --locked. Bootstrap results are not locked-source acceptance. Audit the separate graph, and verify exact case identities and semantic outcomes against the existing independent Python driver before replacing it. The native suite includes 120 deterministic SDK cases (40 valid, 80 malformed) and 15 local execution cases. It is not the complete former runtime matrix; keep the existing legacy driver active until all required properties are replaced. Test keys are ephemeral or deterministic test-only, never used against a live cluster. Network namespace isolation is mandatory.

Use cargo test --locked --manifest-path testing/rust-runtime/Cargo.toml and the native-runtime workflow. The suite validates actual CLI responses; INCOMPLETE/FAIL never qualifies as PASS. SDK cases preserve wire evidence for comparison, including the seed and original bytes.

The initial resolver selected Agave 4.2.2, whose ExecutionRecord is incompatible with LiteSVM 0.15.2. Both upstream lockfiles (Solders tag 0.29.0, LiteSVM tag v0.15.2) use Agave 4.1.2. The internal runtime crates are explicitly constrained to that version; no patch or fork of LiteSVM and no relaxation of the test oracle. Wincode is pinned to 0.5.5. The production graph is unaffected.

The native matrix now includes all 13 mandatory core runtime case IDs plus both atomic rollback case IDs. SPL Token account state uses official SDK Pack/Unpack; Token-2022 fee setup executes real initialization and checks withheld fee and rollback. ALT execution checks actual recipient delta separately from offline unresolved addresses. These ports are unqualified until compile, execution, exact evidence comparison and dependency review pass. Extension, ALT lifecycle and preview suites remain separate.

The separate `authority-runtime` command now covers all seven original case IDs: four actual state transitions (delegate/revoke, freeze/thaw, mint authority removal, close empty account), two declaration comparisons (unknown control scope and ordered approvals), and versioned error responses. Each actual CLI response uses stdin and is checked against the original authority/programs JSON Schemas by the separate native validator. The execution cases inspect and execute the same SDK-signed bytes. Both binaries are required in the isolated network namespace; their hashes are recorded. The source port is complete, but qualification of all seven cases and the independent dependency graph remains open. Do not remove the Python authority driver until the native results are confirmed.

See [dependency findings](DEPENDENCIES.md) for the actual isolated graph blockers.

The `token2022-extensions` suite ports all four original groups: permanent delegate, transfer-hook configuration (not hook CPI), fee harvest/withdraw/update lifecycle, and nontransferable rejection. It compares actual local state before/after rejection and actual offline `report` declarations using the same SDK-signed bytes. Source parity is not execution qualification; retain the Python oracle until confirmed.
