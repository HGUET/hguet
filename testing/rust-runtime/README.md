# Independent native Rust runtime

Development-only workspace, independent from product and fuzz dependency graphs. LiteSVM 0.15.2 and Solana SDK support legacy, v0 and v1; Wincode 0.5.5 handles wire roundtrips. The pinned Agave 4.1.2 graph avoids the known 4.2.2 ExecutionRecord incompatibility. No shipping dependency on signing or runtime packages. Test keys are ephemeral or deterministic test-only, never used against a live cluster.

All regular runs require the committed Cargo lockfile, strict formatting, Clippy, tests and independent network-isolated execution. Missing, duplicate, unexpected, incomplete or failed cases cannot pass. The original signed bytes are sent to the real CLI and executed where required; the CLI is not its own runtime oracle. The separate native JSON Schema validator resolves only local resources.

| Suite | Required groups |
| --- | ---: |
| SDK Differential | 120 |
| Core Runtime and rollback | 15 |
| Authority Preview | 7 |
| Token-2022 Extensions | 4 |
| ALT Lifecycle | 2 |
| Flow Preview | 8 |
| Programs Preview | 10 |
| Diff Preview | 10 |
| HTML/Report Preview | 7 |
| Lab Preview | 7 |
| Total | 190 |

All 190 groups passed locked build, Clippy and isolated execution at [03995d9](https://github.com/HGUET/hguet/actions/runs/47514711221). The Python runtime directory has been removed. The native harness retains the exact case IDs, deterministic corpus seed, Base64/binary parity, v1 fixture roundtrip, original stdin differential path, local state and exact error checks. Historical and Agave checks use this runtime workspace. Benchmark generation uses the [separate SDK workspace](../rust-sdk/README.md); the runtime job retains its own regeneration check.

Run cargo test --locked --manifest-path testing/rust-runtime/Cargo.toml. The native-runtime workflow runs on every main push and pull request. The separate phase acceptance workflow retains workspace, catalogue, local-only, contracts, framework, benchmark and demo gates. See [dependency findings](DEPENDENCIES.md) for the unresolved strict audit gate. Functional acceptance is not release qualification. No advisory exemptions or production dependency changes.

The separate `public-history` binary reuses this locked SDK graph for the fixed, explicitly network-enabled Devnet smoke. It does not relax the isolated runtime executable's namespace guard. The native live comparison passed at [52f0b7d](https://github.com/HGUET/hguet/actions/runs/47518365339); the historical workflow is now Rust-only. The native binary is not shipped.

The separate `local-validator` binary implements the three real Agave comparisons. Its fixed HTTP loopback transport is test-only and guarded by a fresh network namespace before startup and each RPC call. All three native real-validator cases passed at [83d999d](https://github.com/HGUET/hguet/actions/runs/47518600245); the Python driver and Solders requirements are retired.

The independent `scenario-builder --check` reconstructs all 60 original authored cases (20 GOOD, 25 BAD, 15 UNKNOWN), including instructions, account ordering, deterministic SDK test signatures, ordered signed intent payload, policy and truth, then compares full JSON against the checked-in corpus. The wire builder supports legacy, v0 and v1 and negative signature modes. All 227 scenarios regenerated with exact JSON equality at [408d6e0](https://github.com/HGUET/hguet/actions/runs/47599715267). No new Cargo packages.

The native scenario builder additionally regenerates 103 parameterized regression cases: cap/coverage-gap ordering, unused and unresolved ALT roles, 511/512/513/800-byte debit prefixes, and aggregate source scope. Original scenario files are used only for the full JSON comparison. The 36 original fixed regression pairs and 28 coverage-extension cases are also implemented: v1 wire and resources, malformed wire, alternate encodings, cross-network intent/policy, signatures and aggregate debit. The `--check` gate requires all 227 original JSON values and exact suite inventories. Full regeneration and final RFC 8032 / signature and framework controls passed at [f21b551](https://github.com/HGUET/hguet/actions/runs/47600632901). The redundant Python generator and cryptographic helper are removed. The new `--write-out EMPTY_DIRECTORY` command writes a separate complete corpus and refuses to overwrite an existing one; its new test is pending CI.
