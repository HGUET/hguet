# Independent native Rust runtime migration

Development-only workspace, independent from product and fuzz dependency graphs. LiteSVM 0.15.2 and Solana SDK support legacy, v0 and v1; Wincode 0.5.5 handles wire roundtrips. The pinned Agave 4.1.2 graph avoids the known 4.2.2 ExecutionRecord incompatibility. No shipping dependency on signing or runtime packages. Test keys are ephemeral or deterministic test-only, never used against a live cluster.

All regular runs require the committed Cargo lockfile, strict formatting, Clippy, tests and independent network-isolated execution. Missing, duplicate, unexpected, incomplete or failed cases cannot pass. The original signed bytes are sent to the real CLI and executed where required; the CLI is not its own runtime oracle. The separate native JSON Schema validator resolves only local resources.

## Active native inventory

| Suite | Case groups | Status |
| --- | ---: | --- |
| SDK Differential | 120 | Native execution passed; legacy comparison remains pending parity review |
| Core Runtime and rollback | 15 | Native execution passed; legacy comparison remains pending parity review |
| Authority Preview | 7 | Native-only |
| Token-2022 Extensions | 4 | Native-only |
| ALT Lifecycle | 2 | Native-only |
| Flow Preview | 8 | Native-only |
| Programs Preview | 10 | Native-only |
| Diff Preview | 10 | Native-only |
| HTML/Report Preview | 7 | Port implemented; execution qualification pending |
| Lab Preview | 7 | Port implemented; execution qualification pending |

The first five native-only suites passed together in the independent SDK/LiteSVM execution step at [2d050d7](https://github.com/HGUET/hguet/actions/runs/47509850290), after locked graph verification, build and Clippy. Diff passed at [e4b6e16](https://github.com/HGUET/hguet/actions/runs/47510277859). Their redundant Python drivers are retired. Native workflow now runs on every main push and pull request. This is a functional migration, not release qualification or a dependency audit pass.

Run cargo test --locked --manifest-path testing/rust-runtime/Cargo.toml. The native-runtime workflow specifies isolated suite commands and records fresh evidence. See [dependency findings](DEPENDENCIES.md) for the unresolved strict audit gate. No advisory exemptions or production dependency changes.

Core/Differential parity review: native comparisons now preserve the legacy Base64-file check (and compare its analysis against binary input), the checked-in v1 fixture SDK roundtrip, the original stdin differential path, and the explicit rejected SPL destination amount check. The deterministic corpus retains the original seed, key derivation, exact 40 valid and 80 malformed case IDs, instruction/account expectations and error contracts. Core rollback retains both exact instruction error codes and state checks. The new parity corrections require exact-source native execution before the remaining legacy core/differential drivers are retired.
