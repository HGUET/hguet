# Ed25519 migration — accepted

RUSTSEC-2026-0620: upgrade ed25519-dalek to 3.0.0 and resolve curve25519-dalek 5.1.0 in both lockfiles. Do not ignore the advisory or enable legacy_compatibility. Production verification remains verify_strict and rejects weak public keys. No change to wire encoding, signed message bytes, or domain separation.

The original candidate required recovery and validation of Cargo-generated lockfiles before locked CI, RustSec, SDK/runtime, fuzz, PQ and performance reruns; that migration acceptance is now complete. This does not constitute a product release. The temporary resolver job must not be used as evidence of a locked release build from the original commit. No production key or network transaction is used. RFC 8032 test vector independently checks public signature verification, altered message/signature, noncanonical scalar and weak key rejection.

Previous remediation run 46548915917 passed license/source policy and all 13 BOM collector checks but still failed RustSec. Full Runtime, PQ and performance passed on 4ae50a2 separately. No release gate waived.

## Resolver evidence (2026-12-01)

- Source: `60b53b014699d56f2e60e1a55d4fa1e382dc2805`, run [46552546743](https://github.com/HGUET/hguet/actions/runs/46552546743), artifact [15442175869](https://github.com/HGUET/hguet/actions/runs/46552546743/artifacts/15442175869).
- ZIP SHA-256 `908ddc20e9f317cea51093f84babd8bcf1ba418810ee9b24660f1b891df81dd5`; 12/12 manifest entries verified. 317 passed, 0 failed, 6 ignored; release RFC 8032 test, strict Clippy and formatting passed.
- Recovered Cargo.lock SHA-256 `c472b5662b19456171a2d4289735d99aa968c6db5be8f74020febec740386bf6`, Git blob `94445affb5948f5a7b909d49afe2ebb05378a858`.
- Recovered fuzz/Cargo.lock SHA-256 `9980b1cc7a71d6a6a0ddefb807b6f4f12ac8d731284c4487a9e9e30041f85fde`, Git blob `4b16a6965933dab2c6cb828bb1c002f928145488`.
- Both graphs resolve only ed25519-dalek 3.0.0 and curve25519-dalek 5.1.0; neither enables legacy_compatibility. Source dependencies are crates.io only. No advisory exception added.

The committed candidate recovered those exact blobs. Resolver evidence is historical and not final candidate evidence.

## Final acceptance — 2026-12-02

Exact accepted source `3f4b369860ecd55636aa1b87356ec0b2e2ba30e4`. All eight workflows concluded success on that SHA; all eight ZIP digests matched GitHub metadata; all 1,546 internal manifest entries verified with no unexpected files. Source identifiers matched. main was fast-forwarded from 4ae50a2 to the tested commit on 2026-12-02, without force or a new merge commit. Documentation following that commit records the evidence, not a new binary qualification.

| Workflow | Run | Artifact | Verified files | ZIP SHA-256 |
| --- | --- | --- | ---: | --- |
| Locked crypto | [46554178505](https://github.com/HGUET/hguet/actions/runs/46554178505) | [15443080711](https://github.com/HGUET/hguet/actions/runs/46554178505/artifacts/15443080711) | 10 | `02b9d9a20bfd2c50cab6425f2a6dc7267ee1b1d33e349420a9697423e6a3090d` |
| Supply chain | [46554178542](https://github.com/HGUET/hguet/actions/runs/46554178542) | [15443325419](https://github.com/HGUET/hguet/actions/runs/46554178542/artifacts/15443325419) | 68 | `e3646a578fd8bbffc5cd66ff045c5b491319c585cb6cd9d2cadb12d21dcab7a8` |
| Performance | [46554178552](https://github.com/HGUET/hguet/actions/runs/46554178552) | [15442946868](https://github.com/HGUET/hguet/actions/runs/46554178552/artifacts/15442946868) | 135 | `b00d7937aab0c34ce6f768fa938c85b0289b5d861b3fac039716c9c44d282f58` |
| LiteSVM | [46554178606](https://github.com/HGUET/hguet/actions/runs/46554178606) | [15443006523](https://github.com/HGUET/hguet/actions/runs/46554178606/artifacts/15443006523) | 506 | `3bb00c590a05f9d64e1f71e040b30dcf3dc6d6843912a720771318634fbe7744` |
| Agave | [46554178499](https://github.com/HGUET/hguet/actions/runs/46554178499) | [15442592111](https://github.com/HGUET/hguet/actions/runs/46554178499/artifacts/15442592111) | 12 | `58bde8e03d7452dfc009d3196cdbbbfa3714b5b3dc5022173901b6e14631e0e7` |
| ASan fuzz | [46554178647](https://github.com/HGUET/hguet/actions/runs/46554178647) | [15442598115](https://github.com/HGUET/hguet/actions/runs/46554178647/artifacts/15442598115) | 804 | `1d61efeac195a1a8a6006bc367a87d8496585faf6dc2d985c4c654812c5911ec` |
| PQ | [46554178764](https://github.com/HGUET/hguet/actions/runs/46554178764) | [15443180456](https://github.com/HGUET/hguet/actions/runs/46554178764/artifacts/15443180456) | 5 | `e58bd224c79bd6785f20836f55cc50943cc552b1b99a424af75a4969a978aba1` |
| Devnet history | [46554178586](https://github.com/HGUET/hguet/actions/runs/46554178586) | [15442721620](https://github.com/HGUET/hguet/actions/runs/46554178586/artifacts/15442721620) | 6 | `0e67d0346292272a21491fddfddda38c39a74f07c94ece6f0c64461dd47b4245` |

Locked tests: 317 passed, 0 failed, 6 ignored; independent RFC 8032 release test passed, format and strict Clippy passed. Both lockfiles match resolver artifact hashes exactly. RustSec: zero vulnerabilities and warnings in both graphs, no ignores, 47/47 checks PASS, 13 source BOMs. Fuzz: 500,000 wire executions (34 s, cov 1553, ft 2856, RSS 497 MiB), 500,000 reports (534 s, cov 3772, ft 8229, RSS 556 MiB); no sanitizer/panic errors found in logs. LiteSVM main comparisons 13/13, phase acceptance 12/12, Agave 3/3, PQ selected tests 6/6; Devnet single-provider smoke PASS (no independent ledger proof). Synthetic security benchmark 227/227 expected outcomes, but gate_blocks tested only 73/227, and 17 signing-boundary cases NOT_TESTED; independent reviewers pending, mock Cloud not product evidence. Performance 64/64 rows and raw percentiles/throughput/RSS recalculated; see [PERFORMANCE.md](PERFORMANCE.md). No performance regression threshold or dedicated-host causal test. No release authorized. Remaining gates include independent review, broader historical corpus, license notice review, full SBOM schema validation, binary provenance/attestation and clean-host packaging.
