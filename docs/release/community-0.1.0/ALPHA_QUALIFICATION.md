# 0.1.0-alpha.1 — automated qualification record

Date: 2026-12-02. Source: `fe8dbe63ff18e168b6b3991fecd937c753987d19`. Status: automated qualification PASS; public release NOT APPROVED. This records the tested source, not a new binary build from the documentation commit. No tag or release created.

## Verified artifacts

All nine workflows completed successfully on the same source. Downloaded all 15 GitHub wrappers and independently matched SHA-256 to GitHub API digests. ZIP CRC checks passed. Eleven internal manifests verified exact file coverage (2,106 entries, no missing or unexpected entries). The four reproduction/verification log archives have no internal manifest; their outer digests were verified. Source files and package metadata identify the candidate; Runtime source.txt repeats the identical SHA twice.

| Evidence | Run | Artifact | Outer SHA-256 | Manifest files |
| --- | --- | --- | --- | ---: |
| Runtime | [46886545309](https://github.com/HGUET/hguet/actions/runs/46886545309) | [15606372063](https://github.com/HGUET/hguet/actions/runs/46886545309/artifacts/15606372063) | `4c3f8b8095cc7c16c364199a997b1a8599ea8e5982824921d36e91baeb127e05` | 506 |
| Locked crypto | [46886545404](https://github.com/HGUET/hguet/actions/runs/46886545404) | [15608065568](https://github.com/HGUET/hguet/actions/runs/46886545404/artifacts/15608065568) | `207e97644f292926deefd0daf1cab394eec081d3ab28a305ec785fc37ee1ee3c` | 10 |
| Supply chain | [46886545272](https://github.com/HGUET/hguet/actions/runs/46886545272) | [15607671546](https://github.com/HGUET/hguet/actions/runs/46886545272/artifacts/15607671546) | `9b1bdd18d21c0f8a5a94bf5d959c1d59cda7e103b006495582fe2a401d03228d` | 68 |
| ASan fuzz | [46886545544](https://github.com/HGUET/hguet/actions/runs/46886545544) | [15608111848](https://github.com/HGUET/hguet/actions/runs/46886545544/artifacts/15608111848) | `ee5975f07d4acf9aa6cad350b796a922e584573f0f1fa2fd05abe58d5b768cb4` | 764 |
| Performance | [46886545377](https://github.com/HGUET/hguet/actions/runs/46886545377) | [15608625530](https://github.com/HGUET/hguet/actions/runs/46886545377/artifacts/15608625530) | `9c0b78d2f207cf88c4beef374f2fd7d1a0cfe0b981f01a903e3cbc5ecdb6b84f` | 135 |
| Local Agave | [46886545253](https://github.com/HGUET/hguet/actions/runs/46886545253) | [15608705615](https://github.com/HGUET/hguet/actions/runs/46886545253/artifacts/15608705615) | `7ae7bd72e4f777a65d7d4aa6be60f55366a8ee9ac7022f344a6f975aedc00157` | 12 |
| PQ | [46886545247](https://github.com/HGUET/hguet/actions/runs/46886545247) | [15607925899](https://github.com/HGUET/hguet/actions/runs/46886545247/artifacts/15607925899) | `bebac2eb47b592e65f35a809bbc77b05393833e96ad30cdf89995450cec806e1` | 5 |
| Devnet history | [46886545278](https://github.com/HGUET/hguet/actions/runs/46886545278) | [15607580863](https://github.com/HGUET/hguet/actions/runs/46886545278/artifacts/15607580863) | `c617b7fa8dc1b7b8c36b8bf9a096935a9c3156c203f6624519371d009bea8092` | 6 |
| Linux verification | [46886545426](https://github.com/HGUET/hguet/actions/runs/46886545426) | [15608522227](https://github.com/HGUET/hguet/actions/runs/46886545426/artifacts/15608522227) | `bab24d0c3a5a9f1d8e7ffd16c6755171ada445af160277de58dd046ab02046d2` | N/A |
| Linux reproduction | [46886545426](https://github.com/HGUET/hguet/actions/runs/46886545426) | [15608162088](https://github.com/HGUET/hguet/actions/runs/46886545426/artifacts/15608162088) | `fabf1bf8a17eb394321c0f7ceba27121ed64093cc840117cbf1d80da838fe521` | N/A |
| Windows verification | [46886545426](https://github.com/HGUET/hguet/actions/runs/46886545426) | [15608136694](https://github.com/HGUET/hguet/actions/runs/46886545426/artifacts/15608136694) | `8005aa888638e52f92906fe8a97b5609859d25fe4e080a436da6b5790f6501ab` | N/A |
| Linux package | [46886545426](https://github.com/HGUET/hguet/actions/runs/46886545426) | [15607751488](https://github.com/HGUET/hguet/actions/runs/46886545426/artifacts/15607751488) | `0fd0aff9ca90453c0e29c3756d65be92ffd6c737308a44f208886fc56d1a0f95` | 267 |
| Windows package | [46886545426](https://github.com/HGUET/hguet/actions/runs/46886545426) | [15606297790](https://github.com/HGUET/hguet/actions/runs/46886545426/artifacts/15606297790) | `9f14f058f7d39855420cbeedb0e4f285eff76fc5d60a8390839bed36df314b7f` | 265 |
| Distribution SBOM | [46886545426](https://github.com/HGUET/hguet/actions/runs/46886545426) | [15606062558](https://github.com/HGUET/hguet/actions/runs/46886545426/artifacts/15606062558) | `e40e2bb923c371632649e739d9bcb56f581e192d23fbd696819e9fcbfaeb0b32` | 68 |
| Windows reproduction | [46886545426](https://github.com/HGUET/hguet/actions/runs/46886545426) | [15606012992](https://github.com/HGUET/hguet/actions/runs/46886545426/artifacts/15606012992) | `8260bade03c8e7f6c6faea902692a7f7211f59e5f6f6754e4e1cbe6860d0e07b` | N/A |

## Runtime, security and correctness

- Locked workspace tests: 317 passed, 0 failed, 6 ignored. Separate release RFC 8032 strict rejection test passed. Formatting and strict Clippy passed. Both lockfiles verified unchanged. Cargo.lock SHA-256 5ec23a0a60cdde82a6ae41f5e092e1b2dec7c5c5d6b2728ef98478a84a37db37; fuzz/Cargo.lock SHA-256 15c37df2497ba25b1a50fa3fc73d0ba2f9fc65deb065636af1cb65ac736c1701.
- Runtime report: 13/13 mandatory LiteSVM comparisons, 120/120 differential, 2/2 rollback, 2/2 ALT lifecycle, all twelve recorded workflow checks exit 0. Agave 2.3.13: 3/3 comparisons in a distinct loopback-only namespace. PQ selected tests 6/6. Historical smoke: one published Devnet transaction via one provider, SDK/example PASS; independent ledger proof false.
- Synthetic benchmark: 227 PASS, 0 FAIL, 0 XFAIL/XPASS. BAD 119 DENY; UNKNOWN 77 UNKNOWN; GOOD 31 UNKNOWN (not ALLOW). gate_blocks 73 PASS / 154 NOT_TESTED; signing_boundary_confirmation 210 PASS / 17 NOT_TESTED; signer_preflight_blocks 204 PASS / 23 NOT_APPLICABLE. These are author-labeled synthetic cases, not independent review or representative traffic. Mock Cloud track excluded from product claims.
- Fuzz: wire 500,000 executions in 25 s, cov 1555, ft 3073, corpus 297, RSS 510 MiB; reports 500,000 executions in 423 s, cov 3623, ft 7626, corpus 436, RSS 561 MiB. Both DONE, status PASS, no ASan error or panic marker in logs. Not one million unique inputs or an independent audit.
- Supply chain: both separate audit and distribution collectors 47/47 PASS, RustSec revision 9f3c50ad6a9b0dd1c74c5a15e16df52c7e29604c, zero vulnerabilities and warnings in both graphs. Both lockfile hashes match crypto evidence. Independently revalidated all 13 CycloneDX 1.5 documents against the three included official schema resources and matched schema-report BOM hashes. Valid schema does not imply exhaustive binary SBOM.

## Performance

64/64 measurement rows completed; independently recomputed nearest-rank p50/p95/p99, sample counts, median engine batch throughput and process peak RSS from raw JSON and RSS files. 243,600 latency samples (240,000 Rust API, 3,600 CLI) and 600,000 separate batch calls. AMD EPYC 9V74, 4 vCPU, Linux 7.0.0-1020-azure, glibc 2.39, Rust 1.100.0. Distinct network namespace, loopback only. Synthetic SPL Token fixture: parse p50 10.205 us, report 12.558 us (78,941 batch calls/s), JSON 4.196 us, report+JSON 17.796 us, report+HTML 364.772 us, process CLI report 860.577 us. All API report p50 4.026–12.558 us; API process RSS 2716–3188 KiB, CLI RSS 3920–4712 KiB. Different host from prior Xeon measurement, no causal speed comparison or regression threshold. Performance binary differs from packaged release binary; scope is measured release API/CLI harness, not throughput of the Solana network.

## Exact attested inner packages

These are inner ZIP subjects, not the GitHub wrapper digests in the table above.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| hguet-x86_64-unknown-linux-gnu-candidate.zip | 3531086 | `a1855e968e6a6aca97dcf358e1da03fb89267d1c251343fb4ee46267de278395` |
| hguet-x86_64-pc-windows-msvc-candidate.zip | 2754317 | `f10cedfe13e06d31dc70702ef80379aa6299815019e665bd1eff1aa34cc5a9e2` |
| Linux hguet | 6534360 | `a8a44cdcf1d326ff43ab9241e5aa17388aa3b0a289d16a6271dc3502dae3c7b9` |
| Linux signer isolate | 1086664 | `c791e971932c1f6f7748001cf20c3a63ebd455697804d523678311de1d5981f3` |
| Windows hguet.exe | 5164544 | `f346c780d4116abf9230b0ce828d7fb580ec7f9fc72141c37952d335c31129b6` |

Both reproduction logs PASS and binary hashes match package manifests. Both BUILD-INFO records identify version 0.1.0-alpha.1, release_status unreleased-candidate, reproduced true and exact source SHA. Both attestations name both ZIPs, same source, main ref, HGUET/hguet release-build workflow, GitHub-hosted runner and invocation 46886545426/attempts/1. Independently verified DSSE ECDSA signatures against supplied leaf certificates; full Sigstore trust chain and transparency-log verification relied on successful CI gh attestation verify. No Windows Authenticode signature claimed.

Linux both binaries GLIBC_2.34 max, Ubuntu 22.04.5, Debian 12 and Ubuntu 24.04.5 minimal network-none non-root userspace PASS. Windows Server 2025 x64 10.0.26100: PE import gate PASS (no external VC++ runtime), native smoke version, help, demo, lab, report/diff/HTML, malformed exit 40, refusal exit 30, active per-executable outbound firewall rule and verified cleanup. Python smoke both hosts PASS. Windows rule evidence not packet capture; consumer Windows 11 not tested; Linux containers not separate VMs. Both archives include INSTALL.md, ALPHA_RELEASE_NOTES.md and THIRD-PARTY-NOTICES.md. Inventory 150 packages each; 104 Linux / 102 Windows required third-party source components, nine unresolved excluded protoc-bin-vendored 3.3.0 build-tool notices; REVIEW_REQUIRED. No legal approval.

## Publication blockers / handoff

The nine automated workflows do not close all release gates. Do not tag or publish before the owner explicitly approves exact scope and source; remaining Windows 11 clean-system test, license/attribution review, independently sourced expanded historical mainnet corpus and independent benchmark/security review status must be addressed. Unsupported claims must remain excluded. See [REVIEW_HANDOFF.md](REVIEW_HANDOFF.md), [PREVIEW_ALPHA.md](PREVIEW_ALPHA.md) and [RELEASE_GATES.md](RELEASE_GATES.md). A change to executable or package contents requires new same-source qualification; a subsequent docs-only record does not attest a different commit.
