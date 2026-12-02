# Proposed Community Edition 0.1.0-alpha.1 — candidate checklist

Not a release, tag, or gate waiver. Owner must approve advertised scope and exact candidate before publication.

## P0 foundation

- [ ] All three local Agave comparisons green at exact candidate source; preserve two legacy passes and v0 timeout history.
- [ ] Pin separately resolved fuzz dependency lockfile and extend ASan budget; retain failures, counters and source attribution.
- [ ] Expand public historical corpus with independently sourced real mainnet fixtures; never sign or submit on a public network.
- [ ] Benchmark per-property PASS / FAIL / NOT_TESTED / NOT_APPLICABLE, including signing-boundary denominator; independent reviewers sought, absent review disclosed.
- [ ] Dependency advisory/license audit and bounded throughput/memory measurement on a stated host.
- [ ] Fresh full Runtime, PQ (when relevant), fuzz and validator evidence; record exceptions rather than waive.

## Candidate product scope

Offline report/program/flow/authority/diff, restrictive inspect/check, synthetic lab, JSON/HTML. Historical/RPC commands remain explicitly provider-dependent and scoped. No automatic authorization, custody, mandatory Cloud, general DeFi coverage, x402 or public integrations claimed. No public paid service.

## Packaging

- [ ] Set version deliberately, update lockfile, release notes and help. Internal version is now 0.1.0-alpha.1; no tag or publication approval.
- [ ] Build locked release for each advertised OS/architecture; real clean-host smoke of help, lab, report/diff, malformed input, refusal and no-network behavior.
- [ ] Publish only validated platforms. Linux x64 first if other hosts lack evidence; Windows x64, macOS ARM64, Linux ARM64 are targets.
- [ ] Record SBOM, checksums, source/toolchain, verifiable provenance and publisher identity. Checksums alone are not authentication.
- [ ] Ship installation/verification steps, limitations, security contact and reproducible demo.
- [ ] Verify website/profile point to real published packages only after explicit release approval.

No independent production security certification. Full [release gates](RELEASE_GATES.md) remain in force for later Community Edition target.

## Progress — 2026-12-01

Agave 3/3 passed at 9c8b85b; exact release-candidate rerun remains required. Separate fuzz lockfile recovered and pinned; million-execution ASan run completed successfully at 1879f37 (500,000 per target); artifact manifest verification and exact candidate rerun remain open. See [VERIFICATION.md](VERIFICATION.md). No checklist gate waived.

Supply chain audit and SBOM workflow implemented; first hosted execution, diagnostics and artifact review pending. See [SUPPLY_CHAIN.md](SUPPLY_CHAIN.md). No gate marked PASS.

Offline release performance harness implemented: API/CLI timings, throughput and Linux process RSS. First hosted measurement and artifact review pending. See [PERFORMANCE.md](PERFORMANCE.md). No performance gate marked PASS.

Initial performance baseline PASS at 0ddd525 (64 rows, 135/135 hashes, raw statistics rechecked). Initial supply-chain audit FAIL at c6b6fec (55/55 hashes, two unique advisories); URL and SBOM candidate fixes, scoped license allowances pending review, crypto advisory still blocking. See [PERFORMANCE.md](PERFORMANCE.md) and [SUPPLY_CHAIN.md](SUPPLY_CHAIN.md). No release gate waived.

Cryptographic migration accepted and fast-forwarded to main at 3f4b369. All eight exact-source workflows passed; 1,546/1,546 hashes across eight archives; both RustSec audits clean, 13 source SBOMs, 1,000,000 ASan executions and post-migration performance measured. See [CRYPTO_HARDENING.md](CRYPTO_HARDENING.md). This is a migration acceptance, not approval of the product alpha. License notice review, full SBOM schema validation, independent benchmark review and expanded corpus, release packaging/provenance and final candidate reruns remain open.

Verifiable distribution pipeline implemented (internal candidates only); official schema validation, matching-build packaging, provenance and separate runner smoke awaiting first evidence. See [DISTRIBUTION.md](DISTRIBUTION.md). No release gate waived.

Internal distribution acceptance PASS at b46288d: two matched builds per target, official SBOM validation 13/13, seven verified outer archives, 590/590 internal hashes, both package attestations and fresh runner smoke verified. Current binaries remain 0.0.0. Linux CLI requires GLIBC_2.39; Windows imports VCRUNTIME140.dll. Consumer OS acceptance, notice review, final version and exact release candidate acceptance remain open. See [DISTRIBUTION.md](DISTRIBUTION.md).

Consumer compatibility candidate changes: Ubuntu 22.04 build baseline, glibc and PE import gates, network-none minimal Linux userspace tests, native Windows smoke and temporary firewall rule, generated notices and unresolved license review report. CI and real Windows 11 acceptance pending. See [DISTRIBUTION.md](DISTRIBUTION.md).

Consumer compatibility evidence at c310dfb: Linux userspace 3/3 PASS, glibc 2.34 imports, Windows static CRT import gate and both package attestations PASS, 596/596 internal hashes verified. Windows native smoke assertions logged PASS but process exited 1, so full distribution workflow FAIL. Corrective rerun required; Windows 11 and legal notice review remain open. See [DISTRIBUTION.md](DISTRIBUTION.md).

Consumer compatibility CI accepted at cf4b7f8 (6/6 jobs plus Runtime; seven wrapper hashes and 596/596 internal hashes verified, 13 independent schema validations, glibc 2.34 and no external VC++ runtime DLL, three Linux userspaces and Windows Server 2025 firewall smoke PASS). Windows 11 consumer test, license notice review, independent review, expanded history and exact-source final acceptance remain open. No tag or release. See [DISTRIBUTION.md](DISTRIBUTION.md).

Internal alpha version prepared: all six workspace manifests, independent fuzz manifest and their local lock entries set to 0.1.0-alpha.1, external dependency entries unchanged. Version report and package metadata checked in CI. [Draft notes](ALPHA_RELEASE_NOTES.md) and [installation](INSTALL.md) included in packages. Exact-source acceptance remains pending; no public release.

Alpha packaging candidate follow-up: fixed malformed shell version assertion, added early POSIX shell syntax check, resolved Windows package root from absolute binary path. A deliberate ALPHA_CANDIDATE.md evidence marker triggers the nine acceptance workflows on the same commit, in main only. This marker is a request to test, not a public release or gate waiver.

## Automated alpha qualification — 2026-12-02

Automated alpha qualification PASS on fe8dbe63ff18e168b6b3991fecd937c753987d19 (9/9 workflows, 15/15 outer artifact digests, 2,106/2,106 internal manifest entries, 13 independent CycloneDX schema checks). Scope and exact evidence: [ALPHA_QUALIFICATION.md](ALPHA_QUALIFICATION.md). Publication BLOCKED pending remaining owner/human gates.
