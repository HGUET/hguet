# Verifiable distribution — internal candidates

Status: internal distribution and scoped consumer CI acceptance PASS at cf4b7f8; consumer Windows 11 and license approval pending. No version bump, tag or GitHub Release.
Linux x64 and Windows x64 only, both subject to actual verification.

The release-build workflow audits both locks, generates 13 source CycloneDX BOMs,
validates against the official 1.5 JSON Schema pinned to specification commit
c320fc0f0b46873864927d9d5684eea7ba439728 with local reference resolution, then
builds the exact source twice in different paths per platform. The candidate ZIP
uses the first build only when hashes match; no third, unverified build is shipped.
ZIP content includes CLI (and Linux signer isolate), build information, full
manifest, relevant source BOMs, license/security/limitations docs and a broad
source license-file inventory. Inventory includes development and build dependencies
and is not final legal review, a binary SBOM or a guarantee of complete attribution.

Only a separate attestation job receives OIDC and attestations write permissions;
it does not execute downloaded executables. GitHub build provenance binds the ZIP
as a subject, not a Windows Authenticode signature. A separate fresh runner verifies
the attestation's repository, signer workflow, source digest and hosted-runner
identity before safe extraction and manifest verification, then runs the CLI.
Linux uses a new network namespace; Windows smoke uses offline command flags,
not a verified network blockade. GitHub hosted images are not consumer clean VMs.

Manual verification of an internal candidate (substitute exact source SHA):
```sh
gh attestation verify hguet-x86_64-unknown-linux-gnu-candidate.zip \
  --repo HGUET/hguet --signer-workflow HGUET/hguet/.github/workflows/release-build.yml \
  --source-digest EXACT_SOURCE_SHA --deny-self-hosted-runners
```

No publishing workflow, no production keys, no automatic approval. G12 remains
open until evidence review, license owner approval, clean consumer host tests,
final version and exact release candidate acceptance. Full schema validation
does not establish that the SBOM exhaustively describes linked binary contents.

## First observed run — 2026-12-02

Exact source a861999de3d3d23f6e059d3aaed3af5ccdc8ec4c, [distribution run 46785987154](https://github.com/HGUET/hguet/actions/runs/46785987154). RustSec and license/source checks passed; all 13 CycloneDX schema checks passed in logs. Linux and Windows built twice successfully but CLI hashes differed. Linux signer-isolate hashes matched. No candidate archives, attestations or smoke executions were produced. See [Linux log](https://github.com/HGUET/hguet/actions/runs/46785987154/job/143138814809) and [Windows log](https://github.com/HGUET/hguet/actions/runs/46785987154/job/143138815220). Runtime CI 46785987224 passed independently.

| Binary | Build A SHA-256 | Build B SHA-256 |
| --- | --- | --- |
| Linux CLI | f59a8540a770d9165e306698c982e87777256363b674a4b58cbb03c85f5b0400 | 72ee7e5fcebf02bfa62005a2d0c3df32e28fd384b2e686ba8b3dc0b9c750b9c7 |
| Linux signer isolate | 840374dd38d4c2cb68207be20ae33f2eca42000a0d94374fab10f783160bfd49 | 840374dd38d4c2cb68207be20ae33f2eca42000a0d94374fab10f783160bfd49 |
| Windows CLI | 2967dee05cdac9a5536262ef7ed2fe3fb87a3e4b7d4f9b76bb97f38e2bf13442 | 3e9c4ccc445f0a14cd91db6efaba5b49767327db46440319ba561e4f6d1487e2 |

Candidate correction remaps target/OUT_DIR paths, normalizes native Linux C paths and the MSVC PDB reference; these are hypotheses, not a proven root cause. Failed pairs are retained under explicitly unverified diagnostic artifact names with size/offset/string comparisons, never attested or packaged. Added SBOM manifest verification before building and automatic rerun on relevant source/lock changes. Exact original binary equality remains required; no stripping or post-hoc patching of mismatched binaries.

## Distribution acceptance — 2026-12-02

Exact source `b46288dd1cc7f8f1cd9f11f48a3f6a0a632cdd96`, [workflow 46793175090](https://github.com/HGUET/hguet/actions/runs/46793175090): all six jobs SUCCESS. Independent Runtime workflow [46793175066](https://github.com/HGUET/hguet/actions/runs/46793175066) also SUCCESS. The correction made both CLI pairs identical; it did not isolate which path flag was causal. No release or version bump. Reproducibility means two builds in different paths on each hosted runner, not independent machine reproducibility or deterministic ZIP across runs.

| Artifact | ID | GitHub outer ZIP SHA-256 |
| --- | --- | --- |
| Linux candidate | [15562368213](https://github.com/HGUET/hguet/actions/runs/46793175090/artifacts/15562368213) | `59215a48e4c3f93be6ca876d5894df4c1994ef5fc4cff4eb119f79f229cdd7f8` |
| Windows candidate | [15564125432](https://github.com/HGUET/hguet/actions/runs/46793175090/artifacts/15564125432) | `f0a9471bc4d447761e64b08c4640b49c54950b2e36131741fe7d25fcaa655ad4` |
| Linux reproduction | [15561629706](https://github.com/HGUET/hguet/actions/runs/46793175090/artifacts/15561629706) | `f8bf328e5ccf158e5a4b239d60a994e552798297daaaf2007e8f5c2612339839` |
| Windows reproduction | [15564185189](https://github.com/HGUET/hguet/actions/runs/46793175090/artifacts/15564185189) | `43d93eea29e2982e4717b15687e4ae6eb09a8e8e96d2344d7168f69ca11423c8` |
| Source SBOM | [15562778024](https://github.com/HGUET/hguet/actions/runs/46793175090/artifacts/15562778024) | `1ae4c00e64f828dbc78ec123f5921d54441236ba6acbdf66057ac95ef16acf01` |
| Linux verification | [15562813832](https://github.com/HGUET/hguet/actions/runs/46793175090/artifacts/15562813832) | `3e2f963d64ce22b36414cc79edafd26ef99cba4f139a605f5aa83672fdbb142f` |
| Windows verification | [15564275055](https://github.com/HGUET/hguet/actions/runs/46793175090/artifacts/15564275055) | `8d9dc3441373caa8077ab69e7617227663ac6e445a9f1ab0da98e0334d462a74` |

All seven outer ZIP hashes verified independently. Internal manifests: Linux 262/262, Windows 260/260, supply chain 68/68 (590 total). Both locks unchanged; RustSec snapshot `8b46c1ad6c00f8bf237b4b12a64652364eb3b2e8`, zero vulnerabilities/warnings in both graphs, 47/47 checks. All 13 BOMs independently revalidated against the three included official schema documents, and packaged BOMs match source evidence byte-for-byte.

The following hashes are for the **inner package ZIP**, the actual attested subject, NOT the GitHub artifact wrapper.

| Package / binary | Bytes | SHA-256 |
| --- | ---: | --- |
| hguet-x86_64-unknown-linux-gnu-candidate.zip | 3519203 | `f83437547668d33ffb03aa6aa404b8be6c15894b85d8a4f6cabc5cbbc0097998` |
| hguet-x86_64-pc-windows-msvc-candidate.zip | 2695717 | `c7bedf6812a734925e706503d2f94c2c0f20389fe259aba008946437ff0fcd0d` |
| Linux hguet | 6535696 | `99394ba9120f0ed5eb40c64466a0f950336943105774dfd96bb1446156c330f9` |
| Linux hguet-signer-isolate | 1086664 | `840374dd38d4c2cb68207be20ae33f2eca42000a0d94374fab10f783160bfd49` |
| Windows hguet.exe | 5067264 | `b438786cc55eda3abd8a4ea9c625dcdc5590be88bac635117019fbdf4cc0a729` |

Binary hashes match both builds and package manifests. Both fresh smoke runners verified provenance using gh before extraction and executed help/version/demo/lab/report/diff/HTML/malformed/refusal checks. Linux proved distinct loopback-only network namespace; Windows offline flags only. Downloaded verification records contain an in-toto SLSA v1 statement naming both ZIP hashes, source SHA, repository, workflow and github-hosted runner, Rekor timestamp 2026-12-02T02:20:46Z. Independently verified DSSE ECDSA signature against the supplied leaf certificate and compared signed payload to verification statement. Full Sigstore trust chain and log verification were performed by the two CI gh commands, not independently repeated locally. No Authenticode or detached binary signature.

## Consumer compatibility and license review — open

Static inspection of the verified Linux ELF binaries: dynamic interpreter /lib64/ld-linux-x86-64.so.2; NEEDED libc.so.6, libgcc_s.so.1 and ld-linux-x86-64.so.2. Highest imported glibc symbol version: CLI GLIBC_2.39, signer isolate GLIBC_2.34. Do not promise compatibility with Ubuntu 22.04 or Debian 12. Ubuntu 24.04 hosted runner tested; consumer installations and minimum supported distributions not yet tested. Windows PE imports VCRUNTIME140.dll and UCRT API sets, bcryptprimitives.dll and Windows system libraries. A Visual C++ x64 runtime may be necessary on a clean Windows system; hosted Windows 2025 is not a consumer Windows 11 installation. No proof of Windows kernel-enforced network isolation.

Each package inventory contains 150 source packages, 135 with copied notice/license-like files, 15 without: six HGUET workspace packages (root MIT LICENSE is included) and nine protoc-bin-vendored build-tool packages (marked excluded in CLI source BOM, not separate executables in the distribution). The latter require review of build-tool licensing and generated-code obligations; missing per-crate notices alone do not prove noncompliance. Review actual license texts and attribution, including webpki-roots, ring and transitive dependencies; do not claim inventory completeness or legal approval. Full schema validity does not prove binary SBOM completeness.

## Next: consumer acceptance

Use the above exact inner archives, verify gh attestation with source digest before extraction, then validate SHA256SUMS. On separately provisioned Ubuntu 24.04 and Windows 11 x64 consumer systems without a Rust toolchain, record OS version, architecture, glibc/runtime prerequisites, version/help, demo/lab, offline report/diff, malformed input and refusal. Record missing runtime errors rather than silently installing prerequisites; retest after documented prerequisite installation. For Linux compatibility consider an older supported glibc build baseline or a separately tested musl target rather than broadening current claims. Windows outbound block needs a separate verified test. G12 remains open pending consumer tests, notice review, final version, owner scope approval and exact release-candidate reruns.

## Consumer compatibility candidate — 2026-12-02

Implemented, not yet accepted. Keep main as the sole branch. Build Linux on explicitly selected ubuntu-22.04 (temporary baseline; hosted image is being deprecated, migrate to a controlled older build container before retirement), require glibc imports <=2.35 for both binaries. Build MSVC with +crt-static and verify normal/delay PE imports do not require external VC++ runtime DLLs; system UCRT imports may remain. Both targets must still pass bit-identical reproduction and attestation. Test verified Linux package on minimal Ubuntu 22.04, Debian 12 and Ubuntu 24.04 container userspaces, image IDs/digests recorded, network none, non-root, read-only, no Rust or Python in consumer harness. Containers share host kernel and are not clean VMs. Windows hosted Server 2025 tests include a native PowerShell harness and a temporary active per-executable outbound firewall rule removed in finally; rule configuration is not packet-capture proof. Real clean Windows 11 acceptance still requires a consumer machine. Run scripts/windows_consumer_smoke.ps1 only on an independently verified extracted package, -BlockOutbound optional on a dedicated administrator test machine. Include COMPATIBILITY.json and THIRD-PARTY-NOTICES.md in attested archive; source required scope must have declared license and collected files for non-workspace packages. Include declared license_file and retain broad source inventory, explicit unresolved exclusions. No legal approval, no release.

## Consumer compatibility evidence — 2026-12-02

Exact source `c310dfb50c1acd8df8e43f59a39ae6e796a9c3f7`, [distribution run 46872444246](https://github.com/HGUET/hguet/actions/runs/46872444246): five of six jobs passed; Windows native smoke job failed at process exit after reporting all CLI assertions and active firewall rule PASS. Do not mark the overall workflow accepted. Both builds were reproducible, both package import gates passed, both ZIP attestations verified before extraction, and Python smoke passed on both hosts. Linux minimal offline consumer userspaces passed on Ubuntu 22.04.5 (glibc 2.35), Debian 12 (2.36), Ubuntu 24.04.5 (2.39). Linux CLI and signer isolate maximum imported GLIBC version is 2.34; dependencies libc.so.6, libgcc_s.so.1 and ld-linux-x86-64.so.2. Windows imports advapi32.dll, api-ms-win-core-synch-l1-2-0.dll, bcrypt.dll, bcryptprimitives.dll, kernel32.dll, ntdll.dll and ws2_32.dll; no external VC++ runtime or UCRT API-set import observed in the recorded PE table. Real Windows 11 not tested. Container userspace tests are not independent consumer VMs.

All seven downloaded outer ZIP digests matched GitHub. All 596 manifest entries verified (Linux 265, Windows 263, supply chain 68), no extra unlisted files. Supply status PASS, schema status PASS. Inner packages, the attested subjects, are:

| Target | Artifact | Inner bytes | Inner SHA-256 |
| --- | --- | ---: | --- |
| Linux | [15598609800](https://github.com/HGUET/hguet/actions/runs/46872444246/artifacts/15598609800) | 3527598 | `7ce93f4d375720de921bffd112d8e3444174ef8165783c7ba464eaa3ff0734ff` |
| Windows | [15599608964](https://github.com/HGUET/hguet/actions/runs/46872444246/artifacts/15599608964) | 2750589 | `1e760e072bf349dc119dac184352c27a7e6f60164646575ade8c7c4ddee11a61` |

[Linux verification](https://github.com/HGUET/hguet/actions/runs/46872444246/artifacts/15600480573), [Windows verification (job failed)](https://github.com/HGUET/hguet/actions/runs/46872444246/artifacts/15599917008), [source SBOM evidence](https://github.com/HGUET/hguet/actions/runs/46872444246/artifacts/15599916056). Both packages include THIRD-PARTY-NOTICES.md and notice-review.json; 150 inventory packages each, 109 required source components in Linux, 107 Windows, no missing required third-party notices according to generator. Nine unresolved excluded protoc-bin-vendored packages remain. Notice status REVIEW_REQUIRED, not legal approval.

The Windows log ends with native smoke PASS followed by process exit 1. Likely cause is propagation of an expected nonzero refusal exit through PowerShell/GitHub's native exit handling; cleanup failure must also remain a hard failure. Corrective change invokes the harness in its own pwsh process, logs and checks actual CLI exit codes, verifies temporary firewall rule removal, emits final PASS and explicit exit 0 only after all assertions and cleanup succeed. Parent checks the child exit explicitly. No product behavior or accepted refusal codes changed. Rerun required. Runtime CI [46872444230](https://github.com/HGUET/hguet/actions/runs/46872444230) passed separately on the same source. No release approval.

## Consumer compatibility acceptance — 2026-12-02

Exact source `cf4b7f80d3add7d4b4875fb0a4b86c58f6f4d17f`: [Distribution workflow 46874439706](https://github.com/HGUET/hguet/actions/runs/46874439706), all six jobs SUCCESS; [Runtime workflow 46874439696](https://github.com/HGUET/hguet/actions/runs/46874439696) SUCCESS. Both CLI builds are bit-identical in separate build paths per target. Native Windows log confirms successful help, version, demo, lab, report, diff and HTML exit 0; malformed report exit 40, check refusal exit 30; active per-executable outbound firewall rule and verified rule removal. Linux consumer logs confirm three network-none minimal userspaces (Ubuntu 22.04.5, Debian 12, Ubuntu 24.04.5) PASS. Both Linux binaries import GLIBC_2.34 maximum. Windows imports advapi32.dll, api-ms-win-core-synch-l1-2-0.dll, bcrypt.dll, bcryptprimitives.dll, kernel32.dll, ntdll.dll, ws2_32.dll; no external VC++ runtime DLL observed. This is not a consumer Windows 11 VM test or packet-capture proof.

| Artifact | ID | GitHub wrapper SHA-256 |
| --- | --- | --- |
| Linux package | [15600647649](https://github.com/HGUET/hguet/actions/runs/46874439706/artifacts/15600647649) | d7b2d3f72ff9ffede66c4f9ee4e6a4c3e0f917d401cfad3546d8fa8946fb7734 |
| Windows package | [15600546063](https://github.com/HGUET/hguet/actions/runs/46874439706/artifacts/15600546063) | bd4dd4a34551af3b37511d0b31d264e9ab2c2c4e35252d581df3ec2fc9665bfc |
| Linux verification | [15599787596](https://github.com/HGUET/hguet/actions/runs/46874439706/artifacts/15599787596) | 5765a20401324abe2d4889731fd9d6a7e8a8c5560e4744ec5b223bd3194a1789 |
| Windows verification | [15601056653](https://github.com/HGUET/hguet/actions/runs/46874439706/artifacts/15601056653) | 2289f524c6bf9a00a9fab683e4fedf4bdec6780050325c5db1dc8ea6b8e3bd8d |
| Linux reproduction | [15599214192](https://github.com/HGUET/hguet/actions/runs/46874439706/artifacts/15599214192) | 6c98dcb61277e414685b99e45d4e1ef41d21f51fa378174bfc906636bd63ffe4 |
| Windows reproduction | [15600561000](https://github.com/HGUET/hguet/actions/runs/46874439706/artifacts/15600561000) | cf6046a3e9107177203ec09c86fab2ecf53a498c83691fdc850e90d3235a370c |
| Source SBOM | [15598269431](https://github.com/HGUET/hguet/actions/runs/46874439706/artifacts/15598269431) | 2b7ba02d68c418620dda9397bccf82faeada6650b75cd9b0e82dfd274e186c4d |

All seven wrapper digests checked locally. 596/596 manifest entries verified, including exact coverage (265 Linux, 263 Windows, 68 supply-chain). Repeated official schema validation of 13 documents locally using included pinned schemas. 47/47 supply checks PASS; RustSec snapshot 9f3c50ad6a9b0dd1c74c5a15e16df52c7e29604c, zero advisories/warnings in both graphs. Inner ZIP hashes (the actual attested subjects) Linux `227584846313abf79ee085d5fefdbe6907809b5a95b86d6e197d58df5db6a9d2` (3,527,593 bytes), Windows `a900bcf90b542e31d2e8279e39d6e42802b23d997fba3e10d1dab13e01097eba` (2,750,589 bytes). Both verification records name both exact subject hashes, workflow, main ref, hosted runner and source SHA; gh attestation verify passed in CI. Full cryptographic trust verification not independently repeated in this review. Notice inventory 150 packages each; required source components 109 Linux, 107 Windows including workspace packages; nine unresolved build-tool packages each, notice status REVIEW_REQUIRED. No legal approval.

These are accepted internal 0.0.0 packages, not final alpha packages. Version-only alpha preparation requires fresh exact-source evidence, actual Windows 11 validation, remaining license review, expanded history and independent reviewer status. Owner approval is still required before tag/release publication.

## Versioned alpha distribution

Automated alpha qualification PASS on fe8dbe63ff18e168b6b3991fecd937c753987d19 (9/9 workflows, 15/15 outer artifact digests, 2,106/2,106 internal manifest entries, 13 independent CycloneDX schema checks). Scope and exact evidence: [ALPHA_QUALIFICATION.md](ALPHA_QUALIFICATION.md). Publication BLOCKED pending remaining owner/human gates. Both alpha packages contain version 0.1.0-alpha.1; verification instructions in [REVIEW_HANDOFF.md](REVIEW_HANDOFF.md).
