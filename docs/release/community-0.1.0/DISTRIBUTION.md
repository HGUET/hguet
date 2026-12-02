# Verifiable distribution — internal candidates

Status: initial Distribution CI failed binary reproducibility; schema validation passed. Corrective rerun pending. No version bump, tag or GitHub Release.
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
