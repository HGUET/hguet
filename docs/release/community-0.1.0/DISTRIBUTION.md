# Verifiable distribution — internal candidates

Status: implementation only; first run pending. No version bump, tag or GitHub Release.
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
