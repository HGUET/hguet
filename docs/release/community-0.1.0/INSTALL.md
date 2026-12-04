# Install and verify an internal alpha candidate

**Not a public release.** Use only an explicitly identified CI run and exact source commit whose evidence has been reviewed. Do not select an arbitrary latest artifact. GitHub Actions artifact downloads are outer ZIP wrappers; extract that wrapper to obtain the inner candidate ZIP. The attestation covers the **inner ZIP**, not the outer wrapper. No Rust is required to run an installed binary. The verification step requires GitHub CLI (gh) with access to the repository/attestation service.

Before extraction of the inner ZIP, substitute its actual filename and full accepted source SHA:
```sh
gh attestation verify hguet-x86_64-unknown-linux-gnu-candidate.zip \
  --repo HGUET/hguet --signer-workflow HGUET/hguet/.github/workflows/release-build.yml \
  --source-digest EXACT_SOURCE_SHA --deny-self-hosted-runners
```
For Windows use the same flags in a single PowerShell command with hguet-x86_64-pc-windows-msvc-candidate.zip. Stop if verification fails. Check the exact release status and package version in BUILD-INFO.json. Use an empty extraction directory; do not overwrite existing files. Inspect the authenticated archive/manifest for unexpected absolute paths, parent traversal or links before extraction. No arbitrary artifact is trusted.

## Linux x64

Linux x64 glibc is the build target; verify current compatibility evidence before execution.

```sh
set -e
mkdir hguet-candidate
unzip hguet-x86_64-unknown-linux-gnu-candidate.zip -d hguet-candidate
cd hguet-candidate
sha256sum -c SHA256SUMS
chmod u+x hguet
# If included in this accepted candidate, the transitional refusal-only binary:
# chmod u+x hguet-signer-isolate
./hguet --version
./hguet --help
./hguet demo --json
./hguet lab payment --json
```

## Windows x64 (PowerShell)

Windows x64 static CRT is the build target; compatibility must be revalidated for this candidate. Consumer Windows 11 acceptance remains open. Do not bypass SmartScreen or OS security prompts. No Authenticode signature is claimed.

```powershell
$ErrorActionPreference = 'Stop'
gh attestation verify hguet-x86_64-pc-windows-msvc-candidate.zip --repo HGUET/hguet --signer-workflow HGUET/hguet/.github/workflows/release-build.yml --source-digest EXACT_SOURCE_SHA --deny-self-hosted-runners
if ($LASTEXITCODE -ne 0) { throw 'Attestation failed' }
if (Test-Path hguet-candidate) { throw 'Extraction directory already exists' }
Expand-Archive -LiteralPath hguet-x86_64-pc-windows-msvc-candidate.zip -DestinationPath hguet-candidate
Set-Location hguet-candidate
foreach ($line in Get-Content SHA256SUMS) {
    $parts = $line -split '  ', 2
    if ($parts.Count -ne 2) { throw 'Malformed manifest' }
    $actual = (Get-FileHash -LiteralPath $parts[1] -Algorithm SHA256).Hash
    if ($actual -ne $parts[0]) { throw "Checksum mismatch: $($parts[1])" }
}
.\hguet.exe --version
.\hguet.exe --help
.\hguet.exe demo --json
.\hguet.exe lab payment --json
```

Expected version for this candidate: hguet 0.1.0-alpha.1 (unreleased candidate). All source/provenance and package manifest checks must pass. A checksum alone is not a publisher signature. Offline demo and lab require no account, wallet or funds. Use the command reference and QUICKSTART.md for analysis of your own unsigned files. HGUET cannot authorize signing or guarantee execution. Remove the extracted directory to uninstall this portable package. See LIMITATIONS.md, THIRD-PARTY-NOTICES.md and SECURITY.md.
