# Alpha reviewer handoff

Candidate source: `fe8dbe63ff18e168b6b3991fecd937c753987d19`, version 0.1.0-alpha.1. No public release. Use only the exact packages and hashes in [ALPHA_QUALIFICATION.md](ALPHA_QUALIFICATION.md).

## Consumer Windows 11 x64 (manual, not performed)

Use a fresh Windows 11 x64 VM or separately prepared consumer test host without developer toolchains or explicitly installed VC++ Redistributable. Record OS build, architecture, existing runtime inventory and security warnings; do not bypass SmartScreen. Download the [Windows candidate](https://github.com/HGUET/hguet/actions/runs/46886545426/artifacts/15606297790) and extract the outer GitHub wrapper. Compare inner SHA-256 to f10cedfe13e06d31dc70702ef80379aa6299815019e665bd1eff1aa34cc5a9e2; verify before execution:

```powershell
$ErrorActionPreference = 'Stop'
$source = 'fe8dbe63ff18e168b6b3991fecd937c753987d19'
$zip = 'hguet-x86_64-pc-windows-msvc-candidate.zip'
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne 'f10cedfe13e06d31dc70702ef80379aa6299815019e665bd1eff1aa34cc5a9e2') { throw 'Wrong candidate digest' }
gh attestation verify $zip --repo HGUET/hguet --signer-workflow HGUET/hguet/.github/workflows/release-build.yml --source-digest $source --deny-self-hosted-runners
if ($LASTEXITCODE -ne 0) { throw 'Attestation failed' }
if (Test-Path hguet-candidate) { throw 'Use an empty directory' }
Expand-Archive -LiteralPath $zip -DestinationPath hguet-candidate
Set-Location hguet-candidate
foreach ($line in Get-Content SHA256SUMS) {
    $parts = $line -split '  ', 2
    if ($parts.Count -ne 2) { throw 'Malformed manifest' }
    if ((Get-FileHash -LiteralPath $parts[1] -Algorithm SHA256).Hash -ne $parts[0]) { throw "Checksum mismatch: $($parts[1])" }
}
.\hguet.exe --version
.\hguet.exe --help
.\hguet.exe demo --json
.\hguet.exe lab payment --json
```

Record stdout/stderr and exit status; expect exact version, all four commands exit 0. For the full native smoke obtain the [source-pinned harness](https://github.com/HGUET/hguet/blob/fe8dbe63ff18e168b6b3991fecd937c753987d19/scripts/windows_consumer_smoke.ps1) and [source-pinned unsigned fixture](https://github.com/HGUET/hguet/blob/fe8dbe63ff18e168b6b3991fecd937c753987d19/tests/fixtures/legacy-noop.base64) from the reviewed checkout. Use -BlockOutbound only in a dedicated admin test environment; the rule is temporary and cleanup must succeed. Report failure if a prerequisite is missing. Do not install a runtime silently and report clean success. No funds, wallet, private key or public network transaction needed. Record a separate PASS/FAIL for each check; this document does not supply results.

## License review

Review both packages' THIRD-PARTY-NOTICES.md and notice-review.json; verify collected upstream texts and attribution, including webpki-roots, ring and protoc-bin-vendored 3.3.0. Nine excluded build-time packages have no collected license file; confirm actual upstream license texts, shipped-vs-build-only scope and generated-code obligations. Record reviewer, exact source and evidence per unresolved item. No automatic legal approval.

## Historical and security reviewer

The Devnet result is a single provider-dependent historical smoke. Expand a documented, independently sourced mainnet corpus (no broadcast, no private keys): include successful and failed transactions, v0/ALT, SPL Token and Token-2022 where independently verifiable. Preserve signed wire identity, provenance, provider data and expected results separately; distinguish offline declarations from actual effects. Never turn provider output into independent ledger proof. For independent benchmark review, review ground truth without seeing HGUET outcomes first, then compare per-property denominators, refusal semantics and untested cases. Record reviewer conflicts and disagreements. Inspect 227 cases, including all 154 gate_blocks NOT_TESTED and 17 signing-boundary NOT_TESTED; avoid claiming real-traffic detection rates.

## Release decision

- [ ] Windows 11 manual test evidence reviewed (or owner explicitly narrows platforms).
- [ ] License obligations reviewed by owner/qualified reviewer.
- [ ] Expanded independently sourced historical corpus and scope reviewed.
- [ ] Independent reviewer status and any limitations/disagreements recorded.
- [ ] Exact-source automated qualification and package provenance rechecked, no known blocking regressions.
- [ ] Owner approves exact candidate and scope, and explicitly authorizes publication.

No automatic publication or gate waiver. Do not create a tag or GitHub Release from this handoff.
