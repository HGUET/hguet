# Supply chain security — source evidence

Status: initial audit FAIL retained below; remediation accepted at 3f4b369 (zero RustSec findings, 47/47 checks). Release-specific licensing/provenance remain open.
Initial workflow run [46547539032](https://github.com/HGUET/hguet/actions/runs/46547539032) failed before any job started; runner-scoped Cargo home is now initialized in a step rather than job-level environment. No audit result is claimed from the failed run.
This is not a dependency clean bill of health, legal opinion, or binary provenance.

The [workflow](../../../.github/workflows/supply-chain.yml) checks the main and
fuzz Cargo.lock separately against one freshly cloned RustSec database, records
its exact Git revision, and fails on vulnerabilities and advisory warnings.
Cargo-deny checks licenses and dependency sources using the explicit repository
policy. The initial allowlist is intentionally conservative; unknown licenses
and sources require review. Duplicate dependency versions are reported, not
automatically treated as vulnerabilities. No advisory ignores are configured.

CycloneDX 1.5 JSON is generated per workspace crate for Linux x86-64 and Windows
x86-64 and separately for the Linux fuzz workspace. CLI normal/build dependency
trees are separate. These are source-resolution BOMs for default feature
selection, not observed binary contents; they exclude non-Rust system libraries,
the compiler, Python test dependencies and CI tool dependencies. The collector
checks BOM format, version, root identity and graph fields, not complete schema
conformance. Release-specific SBOM verification and publisher attestation remain
G12 tasks. License allowlisting does not discharge attribution/notice obligations.

## Reproduce

On Linux with Python 3.11+ and the repository Rust toolchain:

```sh
cargo install --locked --version 0.22.0 cargo-audit
cargo install --locked --version 0.19.7 cargo-deny
cargo install --locked --version 0.5.10 cargo-cyclonedx
scratch=$(mktemp -d)
python3 scripts/supply_chain.py --out "$scratch/evidence" --db "$scratch/rustsec"
```

The runner uses no wallet, keys, transaction submission or production service.
Network access is required for tool installation, registry metadata and advisory
database retrieval. Evidence and the database are kept outside the repository.
The collector records command exit codes, stdout/stderr, tool versions, source
commit and both lockfile hashes before/after. The workflow preserves evidence
even if a check fails and adds a SHA-256 manifest. A failure is not waived by
artifact creation; missing evidence is not a PASS.

## Review and release gate

Inspect status.json, both audit JSON files and cargo-deny diagnostic streams.
Review any warning, affected package, reachability, fixed version and license
obligations. Do not ignore findings solely to obtain a green workflow. Any
exception requires the owner's documented reason, affected scope, expiry and
recheck plan. No advisory exception is approved. Candidate version-scoped license allowances require owner review before release. Regenerate on the exact
release source, validate CycloneDX against its official schema, check release
dependency scope and license notices, and verify artifact integrity and
provenance before publication. Weekly audit runs detect newly published
advisories; this does not certify vulnerability absence.

## First completed audit and remediation — 2026-12-01

Source c6b6fecd1299beef72520d86d11fd4901821be5e, [workflow FAIL](https://github.com/HGUET/hguet/actions/runs/46547614522), [artifact 15440071360](https://github.com/HGUET/hguet/actions/runs/46547614522/artifacts/15440071360). Downloaded ZIP SHA-256 `7811bc6ce5c79e27c68bdbb74ddf10d8aa85c2935901df1b52cf017ae72f2339`; all 55 manifest entries verified. RustSec revision `8cfccd2c20916f01964332b40623bc7cb8e1f211`. Both lockfiles report the same two advisories, no informational warnings. License/source diagnostics report zero source errors, two workspace and three fuzz license errors. Both lockfiles unchanged during audit. CycloneDX commands exited zero but collector looked for bom.json instead of <crate>.cdx.json, so no BOM was accepted.

| Finding | Remediation / remaining gate |
| --- | --- |
| [RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html), url 2.5.8 | Candidate updates url to 2.5.9 and its required form_urlencoded to 1.2.3 in both locks. Checksums and dependency requirements taken from the official crates.io index. Fresh locked build and audit required; not yet verified. |
| [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html), curve25519-dalek 4.1.3 | OPEN, blocking. AVX-512 backend affected, stable 4.1.3 builds not affected per advisory but nightly builds require separate proof. ed25519-dalek 2.2.0 depends on curve25519-dalek ^4; patched curve requires >=5.1.0. Evaluate ed25519-dalek 3.0 API migration and full crypto regressions. No advisory ignored. |
| webpki-roots 0.26.11 and 1.0.12 | Candidate version-scoped CDLA-Permissive-2.0 allowance for CA data; owner must confirm license suitability and packaging notices before release. |
| libfuzzer-sys 0.4.10 | Candidate version-scoped NCSA allowance for developer-only fuzz tooling (in addition to MIT/Apache-2.0). Owner review and notices remain required. |
| Missing SBOM | Collector now uses default crate-name.cdx.json filename from pinned cargo-cyclonedx 0.5.10, preserving target separation and root validation. Rerun and schema validation required. |

No vulnerability exceptions, license compliance certification, or gate waiver. License allowances are scoped candidates, not an assertion of legal compliance; review before publishing or changing versions. No silent suppression of RustSec findings. Verify new lockfile resolution and tests before accepting URL remediation. Old measurements are tied to the old dependency set; repeat performance on final candidate.

## Accepted remediation — 2026-12-02

Exact accepted source `3f4b369860ecd55636aa1b87356ec0b2e2ba30e4`. All eight workflows concluded success on that SHA; all eight ZIP digests matched GitHub metadata; all 1,546 internal manifest entries verified with no unexpected files. Source identifiers matched. main was fast-forwarded from 4ae50a2 to the tested commit on 2026-12-02, without force or a new merge commit. Documentation following that commit records the evidence, not a new binary qualification.

[Supply chain run 46554178542](https://github.com/HGUET/hguet/actions/runs/46554178542), [artifact 15443325419](https://github.com/HGUET/hguet/actions/runs/46554178542/artifacts/15443325419), 68/68 hashes verified. RustSec snapshot 8cfccd2c20916f01964332b40623bc7cb8e1f211. Both workspace and fuzz audits return vulnerabilities.count=0 and empty warnings. 47/47 collector checks PASS, all 13 CycloneDX 1.5 source BOMs structurally accepted. Both lock hashes before/after match the committed candidate. URL and curve advisory remediation accepted; no advisory waivers. Full schema validation, attribution/notice review and release binary attestation remain required. See [CRYPTO_HARDENING.md](CRYPTO_HARDENING.md).
