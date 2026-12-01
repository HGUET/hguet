# Supply chain security — source evidence

Status: implementation checkpoint; hosted execution and artifact review pending.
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
recheck plan. No exception is currently approved. Regenerate on the exact
release source, validate CycloneDX against its official schema, check release
dependency scope and license notices, and verify artifact integrity and
provenance before publication. Weekly audit runs detect newly published
advisories; this does not certify vulnerability absence.
