# HGUET Community Edition 0.1.0-alpha.1 — draft release notes

**Internal candidate. Not published or approved.** Intended audience: developers and security reviewers assessing Solana transaction evidence. All claims must be revalidated against the exact alpha source before public publication.

## Proposed scope

- Local offline report, program identification, declared asset flow, authority evidence and semantic transaction diff for supported Solana wire forms and selected instruction families.
- JSON and passive standalone HTML reports, deterministic demo/lab and restrictive inspect/check.
- Explicit separation of decoded declarations from observed RPC evidence; provider-dependent history remains scoped and read-only.
- No automatic signing authorization, custody, mandatory Cloud, general DeFi coverage, x402 guarantee or released integrations.

## Proposed distribution

Linux x64 glibc and Windows x64 portable ZIPs only, subject to completed qualification. Prior internal candidate passed reproducibility, official CycloneDX schema, provenance and scoped hosted consumer tests; those results do not automatically qualify this version. Verify the inner ZIP attestation and checksums; use INSTALL.md.

## What reviewers should know

NOT_AUTHORIZED is intentional. Unknown or unsupported effects must remain visible. Synthetic benchmarks and bounded fuzzing are not independent certification. License and attribution review, broader independently sourced mainnet history, independent benchmark/security review status, consumer Windows 11 and final exact-source release evidence remain open. No real funds are required. No product tag or public download is created by this preparation. Report security issues through SECURITY.md. See LIMITATIONS.md and the release gate record in the repository.
