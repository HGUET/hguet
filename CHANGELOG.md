# Changelog

## 0.1.0-alpha.1 — unreleased candidate

Development record, not published release notes. The alpha candidate is prepared but not approved or published. Source-attributed results and outstanding failures: [VERIFICATION.md](docs/release/community-0.1.0/VERIFICATION.md).

### Added

- Reusable Rust analysis library, opt-in scoped analysis v2, bounded stdin, text output, offline doctor and policy demo.
- Program Intelligence for selected System, SPL Token, Token-2022, Compute Budget, Memo, ATA and ALT instructions.
- Asset Flow and RPC Flow with separate raw declarations, provider observations, CPI/net rows and evidence pointers.
- Authority Intelligence for selected delegate, ownership, freeze/thaw, close, extension and ALT control declarations.
- Semantic Transaction Diff with exact message identity, instruction fingerprints, account privileges, resources, opaque payload hashes and positional differences.
- Historical Audit with local signature binding and provider-reported historical metadata; no current account reads.
- Passive standalone HTML output for seven inventory commands and combined offline transaction dossier.
- Six-case deterministic Security Demo Lab, JSON/HTML export, SHA-256 manifest and no overwrite.
- Separate versioned JSON contracts and SDK/CLI regression suites for new reports.

### Hardened and verified

- Fail-closed mandatory runtime acceptance, exact expected rejection assertions, isolated runner toolchain and diagnostic artifacts.
- Single-parse reuse in analysis, typed scoped policy results, v2 error contracts and evidence links.
- Defensive RPC stage regression tests and UTF-8-safe provider error truncation.
- Scoped LiteSVM comparisons, SDK differential fixtures, historical adversarial fixtures, HTML escaping and passive markup tests.
- Latest measured full Runtime CI at 29486e4: 315 workspace tests passed (6 ignored), 13 mandatory runtime cases, 49 additional SDK/CLI groups, 120 SDK differential cases, 2 actual rollback cases and 227 synthetic scenario passes; formatting and strict Clippy passed. PQ succeeded at fb834f0 before Python-only additions.
- Added first published signed historical fixture from official Solana documentation and separate read-only public Devnet smoke; new hosted results pending.

### Documentation

- Rewritten README, current CLI and architecture references, documentation index, coverage/limitations and measured verification record.
- Historical specifications retained separately from current behavior and release targets.

### Not yet released

Broader runtime and public historical verification, semantic mandates, x402 exact SVM, released SDK integrations, optional MCP, DOT, independently reviewed benchmark and verified release packaging remain open. No signing authorization, custody, public paid Cloud or general safety guarantee.

### Candidate distribution

- Updated local workspace and fuzz package versions only; third-party dependency versions retained.
- Internal reproducible Linux and Windows distributions passed scoped consumer CI at cf4b7f8 before the version bump. Rebuild and requalify the alpha source.
- Added source SBOM schema validation, scoped third-party notices, package provenance, ABI checks and installation instructions. Consumer Windows 11 and legal review are still open.
- See [draft alpha release notes](docs/release/community-0.1.0/ALPHA_RELEASE_NOTES.md) and [installation](docs/release/community-0.1.0/INSTALL.md).
