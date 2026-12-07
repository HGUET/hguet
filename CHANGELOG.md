# Changelog

## Unreleased — 0.1.0-alpha.1 development

- Retired standalone signer isolation process, launcher/sandbox/admission/replay machinery and 13 obsolete Python scripts. Removed the remaining CLI refusal command, library and schema; preserved the read-only analysis contract and migrated benchmark consumers to report v3.

- Local-first MIT transaction intelligence: original-wire report, program inventory, asset flow, authority, positional diff, restrictive policy, signed intent and opt-in RPC.
- Combined report identity distinguishes original message from complete transaction and signature status.
- Experimental Loader-v3 captured account inspection, authority/payload comparison and static invocation links; not deployed-program verification.
- Separate Rust SDK/LiteSVM and validation workspaces; Rust-only source cutover complete, exact-source qualification pending.
- Product crypto pins ed25519-dalek 3.0.0 and curve25519-dalek 5.1.0; serde_json locks updated to 1.0.157.
- Experimental offline intelligence session, evidence inventory, asset and authority graphs, unified correlations, native/token reconciliation, CPI links and multi-source historical comparison.
- Source-pinned Orca Whirlpool swap/swap_v2 and archived Jupiter v6 route declarations; independent mainnet qualification pending.
- Documentation distinguishes implemented experimental APIs from release-qualified contracts; prioritizes independent runtime audit and real mainnet validation.

No public release. Planned work is tracked in the [roadmap](docs/release/community-0.1.0/ROADMAP.md), not represented as delivered.
