# Current limitations — unreleased developer preview

The implemented source is an analytical toolkit, not a production security or signing enforcement product. Planned architecture is described separately in [roadmap](docs/release/community-0.1.0/ROADMAP.md).

| Area | Boundary |
| --- | --- |
| Authorization | No result permits signing or broadcasting. DENY is a supported restrictive violation; UNKNOWN and scoped MATCH are not approval. |
| Wire | Selected legacy/v0/v1 cases validated against SDK/runtime; implementation bounds may reject other transactions. Not comprehensive live compatibility. |
| Programs | Instruction-specific layouts; many Token-2022 extensions, hooks, multisig, Stake, Loader and DeFi semantics incomplete. |
| Asset flow | Gross declarations are not net loss or wallet-specific spend. Experimental graphs and reconciliation compare selected native/token rows; fees, rent, supply, CPI and withheld amounts are not globally reconciled. Unknown is not zero. |
| Authority | Experimental authority graphs preserve declared changes but do not prove current permissions, effective control, irreversibility or final state. Approvals are not additive. |
| Diff | Positional comparison and fingerprints, not edit alignment or semantic equivalence. ALT references are not resolved addresses. |
| RPC | Explicit single-provider observations; simulation uses replacement blockhash and sigVerify=false. Later state reads are non-atomic. Original bytes disclosed to provider. |
| History | Requests finalized metadata and verifies returned signatures; no independent inclusion/finality/consensus proof or full historical state reconstruction. Broader mainnet corpus open. |
| Program deployment | Experimental captured Loader-v3 inspection checks reported owner, executable flags, pointer linkage and slot and hashes payloads; no PDA derivation, authenticated provenance, executable identity or historical code proof. |
| Policy / intent | Exact message binding and limited direct restrictions do not establish general purpose authorization or total spending bounds. |
| Reports | Passive HTML may contain sensitive transaction data. Not authenticated reports, comprehensive browser/accessibility audit or DOT export. |
| Verification | Tests scoped to exact source and fixtures; synthetic benchmark is not independent audit or real-traffic accuracy study. |
| SDK / release | Experimental Rust API exists; no stable released intelligence SDK, public binary or Professional Desktop. No signer functionality is provided. |

See [program coverage](SUPPORTED-PROGRAMS.md), [evidence model](docs/architecture/evidence.md), [security](SECURITY.md) and [release gates](docs/release/community-0.1.0/RELEASE_GATES.md).
