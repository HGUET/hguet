# Product vision and boundaries

## Mission

Make the structure, economic meaning and control implications of Solana transactions inspectable with explicit evidence. HGUET is an analytical toolkit, not a wallet, security gateway, trading service or hosted intelligence platform.

Primary users: developers integrating transactions, auditors investigating changes and researchers studying public transactions and programs.

## Community Edition

The complete analytical engine remains free and MIT-licensed: supported decoders, evidence correlation, policy analysis, Rust API, CLI and machine-readable reports. No proprietary backend, remote license enforcement or mandatory paid service. External RPC is explicit and subject to the selected provider's own terms and limits.

Target workflow: load bytes or an explicitly requested historical transaction; identify the message; inspect instructions, movement and authority; trace claims to evidence; compare changes; export a reproducible report.

Current source supports local analysis and selected RPC observations. Experimental typed offline evidence, asset/authority graphs, unified correlations, selected historical/simulation reconciliation, CPI links, multi-source capture comparison, Loader-v3 deployment observations and bounded Orca/Jupiter declarations are implemented in source. Stable SDK, dedicated intelligence crate, broader evidence provenance and representative mainnet corpus remain open.

## Professional Desktop (future, separate product)

Use the same free engine for a local visual investigation environment. Potential commercial value: interactive views, investigation workspaces, batch analysis, local case management, history and professional reporting. Do not fork analytical semantics or artificially restrict Community decoders. No hosted dependency is needed. Licensing and UX are separate future decisions; no desktop deliverable is required for Community 0.1.0.

## Non-goals

- Wallet creation, key custody, signing, broadcasting or transaction approval.
- Proprietary remote analysis, centralized monitoring or hidden network calls.
- Universal safe/unsafe verdicts, guaranteed loss prevention or automatic attribution of malicious intent.
- Full chain indexing or consensus verification for the first release.
- Infrastructure work with no retained analytical or security value.

## Success criteria

A third party can reproduce offline analysis, identify supported scope, understand gaps, compare independently attributed public examples, and embed the free engine without importing terminal/UI behavior. See [release gates](release/community-0.1.0/RELEASE_GATES.md) and [roadmap](release/community-0.1.0/ROADMAP.md).
