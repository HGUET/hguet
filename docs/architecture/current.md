# Implemented architecture

Unreleased 0.1.0-alpha.1. Reviewed 2026-12-07 against [e217397](https://github.com/HGUET/hguet/commit/e217397a582f692053e9ae253d678db59615aba8). This is a source inventory, not release qualification.

| Crate | Responsibility | Remaining boundary |
| --- | --- | --- |
| hguet-core | Bounded wire parsing, strict signature verification, intent/scope checks, Loader-v3 account-data parsing | Separate raw evidence from policy-specific interpretation |
| hguet-policy | Restrictive local rules | Match is not approval |
| hguet-rpc | Explicit HTTPS transport, simulation, historical decoding, ALT/account/authority/effect analysis | Further separate transport and interpretation |
| hguet (crates/hguet-cli) | Typed intelligence library, CLI, reports, HTML and lab | Stable SDK and dedicated intelligence crate not yet delivered |

Development-only independent workspaces: fuzz, testing/rust-runtime and tools/validation. Their test dependencies must not enter the installed product. The Rust-only migration inventory is empty; qualification remains separate.

## Data path

Original bytes -> bounded parser -> signature/message/transaction identity -> one program inventory -> flow/authority/evidence/graphs and report.

Explicit RPC or supplied captures -> bounded decoding -> untrusted attributed observations -> reconciliation and correlations. Historical audit verifies returned message signatures and binds the first signature to the requested identifier; it does not verify ledger inclusion. Current account reads are not historical state.

## Experimental Rust API

`hguet::intelligence::OfflineAnalysis::parse(&bytes)` creates an immutable offline session. `programs()`, `flow()`, `authority()` and `into_report()` expose existing views. `evidence()`, `asset_graph()`, `authority_graph()`, `unified()` and `defi()` expose experimental typed reports; the CLI contracts are not implicitly changed.

```rust
use hguet::intelligence::OfflineAnalysis;

fn inspect(bytes: &[u8]) -> Result<(), String> {
    let session = OfflineAnalysis::parse(bytes)?;
    let report = session.unified()?;
    assert!(!report.authorization_proven);
    Ok(())
}
```

Use a local path dependency on the hguet package for experiments; it has publish=false. No API stability promise.

| Module | Implemented scope |
| --- | --- |
| evidence / asset_graph / authority_graph / unified | Original-wire evidence IDs, gross movement, ordered role transitions and resolved-address correlations |
| reconciliation / simulation_reconciliation / token_reconciliation | Selected native/token balance comparisons, fee isolation and explicit unknowns |
| cpi_intelligence | Parent instruction and token-balance identity links, not causal call reconstruction |
| multi_source | Two to eight supplied historical captures, field disagreement and declared origin groups |
| deployment | Captured Loader-v3 owner/executable/pointer/slot checks, payload hashes and snapshot comparison |
| defi / jupiter | Source-pinned Orca swap/swap_v2 and archived Jupiter v6 route declarations |
| diff | Positional comparison, not structural alignment |

See [evidence model](evidence.md) and [DeFi decoder details](defi.md) for precise schema versions and boundaries.

## Boundaries

- Legacy/v0 maximum 1232 bytes; v1 maximum 4096 bytes; implementation limits include 64 instructions and 96 v1 accounts. Encoded CLI input is bounded separately.
- Decoders are instruction-specific. Many Token-2022 extensions, hooks, multisig and account-state semantics remain incomplete.
- Gross declarations, CPI observations, balance differences and later state remain separate.
- Loader-v3 captures do not establish PDA derivation, verified provider provenance, executable identity or historical deployed behavior.
- HTTPS transport is synchronous, with request/response bounds and per-operation timeouts; generalized batch budgets and authenticated provider identity remain open.
- Stable SDK, broad real-mainnet qualification, persistent evidence store and structural diff alignment remain future work.

[Target architecture](target.md) · [Evidence model](evidence.md) · [Program coverage](../../SUPPORTED-PROGRAMS.md) · [Roadmap](../release/community-0.1.0/ROADMAP.md)
