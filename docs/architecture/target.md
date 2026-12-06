# Target architecture — reusable intelligence

**Design, partially implemented in the existing library.** The offline session `hguet::intelligence::OfflineAnalysis` provides immutable access to one decoded inventory and typed flow, authority and combined reports. The CLI combined report and historical audit use this session. External integration tests exercise the public API; no new crate or dependencies yet. Introduce a dedicated Rust library incrementally; preserve behavior of existing commands and versioned contracts during extraction. Do not rewrite the parser or duplicate semantic logic without a demonstrated defect.

```text
CLI / future Rust SDK consumers / future Professional Desktop
                           |
                   hguet-intelligence
       report, flow, authority, diff, audit, evidence
                 |                      |
          hguet-core              hguet-rpc
          wire / crypto          transport adapter

Independent dev workspaces: validation / runtime / fuzz / corpus
```

Dependency direction is conceptual: core must not depend on CLI or RPC; intelligence must not depend on terminal/UI; RPC transport must not import CLI or become the only way to provide observations. Policy may remain its own crate if justified. Check final crate boundaries for cycles before moving code.

## Extraction sequence

1. Inventory public types, call graph and contract fixtures. Establish current JSON/exit-code baselines including malformed, unsigned, partial and invalid signatures.
2. Move pure analytical modules (programs, flow, authority, diff, report) behind a library facade. Preserve one inventory per combined report; avoid extra parsing and duplicated models.
3. Move historical and RPC observation interpretation behind bounded input/transport interfaces. Provide an offline replay path with explicit source limits; no implicit network.
4. Isolate presentation (JSON serialization adapters as needed, HTML, command parsing, filesystem) from semantics. Retain existing crate exports as temporary adapters only where necessary.
5. Introduce typed errors and explicit analysis budgets; version the public API when contracts change. Add an independent consumer example importing the library rather than launching the executable.

## Advanced intelligence

A decoder registry identifies program ID, layout/version, account roles, evidence scope and unsupported cases. DeFi priority follows observed corpus gaps, not brand-name coverage. Authority graph distinguishes declared transitions from observed current/historical relations. Asset graph separates gross movement, net balances, fees/rent/supply and CPI; never double count. Structural diff aligns instructions deterministically, including repeated identical instructions, and retains exact byte identity. Deployment observation validates account roles, owner/PDA linkage and allocated payload digest; no executable equivalence or safety claim from a hash.

## Acceptance

- CLI fixture parity for unchanged contracts, deterministic reports and offline isolation.
- Reusable library example with no CLI dependency; clear error and evidence types.
- No production SDK/LiteSVM/validator or test-only signing dependencies.
- Retained semantic, negative and runtime coverage; performance measured on the same fixtures and exact source.
- No hidden network, keys, signing or service.

[Evidence design](evidence.md) · [Roadmap](../release/community-0.1.0/ROADMAP.md)
