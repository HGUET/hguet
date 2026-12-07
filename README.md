# HGUET

**Understand Solana transactions. Follow the evidence.**

HGUET Community Edition is a free, MIT-licensed, local-first Rust toolkit for Solana transaction intelligence and investigation. Decode original bytes, trace declared asset movements and authority changes, compare transactions and examine attributed historical or simulated observations without confusing evidence with assumptions.

No HGUET server, account, telemetry, wallet custody, signing or broadcasting. Optional network operations contact only an explicitly selected RPC provider.

> **Development preview · 0.1.0-alpha.1 · unreleased.** Build from source. No stable public SDK, published binaries or independent security certification. Implemented features are not necessarily release-qualified.

## Explore in minutes

```sh
git clone https://github.com/HGUET/hguet.git
cd hguet
cargo build --locked -p hguet
cargo run --locked -p hguet -- lab all --out hguet-demo-lab
```

Open the locally generated HTML reports. All lab transactions are synthetic and unsigned; never broadcast them. See [Quick start](QUICKSTART.md).

## CLI capabilities

| Capability | Command | Scope |
| --- | --- | --- |
| Transaction dossier | report | Wire identity, signature status, declared effects and authority |
| Program inventory | programs | Recognized layouts, account roles, explicit gaps |
| Asset movement | flow | Gross declared quantities, not actual net loss |
| Authority changes | authority | Proposed delegation, ownership and supported control changes |
| Transaction comparison | diff | Byte identity and positional differences, not semantic equivalence |
| Historical investigation | audit | Signature-bound public transaction, untrusted provider metadata |
| Advisory simulation | flow-rpc | Explicit RPC observations, not execution proof |
| Restrictive checks | inspect / check | Local policy and independently signed intent; never approval |
| Demonstration | lab / demo | Reproducible offline examples |

## Experimental Rust intelligence API

The existing `hguet` library exposes `intelligence::OfflineAnalysis`: one bounded offline session with typed reports. The following capabilities exist in source with regression tests, but are not a stable SDK or separate CLI commands:

- Evidence inventory, asset and authority graphs, unified address correlations.
- Historical and simulation reconciliation of selected native/token balance rows; token CPI links and explicit gaps.
- Comparison of two to eight supplied historical captures without provider voting.
- Loader-v3 captured deployment account inspection, snapshot comparison and static invocation links.
- Source-pinned Orca Whirlpool swap/swap_v2 and archived Jupiter v6 route declarations.

See [Rust API guide](docs/architecture/current.md), [evidence model](docs/architecture/evidence.md), [DeFi coverage](docs/architecture/defi.md), [supported programs](SUPPORTED-PROGRAMS.md), [CLI](docs/CLI.md) and [limitations](LIMITATIONS.md).

## Evidence, not assumptions

A decoded instruction is not an executed effect. A valid signature is not authorization. A provider observation is not independently verified chain state. An unknown value is not zero. HGUET keeps these categories separate, including missing and conflicting evidence.

## Direction

The Rust-only source cutover and standalone signer retirement are complete in source. Next: qualify the independent dependency graphs, validate against a representative public mainnet corpus, extend the evidence model and expose a coherent, versioned analytical API. The dedicated intelligence crate and stable SDK remain future work.

Community Edition remains the full free analytical engine. Future HGUET Professional is a separate local desktop product for visual investigation, workspaces, batch analysis and reporting. It will consume the same engine without requiring a HGUET backend. It is not available today.

[Product vision](docs/PRODUCT.md) · [Architecture](docs/architecture/README.md) · [Roadmap](docs/release/community-0.1.0/ROADMAP.md) · [Developer guide](CONTRIBUTING.md) · [Release readiness](docs/release/community-0.1.0/RELEASE_GATES.md) · [Security](SECURITY.md)

[Website](https://hguet.fr) · [Documentation index](docs/README.md) · [MIT license](LICENSE)
