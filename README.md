# HGUET

**Understand Solana transactions. Follow the evidence.**

HGUET Community Edition is a free, MIT-licensed, local-first Rust toolkit for transaction intelligence and investigation. Inspect original transaction bytes, understand declared asset movements and authority changes, compare messages and interpret public historical observations without confusing evidence with assumptions.

No HGUET server, account, telemetry, wallet custody, signing or broadcasting. Optional network operations contact only an explicitly selected RPC provider.

> **Development preview · 0.1.0-alpha.1 · unreleased.** Build from source. No stable public SDK, public binary release or independent security certification.

## Explore in minutes

```sh
git clone https://github.com/HGUET/hguet.git
cd hguet
cargo build --locked -p hguet
cargo run --locked -p hguet -- lab all --out hguet-demo-lab
```

Open the locally generated HTML reports. All lab transactions are synthetic and unsigned; never broadcast them. See [Quick start](QUICKSTART.md).

## What works today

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

See [supported programs](SUPPORTED-PROGRAMS.md), [CLI](docs/CLI.md) and [limitations](LIMITATIONS.md).

## The evidence principle

A decoded instruction is not an executed effect. A valid signature is not authorization. A provider observation is not independently verified chain state. An unknown value is not zero.

HGUET preserves these distinctions. The planned Evidence Engine will make provenance, scope, missing information and conflicting observations first-class types.

## Direction

With the standalone signer subsystem retired from source, complete Rust-only tooling, extract a reusable intelligence API and validate it against a representative public mainnet corpus. Advanced asset reconciliation, authority graphs, structured diff and deployment intelligence are planned, not shipped.

Community Edition remains the full free analytical engine. Future HGUET Professional is a separate local desktop product for visual investigation, workspaces, batch analysis and reporting. It will consume the same engine without requiring a HGUET backend. It is not available today.

[Product vision](docs/PRODUCT.md) · [Architecture](docs/architecture/README.md) · [Evidence model](docs/architecture/evidence.md) · [Roadmap](docs/release/community-0.1.0/ROADMAP.md) · [Developer guide](CONTRIBUTING.md) · [Release readiness](docs/release/community-0.1.0/RELEASE_GATES.md) · [Security](SECURITY.md)

[Website](https://hguet.fr) · [Documentation index](docs/README.md) · [MIT license](LICENSE)
