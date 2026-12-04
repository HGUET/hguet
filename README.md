# HGUET

**Open-source Solana transaction intelligence.** Inspect. Compare. Understand. Verify.

HGUET Community Edition is a free MIT-licensed Rust toolkit for developers, auditors and automated systems. Analyze original transaction bytes locally, examine declared asset movements and authority changes, compare messages, and investigate historical transactions with explicit evidence boundaries.

No account, private keys, signing, broadcast, telemetry or HGUET server. Optional RPC queries use a provider explicitly selected by the operator.

**Status:** unreleased 0.1.0-alpha.1. The local-only architecture requires fresh qualification; no public binary release or independent security certification.

## Quick start

```sh
git clone https://github.com/HGUET/hguet.git
cd hguet
cargo build --locked -p hguet
cargo run --locked -p hguet -- lab all --out hguet-demo-lab
```

Open the generated diff.html or authority.html. Synthetic unsigned fixtures must never be broadcast. See [Quick start](QUICKSTART.md) and [Demo Lab](docs/DEMO_LAB.md).

## Capabilities

| Command | Purpose |
| --- | --- |
| report / programs | Original-wire evidence and supported program inventory |
| flow / authority | Declared asset movements and authority changes |
| diff | Original message and instruction changes |
| inspect / check | Restrictive policies and independently signed intent |
| audit | Signature-bound public historical RPC evidence |
| flow-rpc | Explicit advisory simulation |
| lab / demo | Reproducible offline examples |
| doctor / config show | Local configuration |

Report output is JSON or passive standalone HTML where supported. See [CLI reference](docs/CLI.md), [supported programs](SUPPORTED-PROGRAMS.md), [limitations](LIMITATIONS.md) and [security policy](SECURITY.md). Unknown is never zero or safe; no result grants signing authorization.

## Product direction

Community Edition remains free and open source, with the analytical core and reusable API as its primary focus. Future HGUET Professional is a separately developed commercial desktop application for visual investigation, local workspaces, batch analysis and reporting. It will reuse the free engine and will not require a HGUET service. No desktop application is available yet.

[Architecture](docs/architecture/current.md) · [Roadmap](docs/release/community-0.1.0/ROADMAP.md) · [Release gates](docs/release/community-0.1.0/RELEASE_GATES.md) · [Contributing](CONTRIBUTING.md) · [Website](https://hguet.fr)
