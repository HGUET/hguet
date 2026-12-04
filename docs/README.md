# Documentation

- [Quick start](../QUICKSTART.md), [CLI](CLI.md), [Demo Lab](DEMO_LAB.md), [supported programs](../SUPPORTED-PROGRAMS.md), [limitations](../LIMITATIONS.md), [security](../SECURITY.md).
- [Architecture](architecture/current.md), [local signer isolation](architecture/trusted-signer-isolation.md), [Linux sandbox](architecture/linux-signer-sandbox.md), [protected replay](architecture/protected-signer-replay.md), [journal rollback](architecture/journal-rollback-protection.md).
- [Roadmap](release/community-0.1.0/ROADMAP.md), [release gates](release/community-0.1.0/RELEASE_GATES.md), [installation](release/community-0.1.0/INSTALL.md), [candidate](release/community-0.1.0/ALPHA_CANDIDATE.md).
- [Runtime tests](../testing/runtime/README.md), [benchmark](../testing/README.md), [fuzzing](../fuzz/README.md), [public history](../testing/history/README.md).

## Machine-readable contracts

Default inspect/check analysis remains v1; report v2 is opt-in. The independent inventory reports have separate versioned JSON contracts.

| Contract | Documentation |
| --- | --- |
| Signed intent, verdict, refusal | [v1](../protocol/v1/README.md) |
| Analysis | [v2](../protocol/v2/README.md) |
| Program inventory | [programs](../protocol/programs/v1/README.md) |
| Asset flow | [flow](../protocol/flow/v1/README.md) |
| RPC flow | [flow-rpc](../protocol/flow-rpc/v1/README.md) |
| Authority | [authority](../protocol/authority/v1/README.md) |
| Diff | [diff](../protocol/diff/v1/README.md) |
| Historical audit | [audit](../protocol/audit/v1/README.md) |
| Combined report | [report](../protocol/report/v2/README.md) |
| HTML | [html](../protocol/html/README.md) |
| Lab | [lab](../protocol/lab/v1/report.schema.json) |

- [Rust-only tooling migration](release/community-0.1.0/RUST_ONLY.md).
