# Implemented architecture

Status: unreleased 0.1.0-alpha.1, before the intelligence API extraction.

| Crate | Responsibility | Main issue |
| --- | --- | --- |
| hguet-core | Bounded wire parsing, signature verification, intent/scope checks, Loader-v3 account-data parsing | Separate raw evidence from policy-specific interpretation |
| hguet-policy | Restrictive local rules | Match is not approval |
| hguet-rpc | Explicit HTTPS transport, simulation, historical decoding, ALT/account/authority/effect analysis | Transport and interpretation coupled |
| hguet-signer | Transitional in-process refusal library; standalone process retired | CLI and benchmark migration pending |
| hguet (crates/hguet-cli) | Library pipeline, program inventory, flow, authority, diff, audit, reports, HTML, CLI and lab | Reusable intelligence lives inside CLI crate |

Development-only workspaces: fuzz, testing/rust-runtime and tools/validation. Their dependencies must not enter the installed product merely to support tests.

## Data path

Original bytes -> bounded parser -> signature/message/transaction identity -> program inventory -> flow/authority/diff and report.

Explicit RPC -> bounded transport -> untrusted metadata decoder -> attributed observation -> correlation with original-wire evidence. Historical audit verifies returned message signatures and binds the first signature to the requested identifier; it does not verify ledger inclusion. Current account reads are not historical state.

Combined report builds one inventory and derives both flow and authority views; it repeats the inventory for existing standalone contracts. Do not count it twice. Some other paths parse or interpret separately; parity tests guard semantics.

## Boundaries

- Legacy/v0 maximum 1232 bytes; v1 maximum 4096 bytes; implementation limits include 64 instructions and 96 v1 accounts. Encoded CLI input is bounded separately.
- Decoders are instruction-specific. Opaque DeFi, many extensions, hooks, multisig and account state remain incomplete.
- Gross declarations, CPI observations, balance differences and later state remain separate.
- Loader-v3 is an internal raw-data parser only; no owner/PDA/linkage/executable or deployed-code verification.
- HTTPS transport is synchronous, with request/response bounds and per-operation timeouts; no generalized batch budget or provider-origin model yet.
- Public SDK, unified evidence store, advanced graphs and structural diff alignment are not implemented.

[Target architecture](target.md) · [Evidence model](evidence.md) · [Program coverage](../../SUPPORTED-PROGRAMS.md)
