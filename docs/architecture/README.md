# Architecture

Read [current implementation](current.md) for what exists today and [target architecture](target.md) for planned incremental changes. The [evidence model](evidence.md) describes implemented experimental Rust reports and remaining design work; existing CLI schemas remain the current command contracts. See [DeFi declaration intelligence](defi.md) for source-pinned protocol layouts. [Security model](security.md) defines trust boundaries.

## Retired signer subsystem

The standalone isolation binary, Linux launcher, admission and replay-journal subsystem are retired. The refusal-only CLI command and crate are also removed. See the [retained analytical invariants](signer-scope.md). No signing functionality is planned.

[Product vision](../PRODUCT.md) · [Roadmap](../release/community-0.1.0/ROADMAP.md)
