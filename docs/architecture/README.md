# Architecture

Read [current implementation](current.md) for what exists today and [target architecture](target.md) for planned incremental changes. The [evidence model](evidence.md) is a design proposal; existing schemas are the current contract. [Security model](security.md) defines trust boundaries.

## Transitional signer material

The standalone isolation binary, Linux launcher, admission and replay-journal subsystem are retired. A transitional in-process CLI refusal and its analytical checks remain until the final [scope review](signer-scope.md) stage. No new signer functionality is planned.

[Product vision](../PRODUCT.md) · [Roadmap](../release/community-0.1.0/ROADMAP.md)
