# Architecture

Read [current implementation](current.md) for what exists today and [target architecture](target.md) for planned incremental changes. The [evidence model](evidence.md) is a design proposal; existing schemas are the current contract. [Security model](security.md) defines trust boundaries.

## Transitional signer material

The following describe the old refusal-only subsystem, not product goals: [scope review](signer-scope.md), [isolation](trusted-signer-isolation.md), [Linux launcher](linux-signer-sandbox.md), [protected replay](protected-signer-replay.md), [rollback design](journal-rollback-protection.md). Keep them accurate until the subsystem and callers are removed or narrowed. No new signer functionality is planned.

[Product vision](../PRODUCT.md) · [Roadmap](../release/community-0.1.0/ROADMAP.md)
