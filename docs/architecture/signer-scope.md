# Signer scope review — Phase 0 decision gate

The current hguet-signer crate and launcher, admission, sandbox and replay scripts belong to an earlier product direction. The crate refuses every signing request; it has no keys, real signing or broadcast. The intelligence product does not need to implement or simulate a wallet.

**Preferred direction:** remove the standalone refusal-only signer subsystem if useful analytical checks can be retained without it. This document does not remove code, schemas or tests and does not declare the decision implemented.

## Review checklist

1. Map callers of hguet-signer, signer-preflight, isolation binary, launcher scripts, replay/journal tooling, JSON schemas, packaging manifests, workflows and fixtures.
2. Identify transferable checks: original-wire/signature validation, independently pinned signed intent, restrictive policy, invalid input handling and no-authorization invariant.
3. Identify tests protecting retained analysis versus tests solely of a retired process/launcher. Preserve equivalent coverage of retained properties.
4. Decide whether existing refusal contracts must be retained temporarily or removed in a documented breaking pre-release change. Update CLI help, docs, manifests, tests and validation catalogue in the same change.
5. Remove obsolete code and dependencies only after the remaining product compiles and its tests pass. Do not claim OS isolation for a removed or untested component.

Until implemented, existing signer remains refusal-only and its acceptance gates remain in force. Do not port large signer-specific Python scripts to Rust merely to reach zero Python if their subsystem is being retired.

[Current architecture](current.md) · [Target architecture](target.md) · [Roadmap](../release/community-0.1.0/ROADMAP.md)
