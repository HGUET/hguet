# Engineering baseline — 0.1.0-alpha.1

**Unreleased. Not an approved candidate.** Qualify exact current source and artifacts.

All 190 independent native SDK/LiteSVM groups passed at [03995d9](https://github.com/HGUET/hguet/actions/runs/47514711221), including locked graph verification, formatting, build, tests, Clippy and isolated execution. The [legacy runtime](https://github.com/HGUET/hguet/actions/runs/47514711262) passed at the same source. The redundant Python runtime directory is now retired; the separate phase acceptance workflow retains all existing phase checks. No prior result qualifies a later commit.

The independent native runtime graph remains blocked by [RustSec findings](../../../testing/rust-runtime/DEPENDENCIES.md); strict audit is unchanged. Historical/Agave, benchmark and release tooling remain to migrate. No release tag or binary publication approved.

[Release gates](RELEASE_GATES.md).
