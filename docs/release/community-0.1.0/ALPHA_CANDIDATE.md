# Engineering baseline — 0.1.0-alpha.1

**Unreleased. Not an approved candidate.** Qualify exact current source and artifacts.

All 190 independent native SDK/LiteSVM groups passed at [03995d9](https://github.com/HGUET/hguet/actions/runs/47514711221), including locked graph verification, formatting, build, tests, Clippy and isolated execution. The [legacy runtime](https://github.com/HGUET/hguet/actions/runs/47514711262) passed at the same source. The redundant Python runtime directory is now retired; the separate phase acceptance workflow retains all existing phase checks. No prior result qualifies a later commit.

The independent native runtime graph remains blocked by [RustSec findings](../../../testing/rust-runtime/DEPENDENCIES.md); strict audit is unchanged. The native public Devnet smoke passed at [52f0b7d](https://github.com/HGUET/hguet/actions/runs/47518365339), replacing its Python driver. Native Agave passed all three actual comparisons at [83d999d](https://github.com/HGUET/hguet/actions/runs/47518600245); both Python SDK drivers and Solders requirements are removed. The full 227-scenario native benchmark regeneration and score parity are confirmed; final framework controls passed at [f21b551](https://github.com/HGUET/hguet/actions/runs/47600632850). The six legacy Python benchmark modules and requirements file are retired. Native supply-chain and both target ABI checks passed at ec6ab99; their Python scripts and inline crypto checks are retired. Only reproducible build and packaging Python sources remain; current cutover qualification remains pending. No release tag or binary publication approved.

[Release gates](RELEASE_GATES.md).
