# Engineering baseline — 0.1.0-alpha.1

**Unreleased. Not an approved candidate.** Qualify exact current source and artifacts.

At [2d050d7](https://github.com/HGUET/hguet/actions/runs/47509850290), locked native graph verification, formatting, build, tests, Clippy and the isolated SDK/LiteSVM step succeeded (166 case groups). The five native replacement suites are now the sole active authority, Token-2022 extension, ALT lifecycle, Flow and Programs drivers. The prior [legacy runtime](https://github.com/HGUET/hguet/actions/runs/47509850369) also succeeded at that source. This does not certify a later commit or the dependency audit.

The independent native runtime graph remains blocked by [RustSec findings](../../../testing/rust-runtime/DEPENDENCIES.md); strict audit is unchanged. Diff Preview also passed locked build, Clippy and isolated execution at [e4b6e16](https://github.com/HGUET/hguet/actions/runs/47510277859), and its redundant Python driver was retired. HTML and Lab remain pending. The remaining Python suite and release tooling still need migration. No release tag or binary publication approved.

[Release gates](RELEASE_GATES.md).
