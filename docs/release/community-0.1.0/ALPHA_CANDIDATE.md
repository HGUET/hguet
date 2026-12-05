# Engineering baseline — 0.1.0-alpha.1

**Unreleased. Not an approved candidate.** Qualify the exact candidate source and artifacts.

Observed source: [6390029](https://github.com/HGUET/hguet/commit/63900290245f35c9f04c5affa6891616db486e78), after complete signer source removal.

| Check | Observation |
| --- | --- |
| [Supply chain and SBOM](https://github.com/HGUET/hguet/actions/runs/47452480130) | PASS |
| [Distribution](https://github.com/HGUET/hguet/actions/runs/47452480134) | PASS |
| [Fuzzing](https://github.com/HGUET/hguet/actions/runs/47452480108) | PASS |
| [Performance](https://github.com/HGUET/hguet/actions/runs/47452480167) | PASS |
| [Public historical smoke](https://github.com/HGUET/hguet/actions/runs/47452480152) | PASS |
| [Local Agave](https://github.com/HGUET/hguet/actions/runs/47452480104) | PASS |
| [Legacy runtime and phase acceptance](https://github.com/HGUET/hguet/actions/runs/47452480135) | Runtime comparisons, workspace build, Clippy, tests, native tool tests, benchmark and contracts passed; format failed |
| [Locked crypto](https://github.com/HGUET/hguet/actions/runs/47452480118) | Failed at fmt |
| [Native validation](https://github.com/HGUET/hguet/actions/runs/47452480218) | Failed at fmt |
| [Native runtime](https://github.com/HGUET/hguet/actions/runs/47452480094) | Build and execution checks passed; isolated graph audit failed |

The five reported fmt hunks were corrected in [c400e0a](https://github.com/HGUET/hguet/commit/c400e0a2e9af069120f125f040d14df0adcf6af4). All seven authority case IDs and local schema validation are now implemented in source; the expanded suite still needs current qualification. Independent runtime advisories remain open; see [actual dependency chains](../../../testing/rust-runtime/DEPENDENCIES.md). No previous result qualifies new source. No release tag or binary publication is approved.

[Release gates](RELEASE_GATES.md).
