# Independent runtime dependency blockers

The separate development-only graph audit on [6390029](https://github.com/HGUET/hguet/actions/runs/47452480094) reports five vulnerabilities and six warnings. The product supply-chain workflow passed on that same source; do not conflate these graphs.

The following immediate parents are derived from the committed runtime Cargo.lock. They identify actual dependency edges, not reachability or exploitability.

| Dependency | Advisory | Immediate parent / remediation boundary |
| --- | --- | --- |
| crypto-bigint 0.5.5 | RUSTSEC-2026-0387 | elliptic-curve 0.13.8 -> k256 0.13.4 -> solana-secp256k1-program 3.0.1 -> agave-precompiles 4.1.2 |
| curve25519-dalek 3.2.0 | RUSTSEC-2026-0620, RUSTSEC-2024-0344 | ed25519-dalek 1.0.1 -> agave-precompiles 4.1.2 |
| curve25519-dalek 4.1.3 | RUSTSEC-2026-0620 | ed25519-dalek 2.2.0, solana-address 2.6.1, solana-curve25519 4.0.1, solana-zk-sdk 5.0.1 |
| ed25519-dalek 1.0.1 | RUSTSEC-2022-0093 | agave-precompiles 4.1.2 |
| rand 0.7.3 | RUSTSEC-2026-0097 (unsound warning) | ed25519-dalek 1.0.1 |
| ansi_term 0.12.1 | RUSTSEC-2021-0139 (unmaintained) | litesvm 0.15.2 |
| bincode 1.3.3 | RUSTSEC-2025-0141 (unmaintained) | numerous Agave/Solana crates, including agave-precompiles |
| derivative 2.2.0 | RUSTSEC-2024-0388 (unmaintained) | ark-ec, ark-ff and ark-poly 0.4.2 |
| libsecp256k1 0.7.2 | RUSTSEC-2025-0161 (unmaintained) | agave-precompiles and solana-syscalls 4.1.2 |
| paste 1.0.15 | RUSTSEC-2024-0436 (unmaintained) | ark-ff 0.4.2 and 0.5.0 |

## Remediation plan

1. Check compatible upstream LiteSVM, Agave and Solana SDK releases together, including precompile, ZK and address crates. A direct leaf version bump cannot satisfy incompatible upstream semver constraints. Do not edit registry versions/checksums by hand.
2. Generate a candidate lock with Cargo in a separate validation checkout; check the exact inverse dependency graph and compare dependency/license/source audit evidence. Keep the known-compatible graph until a replacement is demonstrated.
3. Re-run independent SDK wire differential, actual local state transitions, rollback, v1, ALT and all preview properties; compare case IDs and semantic outcomes. Keep independent test expectations and network isolation.
4. If no compatible upstream release resolves all findings, document the blocker and assess a separately maintained runtime oracle only with equivalent independent semantics. Never substitute HGUET itself as its own runtime oracle.

No ignored advisories, warning exceptions or production dependency changes are introduced by this document. The strict audit remains a failing release gate until genuinely resolved. Do not remove the retained legacy oracle solely on the basis of source migration.

## Upstream comparison — 2026-12-07

Using cargo-audit 0.22.0 with [RustSec snapshot 3fb8d8a](https://github.com/RustSec/advisory-db/tree/3fb8d8a3cefedbe6f98a6ecea0b2af55080e800b) and warnings treated as failures:

| Lockfile audited | Vulnerability entries | Warnings |
| --- | ---: | ---: |
| [HGUET e217397](https://github.com/HGUET/hguet/blob/e217397a582f692053e9ae253d678db59615aba8/testing/rust-runtime/Cargo.lock) | 5 | 6 |
| [Upstream LiteSVM v0.18.3](https://github.com/LiteSVM/litesvm/blob/3d8710496e3b09451e8b556672fd98f21271388c/Cargo.lock) | 7 | 6 |

The upstream lock still contains the five existing crypto findings, plus two findings for its older serde_json. This compares upstream's own lockfile, not a HGUET migration candidate. More decisively, LiteSVM v0.18.3 constrains agave-precompiles to the 4.3.2 line, and its locked 4.3.2 still uses ed25519-dalek 1.0.1. A version bump alone therefore does not close the gate. Keep the compatible test graph and its existing coverage until a replacement is demonstrated.

The native runtime workflow records the three raw exit codes (RustSec, license/source checks, unchanged lockfile) in audit-status.tsv, alongside their separate logs. Any failing check still fails the workflow.

## Registry compatibility check — 2026-12-11

LiteSVM 0.18.4 still constrains its optional `precompiles` feature to
`agave-precompiles ~4.3.2`, whose 4.3.2 release uses
`ed25519-dalek =1.0.1` as a normal dependency. Version 4.5.0 lists that
old Ed25519 crate only as a development dependency, but lies outside the
LiteSVM feature's range. Separately, the published 4.5.0 syscalls crate
still takes `solana-curve25519 4.x`, which requires `curve25519-dalek 4.x`.
These are registry manifest checks, not a full candidate audit.

## Runtime lock maintenance — 2026-12-12

The strict hosted audit at [40747e8](https://github.com/HGUET/hguet/actions/runs/48850015282)
also detected yanked `ecdsa 0.17.0`. Updating to the non-yanked
`0.17.1` removes that warning. Cargo also adjusted selections between the
existing `getrandom` entries; it added no packages and changed no other
package versions. Against RustSec snapshot `9af89d8`, the runtime lock
still has five vulnerability findings and six advisory warnings. The
license policy still rejects the 0BSD-only `enum-iterator` and
`enum-iterator-derive` packages. None of these checks has been relaxed.
