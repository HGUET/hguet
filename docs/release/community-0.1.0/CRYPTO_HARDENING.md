# Ed25519 migration candidate

RUSTSEC-2026-0620: upgrade ed25519-dalek to 3.0.0 and resolve curve25519-dalek 5.1.0 in both lockfiles. Do not ignore the advisory or enable legacy_compatibility. Production verification remains verify_strict and rejects weak public keys. No change to wire encoding, signed message bytes, or domain separation.

This branch is not release-ready: Cargo-generated lockfiles must be recovered and committed after checking the candidate artifact, followed by locked CI, RustSec, SDK/runtime, fuzz, PQ and performance reruns on the committed candidate. The temporary resolver job must not be used as evidence of a locked release build from the original commit. No production key or network transaction is used. RFC 8032 test vector independently checks public signature verification, altered message/signature, noncanonical scalar and weak key rejection.

Previous remediation run 46548915917 passed license/source policy and all 13 BOM collector checks but still failed RustSec. Full Runtime, PQ and performance passed on 4ae50a2 separately. No release gate waived.

## Resolver evidence (2026-12-01)

- Source: `60b53b014699d56f2e60e1a55d4fa1e382dc2805`, run [46552546743](https://github.com/HGUET/hguet/actions/runs/46552546743), artifact [15442175869](https://github.com/HGUET/hguet/actions/runs/46552546743/artifacts/15442175869).
- ZIP SHA-256 `908ddc20e9f317cea51093f84babd8bcf1ba418810ee9b24660f1b891df81dd5`; 12/12 manifest entries verified. 317 passed, 0 failed, 6 ignored; release RFC 8032 test, strict Clippy and formatting passed.
- Recovered Cargo.lock SHA-256 `c472b5662b19456171a2d4289735d99aa968c6db5be8f74020febec740386bf6`, Git blob `94445affb5948f5a7b909d49afe2ebb05378a858`.
- Recovered fuzz/Cargo.lock SHA-256 `9980b1cc7a71d6a6a0ddefb807b6f4f12ac8d731284c4487a9e9e30041f85fde`, Git blob `4b16a6965933dab2c6cb828bb1c002f928145488`.
- Both graphs resolve only ed25519-dalek 3.0.0 and curve25519-dalek 5.1.0; neither enables legacy_compatibility. Source dependencies are crates.io only. No advisory exception added.

The next commit recovers those exact blobs and runs locked acceptance. Until all applicable jobs on that commit pass and evidence is reviewed, do not integrate into main. Resolver evidence is not final candidate evidence.
