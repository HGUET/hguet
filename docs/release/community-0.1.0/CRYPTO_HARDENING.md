# Ed25519 migration candidate

RUSTSEC-2026-0620: upgrade ed25519-dalek to 3.0.0 and resolve curve25519-dalek 5.1.0 in both lockfiles. Do not ignore the advisory or enable legacy_compatibility. Production verification remains verify_strict and rejects weak public keys. No change to wire encoding, signed message bytes, or domain separation.

This branch is not release-ready: Cargo-generated lockfiles must be recovered and committed after checking the candidate artifact, followed by locked CI, RustSec, SDK/runtime, fuzz, PQ and performance reruns on the committed candidate. The temporary resolver job must not be used as evidence of a locked release build from the original commit. No production key or network transaction is used. RFC 8032 test vector independently checks public signature verification, altered message/signature, noncanonical scalar and weak key rejection.

Previous remediation run 46548915917 passed license/source policy and all 13 BOM collector checks but still failed RustSec. Full Runtime, PQ and performance passed on 4ae50a2 separately. No release gate waived.
