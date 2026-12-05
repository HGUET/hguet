# Signer retirement — retained scope and verification

The standalone signer subsystem has been removed from the Community source. HGUET remains an analytical engine, not a wallet or signing gateway. Removal is not release qualification.

## Removed

- Standalone isolation binary, launcher, sandbox, admission and replay-journal machinery; 13 obsolete Python scripts and their OS-specific checks.
- Refusal-only command, signer crate, process and refusal schemas, obsolete validation and packaging consumers.

The production workspace now has four crates. The benchmark uses the actual `check` output only; report format v3 explicitly distinguishes missing boundary evidence from PASS. Earlier v2 confirmation totals are not directly comparable. Linux and Windows packages each contain one CLI binary. The SBOM validator requires nine documents (four workspace crates on two targets plus fuzz).

## Preserved

- Original-wire parsing and Ed25519 verification, independent issuer pin, exact message binding, network and validity interval, mint/source caps and unknowns.
- Read-only `signing-boundary` contract, explicit no-authorization fields and project-wide no-signing/no-broadcast source tripwire.
- Independently validated actual CLI analysis, wrong issuer pin, forged approval rejection, forbidden offline RPC and rejection of the retired command.
- New fixed-clock Rust pipeline regression for invalid pin, altered intent signature, changed transaction, wrong network, expiry and invalid transaction signature.
- Existing independent SDK/runtime, fuzz, policy, contract and benchmark fixtures.

The term signer in Solana transaction required signers and authority remains essential and is not removed from analytical terminology.

## Verification pending

Require locked workspace and fuzz builds/metadata, strict formatting and Clippy, tests, independent runtime, full benchmark, native contracts, supply chain and package qualification. The minimal lockfile change removes only the local signer package and its CLI dependency edge; every dependency of that package was already a direct CLI dependency. No registry version or checksum changed. Cargo verification of the committed lockfiles is mandatory. The independent runtime graph has separate unresolved RustSec findings; no exclusions have been added.

[Current architecture](current.md) · [Roadmap](../release/community-0.1.0/ROADMAP.md)
