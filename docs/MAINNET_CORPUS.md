# Public mainnet validation corpus — plan

**Started: 1 of 100 target cases.** The documented Devnet historical fixture is not counted. This corpus complements independent synthetic SDK/LiteSVM and local Agave verification.

## Initial target

100 distinct, independently attributed public historical transactions, with a primary category per case to avoid double counting.

| Primary category | Target |
| --- | ---: |
| SOL transfers | 10 |
| SPL Token | 15 |
| Token-2022 | 10 |
| DeFi swaps | 20 |
| Authority changes | 10 |
| Complex CPI | 15 |
| Failed transactions | 10 |
| ALT / complex formats | 10 |
| Total | 100 |

Stratify by format, program, success/failure, supported/opaque layouts and account-resolution status. If a desired case cannot be sourced, record the gap. This is coverage-oriented sampling, not a statistical prevalence or detection-rate study.

## Proposed fixture contract

Public signature, network, slot, requested commitment; original wire and hashes; attributed raw provider metadata where permissible; capture timestamp, provider origin and schema version; independently derived expectations with rationale; expected unknowns, conflicts and limitations. Keep numeric literals exact, including integers above JavaScript's safe integer range. No private keys, confidential endpoints, unpublished transactions or customer data.

Use read-only historical requests. Store bounded fixtures or reproducible manifests with digests; respect upstream data terms. Offline replay is the default regression path. Optional live refresh reports unavailable/pruned/rate-limited cases separately and does not overwrite fixtures silently.

## Validation

Compare local signature and wire identity, program/account roles, declared and observed quantities, historical CPI and balance metadata, failure/fee semantics and explicit unresolved fields. Derive expectations independently of the HGUET implementation. Record per-property PASS/FAIL/NOT_TESTED/NOT_APPLICABLE, exact source and fixture revision. Second-provider agreement is corroboration, not independent proof of chain inclusion.

Acceptance: 100 distinct attributed examples as a target, reviewable case IDs and expectations, exact quantities preserved, deterministic offline replay, actual coverage gaps reported and no inflated real-world accuracy claim.

## Committed cases

| Case | Primary category | Scope |
| --- | --- | --- |
| [mainnet-sol-transfer-001](../testing/history/mainnet-sol-transfer-001.json) | SOL transfer (1/10) | Legacy System Program transfer, Compute Budget declarations, and separate network fee |

The first case contains original base64 transaction bytes from Solana's public mainnet RPC and a bounded projection of its historical metadata. PublicNode's parsed response independently corroborated the slot, transaction status, fee, pre/post balances and transfer details. The expected deltas are hand-checked: source `−1,284,995`, destination `+1,279,895`, reported fee `5,100` lamports. The wire and message SHA-256 digests and the Ed25519 verification were checked separately from HGUET. Two RPC responses still do not establish inclusion or finality independently of the providers.

Replay the committed case without contacting either provider:

```sh
cargo test --locked -p hguet --test mainnet_corpus
```

This case does not cover failed execution, SPL tokens, CPI, ALT resolution or DeFi. It says nothing about traffic prevalence or general accuracy.
