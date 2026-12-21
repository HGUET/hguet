# Public mainnet validation corpus — plan

**Started: 12 of 100 target cases.** The documented Devnet historical fixture is not counted. This corpus complements independent synthetic SDK/LiteSVM and local Agave verification.

## Initial target

100 distinct, independently attributed public historical transactions, with a primary category per case to avoid double counting.

| Primary category | Target |
| --- | ---: |
| SOL transfers and funding | 10 |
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
| [mainnet-spl-transfer-checked-001](../testing/history/mainnet-spl-transfer-checked-001.json) | SPL Token (1/15) | Legacy TransferChecked, program/mint/decimals identity and exact paired token deltas |
| [mainnet-failed-v1-001](../testing/history/mainnet-failed-v1-001.json) | Failed transaction (1/10) | V1 failure before a declared SOL transfer; reported fee is the only changed lamport balance |
| [mainnet-token-2022-cpi-v0-001](../testing/history/mainnet-token-2022-cpi-v0-001.json) | Token-2022 (1/10) | V0 Token-2022 TransferChecked CPI through a lookup-loaded program ID with paired raw balance deltas |
| [mainnet-stake-withdraw-001](../testing/history/mainnet-stake-withdraw-001.json) | SOL transfer (2/10) | Legacy Stake withdrawal, observed sender debit and recipient credit minus fee, no decoded wire movement |
| [mainnet-stake-funding-001](../testing/history/mainnet-stake-funding-001.json) | SOL funding (3/10) | Legacy System Program account funding plus opaque Stake initialization and delegation |
| [mainnet-orca-swap-v2-001](../testing/history/mainnet-orca-swap-v2-001.json) | DeFi swaps (1/20) | V0 Orca Whirlpool SwapV2 with a supplemental tick-array slice and separately reported SPL Token/Token-2022 CPIs |
| [mainnet-jupiter-route-gap-001](../testing/history/mainnet-jupiter-route-gap-001.json) | DeFi swaps (2/20) | V0 Jupiter route outside the pinned decoder; four reported token CPIs, no inferred quote |
| [mainnet-spl-delegate-burn-001](../testing/history/mainnet-spl-delegate-burn-001.json) | Authority changes (1/10) | Legacy SPL Token Approve and Burn CPIs; allowance is not a debit |
| [mainnet-failed-token-cpi-v1-001](../testing/history/mainnet-failed-token-cpi-v1-001.json) | Failed transaction (2/10) | V1 route reports four token calls but no net token balance change; only the fee changes lamports |
| [mainnet-v0-two-lookup-tables-001](../testing/history/mainnet-v0-two-lookup-tables-001.json) | ALT / complex formats (1/10) | V0 with two tables, eight writable and twelve read-only loaded accounts; no transfer inferred |
| [mainnet-durable-nonce-transfer-001](../testing/history/mainnet-durable-nonce-transfer-001.json) | ALT / complex formats (2/10) | Legacy durable nonce with distinct nonce authority and fee payer; only the separate SOL transfer is a movement |

The first case contains original base64 transaction bytes from Solana's public mainnet RPC and a bounded projection of its historical metadata. PublicNode's parsed response independently corroborated the slot, transaction status, fee, pre/post balances and transfer details. The expected deltas are hand-checked: source `−1,284,995`, destination `+1,279,895`, reported fee `5,100` lamports. The wire and message SHA-256 digests and the Ed25519 verification were checked separately from HGUET. Two RPC responses still do not establish inclusion or finality independently of the providers.

For the two additional cases, both providers identified the same mainnet genesis and agreed on slot, fee, error status, native and token balances, and inner-instruction group counts. The parsed response supplied the independently derived transfer expectations; HGUET did not generate them. Ed25519 verification and wire/message digests were again checked separately from HGUET. Token quantities use canonical raw strings, without UI float values.

- **SPL:** the declared and observed source/destination deltas are `−2,017,510,000` and `+2,017,510,000` raw units (six decimals), with the reported `106,500` lamport fee separate.
- **Failed v1:** RPC reports an error at instruction index 2 before index 3 (zero-based), which declares a `1,000,000` lamport transfer. The recipient balances are equal in the captured metadata, and the payer loses only the `5,078` lamport fee. The analysis retains the declaration, does not report a recipient change, and does not compute a success-only reconciliation.

The fourth case uses one v0 address lookup table. Both providers returned identical base64 and compiled metadata at slot `479,418,763` and agreed on the mainnet genesis. The independently parsed response and compiled CPI bytes agree on the Token-2022 program, source, destination, mint, authority and six decimals. The source and destination deltas are `−2,570,003,681,000` and `+2,570,003,681,000` raw units. Offline replay links both observed balances to the single decoded Token-2022 call; four other reported inner instructions remain outside that call report. Removing the historical lookup response preserves wire identity but suppresses unresolved CPI and balance observations. Lookup contents and CPI remain provider-reported; they are not authenticated by the signed wire.

For the two Stake cases, both providers returned identical base64 and compiled transaction metadata. Ed25519 signatures and wire/message hashes were verified independently. The withdrawal at slot `481425031` reports a stake debit of `30,349,733,232` lamports and a recipient credit of `30,349,653,232` after the `80,000` lamport fee. The funding case at slot `481424768` declares `5,900,000,000` lamports through the System Program, with a reported fee of `77,783` lamports. The replay recognizes only that funding declaration; Stake instructions remain explicit coverage gaps and reported balances do not prove execution.

For the DeFi cases, both providers identified mainnet and agreed on the finalized base64 and parsed responses. The checked-in projection omits unrelated logs and floating-point UI amounts. The original signed messages and SHA-256 digests were checked independently; the CPI argument bytes were compared with the parsed RPC fields.

- **Orca (slot 481822197):** the signed SwapV2 request specifies `2,140,632,047` raw input and `24,105,092` raw minimum output, and declares two supplemental tick arrays. The reported output-side Token-2022 CPI carries `120,526,665` raw units. Both token calls have paired program/mint/account balance observations; the intervening memo is not a token movement. The minimum is a wire declaration, not a reported fill.
- **Jupiter (slot 481822013):** the signed discriminator is outside the pinned decoder, so there is no decoded economic declaration. RPC reports four token calls out of seven inner instructions. Three wrapped-SOL calls share a source whose transaction-wide debit is `339,576,154` raw units; no single call is that whole debit. The unchecked transfer has no mint argument and therefore no mint-based balance link.

The offline inventory test enumerates every `mainnet-*.json` fixture, checks its case ID and provenance fields, verifies its signed wire and replay, and rejects duplicate transaction signatures or drift in the table and progress count above. It does not replace the per-case assertions about historical effects or independently establish provider authenticity.

Replay the committed cases without contacting either provider:

```sh
cargo test --locked -p hguet --test mainnet_corpus
```

These cases cover selected lookup and CPI layouts and one bounded Orca declaration. They do not qualify Token-2022 extensions, general CPI or ALT behavior, other DeFi layouts, or actual execution. They say nothing about traffic prevalence or general accuracy.

**SPL delegate and burn:** Both RPCs returned identical base64 and parsed evidence for slot `482,625,034`. Independent Ed25519 verification covered the signed message, not the CPI observations. Compiled CPI bytes and parsed roles agree on a provider-reported allowance of `43,862` raw units and a separate owner-authorized burn of `1,034`; the reported token balance decreases from `44,896` to `43,862`. The allowance is not a transfer and this response does not establish persistent delegate state. Only two of seven reported inner instructions are represented by this token CPI report.

**Failed v1 with token CPI:** Both RPCs agreed on the finalized base64 and parsed evidence for slot `483,027,799`. The two unchecked and two checked SPL transfer observations come from provider metadata, not the independently verified signed message. The outer instruction reports custom error `6001`; all six captured token-balance pairs match, and only the payer's `10,500` lamport fee changes native balances. The report retains the four call arguments without treating them as committed movements. This is historical evidence consistent with rollback, not independent runtime execution proof.

**V0 with two lookup tables:** Both providers returned matching base64, compiled and parsed responses at slot `483,422,485`. Independent byte parsing verified the signed table keys and indexes; decoded account roles from the parsed response agree with the reported load order (all writable accounts, then all read-only accounts, each in table order). The five token balance pairs are unchanged, and the payer loses only the `6,611` lamport fee. The actual loaded keys remain provider-reported; neither the signed indexes nor provider agreement authenticates the historical table contents.

**Legacy durable nonce and SOL transfer:** For slot `484,223,957`, both finalized providers agree on the base64, compiled and parsed representations. Independent verification confirms both message signatures and the first System Program instruction's nonce roles. The fee payer and nonce authority are distinct; the nonce account's lamports do not change. Only the separate transfer declares a movement: `1,823,425,000` lamports credited to the recipient, with `10,037` additional lamports debited as the fee. Historical balance metadata does not include nonce account data and cannot establish the stored nonce before or after.
