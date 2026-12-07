# Program and instruction coverage

Coverage means a bounded declaration decoder or a specific verified observation, not a program safety endorsement. All rows remain partial.

| Program family | Current original-wire intelligence | Local runtime evidence (selected cases) |
| --- | --- | --- |
| System | Transfer, transfer with seed, account creation/funding, nonce withdrawal subset | Native transfers, repeated cap, insufficient SOL, SDK v0/v1, v0 ALT transfer |
| SPL Token | Transfer/checked, mint/burn and checked variants, approve/checked, revoke, set authority, close, freeze/thaw, sync native | Checked transfer, mint/burn, approval/revoke, owner change, mint authority removal, freeze/thaw, empty-account close, wrong authority |
| Token-2022 | Selected base instructions; checked fee transfer, set transfer fee, initialize permanent delegate, initialize/update transfer hook | Correct and incorrect expected transfer fee, resulting withheld amounts; other extensions primarily declarations |
| Compute Budget | Selected heap, unit limit/price, loaded data limit declarations; v1 inline resources separately | SDK Compute Budget and v1 inline-resource cases |
| Memo | Byte length and UTF-8 status; payload omitted | Memo local execution |
| Associated Token Account | Six-account create and create-idempotent declarations and static program role check | Actual creation and idempotent repeat; resulting mint/owner/balance |
| ALT | Create/extend/freeze/deactivate/close shapes; bounded addresses; table/index references retained | Actual v0 transfer using an active table; mutation execution not broadly verified |
| Stake / other DeFi / loaders | No broad instruction decoder coverage | Not established |
| Orca Whirlpool / Jupiter v6 | Experimental Rust API: pinned classic swap, swap_v2 and archived route variants; no actual fills or route DAG proof | Mainnet and independent runtime qualification pending |
| Upgradeable Loader-v3 | Experimental captured-account inspection and comparison; not historical code verification | Independent deployment qualification pending |
| Unknown program or unresolved lookup | Explicit gaps; never infer zero or safety | Malformed/opaque/lookup-isolation SDK tests |

## Evidence status

The [Program Intelligence contract](protocol/programs/v1/README.md) describes exact layouts, supported field bounds and missing data. Related [Asset Flow](protocol/flow/v1/README.md) and [Authority](protocol/authority/v1/README.md) views reuse the inventory; [RPC correlation](protocol/flow-rpc/v1/README.md) does not turn provider observations into verified effects.

`DECODED_DECLARATION` means supported wire fields were recognized. `PREFIX_ONLY`, `UNSUPPORTED_LAYOUT`, `UNRESOLVED_ACCOUNTS`, `UNRESOLVED_PROGRAM` and `DECODER_UNAVAILABLE` expose gaps. Memo invalid UTF-8 remains explicit. No program-name allowlisting or blanket support claim.


## Coverage priorities

Expand instruction-specific semantics based on independently attributed [mainnet corpus](docs/MAINNET_CORPUS.md) gaps: Token-2022, account authority, CPI, then relevant DeFi layouts. Loader-v3 captured deployment observation is implemented experimentally; it is not verification of deployed behavior. See [DeFi layouts and limits](docs/architecture/defi.md) and [evidence design](docs/architecture/evidence.md). A supported family does not imply support for every version or instruction.

Runtime evidence in the table describes selected case scope, not current exact-source qualification. See [release gates](docs/release/community-0.1.0/RELEASE_GATES.md).
