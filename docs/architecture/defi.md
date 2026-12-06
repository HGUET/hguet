# DeFi declaration intelligence

The initial opt-in Rust API is `OfflineAnalysis::defi()`. It does not modify existing CLI JSON or flow totals. It interprets selected original-wire layouts, not execution.

## Supported decoder

Orca Whirlpool classic `swap`, program `whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc`. Reviewed upstream revision: `cc683ec92acb5e7606caa3d8e514d9383e9c7c11`.

- [Generated instruction and argument layout](https://github.com/orca-so/whirlpools/blob/cc683ec92acb5e7606caa3d8e514d9383e9c7c11/rust-sdk/client/src/generated/instructions/swap.rs)
- [On-chain handler and threshold semantics](https://github.com/orca-so/whirlpools/blob/cc683ec92acb5e7606caa3d8e514d9383e9c7c11/programs/whirlpool/src/instructions/swap.rs)
- [Program declaration](https://github.com/orca-so/whirlpools/blob/cc683ec92acb5e7606caa3d8e514d9383e9c7c11/programs/whirlpool/src/lib.rs)

Requires the exact 42-byte instruction payload, canonical boolean values, at least eleven account roles, a statically resolved classic SPL Token program and a required signer role for authority. Remaining accounts are counted, not interpreted. Static address gaps are preserved; mint and decimals are not derivable from this instruction alone.

Amount mode determines whether the other amount is a minimum output or maximum input. The limit and amount are raw integers; actual fill is not inferred. No ABI-to-deployed-code binding is asserted.

## Orca Swap V2 (report schema v2)

The same pinned revision supplies the [generated V2 instruction](https://github.com/orca-so/whirlpools/blob/cc683ec92acb5e7606caa3d8e514d9383e9c7c11/rust-sdk/client/src/generated/instructions/swap_v2.rs), [handler](https://github.com/orca-so/whirlpools/blob/cc683ec92acb5e7606caa3d8e514d9383e9c7c11/programs/whirlpool/src/instructions/v2/swap.rs) and [remaining account parser](https://github.com/orca-so/whirlpools/blob/cc683ec92acb5e7606caa3d8e514d9383e9c7c11/programs/whirlpool/src/util/v2/remaining_accounts_utils.rs).

The decoder checks both token program roles (SPL Token or Token-2022), the memo program, fifteen fixed roles and the exact Borsh option/vector layout. It retains directional mint and program identities and the declared TransferHookA, TransferHookB and SupplementalTickArrays slices. Nonempty duplicates, unsupported slice tags, insufficient account lists and more than three supplemental tick arrays are rejected. Unconsumed accounts remain counted. The slice count is capped at 256 for local analysis.

Schema v2 adds input/output program identities, classified slices and unclassified remaining account count to both swap variants. V2 thresholds are declared minimum output after transfer fees or maximum input including transfer fees, according to amount mode; actual fees are not calculated. Mint ownership and hook execution require separate evidence.

## Qualification

Synthetic regression tests cover both directions, both amount modes, unknown discriminators, invalid flags and unrelated programs. Public mainnet corpus and independent runtime validation of this decoder remain pending. V2 synthetic tests cover directional mint and token program roles, remaining slices and malformed layouts. Multi-hop swaps and other protocols remain unsupported.
