# DeFi declaration intelligence

The initial opt-in Rust API is `OfflineAnalysis::defi()`. It does not modify existing CLI JSON or flow totals. It interprets selected original-wire layouts, not execution.

## Supported decoder

Orca Whirlpool classic `swap`, program `whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc`. Reviewed upstream revision: `cc683ec92acb5e7606caa3d8e514d9383e9c7c11`.

- [Generated instruction and argument layout](https://github.com/orca-so/whirlpools/blob/cc683ec92acb5e7606caa3d8e514d9383e9c7c11/rust-sdk/client/src/generated/instructions/swap.rs)
- [On-chain handler and threshold semantics](https://github.com/orca-so/whirlpools/blob/cc683ec92acb5e7606caa3d8e514d9383e9c7c11/programs/whirlpool/src/instructions/swap.rs)
- [Program declaration](https://github.com/orca-so/whirlpools/blob/cc683ec92acb5e7606caa3d8e514d9383e9c7c11/programs/whirlpool/src/lib.rs)

Requires the exact 42-byte instruction payload, canonical boolean values, at least eleven account roles, a statically resolved classic SPL Token program and a required signer role for authority. Remaining accounts are counted, not interpreted. Static address gaps are preserved; mint and decimals are not derivable from this instruction alone.

Amount mode determines whether the other amount is a minimum output or maximum input. The limit and amount are raw integers; actual fill is not inferred. No ABI-to-deployed-code binding is asserted.

## Qualification

Synthetic regression tests cover both directions, both amount modes, unknown discriminators, invalid flags and unrelated programs. Public mainnet corpus and independent runtime validation of this decoder remain pending. Swap v2, multi-hop swaps and other protocols are not yet supported.
