# Public historical validation — first fixed case

The checked-in solana-docs-devnet-legacy.json reconstructs original signed legacy wire from the published example at https://solana.com/developers/docs/rpc/http/gettransaction. Its metadata is a projection of that example, not independent ledger inclusion proof. No private keys are present.

The separate native `public-history` executable compares the official Devnet endpoint at finalized commitment with the published fixture and actual HGUET audit. It checks SDK signature verification and original wire roundtrip, SHA-256, exact metadata (including balances above 2^53), all lamport deltas, and local audit JSON Schema. The independent bounded HTTPS transport admits only getGenesisHash and getTransaction; redirects and proxies are disabled. The production CLI is unchanged.

```sh
cargo build --locked -p hguet
cargo build --locked --manifest-path tools/validation/Cargo.toml
cargo test --locked --manifest-path testing/rust-runtime/Cargo.toml --bin public-history
cargo build --locked --manifest-path testing/rust-runtime/Cargo.toml --bin public-history
testing/rust-runtime/target/debug/public-history target/debug/hguet tools/validation/target/debug/hguet-validation public-history-evidence
```

The native live comparison and both unit tests passed at [52f0b7d](https://github.com/HGUET/hguet/actions/runs/47518365339). The legacy Python driver is removed. Remaining pinned Solders requirements in this directory are used only by the transitional local Agave driver.

This explicitly network-enabled check is separate from network-isolated acceptance. Public RPC may rate-limit or prune data: exit 2 records unavailable evidence, never PASS. Invalid envelopes, signatures, genesis mismatch and metadata mismatch fail. A single provider match is not independent consensus verification or representative mainnet coverage. See the [mainnet corpus plan](../../docs/MAINNET_CORPUS.md). Never broadcast historical bytes.
