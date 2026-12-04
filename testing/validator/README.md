# Local Agave validator comparison

> Transitional Python harness; preserve the independent isolated validator comparison when porting to Rust. This is not a public-chain or v1 runtime verification.

Pinned Agave v2.3.13 single-node test-validator binary, with the official
GitHub release asset SHA-256 checked before unpacking. This older release
is intentionally a legacy/v0 comparison baseline, not a v1 compatibility
claim. Dedicated CI downloads dependencies before entering a fresh Linux
network namespace with only loopback enabled. Python refuses non-loopback
interfaces, disables proxies/redirects and uses a fixed local RPC URL.

The test harness (not HGUET) generates disposable test keys, airdrops local
test lamports and submits SDK transactions to that isolated node. It checks
three finalized historical cases: native transfer, atomic rollback after
a late insufficient-funds instruction, and v0 ALT transfer. Original wire,
SDK signatures, actual recipient balance, reported fee and each pre/post
balance row are compared with the HGUET offline report and historical decoder.
No public transaction is submitted and no keys or ledger are archived.

The production CLI only supports HTTPS and named public networks with pinned
genesis. The local validator uses HTTP and a fresh genesis. Rather than
weakening these checks or relabeling localnet as Devnet, a test-only Rust
example replays a bounded captured getTransaction result through the same
historical decoder. It explicitly asserts source authentication and execution
proof are absent. This validates decoding actual validator metadata, not
production HTTPS transport or public cluster finality.

See the [workflow](../../.github/workflows/validator-local.yml) for exact
commands and environment. Current exact-source qualification is required. No broader validator,
v1, token/CPI, or real ALT cooldown timing claim.

## Isolation regression

The initial run 46093200272 stopped before validator startup because inherited sysfs exposed host interface names. The guard now queries the current kernel namespace using socket.if_nameindex() and requires its namespace identity to differ from the parent. Evidence records both namespace identities and interfaces. It still refuses to start unless the only interface is loopback. Retry pending.

At 91369f3, isolation passed and the real validator completed both legacy scenarios. The v0 lookup submission timed out waiting for finalization. Next revision checks finalized ALT bytes and warmup and uses confirmed preflight for expected-success transactions with a bounded retry count (same signed bytes). Expected rollback still skips preflight to capture actual failed execution. Strictly loopback-only.

## Successful full validator run

At 9c8b85be68a81a2da1182755a3d77532f652e942, workflow 46541794072 passed all three comparisons. The isolated namespace had only lo, distinct from its parent. Legacy transfer credited 500 lamports, failed legacy rollback credited zero, and v0 ALT transfer credited 501. Each historical fee was 5000 lamports; rollback was instruction 1 custom 1. Finalized ALT state and warmup checked before submission. The 12/12 manifest entries in artifact 15437156945 matched. Agave 2.3.13 only; no v1 or broad validator coverage claim.
