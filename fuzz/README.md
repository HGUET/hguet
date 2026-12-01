# Coverage-guided fuzzing

Separate developer-only workspace; no dependencies added to the shipping CLI.
Uses cargo-fuzz 0.13.2 / libFuzzer with AddressSanitizer, nightly-2026-10-01.
The first smoke is bounded to 20,000 executions per target, max input 4097
bytes, 10-second per-input timeout and 2048 MB RSS limit. These are configured
budgets, not measured execution counts or a coverage percentage.

- wire: repeated parser results, counts, index bounds, deterministic JSON and
  original transaction hash.
- reports: parsed inputs must retain offline inventory/report/self-diff,
  exact shared message identity, refusal-only invariants, evidence pointers,
  independent flow/authority parity and passive HTML.

Seed inputs are materialized from checked-in synthetic fixtures, the published
signed Devnet example, and malformed size boundaries. Never broadcast seeds.
The target is network-free and has no access to wallet keys or funds.
The workflow builds before entering an isolated network namespace and
preserves the evolving corpus, crashes, actual logs, toolchain, exact source,
binary hashes and the separately resolved fuzz lockfile. The production lockfile
is unchanged; fuzz/Cargo.lock is now committed, byte-identical to the verified
artifact from 46093200290. CI checks both lockfiles before and after the build.

On Linux:

```sh
rustup toolchain install nightly-2026-10-01 --profile minimal
cargo +nightly-2026-10-01 install cargo-fuzz --version 0.13.2 --locked
cargo +nightly-2026-10-01 metadata --manifest-path fuzz/Cargo.toml --locked --format-version 1 > /dev/null
python fuzz/seeds.py --out fuzz/corpus
cargo +nightly-2026-10-01 fuzz run wire --sanitizer address -- -runs=500000 -max_len=4097 -seed=314159
cargo +nightly-2026-10-01 fuzz run reports --sanitizer address -- -runs=500000 -max_len=4097 -seed=314159
```

Any panic, ASan finding, invariant violation or timeout must be investigated;
preserve the failing input and add a focused regression before claiming a fix.
A smoke pass is not exhaustive fuzz coverage or an independent audit.
Existing deterministic differential tests and cargo-mutants code mutation
testing are distinct techniques. See measured hosted runs below.

## First measured smoke

Source 36b3bcb passed both targets in run 46090470828: 20,000 executions each, no saved crash files. Wire final cov=1527, ft=2584, corp=215; reports cov=3580, ft=6395, corp=263. These are libFuzzer counters, not source coverage percentages. All 506 artifact entries verified; see [verification](../docs/release/community-0.1.0/VERIFICATION.md). Separate resolved fuzz lockfile is preserved in that artifact.

## Expanded budget

CI now targets 500,000 executions per target, one million total. The committed fuzz lockfile matches the archived 9b00b17 run (SHA-256 eead12e41f7c79924a723f319c4840022f721bae15033d0502ab14f322255ff8). All 531 archive manifest hashes matched during recovery. The expanded run completed successfully at 1879f37 ([workflow](https://github.com/HGUET/hguet/actions/runs/46542994522)): 500,000 runs per target, one million total. Final wire cov=1635, ft=3070, corp=325; reports cov=3901, ft=8100, corp=445. These counters are not source coverage percentages. See the [verification record](../docs/release/community-0.1.0/VERIFICATION.md) for log evidence and outstanding archive verification.
