# Performance engineering — initial offline baseline

Status: first measured and independently checked baseline below; final candidate rerun pending.

## Method

The standalone example calls actual Rust APIs with release optimization and
black_box, existing unsigned fixture bytes, 200 warmups, 2,000 individually
timed calls and a separate 5,000-call throughput batch. Three independent
process rounds per operation. Parsing includes the actual parser's normal
work; JSON/HTML-only rows operate on a prebuilt dossier, while report-json
and report-html include analysis. Diff uses the specified pair. Latency
includes destruction of returned results. No I/O is timed within the engine.

CLI rows measure subprocess startup, file reading, analysis, encoding,
capturing stdout/stderr and exit. Validation is outside timed intervals.
Five warmups per case, 50 samples per round, three rounds. These are warm
filesystem-cache process measurements, not cold boots or service throughput.
CLI output is checked for determinism and applicable refusal invariants.
Nearest-rank p50/p95/p99, raw nanoseconds, per-round statistics and median
batch operations/s are retained. The fixtures are four selected synthetic
workloads (three identity diffs and one changed pair), not representative
Solana traffic. Each API batch operation counts as one call; a diff uses
two inputs and cannot be equated to one transaction. No concurrency claim.

Peak RSS is measured in a separate process using Linux /usr/bin/time -f %M
(KiB), including startup, preflight and measurement buffers. It is not
allocation count, per-call memory, or heap-only usage. The Rust probe does
the same preflight for all operations; this makes its RSS conservative
and unsuitable for attributing memory to individual API functions.
Record CPU, affinity, host memory, OS, compiler, source, lock and binary
hashes, input hashes and output sizes. Shared hosted runners are noisy;
no cross-host regression threshold is asserted. Windows and dedicated
host measurements, allocation profiling, malformed/large corpus coverage,
RPC and parallel workloads remain separate work.

## Reproduce

Linux, Python 3, GNU time and pinned Rust toolchain:

```sh
cargo build --release --locked -p hguet --bin hguet --example performance_probe
python3 -m unittest discover -s testing/performance -p 'test_*.py' -v
scratch=$(mktemp -d)
python3 testing/performance/run.py --cli target/release/hguet \
  --engine target/release/examples/performance_probe --out "$scratch/results"
```

All inputs are offline fixtures; no signing, broadcast, network requests
or production services. CI uses an isolated network namespace. The probe
is a developer example, not a shipping executable; no new dependencies.
The workflow preserves failures and SHA-256 manifest. PASS denotes completed
measurement matrix and checked invariants, not a performance target.
Inspect [workflow](../../../.github/workflows/performance.yml) and artifact.

## First measured baseline — 2026-12-01

Exact source [0ddd525](https://github.com/HGUET/hguet/commit/0ddd5255bc6d80fea98c72fc22c3d8013bd92c03), [workflow SUCCESS](https://github.com/HGUET/hguet/actions/runs/46548250122), [artifact 15439079769](https://github.com/HGUET/hguet/actions/runs/46548250122/artifacts/15439079769). Downloaded ZIP SHA-256 `7339f7bdf177fe5decfb3bb341dd5055cbe8f590710d9df7c127d8163021c8a2`; 135/135 manifest entries verified. Independently recomputed nearest-rank p50/p95/p99 and median batch throughput from raw samples for all 64 rows; RSS files match. 240,000 API latency samples, 3,600 CLI latency samples, 600,000 separate batch calls. First run 46548170126 had failed its isolation guard before measuring; corrected run confirms distinct network namespaces and only loopback. Locked release build and 3 statistical tests passed.

Host Intel Xeon 6975P-C, 4 available vCPU, Linux 7.0.0-1018-aws x86_64, Rust 1.100.0, Python 3.12.3. CLI SHA-256 `10908454849f54206d88c342b9766e658a877356ceefaf41b50021fa3bd32391`; probe SHA-256 `3a1eecc7b0cc0ac46b0863eda881da857f14f7828509f5fb501618768ecdfb25`; lock SHA-256 `9c77b6f6e5ed6d701fe10535107d50421c9ea3a9a7ef7a19ff471180e032a414`.

Selected legacy SPL Token fixture (microseconds, nearest-rank latency; operations/s median of three batch rounds):

| API | p50 µs | p99 µs | calls/s |
| --- | ---: | ---: | ---: |
| parse | 8.654 | 13.460 | 114497 |
| programs | 9.466 | 16.055 | 104535 |
| flow | 10.223 | 19.011 | 96832 |
| authority | 9.623 | 16.137 | 102793 |
| diff | 37.086 | 49.628 | 26689 |
| report | 10.671 | 21.130 | 92817 |
| report-json | 15.631 | 26.068 | 63272 |
| report-html | 340.517 | 356.842 | 2928 |

Across the four fixtures, report p50 ranges 3.571–10.671 µs, median batch throughput 92,817–278,610 calls/s (rounded). CLI report p50 570.905–615.879 µs. Peak process RSS for all API cases 2744–3132 KiB and CLI 3920–4624 KiB. HTML rendering dominates report+HTML on these workloads; investigate rendering before optimizing the parser. No cross-host regression claim, concurrency, representative traffic or Windows measurements. These are pre-remediation dependency measurements, not final candidate evidence.

Separate full Runtime CI [46548250070](https://github.com/HGUET/hguet/actions/runs/46548250070) at the measured source failed formatting and strict Clippy (constant assertion) in the new example, despite build/tests/benchmark passing. Diagnostics inspected in [artifact 15440076642](https://github.com/HGUET/hguet/actions/runs/46548250070/artifacts/15440076642). Applied formatting and an explicit debug-profile process refusal; rerun required. Performance measurement PASS does not supersede full Runtime failure.
