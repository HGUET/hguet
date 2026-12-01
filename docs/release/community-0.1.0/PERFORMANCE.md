# Performance engineering — initial offline baseline

Status: implementation only; first hosted execution and artifact review pending.
No latency, throughput, memory, or regression claims until measured.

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
