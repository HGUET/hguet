# Local security benchmark

Run against the actual CLI. Synthetic author-labeled cases, not real-traffic detection rates or independent audit. GOOD may remain UNKNOWN; no signing approval. Retain per-property PASS/FAIL/NOT_TESTED/NOT_APPLICABLE.

```sh
cargo build --locked -p hguet
python -m pip install -r testing/requirements.txt
python testing/tools/build_scenarios.py --check
python -m unittest discover -s testing/tests
python testing/runner/run_benchmark.py --hguet target/debug/hguet --suite all
```

See [runtime harness](runtime/README.md) for SDK and actual execution comparisons and [history](history/README.md) for public RPC evidence. JSON and HTML output are generated locally; report format hguet-bench-report/2 excludes the retired remote model.
