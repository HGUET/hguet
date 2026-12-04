# Benchmark triage

Inspect the current report.json and report.html from the actual CLI. Distinguish FAIL, XFAIL, XPASS, missing evidence and execution errors. Reproduce the exact command and compare original input, expected semantics, observed decision, exit code and property coverage. Do not waive unexpected outcomes or treat UNKNOWN as approval. Correct the implementation or independently justify a fixture change; regenerate the corpus with the committed generator and rerun locked tests. Record only current exact-source results.
