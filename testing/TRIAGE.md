# Verification triage

1. Identify exact source, toolchain, locked graph, input fixture and command. Distinguish build/fmt, runtime comparison, contract, audit and infrastructure failures.
2. Inspect actual report and logs; reproduce with the same bounded input. FAIL, XFAIL, XPASS, NOT_TESTED, NOT_APPLICABLE and unavailable evidence are distinct. Missing mandatory results never qualify.
3. Compare original input and independent expected properties, observed values, evidence references, exit code and scope. Preserve proven restrictive violations and explicit unknowns.
4. Fix implementation or independently justify a fixture change; never weaken acceptance just to make CI green. If a feature is retired, map retained properties to equivalent tests and remove only genuinely obsolete checks.
5. Rerun applicable exact-source suites, record hashes and inspect artifacts. Do not extrapolate synthetic outcomes to real-world accuracy.

See [testing](README.md) and [release gates](../docs/release/community-0.1.0/RELEASE_GATES.md).
