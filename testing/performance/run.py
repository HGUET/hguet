#!/usr/bin/env python3
"""Measure the actual release CLI and Rust API on Linux, without network."""
import argparse
import base64
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import statistics
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
FIX = ROOT / "tests" / "fixtures"
CASES = {
    "legacy-noop": ("legacy-noop.base64", "legacy-noop.base64"),
    "legacy-token": ("legacy-spl-transfer-checked.base64", "legacy-spl-transfer-checked.base64"),
    "v1-system": ("v1-system-transfer.base64", "v1-system-transfer.base64"),
    "changed-transfer": ("demo-v1/match.base64", "demo-v1/violation.base64"),
}
OPS = ("parse", "programs", "flow", "authority", "diff", "report", "json",
       "html", "report-json", "report-html")
CLI_OPS = ("programs", "flow", "authority", "diff", "report", "report-html")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def capture(cmd):
    return subprocess.check_output(cmd, cwd=ROOT, text=True, timeout=30).strip()


def write(path, data):
    path.write_text(json.dumps(data, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def summary(samples):
    if not samples or any(type(x) is not int or x < 0 for x in samples):
        raise ValueError("invalid samples")
    ordered = sorted(samples)
    def p(q):
        return ordered[math.ceil(q * len(ordered)) - 1]
    return {"count": len(samples), "min_ns": ordered[0], "p50_ns": p(.50),
            "p95_ns": p(.95), "p99_ns": p(.99), "max_ns": ordered[-1],
            "mean_ns": statistics.mean(samples)}


def invoke(cmd, expected=0):
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=120)
    if p.returncode != expected:
        raise RuntimeError(f"{cmd}: exit {p.returncode}, expected {expected}: "
                           f"{p.stderr[-2000:]!r} {p.stdout[-1000:]!r}")
    return p.stdout


def rss(cmd, path, expected=0):
    # Separate run; time(1) never wraps latency samples. Linux reports KiB.
    invoke(["/usr/bin/time", "-f", "%M", "-o", str(path), "--", *cmd], expected)
    value = int(path.read_text().strip())
    if value <= 0:
        raise ValueError("invalid peak RSS")
    return value


def check_cli(op, data):
    if op == "report-html":
        if not data.startswith(b"<!doctype html>") or b"NOT_AUTHORIZED" not in data:
            raise ValueError("invalid HTML/refusal contract")
    else:
        obj = json.loads(data)
        if not isinstance(obj, dict) or not obj:
            raise ValueError("invalid CLI JSON")
        if op in ("report", "diff") and obj.get("signing_authorization") != "NOT_AUTHORIZED":
            raise ValueError("refusal contract changed")
        if op == "report" and obj.get("execution_proven") is not False:
            raise ValueError("unexpected execution claim")


def run(args, out, rows):
    if platform.system() != "Linux":
        raise RuntimeError("RSS backend is Linux-only")
    netns = os.readlink("/proc/self/ns/net")
    interfaces = sorted(name for _, name in socket.if_nameindex())
    if args.parent_netns and (netns == args.parent_netns or interfaces != ["lo"]):
        raise RuntimeError("network namespace isolation failed")
    cli, engine = str(args.cli.resolve()), str(args.engine.resolve())
    meta = {"source": capture(["git", "rev-parse", "HEAD"]),
            "tracked_status": capture(["git", "status", "--porcelain", "--untracked-files=no"]),
            "rustc": capture(["rustc", "-Vv"]), "cargo": capture(["cargo", "-V"]),
            "python": sys.version, "platform": platform.platform(),
            "network_namespace": netns, "parent_netns": args.parent_netns,
            "network_interfaces": interfaces,
            "cpu": capture(["lscpu"]), "memory": Path("/proc/meminfo").read_text(),
            "affinity": sorted(os.sched_getaffinity(0)),
            "cli_sha256": digest(Path(cli).read_bytes()),
            "engine_sha256": digest(Path(engine).read_bytes()),
            "lock_sha256": digest((ROOT / "Cargo.lock").read_bytes()),
            "profile": "release (CI build command recorded separately)",
            "engine_samples_per_round": args.samples, "batch_per_round": args.batch,
            "cli_samples_per_round": args.cli_samples, "rounds": args.rounds,
            "percentile": "nearest rank; per-operation wall time; includes result destruction",
            "rss_unit": "KiB; one separate process run per case; includes setup and process runtime"}
    write(out / "environment.json", meta)
    if meta["tracked_status"]:
        raise RuntimeError("tracked source differs from HEAD")
    for case, (first, second) in CASES.items():
        inp, other = FIX / first, FIX / second
        data = base64.b64decode(inp.read_bytes().strip(), validate=True)
        after = base64.b64decode(other.read_bytes().strip(), validate=True)
        for op in OPS:
            cmd = [engine, op, str(inp), str(other), str(args.samples), str(args.batch)]
            results = []
            for _ in range(args.rounds):
                v = json.loads(invoke(cmd))
                assert v["operation"] == op and v["input_sha256"] == digest(data)
                assert v["after_sha256"] == digest(after) and v["input_bytes"] == len(data)
                m = v["measurement"]
                assert len(m["samples_ns"]) == args.samples
                assert m["batch_operations"] == args.batch and m["batch_ns"] > 0
                results.append(v)
            name = f"engine-{case}-{op}"
            write(out / (name + ".raw.json"), results)
            rounds = [{"latency": summary(v["measurement"]["samples_ns"]),
                       "operations_per_second": args.batch * 1e9 / v["measurement"]["batch_ns"]}
                      for v in results]
            row = {"layer": "engine", "case": case, "operation": op,
                   "input_sha256": digest(data), "after_sha256": digest(after),
                   "input_bytes": len(data), "rounds": rounds,
                   "latency": summary([n for v in results for n in v["measurement"]["samples_ns"]]),
                   "median_batch_operations_per_second": statistics.median(
                       v["operations_per_second"] for v in rounds),
                   "peak_rss_kib": rss(cmd, out / (name + ".rss.txt")),
                   "report_json_bytes": results[0]["report_json_bytes"],
                   "report_html_bytes": results[0]["report_html_bytes"]}
            rows.append(row)
            print(name, "PASS", flush=True)
        for op in CLI_OPS:
            cmd = [cli, "report" if op == "report-html" else op, str(inp)]
            if op == "diff":
                cmd.append(str(other))
            cmd += ["--encoding", "base64", "--offline"]
            if op == "report-html":
                cmd.append("--html")
            reference = invoke(cmd)
            check_cli(op, reference)
            for _ in range(5):
                check_cli(op, invoke(cmd))
            all_samples = []
            for _ in range(args.rounds):
                samples = []
                for _ in range(args.cli_samples):
                    start = time.perf_counter_ns()
                    output = invoke(cmd)
                    elapsed = time.perf_counter_ns() - start
                    check_cli(op, output)
                    if output != reference:
                        raise ValueError("non-deterministic CLI output")
                    samples.append(elapsed)
                all_samples.append(samples)
            name = f"cli-{case}-{op}"
            write(out / (name + ".raw.json"), all_samples)
            rows.append({"layer": "cli", "case": case, "operation": op,
                         "input_sha256": digest(data), "after_sha256": digest(after),
                         "input_bytes": len(data), "output_bytes": len(reference),
                         "rounds": [summary(v) for v in all_samples],
                         "latency": summary([n for v in all_samples for n in v]),
                         "peak_rss_kib": rss(cmd, out / (name + ".rss.txt"))})
            print(name, "PASS", flush=True)
    if len(rows) != len(CASES) * (len(OPS) + len(CLI_OPS)):
        raise RuntimeError("incomplete matrix")
    if meta["lock_sha256"] != digest((ROOT / "Cargo.lock").read_bytes()):
        raise RuntimeError("lockfile changed")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cli", type=Path, required=True)
    p.add_argument("--engine", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--parent-netns", help="Require a distinct loopback-only namespace")
    p.add_argument("--samples", type=int, default=2000)
    p.add_argument("--batch", type=int, default=5000)
    p.add_argument("--cli-samples", type=int, default=50)
    p.add_argument("--rounds", type=int, default=3)
    args = p.parse_args()
    if not (1 <= args.samples <= 100000 and 1 <= args.batch <= 1000000
            and 1 <= args.cli_samples <= 1000 and 1 <= args.rounds <= 10):
        p.error("invalid measurement budget")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    rows = []
    error = None
    try:
        run(args, out, rows)
    except Exception as exc:
        error = repr(exc)
        print(error, file=sys.stderr)
    write(out / "report.json", {"schema_version": 1, "status": "FAIL" if error else "PASS",
                                "error": error, "rows": rows})
    return 1 if error else 0


if __name__ == "__main__":
    sys.exit(main())
