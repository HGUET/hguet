#!/usr/bin/env python3
"""Collect scoped Rust supply-chain evidence; nonzero exit means NOT accepted."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
TOOLS = {"cargo-audit": "0.22.0", "cargo-deny": "0.19.7",
         "cargo-cyclonedx": "0.5.10"}
TARGETS = ("x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc")
LOCKS = ("Cargo.lock", "fuzz/Cargo.lock")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


class Evidence:
    def __init__(self, out):
        self.out = out
        self.results = []

    def run(self, label, cmd, stdout=None, env=None):
        output = self.out / (stdout or (label + ".stdout.txt"))
        error = self.out / (label + ".stderr.txt")
        output.parent.mkdir(parents=True, exist_ok=True)
        error.parent.mkdir(parents=True, exist_ok=True)
        with output.open("wb") as stream, error.open("wb") as err:
            try:
                code = subprocess.run(cmd, cwd=ROOT, stdout=stream, stderr=err,
                                      env=env, timeout=600, check=False).returncode
            except (OSError, subprocess.TimeoutExpired) as exc:
                err.write(str(exc).encode("utf-8", errors="replace"))
                code = 125
        self.results.append({"check": label, "command": cmd, "exit_code": code,
                             "status": "PASS" if code == 0 else "FAIL"})
        print(label, "PASS" if code == 0 else f"FAIL ({code})", flush=True)
        return code == 0

    def assertion(self, label, condition, detail):
        self.results.append({"check": label, "status": "PASS" if condition else "FAIL",
                             "detail": detail})
        print(label, self.results[-1]["status"], flush=True)
        return condition

    def json_object(self, label, path, predicate):
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
            ok = predicate(value)
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            ok = False
        return self.assertion(label, ok, str(path.relative_to(self.out)))


def collect(ev, db):
    before = {name: digest(ROOT / name) for name in LOCKS}
    write_json(ev.out / "lockfiles-before.json", before)
    try:
        ev.run("source", ["git", "rev-parse", "HEAD"], "source.txt")
        ev.run("source-status", ["git", "status", "--porcelain", "--untracked-files=no"])
        ev.assertion("clean-tracked-source",
                     not (ev.out / "source-status.stdout.txt").read_text().strip(),
                     "Tracked working tree must match HEAD")
        ev.run("rustc", ["rustc", "-Vv"])
        ev.run("cargo", ["cargo", "-V"])
        for tool, version in TOOLS.items():
            ok = ev.run(tool, ["cargo", tool.removeprefix("cargo-"), "--version"])
            actual = (ev.out / (tool + ".stdout.txt")).read_text(errors="replace").split()
            ev.assertion(tool + "-pinned", ok and version in actual, "Expected " + version)
        # One fresh RustSec snapshot shared by both audits; no per-audit refresh.
        db_ok = ev.run("rustsec-clone", ["git", "clone", "--",
                       "https://github.com/RustSec/advisory-db.git", str(db)])
        if db_ok:
            db_ok = ev.run("rustsec-revision", ["git", "-C", str(db), "rev-parse", "HEAD"],
                           "rustsec-revision.txt")
        for scope, manifest in (("workspace", "Cargo.toml"), ("fuzz", "fuzz/Cargo.toml")):
            lock = ROOT / Path(manifest).with_name("Cargo.lock")
            if db_ok:
                ev.run(scope + "/audit", ["cargo", "audit", "--file", str(lock),
                       "--db", str(db), "--no-fetch", "--json", "--deny", "warnings"],
                       scope + "/audit.json")
                ev.json_object(scope + "/audit-json", ev.out / scope / "audit.json",
                               lambda v: isinstance(v.get("vulnerabilities"), dict)
                               and isinstance(v.get("warnings"), dict))
            else:
                ev.assertion(scope + "/audit", False, "RustSec snapshot unavailable")
            ev.run(scope + "/metadata", ["cargo", "metadata", "--locked",
                   "--manifest-path", manifest, "--format-version", "1"],
                   scope + "/metadata.json")
            ev.run(scope + "/license-source-policy", ["cargo", "deny", "--locked",
                   "--manifest-path", manifest, "--format", "json", "check",
                   "--config", str(ROOT / "deny.toml"), "licenses", "sources"])
            ev.run(scope + "/dependency-tree", ["cargo", "tree", "--locked",
                   "--manifest-path", manifest, "--target", "all"])
            ev.run(scope + "/duplicates", ["cargo", "tree", "--locked",
                   "--manifest-path", manifest, "--target", "all", "--duplicates"])

        members = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["members"]
        for target in TARGETS:
            ev.run("cli/" + target + "/dependency-tree",
                   ["cargo", "tree", "--locked", "-p", "hguet", "--target", target,
                    "--edges", "normal,build"])
        # cargo-cyclonedx reads Cargo metadata and emits a BOM beside each member.
        # Move the files immediately; do not combine different target graphs.
        for scope, manifest, dirs, targets in (
            ("workspace", "Cargo.toml", members, TARGETS),
            ("fuzz", "fuzz/Cargo.toml", ["fuzz"], TARGETS[:1]),
        ):
            for target in targets:
                packages = [tomllib.loads((ROOT / member / "Cargo.toml").read_text())["package"]["name"]
                            for member in dirs]
                paths = [ROOT / member / (pkg + ".cdx.json")
                         for member, pkg in zip(dirs, packages)]
                label = scope + "/" + target
                if not ev.assertion(label + "/no-stale-bom",
                                    not any(p.exists() for p in paths),
                                    "Refuse to reuse a pre-existing generated BOM"):
                    continue
                ev.run(label + "/cyclonedx", ["cargo", "cyclonedx", "--manifest-path",
                       manifest, "--format", "json", "--spec-version", "1.5",
                       "--describe", "crate", "--all", "--target", target])
                for pkg, path in zip(packages, paths):
                    dest = ev.out / label / (pkg + ".cdx.json")
                    if not path.is_file():
                        ev.assertion(label + "/" + pkg, False, "Missing generated BOM")
                        continue
                    shutil.move(str(path), str(dest))
                    ev.json_object(label + "/" + pkg, dest,
                                   lambda v: v["bomFormat"] == "CycloneDX"
                                   and v["specVersion"] == "1.5"
                                   and v["metadata"]["component"]["name"] == pkg
                                   and isinstance(v["components"], list)
                                   and isinstance(v["dependencies"], list))
    finally:
        after = {name: digest(ROOT / name) for name in LOCKS}
        write_json(ev.out / "lockfiles-after.json", after)
        ev.assertion("lockfiles-unchanged", before == after, "Both Cargo.lock hashes")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--db", required=True, type=Path,
                        help="Nonexistent path for a fresh RustSec checkout outside source")
    args = parser.parse_args()
    out, db = args.out.resolve(), args.db.resolve()
    for path in (out, db):
        if path == ROOT or ROOT in path.parents or path.exists():
            parser.error("Evidence and DB must be new paths outside source")
    if out == db or out in db.parents or db in out.parents:
        parser.error("Evidence and advisory DB must be separate")
    out.mkdir(parents=True)
    db.parent.mkdir(parents=True, exist_ok=True)
    ev = Evidence(out)
    try:
        collect(ev, db)
    except Exception as exc:
        ev.assertion("collector-exception", False, repr(exc))
    passed = bool(ev.results) and all(r["status"] == "PASS" for r in ev.results)
    write_json(out / "status.json", {"status": "PASS" if passed else "FAIL",
                                    "checks": ev.results,
                                    "scope": "Rust source dependency evidence, not binary attestation"})
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
