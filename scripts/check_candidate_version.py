#!/usr/bin/env python3
"""Fail closed unless manifests, locked Cargo metadata and local versions agree."""
import json
from pathlib import Path
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.1.0-alpha.1"
WORKSPACE = {"hguet", "hguet-core", "hguet-policy", "hguet-rpc", "hguet-signer"}


def main():
    for manifest, names in (("Cargo.toml", WORKSPACE),
                            ("fuzz/Cargo.toml", WORKSPACE | {"hguet-fuzz"})):
        lock = ROOT / Path(manifest).with_name("Cargo.lock")
        before = lock.read_bytes()
        data = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--locked", "--format-version", "1",
             "--manifest-path", manifest], cwd=ROOT))
        local = {p["name"]: p["version"] for p in data["packages"] if p["source"] is None}
        if local != dict.fromkeys(names, VERSION):
            raise ValueError(f"{manifest}: unexpected local versions {local}")
        locked = tomllib.loads(before.decode())["package"]
        local_lock = {p["name"]: p["version"] for p in locked if "source" not in p}
        if any(p["name"].startswith(("prost", "protoc-bin-vendored")) for p in locked):
            raise ValueError(f"{manifest}: retired protocol dependency found")
        if local_lock != local or before != lock.read_bytes():
            raise ValueError(f"{manifest}: lock mismatch or modified by Cargo")
        print(manifest, VERSION, "PASS", len(local), "local packages")


if __name__ == "__main__":
    main()
