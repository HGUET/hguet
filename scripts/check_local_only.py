#!/usr/bin/env python3
"""Verify the retired HGUET service is absent from the source and local CLI."""
import argparse
import json
from pathlib import Path
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]
# RPC client and its local test doubles are intentionally retained.
BANNED_PATHS = ("crates/hguet-cloud/", "testing/cloud/", "testing/cloud-value/",
                "crates/hguet-cli/src/cloud_", "testing/mocks/cloud_mock.py",
                ".github/workflows/pq-interop.yml", "protocol/v1/hguet.proto")
BANNED_TEXT = ("hguet_cloud", "hguet-cloud", "vps-d0669a91.vps.ovh.net",
               "cloud_quote::", "cloud_config::", "testing/cloud-value/",
               "cloud_mock_track", "protocol/v1/hguet.proto",
               "payment-quote.schema.json", "payment-receipt.schema.json")
CODE_SUFFIXES = {".rs", ".py", ".yml", ".yaml", ".toml", ".proto", ".json", ".sh", ".ps1"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hguet", type=Path, required=True)
    args = parser.parse_args()
    files = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")
    for name in filter(None, files):
        if name.startswith(BANNED_PATHS):
            raise ValueError(f"retired service path: {name}")
        path = ROOT / name
        if path == Path(__file__).resolve() or name == "scripts/check_candidate_version.py":
            continue
        if path.suffix in CODE_SUFFIXES and name.startswith(("crates/", "scripts/", "testing/", "protocol/", ".github/")):
            value = path.read_text(encoding="utf-8")
            for marker in BANNED_TEXT:
                if marker in value:
                    raise ValueError(f"retired service reference in {name}: {marker}")
    for path in (ROOT / "Cargo.lock", ROOT / "fuzz/Cargo.lock"):
        packages = tomllib.loads(path.read_text(encoding="utf-8"))["package"]
        if any(p["name"].startswith(("hguet-cloud", "prost", "protoc-bin-vendored")) for p in packages):
            raise ValueError(f"retired service dependency: {path}")
    exe = str(args.hguet.resolve())

    def run(*argv, expected=0):
        result = subprocess.run([exe, *argv], capture_output=True, text=True, timeout=30)
        if result.returncode != expected:
            raise ValueError(f"{argv}: {result.returncode} != {expected}")
        return result.stdout

    if "hguet cloud" in run("--help").lower():
        raise ValueError("retired command advertised")
    config = json.loads(run("config", "show", "--json"))
    if (config["edition"] != "community" or config["local_mode"]["network_access"] is not False
            or config["rpc"]["explicit_endpoint_required"] is not True or "cloud" in config):
        raise ValueError("unexpected network configuration")
    for command in ("hello", "quote", "status", "submit"):
        run("cloud", command, expected=40)
    doctor = json.loads(run("doctor", "--json"))
    if doctor["network_access"] is not False or doctor["signing_authorization"] != "NOT_AUTHORIZED":
        raise ValueError("doctor trust boundary")
    print("PASS: local-only source, lockfiles, CLI configuration and rejected retired commands")


if __name__ == "__main__":
    main()
