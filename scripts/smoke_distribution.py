#!/usr/bin/env python3
"""Exercise packaged CLI from a fresh directory, without building it."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import socket
import tempfile


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--package-dir", type=Path, required=True)
    p.add_argument("--fixture", type=Path, required=True)
    p.add_argument("--parent-netns", help="Require a distinct loopback-only network namespace")
    args = p.parse_args()
    if args.parent_netns:
        namespace = os.readlink("/proc/self/ns/net")
        if namespace == args.parent_netns or sorted(n for _, n in socket.if_nameindex()) != ["lo"]:
            raise RuntimeError("network isolation not established")
        print("PASS: distinct loopback-only network namespace", namespace)
    exe = (args.package_dir / ("hguet.exe" if os.name == "nt" else "hguet")).resolve()
    with tempfile.TemporaryDirectory(prefix="hguet-clean-") as tmp:
        root = Path(tmp)
        fixture = root / "transaction.base64"
        fixture.write_bytes(args.fixture.read_bytes())
        malformed = root / "malformed"
        malformed.write_bytes(b"not a Solana transaction")
        env = dict(os.environ, HOME=tmp, USERPROFILE=tmp, XDG_CONFIG_HOME=tmp, XDG_CACHE_HOME=tmp,
                   APPDATA=tmp, LOCALAPPDATA=tmp)
        for name in list(env):
            if name.lower().endswith("_proxy") or name.startswith(("HGUET_", "GH_", "GITHUB_TOKEN")):
                env.pop(name)
        def run(argv, codes=(0,)):
            result = subprocess.run([str(exe), *map(str, argv)], cwd=root, env=env,
                                    capture_output=True, timeout=30)
            if result.returncode not in codes:
                raise RuntimeError(f"{argv}: {result.returncode} {result.stderr!r} {result.stdout[:500]!r}")
            return result.stdout
        help_output = run(["--help"]).decode()
        if "hguet cloud" in help_output.lower():
            raise RuntimeError("retired server commands in help")
        config = json.loads(run(["config", "show", "--json"]))
        assert config["edition"] == "community"
        assert config["local_mode"]["network_access"] is False
        assert config["rpc"]["explicit_endpoint_required"] is True
        assert "cloud" not in config
        run(["cloud", "hello"], (40,))
        info = json.loads((args.package_dir / "BUILD-INFO.json").read_text())
        expected = f"hguet {info['package_version']} (unreleased candidate)"
        if run(["--version"]).decode().strip() != expected:
            raise RuntimeError("CLI/package version mismatch")
        assert json.loads(run(["demo", "--json"]))
        assert json.loads(run(["lab", "payment", "--json"]))
        report = json.loads(run(["report", fixture, "--offline", "--encoding", "base64"]))
        assert report["signing_authorization"] == "NOT_AUTHORIZED" and report["execution_proven"] is False
        comparison = json.loads(run(["diff", fixture, fixture, "--offline", "--encoding", "base64"]))
        assert comparison["signing_authorization"] == "NOT_AUTHORIZED"
        assert comparison["relation"] == "IDENTICAL_TRANSACTION_BYTES"
        html = run(["report", fixture, "--offline", "--encoding", "base64", "--html"])
        assert html.startswith(b"<!doctype html>") and b"NOT_AUTHORIZED" in html
        run(["report", malformed, "--offline"], (40,))
        run(["check", fixture, "--mode", "local", "--network", "devnet", "--encoding", "base64"], (20, 30))
    print("PASS: packaged CLI help/version/demo/lab/report/diff/HTML/malformed/refusal")


if __name__ == "__main__":
    main()
