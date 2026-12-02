#!/usr/bin/env python3
"""Record and gate the intended consumer ABI before packaging verified binaries."""
import argparse
import json
from pathlib import Path
import re
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--target", required=True)
    args = parser.parse_args()
    rows = []
    if args.target == "x86_64-unknown-linux-gnu":
        for name in ("hguet", "hguet-signer-isolate"):
            p = args.dist / name
            version = subprocess.check_output(["readelf", "--version-info", str(p)], text=True)
            dynamic = subprocess.check_output(["readelf", "-d", str(p)], text=True)
            versions = {tuple(map(int, x.split("."))) for x in re.findall(r"GLIBC_(\d+(?:\.\d+)+)", version)}
            if not versions:
                raise ValueError("missing glibc version evidence")
            maximum = max(versions)
            if maximum > (2, 35):
                raise ValueError(f"{name} requires glibc {maximum}, exceeds 2.35")
            rows.append({"binary": name, "glibc_max": ".".join(map(str, maximum)),
                         "needed": re.findall(r"Shared library: \[([^\]]+)\]", dynamic)})
    elif args.target == "x86_64-pc-windows-msvc":
        import pefile
        with pefile.PE(str(args.dist / "hguet.exe")) as pe:
            if pe.FILE_HEADER.Machine != 0x8664:
                raise ValueError("not x86-64 PE")
            imports = sorted({entry.dll.decode("ascii").lower()
                              for kind in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT")
                              for entry in getattr(pe, kind, [])})
            if not imports:
                raise ValueError("missing PE import evidence")
            if any(re.match(r"^(vcruntime|msvcp|msvcr|concrt)\d", x) for x in imports):
                raise ValueError(f"external Visual C++ runtime remains: {imports}")
            rows.append({"binary": "hguet.exe", "imports": imports})
    else:
        raise ValueError("unsupported target")
    result = {"status": "PASS", "target": args.target, "binaries": rows,
              "scope": "static imports only; consumer execution separately required"}
    (args.dist / "COMPATIBILITY.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
