#!/usr/bin/env python3
"""Package verified build bytes and safely verify/extract an unreleased candidate."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_files(root, expected):
    for name, value in expected.items():
        p = root / name
        if not p.is_file() or digest(p) != value:
            raise ValueError(f"checksum mismatch: {name}")


def create(args):
    dist = args.dist.resolve()
    info = json.loads((dist / "BUILD-INFO.json").read_text())
    if (not info.get("reproduced") or info["commit"] != args.source
            or info.get("release_status") != "unreleased-candidate"
            or not info.get("package_version")):
        raise ValueError("not a verified same-source build")
    names = ["hguet.exe"] if args.target.endswith("msvc") else ["hguet", "hguet-signer-isolate"]
    hashes = dict(line.split("  ", 1)[::-1] for line in (dist / "SHA256SUMS").read_text().splitlines())
    if set(hashes) != set(names):
        raise ValueError("unexpected binary set")
    verify_files(dist, hashes)
    if info["lock_sha256"] != digest(ROOT / "Cargo.lock"):
        raise ValueError("lock mismatch")
    schema = json.loads((args.sbom / "schema-validation.json").read_text())
    if schema["status"] != "PASS" or len(schema["checks"]) != 11 or any(r["status"] != "PASS" for r in schema["checks"]):
        raise ValueError("SBOM not validated")
    if (args.sbom / "source.txt").read_text().strip() != args.source:
        raise ValueError("SBOM source mismatch")
    sbom_hashes = {r["file"]: r["sha256"] for r in schema["checks"]}
    if len(sbom_hashes) != 11:
        raise ValueError("duplicate SBOM rows")
    lock_hashes = json.loads((args.sbom / "lockfiles-after.json").read_text())
    if lock_hashes["Cargo.lock"] != info["lock_sha256"] or lock_hashes["fuzz/Cargo.lock"] != digest(ROOT / "fuzz/Cargo.lock"):
        raise ValueError("SBOM lockfile mismatch")
    verify_files(args.sbom, sbom_hashes)
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        compatibility = json.loads((dist / "COMPATIBILITY.json").read_text())
        if compatibility.get("status") != "PASS" or compatibility.get("target") != args.target:
            raise ValueError("compatibility gate not passed")
        if {r["binary"] for r in compatibility["binaries"]} != set(names):
            raise ValueError("compatibility binary set mismatch")
        for name in names + ["BUILD-INFO.json", "COMPATIBILITY.json"]:
            shutil.copyfile(dist / name, stage / name)
        for name in ("LICENSE", "QUICKSTART.md", "LIMITATIONS.md", "SECURITY.md"):
            shutil.copyfile(ROOT / name, stage / name)
        for name in ("INSTALL.md", "ALPHA_RELEASE_NOTES.md"):
            shutil.copyfile(ROOT / "docs" / "release" / "community-0.1.0" / name, stage / name)
        (stage / "sbom").mkdir()
        for crate in ("hguet", "hguet-signer") if len(names) == 2 else ("hguet",):
            path = args.sbom / "workspace" / args.target / (crate + ".cdx.json")
            shutil.copyfile(path, stage / "sbom" / path.name)
        shutil.copyfile(args.sbom / "schema-validation.json", stage / "sbom" / "schema-validation.json")
        metadata = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--locked", "--format-version", "1"], cwd=ROOT))
        inventory = []
        for p in metadata["packages"]:
            src = Path(p["manifest_path"]).parent
            files = {x for x in src.iterdir() if x.is_file() and
                     x.name.upper().startswith(("LICENSE", "COPYING", "NOTICE", "COPYRIGHT"))}
            declared = p.get("license_file")
            if declared:
                declared_path = (src / declared).resolve()
                if not declared_path.is_file() or (p["source"] is not None and src.resolve() not in declared_path.parents):
                    raise ValueError(f"invalid declared license file: {p['name']}")
                files.add(declared_path)
            files = sorted({f.resolve() for f in files})
            if len({f.name.casefold() for f in files}) != len(files):
                raise ValueError("colliding notice names")
            dest = stage / "third-party" / (p["name"] + "-" + p["version"])
            dest.mkdir(parents=True, exist_ok=True)
            for f in files:
                shutil.copyfile(f, dest / f.name)
            inventory.append({"name": p["name"], "version": p["version"],
                              "license": p["license"], "license_file": Path(declared).name if declared else None,
                              "workspace": p["source"] is None,
                              "copied_files": [f.name for f in files]})
        (stage / "third-party" / "inventory.json").write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
        local_versions = {p["version"] for p in metadata["packages"] if p["source"] is None}
        if local_versions != {info["package_version"]}:
            raise ValueError(f"workspace version mismatch: {local_versions}")
        subprocess.run(["cargo", "run", "--locked", "-p", "hguet", "--example", "license_notices", "--", str(stage)], cwd=ROOT, check=True, timeout=600)
        (stage / "CANDIDATE.txt").write_text(f"INTERNAL UNRELEASED CANDIDATE {info['package_version']}\nLicense inventory is not final legal approval. Source SBOM is not binary-level inventory.\n", encoding="utf-8")
        entries = sorted(p for p in stage.rglob("*") if p.is_file())
        (stage / "SHA256SUMS").write_text("".join(
            f"{digest(p)}  {p.relative_to(stage).as_posix()}\n" for p in entries), encoding="utf-8", newline="\n")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(args.output, "x", compression=zipfile.ZIP_DEFLATED) as z:
            for path in sorted(p for p in stage.rglob("*") if p.is_file()):
                name = path.relative_to(stage).as_posix()
                zi = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
                zi.create_system = 3
                zi.external_attr = (stat.S_IFREG | (0o755 if name in names else 0o644)) << 16
                z.writestr(zi, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    print("PACKAGE", digest(args.output), args.output.name)


def extract(args):
    args.out.mkdir(parents=True, exist_ok=False)
    with zipfile.ZipFile(args.package) as z:
        names = z.namelist()
        if len(set(names)) != len(names) or len({n.casefold() for n in names}) != len(names):
            raise ValueError("duplicate paths")
        for item in z.infolist():
            name = PurePosixPath(item.filename)
            if (name.is_absolute() or ".." in name.parts or "\\" in item.filename
                    or ":" in item.filename or item.is_dir()
                    or not stat.S_ISREG(item.external_attr >> 16)):
                raise ValueError("unsafe ZIP entry")
        sums = z.read("SHA256SUMS").decode().splitlines()
        expected = dict(line.split("  ", 1)[::-1] for line in sums)
        if len(sums) != len(expected) or set(expected) != set(names) - {"SHA256SUMS"}:
            raise ValueError("manifest coverage mismatch")
        for name in names:
            data = z.read(name)
            if name in expected and hashlib.sha256(data).hexdigest() != expected[name]:
                raise ValueError("ZIP digest mismatch: " + name)
            path = args.out / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            if os.name != "nt":
                path.chmod(0o755 if name in ("hguet", "hguet-signer-isolate") else 0o644)
    if json.loads((args.out / "BUILD-INFO.json").read_text())["commit"] != args.source:
        raise ValueError("wrong source")
    print("PACKAGE VERIFIED", len(expected), "manifest entries")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    s = p.add_subparsers(dest="command", required=True)
    c = s.add_parser("create")
    for name in ("dist", "sbom", "output"):
        c.add_argument("--" + name, type=Path, required=True)
    c.add_argument("--target", required=True)
    c.add_argument("--source", required=True)
    e = s.add_parser("extract")
    for name in ("package", "out"):
        e.add_argument("--" + name, type=Path, required=True)
    e.add_argument("--source", required=True)
    args = p.parse_args()
    (create if args.command == "create" else extract)(args)


if __name__ == "__main__":
    main()
