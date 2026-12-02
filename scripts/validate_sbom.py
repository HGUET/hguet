#!/usr/bin/env python3
"""Validate the exact set of CycloneDX 1.5 source BOMs against pinned upstream schemas."""
import argparse
import hashlib
import json
from pathlib import Path
import urllib.request
from jsonschema import Draft7Validator
from referencing import Registry, Resource

REV = "c320fc0f0b46873864927d9d5684eea7ba439728"
SCHEMAS = ("bom-1.5.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")
TARGETS = ("x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc")
CRATES = ("hguet", "hguet-core", "hguet-policy", "hguet-rpc", "hguet-signer", "hguet-cloud")


def validate(root, schema_dir):
    schema_dir.mkdir(parents=True, exist_ok=False)
    resources, hashes = [], {}
    for name in SCHEMAS:
        url = f"https://raw.githubusercontent.com/CycloneDX/specification/{REV}/schema/{name}"
        with urllib.request.urlopen(url, timeout=30) as response:
            raw = response.read(4_000_000)
        (schema_dir / name).write_bytes(raw)
        doc = json.loads(raw)
        Draft7Validator.check_schema(doc)
        hashes[name] = hashlib.sha256(raw).hexdigest()
        resources.append((doc["$id"], Resource.from_contents(doc)))
    # No remote retrieval while resolving references.
    validator = Draft7Validator(json.loads((schema_dir / SCHEMAS[0]).read_bytes()),
                                registry=Registry().with_resources(resources))
    expected = {f"workspace/{t}/{c}.cdx.json" for t in TARGETS for c in CRATES}
    expected.add(f"fuzz/{TARGETS[0]}/hguet-fuzz.cdx.json")
    actual = {p.relative_to(root).as_posix() for p in root.rglob("*.cdx.json")}
    rows = []
    for name in sorted(expected | actual):
        try:
            if name not in actual or name not in expected:
                raise ValueError("missing or unexpected BOM")
            raw = (root / name).read_bytes()
            value = json.loads(raw)
            validator.validate(value)
            if (value["bomFormat"] != "CycloneDX" or value["specVersion"] != "1.5"
                    or value["metadata"]["component"]["name"] != Path(name).name.removesuffix(".cdx.json")):
                raise ValueError("BOM identity mismatch")
            rows.append({"file": name, "status": "PASS", "sha256": hashlib.sha256(raw).hexdigest()})
        except Exception as exc:
            rows.append({"file": name, "status": "FAIL", "error": str(exc)[:2000]})
    return {"schema_revision": REV, "schema_sha256": hashes, "checks": rows,
            "status": "PASS" if len(rows) == 13 and all(r["status"] == "PASS" for r in rows) else "FAIL"}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--evidence", type=Path, required=True)
    p.add_argument("--schemas", type=Path, required=True)
    args = p.parse_args()
    result = validate(args.evidence, args.schemas)
    (args.evidence / "schema-validation.json").write_text(json.dumps(result, indent=2) + "\n")
    for row in result["checks"]:
        print(row["file"], row["status"], row.get("error", ""))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
