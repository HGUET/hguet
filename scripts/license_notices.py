#!/usr/bin/env python3
"""Generate human-readable source attribution and fail on missing required crate notices."""
import json
from pathlib import Path


def generate(stage: Path, inventory: list):
    required, excluded = set(), set()
    for path in sorted((stage / "sbom").glob("*.cdx.json")):
        bom = json.loads(path.read_text(encoding="utf-8"))
        for component in bom["components"]:
            key = (component["name"], component["version"])
            (required if component.get("scope", "required") != "excluded" else excluded).add(key)
    by_key = {(p["name"], p["version"]): p for p in inventory}
    if len(by_key) != len(inventory) or not required <= by_key.keys():
        raise ValueError("ambiguous inventory or missing required source component")
    lines = ["# Third-party notices", "",
             "Source dependency inventory; not an exhaustive linked-binary inventory.",
             "License expressions are reproduced as declared; alternatives are not automatically elected.",
             "Files listed below are included verbatim under third-party/. HGUET is MIT licensed.",
             "Review copyright attribution, upstream generated-code obligations and applicable license terms before release.", ""]
    rows = []
    for key, p in sorted(by_key.items()):
        name, version = key
        workspace = p.get("workspace", False)
        scope = ("workspace" if workspace else "required" if key in required
                 else "excluded-in-source-bom" if key in excluded else "outside-packaged-source-boms")
        files = p["copied_files"]
        if not workspace and scope == "required" and (not files or not p.get("license")):
            raise ValueError(f"required source crate lacks declared license or notice files: {key}")
        for f in files:
            if not (stage / "third-party" / f"{name}-{version}" / f).is_file():
                raise ValueError(f"notice missing: {key} {f}")
        rows.append({"name": name, "version": version, "scope": scope, "license": p.get("license"),
                     "files": files, "review_needed": not workspace and not files})
        lines.extend([f"## {name} {version}", f"- Source scope: {scope}",
                      f"- Declared license: {p.get('license') or 'NOT DECLARED'}"])
        if workspace:
            lines.append("- HGUET root LICENSE applies.")
        elif files:
            lines.extend(f"- third-party/{name}-{version}/{f}" for f in files)
        else:
            lines.append("- No notice file collected: review required; no assertion of non-distribution.")
        lines.append("")
    (stage / "THIRD-PARTY-NOTICES.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    (stage / "third-party" / "notice-review.json").write_text(json.dumps({
        "status": "REVIEW_REQUIRED", "scope": "source inventories only",
        "required_source_components": len(required), "packages": rows,
        "unresolved": [r for r in rows if r["review_needed"]]}, indent=2) + "\n", encoding="utf-8")
