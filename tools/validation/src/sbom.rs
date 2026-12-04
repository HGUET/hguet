//! Validate an exact inventory of source SBOMs against supplied pinned schemas.
//! Retrieval is a separate CI operation; references never access the network.
use crate::{require, Result};
use jsonschema::{Draft, Resource, Validator};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const REV: &str = "c320fc0f0b46873864927d9d5684eea7ba439728";
const SCHEMAS: [&str; 3] = [
    "bom-1.5.schema.json",
    "spdx.schema.json",
    "jsf-0.82.schema.json",
];
const TARGETS: [&str; 2] = ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"];
const CRATES: [&str; 5] = [
    "hguet",
    "hguet-core",
    "hguet-policy",
    "hguet-rpc",
    "hguet-signer",
];

fn digest(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}

fn read(path: &Path, max: u64) -> Result<Vec<u8>> {
    require(
        fs::metadata(path)?.len() <= max,
        "evidence file exceeds size limit",
    )?;
    let raw = fs::read(path)?;
    require(raw.len() as u64 <= max, "evidence file exceeds size limit")?;
    Ok(raw)
}

fn expected() -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    for target in TARGETS {
        for name in CRATES {
            paths.insert(format!("workspace/{target}/{name}.cdx.json"));
        }
    }
    paths.insert(format!("fuzz/{}/hguet-fuzz.cdx.json", TARGETS[0]));
    paths
}

fn collect(root: &Path, dir: &Path, paths: &mut BTreeSet<String>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        require(!kind.is_symlink(), "symbolic link in evidence directory")?;
        if kind.is_dir() {
            collect(root, &entry.path(), paths)?;
        } else if kind.is_file() && entry.file_name().to_string_lossy().ends_with(".cdx.json") {
            let path = entry.path();
            let relative = path
                .strip_prefix(root)?
                .components()
                .map(|p| p.as_os_str().to_str().ok_or("invalid path"))
                .collect::<std::result::Result<Vec<_>, _>>()?
                .join("/");
            require(paths.insert(relative), "duplicate evidence path")?;
        }
    }
    Ok(())
}

fn compile(schemas: &Path) -> Result<(Validator, BTreeMap<String, String>)> {
    let mut docs = BTreeMap::new();
    let mut hashes = BTreeMap::new();
    let mut options = jsonschema::options().with_draft(Draft::Draft7);
    for name in SCHEMAS {
        let raw = read(&schemas.join(name), 4_000_000)?;
        let doc: Value = serde_json::from_slice(&raw)?;
        jsonschema::draft7::meta::validate(&doc).map_err(|e| e.to_string())?;
        let id = doc["$id"].as_str().ok_or("schema missing ID")?.to_owned();
        options = options.with_resource(
            id,
            Resource::from_contents(doc.clone()).map_err(|e| e.to_string())?,
        );
        docs.insert(name, doc);
        hashes.insert(name.to_owned(), digest(&raw));
    }
    let validator = options
        .build(&docs[SCHEMAS[0]])
        .map_err(|e| e.to_string())?;
    Ok((validator, hashes))
}

fn verify(validator: &Validator, root: &Path, name: &str) -> Result<String> {
    let raw = read(&root.join(name), 32 * 1024 * 1024)?;
    let value: Value = serde_json::from_slice(&raw)?;
    validator.validate(&value).map_err(|e| e.to_string())?;
    let crate_name = name
        .rsplit('/')
        .next()
        .ok_or("missing filename")?
        .strip_suffix(".cdx.json")
        .ok_or("bad filename")?;
    require(
        value["bomFormat"] == "CycloneDX"
            && value["specVersion"] == "1.5"
            && value["metadata"]["component"]["name"] == crate_name,
        "BOM identity mismatch",
    )?;
    Ok(digest(&raw))
}

pub(super) fn run(root: &Path, schemas: &Path) -> Result<()> {
    let (validator, hashes) = compile(schemas)?;
    let expected = expected();
    let mut actual = BTreeSet::new();
    collect(root, root, &mut actual)?;
    let mut rows = Vec::new();
    for name in expected.union(&actual) {
        let result = if expected.contains(name) && actual.contains(name) {
            verify(&validator, root, name)
        } else {
            Err("missing or unexpected BOM".into())
        };
        let row = match result {
            Ok(hash) => json!({"file":name,"status":"PASS","sha256":hash}),
            Err(err) => {
                json!({"file":name,"status":"FAIL","error":err.to_string().chars().take(2000).collect::<String>()})
            }
        };
        println!("{} {}", name, row["status"]);
        rows.push(row);
    }
    let pass = rows.len() == expected.len() && rows.iter().all(|r| r["status"] == "PASS");
    let report = json!({"schema_revision":REV,"schema_sha256":hashes,"checks":rows,"status":if pass {"PASS"} else {"FAIL"}});
    let mut raw = serde_json::to_vec_pretty(&report)?;
    raw.push(b'\n');
    fs::write(root.join("schema-validation.json"), raw)?;
    require(pass, "source SBOM validation failed")
}

fn compare_values(legacy: &Value, native: &Value) -> Result<()> {
    require(
        legacy["status"] == "PASS" && native["status"] == "PASS",
        "both SBOM reports must pass",
    )?;
    require(legacy == native, "SBOM validator reports disagree")
}

pub(super) fn compare(legacy: &Path, native: &Path) -> Result<()> {
    let legacy: Value = serde_json::from_slice(&read(legacy, 4_000_000)?)?;
    let native: Value = serde_json::from_slice(&read(native, 4_000_000)?)?;
    compare_values(&legacy, &native)?;
    println!("PASS: native and legacy official schema validation reports agree exactly");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparison_rejects_failure_or_disagreement() {
        let pass = json!({"status":"PASS","checks":[{"file":"sample","sha256":"a"}]});
        assert!(compare_values(&pass, &pass).is_ok());
        let mut bad = pass.clone();
        bad["checks"][0]["sha256"] = json!("b");
        assert!(compare_values(&pass, &bad).is_err());
        bad = pass.clone();
        bad["status"] = json!("FAIL");
        assert!(compare_values(&bad, &bad).is_err());
    }

    #[test]
    fn expected_exact_inventory() {
        assert_eq!(expected().len(), 11);
        assert!(expected().contains("fuzz/x86_64-unknown-linux-gnu/hguet-fuzz.cdx.json"));
    }

    #[test]
    fn draft7_local_resources_and_missing_reference() -> Result<()> {
        let options = jsonschema::options()
            .with_draft(Draft::Draft7)
            .with_resource(
                "urn:test:integer",
                Resource::from_contents(
                    json!({"$schema":"http://json-schema.org/draft-07/schema#","type":"integer"}),
                )?,
            );
        let validator = options.build(&json!({"$ref":"urn:test:integer"}))?;
        assert!(validator.is_valid(&json!(1)));
        assert!(!validator.is_valid(&json!("1")));
        assert!(jsonschema::options()
            .with_draft(Draft::Draft7)
            .build(&json!({"$ref":"https://example.invalid/unknown.json"}))
            .is_err());
        Ok(())
    }
}
