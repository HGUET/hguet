//! Independent SDK decoding, byte parity, passive HTML and no-overwrite checks.
use crate::{digest, eq, invoke, invoke_bytes, passive_markup, require, validate_preview, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use solana_transaction::versioned::VersionedTransaction;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const CASES: [&str; 6] = [
    "payment",
    "additional-debit",
    "authority",
    "token2022",
    "uncertainty",
    "diff",
];

fn wire(case: &Value, key: &str) -> Result<Vec<u8>> {
    let encoded = case[key].as_str().ok_or("missing transaction")?;
    let raw = STANDARD.decode(encoded)?;
    require(STANDARD.encode(&raw) == encoded, "noncanonical base64")?;
    let tx: VersionedTransaction = wincode::deserialize(&raw)?;
    require(
        wincode::serialize(&tx)? == raw,
        "SDK wire roundtrip mismatch",
    )?;
    require(
        !tx.signatures.is_empty() && tx.signatures.iter().all(|s| s.as_ref() == &[0u8; 64]),
        "lab transaction has a nonzero signature or no signature slots",
    )?;
    Ok(raw)
}

fn read_json(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn inventory(directory: &Path) -> Result<BTreeMap<String, String>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        require(entry.file_type()?.is_file(), "nonregular lab artifact")?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "non-UTF8 file name")?;
        files.insert(name, digest(&fs::read(entry.path())?));
    }
    Ok(files)
}

fn manifest(binary: &Path, validator: &Path, directory: &Path) -> Result<()> {
    let path = directory.to_str().ok_or("non-UTF8 lab path")?;
    let value = invoke(binary, &["lab", "all", "--out", path], &[], 0)?;
    validate_preview(validator, "lab", &value)?;
    require(
        value == read_json(&directory.join("manifest.json"))?,
        "manifest mismatch",
    )?;
    for (p, expected) in [
        ("/cases", json!(CASES)),
        ("/synthetic", json!(true)),
        ("/offline", json!(true)),
        ("/execution_performed", json!(false)),
        ("/signing_authorization", json!("NOT_AUTHORIZED")),
    ] {
        eq(&value, p, expected)?;
    }
    let expected: BTreeSet<_> = CASES
        .iter()
        .flat_map(|name| ["json", "html"].map(|ext| format!("{name}.{ext}")))
        .collect();
    let actual = inventory(directory)?;
    let names: BTreeSet<_> = actual
        .keys()
        .filter(|n| n.as_str() != "manifest.json")
        .cloned()
        .collect();
    require(
        names == expected && actual.len() == 13,
        "unexpected artifact inventory",
    )?;
    let entries = value["files"].as_array().ok_or("missing manifest files")?;
    let mut seen = BTreeSet::new();
    for entry in entries {
        let name = entry["file"].as_str().ok_or("missing file name")?;
        require(
            expected.contains(name) && seen.insert(name.to_owned()),
            "unknown or duplicate manifest entry",
        )?;
        eq(entry, "/sha256", json!(actual[name]))?;
    }
    require(seen == expected, "incomplete manifest")?;
    Ok(())
}

fn run_case(binary: &Path, validator: &Path, directory: &Path, name: &str) -> Result<Value> {
    let case = read_json(&directory.join(format!("{name}.json")))?;
    validate_preview(validator, "lab", &case)?;
    require(
        case == invoke(binary, &["lab", name, "--json"], &[], 0)?,
        "lab JSON not reproducible",
    )?;
    for (p, expected) in [
        ("/name", json!(name)),
        ("/synthetic", json!(true)),
        ("/execution_performed", json!(false)),
        ("/signing_authorization", json!("NOT_AUTHORIZED")),
    ] {
        eq(&case, p, expected)?;
    }
    let raw = wire(&case, "transaction_base64")?;
    let independent = if name == "diff" {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("before.bin");
        fs::write(&path, wire(&case, "before_transaction_base64")?)?;
        invoke(
            binary,
            &[
                "diff",
                path.to_str().ok_or("non-UTF8 path")?,
                "-",
                "--offline",
            ],
            &raw,
            0,
        )?
    } else {
        invoke(binary, &["report", "-", "--offline"], &raw, 0)?
    };
    require(
        independent == case["report"],
        "independent CLI report mismatch",
    )?;
    let html = fs::read_to_string(directory.join(format!("{name}.html")))?;
    let bytes = invoke_bytes(binary, &["lab", name, "--html"], &[], 0)?;
    require(
        html == std::str::from_utf8(&bytes)?.trim_end_matches('\n'),
        "lab HTML not reproducible",
    )?;
    require(
        html.contains("SYNTHETIC LAB") && html.contains("Never broadcast"),
        "missing synthetic lab warning",
    )?;
    let links = passive_markup::verify(&html)?;
    Ok(
        json!({"comparison":"PASS","links":links,"wire_sha256":digest(&raw),"html_sha256":digest(html.as_bytes())}),
    )
}

fn rejects_overwrite(binary: &Path, validator: &Path, directory: &Path) -> Result<Value> {
    let before = inventory(directory)?;
    let path = directory.to_str().ok_or("non-UTF8 lab path")?;
    let error = invoke(binary, &["lab", "all", "--out", path], &[], 40)?;
    validate_preview(validator, "lab", &error)?;
    eq(&error, "/signing_authorization", json!("NOT_AUTHORIZED"))?;
    require(
        inventory(directory)? == before,
        "rejected overwrite changed artifact inventory",
    )?;
    let unknown = invoke(binary, &["lab", "unknown"], &[], 40)?;
    validate_preview(validator, "lab", &unknown)?;
    eq(&unknown, "/kind", json!("hguet_lab_error"))?;
    Ok(json!({"comparison":"PASS","preserved_files":before.len()}))
}

pub(crate) fn run(binary: &Path, output: &Path, validator: &Path) -> Result<()> {
    let mut names = CASES.map(str::to_owned).to_vec();
    names.push("no_overwrite_and_invalid_case".to_owned());
    let mut suite = crate::acceptance::Suite::new(
        output,
        &names,
        json!({
            "schema_version":1,
            "scope":"seven original synthetic security lab groups",
            "binary_sha256":digest(&fs::read(binary)?),
            "validator_sha256":digest(&fs::read(validator)?)
        }),
    )?;
    let directory = output
        .parent()
        .ok_or("missing output parent")?
        .join("security-demo-lab");
    manifest(binary, validator, &directory)?;
    for name in CASES {
        suite.record(name, run_case(binary, validator, &directory, name))?;
    }
    suite.record(
        "no_overwrite_and_invalid_case",
        rejects_overwrite(binary, validator, &directory),
    )?;
    suite.finish()
}
