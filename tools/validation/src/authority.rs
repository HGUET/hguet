//! Independent local Draft 2020-12 validation of actual authority CLI reports.
use crate::{require, Result};
use jsonschema::{Resource, Validator};
use serde_json::Value;
use std::fs;
use std::path::Path;

fn read(path: &Path) -> Result<Value> {
    require(fs::metadata(path)?.len() <= 4_000_000, "oversized JSON")?;
    let bytes = fs::read(path)?;
    require(bytes.len() <= 4_000_000, "oversized JSON")?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn compile(root: &Path) -> Result<Validator> {
    let program = read(&root.join("protocol/programs/v1/report.schema.json"))?;
    let authority = read(&root.join("protocol/authority/v1/report.schema.json"))?;
    jsonschema::meta::validate(&program).map_err(|e| e.to_string())?;
    jsonschema::meta::validate(&authority).map_err(|e| e.to_string())?;
    Ok(jsonschema::draft202012::options()
        .with_resource(
            "urn:hguet:programs:v1",
            Resource::from_contents(program).map_err(|e| e.to_string())?,
        )
        .build(&authority)
        .map_err(|e| e.to_string())?)
}

pub(super) fn run(root: &Path, report: &Path) -> Result<()> {
    let validator = compile(root)?;
    let value = read(report)?;
    validator.validate(&value).map_err(|e| e.to_string())?;
    if value.get("authorization_proven").is_some() {
        let mut forged = value.clone();
        forged["authorization_proven"] = Value::Bool(true);
        require(
            !validator.is_valid(&forged),
            "forged authorization accepted",
        )?;
    }
    println!("PASS: authority report against local versioned schemas");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn actual_schema_rejects_missing_and_invalid_reports() -> Result<()> {
        let validator = compile(&crate::root())?;
        assert!(!validator.is_valid(&json!({})));
        assert!(!validator.is_valid(&json!({"authorization_proven":true})));
        Ok(())
    }
}
