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

// Explicit local-only schema selection; no path or reference supplied by input.
fn compile_preview(root: &Path, kind: &str) -> Result<Validator> {
    if kind == "authority" {
        return compile(root);
    }
    if kind == "diff" {
        let diff = read(&root.join("protocol/diff/v1/report.schema.json"))?;
        jsonschema::meta::validate(&diff).map_err(|e| e.to_string())?;
        return Ok(jsonschema::draft202012::options()
            .build(&diff)
            .map_err(|e| e.to_string())?);
    }
    let program = read(&root.join("protocol/programs/v1/report.schema.json"))?;
    jsonschema::meta::validate(&program).map_err(|e| e.to_string())?;
    if kind == "programs" {
        return Ok(jsonschema::draft202012::options()
            .build(&program)
            .map_err(|e| e.to_string())?);
    }
    let flow = read(&root.join("protocol/flow/v1/report.schema.json"))?;
    jsonschema::meta::validate(&flow).map_err(|e| e.to_string())?;
    let options = jsonschema::draft202012::options().with_resource(
        "urn:hguet:programs:v1",
        Resource::from_contents(program).map_err(|e| e.to_string())?,
    );
    match kind {
        "flow" => Ok(options.build(&flow).map_err(|e| e.to_string())?),
        "flow-rpc" => {
            let rpc = read(&root.join("protocol/flow-rpc/v1/report.schema.json"))?;
            jsonschema::meta::validate(&rpc).map_err(|e| e.to_string())?;
            Ok(options
                .with_resource(
                    "urn:hguet:flow:v1",
                    Resource::from_contents(flow).map_err(|e| e.to_string())?,
                )
                .build(&rpc)
                .map_err(|e| e.to_string())?)
        }
        "report" | "audit" | "lab" => {
            let authority = read(&root.join("protocol/authority/v1/report.schema.json"))?;
            let schema_path = match kind {
                "report" => "protocol/report/v2/report.schema.json",
                "lab" => "protocol/lab/v1/report.schema.json",
                _ => "protocol/audit/v1/report.schema.json",
            };
            let audit = read(&root.join(schema_path))?;
            jsonschema::meta::validate(&authority).map_err(|e| e.to_string())?;
            jsonschema::meta::validate(&audit).map_err(|e| e.to_string())?;
            let options = options
                .with_resource(
                    "urn:hguet:flow:v1",
                    Resource::from_contents(flow).map_err(|e| e.to_string())?,
                )
                .with_resource(
                    "urn:hguet:authority:v1",
                    Resource::from_contents(authority).map_err(|e| e.to_string())?,
                );
            let options = if kind == "lab" {
                let report = read(&root.join("protocol/report/v2/report.schema.json"))?;
                let diff = read(&root.join("protocol/diff/v1/report.schema.json"))?;
                jsonschema::meta::validate(&report).map_err(|e| e.to_string())?;
                jsonschema::meta::validate(&diff).map_err(|e| e.to_string())?;
                options
                    .with_resource(
                        "urn:hguet:report:v2",
                        Resource::from_contents(report).map_err(|e| e.to_string())?,
                    )
                    .with_resource(
                        "urn:hguet:diff:v1",
                        Resource::from_contents(diff).map_err(|e| e.to_string())?,
                    )
            } else {
                options
            };
            Ok(options.build(&audit).map_err(|e| e.to_string())?)
        }
        _ => Err("unsupported preview schema".into()),
    }
}

pub(super) fn preview(root: &Path, kind: &str, path: &Path) -> Result<()> {
    let validator = compile_preview(root, kind)?;
    let report = read(path)?;
    validator.validate(&report).map_err(|e| e.to_string())?;
    let mut forged = report;
    forged["signing_authorization"] = Value::String("AUTHORIZED".into());
    require(
        !validator.is_valid(&forged),
        "forged authorization accepted",
    )?;
    println!("PASS: {kind} report against local versioned schemas");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn preview_schemas_compile_and_reject_empty_reports() -> Result<()> {
        for kind in [
            "programs",
            "flow",
            "flow-rpc",
            "diff",
            "audit",
            "authority",
            "report",
            "lab",
        ] {
            let validator = compile_preview(&crate::root(), kind)?;
            assert!(!validator.is_valid(&json!({})));
        }
        assert!(compile_preview(&crate::root(), "../unknown").is_err());
        Ok(())
    }

    #[test]
    fn actual_schema_rejects_missing_and_invalid_reports() -> Result<()> {
        let validator = compile(&crate::root())?;
        assert!(!validator.is_valid(&json!({})));
        assert!(!validator.is_valid(&json!({"authorization_proven":true})));
        Ok(())
    }
}
