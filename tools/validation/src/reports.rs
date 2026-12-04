//! Validate actual CLI output, not merely synthetic schema examples.
use crate::{contracts::compile, require, Result};
use jsonschema::Validator;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;

const PIN: &str = "2iXtA8oeZqUU5pofxK971TCEvFGfems2AcDRaZHKD2pQ";
const WRONG_PIN: &str = "11111111111111111111111111111111";
const DIRECT: &str = "tests/fixtures/legacy-spl-transfer-checked.base64";
const SOURCE: &str = "tests/fixtures/legacy-spl-transfer-checked-authority-signer.base64";

fn read(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

struct Schemas {
    verdict: Validator,
    boundary: Validator,
    refusal: Validator,
}

impl Schemas {
    fn load(root: &Path) -> Result<Self> {
        let schema = |name| -> Result<Validator> {
            compile(&read(
                &root.join(format!("protocol/v1/{name}.schema.json")),
            )?)
        };
        Ok(Self {
            verdict: schema("security-verdict")?,
            boundary: schema("signing-boundary")?,
            refusal: schema("signer-refusal")?,
        })
    }
}

fn valid(validator: &Validator, value: &Value) -> Result<()> {
    validator.validate(value).map_err(|e| e.to_string().into())
}

fn eq(value: &Value, path: &str, expected: Value) -> Result<()> {
    require(
        value.pointer(path) == Some(&expected),
        format!(
            "{path}: expected {expected}, received {:?}",
            value.pointer(path)
        ),
    )
}

fn fields(value: &Value, pairs: &[(&str, Value)]) -> Result<()> {
    for (path, expected) in pairs {
        eq(value, path, expected.clone())?;
    }
    Ok(())
}

fn includes(value: &Value, path: &str, expected: &str, present: bool) -> Result<()> {
    let list = value
        .pointer(path)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{path}: not an array"))?;
    require(
        list.iter().any(|entry| entry == expected) == present,
        format!("{path}: presence of {expected} expected {present}"),
    )
}

fn finding(value: &Value, code: &str, summary: Option<&str>, present: bool) -> Result<()> {
    let findings = value["verdict"]["findings"]
        .as_array()
        .ok_or("missing findings")?;
    let found = findings.iter().any(|f| {
        f["code"] == code
            && summary.is_none_or(|s| f["summary"].as_str().is_some_and(|text| text.contains(s)))
    });
    require(
        found == present,
        format!("finding {code}: expected {present}"),
    )
}

fn block_only(schemas: &Schemas, report: &Value, pinned: bool) -> Result<()> {
    valid(&schemas.verdict, &report["verdict"])?;
    let boundary = &report["signing_boundary"];
    valid(&schemas.boundary, boundary)?;
    fields(
        boundary,
        &[
            ("/version", json!(1)),
            ("/signing_gate", json!("block")),
            ("/automated_signing_permitted", json!(false)),
            ("/signer_side_enforcement_integrated", json!(false)),
            ("/execution_bank_authenticated", json!(false)),
            ("/total_native_sol_spending_proven", json!(false)),
            ("/total_gross_token_spending_proven", json!(false)),
            ("/independent_intent_verified_by_caller", json!(pinned)),
            (
                "/message_sha256",
                report["inspection"]["message_sha256"].clone(),
            ),
        ],
    )?;
    for reason in [
        "SIGNER_SIDE_ENFORCEMENT_NOT_INTEGRATED",
        "TOTAL_GROSS_TOKEN_SPEND_NOT_PROVEN",
    ] {
        includes(boundary, "/block_reasons", reason, true)?;
    }
    Ok(())
}

fn cli(schemas: &Schemas, reports: &[Value]) -> Result<()> {
    require(reports.len() == 7, "exactly seven CLI reports required")?;
    let legacy = &reports[0];
    block_only(schemas, legacy, false)?;
    fields(
        legacy,
        &[
            ("/inspection/wire_format", json!("legacy")),
            ("/inspection/transaction_bytes", json!(134)),
            ("/inspection/required_signatures", json!(1)),
            ("/inspection/instruction_count", json!(0)),
            ("/verdict/decision", json!("UNKNOWN")),
            ("/verdict/simulation_status", json!("not_performed")),
            ("/verdict/intent_status", json!("not_checked")),
        ],
    )?;
    require(
        legacy["verdict"]["message_sha256"]
            .as_str()
            .is_some_and(|s| s.len() == 64),
        "invalid message digest",
    )?;
    let v1 = &reports[1];
    block_only(schemas, v1, false)?;
    fields(
        v1,
        &[
            ("/inspection/wire_format", json!("v1")),
            ("/inspection/transaction_bytes", json!(228)),
            ("/inspection/instruction_count", json!(1)),
            (
                "/inspection/transaction_signature_status",
                json!("unsigned"),
            ),
            (
                "/inspection/declared_system_transfer_lamports",
                json!("500"),
            ),
            ("/inspection/system_transfers/0/lamports", json!("500")),
            (
                "/inspection/resource_config/compute_unit_limit",
                json!(200000),
            ),
            (
                "/inspection/resource_config/loaded_accounts_data_size_limit",
                json!(65536),
            ),
            ("/verdict/decision", json!("UNKNOWN")),
            ("/verdict/simulation_status", json!("not_performed")),
        ],
    )?;
    let direct = &reports[2];
    block_only(schemas, direct, false)?;
    fields(
        direct,
        &[
            ("/inspection/wire_format", json!("legacy")),
            ("/inspection/transaction_bytes", json!(311)),
            ("/inspection/instruction_count", json!(1)),
            (
                "/inspection/transaction_signature_status",
                json!("unsigned"),
            ),
            (
                "/inspection/program_ids",
                json!(["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"]),
            ),
            (
                "/inspection/compiled_top_level_instructions/0/instruction_index",
                json!(0),
            ),
            (
                "/inspection/compiled_top_level_instructions/0/program_index",
                json!(5),
            ),
            (
                "/inspection/compiled_top_level_instructions/0/account_indices",
                json!([1, 3, 2, 4]),
            ),
            (
                "/signing_boundary/direct_token_program_present",
                json!(true),
            ),
            ("/verdict/decision", json!("UNKNOWN")),
            ("/verdict/simulation_status", json!("not_performed")),
        ],
    )?;
    require(
        direct["inspection"]["compiled_top_level_instructions"][0]["data_base58"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "missing original instruction bytes",
    )?;
    for reason in [
        "DIRECT_TOKEN_MINT_LIMIT_NOT_VERIFIED",
        "DIRECT_TOKEN_SOURCE_LIMIT_NOT_VERIFIED",
    ] {
        includes(direct, "/signing_boundary/block_reasons", reason, true)?;
    }
    includes(
        direct,
        "/verdict/coverage",
        "wire_direct_token_binary_decode",
        true,
    )?;
    finding(direct, "WIRE_TOKEN_DIRECT_MOVEMENT", None, true)?;
    for code in [
        "WIRE_TOKEN_DIRECT_OPAQUE",
        "RPC_SIMULATION_ONLY",
        "WIRE_TOKEN_DIRECT_ALT_UNRESOLVED",
    ] {
        finding(direct, code, None, false)?;
    }
    let mint_equal = &reports[3];
    let mint_over = &reports[4];
    block_only(schemas, mint_equal, true)?;
    valid(&schemas.verdict, &mint_over["verdict"])?;
    fields(
        mint_equal,
        &[
            (
                "/signing_boundary/direct_mint_declaration_bound_checked",
                json!(true),
            ),
            (
                "/signing_boundary/direct_source_declaration_bound_checked",
                json!(false),
            ),
            ("/verdict/decision", json!("UNKNOWN")),
            ("/verdict/intent_status", json!("signature_verified")),
            ("/verdict/simulation_status", json!("not_performed")),
            (
                "/signed_token_spend_review/limits_enforced_on_direct_wire_declarations",
                json!(true),
            ),
            (
                "/signed_token_spend_review/total_spending_proven",
                json!(false),
            ),
            (
                "/signed_token_spend_review/coverage",
                json!("direct_checked_wire_declarations_only"),
            ),
            (
                "/signed_token_spend_review/decoded_direct_debit_instructions",
                json!(1),
            ),
            (
                "/signed_token_spend_review/debits/0/declared_raw",
                json!("1234"),
            ),
            (
                "/signed_token_spend_review/debits/0/signed_limit_raw",
                json!("1234"),
            ),
        ],
    )?;
    require(
        mint_equal["signed_token_spend_review"]["debits"]
            .as_array()
            .is_some_and(|a| a.len() == 1),
        "mint debit count",
    )?;
    includes(
        mint_equal,
        "/signing_boundary/block_reasons",
        "DIRECT_TOKEN_SOURCE_LIMIT_NOT_VERIFIED",
        true,
    )?;
    includes(
        mint_equal,
        "/verdict/coverage",
        "signed_direct_token_debit_limits",
        true,
    )?;
    finding(
        mint_equal,
        "SIGNED_INTENT_TOKEN_CAP_PARTIAL_COVERAGE",
        None,
        true,
    )?;
    fields(
        mint_over,
        &[
            ("/verdict/decision", json!("DENY")),
            ("/verdict/intent_status", json!("rejected")),
            ("/verdict/simulation_status", json!("not_performed")),
        ],
    )?;
    finding(mint_over, "INTENT_REJECTED", Some("exceed"), true)?;

    let source_equal = &reports[5];
    let source_over = &reports[6];
    for report in [source_equal, source_over] {
        valid(&schemas.verdict, &report["verdict"])?;
        eq(
            report,
            "/inspection/compiled_top_level_instructions/0/account_indices",
            json!([1, 3, 2, 0]),
        )?;
    }
    block_only(schemas, source_equal, true)?;
    fields(
        source_equal,
        &[
            (
                "/signing_boundary/direct_mint_declaration_bound_checked",
                json!(true),
            ),
            (
                "/signing_boundary/direct_source_declaration_bound_checked",
                json!(true),
            ),
            ("/verdict/decision", json!("UNKNOWN")),
            ("/verdict/intent_status", json!("signature_verified")),
            ("/verdict/simulation_status", json!("not_performed")),
            (
                "/signed_token_source_review/checked_direct_debit_instructions",
                json!(1),
            ),
            (
                "/signed_token_source_review/transaction_required_signer_role_checked",
                json!(true),
            ),
            (
                "/signed_token_source_review/transaction_signatures_verified",
                json!(false),
            ),
            (
                "/signed_token_source_review/token_account_owner_verified",
                json!(false),
            ),
            (
                "/signed_token_source_review/total_spending_proven",
                json!(false),
            ),
            (
                "/signed_token_source_review/debits/0/declared_raw",
                json!("1234"),
            ),
        ],
    )?;
    includes(
        source_equal,
        "/verdict/coverage",
        "signed_direct_token_source_authority_roles",
        true,
    )?;
    finding(
        source_equal,
        "SIGNED_INTENT_SOURCE_SCOPE_PARTIAL_COVERAGE",
        None,
        true,
    )?;
    fields(
        source_over,
        &[
            ("/verdict/decision", json!("DENY")),
            ("/verdict/intent_status", json!("rejected")),
            ("/verdict/simulation_status", json!("not_performed")),
        ],
    )?;
    finding(source_over, "INTENT_REJECTED", Some("source"), true)?;
    println!(
        "PASS: seven actual CLI reports, v1, mint/source caps and independent BLOCK-only contracts"
    );
    Ok(())
}

fn refusal<'a>(
    schemas: &Schemas,
    report: &'a Value,
    reason: &str,
    pinned: bool,
) -> Result<&'a Value> {
    require(
        report
            .as_object()
            .is_some_and(|o| o.len() == 1 && o.contains_key("signer_refusal")),
        "unexpected refusal envelope",
    )?;
    let row = &report["signer_refusal"];
    valid(&schemas.refusal, row)?;
    valid(&schemas.boundary, &row["signing_boundary"])?;
    fields(
        row,
        &[
            ("/signing_gate", json!("block")),
            ("/signing_permitted", json!(false)),
            ("/signer_backend_invoked", json!(false)),
            ("/signature_created", json!(false)),
            ("/transaction_broadcast", json!(false)),
            ("/reason_code", json!(reason)),
            ("/independent_intent_signature_verified", json!(pinned)),
            ("/signing_boundary/signing_gate", json!("block")),
            (
                "/signing_boundary/automated_signing_permitted",
                json!(false),
            ),
            (
                "/signing_boundary/message_sha256",
                row["original_message_sha256"].clone(),
            ),
            (
                "/signing_boundary/independent_intent_verified_by_caller",
                json!(pinned),
            ),
        ],
    )?;
    require(
        !row["original_message_sha256"].is_null(),
        "missing original message identity",
    )?;
    Ok(row)
}

fn signer(schemas: &Schemas, valid_report: &Value, wrong_report: &Value) -> Result<()> {
    let accepted = refusal(
        schemas,
        valid_report,
        "SIGNER_SIDE_ENFORCEMENT_NOT_IMPLEMENTED",
        true,
    )?;
    let wrong = refusal(
        schemas,
        wrong_report,
        "SIGNED_INTENT_VERIFICATION_FAILED",
        false,
    )?;
    for field in [
        "/signing_boundary/direct_mint_declaration_bound_checked",
        "/signing_boundary/direct_source_declaration_bound_checked",
    ] {
        eq(accepted, field, json!(true))?;
        eq(wrong, field, json!(false))?;
    }
    includes(
        accepted,
        "/signing_boundary/block_reasons",
        "SIGNER_SIDE_ENFORCEMENT_NOT_INTEGRATED",
        true,
    )?;
    for (name, value) in [
        ("signing_gate", json!("allow")),
        ("signing_permitted", json!(true)),
        ("signer_backend_invoked", json!(true)),
        ("signature_created", json!(true)),
        ("transaction_broadcast", json!(true)),
    ] {
        let mut forged = accepted.clone();
        forged[name] = value;
        require(
            !schemas.refusal.is_valid(&forged),
            format!("forged {name} accepted"),
        )?;
    }
    println!("PASS: actual signer-preflight valid and untrusted intents refuse; forged approval rejected");
    Ok(())
}

pub(super) fn cli_files(root: &Path, files: &[String]) -> Result<()> {
    require(files.len() == 7, "exactly seven CLI report files required")?;
    let values = files
        .iter()
        .map(|p| read(Path::new(p)))
        .collect::<Result<Vec<_>>>()?;
    cli(&Schemas::load(root)?, &values)
}

pub(super) fn signer_files(root: &Path, valid: &Path, untrusted: &Path) -> Result<()> {
    signer(&Schemas::load(root)?, &read(valid)?, &read(untrusted)?)
}

pub(super) fn fixtures(root: &Path, binary: &Path, evidence: &Path) -> Result<()> {
    let root = root.canonicalize()?;
    let binary = binary.canonicalize()?;
    fs::create_dir_all(evidence)?;
    let evidence = evidence.canonicalize()?;
    let run = |name: &str, args: &[&str], code: i32| -> Result<Vec<u8>> {
        let result = Command::new(&binary)
            .current_dir(&root)
            .args(args)
            .output()?;
        fs::write(evidence.join(format!("{name}.out")), &result.stdout)?;
        fs::write(evidence.join(format!("{name}.stderr")), &result.stderr)?;
        require(
            result.status.code() == Some(code),
            format!("{name}: expected exit {code}, got {}", result.status),
        )?;
        println!("{name}: exit {code}");
        Ok(result.stdout)
    };
    let mut reports = Vec::new();
    for (name, path) in [
        ("legacy", "tests/fixtures/legacy-noop.base64"),
        ("v1", "tests/fixtures/v1-system-transfer.base64"),
        ("direct-token", DIRECT),
    ] {
        reports.push(serde_json::from_slice(&run(
            name,
            &[
                "inspect",
                path,
                "--encoding",
                "base64",
                "--offline",
                "--json",
            ],
            0,
        )?)?);
    }
    for (name, path, intent, code) in [
        (
            "mint-equal",
            DIRECT,
            "tests/fixtures/signed-direct-token-cap-equal.json",
            30,
        ),
        (
            "mint-over",
            DIRECT,
            "tests/fixtures/signed-direct-token-cap-over.json",
            20,
        ),
        (
            "source-equal",
            SOURCE,
            "tests/fixtures/signed-direct-token-source-cap-equal.json",
            30,
        ),
        (
            "source-over",
            SOURCE,
            "tests/fixtures/signed-direct-token-source-cap-over.json",
            20,
        ),
    ] {
        reports.push(serde_json::from_slice(&run(
            name,
            &[
                "check",
                path,
                "--encoding",
                "base64",
                "--mode",
                "local",
                "--network",
                "devnet",
                "--offline",
                "--intent",
                intent,
                "--trusted-key",
                PIN,
                "--json",
            ],
            code,
        )?)?);
    }
    let schemas = Schemas::load(&root)?;
    cli(&schemas, &reports)?;
    let preflight = |name, pin| -> Result<Value> {
        Ok(serde_json::from_slice(&run(
            name,
            &[
                "signer-preflight",
                SOURCE,
                "--encoding",
                "base64",
                "--network",
                "devnet",
                "--offline",
                "--intent",
                "tests/fixtures/signed-direct-token-source-cap-equal.json",
                "--trusted-key",
                pin,
                "--json",
            ],
            20,
        )?)?)
    };
    signer(
        &schemas,
        &preflight("signer-valid", PIN)?,
        &preflight("signer-untrusted", WRONG_PIN)?,
    )?;
    // Separate refusal of the forbidden RPC combination. This harness is
    // invoked in a distinct network namespace by CI.
    run(
        "signer-forbidden-rpc",
        &[
            "signer-preflight",
            SOURCE,
            "--encoding",
            "base64",
            "--network",
            "devnet",
            "--offline",
            "--intent",
            "tests/fixtures/signed-direct-token-source-cap-equal.json",
            "--trusted-key",
            PIN,
            "--rpc-url",
            "https://never-connect.invalid",
            "--json",
        ],
        40,
    )?;
    let errors = [
        fs::read_to_string(evidence.join("signer-forbidden-rpc.out"))?,
        fs::read_to_string(evidence.join("signer-forbidden-rpc.stderr"))?,
    ]
    .join("\n");
    require(
        errors.contains("signer-preflight never sends transaction bytes to RPC"),
        "wrong forbidden RPC error",
    )?;
    fs::write(
        evidence.join("status.json"),
        serde_json::to_vec_pretty(
            &json!({"status":"PASS","actual_processes":10,"cli_reports":7,"signer_refusals":2,"forbidden_rpc":true}),
        )?,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_reject_missing_and_wrong_typed_values() {
        let value = json!({"a":false,"list":["known"]});
        assert!(eq(&value, "/a", json!(false)).is_ok());
        assert!(eq(&value, "/a", json!("false")).is_err());
        assert!(eq(&value, "/missing", Value::Null).is_err());
        assert!(includes(&value, "/list", "known", true).is_ok());
        assert!(includes(&value, "/list", "missing", true).is_err());
    }
}
