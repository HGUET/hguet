//! Draft 2020-12 schema validation with independent positive and negative controls.
use crate::{require, Result};
use jsonschema::Validator;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const NAMES: [&str; 6] = [
    "payment-intent",
    "signed-payment-intent",
    "security-verdict",
    "signing-boundary",
    "signer-refusal",
    "signer-agent-request",
];

fn read(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

pub(crate) fn compile(schema: &Value) -> Result<Validator> {
    jsonschema::meta::validate(schema).map_err(|e| e.to_string())?;
    // No HTTP/file resolving features in the dependency.
    Ok(jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(schema)
        .map_err(|e| e.to_string())?)
}

fn change(value: &Value, field: &str, replacement: Value) -> Value {
    let mut value = value.clone();
    value[field] = replacement;
    value
}

fn good(validator: &Validator, value: &Value, label: &str) -> Result<()> {
    validator
        .validate(value)
        .map_err(|e| format!("{label}: {e}").into())
}

fn bad(validator: &Validator, value: &Value, label: &str) -> Result<()> {
    require(
        !validator.is_valid(value),
        format!("invalid {label} accepted"),
    )
}

fn validate(root: &Path) -> Result<usize> {
    let mut schemas = BTreeMap::new();
    for name in NAMES {
        let schema = read(&root.join(format!("protocol/v1/{name}.schema.json")))?;
        require(
            schema["$schema"] == "https://json-schema.org/draft/2020-12/schema",
            format!("unexpected schema draft: {name}"),
        )?;
        schemas.insert(name, compile(&schema)?);
    }
    let intent = json!({
        "schema_version":1,"kind":"hguet_payment_intent",
        "intent_id":"synthetic-only","network":"devnet",
        "message_sha256":"ab".repeat(32),"not_before_unix":1,
        "expires_at_unix":4102444800u64,"allowed_program_ids":[],
        "max_spend_lamports":"1000"
    });
    let payment = &schemas["payment-intent"];
    good(payment, &intent, "basic intent")?;
    bad(
        payment,
        &change(&intent, "max_spend_lamports", json!("0")),
        "zero cap",
    )?;
    let mint = "4".repeat(32);
    let caps = json!([
        {"mint":mint,"max_debit_raw":"1000"},
        {"mint":"5".repeat(32),"max_debit_raw":"0"}
    ]);
    good(
        payment,
        &change(&intent, "token_spend_limits", caps),
        "mint limits",
    )?;
    let cap = json!({"mint":mint,"max_debit_raw":"1"});
    let too_many = (1..18)
        .map(|i| json!({"mint":i.to_string().repeat(32),"max_debit_raw":"1"}))
        .collect::<Vec<_>>();
    for (label, limits) in [
        (
            "leading zero",
            json!([change(&cap, "max_debit_raw", json!("01"))]),
        ),
        (
            "negative",
            json!([change(&cap, "max_debit_raw", json!("-1"))]),
        ),
        (
            "extra field",
            json!([change(&cap, "extra", json!("unknown"))]),
        ),
        (
            "invalid mint",
            json!([change(&cap, "mint", json!("invalid!"))]),
        ),
        ("duplicate", json!([cap.clone(), cap.clone()])),
        ("too many", json!(too_many)),
    ] {
        bad(
            payment,
            &change(&intent, "token_spend_limits", limits),
            label,
        )?;
    }

    let source = json!({
        "mint":mint,"source_token_account":"6".repeat(32),
        "authority":"7".repeat(32),"max_debit_raw":"90"
    });
    good(
        payment,
        &change(&intent, "token_source_limits", json!([source.clone()])),
        "source scope",
    )?;
    good(
        payment,
        &change(&intent, "token_source_limits", json!([])),
        "empty source scope",
    )?;
    for (field, value) in [
        ("max_debit_raw", json!("00")),
        ("max_debit_raw", json!("-1")),
        ("max_debit_raw", json!("184467440737095516160")),
        ("source_token_account", json!("invalid!")),
        ("authority", json!("invalid!")),
        ("extra", json!("unexpected")),
    ] {
        let invalid = change(&source, field, value);
        bad(
            payment,
            &change(&intent, "token_source_limits", json!([invalid])),
            field,
        )?;
    }
    let too_many = (0..33)
        .map(|i| {
            change(
                &source,
                "source_token_account",
                json!((i % 8 + 1).to_string().repeat(32)),
            )
        })
        .collect::<Vec<_>>();
    bad(
        payment,
        &change(&intent, "token_source_limits", json!(too_many)),
        "too many source caps",
    )?;

    let verdict = json!({
        "schema_version":1,"kind":"security_verdict","decision":"UNKNOWN",
        "network":"devnet","message_sha256":"ab".repeat(32),
        "transaction_sha256":"cd".repeat(32),"intent_status":"signature_verified",
        "simulation_status":"not_performed","coverage":["wire_structure"],
        "findings":[],"limitations":["no onchain simulation"]
    });
    good(&schemas["security-verdict"], &verdict, "verdict")?;
    bad(
        &schemas["security-verdict"],
        &change(
            &change(&verdict, "decision", json!("ALLOW")),
            "extra",
            json!("unexpected"),
        ),
        "unexpected verdict property",
    )?;

    let boundary = json!({
        "version":1,"message_sha256":"ab".repeat(32),
        "transaction_signature_status":"verified",
        "independent_intent_verified_by_caller":true,
        "native_sol_direct_transfer_declared_raw":"500",
        "direct_token_program_present":true,
        "direct_mint_declaration_bound_checked":true,
        "direct_source_declaration_bound_checked":true,
        "original_wire_program_allowlist_checked":true,
        "rpc_advisory_aggregate_available":true,
        "rpc_advisory_cap_anomalies":false,
        "original_wire_lookup_identity_unresolved":false,
        "unsupported_program_execution_surface":false,
        "direct_token_semantics_incomplete":false,
        "signer_side_enforcement_integrated":false,
        "execution_bank_authenticated":false,
        "total_native_sol_spending_proven":false,
        "total_gross_token_spending_proven":false,
        "automated_signing_permitted":false,
        "signing_gate":"block",
        "block_reasons":[
            "SIGNER_SIDE_ENFORCEMENT_NOT_INTEGRATED",
            "EXECUTION_BANK_NOT_AUTHENTICATED",
            "TOTAL_NATIVE_SOL_SPEND_NOT_PROVEN",
            "TOTAL_GROSS_TOKEN_SPEND_NOT_PROVEN"
        ],
        "limitation":"No signer or authenticated execution bank is integrated."
    });
    let boundary_validator = &schemas["signing-boundary"];
    good(boundary_validator, &boundary, "boundary")?;
    for (field, value) in [
        ("signing_gate", json!("allow")),
        ("automated_signing_permitted", json!(true)),
        ("signer_side_enforcement_integrated", json!(true)),
        ("execution_bank_authenticated", json!(true)),
        ("total_native_sol_spending_proven", json!(true)),
        ("total_gross_token_spending_proven", json!(true)),
        ("block_reasons", json!(["RPC_EFFECT_COVERAGE_UNAVAILABLE"])),
        ("extra", json!("unexpected")),
    ] {
        bad(boundary_validator, &change(&boundary, field, value), field)?;
    }
    let refusal = json!({
        "version":1,"signing_gate":"block","signing_permitted":false,
        "signer_backend_invoked":false,"signature_created":false,"transaction_broadcast":false,
        "original_transaction_sha256":"cd".repeat(32),"original_message_sha256":"ab".repeat(32),
        "independent_intent_signature_verified":true,
        "reason_code":"SIGNER_SIDE_ENFORCEMENT_NOT_IMPLEMENTED",
        "signing_boundary":boundary,"limitation":"No wallet signing or broadcast exists."
    });
    good(&schemas["signer-refusal"], &refusal, "refusal")?;
    good(
        boundary_validator,
        &refusal["signing_boundary"],
        "nested boundary",
    )?;
    for field in [
        "signing_permitted",
        "signer_backend_invoked",
        "signature_created",
        "transaction_broadcast",
    ] {
        bad(
            &schemas["signer-refusal"],
            &change(&refusal, field, json!(true)),
            field,
        )?;
    }
    let signed = read(&root.join("tests/fixtures/signed-direct-token-source-cap-equal.json"))?;
    good(
        &schemas["signed-payment-intent"],
        &signed,
        "signed envelope",
    )?;
    let request = json!({
        "schema_version":1,"kind":"hguet_signer_preflight",
        "original_transaction_b64":fs::read_to_string(root.join("tests/fixtures/legacy-spl-transfer-checked-authority-signer.base64"))?.trim(),
        "signed_intent":signed
    });
    let agent = &schemas["signer-agent-request"];
    good(agent, &request, "agent request")?;
    for (field, value) in [
        ("network", json!("mainnet")),
        ("trusted_key", json!("untrusted")),
        ("now_unix", json!(1)),
        ("allow", json!(true)),
        ("rpc_result", json!({"status":"rpc_succeeded"})),
        ("signing_gate", json!("allow")),
        ("device_command", json!("sign_transaction")),
        ("schema_version", json!(2)),
    ] {
        bad(agent, &change(&request, field, value), field)?;
    }
    bad(
        agent,
        &change(
            &request,
            "signed_intent",
            change(&signed, "allow", json!(true)),
        ),
        "nested approval",
    )?;
    Ok(schemas.len())
}

pub(super) fn run(root: &Path) -> Result<()> {
    let count = validate(root)?;
    println!("PASS: {count} Draft 2020-12 schemas; trust, RPC approval, device commands and signing grants remain rejected");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actual_contracts_and_negative_controls() -> Result<()> {
        assert_eq!(validate(&crate::root())?, 6);
        Ok(())
    }

    #[test]
    fn invalid_schema_is_rejected() {
        assert!(compile(&json!({"type":"not-a-json-type"})).is_err());
    }

    #[test]
    fn missing_remote_and_local_resources_fail_closed() {
        for reference in [
            "https://example.invalid/no-fetch.json",
            "file:///nonexistent/schema.json",
        ] {
            assert!(compile(&json!({"$ref":reference})).is_err());
        }
    }

    #[test]
    fn independent_validator_checks_formats() -> Result<()> {
        let validator = compile(&json!({"type":"string","format":"date-time"}))?;
        assert!(validator.is_valid(&json!("2026-01-01T00:00:00Z")));
        assert!(!validator.is_valid(&json!("not a date")));
        Ok(())
    }
}
