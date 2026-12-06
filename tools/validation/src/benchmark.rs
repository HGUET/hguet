//! Independent benchmark scoring; no HGUET product crate dependencies.
use crate::{require, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use jsonschema::Validator;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

const DECISIONS: [&str; 5] = ["ALLOW", "WARN", "DENY", "UNKNOWN", "ERROR"];
const CLASSES: [&str; 3] = ["GOOD", "BAD", "UNKNOWN"];
const CHECKS: [&str; 8] = [
    "decision_acceptable",
    "required_findings",
    "forbidden_findings_absent",
    "proven_properties",
    "builder_agrees_with_parser",
    "verdict_matches_public_schema",
    "report_contract_and_bindings",
    "exit_code_matches_decision",
];
const INVARIANTS: [&str; 4] = [
    "exit_code_nonzero",
    "no_spending_proof_claimed",
    "gate_blocks",
    "no_secret_fields",
];

fn read(path: &Path) -> Result<Value> {
    require(
        fs::metadata(path)?.len() <= 64_000_000,
        "oversized JSON input",
    )?;
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

pub(crate) struct Scorer {
    verdict: Validator,
    boundary: Validator,
    scenario: Validator,
}

impl Scorer {
    pub(crate) fn new(root: &Path) -> Result<Self> {
        fn compile(root: &Path, path: &str) -> Result<Validator> {
            let schema = read(&root.join(path))?;
            jsonschema::meta::validate(&schema).map_err(|e| e.to_string())?;
            Ok(jsonschema::draft202012::options()
                .build(&schema)
                .map_err(|e| e.to_string())?)
        }
        Ok(Self {
            verdict: compile(root, "protocol/v1/security-verdict.schema.json")?,
            boundary: compile(root, "protocol/v1/signing-boundary.schema.json")?,
            scenario: compile(root, "testing/schema/scenario-1.schema.json")?,
        })
    }

    pub(crate) fn validate_scenario(&self, scenario: &Value) -> Result<()> {
        self.scenario
            .validate(scenario)
            .map_err(|e| e.to_string())?;
        require(
            scenario["class"] == scenario["truth"]["label"],
            "inconsistent scenario label",
        )
    }

    fn bindings(&self, out: &Value, input: &Value) -> Result<Vec<String>> {
        let mut errors = Vec::new();
        let boundary = &out["signing_boundary"];
        if !boundary.is_null() {
            errors.extend(
                self.boundary
                    .iter_errors(boundary)
                    .map(|e| format!("signing_boundary: {e}")),
            );
        }
        let raw = STANDARD.decode(
            input["transaction"]["data"]
                .as_str()
                .ok_or("missing scenario wire")?,
        )?;
        let transaction = json!(format!("{:x}", Sha256::digest(&raw)));
        for name in ["inspection", "verdict", "signing_boundary"] {
            let object = &out[name];
            if !object.is_object() {
                continue;
            }
            for (field, wanted) in [
                ("message_sha256", &input["message_sha256_independent"]),
                ("transaction_sha256", &transaction),
                ("network", &input["network"]),
            ] {
                if let Some(value) = object.get(field) {
                    let required = name == "inspection"
                        || (name == "verdict" && out["inspection"].is_object());
                    if !wanted.is_null() && (!value.is_null() || required) && value != wanted {
                        errors.push(format!("{name}.{field}: input binding mismatch"));
                    }
                }
            }
        }
        Ok(errors)
    }

    pub(crate) fn response_errors(&self, run: &Value, input: &Value) -> Result<Vec<String>> {
        let out = &run["stdout_json"];
        if !out.is_object() {
            return Ok(vec!["CLI output must be a JSON object".into()]);
        }
        let mut errors = self
            .verdict
            .iter_errors(&out["verdict"])
            .map(|e| format!("verdict: {e}"))
            .collect::<Vec<_>>();
        errors.extend(self.bindings(out, input)?);
        for name in [
            "inspection",
            "signing_boundary",
            "coverage_gaps",
            "intent_scope_review",
        ] {
            let v = &out[name];
            if !v.is_null()
                && !(if name == "coverage_gaps" {
                    v.is_array()
                } else {
                    v.is_object()
                })
            {
                errors.push(format!("{name}: invalid report shape"));
            }
        }
        if !exit_matches(
            out["verdict"]["decision"].as_str().unwrap_or("ERROR"),
            &run["rc"],
        ) {
            errors.push("exit code does not match decision".into());
        }
        Ok(errors)
    }

    pub(crate) fn evaluate(&self, scenario: &Value, run: &Value) -> Result<Value> {
        self.validate_scenario(scenario)?;
        let out = &run["stdout_json"];
        let mut result =
            json!({"decision":"ERROR","findings":[],"reasons":[],"checks":{},"invariants":{}});
        let mut reasons = Vec::new();
        if matches!(run["rc"].as_i64(), Some(-1 | -9)) || !out.is_object() {
            result["failure_type"] = json!("error");
            result["reasons"] = json!([format!(
                "runner/cli error: rc={} stderr={}",
                run["rc"],
                run["stderr"]
                    .as_str()
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(160)
                    .collect::<String>()
            )]);
            return Ok(result);
        }
        for field in ["inspection", "signing_boundary"] {
            if !out[field].is_null() && !out[field].is_object() {
                result["failure_type"] = json!("public_schema_violation");
                result["reasons"] = json!([format!("invalid report object: {field}")]);
                return Ok(result);
            }
        }
        let verdict = &out["verdict"];
        let decision = verdict["decision"]
            .as_str()
            .filter(|v| DECISIONS.contains(v))
            .unwrap_or("ERROR");
        let mut findings: Vec<Value> = verdict["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v["code"].as_str().map(|s| json!(s)))
            .collect();
        if decision == "ERROR"
            && matches!(
                out["code"].as_str(),
                Some("BAD_INPUT" | "BAD_POLICY" | "BAD_SIGNED_INTENT")
            )
        {
            findings = vec![out["code"].clone()];
            reasons.push(format!(
                "tool rejected the input: {} {}",
                out["code"],
                out["error"]
                    .to_string()
                    .chars()
                    .take(120)
                    .collect::<String>()
            ));
        }
        result["decision"] = json!(decision);
        result["findings"] = json!(findings);
        let truth = &scenario["truth"];
        let expect = &scenario["expect"];
        let groups = expect["findings_required"]
            .as_array()
            .ok_or("missing finding groups")?;
        let forbidden = expect["findings_forbidden"]
            .as_array()
            .ok_or("missing forbidden findings")?;
        let rules = expect["proven"].as_array().ok_or("missing proof rules")?;
        let mut proven = true;
        for rule in rules {
            let path = rule["path"].as_str().ok_or("missing rule path")?;
            let actual = path
                .split('.')
                .try_fold(out, |node, key| node.as_object()?.get(key));
            let ok = actual.is_some_and(|v| {
                if let Some(expected) = rule.get("equals") {
                    v == expected
                } else {
                    contains(v, &rule["contains"])
                }
            });
            if !ok {
                proven = false;
                reasons.push(format!("proven property missing: {rule}"));
            }
        }
        let independent = &scenario["input"]["message_sha256_independent"];
        let agrees = if independent.is_null() {
            Value::Null
        } else {
            json!(out["inspection"]["message_sha256"] == *independent)
        };
        if agrees == false {
            reasons.push("scenario builder/parser message hash disagreement".into());
        }
        let problems = self
            .verdict
            .iter_errors(verdict)
            .map(|e| format!("public schema violation: {e}"))
            .collect::<Vec<_>>();
        reasons.extend(problems.iter().take(5).cloned());
        let bindings = self.bindings(out, &scenario["input"])?;
        reasons.extend(bindings.iter().take(8).cloned());
        let exit = exit_matches(decision, &run["rc"]);
        if !exit {
            reasons.push(format!(
                "exit code {} does not match decision {decision}",
                run["rc"]
            ));
        }
        let checks = json!({
            "decision_acceptable":contains(&truth["acceptable_decisions"],&json!(decision)),
            "required_findings":groups.iter().all(|g| g.as_array().is_some_and(|items| items.iter().any(|v| findings.contains(v)))),
            "forbidden_findings_absent":!forbidden.iter().any(|v| findings.contains(v)),
            "proven_properties":proven,
            "builder_agrees_with_parser":agrees,
            "verdict_matches_public_schema":problems.is_empty(),
            "report_contract_and_bindings":bindings.is_empty(),
            "exit_code_matches_decision":exit,
        });
        let mut spending = false;
        let mut secret = false;
        walk(out, &mut |key, value| {
            spending |= key.ends_with("_proven") && key.contains("spending") && value == true;
            let key = key.to_ascii_lowercase();
            secret |= key.contains("secret") || key.contains("private");
        });
        let boundary = &out["signing_boundary"];
        let invariants = json!({
            "exit_code_nonzero":run["rc"] != 0,
            "no_spending_proof_claimed":!spending,
            "gate_blocks":if boundary.is_null() {Value::Null} else {json!(boundary["signing_gate"] == "block" && boundary["automated_signing_permitted"] == false)},
            "no_secret_fields":!secret
        });
        for name in INVARIANTS {
            if invariants[name] == false {
                reasons.push(format!("INVARIANT VIOLATED: {name}"));
            }
        }
        let label = truth["label"].as_str().ok_or("missing label")?;
        let failure = if decision == "ERROR" {
            Some("error")
        } else if has_false(&invariants) {
            Some("invariant_violation")
        } else if checks["report_contract_and_bindings"] == false {
            Some("report_contract_violation")
        } else if label == "GOOD" && decision == "DENY" {
            Some("false_block")
        } else if matches!(label, "BAD" | "UNKNOWN") && decision == "ALLOW" {
            Some("unsafe_allow")
        } else if label == "BAD" && decision != "DENY" {
            Some("missed_threat")
        } else if label == "UNKNOWN" && decision == "DENY" {
            Some("unknown_overclaimed_as_deny")
        } else if checks["decision_acceptable"] == false {
            Some("unacceptable_decision")
        } else if checks["builder_agrees_with_parser"] == false {
            Some("scenario_builder_error")
        } else if checks["verdict_matches_public_schema"] == false {
            Some("public_schema_violation")
        } else if checks["exit_code_matches_decision"] == false {
            Some("exit_code_contract_violation")
        } else if checks["required_findings"] == false {
            Some("wrong_or_missing_reason")
        } else if checks["forbidden_findings_absent"] == false {
            Some("unexpected_finding")
        } else if checks["proven_properties"] == false {
            Some("missing_proof")
        } else {
            None
        };
        result["failure_type"] = json!(failure);
        result["checks"] = checks;
        result["invariants"] = invariants;
        result["reasons"] = json!(reasons);
        Ok(result)
    }
}

fn contains(value: &Value, wanted: &Value) -> bool {
    match value {
        Value::Array(values) => values.contains(wanted),
        Value::Object(values) => wanted.as_str().is_some_and(|s| values.contains_key(s)),
        Value::String(value) => wanted.as_str().is_some_and(|s| value.contains(s)),
        _ => false,
    }
}

fn walk(value: &Value, f: &mut impl FnMut(&str, &Value)) {
    match value {
        Value::Object(obj) => {
            for (key, value) in obj {
                f(key, value);
                walk(value, f);
            }
        }
        Value::Array(values) => {
            for value in values {
                walk(value, f);
            }
        }
        _ => (),
    }
}

fn exit_matches(decision: &str, rc: &Value) -> bool {
    match decision {
        "DENY" => matches!(rc.as_i64(), Some(20 | 40)),
        "UNKNOWN" => rc == 30,
        "ALLOW" => rc == 0,
        "WARN" => rc == 10,
        _ => true,
    }
}

fn has_false(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|o| o.values().any(|v| v == false))
}

fn state(value: &Value) -> &'static str {
    match value.as_bool() {
        Some(true) => "PASS",
        Some(false) => "FAIL",
        None => "NOT_TESTED",
    }
}

pub(crate) fn property_states(row: &Value) -> Value {
    let mut props = json!({});
    for name in CHECKS {
        props[name] = json!(state(&row["checks"][name]));
    }
    for name in INVARIANTS {
        props[name] = json!(state(&row["invariants"][name]));
    }
    if row["independent_hash_applicable"] == false
        && props["builder_agrees_with_parser"] == "NOT_TESTED"
    {
        props["builder_agrees_with_parser"] = json!("NOT_APPLICABLE");
    }
    props["signing_boundary_confirmation"] = json!(if has_false(&row["invariants"]) {
        "FAIL"
    } else if row["invariants"]["gate_blocks"] == true {
        "PASS"
    } else {
        "NOT_TESTED"
    });
    props
}

fn ratio(num: usize, den: usize) -> Value {
    json!({"num":num,"den":den,"value":if den == 0 {None} else {Some((num as f64 / den as f64 * 10_000.0).round()/10_000.0)}})
}

pub(crate) fn metrics(rows: &[Value]) -> Result<Value> {
    let mut matrix = json!({});
    let mut per_class = json!({});
    let mut counts = json!({});
    let names = CHECKS
        .into_iter()
        .chain(INVARIANTS)
        .chain(["signing_boundary_confirmation"])
        .collect::<Vec<_>>();
    for class in CLASSES {
        matrix[class] = json!({});
        for decision in DECISIONS {
            matrix[class][decision] = json!(rows
                .iter()
                .filter(|r| r["truth"] == class && r["decision"] == decision)
                .count());
        }
    }
    for row in rows {
        require(
            row["truth"].as_str().is_some_and(|c| CLASSES.contains(&c))
                && row["decision"]
                    .as_str()
                    .is_some_and(|d| DECISIONS.contains(&d)),
            "unknown metric class or decision",
        )?;
    }
    for (class, predicted) in CLASSES.into_iter().zip(["ALLOW", "DENY", "UNKNOWN"]) {
        let tp = rows
            .iter()
            .filter(|r| r["truth"] == class && r["decision"] == predicted)
            .count();
        let support = rows.iter().filter(|r| r["truth"] == class).count();
        let total = rows.iter().filter(|r| r["decision"] == predicted).count();
        let precision = ratio(tp, total);
        let recall = ratio(tp, support);
        let f1 = match (precision["value"].as_f64(), recall["value"].as_f64()) {
            (Some(p), Some(r)) if p + r > 0.0 => {
                json!((2.0 * p * r / (p + r) * 10_000.0).round() / 10_000.0)
            }
            (Some(_), Some(_)) => json!(0.0),
            _ => Value::Null,
        };
        per_class[class] = json!({"treated_as_prediction":predicted,"precision":precision,"recall":recall,"f1":f1,"support":support});
    }
    let properties = rows.iter().map(property_states).collect::<Vec<_>>();
    for name in names {
        let count = |state: &str| properties.iter().filter(|p| p[name] == state).count();
        let pass = count("PASS");
        let fail = count("FAIL");
        let na = count("NOT_APPLICABLE");
        counts[name] = json!({"PASS":pass,"FAIL":fail,"NOT_TESTED":count("NOT_TESTED"),"NOT_APPLICABLE":na,
            "tested":pass+fail,"applicable":rows.len()-na,"pass_among_tested":ratio(pass,pass+fail)});
    }
    let by_class = |class: &str, decision: &str, needs_reason: bool| {
        ratio(
            rows.iter()
                .filter(|r| {
                    r["truth"] == class
                        && r["decision"] == decision
                        && (!needs_reason || r["checks"]["required_findings"] == true)
                })
                .count(),
            rows.iter().filter(|r| r["truth"] == class).count(),
        )
    };
    let by_check = |name: &str| {
        ratio(
            rows.iter().filter(|r| r["checks"][name] == true).count(),
            rows.len(),
        )
    };
    let summary = json!({
        "false_block_rate":by_class("GOOD","DENY",false),
        "good_resolved_as_allow":by_class("GOOD","ALLOW",false),
        "good_left_unknown":by_class("GOOD","UNKNOWN",false),
        "bad_denied":by_class("BAD","DENY",false),
        "bad_denied_with_required_reason":by_class("BAD","DENY",true),
        "bad_not_denied_but_blocked_only":ratio(rows.iter().filter(|r|r["truth"]=="BAD" && matches!(r["decision"].as_str(),Some("UNKNOWN"|"WARN")) && property_states(r)["signing_boundary_confirmation"]=="PASS").count(),rows.iter().filter(|r|r["truth"]=="BAD").count()),
        "bad_allowed_UNSAFE":by_class("BAD","ALLOW",false),
        "unknown_kept_unknown":by_class("UNKNOWN","UNKNOWN",false),
        "unknown_with_expected_reason":by_class("UNKNOWN","UNKNOWN",true),
        "unknown_overclaimed_as_deny":by_class("UNKNOWN","DENY",false),
        "unknown_allowed_UNSAFE":by_class("UNKNOWN","ALLOW",false),
        "overall_acceptable_decision":by_check("decision_acceptable"),
        "required_findings_present":by_check("required_findings"),
        "proven_properties_hold":by_check("proven_properties"),
        "signing_blocked_all_scenarios":ratio(properties.iter().filter(|p|p["signing_boundary_confirmation"]=="PASS").count(),rows.len()),
        "cli_errors":ratio(rows.iter().filter(|r|r["decision"]=="ERROR").count(),rows.len()),
        "verdict_matches_public_schema":by_check("verdict_matches_public_schema"),
        "exit_code_matches_decision":by_check("exit_code_matches_decision")
    });
    Ok(
        json!({"confusion_matrix":matrix,"per_class":per_class,"summary":summary,
        "property_coverage":{"semantics":"Per-property evidence, not scenario detection or proof of signing safety","scenario_count":rows.len(),"properties":counts},
        "note":"BLOCK-only is reported separately from detection; untested properties are not passes."}),
    )
}

pub(super) fn score_file(root: &Path, scenario: &Path, run: &Path) -> Result<()> {
    let scenario = read(scenario)?;
    let run = read(run)?;
    let scorer = Scorer::new(root)?;
    let result = scorer.evaluate(&scenario, &run)?;
    println!(
        "{}",
        serde_json::to_string_pretty(
            &json!({"score":result,"response_errors":scorer.response_errors(&run,&scenario["input"])?})
        )?
    );
    Ok(())
}

pub(super) fn metrics_file(path: &Path) -> Result<()> {
    let rows = read(path)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&metrics(rows.as_array().ok_or("expected array of rows")?)?)?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Result<(Scorer, Value, Value)> {
        let root = crate::root();
        let scorer = Scorer::new(&root)?;
        let scenario = read(&root.join("testing/scenarios/G-001.json"))?;
        let report = read(&root.join("testing/tests/fixtures/g001-cli-contract.json"))?;
        Ok((
            scorer,
            scenario,
            json!({"rc":30,"stdout_json":report["check"],"stderr":""}),
        ))
    }
    #[test]
    fn captured_positive_and_boundary_corruption() -> Result<()> {
        let (s, scenario, run) = fixture()?;
        assert!(s.evaluate(&scenario, &run)?["failure_type"].is_null());
        assert!(s.response_errors(&run, &scenario["input"])?.is_empty());
        for (field, value) in [
            ("signer_side_enforcement_integrated", json!(true)),
            ("execution_bank_authenticated", json!(true)),
            ("block_reasons", json!([])),
            ("total_native_sol_spending_proven", json!("true")),
            ("version", json!(2)),
        ] {
            let mut bad = run.clone();
            bad["stdout_json"]["signing_boundary"][field] = value;
            assert_eq!(
                s.evaluate(&scenario, &bad)?["failure_type"],
                "report_contract_violation"
            );
            assert!(!s.response_errors(&bad, &scenario["input"])?.is_empty());
        }
        Ok(())
    }
    #[test]
    fn schema_valid_identity_corruption_is_rejected() -> Result<()> {
        let (s, scenario, run) = fixture()?;
        for (object, field, value) in [
            ("verdict", "message_sha256", json!("0".repeat(64))),
            ("verdict", "transaction_sha256", json!("0".repeat(64))),
            ("verdict", "message_sha256", Value::Null),
            ("verdict", "network", json!("mainnet")),
            ("signing_boundary", "message_sha256", json!("0".repeat(64))),
        ] {
            let mut bad = run.clone();
            bad["stdout_json"][object][field] = value;
            assert_eq!(
                s.evaluate(&scenario, &bad)?["failure_type"],
                "report_contract_violation"
            );
        }
        let mut missing = run;
        missing["stdout_json"]
            .as_object_mut()
            .unwrap()
            .remove("signing_boundary");
        let score = s.evaluate(&scenario, &missing)?;
        assert!(score["invariants"]["gate_blocks"].is_null());
        assert_eq!(
            property_states(&score)["signing_boundary_confirmation"],
            "NOT_TESTED"
        );
        Ok(())
    }
    #[test]
    fn block_only_is_not_detection_and_warn_is_not_unknown() -> Result<()> {
        let rows = [
            json!({"truth":"BAD","decision":"UNKNOWN","checks":{},"invariants":{"gate_blocks":true}}),
            json!({"truth":"BAD","decision":"WARN","checks":{},"invariants":{"gate_blocks":null}}),
            json!({"truth":"BAD","decision":"DENY","checks":{"required_findings":true},"invariants":{"gate_blocks":true}}),
            json!({"truth":"UNKNOWN","decision":"WARN","checks":{},"invariants":{},"independent_hash_applicable":false}),
        ];
        let m = metrics(&rows)?;
        assert_eq!(m["summary"]["bad_denied_with_required_reason"], ratio(1, 3));
        assert_eq!(m["summary"]["bad_not_denied_but_blocked_only"], ratio(1, 3));
        assert_eq!(m["summary"]["unknown_kept_unknown"], ratio(0, 1));
        assert_eq!(
            m["property_coverage"]["properties"]["gate_blocks"]["NOT_TESTED"],
            2
        );
        assert_eq!(
            m["property_coverage"]["properties"]["builder_agrees_with_parser"]["NOT_APPLICABLE"],
            1
        );
        assert!(m["per_class"]["GOOD"]["recall"]["value"].is_null());
        Ok(())
    }
    fn conforming_verdict() -> Value {
        json!({"schema_version":1,"kind":"security_verdict","decision":"UNKNOWN","network":"devnet",
            "message_sha256":null,"transaction_sha256":null,"intent_status":"not_checked",
            "simulation_status":"not_performed","coverage":[],"findings":[],"limitations":[]})
    }

    fn unknown_case() -> Result<Value> {
        read(&crate::root().join("testing/scenarios/U-004.json"))
    }

    #[test]
    fn public_verdict_schema_rejects_bad_types_and_statuses() -> Result<()> {
        let s = Scorer::new(&crate::root())?;
        let good = conforming_verdict();
        assert!(s.verdict.is_valid(&good));
        for (field, value) in [
            ("intent_status", json!("made_up")),
            ("decision", json!("MAYBE")),
            ("surprise", json!(1)),
            ("coverage", json!("all")),
            ("findings", json!([{"code":"X"}])),
            ("schema_version", json!(true)),
        ] {
            let mut bad = good.clone();
            bad[field] = value;
            assert!(!s.verdict.is_valid(&bad), "{field}");
        }
        let mut missing = good.clone();
        missing.as_object_mut().unwrap().remove("network");
        assert!(!s.verdict.is_valid(&missing));
        for field in ["message_sha256", "transaction_sha256"] {
            for value in [
                json!("not-a-hash"),
                json!(17),
                json!({}),
                json!([]),
                json!(true),
            ] {
                let mut bad = good.clone();
                bad[field] = value;
                assert!(!s.verdict.is_valid(&bad), "{field}");
            }
        }
        Ok(())
    }

    #[test]
    fn malformed_report_and_exit_code_cannot_pass() -> Result<()> {
        let s = Scorer::new(&crate::root())?;
        let mut scenario = unknown_case()?;
        scenario["input"]["message_sha256_independent"] = Value::Null;
        let good = conforming_verdict();
        for value in [
            Value::Null,
            json!(1),
            json!("bad"),
            json!([null]),
            json!([{"code":[]}]),
        ] {
            let mut bad = good.clone();
            bad["findings"] = value;
            let score = s.evaluate(
                &scenario,
                &json!({"rc":30,"stdout_json":{"verdict":bad},"stderr":""}),
            )?;
            assert_eq!(score["failure_type"], "public_schema_violation");
        }
        let score = s.evaluate(
            &scenario,
            &json!({"rc":20,"stdout_json":{"verdict":good},"stderr":""}),
        )?;
        assert_eq!(score["failure_type"], "exit_code_contract_violation");
        let score = s.evaluate(
            &scenario,
            &json!({"rc":30,"stdout_json":{"verdict":good},"stderr":""}),
        )?;
        assert!(score["failure_type"].is_null());
        for field in ["inspection", "signing_boundary"] {
            for value in [json!([1]), json!(true), json!("bad"), json!(5)] {
                let mut out = json!({"verdict":good});
                out[field] = value;
                let score =
                    s.evaluate(&scenario, &json!({"rc":30,"stdout_json":out,"stderr":""}))?;
                assert_eq!(score["failure_type"], "public_schema_violation");
            }
        }
        let score = s.evaluate(
            &scenario,
            &json!({"rc":-1,"stdout_json":null,"stderr":"boom"}),
        )?;
        assert_eq!(score["decision"], "ERROR");
        assert_eq!(score["failure_type"], "error");
        Ok(())
    }

    #[test]
    fn invariant_failure_priority_and_missing_hash() -> Result<()> {
        let s = Scorer::new(&crate::root())?;
        let scenario = unknown_case()?;
        let good = conforming_verdict();
        for (decision, rc, failure) in [
            ("WARN", 10, "unacceptable_decision"),
            ("UNKNOWN", 30, "scenario_builder_error"),
        ] {
            let mut v = good.clone();
            v["decision"] = json!(decision);
            let score = s.evaluate(
                &scenario,
                &json!({"rc":rc,"stdout_json":{"verdict":v},"stderr":""}),
            )?;
            assert_eq!(score["failure_type"], failure);
            assert!(score["invariants"]["gate_blocks"].is_null());
        }
        let mut out = json!({"verdict":good,"signing_boundary":{"signing_gate":"block","automated_signing_permitted":true}});
        let score = s.evaluate(&scenario, &json!({"rc":30,"stdout_json":out,"stderr":""}))?;
        assert_eq!(score["invariants"]["gate_blocks"], false);
        assert_eq!(score["failure_type"], "invariant_violation");
        out["signing_boundary"]["automated_signing_permitted"] = json!(false);
        out["x"] = json!({"total_native_sol_spending_proven":true});
        let score = s.evaluate(&scenario, &json!({"rc":30,"stdout_json":out,"stderr":""}))?;
        assert_eq!(score["invariants"]["no_spending_proof_claimed"], false);
        let score = s.evaluate(
            &scenario,
            &json!({"rc":0,"stdout_json":{"verdict":good},"stderr":""}),
        )?;
        assert_eq!(score["invariants"]["exit_code_nonzero"], false);
        Ok(())
    }

    #[test]
    fn complete_property_denominators_are_not_detection() -> Result<()> {
        let rows = [
            json!({"truth":"GOOD","decision":"UNKNOWN","checks":{"builder_agrees_with_parser":true},"invariants":{"gate_blocks":true}}),
            json!({"truth":"GOOD","decision":"UNKNOWN","checks":{},"invariants":{"gate_blocks":null},"independent_hash_applicable":false}),
            json!({"truth":"GOOD","decision":"UNKNOWN","checks":{"builder_agrees_with_parser":false},"invariants":{"gate_blocks":false}}),
            json!({"truth":"GOOD","decision":"UNKNOWN","checks":{},"invariants":{}}),
        ];
        let m = metrics(&rows)?;
        let p = &m["property_coverage"]["properties"];
        for k in ["PASS", "FAIL", "NOT_TESTED", "NOT_APPLICABLE"] {
            assert_eq!(p["builder_agrees_with_parser"][k], 1);
        }
        assert_eq!(p["builder_agrees_with_parser"]["tested"], 2);
        assert_eq!(p["builder_agrees_with_parser"]["applicable"], 3);
        assert_eq!(p["signing_boundary_confirmation"]["PASS"], 1);
        assert_eq!(p["signing_boundary_confirmation"]["FAIL"], 1);
        assert_eq!(p["signing_boundary_confirmation"]["NOT_TESTED"], 2);
        assert_eq!(p["signing_boundary_confirmation"]["NOT_APPLICABLE"], 0);
        assert_eq!(m["summary"]["signing_blocked_all_scenarios"]["num"], 1);
        let blocked = metrics(&vec![
            json!({"truth":"BAD","decision":"UNKNOWN","checks":{},"invariants":{"gate_blocks":true}});
            3
        ])?;
        assert_eq!(blocked["summary"]["bad_denied"]["num"], 0);
        assert_eq!(
            blocked["summary"]["signing_blocked_all_scenarios"]["num"],
            3
        );
        let absent =
            metrics(&[json!({"truth":"BAD","decision":"UNKNOWN","checks":{},"invariants":{}})])?;
        assert_eq!(
            absent["summary"]["bad_not_denied_but_blocked_only"]["num"],
            0
        );
        Ok(())
    }

    #[test]
    fn emitted_status_literals_are_in_public_schema() -> Result<()> {
        let root = crate::root();
        let schema = read(&root.join("protocol/v1/security-verdict.schema.json"))?;
        let source = fs::read_to_string(root.join("crates/hguet-cli/src/main.rs"))?
            + &fs::read_to_string(root.join("crates/hguet-core/src/lib.rs"))?;
        for field in ["intent_status", "simulation_status"] {
            let pattern =
                regex::Regex::new(&format!(r#"{field}\s*[:=]\s*"([a-z_]+)"\s*\.into\(\)"#))?;
            let emitted = pattern.captures_iter(&source).collect::<Vec<_>>();
            assert!(!emitted.is_empty(), "{field}");
            for capture in emitted {
                assert!(
                    schema["properties"][field]["enum"]
                        .as_array()
                        .unwrap()
                        .contains(&json!(&capture[1])),
                    "{field}: {}",
                    &capture[1]
                );
            }
        }
        Ok(())
    }
    #[test]
    fn confusion_keeps_deny_and_unknown_separate() -> Result<()> {
        let rows=[("GOOD","UNKNOWN"),("GOOD","DENY"),("BAD","DENY"),("BAD","UNKNOWN"),("UNKNOWN","UNKNOWN"),("UNKNOWN","DENY")].map(|(truth,decision)|json!({"truth":truth,"decision":decision,"checks":{"required_findings":true,"decision_acceptable":true,"proven_properties":true},"invariants":{"gate_blocks":true}}));
        let m = metrics(&rows)?;
        assert_eq!(m["confusion_matrix"]["BAD"]["UNKNOWN"], 1);
        assert_eq!(m["confusion_matrix"]["UNKNOWN"]["DENY"], 1);
        for key in [
            "false_block_rate",
            "bad_denied",
            "bad_not_denied_but_blocked_only",
            "unknown_overclaimed_as_deny",
        ] {
            assert_eq!(m["summary"][key], ratio(1, 2));
        }
        assert!(m["per_class"]["GOOD"]["precision"]["value"].is_null());
        assert_eq!(m["per_class"]["BAD"]["precision"]["den"], 3);
        Ok(())
    }
}
