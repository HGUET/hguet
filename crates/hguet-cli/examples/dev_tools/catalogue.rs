//! Source-attributed rule catalogue and negative regression checks.
use super::{require, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Clone, Deserialize)]
struct Catalogue {
    rules: Vec<Rule>,
}

#[derive(Clone, Deserialize)]
struct Rule {
    rule_id: String,
    legacy_code: String,
    scope: String,
    limitations: Vec<String>,
    evidence: Vec<String>,
    source: String,
    tests: Vec<String>,
    test_source: Option<String>,
    #[serde(default)]
    benchmark_fixtures: Vec<String>,
    test_status: Option<String>,
    lifecycle: Option<String>,
}

fn read(root: &Path, path: &str, cache: &mut BTreeMap<String, String>) -> Result<String> {
    require(
        !path.contains('\\') && !Path::new(path).is_absolute(),
        "non-portable reference",
    )?;
    let resolved = root.join(path).canonicalize()?;
    require(resolved.starts_with(root), "reference escapes repository")?;
    if let Some(value) = cache.get(path) {
        return Ok(value.clone());
    }
    let source = fs::read_to_string(resolved)?;
    cache.insert(path.to_owned(), source.clone());
    Ok(source)
}

fn code_name(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_uppercase())
        && s.bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}

// Scan quoted codes with their surrounding syntax. This deliberately matches
// the same direct call, tuple, scope and RPC enum patterns as the prior guard;
// it is a source inventory tripwire, not a Rust semantic analyzer.
fn quoted(source: &str) -> impl Iterator<Item = (&str, &str, &str)> {
    let mut positions = source.match_indices('"').map(|(i, _)| i).peekable();
    std::iter::from_fn(move || {
        let start = positions.next()?;
        let end = *positions.peek()?;
        Some((
            &source[..start],
            &source[start + 1..end],
            &source[end + 1..],
        ))
    })
}

fn following_severity(after: &str) -> bool {
    let Some(rest) = after.trim_start().strip_prefix(',') else {
        return false;
    };
    ["\"high\"", "\"medium\"", "\"critical\""]
        .iter()
        .any(|severity| {
            rest.trim_start()
                .strip_prefix(severity)
                .is_some_and(|tail| tail.trim_start().starts_with(','))
        })
}

fn rpc_enum_arm(before: &str) -> bool {
    let Some(left) = before.trim_end().strip_suffix("=>") else {
        return false;
    };
    let ident = left
        .trim_end()
        .rsplit(|c: char| !c.is_ascii_alphabetic())
        .next()
        .unwrap_or("");
    !ident.is_empty()
        && left
            .trim_end()
            .strip_suffix(ident)
            .is_some_and(|p| p.ends_with("Self::"))
}

fn contains_test(source: &str, name: &str) -> bool {
    source.match_indices("fn").any(|(i, _)| {
        let prev = source[..i].chars().next_back();
        let rest = &source[i + 2..];
        !prev.is_some_and(|c| c.is_alphanumeric() || c == '_')
            && rest.starts_with(char::is_whitespace)
            && rest
                .trim_start()
                .strip_prefix(name)
                .is_some_and(|tail| tail.trim_start().starts_with('('))
    })
}

fn emitted(root: &Path, cache: &mut BTreeMap<String, String>) -> Result<BTreeSet<String>> {
    let mut codes = BTreeSet::new();
    for (path, mode) in [
        ("crates/hguet-cli/src/lib.rs", 0),
        ("crates/hguet-core/src/intent_scope.rs", 1),
        ("crates/hguet-rpc/src/lib.rs", 2),
    ] {
        let source = read(root, path, cache)?;
        let production = source.split("#[cfg(test)]").next().unwrap_or("");
        for (before, code, after) in quoted(production) {
            if !code_name(code) {
                continue;
            }
            let prefix = before.trim_end();
            let matches = match mode {
                0 => {
                    prefix.ends_with(".finding(")
                        || (prefix.ends_with('(') && following_severity(after))
                }
                1 => prefix.ends_with("code:") || prefix.ends_with("gap("),
                _ => code.starts_with("RPC_") && rpc_enum_arm(before),
            };
            if matches {
                codes.insert(code.to_owned());
            }
        }
    }
    Ok(codes)
}

fn validate(root: &Path, catalogue: &Catalogue) -> Result<Vec<String>> {
    let root = root.canonicalize()?;
    let mut cache = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut retired = BTreeSet::new();
    let mut gaps = Vec::new();
    require(!catalogue.rules.is_empty(), "empty rule catalogue")?;
    for rule in &catalogue.rules {
        let code = &rule.legacy_code;
        require(code_name(code), format!("invalid rule code {code}"))?;
        require(seen.insert(code.clone()), format!("duplicate rule {code}"))?;
        require(
            rule.rule_id == format!("HGUET.{code}"),
            format!("rule ID mismatch {code}"),
        )?;
        require(
            !rule.scope.is_empty() && !rule.limitations.is_empty() && !rule.evidence.is_empty(),
            format!("missing scope/evidence {code}"),
        )?;
        let source = read(&root, &rule.source, &mut cache)?;
        require(
            source.contains(&format!("\"{code}\"")),
            format!("missing source code {code}"),
        )?;
        let open = rule.test_status.as_deref() == Some("TARGETED_REGRESSION_OPEN");
        require(
            !rule.tests.is_empty() || open,
            format!("unrecorded regression gap for {code}"),
        )?;
        if open {
            gaps.push(code.clone());
        }
        let source = read(
            &root,
            rule.test_source.as_deref().unwrap_or(&rule.source),
            &mut cache,
        )?;
        for test in &rule.tests {
            require(
                contains_test(&source, test),
                format!("{code}: missing test {test}"),
            )?;
        }
        for reference in &rule.benchmark_fixtures {
            require(
                read(&root, reference, &mut cache)?.contains(code),
                format!("{code}: missing fixture reference {reference}"),
            )?;
        }
        if rule.test_status.as_deref() == Some("RETIRED_REDUNDANT_CHECK") {
            require(
                rule.lifecycle.as_deref() == Some("historical_not_emitted"),
                format!("invalid retired lifecycle {code}"),
            )?;
            retired.insert(code.clone());
        }
    }
    let policy = read(&root, "crates/hguet-policy/src/lib.rs", &mut cache)?;
    for (_, code, _) in quoted(&policy) {
        if code.starts_with("POLICY_") && code_name(code) {
            require(seen.contains(code), format!("missing policy code {code}"))?;
        }
    }
    let emitted = emitted(&root, &mut cache)?;
    let reactivated = retired.intersection(&emitted).cloned().collect::<Vec<_>>();
    require(
        reactivated.is_empty(),
        format!(
            "retired finding is still emitted: {}",
            reactivated.join(", ")
        ),
    )?;
    let missing = emitted.difference(&seen).cloned().collect::<Vec<_>>();
    require(
        missing.is_empty(),
        format!("finding catalogue is incomplete: {}", missing.join(", ")),
    )?;
    println!(
        "PASS: {} catalogue rules and their source/test/fixture references",
        seen.len()
    );
    println!("OPEN: 0 engine finding codes without individual catalogue entries");
    println!(
        "OPEN: {} catalogue entries without targeted regression references",
        gaps.len()
    );
    for code in &gaps {
        println!("  {code}");
    }
    Ok(gaps)
}

fn load(root: &Path) -> Result<Catalogue> {
    Ok(serde_json::from_slice(&fs::read(
        root.join("protocol/v2/rules.json"),
    )?)?)
}

pub(super) fn run(root: &Path) -> Result<()> {
    validate(root, &load(root)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::root;

    #[test]
    fn current_catalogue_and_explicit_gaps() -> Result<()> {
        let root = root();
        let catalogue = load(&root)?;
        let gaps = validate(&root, &catalogue)?;
        let expected = catalogue
            .rules
            .iter()
            .filter(|r| r.test_status.as_deref() == Some("TARGETED_REGRESSION_OPEN"))
            .map(|r| r.legacy_code.clone())
            .collect::<Vec<_>>();
        assert_eq!(gaps, expected);
        Ok(())
    }

    #[test]
    fn missing_direct_and_dynamic_findings_fail() -> Result<()> {
        let root = root();
        let original = load(&root)?;
        for code in [
            "RPC_RESPONSE_INVALID",
            "INTENT_SCOPE_AUTHORITY_TRANSFER",
            "TOKEN_ACCOUNT_CONTROL_UNSUPPORTED_ENCODING",
            "WIRE_TOKEN_DIRECT_DECODER_UNAVAILABLE",
        ] {
            let mut catalogue = original.clone();
            catalogue.rules.retain(|r| r.legacy_code != code);
            assert!(
                validate(&root, &catalogue)
                    .unwrap_err()
                    .to_string()
                    .contains(code),
                "{code}"
            );
        }
        Ok(())
    }

    #[test]
    fn active_emission_cannot_be_retired() -> Result<()> {
        let root = root();
        let mut catalogue = load(&root)?;
        let rule = catalogue
            .rules
            .iter_mut()
            .find(|r| r.legacy_code == "RPC_RESPONSE_INVALID")
            .unwrap();
        rule.test_status = Some("RETIRED_REDUNDANT_CHECK".into());
        rule.lifecycle = Some("historical_not_emitted".into());
        assert!(validate(&root, &catalogue)
            .unwrap_err()
            .to_string()
            .contains("retired finding is still emitted"));
        Ok(())
    }

    #[test]
    fn duplicate_rejected() -> Result<()> {
        let root = root();
        let mut catalogue = load(&root)?;
        catalogue.rules.push(catalogue.rules[0].clone());
        assert!(validate(&root, &catalogue)
            .unwrap_err()
            .to_string()
            .contains("duplicate rule"));
        Ok(())
    }

    #[test]
    fn bad_test_and_unrecorded_gap_rejected() -> Result<()> {
        let root = root();
        let mut catalogue = load(&root)?;
        catalogue.rules[0].tests = vec!["missing_catalogue_regression_test".into()];
        assert!(validate(&root, &catalogue)
            .unwrap_err()
            .to_string()
            .contains("missing_catalogue_regression_test"));
        catalogue.rules[0].tests.clear();
        catalogue.rules[0].test_status = Some("TARGETED_REGRESSION".into());
        assert!(validate(&root, &catalogue)
            .unwrap_err()
            .to_string()
            .contains("unrecorded regression gap"));
        Ok(())
    }

    #[test]
    fn references_must_be_portable_and_inside_repo() -> Result<()> {
        let root = root();
        let mut catalogue = load(&root)?;
        for path in [
            "../outside-catalogue-source.rs",
            "crates\\bad.rs",
            "/absolute.rs",
        ] {
            catalogue.rules[0].source = path.into();
            assert!(validate(&root, &catalogue).is_err());
        }
        Ok(())
    }

    #[test]
    fn pattern_recognition() {
        let source = r#"x.finding( "CODE_A", x); ("CODE_B", "high", x); Self::Foo => "RPC_BAD", code: "SCOPE", gap("GAP", x)"#;
        let found = quoted(source)
            .filter(|(before, code, after)| {
                code_name(code)
                    && (before.trim_end().ends_with(".finding(")
                        || following_severity(after)
                        || rpc_enum_arm(before)
                        || before.trim_end().ends_with("code:")
                        || before.trim_end().ends_with("gap("))
            })
            .map(|(_, code, _)| code)
            .collect::<Vec<_>>();
        assert_eq!(found, ["CODE_A", "CODE_B", "RPC_BAD", "SCOPE", "GAP"]);
        assert!(contains_test("fn \n test_case () {}", "test_case"));
        assert!(!contains_test("fn test_case_extra() {}", "test_case"));
    }
}
