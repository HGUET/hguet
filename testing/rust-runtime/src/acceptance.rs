//! Fail closed on missing, duplicate, unexpected, malformed or failed results.
use crate::{require, Result};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) struct Suite {
    path: PathBuf,
    expected: BTreeSet<String>,
    seen: BTreeSet<String>,
    cases: Vec<Value>,
    issues: Vec<String>,
    metadata: Value,
}

impl Suite {
    pub(crate) fn new(path: &Path, expected: &[String], metadata: Value) -> Result<Self> {
        require(!expected.is_empty(), "empty mandatory case set")?;
        let names = expected.iter().cloned().collect::<BTreeSet<_>>();
        require(names.len() == expected.len(), "duplicate mandatory case ID")?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let suite = Self {
            path: path.into(),
            expected: names,
            seen: BTreeSet::new(),
            cases: Vec::new(),
            issues: Vec::new(),
            metadata,
        };
        suite.persist(false)?;
        Ok(suite)
    }

    fn persist(&self, final_state: bool) -> Result<bool> {
        let passed = self
            .cases
            .iter()
            .filter(|row| row["comparison"] == "PASS")
            .count();
        let pass = final_state
            && self.issues.is_empty()
            && self.seen == self.expected
            && self.cases.len() == self.expected.len()
            && passed == self.expected.len();
        let mut report = self.metadata.clone();
        report["cases"] = json!(self.cases);
        report["acceptance_issues"] = json!(self.issues);
        report["mandatory_count"] = json!(self.expected.len());
        report["passed_count"] = json!(passed);
        report["acceptance"] = json!(if pass {
            "PASS"
        } else if final_state {
            "FAIL"
        } else {
            "INCOMPLETE"
        });
        let mut bytes = serde_json::to_vec_pretty(&report)?;
        bytes.push(b'\n');
        let temp = self.path.with_extension("json.tmp");
        fs::write(&temp, bytes)?;
        fs::rename(temp, &self.path)?;
        Ok(pass)
    }

    pub(crate) fn record(&mut self, name: &str, outcome: Result<Value>) -> Result<()> {
        let recognized = self.expected.contains(name) && self.seen.insert(name.to_owned());
        if !recognized {
            self.issues
                .push(format!("duplicate or unexpected case: {name}"));
        }
        let mut row = match outcome {
            Ok(value) if value.is_object() => value,
            Ok(_) => json!({"comparison":"FAIL","error":"non-object case evidence"}),
            Err(error) => json!({"comparison":"FAIL","error":error.to_string()}),
        };
        if row.get("case").is_some_and(|case| case != name) {
            row["comparison"] = json!("FAIL");
            self.issues.push(format!("wrong returned case ID: {name}"));
        }
        row["case"] = json!(name);
        if !recognized || row["comparison"] != "PASS" {
            row["comparison"] = json!("FAIL");
            self.issues
                .push(format!("comparison failed or missing: {name}"));
        }
        println!("{name}: {}", row["comparison"]);
        self.cases.push(row);
        self.persist(false)?;
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Result<()> {
        for name in self.expected.difference(&self.seen) {
            self.issues.push(format!("mandatory case missing: {name}"));
            self.cases
                .push(json!({"case":name,"comparison":"FAIL","error":"not executed"}));
        }
        require(self.persist(true)?, "runtime acceptance failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_complete_set_only() -> Result<()> {
        for names in [
            vec!["a", "b"],
            vec!["a"],
            vec!["a", "a"],
            vec!["a", "b", "c"],
        ] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("result.json");
            let mut suite = Suite::new(&path, &["a".into(), "b".into()], json!({}))?;
            for name in &names {
                suite.record(name, Ok(json!({"comparison":"PASS"})))?;
            }
            assert_eq!(suite.finish().is_ok(), names == ["a", "b"]);
        }
        Ok(())
    }

    #[test]
    fn failed_missing_and_wrong_status_preserve_previous_evidence() -> Result<()> {
        for row in [
            Ok(json!({})),
            Ok(json!({"case":"other","comparison":"PASS"})),
            Err("runtime rejected".into()),
        ] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("result.json");
            let mut suite = Suite::new(&path, &["a".into(), "b".into()], json!({}))?;
            suite.record("a", Ok(json!({"comparison":"PASS"})))?;
            suite.record("b", row)?;
            assert!(suite.finish().is_err());
            let saved: Value = serde_json::from_slice(&fs::read(path)?)?;
            assert_eq!(saved["cases"][0]["comparison"], "PASS");
            assert_eq!(saved["cases"][1]["comparison"], "FAIL");
        }
        Ok(())
    }
}
