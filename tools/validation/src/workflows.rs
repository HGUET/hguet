//! Parse every workflow as YAML, fail on absent triggers/jobs or malformed shape.
use crate::{require, Result};
use std::fs;
use std::path::Path;
use yaml_rust2::YamlLoader;

fn validate(source: &str) -> Result<()> {
    let docs = YamlLoader::load_from_str(source)?;
    require(docs.len() == 1, "expected exactly one YAML document")?;
    let top = docs[0].as_hash().ok_or("workflow must be a mapping")?;
    require(
        top.contains_key(&yaml_rust2::Yaml::String("on".into())),
        "workflow has no trigger",
    )?;
    let jobs = docs[0]["jobs"].as_hash().ok_or("jobs must be a mapping")?;
    require(!jobs.is_empty(), "workflow has no jobs")?;
    for (name, job) in jobs {
        require(
            name.as_str().is_some() && job.as_hash().is_some(),
            "invalid job entry",
        )?;
    }
    Ok(())
}

pub(super) fn run(root: &Path) -> Result<()> {
    let mut files =
        fs::read_dir(root.join(".github/workflows"))?.collect::<std::io::Result<Vec<_>>>()?;
    files.sort_by_key(|entry| entry.file_name());
    let mut count = 0;
    for entry in files {
        let path = entry.path();
        if matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("yml" | "yaml")
        ) {
            validate(&fs::read_to_string(&path)?)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            count += 1;
        }
    }
    require(count > 0, "no workflow files")?;
    println!("PASS: {count} workflow YAML files; triggers and jobs present");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_workflows() -> Result<()> {
        run(&crate::root())
    }

    #[test]
    fn malformed_missing_or_empty_workflow_fails() {
        assert!(validate("on: push\njobs: {build: {runs-on: ubuntu-latest}}").is_ok());
        for value in [
            "on: [push\njobs: {}",
            "on: push\njobs: {}",
            "jobs: {test: {}}",
            "on: push\njobs: [build]",
            "on: push\njobs: {test: {}}\n---\nother: true",
        ] {
            assert!(validate(value).is_err(), "{value}");
        }
    }
}
