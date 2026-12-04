//! Generate source attribution. Never claim legal approval.
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::Path;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Deserialize)]
struct Package {
    name: String,
    version: String,
    #[serde(default)]
    workspace: bool,
    license: Option<String>,
    copied_files: Vec<String>,
}

#[derive(Deserialize)]
struct Component {
    name: String,
    version: String,
    scope: Option<String>,
}

#[derive(Deserialize)]
struct Bom {
    components: Vec<Component>,
}

fn require(ok: bool, message: impl Into<String>) -> Result<()> {
    if !ok {
        return Err(message.into().into());
    }
    Ok(())
}

fn safe_name(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && !value.contains(['/', '\\', ':', '\r', '\n', '\0'])
        && !value.ends_with(['.', ' '])
}

fn generate(stage: &Path) -> Result<()> {
    let inventory: Vec<Package> =
        serde_json::from_slice(&fs::read(stage.join("third-party/inventory.json"))?)?;
    let mut required = BTreeSet::new();
    let mut excluded = BTreeSet::new();
    let mut bom_count = 0;
    for entry in fs::read_dir(stage.join("sbom"))? {
        let path = entry?.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".cdx.json"))
        {
            let bom: Bom = serde_json::from_slice(&fs::read(path)?)?;
            bom_count += 1;
            for component in bom.components {
                let key = (component.name, component.version);
                if component.scope.as_deref() == Some("excluded") {
                    excluded.insert(key);
                } else {
                    required.insert(key);
                }
            }
        }
    }
    require(bom_count > 0, "missing source BOMs")?;
    let mut packages = BTreeMap::new();
    for p in &inventory {
        require(
            safe_name(&p.name) && safe_name(&p.version),
            "unsafe package identity",
        )?;
        require(
            packages
                .insert((p.name.clone(), p.version.clone()), p)
                .is_none(),
            "duplicate inventory identity",
        )?;
    }
    require(
        required.iter().all(|key| packages.contains_key(key)),
        "missing required source component",
    )?;
    let mut lines = vec![
        "# Third-party notices".to_owned(), String::new(),
        "Source dependency inventory; not an exhaustive linked-binary inventory.".to_owned(),
        "License expressions are reproduced as declared; alternatives are not automatically elected.".to_owned(),
        "Files listed below are included verbatim under third-party/. HGUET is MIT licensed.".to_owned(),
        "Review copyright attribution, upstream generated-code obligations and applicable license terms before release.".to_owned(),
        String::new(),
    ];
    let mut rows = Vec::new();
    for (key, p) in packages {
        let scope = if p.workspace {
            "workspace"
        } else if required.contains(&key) {
            "required"
        } else if excluded.contains(&key) {
            "excluded-in-source-bom"
        } else {
            "outside-packaged-source-boms"
        };
        if !p.workspace && scope == "required" {
            require(
                !p.copied_files.is_empty() && p.license.as_deref().is_some_and(|s| !s.is_empty()),
                format!("required source crate lacks declared license or notice files: {key:?}"),
            )?;
        }
        let folder = format!("{}-{}", p.name, p.version);
        let mut names = BTreeSet::new();
        for file in &p.copied_files {
            require(safe_name(file), "unsafe notice filename")?;
            require(
                names.insert(file.to_lowercase()),
                "duplicate notice filename",
            )?;
            let path = stage.join("third-party").join(&folder).join(file);
            require(
                fs::symlink_metadata(&path)?.file_type().is_file(),
                format!("notice missing or non-regular: {key:?} {file}"),
            )?;
        }
        rows.push(json!({
            "name":p.name,"version":p.version,"scope":scope,"license":p.license,
            "files":p.copied_files,"review_needed":!p.workspace && p.copied_files.is_empty()
        }));
        lines.extend([
            format!("## {} {}", p.name, p.version),
            format!("- Source scope: {scope}"),
            format!(
                "- Declared license: {}",
                p.license
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("NOT DECLARED")
            ),
        ]);
        if p.workspace {
            lines.push("- HGUET root LICENSE applies.".to_owned());
        } else if p.copied_files.is_empty() {
            lines.push(
                "- No notice file collected: review required; no assertion of non-distribution."
                    .to_owned(),
            );
        } else {
            lines.extend(
                p.copied_files
                    .iter()
                    .map(|f| format!("- third-party/{folder}/{f}")),
            );
        }
        lines.push(String::new());
    }
    let unresolved = rows
        .iter()
        .filter(|r| r["review_needed"] == true)
        .collect::<Vec<&Value>>();
    let result = json!({
        "status":"REVIEW_REQUIRED","scope":"source inventories only",
        "required_source_components":required.len(),"packages":rows,"unresolved":unresolved
    });
    fs::write(stage.join("THIRD-PARTY-NOTICES.md"), lines.join("\n"))?;
    let mut raw = serde_json::to_vec_pretty(&result)?;
    raw.push(b'\n');
    fs::write(stage.join("third-party/notice-review.json"), raw)?;
    Ok(())
}

fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    require(args.len() == 1, "usage: license_notices STAGE")?;
    generate(Path::new(&args[0]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup(root: &Path, packages: Value) -> Result<()> {
        fs::create_dir(root.join("sbom"))?;
        fs::create_dir_all(root.join("third-party/lib-1.0.0"))?;
        fs::write(root.join("third-party/lib-1.0.0/LICENSE"), b"test text")?;
        fs::write(
            root.join("third-party/inventory.json"),
            serde_json::to_vec(&packages)?,
        )?;
        fs::write(
            root.join("sbom/hguet.cdx.json"),
            serde_json::to_vec(&json!({"components":[
                {"name":"lib","version":"1.0.0","scope":"required"},
                {"name":"build","version":"1.0.0","scope":"excluded"}
            ]}))?,
        )?;
        Ok(())
    }

    fn inventory() -> Value {
        json!([
            {"name":"lib","version":"1.0.0","license":"MIT","copied_files":["LICENSE"]},
            {"name":"build","version":"1.0.0","license":"MIT","copied_files":[]}
        ])
    }

    #[test]
    fn required_and_excluded_inventory() -> Result<()> {
        let root = tempfile::tempdir()?;
        setup(root.path(), inventory())?;
        generate(root.path())?;
        let report: Value = serde_json::from_slice(&fs::read(
            root.path().join("third-party/notice-review.json"),
        )?)?;
        assert_eq!(report["status"], "REVIEW_REQUIRED");
        assert_eq!(report["unresolved"].as_array().unwrap().len(), 1);
        assert!(root.path().join("THIRD-PARTY-NOTICES.md").is_file());
        Ok(())
    }

    #[test]
    fn missing_required_notice_fails() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut packages = inventory();
        packages[0]["copied_files"] = json!([]);
        setup(root.path(), packages)?;
        assert!(generate(root.path()).is_err());
        Ok(())
    }

    #[test]
    fn missing_required_component_fails() -> Result<()> {
        let root = tempfile::tempdir()?;
        setup(root.path(), json!([inventory()[1]]))?;
        assert!(generate(root.path()).is_err());
        Ok(())
    }

    #[test]
    fn path_traversal_and_duplicate_identities_fail() -> Result<()> {
        for packages in [
            json!([{"name":"lib","version":"1.0.0","license":"MIT","copied_files":["../LICENSE"]}]),
            json!([inventory()[0], inventory()[0]]),
        ] {
            let root = tempfile::tempdir()?;
            setup(root.path(), packages)?;
            assert!(generate(root.path()).is_err());
        }
        Ok(())
    }
}
