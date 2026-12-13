//! Source-attributed release dependency evidence. Never ships with HGUET.
use crate::{require, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

const TOOLS: [(&str, &str); 3] = [
    ("audit", "0.22.0"),
    ("deny", "0.19.7"),
    ("cyclonedx", "0.5.10"),
];
const TARGETS: [&str; 2] = ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"];
const LOCKS: [&str; 2] = ["Cargo.lock", "fuzz/Cargo.lock"];
const SCOPE: &str = "Rust source dependency evidence, not binary attestation";

fn save(path: &Path, value: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    fs::write(path, bytes)?;
    Ok(())
}

fn read(path: &Path) -> Result<Value> {
    require(
        fs::metadata(path)?.len() <= 64_000_000,
        "oversized evidence",
    )?;
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn text(path: &Path) -> Result<String> {
    require(
        fs::metadata(path)?.len() <= 1_048_576,
        "oversized text evidence",
    )?;
    Ok(fs::read_to_string(path)?)
}

// Resolve even a nonexistent leaf without accepting a symlink or .. escape
// into the source. Never create output or advisory paths inside the checkout.
fn resolve_new(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    require(
        !absolute
            .components()
            .any(|c| matches!(c, Component::ParentDir)),
        "parent traversal is not allowed",
    )?;
    require(
        fs::symlink_metadata(&absolute).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        "path already exists or is inaccessible",
    )?;
    let mut suffix = Vec::new();
    let mut cursor = absolute.as_path();
    while fs::symlink_metadata(cursor).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        suffix.push(
            cursor
                .file_name()
                .ok_or("missing path component")?
                .to_owned(),
        );
        cursor = cursor.parent().ok_or("missing existing ancestor")?;
    }
    let mut resolved = cursor.canonicalize()?;
    require(resolved.is_dir(), "existing ancestor is not a directory")?;
    for part in suffix.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

fn hashes(root: &Path) -> Result<Value> {
    let mut map = json!({});
    for lock in LOCKS {
        map[lock] = json!(format!("{:x}", Sha256::digest(fs::read(root.join(lock))?)));
    }
    Ok(map)
}

struct Evidence {
    root: PathBuf,
    out: PathBuf,
    checks: Vec<Value>,
}

impl Evidence {
    fn persist(&self, status: &str) -> Result<()> {
        save(
            &self.out.join("status.json"),
            &json!({"status":status,"checks":self.checks,"scope":SCOPE}),
        )
    }

    fn record(&mut self, row: Value) -> Result<()> {
        println!("{} {}", row["check"], row["status"]);
        self.checks.push(row);
        self.persist("INCOMPLETE")
    }

    fn assertion(&mut self, label: &str, ok: bool, detail: &str) -> Result<bool> {
        self.record(json!({"check":label,"status":if ok {"PASS"}else{"FAIL"},"detail":detail}))?;
        Ok(ok)
    }

    fn run(&mut self, label: &str, args: &[&str], stdout: Option<&str>) -> Result<bool> {
        let output = self.out.join(
            stdout
                .map(str::to_owned)
                .unwrap_or_else(|| format!("{label}.stdout.txt")),
        );
        let error = self.out.join(format!("{label}.stderr.txt"));
        fs::create_dir_all(output.parent().ok_or("missing output parent")?)?;
        fs::create_dir_all(error.parent().ok_or("missing error parent")?)?;
        let mut err = File::create(error)?;
        let start = Instant::now();
        // The collector is used on Linux. GNU timeout also terminates subprocess
        // groups (cargo may start rustc, git, or build-script children).
        let child = Command::new("timeout")
            .args(["--kill-after=5s", "600s"])
            .args(args)
            .current_dir(&self.root)
            .stdin(Stdio::null())
            .stdout(File::create(output)?)
            .stderr(err.try_clone()?)
            .spawn();
        let code = match child {
            Err(e) => {
                writeln!(err, "{e}")?;
                125
            }
            Ok(mut child) => match child.wait() {
                Ok(status) => status.code().unwrap_or(125),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    writeln!(err, "{e}")?;
                    125
                }
            },
        };
        self.record(json!({"check":label,"command":args,"exit_code":code,"elapsed_seconds":start.elapsed().as_secs_f64(),"status":if code==0 {"PASS"}else{"FAIL"}}))?;
        Ok(code == 0)
    }

    fn json_check(
        &mut self,
        label: &str,
        relative: &str,
        predicate: impl FnOnce(&Value) -> bool,
    ) -> Result<bool> {
        let ok = read(&self.out.join(relative)).is_ok_and(|v| predicate(&v));
        self.assertion(label, ok, relative)
    }
}

fn audit_registry_complete(stderr: &str) -> bool {
    !stderr.lines().any(|line| {
        line.contains("error:") || line.contains("couldn't check if the package is yanked")
    })
}

fn bom_shape(value: &Value, pkg: &str) -> bool {
    value["bomFormat"] == "CycloneDX"
        && value["specVersion"] == "1.5"
        && value["metadata"]["component"]["name"] == pkg
        && value["components"].is_array()
        && value["dependencies"].is_array()
}

fn members(root: &Path, metadata: &Value, scope: &str) -> Result<Vec<(String, PathBuf)>> {
    let ids = metadata["workspace_members"]
        .as_array()
        .ok_or("missing workspace members")?;
    let packages = metadata["packages"].as_array().ok_or("missing packages")?;
    let expected: BTreeSet<_> = match scope {
        "workspace" => ["hguet", "hguet-core", "hguet-policy", "hguet-rpc"]
            .into_iter()
            .collect(),
        "fuzz" => ["hguet-fuzz"].into_iter().collect(),
        _ => return Err("unknown scope".into()),
    };
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    for id in ids {
        let matches = packages
            .iter()
            .filter(|pkg| pkg["id"] == *id)
            .collect::<Vec<_>>();
        require(matches.len() == 1, "workspace member metadata mismatch")?;
        let pkg = matches[0];
        let name = pkg["name"].as_str().ok_or("missing package name")?;
        require(
            expected.contains(name) && seen.insert(name),
            "unexpected or duplicate package",
        )?;
        let manifest = Path::new(
            pkg["manifest_path"]
                .as_str()
                .ok_or("missing manifest path")?,
        )
        .canonicalize()?;
        require(
            manifest.starts_with(root) && manifest.file_name().is_some_and(|s| s == "Cargo.toml"),
            "manifest outside source",
        )?;
        let dir = manifest.parent().ok_or("missing manifest directory")?;
        rows.push((name.to_owned(), dir.join(format!("{name}.cdx.json"))));
    }
    require(seen == expected, "incomplete workspace inventory")?;
    rows.sort();
    Ok(rows)
}

fn collect(ev: &mut Evidence, db: &Path) -> Result<()> {
    ev.run("source", &["git", "rev-parse", "HEAD"], Some("source.txt"))?;
    ev.run(
        "source-status",
        &["git", "status", "--porcelain", "--untracked-files=no"],
        None,
    )?;
    let clean = text(&ev.out.join("source-status.stdout.txt")).is_ok_and(|s| s.trim().is_empty());
    ev.assertion(
        "clean-tracked-source",
        clean,
        "Tracked working tree must match HEAD",
    )?;
    ev.run("rustc", &["rustc", "-Vv"], None)?;
    ev.run("cargo", &["cargo", "-V"], None)?;
    for (tool, version) in TOOLS {
        let label = format!("cargo-{tool}");
        let ok = ev.run(&label, &["cargo", tool, "--version"], None)?;
        let pinned = text(&ev.out.join(format!("{label}.stdout.txt")))
            .is_ok_and(|s| s.split_whitespace().any(|v| v == version));
        ev.assertion(
            &format!("{label}-pinned"),
            ok && pinned,
            &format!("Expected {version}"),
        )?;
    }
    let db = db.to_str().ok_or("invalid DB path")?;
    let mut db_ok = ev.run(
        "rustsec-clone",
        &[
            "git",
            "clone",
            "--",
            "https://github.com/RustSec/advisory-db.git",
            db,
        ],
        None,
    )?;
    if db_ok {
        db_ok = ev.run(
            "rustsec-revision",
            &["git", "-C", db, "rev-parse", "HEAD"],
            Some("rustsec-revision.txt"),
        )?;
    }
    let deny = ev.root.join("deny.toml");
    let deny = deny.to_str().ok_or("invalid config path")?;
    let deny = deny.to_owned();
    for (scope, manifest, lock) in [
        ("workspace", "Cargo.toml", "Cargo.lock"),
        ("fuzz", "fuzz/Cargo.toml", "fuzz/Cargo.lock"),
    ] {
        // cargo-audit can silently skip yank checks with an empty registry cache.
        let metadata_ok = ev.run(
            &format!("{scope}/metadata"),
            &[
                "cargo",
                "metadata",
                "--locked",
                "--manifest-path",
                manifest,
                "--format-version",
                "1",
            ],
            Some(&format!("{scope}/metadata.json")),
        )?;
        if db_ok && metadata_ok {
            let lock = ev.root.join(lock);
            ev.run(
                &format!("{scope}/audit"),
                &[
                    "cargo",
                    "audit",
                    "--file",
                    lock.to_str().ok_or("invalid lock path")?,
                    "--db",
                    db,
                    "--no-fetch",
                    "--json",
                    "--deny",
                    "warnings",
                ],
                Some(&format!("{scope}/audit.json")),
            )?;
            ev.json_check(
                &format!("{scope}/audit-json"),
                &format!("{scope}/audit.json"),
                |v| v["vulnerabilities"].is_object() && v["warnings"].is_object(),
            )?;
            ev.assertion(
                &format!("{scope}/audit-registry-coverage"),
                text(&ev.out.join(format!("{scope}/audit.stderr.txt")))
                    .is_ok_and(|stderr| audit_registry_complete(&stderr)),
                "No cargo-audit registry lookup errors",
            )?;
        } else {
            ev.assertion(
                &format!("{scope}/audit"),
                false,
                if db_ok {
                    "Locked dependency metadata unavailable"
                } else {
                    "RustSec snapshot unavailable"
                },
            )?;
        }
        ev.run(
            &format!("{scope}/license-source-policy"),
            &[
                "cargo",
                "deny",
                "--locked",
                "--manifest-path",
                manifest,
                "--format",
                "json",
                "check",
                "--config",
                &deny,
                "licenses",
                "sources",
            ],
            None,
        )?;
        ev.run(
            &format!("{scope}/dependency-tree"),
            &[
                "cargo",
                "tree",
                "--locked",
                "--manifest-path",
                manifest,
                "--target",
                "all",
            ],
            None,
        )?;
        ev.run(
            &format!("{scope}/duplicates"),
            &[
                "cargo",
                "tree",
                "--locked",
                "--manifest-path",
                manifest,
                "--target",
                "all",
                "--duplicates",
            ],
            None,
        )?;
    }
    for target in TARGETS {
        ev.run(
            &format!("cli/{target}/dependency-tree"),
            &[
                "cargo",
                "tree",
                "--locked",
                "-p",
                "hguet",
                "--target",
                target,
                "--edges",
                "normal,build",
            ],
            None,
        )?;
    }
    for (scope, manifest, targets) in [
        ("workspace", "Cargo.toml", &TARGETS[..]),
        ("fuzz", "fuzz/Cargo.toml", &TARGETS[..1]),
    ] {
        let packages = members(
            &ev.root,
            &read(&ev.out.join(format!("{scope}/metadata.json")))?,
            scope,
        )?;
        for target in targets {
            let label = format!("{scope}/{target}");
            let clean = packages.iter().all(|(_, p)| {
                fs::symlink_metadata(p).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            });
            if !ev.assertion(
                &format!("{label}/no-stale-bom"),
                clean,
                "Refuse to reuse a pre-existing generated BOM",
            )? {
                continue;
            }
            ev.run(
                &format!("{label}/cyclonedx"),
                &[
                    "cargo",
                    "cyclonedx",
                    "--manifest-path",
                    manifest,
                    "--format",
                    "json",
                    "--spec-version",
                    "1.5",
                    "--describe",
                    "crate",
                    "--all",
                    "--target",
                    target,
                ],
                None,
            )?;
            for (pkg, path) in &packages {
                if !fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file()) {
                    ev.assertion(
                        &format!("{label}/{pkg}"),
                        false,
                        "Missing or nonregular generated BOM",
                    )?;
                    continue;
                }
                let relative = format!("{label}/{pkg}.cdx.json");
                // Copy and remove rather than rename: evidence may be on another filesystem.
                let dest = ev.out.join(&relative);
                fs::copy(path, &dest)?;
                fs::remove_file(path)?;
                ev.json_check(&format!("{label}/{pkg}"), &relative, |v| bom_shape(v, pkg))?;
            }
        }
    }
    Ok(())
}

pub(super) fn run(root: &Path, out: &Path, db: &Path) -> Result<()> {
    let root = root.canonicalize()?;
    let out = resolve_new(out)?;
    let db = resolve_new(db)?;
    require(
        !out.starts_with(&root)
            && !db.starts_with(&root)
            && !out.starts_with(&db)
            && !db.starts_with(&out),
        "evidence and DB must be separate new paths outside source",
    )?;
    fs::create_dir_all(&out)?;
    let mut ev = Evidence {
        root,
        out,
        checks: vec![],
    };
    ev.persist("INCOMPLETE")?;
    let result = (|| -> Result<()> {
        fs::create_dir_all(db.parent().ok_or("missing DB parent")?)?;
        let before = hashes(&ev.root)?;
        save(&ev.out.join("lockfiles-before.json"), &before)?;
        let result = collect(&mut ev, &db);
        let after = hashes(&ev.root)?;
        save(&ev.out.join("lockfiles-after.json"), &after)?;
        ev.assertion(
            "lockfiles-unchanged",
            before == after,
            "Both Cargo.lock hashes",
        )?;
        result
    })();
    if let Err(e) = result {
        ev.assertion("collector-exception", false, &e.to_string())?;
    }
    let passed = !ev.checks.is_empty() && ev.checks.iter().all(|r| r["status"] == "PASS");
    ev.persist(if passed { "PASS" } else { "FAIL" })?;
    require(passed, "source supply-chain evidence failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_audit_errors_but_not_lock_wait_warnings() {
        assert!(audit_registry_complete(""));
        assert!(audit_registry_complete(
            "warning: directory is locked, waiting"
        ));
        assert!(!audit_registry_complete(
            "error: couldn't check if the package is yanked"
        ));
    }

    #[test]
    fn rejects_missing_or_wrong_bom_identity() {
        let good = json!({"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"name":"hguet"}},"components":[],"dependencies":[]});
        assert!(bom_shape(&good, "hguet"));
        assert!(!bom_shape(&good, "hguet-core"));
        let mut bad = good;
        bad["dependencies"] = Value::Null;
        assert!(!bom_shape(&bad, "hguet"));
    }

    #[test]
    fn rejects_existing_paths_and_parent_traversal() {
        let root = crate::root().canonicalize().unwrap();
        assert!(resolve_new(&root).is_err());
        assert!(resolve_new(&root.join("missing/../new")).is_err());
    }
}
