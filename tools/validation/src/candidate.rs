//! Source-attributed candidate staging and manifest-bound extraction.
use crate::{candidate_zip as zip, require, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_FILE: u64 = 128 * 1024 * 1024;
const MAX_TOTAL: usize = 256 * 1024 * 1024;
const TARGETS: [&str; 2] = ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"];

fn bytes(path: &Path) -> Result<Vec<u8>> {
    let m = fs::symlink_metadata(path)?;
    require(
        m.file_type().is_file() && m.len() <= MAX_FILE,
        "missing, oversized or nonregular file",
    )?;
    Ok(fs::read(path)?)
}
fn json_file(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&bytes(path)?)?)
}
fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn hash(path: &Path) -> Result<String> {
    Ok(digest(&bytes(path)?))
}
fn valid_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
fn valid_source(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn binary(target: &str) -> Result<&'static str> {
    match target {
        "x86_64-unknown-linux-gnu" => Ok("hguet"),
        "x86_64-pc-windows-msvc" => Ok("hguet.exe"),
        _ => Err("unsupported target".into()),
    }
}

fn manifest(raw: &[u8]) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for line in std::str::from_utf8(raw)?.lines() {
        let (sha, name) = line.split_once("  ").ok_or("invalid checksum row")?;
        require(
            valid_hash(sha) && zip::safe_name(name),
            "invalid checksum or path",
        )?;
        require(
            out.insert(name.to_owned(), sha.to_owned()).is_none(),
            "duplicate checksum row",
        )?;
    }
    require(!out.is_empty(), "empty checksum manifest")?;
    Ok(out)
}

fn expected_boms() -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for target in TARGETS {
        for name in ["hguet", "hguet-core", "hguet-policy", "hguet-rpc"] {
            out.insert(format!("workspace/{target}/{name}.cdx.json"));
        }
    }
    out.insert(format!("fuzz/{}/hguet-fuzz.cdx.json", TARGETS[0]));
    out
}

fn build_info(info: &Value, source: &str) -> Result<()> {
    require(
        valid_source(source)
            && info["commit"] == source
            && info["release_status"] == "unreleased-candidate"
            && info["reproduced"] == true
            && info["unsigned"] == true
            && info["block_only"] == true
            && info["package_version"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
            && info["lock_sha256"].as_str().is_some_and(valid_hash),
        "not a verified same-source build",
    )
}

fn source_checks(
    root: &Path,
    dist: &Path,
    sbom: &Path,
    target: &str,
    source: &str,
) -> Result<Value> {
    let name = binary(target)?;
    let info = json_file(&dist.join("BUILD-INFO.json"))?;
    build_info(&info, source)?;
    require(
        info["platform"]
            == if target == TARGETS[0] {
                "linux"
            } else {
                "win32"
            },
        "build platform mismatch",
    )?;
    let hashes = manifest(&bytes(&dist.join("SHA256SUMS"))?)?;
    require(
        hashes.len() == 1 && hashes.get(name) == Some(&hash(&dist.join(name))?),
        "binary checksum mismatch",
    )?;
    let lock = hash(&root.join("Cargo.lock"))?;
    let fuzz = hash(&root.join("fuzz/Cargo.lock"))?;
    require(info["lock_sha256"] == lock, "build lock mismatch")?;
    require(
        std::str::from_utf8(&bytes(&sbom.join("source.txt"))?)?.trim() == source,
        "SBOM source mismatch",
    )?;
    let status = json_file(&sbom.join("status.json"))?;
    require(
        status["status"] == "PASS",
        "source dependency gate not passed",
    )?;
    let schema = json_file(&sbom.join("schema-validation.json"))?;
    require(schema["status"] == "PASS", "SBOM schemas not passed")?;
    let mut seen = BTreeSet::new();
    for row in schema["checks"].as_array().ok_or("missing BOM checks")? {
        let path = row["file"].as_str().ok_or("missing BOM file")?;
        require(
            expected_boms().contains(path)
                && seen.insert(path.to_owned())
                && row["status"] == "PASS",
            "unexpected or duplicate BOM row",
        )?;
        require(
            row["sha256"] == hash(&sbom.join(path))?,
            "BOM checksum mismatch",
        )?;
    }
    require(seen == expected_boms(), "incomplete BOM inventory")?;
    for filename in ["lockfiles-before.json", "lockfiles-after.json"] {
        let locks = json_file(&sbom.join(filename))?;
        require(
            locks["Cargo.lock"] == lock && locks["fuzz/Cargo.lock"] == fuzz,
            "SBOM lock mismatch",
        )?;
    }
    let compatibility = json_file(&dist.join("COMPATIBILITY.json"))?;
    let rows = compatibility["binaries"]
        .as_array()
        .ok_or("missing compatibility rows")?;
    require(
        compatibility["status"] == "PASS"
            && compatibility["target"] == target
            && rows.len() == 1
            && rows[0]["binary"] == name,
        "compatibility gate mismatch",
    )?;
    Ok(info)
}

fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?
        .write_all(data)?;
    Ok(())
}
fn copy(src: &Path, dest: &Path) -> Result<()> {
    write_new(dest, &bytes(src)?)
}
fn json_new(path: &Path, value: &Value) -> Result<()> {
    let mut data = serde_json::to_vec_pretty(value)?;
    data.push(b'\n');
    write_new(path, &data)
}

struct Stage(PathBuf);
impl Stage {
    fn new() -> Result<Self> {
        for n in 0..100 {
            let path =
                std::env::temp_dir().join(format!("hguet-package-{}-{n}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err("cannot allocate unique stage".into())
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn notices(root: &Path, stage: &Path, version: &Value) -> Result<()> {
    let result = Command::new("cargo")
        .args(["metadata", "--locked", "--format-version", "1"])
        .current_dir(root)
        .output()?;
    require(result.status.success(), "locked metadata failed")?;
    let metadata: Value = serde_json::from_slice(&result.stdout)?;
    let mut inventory = Vec::new();
    let mut ids = BTreeSet::new();
    for pkg in metadata["packages"]
        .as_array()
        .ok_or("missing package metadata")?
    {
        let name = pkg["name"].as_str().ok_or("missing package name")?;
        let v = pkg["version"].as_str().ok_or("missing version")?;
        require(
            zip::safe_name(name) && !name.contains('/') && zip::safe_name(v) && !v.contains('/'),
            "unsafe package ID",
        )?;
        require(
            ids.insert(format!("{name}-{v}").to_ascii_lowercase()),
            "duplicate package identity",
        )?;
        let workspace = pkg["source"].is_null();
        if workspace {
            require(pkg["version"] == *version, "workspace version mismatch")?;
        }
        let manifest = Path::new(
            pkg["manifest_path"]
                .as_str()
                .ok_or("missing manifest path")?,
        );
        let src = manifest
            .parent()
            .ok_or("missing package source")?
            .canonicalize()?;
        let mut files = BTreeSet::new();
        for entry in fs::read_dir(&src)? {
            let entry = entry?;
            let n = entry.file_name().to_string_lossy().to_ascii_uppercase();
            if entry.path().is_file()
                && ["LICENSE", "COPYING", "NOTICE", "COPYRIGHT"]
                    .iter()
                    .any(|prefix| n.starts_with(prefix))
            {
                let path = entry.path().canonicalize()?;
                require(
                    workspace || path.starts_with(&src),
                    "registry notice escapes package",
                )?;
                files.insert(path);
            }
        }
        let declared = pkg["license_file"].as_str();
        if let Some(path) = declared {
            let path = src.join(path).canonicalize()?;
            require(
                path.is_file() && (workspace || path.starts_with(&src)),
                "invalid declared license file",
            )?;
            files.insert(path);
        }
        let mut names = BTreeSet::new();
        let mut copied = Vec::new();
        for path in files {
            let file = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or("invalid notice name")?;
            require(
                zip::safe_name(file)
                    && !file.contains('/')
                    && names.insert(file.to_ascii_lowercase()),
                "unsafe or duplicate notice filename",
            )?;
            copy(
                &path,
                &stage
                    .join("third-party")
                    .join(format!("{name}-{v}"))
                    .join(file),
            )?;
            copied.push(file.to_owned());
        }
        let declared = declared
            .and_then(|p| Path::new(p).file_name())
            .and_then(|p| p.to_str());
        inventory.push(json!({"name":name,"version":v,"license":pkg["license"],"license_file":declared,"workspace":workspace,"copied_files":copied}));
    }
    json_new(&stage.join("third-party/inventory.json"), &json!(inventory))?;
    require(
        Command::new("cargo")
            .args([
                "run",
                "--locked",
                "-p",
                "hguet",
                "--example",
                "license_notices",
                "--",
            ])
            .arg(stage)
            .current_dir(root)
            .status()?
            .success(),
        "notice generator failed",
    )?;
    Ok(())
}

fn collect(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
    total: &mut usize,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path();
        if kind.is_dir() {
            collect(root, &path, out, total)?;
        } else {
            require(kind.is_file(), "nonregular stage entry")?;
            let name = path
                .strip_prefix(root)?
                .components()
                .map(|p| p.as_os_str().to_str().ok_or("non-UTF8 path"))
                .collect::<std::result::Result<Vec<_>, _>>()?
                .join("/");
            require(zip::safe_name(&name), "unsafe stage path")?;
            let data = bytes(&path)?;
            *total = total
                .checked_add(data.len())
                .ok_or("candidate size overflow")?;
            require(*total <= MAX_TOTAL, "candidate exceeds limit")?;
            require(out.insert(name, data).is_none(), "duplicate stage path")?;
        }
    }
    Ok(())
}

pub(super) fn create(
    root: &Path,
    dist: &Path,
    sbom: &Path,
    target: &str,
    source: &str,
    output: &Path,
) -> Result<()> {
    require(!output.exists(), "output already exists")?;
    let info = source_checks(root, dist, sbom, target, source)?;
    let name = binary(target)?;
    let stage = Stage::new()?;
    let stage = &stage.0;
    for file in [name, "BUILD-INFO.json", "COMPATIBILITY.json"] {
        copy(&dist.join(file), &stage.join(file))?;
    }
    for file in ["LICENSE", "QUICKSTART.md", "LIMITATIONS.md", "SECURITY.md"] {
        copy(&root.join(file), &stage.join(file))?;
    }
    for file in ["INSTALL.md", "ALPHA_RELEASE_NOTES.md"] {
        copy(
            &root.join("docs/release/community-0.1.0").join(file),
            &stage.join(file),
        )?;
    }
    copy(
        &sbom.join(format!("workspace/{target}/hguet.cdx.json")),
        &stage.join("sbom/hguet.cdx.json"),
    )?;
    copy(
        &sbom.join("schema-validation.json"),
        &stage.join("sbom/schema-validation.json"),
    )?;
    notices(root, stage, &info["package_version"])?;
    write_new(&stage.join("CANDIDATE.txt"),format!("INTERNAL UNRELEASED CANDIDATE {}\nLicense inventory is not final legal approval. Source SBOM is not binary-level inventory.\n",info["package_version"].as_str().ok_or("missing version")?).as_bytes())?;
    let mut files = BTreeMap::new();
    collect(stage, stage, &mut files, &mut 0usize)?;
    let sums = files
        .iter()
        .map(|(name, data)| format!("{}  {name}\n", digest(data)))
        .collect::<String>();
    require(
        files
            .insert("SHA256SUMS".into(), sums.into_bytes())
            .is_none(),
        "unexpected checksum manifest",
    )?;
    let archive = zip::encode(&files)?;
    validate(&archive, source)?;
    write_new(output, &archive)?;
    println!("PACKAGE {} {}", digest(&archive), output.display());
    Ok(())
}

fn validate<'a>(archive: &'a [u8], source: &str) -> Result<BTreeMap<String, &'a [u8]>> {
    let files = zip::decode(archive)?;
    let sums = manifest(files.get("SHA256SUMS").ok_or("missing checksum manifest")?)?;
    require(
        sums.len() + 1 == files.len() && !sums.contains_key("SHA256SUMS"),
        "manifest coverage mismatch",
    )?;
    for (name, sha) in &sums {
        require(
            files.get(name).is_some_and(|data| digest(data) == *sha),
            "ZIP digest mismatch",
        )?;
    }
    let info: Value =
        serde_json::from_slice(files.get("BUILD-INFO.json").ok_or("missing build info")?)?;
    build_info(&info, source)?;
    let compatibility: Value = serde_json::from_slice(
        files
            .get("COMPATIBILITY.json")
            .ok_or("missing compatibility")?,
    )?;
    let target = compatibility["target"].as_str().ok_or("missing target")?;
    let name = binary(target)?;
    require(
        compatibility["status"] == "PASS"
            && files.contains_key(name)
            && !files.contains_key(if name == "hguet" {
                "hguet.exe"
            } else {
                "hguet"
            }),
        "invalid candidate binary inventory",
    )?;
    for file in [
        "LICENSE",
        "QUICKSTART.md",
        "LIMITATIONS.md",
        "SECURITY.md",
        "INSTALL.md",
        "ALPHA_RELEASE_NOTES.md",
        "CANDIDATE.txt",
        "THIRD-PARTY-NOTICES.md",
        "sbom/hguet.cdx.json",
        "sbom/schema-validation.json",
        "third-party/inventory.json",
        "third-party/notice-review.json",
    ] {
        require(
            files.contains_key(file),
            format!("missing candidate file {file}"),
        )?;
    }
    Ok(files)
}

pub(super) fn extract(package: &Path, out: &Path, source: &str) -> Result<()> {
    require(!out.exists(), "output already exists")?;
    require(
        fs::metadata(package)?.len() <= MAX_TOTAL as u64,
        "oversized package",
    )?;
    let archive = fs::read(package)?;
    let files = validate(&archive, source)?;
    // All headers, paths, source and checksums are verified before any write.
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir(out)?;
    for (name, data) in &files {
        let path = out.join(name);
        write_new(&path, data)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                &path,
                fs::Permissions::from_mode(if name == "hguet" { 0o755 } else { 0o644 }),
            )?;
        }
    }
    println!("PACKAGE VERIFIED {} manifest entries", files.len() - 1);
    Ok(())
}

pub(super) fn compare_dirs(legacy: &Path, native: &Path) -> Result<()> {
    let mut a = BTreeMap::new();
    let mut b = BTreeMap::new();
    collect(legacy, legacy, &mut a, &mut 0)?;
    collect(native, native, &mut b, &mut 0)?;
    require(
        a == b,
        "independent extractors disagree on file inventory or contents",
    )?;
    println!("PASS: native and independent legacy extraction agree");
    Ok(())
}

// Compare outputs from two independent packagers; JSON formatting and the
// checksum manifest necessarily differ, but every content value must agree.
pub(super) fn compare_contents(legacy: &Path, native: &Path) -> Result<()> {
    let mut a = BTreeMap::new();
    let mut b = BTreeMap::new();
    collect(legacy, legacy, &mut a, &mut 0)?;
    collect(native, native, &mut b, &mut 0)?;
    require(a.keys().eq(b.keys()), "package inventory mismatch")?;
    for (name, data) in &a {
        if name == "SHA256SUMS" {
            continue;
        }
        let other = &b[name];
        if name.ends_with(".json") {
            let left: Value = serde_json::from_slice(data)?;
            let right: Value = serde_json::from_slice(other)?;
            require(left == right, format!("package JSON mismatch: {name}"))?;
        } else {
            require(data == other, format!("package bytes mismatch: {name}"))?;
        }
    }
    println!("PASS: independent packagers agree on every content file");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn manifests_are_exact_and_source_bound() -> Result<()> {
        let hash = "a".repeat(64);
        assert!(manifest(format!("{hash}  ../x\n").as_bytes()).is_err());
        assert!(manifest(format!("{hash}  hguet\n{hash}  hguet\n").as_bytes()).is_err());
        assert!(manifest(format!("{hash}  hguet\n").as_bytes()).is_ok());
        let source = "b".repeat(40);
        let mut info = json!({"commit":source,"release_status":"unreleased-candidate","reproduced":true,"unsigned":true,"block_only":true,"package_version":"0.1","lock_sha256":hash});
        build_info(&info, &source)?;
        info["reproduced"] = json!(false);
        assert!(build_info(&info, &source).is_err());
        assert_eq!(expected_boms().len(), 9);
        Ok(())
    }
}
