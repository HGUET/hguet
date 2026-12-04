//! Native development commands. Not part of the installed Community CLI.
use base64::{engine::general_purpose::STANDARD, Engine};
use hguet_core::sha256_hex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[path = "dev_tools/catalogue.rs"]
mod catalogue;
#[path = "dev_tools/distribution_smoke.rs"]
mod distribution_smoke;
#[path = "dev_tools/phase_checks.rs"]
mod phase_checks;
#[path = "dev_tools/require_live.rs"]
mod require_live;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn require(condition: bool, message: impl Into<String>) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(message.into().into())
    }
}

fn files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut result = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            result.extend(files(&entry.path())?);
        } else if kind.is_file() {
            result.push(entry.path());
        }
    }
    result.sort();
    Ok(result)
}

fn relative_name(path: &Path, root: &Path) -> Result<String> {
    path.strip_prefix(root)?
        .components()
        .map(|part| part.as_os_str().to_str().ok_or("non-UTF8 path"))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map(|parts| parts.join("/"))
        .map_err(Into::into)
}

fn seeds(root: &Path, out: &Path) -> Result<usize> {
    fs::create_dir_all(out)?;
    let mut inputs = Vec::new();
    for path in files(&root.join("tests/fixtures"))? {
        if path.extension().and_then(|v| v.to_str()) == Some("base64") {
            let raw = STANDARD.decode(fs::read_to_string(&path)?.trim())?;
            inputs.push((relative_name(&path, root)?, raw));
        }
    }
    let history = "testing/history/solana-docs-devnet-legacy.json";
    let fixture: Value = serde_json::from_slice(&fs::read(root.join(history))?)?;
    let raw = STANDARD.decode(
        fixture["result"]["transaction"][0]
            .as_str()
            .ok_or("missing historical transaction")?,
    )?;
    require(
        fixture["wire_sha256"] == sha256_hex(&raw),
        "historical seed hash mismatch",
    )?;
    inputs.push((history.to_owned(), raw));
    for size in [1, 64, 65, 1232, 1233, 4096, 4097] {
        inputs.push((format!("zero-{size}"), vec![0; size]));
    }
    let mut entries = Vec::new();
    for (source, raw) in inputs {
        let digest = sha256_hex(&raw);
        for target in ["wire", "reports"] {
            let directory = out.join(target);
            fs::create_dir_all(&directory)?;
            fs::write(directory.join(&digest), &raw)?;
        }
        entries.push(json!({"source": source, "bytes": raw.len(), "sha256": digest}));
    }
    fs::write(
        out.join("seed-manifest.json"),
        serde_json::to_vec_pretty(&entries)?,
    )?;
    println!("Prepared {} source seeds for each target", entries.len());
    Ok(entries.len())
}

fn output(command: &mut Command, expected: i32, timeout: Duration) -> Result<Vec<u8>> {
    output_codes(command, &[expected], timeout)
}

fn output_codes(command: &mut Command, expected: &[i32], timeout: Duration) -> Result<Vec<u8>> {
    let mut stdout = tempfile::tempfile()?;
    let mut stderr = tempfile::tempfile()?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .spawn()?;
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if start.elapsed() >= timeout {
            child.kill()?;
            child.wait()?;
            return Err(format!("command timed out: {command:?}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    if !status.code().is_some_and(|code| expected.contains(&code)) {
        let mut detail = String::new();
        stderr.seek(SeekFrom::Start(0))?;
        stderr.take(4096).read_to_string(&mut detail)?;
        return Err(format!("{command:?}: {status}; expected {expected:?}: {detail}").into());
    }
    stdout.seek(SeekFrom::Start(0))?;
    let mut data = Vec::new();
    stdout.take(32 * 1024 * 1024 + 1).read_to_end(&mut data)?;
    require(data.len() <= 32 * 1024 * 1024, "command output too large")?;
    Ok(data)
}

// Cargo emits a canonical lockfile; validate the package identity fields, then
// independently check them against Cargo's own --locked metadata resolver.
fn lock_packages(raw: &[u8]) -> Result<Vec<(String, String, bool)>> {
    let content = std::str::from_utf8(raw)?;
    let mut packages = Vec::new();
    for block in content.split("[[package]]").skip(1) {
        let field = |key: &str| -> Result<String> {
            let prefix = format!("{key} = \"");
            let value = block
                .lines()
                .find_map(|line| line.strip_prefix(&prefix))
                .and_then(|line| line.strip_suffix('"'))
                .ok_or_else(|| format!("missing lock field {key}"))?;
            Ok(value.to_owned())
        };
        packages.push((
            field("name")?,
            field("version")?,
            block.lines().any(|line| line.starts_with("source = ")),
        ));
    }
    require(!packages.is_empty(), "empty package inventory")?;
    Ok(packages)
}

fn retired_dependency(name: &str) -> bool {
    ["hguet-cloud", "prost", "protoc-bin-vendored"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn version_check(root: &Path) -> Result<()> {
    let version = env!("CARGO_PKG_VERSION");
    for manifest in ["Cargo.toml", "fuzz/Cargo.toml"] {
        let mut expected = BTreeMap::new();
        for name in [
            "hguet",
            "hguet-core",
            "hguet-policy",
            "hguet-rpc",
            "hguet-signer",
        ] {
            expected.insert(name.to_owned(), version.to_owned());
        }
        if manifest.starts_with("fuzz/") {
            expected.insert("hguet-fuzz".to_owned(), version.to_owned());
        }
        let lock = root.join(manifest).with_file_name("Cargo.lock");
        let before = fs::read(&lock)?;
        let metadata: Value = serde_json::from_slice(&output(
            Command::new("cargo").current_dir(root).args([
                "metadata",
                "--locked",
                "--format-version",
                "1",
                "--manifest-path",
                manifest,
            ]),
            0,
            Duration::from_secs(300),
        )?)?;
        let mut local = BTreeMap::new();
        for p in metadata["packages"].as_array().ok_or("missing packages")? {
            let name = p["name"].as_str().ok_or("missing name")?;
            require(!retired_dependency(name), format!("retired package {name}"))?;
            if p["source"].is_null() {
                require(
                    local
                        .insert(
                            name.to_owned(),
                            p["version"].as_str().ok_or("missing version")?.to_owned(),
                        )
                        .is_none(),
                    "duplicate local package",
                )?;
            }
        }
        let mut locked_local = BTreeMap::new();
        for (name, version, external) in lock_packages(&before)? {
            require(
                !retired_dependency(&name),
                format!("retired package {name}"),
            )?;
            if !external {
                require(
                    locked_local.insert(name, version).is_none(),
                    "duplicate local lock package",
                )?;
            }
        }
        require(
            local == expected,
            format!("{manifest}: unexpected local versions"),
        )?;
        require(locked_local == local, "lock/metadata identity mismatch")?;
        require(before == fs::read(lock)?, "Cargo modified the lockfile")?;
        println!("{manifest} {version} PASS {} local packages", local.len());
    }
    Ok(())
}

fn tracked(root: &Path) -> Result<Vec<String>> {
    let bytes = output(
        Command::new("git")
            .current_dir(root)
            .args(["ls-files", "-z"]),
        0,
        Duration::from_secs(30),
    )?;
    Ok(String::from_utf8(bytes)?
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect())
}

fn local_only(root: &Path, binary: &Path) -> Result<()> {
    let banned_paths = [
        "crates/hguet-cloud/",
        "testing/cloud/",
        "testing/cloud-value/",
        "crates/hguet-cli/src/cloud_",
        "testing/mocks/cloud_mock.py",
        ".github/workflows/pq-interop.yml",
        "protocol/v1/hguet.proto",
    ];
    let banned_text = [
        "hguet_cloud",
        "hguet-cloud",
        "vps-d0669a91.vps.ovh.net",
        "cloud_quote::",
        "cloud_config::",
        "testing/cloud-value/",
        "cloud_mock_track",
        "protocol/v1/hguet.proto",
        "payment-quote.schema.json",
        "payment-receipt.schema.json",
    ];
    for name in tracked(root)? {
        require(
            !banned_paths.iter().any(|prefix| name.starts_with(prefix)),
            format!("retired service path {name}"),
        )?;
        let path = root.join(&name);
        if name == "crates/hguet-cli/examples/dev_tools.rs" {
            continue;
        }
        if ["crates/", "scripts/", "testing/", "protocol/", ".github/"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
            && [
                "rs", "py", "yml", "yaml", "toml", "proto", "json", "sh", "ps1",
            ]
            .contains(&path.extension().and_then(|e| e.to_str()).unwrap_or(""))
        {
            let value = fs::read_to_string(path)?;
            for marker in banned_text {
                require(
                    !value.contains(marker),
                    format!("retired reference in {name}: {marker}"),
                )?;
            }
        }
    }
    for path in ["Cargo.lock", "fuzz/Cargo.lock"] {
        for (name, _, _) in lock_packages(&fs::read(root.join(path))?)? {
            require(
                !retired_dependency(&name),
                format!("retired dependency {name}"),
            )?;
        }
    }
    let binary = binary.canonicalize()?;
    let run = |args: &[&str], code| {
        output(
            Command::new(&binary).current_dir(root).args(args),
            code,
            Duration::from_secs(30),
        )
    };
    let help = String::from_utf8(run(&["--help"], 0)?)?;
    require(
        !help.to_lowercase().contains("hguet cloud"),
        "retired command advertised",
    )?;
    let config: Value = serde_json::from_slice(&run(&["config", "show", "--json"], 0)?)?;
    require(
        config["edition"] == "community"
            && config["local_mode"]["network_access"] == false
            && config["rpc"]["explicit_endpoint_required"] == true
            && config.get("cloud").is_none(),
        "unexpected network configuration",
    )?;
    for command in ["hello", "quote", "status", "submit"] {
        run(&["cloud", command], 40)?;
    }
    let doctor: Value = serde_json::from_slice(&run(&["doctor", "--json"], 0)?)?;
    require(
        doctor["network_access"] == false && doctor["signing_authorization"] == "NOT_AUTHORIZED",
        "doctor trust boundary",
    )?;
    println!("PASS: local-only source, lockfiles, CLI configuration and rejected retired commands");
    Ok(())
}

fn migration_guard(root: &Path, strict: bool) -> Result<()> {
    let actual: BTreeSet<_> = tracked(root)?
        .into_iter()
        .filter(|name| is_python_artifact(name))
        .collect();
    let allowed: BTreeSet<_> = if strict {
        BTreeSet::new()
    } else {
        fs::read_to_string(root.join("testing/rust-migration-remaining.txt"))?
            .lines()
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    };
    require(
        actual == allowed,
        format!(
            "Python migration inventory mismatch: new {:?}, removed {:?}",
            actual.difference(&allowed).collect::<Vec<_>>(),
            allowed.difference(&actual).collect::<Vec<_>>()
        ),
    )?;
    println!("Remaining Python artifacts: {}", actual.len());
    Ok(())
}

fn is_python_artifact(name: &str) -> bool {
    let name = name.rsplit('/').next().unwrap_or(name);
    name.ends_with(".py")
        || name.ends_with(".pyi")
        || name == "pyproject.toml"
        || name == "Pipfile"
        || name == "Pipfile.lock"
        || name.starts_with("requirements") && name.ends_with(".txt")
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let root = root();
    match args.as_slice() {
        [cmd, out] if cmd == "seeds" => {
            seeds(&root, Path::new(out))?;
        }
        [cmd] if cmd == "version-check" => version_check(&root)?,
        [cmd] if cmd == "catalogue" => catalogue::run(&root)?,
        [cmd] if cmd == "require-live" => require_live::run(&root)?,
        [cmd, binary, evidence] if cmd == "phase-checks" => {
            phase_checks::run(&root, Path::new(binary), Path::new(evidence))?;
        }
        [cmd, package, fixture] if cmd == "distribution-smoke" => {
            distribution_smoke::run(Path::new(package), Path::new(fixture), None)?;
        }
        [cmd, package, fixture, parent] if cmd == "distribution-smoke" => {
            distribution_smoke::run(Path::new(package), Path::new(fixture), Some(parent))?;
        }
        [cmd, binary] if cmd == "local-only" => local_only(&root, Path::new(binary))?,
        [cmd] if cmd == "migration-guard" => migration_guard(&root, false)?,
        [cmd] if cmd == "no-python" => migration_guard(&root, true)?,
        _ => return Err("usage: dev_tools seeds OUT | version-check | catalogue | require-live | phase-checks BINARY EVIDENCE | distribution-smoke PACKAGE FIXTURE [PARENT_NETNS] | local-only BINARY | migration-guard | no-python".into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corpus_hashes_and_boundary_seeds() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let count = seeds(&root(), dir.path())?;
        let manifest: Vec<Value> =
            serde_json::from_slice(&fs::read(dir.path().join("seed-manifest.json"))?)?;
        assert_eq!(manifest.len(), count);
        assert!(count > 7);
        let mut expected = BTreeSet::new();
        for entry in manifest {
            let digest = entry["sha256"].as_str().unwrap();
            expected.insert(digest.to_owned());
            let left = fs::read(dir.path().join("wire").join(digest))?;
            let right = fs::read(dir.path().join("reports").join(digest))?;
            assert_eq!(left, right);
            assert_eq!(sha256_hex(&left), digest);
            assert_eq!(entry["bytes"], left.len());
        }
        for size in [1, 64, 65, 1232, 1233, 4096, 4097] {
            assert!(expected.contains(&sha256_hex(&vec![0; size])));
        }
        for target in ["wire", "reports"] {
            assert_eq!(
                fs::read_dir(dir.path().join(target))?.count(),
                expected.len()
            );
        }
        Ok(())
    }

    #[test]
    fn lock_identity_fields_are_required() {
        let sample = b"version = 4\n[[package]]\nname = \"hguet\"\nversion = \"1.0.0\"\n";
        assert_eq!(
            lock_packages(sample).unwrap(),
            vec![("hguet".into(), "1.0.0".into(), false)]
        );
        assert!(lock_packages(b"[[package]]\nname = \"hguet\"").is_err());
        assert!(retired_dependency("prost-build"));
        assert!(!retired_dependency("serde"));
    }

    #[test]
    fn migration_artifact_detection() {
        for path in [
            "scripts/a.py",
            "testing/requirements.txt",
            "pyproject.toml",
            "x.pyi",
            "Pipfile.lock",
        ] {
            assert!(is_python_artifact(path), "{path}");
        }
        assert!(!is_python_artifact("crates/core/src/lib.rs"));
    }
}
