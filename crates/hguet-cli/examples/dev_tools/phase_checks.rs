//! Source-attributed acceptance orchestration, with incremental failure evidence.
use super::{output, require, Result};
use hguet_core::sha256_hex;
use serde::Serialize;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Serialize)]
struct Check {
    name: String,
    command: Vec<String>,
    exit_code: i32,
    elapsed_seconds: f64,
}

#[derive(Serialize)]
struct Report {
    source_commit: String,
    binary_sha256_before: String,
    binary_sha256_after: Option<String>,
    acceptance: &'static str,
    checks: Vec<Check>,
}

impl Report {
    fn persist(&self, evidence: &Path) -> Result<()> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        fs::write(evidence.join("checks.json"), bytes)?;
        Ok(())
    }

    fn complete(&mut self, after: String, expected: usize) {
        self.acceptance = if self.checks.len() == expected
            && self.checks.iter().all(|c| c.exit_code == 0)
            && self.binary_sha256_before == after
        {
            "PASS"
        } else {
            "FAIL"
        };
        self.binary_sha256_after = Some(after);
    }
}

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn run_check(root: &Path, evidence: &Path, name: &str, command: Vec<String>) -> Result<Check> {
    let start = Instant::now();
    let mut log = File::create(evidence.join(format!("{name}.log")))?;
    let result = Command::new(&command[0])
        .current_dir(root)
        .args(&command[1..])
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log.try_clone()?)
        .spawn();
    let exit_code = match result {
        Err(err) => {
            writeln!(log, "{err}")?;
            124
        }
        Ok(mut child) => loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.code().unwrap_or(125),
                Ok(None) if start.elapsed() < Duration::from_secs(600) => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Ok(None) => {
                    let _ = child.kill();
                    child.wait()?;
                    writeln!(log, "acceptance command timed out")?;
                    break 124;
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    writeln!(log, "wait failed: {err}")?;
                    break 124;
                }
            }
        },
    };
    println!("{name}: exit {exit_code}");
    Ok(Check {
        name: name.to_owned(),
        command,
        exit_code,
        elapsed_seconds: start.elapsed().as_secs_f64(),
    })
}

pub(super) fn run(root: &Path, binary: &Path, evidence: &Path) -> Result<()> {
    let root = root.canonicalize()?;
    let binary = binary.canonicalize()?;
    fs::create_dir_all(evidence)?;
    let evidence = evidence.canonicalize()?;
    let executable = std::env::current_exe()?;
    let binary_arg = binary.to_str().ok_or("non-UTF8 binary path")?;
    let tool = executable.to_str().ok_or("non-UTF8 harness path")?;
    let benchmark_dir = evidence.join("benchmark");
    let benchmark_arg = benchmark_dir.to_str().ok_or("non-UTF8 evidence path")?;
    let validator = root.join("tools/validation/target/debug/hguet-validation");
    let validator_arg = validator.to_str().ok_or("non-UTF8 validator path")?;
    // Build before entering the isolated namespace; only actual benchmark execution
    // runs with loopback enabled and no external network.
    let commands = vec![
        (
            "format",
            args(&["cargo", "+1.100.0", "fmt", "--all", "--", "--check"]),
        ),
        (
            "workspace-build",
            args(&["cargo", "+1.100.0", "build", "--locked", "--workspace"]),
        ),
        (
            "clippy",
            args(&[
                "cargo",
                "+1.100.0",
                "clippy",
                "--locked",
                "--workspace",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ]),
        ),
        (
            "tests",
            args(&["cargo", "+1.100.0", "test", "--locked", "--workspace"]),
        ),
        (
            "native-tool-tests",
            args(&[
                "cargo",
                "+1.100.0",
                "test",
                "--locked",
                "-p",
                "hguet",
                "--example",
                "dev_tools",
            ]),
        ),
        ("local-only", args(&[tool, "local-only", binary_arg])),
        ("rust-migration-inventory", args(&[tool, "migration-guard"])),
        (
            "json-contract",
            args(&[
                "cargo",
                "+1.100.0",
                "run",
                "--locked",
                "--manifest-path",
                "tools/validation/Cargo.toml",
                "--",
                "contracts",
            ]),
        ),
        (
            "workflow-yaml",
            args(&[
                "cargo",
                "+1.100.0",
                "run",
                "--locked",
                "--manifest-path",
                "tools/validation/Cargo.toml",
                "--",
                "workflows",
            ]),
        ),
        ("catalogue", args(&[tool, "catalogue"])),
        (
            "scenario-drift",
            args(&[
                "cargo",
                "+1.100.0",
                "run",
                "--locked",
                "--manifest-path",
                "testing/rust-runtime/Cargo.toml",
                "--bin",
                "scenario-builder",
                "--",
                "--check",
            ]),
        ),
        (
            "fixture-builder-controls",
            args(&[
                "cargo",
                "+1.100.0",
                "test",
                "--locked",
                "--manifest-path",
                "testing/rust-runtime/Cargo.toml",
                "--bin",
                "scenario-builder",
            ]),
        ),
        (
            "framework",
            args(&[
                "cargo",
                "+1.100.0",
                "test",
                "--locked",
                "--manifest-path",
                "tools/validation/Cargo.toml",
            ]),
        ),
        (
            "benchmark-build",
            args(&[
                "cargo",
                "+1.100.0",
                "build",
                "--locked",
                "--manifest-path",
                "tools/validation/Cargo.toml",
                "--target-dir",
                "tools/validation/target",
            ]),
        ),
        (
            "benchmark",
            args(&[
                "sudo",
                "-n",
                "unshare",
                "--net",
                "--",
                "bash",
                "-c",
                "ip link set lo up && exec setpriv --reuid \"$SUDO_UID\" --regid \"$SUDO_GID\" --init-groups \"$@\"",
                "_",
                validator_arg,
                "benchmark-run",
                binary_arg,
                benchmark_arg,
                "all",
                "all",
            ]),
        ),
        (
            "demo-json",
            args(&[
                "sudo", "unshare", "--net", "--", binary_arg, "demo", "--json",
            ]),
        ),
        (
            "demo-text",
            args(&["sudo", "unshare", "--net", "--", binary_arg, "demo"]),
        ),
    ];
    let count = commands.len();
    let source = output(
        Command::new("git")
            .current_dir(&root)
            .args(["rev-parse", "HEAD"]),
        0,
        Duration::from_secs(30),
    )?;
    let mut report = Report {
        source_commit: String::from_utf8(source)?.trim().to_owned(),
        binary_sha256_before: sha256_hex(&fs::read(&binary)?),
        binary_sha256_after: None,
        acceptance: "INCOMPLETE",
        checks: Vec::new(),
    };
    report.persist(&evidence)?;
    for (name, command) in commands {
        report
            .checks
            .push(run_check(&root, &evidence, name, command)?);
        report.persist(&evidence)?;
    }
    report.complete(sha256_hex(&fs::read(binary)?), count);
    report.persist(&evidence)?;
    require(report.acceptance == "PASS", "phase acceptance failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(code: i32) -> Report {
        Report {
            source_commit: "test".into(),
            binary_sha256_before: "before".into(),
            binary_sha256_after: None,
            acceptance: "INCOMPLETE",
            checks: vec![Check {
                name: "test".into(),
                command: vec!["test".into()],
                exit_code: code,
                elapsed_seconds: 0.1,
            }],
        }
    }

    #[test]
    fn acceptance_fails_for_error_missing_result_or_binary_change() {
        for (code, digest, count, status) in [
            (0, "before", 1, "PASS"),
            (1, "before", 1, "FAIL"),
            (0, "changed", 1, "FAIL"),
            (0, "before", 2, "FAIL"),
        ] {
            let mut r = report(code);
            r.complete(digest.into(), count);
            assert_eq!(r.acceptance, status);
        }
    }

    #[test]
    fn incremental_evidence_is_incomplete_until_finalized() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut r = report(0);
        r.persist(temp.path())?;
        let read = || -> Result<serde_json::Value> {
            Ok(serde_json::from_slice(&fs::read(
                temp.path().join("checks.json"),
            )?)?)
        };
        assert_eq!(read()?["acceptance"], "INCOMPLETE");
        r.complete("before".into(), 1);
        r.persist(temp.path())?;
        assert_eq!(read()?["acceptance"], "PASS");
        Ok(())
    }
}
