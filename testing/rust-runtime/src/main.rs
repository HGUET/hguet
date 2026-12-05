//! Independent, offline SDK and local runtime comparisons. Not a shipping crate.
mod acceptance;
mod alt_lifecycle;
mod diff_preview;
mod differential;
mod html_preview;
mod lab_preview;
mod native;
mod native_alt;
mod native_token;
mod passive_markup;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn require(ok: bool, message: impl Into<String>) -> Result<()> {
    if !ok {
        return Err(message.into().into());
    }
    Ok(())
}

fn digest(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}

fn eq(value: &Value, pointer: &str, expected: Value) -> Result<()> {
    require(
        value.pointer(pointer) == Some(&expected),
        format!(
            "{pointer}: expected {expected}; received {:?}",
            value.pointer(pointer)
        ),
    )
}

// Input is materialized in a fresh temporary directory. CLI has no network
// interface other than loopback in the enclosing CI namespace; each call also
// has a bounded timeout. No HGUET library is used to construct expectations.
fn invoke(binary: &Path, args: &[&str], wire: &[u8], code: i32) -> Result<Value> {
    Ok(serde_json::from_slice(&invoke_bytes(
        binary, args, wire, code,
    )?)?)
}

fn invoke_bytes(binary: &Path, args: &[&str], wire: &[u8], code: i32) -> Result<Vec<u8>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("transaction.bin");
    fs::write(&path, wire)?;
    let path_arg = path.to_str().ok_or("non-UTF8 fixture path")?;
    let mut command = Command::new("timeout");
    command
        .args(["--kill-after=2s", "20s"])
        .arg(binary)
        .args(
            args.iter()
                .map(|arg| if *arg == "@wire" { path_arg } else { arg }),
        )
        .current_dir(dir.path());
    if args.contains(&"-") {
        command.stdin(Stdio::from(fs::File::open(&path)?));
    }
    let output = command.output()?;
    require(
        output.status.code() == Some(code),
        format!(
            "CLI expected {code}, got {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ),
    )?;
    Ok(output.stdout)
}

// Invoke the independent schema validator in the same isolated namespace.
fn validate_preview(validator: &Path, kind: &str, report: &Value) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("preview.json");
    fs::write(&path, serde_json::to_vec(report)?)?;
    let output = Command::new("timeout")
        .args(["--kill-after=2s", "20s"])
        .arg(validator)
        .arg("preview-report")
        .arg(kind)
        .arg(&path)
        .output()?;
    require(
        output.status.success(),
        format!(
            "preview schema validation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [suite, binary, output, parent_netns, extra @ ..] = args.as_slice() else {
        return Err(
            "usage: hguet-runtime-tests differential|native|authority-runtime|token2022-extensions|alt-lifecycle|flow-preview|programs-preview|diff-preview|html-preview|lab-preview BINARY EVIDENCE PARENT_NETNS [VALIDATOR]".into(),
        );
    };
    let current = fs::read_link("/proc/self/ns/net")?;
    let network = fs::read_to_string("/proc/net/dev")?;
    let mut interfaces = network
        .lines()
        .skip(2)
        .map(|row| {
            row.split_once(':')
                .map(|(name, _)| name.trim())
                .ok_or("bad interface inventory")
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    interfaces.sort();
    require(
        current.to_string_lossy() != *parent_netns && interfaces == ["lo"],
        "isolated network namespace required",
    )?;
    let binary = Path::new(binary).canonicalize()?;
    let output = Path::new(output);
    match suite.as_str() {
        "differential" if extra.is_empty() => differential::run(&binary, output),
        "native" if extra.is_empty() => native::run(&binary, output),
        "alt-lifecycle" if extra.is_empty() => alt_lifecycle::run(&binary, output),
        "token2022-extensions" if extra.is_empty() => {
            native_token::extensions::run(&binary, output)
        }
        "programs-preview" if extra.len() == 1 => {
            let validator = Path::new(&extra[0]).canonicalize()?;
            native_token::programs_preview::run(&binary, output, &validator)
        }
        "lab-preview" if extra.len() == 1 => {
            let validator = Path::new(&extra[0]).canonicalize()?;
            lab_preview::run(&binary, output, &validator)
        }
        "html-preview" if extra.len() == 1 => {
            let validator = Path::new(&extra[0]).canonicalize()?;
            html_preview::run(&binary, output, &validator)
        }
        "diff-preview" if extra.len() == 1 => {
            let validator = Path::new(&extra[0]).canonicalize()?;
            diff_preview::run(&binary, output, &validator)
        }
        "flow-preview" if extra.len() == 1 => {
            let validator = Path::new(&extra[0]).canonicalize()?;
            native_token::flow_preview::run(&binary, output, &validator)
        }
        "authority-runtime" if extra.len() == 1 => {
            let validator = Path::new(&extra[0]).canonicalize()?;
            native_token::authority_preview_runtime(&binary, output, &validator)
        }
        _ => Err("unknown runtime suite".into()),
    }
}
