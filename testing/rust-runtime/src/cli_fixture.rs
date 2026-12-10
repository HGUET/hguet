//! Shared offline CLI invocation and isolation checks.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

pub(crate) type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub(crate) fn require(ok: bool, message: impl Into<String>) -> Result<()> {
    if !ok {
        return Err(message.into().into());
    }
    Ok(())
}

pub(crate) fn digest(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}

pub(crate) fn eq(value: &Value, pointer: &str, expected: Value) -> Result<()> {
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
pub(crate) fn invoke(binary: &Path, args: &[&str], wire: &[u8], code: i32) -> Result<Value> {
    Ok(serde_json::from_slice(&invoke_bytes(
        binary, args, wire, code,
    )?)?)
}

pub(crate) fn invoke_bytes(
    binary: &Path,
    args: &[&str],
    wire: &[u8],
    code: i32,
) -> Result<Vec<u8>> {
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

pub(crate) fn require_isolated_network(parent_netns: &str) -> Result<()> {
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
        current.to_string_lossy() != parent_netns && interfaces == ["lo"],
        "isolated network namespace required",
    )
}
