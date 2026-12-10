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

mod cli_fixture;

use cli_fixture::{digest, eq, invoke, invoke_bytes, require, require_isolated_network, Result};
use serde_json::Value;
use std::{fs, path::Path, process::Command};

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
    require_isolated_network(parent_netns)?;
    let binary = Path::new(binary).canonicalize()?;
    let output = Path::new(output);
    match suite.as_str() {
        "differential" if extra.is_empty() => differential::run(
            &binary,
            output,
            "solana-message 4.4.1; solana-transaction 4.1.6",
            |message, signers| {
                Ok(solana_transaction::versioned::VersionedTransaction::try_new(message, signers)?)
            },
        ),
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
