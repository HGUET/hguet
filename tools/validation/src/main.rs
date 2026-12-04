//! Independent, non-shipping validation tools.
mod contracts;
mod reports;
mod sbom;
mod signing_guard;
mod workflows;

use std::error::Error;
use std::path::{Path, PathBuf};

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

fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [cmd] if cmd == "contracts" => contracts::run(&root()),
        [cmd] if cmd == "workflows" => workflows::run(&root()),
        [cmd] if cmd == "no-signing" => signing_guard::run(&root()),
        [cmd, files @ ..] if cmd == "cli-smoke" => reports::cli_files(&root(), files),
        [cmd, valid, untrusted] if cmd == "signer-preflight" => {
            reports::signer_files(&root(), Path::new(valid), Path::new(untrusted))
        }
        [cmd, binary, evidence] if cmd == "cli-fixtures" => {
            reports::fixtures(&root(), Path::new(binary), Path::new(evidence))
        }
        [cmd, legacy, native] if cmd == "compare-sbom" => {
            sbom::compare(Path::new(legacy), Path::new(native))
        }
        [cmd, evidence, schemas] if cmd == "sbom" => {
            sbom::run(Path::new(evidence), Path::new(schemas))
        }
        _ => Err("usage: hguet-validation contracts | workflows | no-signing | cli-smoke SEVEN_JSON_FILES | signer-preflight VALID UNTRUSTED | cli-fixtures BINARY EVIDENCE | compare-sbom LEGACY NATIVE | sbom EVIDENCE SCHEMAS".into()),
    }
}
