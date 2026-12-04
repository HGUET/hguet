//! Independent, non-shipping validation tools.
mod contracts;
mod sbom;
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
        [cmd, evidence, schemas] if cmd == "sbom" => {
            sbom::run(Path::new(evidence), Path::new(schemas))
        }
        _ => Err("usage: hguet-validation contracts | workflows | sbom EVIDENCE SCHEMAS".into()),
    }
}
