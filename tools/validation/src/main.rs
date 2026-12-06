//! Independent, non-shipping validation tools.
mod authority;
mod benchmark;
mod benchmark_runner;
mod candidate;
mod candidate_zip;
mod compatibility;
mod contracts;
mod crypto_graph;
mod reports;
mod reproducible;
mod sbom;
mod signing_guard;
mod supply;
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
        [cmd, scenario, run] if cmd == "benchmark-score" => {
            benchmark::score_file(&root(), Path::new(scenario), Path::new(run))
        }
        [cmd, rows] if cmd == "benchmark-metrics" => benchmark::metrics_file(Path::new(rows)),
        [cmd, report] if cmd == "benchmark-summary" => benchmark_runner::summary(Path::new(report)),
        [cmd, policy, deny, no_rpc] if cmd == "policy-smoke" => {
            reports::policy_files(Path::new(policy), Path::new(deny), Path::new(no_rpc))
        }
        [cmd, binary, out, suite, subset] if cmd == "benchmark-run" => {
            benchmark_runner::run(&root(), Path::new(binary), Path::new(out), suite, subset)
        }
        [cmd, out, db] if cmd == "supply-chain" => {
            supply::run(&root(), Path::new(out), Path::new(db))
        }
        [cmd, dist, target] if cmd == "binary-compatibility" => {
            compatibility::run(Path::new(dist), target)
        }
        [cmd, dir] if cmd == "crypto-graph" => crypto_graph::run(Path::new(dir)),
        [cmd, out] if cmd == "reproducible-build" => reproducible::run(&root(), Path::new(out)),
        [cmd, legacy, native] if cmd == "reproducible-parity" => {
            reproducible::parity(Path::new(legacy), Path::new(native))
        }
        [cmd, dist, sbom, target, source, out] if cmd == "candidate-create" => {
            candidate::create(&root(), Path::new(dist), Path::new(sbom), target, source, Path::new(out))
        }
        [cmd, package, out, source] if cmd == "candidate-extract" => {
            candidate::extract(Path::new(package), Path::new(out), source)
        }
        [cmd, legacy, native] if cmd == "candidate-extract-parity" => {
            candidate::compare_dirs(Path::new(legacy), Path::new(native))
        }
        [cmd, legacy, native] if cmd == "candidate-content-parity" => {
            candidate::compare_contents(Path::new(legacy), Path::new(native))
        }
        [cmd] if cmd == "contracts" => contracts::run(&root()),
        [cmd, report] if cmd == "authority-report" => {
            authority::run(&root(), Path::new(report))
        }
        [cmd, kind, report] if cmd == "preview-report" => {
            authority::preview(&root(), kind, Path::new(report))
        }
        [cmd] if cmd == "workflows" => workflows::run(&root()),
        [cmd] if cmd == "no-signing" => signing_guard::run(&root()),
        [cmd, files @ ..] if cmd == "cli-smoke" => reports::cli_files(&root(), files),
        [cmd, binary, evidence] if cmd == "cli-fixtures" => {
            reports::fixtures(&root(), Path::new(binary), Path::new(evidence))
        }
        [cmd, evidence, schemas] if cmd == "sbom" => {
            sbom::run(Path::new(evidence), Path::new(schemas))
        }
        _ => Err("usage: hguet-validation candidate-create DIST SBOM TARGET SOURCE OUTPUT | candidate-extract PACKAGE OUT SOURCE | candidate-extract-parity LEGACY NATIVE | candidate-content-parity LEGACY NATIVE | reproducible-build OUT | reproducible-parity LEGACY_DIST NATIVE_DIST | crypto-graph EVIDENCE | binary-compatibility DIST TARGET | supply-chain OUT NEW_DB | benchmark-run BINARY OUT SUITE SUBSET | benchmark-score SCENARIO RUN | benchmark-metrics ROWS | benchmark-summary REPORT | policy-smoke VALID DENY NO_RPC | contracts | authority-report JSON_FILE | preview-report KIND JSON_FILE | workflows | no-signing | cli-smoke SEVEN_JSON_FILES | cli-fixtures BINARY EVIDENCE | sbom EVIDENCE SCHEMAS".into()),
    }
}
