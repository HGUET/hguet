//! Native performance evidence runner. Runs only on isolated Linux CI.
use base64::{engine::general_purpose::STANDARD, Engine};
use hguet_core::sha256_hex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const CASES: [(&str, &str, &str); 4] = [
    ("legacy-noop", "legacy-noop.base64", "legacy-noop.base64"),
    (
        "legacy-token",
        "legacy-spl-transfer-checked.base64",
        "legacy-spl-transfer-checked.base64",
    ),
    (
        "v1-system",
        "v1-system-transfer.base64",
        "v1-system-transfer.base64",
    ),
    (
        "changed-transfer",
        "demo-v1/match.base64",
        "demo-v1/violation.base64",
    ),
];
const OPS: [&str; 10] = [
    "parse",
    "programs",
    "flow",
    "authority",
    "diff",
    "report",
    "json",
    "html",
    "report-json",
    "report-html",
];
const CLI_OPS: [&str; 6] = [
    "programs",
    "flow",
    "authority",
    "diff",
    "report",
    "report-html",
];

fn ensure(ok: bool, message: &str) -> Result<()> {
    if !ok {
        return Err(message.into());
    }
    Ok(())
}

fn write(path: &Path, value: &Value) -> Result<()> {
    let mut raw = serde_json::to_vec_pretty(value)?;
    raw.push(b'\n');
    fs::write(path, raw)?;
    Ok(())
}

fn summary(samples: &[u64]) -> Result<Value> {
    ensure(!samples.is_empty(), "empty latency sample")?;
    let mut ordered = samples.to_vec();
    ordered.sort_unstable();
    let percentile = |p: usize| ordered[(p * ordered.len()).div_ceil(100) - 1];
    let mean = ordered.iter().map(|&n| n as f64).sum::<f64>() / ordered.len() as f64;
    Ok(json!({
        "count": ordered.len(), "min_ns": ordered[0], "p50_ns": percentile(50),
        "p95_ns": percentile(95), "p99_ns": percentile(99),
        "max_ns": ordered[ordered.len()-1], "mean_ns": mean
    }))
}

fn median(values: &mut [f64]) -> Result<f64> {
    ensure(!values.is_empty(), "no throughput samples")?;
    ensure(
        values.iter().all(|n| n.is_finite() && *n > 0.0),
        "invalid throughput",
    )?;
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    Ok(if values.len().is_multiple_of(2) {
        (values[mid - 1] + values[mid]) / 2.0
    } else {
        values[mid]
    })
}

fn invoke(root: &Path, cmd: &[String]) -> Result<Vec<u8>> {
    let result = Command::new(&cmd[0])
        .args(&cmd[1..])
        .current_dir(root)
        .output()?;
    if !result.status.success() {
        return Err(format!(
            "{cmd:?}: {}: {}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
        )
        .into());
    }
    Ok(result.stdout)
}

fn capture(root: &Path, args: &[&str]) -> Result<String> {
    let command = args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    Ok(String::from_utf8(invoke(root, &command)?)?
        .trim()
        .to_owned())
}

fn rss(root: &Path, cmd: &[String], file: &Path) -> Result<u64> {
    let mut wrapped = vec![
        "/usr/bin/time".to_owned(),
        "-f".to_owned(),
        "%M".to_owned(),
        "-o".to_owned(),
        file.to_string_lossy().into_owned(),
        "--".to_owned(),
    ];
    wrapped.extend_from_slice(cmd);
    invoke(root, &wrapped)?;
    let value: u64 = fs::read_to_string(file)?.trim().parse()?;
    ensure(value > 0, "invalid peak RSS")?;
    Ok(value)
}

fn check_cli(op: &str, data: &[u8]) -> Result<()> {
    if op == "report-html" {
        return ensure(
            data.starts_with(b"<!doctype html>")
                && data
                    .windows(b"NOT_AUTHORIZED".len())
                    .any(|w| w == b"NOT_AUTHORIZED"),
            "invalid HTML/refusal contract",
        );
    }
    let obj: Value = serde_json::from_slice(data)?;
    ensure(
        obj.as_object().is_some_and(|o| !o.is_empty()),
        "invalid CLI JSON",
    )?;
    if op == "report" || op == "diff" {
        ensure(
            obj["signing_authorization"] == "NOT_AUTHORIZED",
            "refusal contract changed",
        )?;
    }
    if op == "report" {
        ensure(
            obj["execution_proven"] == false,
            "unexpected execution claim",
        )?;
    }
    Ok(())
}

#[derive(Deserialize)]
struct Measurement {
    samples_ns: Vec<u64>,
    batch_operations: usize,
    batch_ns: u64,
    warmup_operations: usize,
}

#[derive(Deserialize)]
struct Probe {
    operation: String,
    input_sha256: String,
    after_sha256: String,
    input_bytes: usize,
    report_json_bytes: usize,
    report_html_bytes: usize,
    measurement: Measurement,
}

struct Args {
    cli: PathBuf,
    engine: PathBuf,
    out: PathBuf,
    parent_netns: String,
    samples: usize,
    batch: usize,
    cli_samples: usize,
    rounds: usize,
}

fn arguments() -> Result<Args> {
    let mut argv = std::env::args().skip(1);
    let mut flags = BTreeMap::new();
    while let Some(flag) = argv.next() {
        let value = argv.next().ok_or("missing argument value")?;
        ensure(flags.insert(flag, value).is_none(), "duplicate argument")?;
    }
    let mut take = |name| flags.remove(name).ok_or_else(|| format!("missing {name}"));
    let cli = PathBuf::from(take("--cli")?).canonicalize()?;
    let engine = PathBuf::from(take("--engine")?).canonicalize()?;
    let out = PathBuf::from(take("--out")?);
    let parent_netns = take("--parent-netns")?;
    let mut budget = |name, default, limit| -> Result<usize> {
        let n = flags.remove(name).map_or(Ok(default), |v| v.parse())?;
        ensure((1..=limit).contains(&n), "invalid measurement budget")?;
        Ok(n)
    };
    let samples = budget("--samples", 2000, 100000)?;
    let batch = budget("--batch", 5000, 1000000)?;
    let cli_samples = budget("--cli-samples", 50, 1000)?;
    let rounds = budget("--rounds", 3, 10)?;
    ensure(flags.is_empty(), "unknown argument")?;
    Ok(Args {
        cli,
        engine,
        out,
        parent_netns,
        samples,
        batch,
        cli_samples,
        rounds,
    })
}

fn affinity() -> Result<Vec<usize>> {
    let status = fs::read_to_string("/proc/self/status")?;
    let list = status
        .lines()
        .find_map(|s| s.strip_prefix("Cpus_allowed_list:"))
        .ok_or("missing CPU affinity")?
        .trim();
    let mut cpus = Vec::new();
    for segment in list.split(',') {
        if let Some((a, b)) = segment.split_once('-') {
            let a: usize = a.parse()?;
            let b: usize = b.parse()?;
            ensure(a <= b && b <= 65536, "invalid CPU range")?;
            cpus.extend(a..=b);
        } else {
            cpus.push(segment.parse()?);
        }
    }
    ensure(!cpus.is_empty(), "empty CPU affinity")?;
    Ok(cpus)
}

fn run(root: &Path, args: &Args, rows: &mut Vec<Value>) -> Result<()> {
    ensure(cfg!(target_os = "linux"), "RSS backend requires Linux")?;
    let netns = fs::read_link("/proc/self/ns/net")?
        .to_string_lossy()
        .into_owned();
    // procfs exposes the calling process's namespace; sysfs may reflect
    // the network namespace at mount time instead.
    let devices = fs::read_to_string("/proc/net/dev")?;
    let mut interfaces = devices
        .lines()
        .skip(2)
        .map(|line| {
            line.split_once(':')
                .map(|(name, _)| name.trim().to_owned())
                .ok_or("malformed network interface inventory")
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    interfaces.sort();
    ensure(
        netns != args.parent_netns && interfaces == ["lo"],
        "network isolation failed",
    )?;
    let status = capture(
        root,
        &["git", "status", "--porcelain", "--untracked-files=no"],
    )?;
    let lock_hash = sha256_hex(&fs::read(root.join("Cargo.lock"))?);
    let runner = std::env::current_exe()?;
    let meta = json!({
        "source": capture(root, &["git", "rev-parse", "HEAD"])?,
        "tracked_status": status,
        "rustc": capture(root, &["rustc", "-Vv"])?,
        "cargo": capture(root, &["cargo", "-V"])?,
        "runner": "native Rust; std::process::Command::output",
        "runner_sha256": sha256_hex(&fs::read(runner)?),
        "platform": capture(root, &["uname", "-a"])?,
        "network_namespace": netns, "parent_netns": args.parent_netns,
        "network_interfaces": interfaces,
        "cpu": capture(root, &["lscpu"])?,
        "memory": fs::read_to_string("/proc/meminfo")?,
        "affinity": affinity()?,
        "cli_sha256": sha256_hex(&fs::read(&args.cli)?),
        "engine_sha256": sha256_hex(&fs::read(&args.engine)?),
        "lock_sha256": lock_hash,
        "profile": "release (CI build command recorded separately)",
        "engine_samples_per_round": args.samples, "batch_per_round": args.batch,
        "cli_samples_per_round": args.cli_samples, "rounds": args.rounds,
        "percentile": "nearest rank; per-operation wall time; includes result destruction",
        "rss_unit": "KiB; one separate process run per case; includes setup and process runtime",
        "timeout_scope": "whole isolated measurement process; no per-call wrapper in latency samples"
    });
    write(&args.out.join("environment.json"), &meta)?;
    ensure(status.is_empty(), "tracked source differs from HEAD")?;
    for (case, first, second) in CASES {
        let inp = root.join("tests/fixtures").join(first);
        let other = root.join("tests/fixtures").join(second);
        let data = STANDARD.decode(fs::read_to_string(&inp)?.trim())?;
        let after = STANDARD.decode(fs::read_to_string(&other)?.trim())?;
        let input_hash = sha256_hex(&data);
        let after_hash = sha256_hex(&after);
        let inp = inp.to_string_lossy().into_owned();
        let other = other.to_string_lossy().into_owned();
        for op in OPS {
            let cmd = vec![
                args.engine.to_string_lossy().into_owned(),
                op.to_owned(),
                inp.clone(),
                other.clone(),
                args.samples.to_string(),
                args.batch.to_string(),
            ];
            let mut raw = Vec::new();
            let mut samples = Vec::new();
            let mut rounds = Vec::new();
            let mut rates = Vec::new();
            let mut sizes = None;
            for _ in 0..args.rounds {
                let value: Value = serde_json::from_slice(&invoke(root, &cmd)?)?;
                let probe: Probe = serde_json::from_value(value.clone())?;
                ensure(
                    probe.operation == op
                        && probe.input_sha256 == input_hash
                        && probe.after_sha256 == after_hash
                        && probe.input_bytes == data.len(),
                    "probe input identity mismatch",
                )?;
                let m = &probe.measurement;
                ensure(
                    m.samples_ns.len() == args.samples
                        && m.batch_operations == args.batch
                        && m.batch_ns > 0
                        && m.warmup_operations == 200,
                    "probe budget mismatch",
                )?;
                let rate = args.batch as f64 * 1e9 / m.batch_ns as f64;
                let current_sizes = (probe.report_json_bytes, probe.report_html_bytes);
                ensure(
                    sizes.is_none_or(|s| s == current_sizes),
                    "report size changed",
                )?;
                sizes = Some(current_sizes);
                rates.push(rate);
                samples.extend_from_slice(&m.samples_ns);
                rounds.push(
                    json!({"latency": summary(&m.samples_ns)?, "operations_per_second": rate}),
                );
                raw.push(value);
            }
            let name = format!("engine-{case}-{op}");
            write(&args.out.join(format!("{name}.raw.json")), &json!(raw))?;
            let (json_bytes, html_bytes) = sizes.ok_or("no probe results")?;
            rows.push(json!({
                "layer":"engine", "case":case, "operation":op,
                "input_sha256":input_hash, "after_sha256":after_hash, "input_bytes":data.len(),
                "rounds":rounds, "latency":summary(&samples)?,
                "median_batch_operations_per_second":median(&mut rates)?,
                "peak_rss_kib":rss(root,&cmd,&args.out.join(format!("{name}.rss.txt")))?,
                "report_json_bytes":json_bytes,"report_html_bytes":html_bytes
            }));
            println!("{name} PASS");
        }
        for op in CLI_OPS {
            let mut cmd = vec![
                args.cli.to_string_lossy().into_owned(),
                if op == "report-html" { "report" } else { op }.to_owned(),
                inp.clone(),
            ];
            if op == "diff" {
                cmd.push(other.clone());
            }
            cmd.extend(["--encoding", "base64", "--offline"].map(str::to_owned));
            if op == "report-html" {
                cmd.push("--html".to_owned());
            }
            let reference = invoke(root, &cmd)?;
            check_cli(op, &reference)?;
            for _ in 0..5 {
                check_cli(op, &invoke(root, &cmd)?)?;
            }
            let mut all = Vec::new();
            for _ in 0..args.rounds {
                let mut samples = Vec::new();
                for _ in 0..args.cli_samples {
                    let start = Instant::now();
                    let output = invoke(root, &cmd)?;
                    let elapsed = u64::try_from(start.elapsed().as_nanos())?;
                    check_cli(op, &output)?;
                    ensure(output == reference, "non-deterministic CLI output")?;
                    samples.push(elapsed);
                }
                all.push(samples);
            }
            let name = format!("cli-{case}-{op}");
            write(&args.out.join(format!("{name}.raw.json")), &json!(all))?;
            let rounds = all
                .iter()
                .map(|samples| summary(samples))
                .collect::<Result<Vec<_>>>()?;
            let flat = all.into_iter().flatten().collect::<Vec<_>>();
            rows.push(json!({
                "layer":"cli", "case":case, "operation":op,
                "input_sha256":input_hash, "after_sha256":after_hash, "input_bytes":data.len(),
                "output_bytes":reference.len(), "rounds":rounds, "latency":summary(&flat)?,
                "peak_rss_kib":rss(root,&cmd,&args.out.join(format!("{name}.rss.txt")))?
            }));
            println!("{name} PASS");
        }
    }
    ensure(
        rows.len() == CASES.len() * (OPS.len() + CLI_OPS.len()),
        "incomplete matrix",
    )?;
    ensure(
        lock_hash == sha256_hex(&fs::read(root.join("Cargo.lock"))?),
        "lockfile changed",
    )?;
    Ok(())
}

fn main() -> Result<()> {
    let args = arguments()?;
    if let Some(parent) = args.out.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir(&args.out)?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;
    let mut rows = Vec::new();
    let result = run(&root, &args, &mut rows);
    let error = result.as_ref().err().map(|e| e.to_string());
    write(
        &args.out.join("report.json"),
        &json!({
            "schema_version":1,"status":if result.is_ok() {"PASS"} else {"FAIL"},
            "error":error,"rows":rows
        }),
    )?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_and_single_sample() {
        let values = (1..=100).collect::<Vec<_>>();
        let stats = summary(&values).unwrap();
        assert_eq!(stats["p50_ns"], 50);
        assert_eq!(stats["p95_ns"], 95);
        assert_eq!(stats["p99_ns"], 99);
        assert_eq!(summary(&[7]).unwrap()["p99_ns"], 7);
        assert!(summary(&[]).is_err());
    }

    #[test]
    fn unsigned_integer_sample_contract() {
        for invalid in ["[-1]", "[1.5]", "[true]"] {
            assert!(serde_json::from_str::<Vec<u64>>(invalid).is_err());
        }
    }

    #[test]
    fn throughput_median_and_invalid_rates() {
        assert_eq!(median(&mut [3.0, 1.0, 2.0]).unwrap(), 2.0);
        assert_eq!(median(&mut [3.0, 1.0]).unwrap(), 2.0);
        assert!(median(&mut []).is_err());
        assert!(median(&mut [0.0]).is_err());
        assert!(median(&mut [f64::NAN]).is_err());
    }
}
