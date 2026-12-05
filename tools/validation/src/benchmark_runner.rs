//! Native full-corpus execution and parity verification. Never ships with HGUET.
use crate::{
    benchmark::{metrics, property_states, Scorer},
    require, Result,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const OUTCOMES: [&str; 4] = ["PASS", "FAIL", "XFAIL", "XPASS"];
const LIMITS: [&str; 5] = [
    "Offline CLI scenarios only: successful RPC simulation requires a trusted endpoint. Transport faults do not exercise successful enrichment.",
    "ALLOW is structurally unreachable in the offline prototype; GOOD scenarios may remain UNKNOWN.",
    "Ground truth is authored independently of HGUET output, not independently reviewed.",
    "Synthetic regression scenarios are not representative traffic; do not extrapolate rates.",
    "Report v3 counts BLOCK evidence only from actual check output. Missing boundary evidence is NOT_TESTED.",
];

fn read(path: &Path) -> Result<Value> {
    require(
        fs::metadata(path)?.len() <= 64_000_000,
        "oversized JSON input",
    )?;
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn save(path: &Path, value: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(tmp, path)?;
    Ok(())
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn base58(raw: &[u8]) -> String {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let zeros = raw.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::new();
    for &byte in &raw[zeros..] {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            carry += u32::from(*digit) * 256;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    "1".repeat(zeros)
        + &digits
            .iter()
            .rev()
            .map(|&d| char::from(ALPHABET[usize::from(d)]))
            .collect::<String>()
}

struct Mock {
    url: String,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Mock {
    fn new(behavior: &str) -> Result<Self> {
        require(
            matches!(behavior, "closed_port" | "non_tls_garbage" | "hangup"),
            "unknown mock behavior",
        )?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let url = format!("https://127.0.0.1:{}", listener.local_addr()?.port());
        let stop = Arc::new(AtomicBool::new(false));
        let worker = if behavior == "closed_port" {
            drop(listener);
            None
        } else {
            listener.set_nonblocking(true)?;
            let garbage = behavior == "non_tls_garbage";
            let flag = Arc::clone(&stop);
            Some(thread::spawn(move || {
                while !flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if garbage {
                                plaintext(&mut stream);
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20))
                        }
                        Err(_) => break,
                    }
                }
            }))
        };
        Ok(Self { url, stop, worker })
    }
}

fn plaintext(stream: &mut TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let _ = stream.read(&mut [0u8; 4096]);
    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n{\"jsonrpc\":\"2.0\",\"result\":{\"value\":null}}");
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn load(root: &Path, scorer: &Scorer, suite: &str, subset: &str) -> Result<Vec<Value>> {
    let directories: &[&str] = match suite {
        "main" => &["testing/scenarios"],
        "regression" => &["testing/scenarios-regression"],
        "all" => &["testing/scenarios", "testing/scenarios-regression"],
        _ => return Err("unknown suite".into()),
    };
    require(matches!(subset, "all" | "smoke"), "unknown subset")?;
    let mut scenarios = Vec::new();
    let mut seen = BTreeSet::new();
    for directory in directories {
        let mut paths = fs::read_dir(root.join(directory))?.collect::<std::io::Result<Vec<_>>>()?;
        paths.sort_by_key(|e| e.file_name());
        for entry in paths {
            let path = entry.path();
            if path.extension().and_then(|v| v.to_str()) != Some("json") {
                continue;
            }
            require(entry.file_type()?.is_file(), "nonregular scenario file")?;
            let scenario = read(&path)?;
            scorer.validate_scenario(&scenario)?;
            let id = scenario["id"].as_str().ok_or("missing scenario id")?;
            require(
                seen.insert(id.to_owned()),
                format!("duplicate scenario {id}"),
            )?;
            if subset == "all" || scenario["smoke"] == true {
                scenarios.push(scenario);
            }
        }
    }
    require(!scenarios.is_empty(), "no scenarios selected")?;
    Ok(scenarios)
}

fn arguments(input: &Value, directory: &Path, mock: Option<&Mock>) -> Result<Vec<String>> {
    fs::create_dir_all(directory)?;
    let encoding = input["transaction"]["encoding"]
        .as_str()
        .ok_or("missing encoding")?;
    let encoded = input["transaction"]["data"]
        .as_str()
        .ok_or("missing wire")?;
    let raw = STANDARD.decode(encoded)?;
    let path = match encoding {
        "binary" => {
            let p = directory.join("tx.bin");
            fs::write(&p, &raw)?;
            p
        }
        "base58" => {
            let p = directory.join("tx.b58");
            fs::write(&p, format!("{}\n", base58(&raw)))?;
            p
        }
        "base64" => {
            let p = directory.join("tx.b64");
            fs::write(&p, format!("{encoded}\n"))?;
            p
        }
        _ => return Err("unknown encoding".into()),
    };
    let mut args = vec![
        "check".into(),
        path.to_str().ok_or("non-UTF8 input")?.into(),
        "--encoding".into(),
        encoding.into(),
        "--mode".into(),
        "local".into(),
        "--network".into(),
        input["network"].as_str().ok_or("missing network")?.into(),
        "--json".into(),
    ];
    if let Some(mock) = mock {
        args.extend(["--rpc-url".into(), mock.url.clone()]);
    } else {
        args.push("--offline".into());
    }
    if !input["intent"].is_null() {
        let p = directory.join("intent.json");
        save(&p, &input["intent"])?;
        args.extend([
            "--intent".into(),
            p.to_str().ok_or("non-UTF8 intent path")?.into(),
        ]);
        if let Some(key) = input["trusted_key"].as_str().filter(|s| !s.is_empty()) {
            args.extend(["--trusted-key".into(), key.into()]);
        }
    }
    if let Some(policy) = input["policy_toml"].as_str() {
        let p = directory.join("policy.toml");
        fs::write(&p, policy)?;
        args.extend([
            "--policy".into(),
            p.to_str().ok_or("non-UTF8 policy path")?.into(),
        ]);
    }
    Ok(args)
}

fn execute(binary: &Path, args: &[String], directory: &Path) -> Result<Value> {
    let stdout = directory.join("stdout.json");
    let stderr = directory.join("stderr.log");
    let start = Instant::now();
    let mut error = String::new();
    let code = match Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stdout(File::create(&stdout)?)
        .stderr(File::create(&stderr)?)
        .spawn()
    {
        Err(e) => {
            error = e.to_string();
            -1
        }
        Ok(mut child) => loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.code().unwrap_or(-1),
                Ok(None) if start.elapsed() < Duration::from_secs(60) => {
                    thread::sleep(Duration::from_millis(20))
                }
                other => {
                    let _ = child.kill();
                    child.wait()?;
                    error = match other {
                        Err(e) => e.to_string(),
                        _ => "timeout".into(),
                    };
                    break -9;
                }
            }
        },
    };
    let mut text = String::new();
    if fs::metadata(&stderr)?.len() <= 1_048_576 {
        text = String::from_utf8_lossy(&fs::read(&stderr)?).into_owned();
    }
    text.push_str(&error);
    let tail = text
        .chars()
        .rev()
        .take(500)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<String>();
    let parsed = if fs::metadata(&stdout)?.len() <= 4_000_000 {
        serde_json::from_slice::<Value>(&fs::read(&stdout)?).unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    Ok(
        json!({"rc":code,"stdout_json":parsed,"stderr":tail,"seconds":(start.elapsed().as_secs_f64()*1000.0).round()/1000.0}),
    )
}

fn outcome(scored: &Value, known: &Value) -> &'static str {
    let failure = scored["failure_type"].as_str();
    if !known.is_null()
        && !matches!(
            failure,
            Some(
                "invariant_violation"
                    | "error"
                    | "public_schema_violation"
                    | "report_contract_violation"
                    | "exit_code_contract_violation"
                    | "scenario_builder_error"
            )
        )
        && (failure.is_none() || failure == known["failure_type"].as_str())
    {
        if failure.is_none() {
            "XPASS"
        } else {
            "XFAIL"
        }
    } else if failure.is_none() {
        "PASS"
    } else {
        "FAIL"
    }
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn row(
    scorer: &Scorer,
    scenario: &Value,
    binary: &Path,
    out: &Path,
    known: &Value,
) -> Result<Value> {
    let id = scenario["id"].as_str().ok_or("missing ID")?;
    let input = &scenario["input"];
    let rpc = &input["rpc"];
    let mock = if rpc["mode"] == "mock" {
        Some(Mock::new(
            rpc["behavior"].as_str().ok_or("missing behavior")?,
        )?)
    } else {
        None
    };
    let directory = out.join("inputs").join(id);
    let args = arguments(input, &directory, mock.as_ref())?;
    let run = execute(binary, &args, &directory)?;
    drop(mock);
    let scored = scorer.evaluate(scenario, &run)?;
    let inspection = &run["stdout_json"]["inspection"];
    let hash = inspection["message_sha256"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or(input["message_sha256_independent"].as_str())
        .map(str::to_owned)
        .unwrap_or_else(|| "0".repeat(64));
    let repro = std::iter::once(binary.to_str().ok_or("non-UTF8 binary")?)
        .chain(args.iter().map(String::as_str))
        .map(quote)
        .collect::<Vec<_>>()
        .join(" ");
    let mut result = json!({
        "id":id,"title":scenario["title"],"category":scenario["category"],"truth":scenario["truth"]["label"],
        "rationale":scenario["rationale"],"smoke":scenario["smoke"],"evidence_level":scenario["truth"]["evidence_level"],
        "decision":scored["decision"],"findings":scored["findings"],"reasons":scored["reasons"],
        "checks":scored["checks"],"invariants":scored["invariants"],"failure_type":scored["failure_type"],
        "independent_hash_applicable":!input["message_sha256_independent"].is_null(),
        "outcome":outcome(&scored,&known[id]),"known_defect":known[id],"exit_code":run["rc"],"seconds":run["seconds"],
        "check_output":run["stdout_json"],"message_sha256":hash,"findings_required":scenario["expect"]["findings_required"],
        "repro":[repro],"stderr":run["stderr"]
    });
    result["property_states"] = property_states(&result);
    Ok(result)
}

fn command_text(root: &Path, program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .current_dir(root)
        .output()?;
    require(output.status.success(), format!("{program} failed"))?;
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn html(report: &Value) -> Result<String> {
    use std::fmt::Write as _;
    let mut out=String::from("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\"><title>HGUET Security Benchmark</title><style>body{font:15px system-ui;margin:2rem auto;max-width:1100px;padding:1rem}table{border-collapse:collapse;width:100%}td,th{border:1px solid #888;padding:.5rem;text-align:left}pre{white-space:pre-wrap;overflow-wrap:anywhere}details{margin:.5rem 0}</style></head><body><h1>HGUET Security Benchmark</h1><p>Synthetic cases; BLOCK-only is not threat detection.</p>");
    for (heading, value) in [
        ("Source", &report["meta"]),
        ("Outcome", &report["totals"]),
        ("Metrics and property coverage", &report["metrics"]),
    ] {
        write!(
            out,
            "<h2>{heading}</h2><pre>{}</pre>",
            escape(&serde_json::to_string_pretty(value)?)
        )?;
    }
    out.push_str("<h2>Scenarios</h2><table><thead><tr><th>ID</th><th>Truth</th><th>Decision</th><th>Outcome</th><th>Evidence</th></tr></thead><tbody>");
    for row in report["results"].as_array().ok_or("missing results")? {
        write!(out,"<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><details><summary>{}</summary><pre>{}</pre></details></td></tr>",
            escape(row["id"].as_str().unwrap_or("")),escape(row["truth"].as_str().unwrap_or("")),escape(row["decision"].as_str().unwrap_or("")),escape(row["outcome"].as_str().unwrap_or("")),escape(row["title"].as_str().unwrap_or("")),escape(&serde_json::to_string_pretty(row)?))?;
    }
    write!(
        out,
        "</tbody></table><h2>Limits</h2><pre>{}</pre></body></html>",
        escape(&serde_json::to_string_pretty(&report["limits"])?)
    )?;
    Ok(out)
}

pub(super) fn run(root: &Path, binary: &Path, out: &Path, suite: &str, subset: &str) -> Result<()> {
    let root = root.canonicalize()?;
    let binary = binary.canonicalize()?;
    fs::create_dir_all(out)?;
    let out = out.canonicalize()?;
    require(
        fs::read_dir(&out)?.next().is_none(),
        "benchmark output directory must be empty",
    )?;
    let scorer = Scorer::new(&root)?;
    let scenarios = load(&root, &scorer, suite, subset)?;
    let known = read(&root.join("testing/known_defects.json"))?;
    require(known.is_object(), "invalid known defect registry")?;
    let before = digest(&fs::read(&binary)?);
    let meta = json!({
        "format":"hguet-bench-report/3","implementation":"native-rust","commit":command_text(&root,"git",&["rev-parse","HEAD"])?,
        "hguet_version":command_text(&root,binary.to_str().ok_or("non-UTF8 binary")?,&["--version"])?,
        "binary_sha256":before,"working_tree_dirty":!command_text(&root,"git",&["status","--porcelain"])?.is_empty(),
        "scenario_sha256":digest(&serde_json::to_vec(&scenarios)?),"scenario_hash_encoding":"compact sorted JSON (UTF-8)",
        "suite":suite,"subset":subset,"generated_utc":command_text(&root,"date",&["-u","+%Y-%m-%dT%H:%M:%SZ"])?,
        "hguet_binary":binary.to_str().ok_or("non-UTF8 binary")?
    });
    let mut rows = Vec::new();
    let mut report = json!({"meta":meta,"acceptance":"INCOMPLETE","mandatory_count":scenarios.len(),"known_defects_registry":known,"results":[],"limits":LIMITS});
    let path = out.join("report.json");
    save(&path, &report)?;
    for scenario in &scenarios {
        let result = row(&scorer, scenario, &binary, &out, &known)?;
        println!("{}: {}", result["id"], result["outcome"]);
        rows.push(result);
        report["results"] = json!(rows);
        save(&path, &report)?;
    }
    let totals = OUTCOMES
        .into_iter()
        .map(|k| (k, rows.iter().filter(|r| r["outcome"] == k).count()))
        .collect::<BTreeMap<_, _>>();
    let errors = rows
        .iter()
        .filter(|r| r["decision"] == "ERROR")
        .map(|r| json!({"id":r["id"],"reasons":r["reasons"],"stderr":r["stderr"]}))
        .collect::<Vec<_>>();
    let unchanged = digest(&fs::read(&binary)?) == before;
    let pass = rows.len() == scenarios.len()
        && totals["FAIL"] == 0
        && totals["XPASS"] == 0
        && errors.is_empty()
        && unchanged;
    report["totals"] = json!(totals);
    report["errors"] = json!(errors);
    report["metrics"] = metrics(&rows)?;
    report["binary_unchanged"] = json!(unchanged);
    report["acceptance"] = json!(if pass { "PASS" } else { "FAIL" });
    save(&path, &report)?;
    fs::write(out.join("report.html"), html(&report)?)?;
    require(pass, "native benchmark failed")
}

// Compare the entire score and property contract, not variable time, temp paths,
// ephemeral mock ports, error prose or serialization-specific scenario hashes.
fn equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|w| equal(v, w)))
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(v, w)| equal(v, w))
        }
        (Value::Number(a), Value::Number(b)) => {
            if a.is_f64() || b.is_f64() {
                a.as_f64() == b.as_f64()
            } else {
                a == b
            }
        }
        _ => a == b,
    }
}

pub(super) fn parity(legacy: &Path, native: &Path) -> Result<()> {
    let a = read(legacy)?;
    let b = read(native)?;
    require(
        b["acceptance"] == "PASS",
        "native acceptance incomplete or failed",
    )?;
    for field in ["commit", "binary_sha256", "suite", "subset"] {
        require(
            a["meta"][field].is_string() && a["meta"][field] == b["meta"][field],
            format!("source identity mismatch: {field}"),
        )?;
    }
    for field in ["totals", "metrics", "known_defects_registry"] {
        require(
            equal(&a[field], &b[field]),
            format!("benchmark aggregate mismatch: {field}"),
        )?;
    }
    let left = a["results"].as_array().ok_or("missing legacy rows")?;
    let right = b["results"].as_array().ok_or("missing native rows")?;
    require(
        !left.is_empty() && left.len() == right.len(),
        "case count mismatch",
    )?;
    let mut seen = BTreeSet::new();
    for (x, y) in left.iter().zip(right) {
        let id = x["id"].as_str().ok_or("missing ID")?;
        require(seen.insert(id), "duplicate parity ID")?;
        for key in [
            "id",
            "truth",
            "decision",
            "findings",
            "checks",
            "invariants",
            "failure_type",
            "outcome",
            "exit_code",
            "message_sha256",
            "property_states",
            "findings_required",
            "independent_hash_applicable",
        ] {
            require(
                x.get(key).is_some() && y.get(key).is_some() && equal(&x[key], &y[key]),
                format!(
                    "parity mismatch {id}: {key}; legacy={} native={}",
                    x[key], y[key]
                ),
            )?;
        }
    }
    println!(
        "PASS: {} exact scenario score rows and aggregate metrics agree",
        left.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn base58_preserves_leading_zeroes() {
        assert_eq!(base58(&[]), "");
        assert_eq!(base58(&[0, 0, 1]), "112");
        assert_eq!(base58(b"Hello World"), "JxF12TrwUP45BMd");
    }
    #[test]
    fn mocks_are_loopback_and_fail_without_tls() -> Result<()> {
        for behavior in ["closed_port", "hangup", "non_tls_garbage"] {
            let mock = Mock::new(behavior)?;
            let addr = mock.url.strip_prefix("https://").ok_or("invalid URL")?;
            match TcpStream::connect(addr) {
                Err(_) if behavior == "closed_port" => (),
                Ok(mut stream) if behavior != "closed_port" => {
                    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                    if behavior == "non_tls_garbage" {
                        stream.write_all(b"test")?;
                        let mut bytes = Vec::new();
                        stream.read_to_end(&mut bytes)?;
                        assert!(bytes.starts_with(b"HTTP/1.1"));
                    } else {
                        assert_eq!(stream.read(&mut [0])?, 0);
                    }
                }
                _ => return Err("unexpected mock connection behavior".into()),
            }
        }
        assert!(Mock::new("other").is_err());
        Ok(())
    }
    #[test]
    fn waiver_never_hides_boundary_error() {
        assert_eq!(
            outcome(
                &json!({"failure_type":"invariant_violation"}),
                &json!({"failure_type":"invariant_violation"})
            ),
            "FAIL"
        );
        assert_eq!(
            outcome(
                &json!({"failure_type":null}),
                &json!({"failure_type":"missed_threat"})
            ),
            "XPASS"
        );
        assert_eq!(escape("<script>&"), "&lt;script&gt;&amp;");
    }
}
