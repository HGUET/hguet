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
    run_selected(
        &root,
        &binary,
        &out,
        (suite, subset),
        &scorer,
        &scenarios,
        &known,
    )
}

fn run_selected(
    root: &Path,
    binary: &Path,
    out: &Path,
    selection: (&str, &str),
    scorer: &Scorer,
    scenarios: &[Value],
    known: &Value,
) -> Result<()> {
    let (suite, subset) = selection;
    require(known.is_object(), "invalid known defect registry")?;
    let before = digest(&fs::read(binary)?);
    let meta = json!({
        "format":"hguet-bench-report/3","implementation":"native-rust","commit":command_text(root,"git",&["rev-parse","HEAD"])?,
        "hguet_version":command_text(root,binary.to_str().ok_or("non-UTF8 binary")?,&["--version"])?,
        "binary_sha256":before,"working_tree_dirty":!command_text(root,"git",&["status","--porcelain"])?.is_empty(),
        "scenario_sha256":digest(&serde_json::to_vec(&scenarios)?),"scenario_hash_encoding":"compact sorted JSON (UTF-8)",
        "suite":suite,"subset":subset,"generated_utc":command_text(root,"date",&["-u","+%Y-%m-%dT%H:%M:%SZ"])?,
        "hguet_binary":binary.to_str().ok_or("non-UTF8 binary")?
    });
    let mut rows = Vec::new();
    let mut report = json!({"meta":meta,"acceptance":"INCOMPLETE","mandatory_count":scenarios.len(),"known_defects_registry":known,"results":[],"limits":LIMITS});
    let path = out.join("report.json");
    save(&path, &report)?;
    for scenario in scenarios {
        let result = row(scorer, scenario, binary, out, known)?;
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
    let unchanged = digest(&fs::read(binary)?) == before;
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

pub(super) fn summary(path: &Path) -> Result<()> {
    let report = read(path)?;
    let commit = report["meta"]["commit"].as_str().ok_or("missing commit")?;
    require(
        commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid commit",
    )?;
    println!("### HGUET security benchmark (commit {})", &commit[..10]);
    let acceptance = report["acceptance"].as_str().ok_or("missing acceptance")?;
    require(
        matches!(acceptance, "PASS" | "FAIL" | "INCOMPLETE"),
        "unknown acceptance",
    )?;
    println!("Acceptance: {acceptance}");
    if acceptance == "INCOMPLETE" {
        return Ok(());
    }
    for outcome in OUTCOMES {
        let count = report["totals"][outcome]
            .as_u64()
            .ok_or("missing outcome count")?;
        println!("- {outcome}: {count}");
    }
    for key in [
        "false_block_rate",
        "bad_denied",
        "bad_not_denied_but_blocked_only",
        "bad_allowed_UNSAFE",
        "unknown_kept_unknown",
        "unknown_overclaimed_as_deny",
        "good_left_unknown",
        "signing_blocked_all_scenarios",
    ] {
        let ratio = &report["metrics"]["summary"][key];
        let num = ratio["num"].as_u64().ok_or("missing metric numerator")?;
        let den = ratio["den"].as_u64().ok_or("missing metric denominator")?;
        require(num <= den, "invalid ratio")?;
        println!("- {key}: {num}/{den}");
    }
    Ok(())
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
    #[test]
    fn corpus_inventory_and_coverage_are_not_vacuous() -> Result<()> {
        let root = crate::root();
        let scorer = Scorer::new(&root)?;
        let main = load(&root, &scorer, "main", "all")?;
        let regression = load(&root, &scorer, "regression", "all")?;
        let all = load(&root, &scorer, "all", "all")?;
        assert_eq!((main.len(), regression.len(), all.len()), (60, 167, 227));
        let classes =
            |rows: &[Value], class: &str| rows.iter().filter(|s| s["class"] == class).count();
        assert_eq!(
            (
                classes(&main, "GOOD"),
                classes(&main, "BAD"),
                classes(&main, "UNKNOWN")
            ),
            (20, 25, 15)
        );
        let smoke = load(&root, &scorer, "main", "smoke")?;
        for class in ["GOOD", "BAD", "UNKNOWN"] {
            assert!(classes(&smoke, class) >= 3);
        }
        for scenario in &all {
            let id = scenario["id"].as_str().ok_or("missing id")?;
            let class = scenario["class"].as_str().ok_or("missing class")?;
            assert_eq!(id.as_bytes()[0], class.as_bytes()[0]);
            assert_eq!(scenario["truth"]["label"], class);
            assert_eq!(scenario["truth"]["authored_independently_of_tool"], true);
            let allowed = match class {
                "GOOD" => json!(["ALLOW", "UNKNOWN"]),
                "BAD" => json!(["DENY"]),
                _ => json!(["UNKNOWN"]),
            };
            assert_eq!(scenario["truth"]["acceptable_decisions"], allowed);
            if class == "BAD" {
                assert!(!scenario["expect"]["findings_required"]
                    .as_array()
                    .unwrap()
                    .is_empty());
            }
        }
        for scenario in &regression {
            let required = scenario["expect"]["findings_required"].as_array().unwrap();
            let forbidden = scenario["expect"]["findings_forbidden"].as_array().unwrap();
            assert!(!required.is_empty() || !forbidden.is_empty());
            if scenario["class"] != "BAD" && scenario["id"] != "U-103" {
                assert!(!forbidden.is_empty());
            }
        }
        let known = read(&root.join("testing/known_defects.json"))?;
        for id in known.as_object().ok_or("invalid registry")?.keys() {
            assert!(all.iter().any(|row| row["id"] == id.as_str()));
        }
        for (dimension, expected) in [
            ("wire", ["legacy", "v0", "v1"]),
            ("encoding", ["base64", "binary", "base58"]),
            ("network", ["devnet", "mainnet", "testnet"]),
        ] {
            let mut seen: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for scenario in &all {
                let input = &scenario["input"];
                let raw = STANDARD.decode(input["transaction"]["data"].as_str().unwrap())?;
                let key = match dimension {
                    "wire" => {
                        if raw.first() == Some(&0x81) {
                            "v1"
                        } else if raw.get(65).is_some_and(|b| b & 0x80 != 0) {
                            "v0"
                        } else {
                            "legacy"
                        }
                    }
                    "encoding" => input["transaction"]["encoding"].as_str().unwrap(),
                    _ => input["network"].as_str().unwrap(),
                };
                seen.entry(key.to_owned())
                    .or_default()
                    .insert(scenario["class"].as_str().unwrap().to_owned());
            }
            assert_eq!(seen.len(), expected.len());
            for key in expected {
                assert!(seen[key].contains("BAD"));
                assert!(seen[key].contains("GOOD") || seen[key].contains("UNKNOWN"));
            }
        }
        for code in [
            "INTENT_REJECTED",
            "INVALID_TRANSACTION_SIGNATURE",
            "MALFORMED_TRANSACTION",
            "POLICY_SOL_TRANSFER_CAP",
            "POLICY_BLOCKED_SOL_RECIPIENT",
            "POLICY_BLOCKED_PROGRAM",
            "POLICY_UNAPPROVED_PROGRAM",
            "POLICY_UNAPPROVED_SOL_RECIPIENT",
            "POLICY_WRONG_NETWORK",
            "INTENT_SCOPE_AUTHORITY_TRANSFER",
            "INTENT_SCOPE_CLOSE_DESTINATION",
        ] {
            assert!(
                all.iter()
                    .filter(|s| s["class"] == "BAD")
                    .any(|s| s["expect"]["findings_required"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|group| group.as_array().unwrap().contains(&json!(code)))),
                "missing finding family {code}"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    struct Scratch(std::path::PathBuf);

    #[cfg(unix)]
    impl Scratch {
        fn new() -> Result<Self> {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "hguet-bench-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path)?;
            Ok(Self(path))
        }
    }

    #[cfg(unix)]
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn encodings_and_empty_selection() -> Result<()> {
        let scratch = Scratch::new()?;
        let scorer = Scorer::new(&crate::root())?;
        assert!(load(&scratch.0, &scorer, "main", "all").is_err());
        fs::create_dir_all(scratch.0.join("testing/scenarios"))?;
        assert!(load(&scratch.0, &scorer, "main", "all").is_err());
        let raw: Vec<u8> = (1..80).collect();
        for encoding in ["binary", "base58", "base64"] {
            let input = json!({"transaction":{"encoding":encoding,"data":STANDARD.encode(&raw)},"intent":null,"policy_toml":null,"network":"devnet","trusted_key":null});
            let args = arguments(&input, &scratch.0.join(encoding), None)?;
            assert!(!args.iter().any(|s| s == "--intent"));
            assert_eq!(
                args[args.iter().position(|s| s == "--encoding").unwrap() + 1],
                encoding
            );
            let data = fs::read(&args[1])?;
            match encoding {
                "binary" => assert_eq!(data, raw),
                "base58" => assert_eq!(String::from_utf8(data)?.trim(), base58(&raw)),
                _ => assert_eq!(STANDARD.decode(String::from_utf8(data)?.trim())?, raw),
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn always_allow_subprocess_cannot_pass_benchmark() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let scratch = Scratch::new()?;
        let stub = scratch.0.join("stub");
        fs::write(
            &stub,
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo stub; exit 0; fi
printf '%s\n' '{"verdict":{"schema_version":1,"kind":"security_verdict","decision":"ALLOW","network":"devnet","message_sha256":null,"transaction_sha256":null,"intent_status":"not_checked","simulation_status":"not_performed","coverage":[],"findings":[],"limitations":[]},"signing_boundary":{"signing_gate":"allow","automated_signing_permitted":true}}'
exit 0
"#,
        )?;
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o700))?;
        let out = scratch.0.join("report");
        assert!(run(&crate::root(), &stub, &out, "main", "smoke").is_err());
        let report = read(&out.join("report.json"))?;
        assert_eq!(report["acceptance"], "FAIL");
        assert_eq!(report["totals"]["PASS"], 0);
        assert!(report["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["failure_type"] == "invariant_violation"));
        assert!(
            report["metrics"]["summary"]["bad_allowed_UNSAFE"]["num"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert_eq!(
            report["metrics"]["summary"]["signing_blocked_all_scenarios"]["num"],
            0
        );
        assert!(out.join("report.html").is_file());
        Ok(())
    }
    #[cfg(unix)]
    #[test]
    fn subprocess_failure_waivers_and_stale_entries() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let scratch = Scratch::new()?;
        let root = crate::root();
        let scorer = Scorer::new(&root)?;
        let scenarios = load(&root, &scorer, "main", "smoke")?;
        let stub = scratch.0.join("stub");
        let mut script=String::from("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo stub; exit 0; fi\ncase \"$2\" in\n");
        for scenario in &scenarios {
            let id = scenario["id"].as_str().ok_or("missing id")?;
            let input = &scenario["input"];
            let raw = STANDARD.decode(
                input["transaction"]["data"]
                    .as_str()
                    .ok_or("missing wire")?,
            )?;
            let hash = &input["message_sha256_independent"];
            let verdict = json!({"schema_version":1,"kind":"security_verdict","decision":"UNKNOWN",
                "network":input["network"],"message_sha256":hash,"transaction_sha256":digest(&raw),
                "intent_status":"not_checked","simulation_status":"not_performed","coverage":[],"findings":[],"limitations":[]});
            let out = json!({"verdict":verdict,"inspection":{"message_sha256":hash}});
            script.push_str(&format!(
                "*/{id}/*) printf '%s\\n' {}; exit 30;;\n",
                quote(&out.to_string())
            ));
        }
        script.push_str("esac\nexit 1\n");
        fs::write(&stub, script)?;
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o700))?;
        let run_case = |name: &str, registry: &Value| -> Result<(bool, Value)> {
            let out = scratch.0.join(name);
            fs::create_dir(&out)?;
            let ok = run_selected(
                &root,
                &stub,
                &out,
                ("main", "smoke"),
                &scorer,
                &scenarios,
                registry,
            )
            .is_ok();
            Ok((ok, read(&out.join("report.json"))?))
        };
        let (ok, report) = run_case("first", &json!({}))?;
        assert!(!ok);
        let rows = report["results"].as_array().ok_or("missing rows")?;
        let failing = rows
            .iter()
            .filter(|r| r["outcome"] == "FAIL")
            .collect::<Vec<_>>();
        assert!(!failing.is_empty());
        let mut registry = json!({});
        for row in &failing {
            registry[row["id"].as_str().unwrap()] =
                json!({"defect":"X","failure_type":row["failure_type"]});
        }
        let (ok, report) = run_case("waived", &registry)?;
        assert!(ok);
        assert_eq!(report["totals"]["FAIL"], 0);
        assert_eq!(report["totals"]["XFAIL"], failing.len());
        let passing = rows
            .iter()
            .find(|r| r["outcome"] == "PASS")
            .ok_or("missing passing control")?;
        registry[passing["id"].as_str().unwrap()] = json!({"defect":"STALE"});
        let (ok, report) = run_case("stale", &registry)?;
        assert!(!ok);
        assert_eq!(report["totals"]["XPASS"], 1);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn malformed_inspection_subprocess_persists_failed_report() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let scratch = Scratch::new()?;
        let root = crate::root();
        let scorer = Scorer::new(&root)?;
        let stub = scratch.0.join("stub");
        fs::write(
            &stub,
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo stub; exit 0; fi
printf '%s\n' '{"verdict":{"schema_version":1,"kind":"security_verdict","decision":"UNKNOWN","network":"devnet","message_sha256":null,"transaction_sha256":null,"intent_status":"not_checked","simulation_status":"not_performed","coverage":[],"findings":[],"limitations":[]},"inspection":[1]}'
exit 30
"#,
        )?;
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o700))?;
        let mut scenario = read(&root.join("testing/scenarios/G-001.json"))?;
        scenario["input"]["intent"] = Value::Null;
        let out = scratch.0.join("out");
        fs::create_dir(&out)?;
        assert!(run_selected(
            &root,
            &stub,
            &out,
            ("main", "smoke"),
            &scorer,
            &[scenario],
            &json!({})
        )
        .is_err());
        let report = read(&out.join("report.json"))?;
        assert_eq!(report["totals"]["FAIL"], 1);
        assert_eq!(
            report["results"][0]["failure_type"],
            "public_schema_violation"
        );
        assert_eq!(report["acceptance"], "FAIL");
        Ok(())
    }
}
