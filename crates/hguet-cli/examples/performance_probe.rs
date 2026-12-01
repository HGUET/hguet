//! Offline release-profile microbenchmark. Not a shipping CLI command.
use base64::{engine::general_purpose::STANDARD, Engine};
use hguet::{authority, diff, flow, html, programs, report};
use hguet_core::{parse_transaction, sha256_hex};
use serde_json::json;
use std::hint::black_box;
use std::time::Instant;

fn measure<T, F: FnMut() -> T>(mut run: F, samples: usize, batch: usize) -> serde_json::Value {
    for _ in 0..200 {
        black_box(run());
    }
    let mut times = Vec::with_capacity(samples);
    for _ in 0..samples {
        let start = Instant::now();
        black_box(run());
        times.push(start.elapsed().as_nanos() as u64);
    }
    let start = Instant::now();
    for _ in 0..batch {
        black_box(run());
    }
    let batch_ns = start.elapsed().as_nanos() as u64;
    assert!(batch_ns > 0);
    json!({
        "samples_ns": times,
        "batch_operations": batch,
        "batch_ns": batch_ns,
        "warmup_operations": 200
    })
}

fn main() {
    if cfg!(debug_assertions) {
        eprintln!("use the release profile");
        std::process::exit(2);
    }
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 6, "OP INPUT_B64 AFTER_B64 SAMPLES BATCH");
    let op = args[1].as_str();
    let load = |path: &str| {
        STANDARD
            .decode(std::fs::read_to_string(path).unwrap().trim())
            .unwrap()
    };
    let input = load(&args[2]);
    let after = load(&args[3]);
    let samples: usize = args[4].parse().unwrap();
    let batch: usize = args[5].parse().unwrap();
    assert!((1..=100_000).contains(&samples));
    assert!((1..=1_000_000).contains(&batch));

    // Preflight semantic correctness is outside the measurement.
    let parsed = parse_transaction(&input).expect("valid fixture");
    let dossier = report::inspect(&input).unwrap();
    assert_eq!(dossier.message_sha256, parsed.message_sha256);
    assert_eq!(dossier.signing_authorization, "NOT_AUTHORIZED");
    assert!(!dossier.execution_proven);
    let comparison = diff::compare(&input, &after).unwrap();
    assert_eq!(comparison.signing_authorization, "NOT_AUTHORIZED");
    let rendered = html::render(&dossier).unwrap();
    assert!(rendered.starts_with("<!doctype html>"));
    assert!(rendered.contains("NOT_AUTHORIZED"));
    let wire = input.as_slice();
    let result = match op {
        "parse" => measure(
            || parse_transaction(black_box(wire)).unwrap(),
            samples,
            batch,
        ),
        "programs" => measure(
            || programs::inspect(black_box(wire)).unwrap(),
            samples,
            batch,
        ),
        "flow" => measure(|| flow::inspect(black_box(wire)).unwrap(), samples, batch),
        "authority" => measure(
            || authority::inspect(black_box(wire)).unwrap(),
            samples,
            batch,
        ),
        "diff" => measure(
            || diff::compare(black_box(wire), black_box(after.as_slice())).unwrap(),
            samples,
            batch,
        ),
        "report" => measure(|| report::inspect(black_box(wire)).unwrap(), samples, batch),
        "json" => measure(
            || serde_json::to_vec(black_box(&dossier)).unwrap(),
            samples,
            batch,
        ),
        "html" => measure(
            || html::render(black_box(&dossier)).unwrap(),
            samples,
            batch,
        ),
        "report-json" => measure(
            || serde_json::to_vec(&report::inspect(black_box(wire)).unwrap()).unwrap(),
            samples,
            batch,
        ),
        "report-html" => measure(
            || html::render(&report::inspect(black_box(wire)).unwrap()).unwrap(),
            samples,
            batch,
        ),
        _ => panic!("unknown operation"),
    };
    println!(
        "{}",
        json!({
            "operation": op,
            "input_sha256": sha256_hex(wire),
            "after_sha256": sha256_hex(&after),
            "input_bytes": wire.len(),
            "report_json_bytes": serde_json::to_vec(&dossier).unwrap().len(),
            "report_html_bytes": rendered.len(),
            "measurement": result
        })
    );
}
