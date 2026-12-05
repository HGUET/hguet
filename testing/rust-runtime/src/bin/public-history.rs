//! Independent, fixed public read-only smoke. This binary is never shipped.
//! No keys, arbitrary endpoint, broadcast or production HGUET library imports.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use solana_transaction::versioned::VersionedTransaction;
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const ENDPOINT: &str = "https://api.devnet.solana.com";
const MAX_RESPONSE: usize = 1_048_576;
const FIXTURE: &str = include_str!("../../../history/solana-docs-devnet-legacy.json");

fn require(ok: bool, message: impl Into<String>) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(message.into().into())
    }
}

fn digest(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}

fn save(path: &Path, value: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    let temp = path.with_extension("json.tmp");
    fs::write(&temp, bytes)?;
    fs::rename(temp, path)?;
    Ok(())
}

#[derive(Debug)]
enum RpcError {
    Unavailable(String),
    Invalid(String),
}

fn decode_response(bytes: &[u8]) -> std::result::Result<Value, RpcError> {
    if bytes.len() > MAX_RESPONSE {
        return Err(RpcError::Invalid("oversized RPC response".into()));
    }
    let obj: Value = serde_json::from_slice(bytes).map_err(|e| RpcError::Invalid(e.to_string()))?;
    if obj["jsonrpc"] != "2.0"
        || obj["id"] != 1
        || obj.get("error").is_some()
        || obj.get("result").is_none()
    {
        return Err(RpcError::Invalid("invalid or rejected RPC envelope".into()));
    }
    Ok(obj["result"].clone())
}

// curl is an independent HTTPS transport; its config, redirect and protocol
// controls are explicit. Only the two fixed read-only methods are admitted.
fn rpc(method: &str, params: Value) -> std::result::Result<Value, RpcError> {
    if !matches!(method, "getGenesisHash" | "getTransaction") {
        return Err(RpcError::Invalid("read-only methods only".into()));
    }
    let body = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
    let output = Command::new("curl")
        .args([
            "--disable",
            "--silent",
            "--show-error",
            "--proto",
            "=https",
            "--max-redirs",
            "0",
            "--connect-timeout",
            "10",
            "--max-time",
            "20",
            "--max-filesize",
            "1048576",
            "--noproxy",
            "*",
            "--header",
            "Content-Type: application/json",
            "--data-binary",
            &body,
            "--write-out",
            "\n%{http_code}",
            ENDPOINT,
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| RpcError::Invalid(format!("curl launch: {e}")))?;
    if !output.status.success() {
        let detail = format!("curl exit {}", output.status);
        return Err(
            if matches!(output.status.code(), Some(5 | 6 | 7 | 28 | 52 | 55 | 56)) {
                RpcError::Unavailable(detail)
            } else {
                RpcError::Invalid(detail)
            },
        );
    }
    let split = output
        .stdout
        .iter()
        .rposition(|b| *b == b'\n')
        .ok_or_else(|| RpcError::Invalid("missing HTTP status".into()))?;
    let body = &output.stdout[..split];
    let status = &output.stdout[split + 1..];
    if status != b"200" {
        let detail = format!("HTTP {}", String::from_utf8_lossy(status));
        return Err(if status == b"429" || status.starts_with(b"5") {
            RpcError::Unavailable(detail)
        } else {
            RpcError::Invalid(detail)
        });
    }
    decode_response(body)
}

fn exact_field(value: &Value, pointer: &str, expected: &Value) -> Result<()> {
    require(
        value.pointer(pointer) == Some(expected),
        format!("mismatch at {pointer}"),
    )
}

fn validate_fixture(fixture: &Value, provider: &Value, record: &mut Value) -> Result<()> {
    let encoded = provider["transaction"][0]
        .as_str()
        .ok_or("missing original wire")?;
    require(provider["transaction"][1] == "base64", "wrong encoding")?;
    let raw = STANDARD.decode(encoded)?;
    require(STANDARD.encode(&raw) == encoded, "noncanonical base64")?;
    let tx: VersionedTransaction = wincode::deserialize(&raw)?;
    require(wincode::serialize(&tx)? == raw, "SDK roundtrip mismatch")?;
    let count = usize::from(tx.message.header().num_required_signatures);
    require(
        count > 0 && tx.signatures.len() == count,
        "invalid signature count",
    )?;
    let first = tx
        .signatures
        .first()
        .ok_or("missing signature")?
        .to_string();
    require(fixture["signature"] == first, "first signature mismatch")?;
    tx.verify_and_hash_message()?;
    exact_field(fixture, "/wire_sha256", &json!(digest(&raw)))?;
    exact_field(
        fixture,
        "/message_sha256",
        &json!(digest(&wincode::serialize(&tx.message)?)),
    )?;
    for pointer in [
        "/slot",
        "/version",
        "/meta/err",
        "/meta/fee",
        "/meta/preBalances",
        "/meta/postBalances",
    ] {
        let published = fixture["result"]
            .pointer(pointer)
            .ok_or("missing fixture field")?;
        if provider.pointer(pointer) != Some(published) {
            record["metadata_mismatch"] = json!({
                "field":pointer,"published":published,"provider":provider.pointer(pointer)
            });
            return Err(format!("published example mismatch at {pointer}").into());
        }
    }
    record["sdk_and_published_example"] = json!("PASS");
    Ok(())
}

fn deltas(provider: &Value) -> Result<BTreeMap<usize, i128>> {
    let pre = provider["meta"]["preBalances"]
        .as_array()
        .ok_or("missing preBalances")?;
    let post = provider["meta"]["postBalances"]
        .as_array()
        .ok_or("missing postBalances")?;
    require(pre.len() == post.len(), "unbalanced metadata vectors")?;
    let mut out = BTreeMap::new();
    for (index, (a, b)) in pre.iter().zip(post).enumerate() {
        let before = i128::from(a.as_u64().ok_or("invalid pre balance")?);
        let after = i128::from(b.as_u64().ok_or("invalid post balance")?);
        if before != after {
            out.insert(index, after - before);
        }
    }
    Ok(out)
}

fn compare_audit(fixture: &Value, provider: &Value, genesis: &Value, report: &Value) -> Result<()> {
    for (pointer, expected) in [
        ("/status", json!("FOUND_SIGNATURE_VERIFIED")),
        ("/verified_genesis_hash", genesis.clone()),
        ("/signatures_verified", json!(true)),
        ("/execution_proven", json!(false)),
        ("/signing_authorization", json!("NOT_AUTHORIZED")),
        ("/wire/message_sha256", fixture["message_sha256"].clone()),
        ("/historical/slot", provider["slot"].clone()),
        (
            "/historical/reported_fee_lamports",
            json!(provider["meta"]["fee"]
                .as_u64()
                .ok_or("invalid fee")?
                .to_string()),
        ),
    ] {
        exact_field(report, pointer, &expected)?;
    }
    let rows = report["historical"]["effects"]["lamport_deltas"]
        .as_array()
        .ok_or("missing audit deltas")?;
    let mut actual = BTreeMap::new();
    for row in rows {
        let index = usize::try_from(row["account_index"].as_u64().ok_or("invalid index")?)?;
        let delta: i128 = row["delta_lamports"]
            .as_str()
            .ok_or("invalid delta")?
            .parse()?;
        require(
            actual.insert(index, delta).is_none(),
            "duplicate balance delta",
        )?;
    }
    require(actual == deltas(provider)?, "exact lamport delta mismatch")
}

fn unavailable_cli(code: i32, report: &Value) -> bool {
    code == 30
        && matches!(
            report["status"].as_str(),
            Some("NOT_FOUND_AT_REQUESTED_COMMITMENT" | "RPC_UNAVAILABLE")
        )
        && !matches!(
            report["rpc_error"].as_str(),
            Some("RPC_RESPONSE_INVALID" | "RPC_GENESIS_MISMATCH")
        )
}

fn run(
    binary: &Path,
    validator: &Path,
    out: &Path,
    fixture: &Value,
    record: &mut Value,
) -> Result<i32> {
    let signature = fixture["signature"]
        .as_str()
        .ok_or("missing fixture signature")?;
    let fetch = (|| {
        let genesis = rpc("getGenesisHash", json!([]))?;
        let provider = rpc(
            "getTransaction",
            json!([signature, {
                "encoding":"base64","commitment":"finalized","maxSupportedTransactionVersion":1
            }]),
        )?;
        Ok::<_, RpcError>((genesis, provider))
    })();
    let (genesis, provider) = match fetch {
        Ok(values) => values,
        Err(RpcError::Unavailable(reason)) => {
            record["acceptance"] = json!("UNAVAILABLE");
            record["reason"] = json!(reason);
            return Ok(2);
        }
        Err(RpcError::Invalid(reason)) => return Err(reason.into()),
    };
    require(
        genesis.as_str().is_some_and(|s| !s.is_empty()),
        "invalid genesis",
    )?;
    record["provider_genesis"] = genesis.clone();
    if provider.is_null() {
        record["acceptance"] = json!("UNAVAILABLE");
        record["reason"] = json!("provider returned null at finalized commitment");
        return Ok(2);
    }
    save(&out.join("provider.json"), &provider)?;
    validate_fixture(fixture, &provider, record)?;
    let output = Command::new("timeout")
        .args(["--kill-after=2s", "60s"])
        .arg(binary)
        .args([
            "audit",
            signature,
            "--network",
            "devnet",
            "--rpc-url",
            ENDPOINT,
        ])
        .stdin(Stdio::null())
        .output()?;
    let code = output.status.code().ok_or("CLI terminated")?;
    record["cli_exit_code"] = json!(code);
    require(output.stdout.len() <= 4_000_000, "oversized audit report")?;
    let report: Value = serde_json::from_slice(&output.stdout)?;
    let path = out.join("audit.json");
    save(&path, &report)?;
    let checked = Command::new("timeout")
        .args(["--kill-after=2s", "20s"])
        .arg(validator)
        .args(["preview-report", "audit"])
        .arg(&path)
        .output()?;
    require(checked.status.success(), "audit schema validation failed")?;
    if unavailable_cli(code, &report) {
        record["acceptance"] = json!("UNAVAILABLE");
        record["reason"] = json!(report["rpc_error"]
            .as_str()
            .or_else(|| report["status"].as_str()));
        return Ok(2);
    }
    require(code == 0, format!("unexpected CLI exit {code}"))?;
    compare_audit(fixture, &provider, &genesis, &report)?;
    record["acceptance"] = json!("PASS");
    Ok(0)
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [binary, validator, out] = args.as_slice() else {
        return Err("usage: public-history HGUET VALIDATOR EVIDENCE_DIR".into());
    };
    let binary = Path::new(binary).canonicalize()?;
    let validator = Path::new(validator).canonicalize()?;
    let out = Path::new(out);
    fs::create_dir_all(out)?;
    let out = out.canonicalize()?;
    let fixture: Value = serde_json::from_str(FIXTURE)?;
    let mut record = json!({
        "source":fixture["source"],"signature":fixture["signature"],
        "network":"devnet","endpoint":ENDPOINT,"commitment":"finalized",
        "acceptance":"INCOMPLETE","independent_ledger_proof":false,
        "binary_sha256":digest(&fs::read(&binary)?),
        "validator_sha256":digest(&fs::read(&validator)?)
    });
    let path = out.join("result.json");
    save(&path, &record)?;
    let code = match run(&binary, &validator, &out, &fixture, &mut record) {
        Ok(code) => code,
        Err(error) => {
            record["acceptance"] = json!("FAIL");
            record["reason"] = json!(error.to_string());
            1
        }
    };
    save(&path, &record)?;
    println!("{}", serde_json::to_string_pretty(&record)?);
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_wire_verifies_and_large_balances_are_exact() -> Result<()> {
        let fixture: Value = serde_json::from_str(FIXTURE)?;
        let mut record = json!({});
        validate_fixture(&fixture, &fixture["result"], &mut record)?;
        assert_eq!(record["sdk_and_published_example"], "PASS");
        assert_eq!(
            deltas(&fixture["result"])?,
            BTreeMap::from([(0, -1_000_005_000), (1, 1_000_000_000)])
        );
        let mut changed = fixture["result"].clone();
        changed["meta"]["preBalances"][0] = json!(13_086_426_097_436_980u64);
        assert!(validate_fixture(&fixture, &changed, &mut record).is_err());
        let mut raw = STANDARD.decode(fixture["result"]["transaction"][0].as_str().unwrap())?;
        raw[1] ^= 1;
        changed = fixture["result"].clone();
        changed["transaction"][0] = json!(STANDARD.encode(raw));
        assert!(validate_fixture(&fixture, &changed, &mut record).is_err());
        Ok(())
    }

    #[test]
    fn bad_rpc_and_mismatch_never_count_as_unavailable() {
        assert!(
            decode_response(br#"{"jsonrpc":"2.0","id":1,"result":null}"#)
                .unwrap()
                .is_null()
        );
        for body in [
            br#"{"jsonrpc":"2.0","id":2,"result":null}"#.as_slice(),
            br#"{"jsonrpc":"2.0","id":1,"error":{},"result":null}"#,
            b"not-json",
        ] {
            assert!(matches!(decode_response(body), Err(RpcError::Invalid(_))));
        }
        assert!(matches!(
            rpc("sendTransaction", json!([])),
            Err(RpcError::Invalid(_))
        ));
        assert!(!unavailable_cli(
            30,
            &json!({"status":"RPC_UNAVAILABLE","rpc_error":"RPC_GENESIS_MISMATCH"})
        ));
        assert!(unavailable_cli(
            30,
            &json!({"status":"RPC_UNAVAILABLE","rpc_error":"TIMEOUT"})
        ));
    }
}
