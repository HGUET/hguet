//! Independent real Agave 2.3.13 legacy/v0 comparison. Test-only executable.
//! All local submission is confined to a fresh loopback-only network namespace.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_address_lookup_table_interface::instruction::{
    create_lookup_table, extend_lookup_table,
};
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_message::{v0, AddressLookupTableAccount, Message, VersionedMessage};
use solana_signer::Signer;
use solana_system_interface::instruction::transfer;
use solana_transaction::versioned::VersionedTransaction;
use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, File};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const ENDPOINT: &str = "http://127.0.0.1:8899";
const MAX_RESPONSE: usize = 1_048_576;
const CASES: [&str; 3] = ["legacy_transfer", "legacy_rollback", "v0_lookup_transfer"];
const METHODS: &[&str] = &[
    "getHealth",
    "getGenesisHash",
    "getVersion",
    "getLatestBlockhash",
    "getSignatureStatuses",
    "getTransaction",
    "getBalance",
    "getSlot",
    "getAccountInfo",
    "requestAirdrop",
    "sendTransaction",
];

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

fn eq(value: &Value, pointer: &str, expected: Value) -> Result<()> {
    require(
        value.pointer(pointer) == Some(&expected),
        format!(
            "mismatch at {pointer}: expected {expected}, got {:?}",
            value.pointer(pointer)
        ),
    )
}

fn save(path: &Path, value: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(tmp, path)?;
    Ok(())
}

fn interfaces(network: &str) -> Result<Vec<String>> {
    let mut names = network
        .lines()
        .skip(2)
        .map(|row| {
            row.split_once(':')
                .map(|(name, _)| name.trim().to_owned())
                .ok_or("invalid interface inventory")
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    names.sort();
    Ok(names)
}

struct LocalRpc {
    namespace: PathBuf,
}

impl LocalRpc {
    fn new(parent: &str, record: &mut Value) -> Result<Self> {
        let namespace = fs::read_link("/proc/self/ns/net")?;
        let names = interfaces(&fs::read_to_string("/proc/net/dev")?)?;
        record["isolation"] = json!({
            "interfaces":names,"network_namespace":namespace.to_string_lossy(),
            "parent_namespace":parent
        });
        require(
            namespace.to_string_lossy() != parent && names == ["lo"],
            "isolated loopback namespace required",
        )?;
        Ok(Self { namespace })
    }

    fn call(&self, method: &str, params: Value) -> Result<Value> {
        require(METHODS.contains(&method), "unexpected RPC method")?;
        require(
            fs::read_link("/proc/self/ns/net")? == self.namespace
                && interfaces(&fs::read_to_string("/proc/net/dev")?)? == ["lo"],
            "network isolation changed",
        )?;
        let request = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
        let output = Command::new("curl")
            .args([
                "--disable",
                "--silent",
                "--show-error",
                "--proto",
                "=http",
                "--max-redirs",
                "0",
                "--noproxy",
                "*",
                "--connect-timeout",
                "3",
                "--max-time",
                "5",
                "--max-filesize",
                "1048576",
                "--header",
                "Content-Type: application/json",
                "--data-binary",
                &request,
                "--write-out",
                "\n%{http_code}",
                ENDPOINT,
            ])
            .stdin(Stdio::null())
            .output()?;
        require(
            output.status.success(),
            format!("local RPC transport failed: {}", output.status),
        )?;
        let split = output
            .stdout
            .iter()
            .rposition(|b| *b == b'\n')
            .ok_or("missing HTTP status")?;
        require(
            &output.stdout[split + 1..] == b"200" && split <= MAX_RESPONSE,
            "unexpected HTTP status or response size",
        )?;
        decode(&output.stdout[..split])
    }

    fn finalized(&self, signature: &str) -> Result<Value> {
        wait(100, || {
            let response = self.call(
                "getSignatureStatuses",
                json!([[signature], {"searchTransactionHistory":true}]),
            )?;
            let status = &response["value"][0];
            Ok((status["confirmationStatus"] == "finalized").then(|| status.clone()))
        })
    }

    fn balance(&self, key: Address) -> Result<u64> {
        self.call(
            "getBalance",
            json!([key.to_string(), {"commitment":"finalized"}]),
        )?["value"]
            .as_u64()
            .ok_or_else(|| "invalid balance".into())
    }

    fn blockhash(&self) -> Result<Hash> {
        Ok(
            self.call("getLatestBlockhash", json!([{"commitment":"confirmed"}]))?["value"]
                ["blockhash"]
                .as_str()
                .ok_or("missing blockhash")?
                .parse()?,
        )
    }

    fn submit(&self, tx: &VersionedTransaction, expected_error: &Value) -> Result<String> {
        let raw = wincode::serialize(tx)?;
        let signature = tx
            .signatures
            .first()
            .ok_or("missing signature")?
            .to_string();
        let response = self.call(
            "sendTransaction",
            json!([STANDARD.encode(raw), {
                "encoding":"base64","skipPreflight":!expected_error.is_null(),
                "preflightCommitment":"confirmed","maxRetries":5
            }]),
        )?;
        require(response == signature, "returned signature mismatch")?;
        let status = self.finalized(&signature)?;
        eq(&status, "/err", expected_error.clone())?;
        Ok(signature)
    }

    fn history(&self, signature: &str) -> Result<Value> {
        wait(100, || {
            let result = self.call(
                "getTransaction",
                json!([signature, {
                    "encoding":"base64","commitment":"finalized","maxSupportedTransactionVersion":0
                }]),
            )?;
            Ok((!result.is_null()).then_some(result))
        })
    }

    fn slot(&self, commitment: &str) -> Result<u64> {
        self.call("getSlot", json!([{"commitment":commitment}]))?
            .as_u64()
            .ok_or_else(|| "invalid slot".into())
    }
}

fn decode(bytes: &[u8]) -> Result<Value> {
    require(bytes.len() <= MAX_RESPONSE, "oversized local RPC")?;
    let payload: Value = serde_json::from_slice(bytes)?;
    require(
        payload["jsonrpc"] == "2.0"
            && payload["id"] == 1
            && payload.get("error").is_none()
            && payload.get("result").is_some(),
        "invalid RPC envelope",
    )?;
    Ok(payload["result"].clone())
}

fn wait<T>(seconds: u64, mut poll: impl FnMut() -> Result<Option<T>>) -> Result<T> {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < deadline {
        if let Some(value) = poll()? {
            return Ok(value);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err("validator condition not reached".into())
}

struct Validator {
    child: Child,
}

impl Validator {
    fn start(binary: &Path, out: &Path, home: &Path) -> Result<Self> {
        fs::create_dir(home)?;
        let log = File::create(out.join("validator.log"))?;
        let child = Command::new(binary)
            .arg("--reset")
            .arg("--ledger")
            .arg(home.join("ledger"))
            .args(["--bind-address", "127.0.0.1", "--rpc-port", "8899"])
            .env("HOME", home)
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .process_group(0)
            .spawn()?;
        Ok(Self { child })
    }

    fn ready(&mut self, rpc: &LocalRpc) -> Result<()> {
        wait(120, || {
            require(
                self.child.try_wait()?.is_none(),
                "validator exited before readiness",
            )?;
            Ok(rpc
                .call("getHealth", json!([]))
                .ok()
                .filter(|v| v == "ok")
                .map(|_| ()))
        })
    }
}

impl Drop for Validator {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let group = format!("-{}", self.child.id());
            let _ = Command::new("kill").args(["-TERM", "--", &group]).status();
            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline {
                if matches!(self.child.try_wait(), Ok(Some(_))) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = Command::new("kill").args(["-KILL", "--", &group]).status();
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn invoke(binary: &Path, args: &[&str], bytes: &[u8]) -> Result<Value> {
    let mut input = tempfile::tempfile()?;
    use std::io::{Seek, SeekFrom, Write};
    input.write_all(bytes)?;
    input.seek(SeekFrom::Start(0))?;
    let output = Command::new("timeout")
        .args(["--kill-after=2s", "20s"])
        .arg(binary)
        .args(args)
        .stdin(Stdio::from(input))
        .output()?;
    require(
        output.status.success(),
        format!("CLI failed: {}", String::from_utf8_lossy(&output.stderr)),
    )?;
    require(output.stdout.len() <= 4_000_000, "oversized CLI response")?;
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn balance_rows(provider: &Value) -> Result<BTreeMap<usize, (String, String, String)>> {
    let pre = provider["meta"]["preBalances"]
        .as_array()
        .ok_or("missing pre balances")?;
    let post = provider["meta"]["postBalances"]
        .as_array()
        .ok_or("missing post balances")?;
    require(pre.len() == post.len(), "unbalanced metadata vectors")?;
    let mut rows = BTreeMap::new();
    for (i, (a, b)) in pre.iter().zip(post).enumerate() {
        let before = a.as_u64().ok_or("invalid pre balance")?;
        let after = b.as_u64().ok_or("invalid post balance")?;
        if before != after {
            rows.insert(
                i,
                (
                    before.to_string(),
                    after.to_string(),
                    (i128::from(after) - i128::from(before)).to_string(),
                ),
            );
        }
    }
    Ok(rows)
}

fn replay_rows(hist: &Value) -> Result<BTreeMap<usize, (String, String, String)>> {
    let mut rows = BTreeMap::new();
    for row in hist["effects"]["lamport_deltas"]
        .as_array()
        .ok_or("missing replay balances")?
    {
        let index = usize::try_from(row["account_index"].as_u64().ok_or("invalid index")?)?;
        let field = |key: &str| -> Result<String> {
            Ok(row[key].as_str().ok_or("invalid balance field")?.to_owned())
        };
        let triple = (
            field("before_lamports")?,
            field("after_lamports")?,
            field("delta_lamports")?,
        );
        require(
            rows.insert(index, triple).is_none(),
            "duplicate balance row",
        )?;
    }
    Ok(rows)
}

struct Fixture<'a> {
    rpc: &'a LocalRpc,
    payer: Keypair,
    receiver: Keypair,
    binary: &'a Path,
    replay: &'a Path,
    out: &'a Path,
}

struct Case {
    name: &'static str,
    declared: u64,
    delta: u64,
    error: Value,
    lookup: bool,
}

impl Fixture<'_> {
    fn fund(&self) -> Result<()> {
        for (key, amount) in [
            (self.payer.pubkey(), 1_000_000_000u64),
            (self.receiver.pubkey(), 1_000_000),
        ] {
            let sig = self
                .rpc
                .call("requestAirdrop", json!([key.to_string(), amount]))?;
            let status = self
                .rpc
                .finalized(sig.as_str().ok_or("missing airdrop signature")?)?;
            eq(&status, "/err", Value::Null)?;
        }
        Ok(())
    }

    fn transfer(&self, amount: u64) -> Instruction {
        transfer(&self.payer.pubkey(), &self.receiver.pubkey(), amount)
    }

    fn legacy(&self, instructions: &[Instruction]) -> Result<VersionedTransaction> {
        let message = Message::new_with_blockhash(
            instructions,
            Some(&self.payer.pubkey()),
            &self.rpc.blockhash()?,
        );
        Ok(VersionedTransaction::try_new(
            VersionedMessage::Legacy(message),
            &[&self.payer],
        )?)
    }

    fn run_case(&self, case: &Case, tx: VersionedTransaction) -> Result<Value> {
        let raw = wincode::serialize(&tx)?;
        let before = self.rpc.balance(self.receiver.pubkey())?;
        let report = invoke(self.binary, &["report", "-", "--offline"], &raw)?;
        for (pointer, value) in [
            ("/signing_authorization", json!("NOT_AUTHORIZED")),
            ("/execution_proven", json!(false)),
            (
                "/wire/asset_totals/0/declared_debit_raw",
                json!(case.declared.to_string()),
            ),
            (
                "/message_sha256",
                json!(digest(&wincode::serialize(&tx.message)?)),
            ),
        ] {
            eq(&report, pointer, value)?;
        }
        let signature = self.rpc.submit(&tx, &case.error)?;
        let after = self.rpc.balance(self.receiver.pubkey())?;
        require(
            after.checked_sub(before) == Some(case.delta),
            "incorrect actual recipient delta",
        )?;
        let response = self.rpc.history(&signature)?;
        save(
            &self.out.join(format!("{}-provider.json", case.name)),
            &response,
        )?;
        eq(&response, "/meta/err", case.error.clone())?;
        let encoded = response["transaction"][0]
            .as_str()
            .ok_or("missing provider wire")?;
        let decoded = STANDARD.decode(encoded)?;
        require(
            STANDARD.encode(&decoded) == encoded && decoded == raw,
            "provider wire differs",
        )?;
        let sdk: VersionedTransaction = wincode::deserialize(&decoded)?;
        require(
            wincode::serialize(&sdk)? == raw
                && sdk
                    .signatures
                    .first()
                    .is_some_and(|s| s.to_string() == signature),
            "SDK wire or signature mismatch",
        )?;
        sdk.verify_and_hash_message()?;
        let replay = invoke(self.replay, &[&signature], &serde_json::to_vec(&response)?)?;
        save(
            &self.out.join(format!("{}-replay.json", case.name)),
            &replay,
        )?;
        for (pointer, value) in [
            ("/wire_sha256", json!(digest(&raw))),
            ("/report", report.clone()),
            ("/source_authentication_performed", json!(false)),
            ("/execution_proven", json!(false)),
            ("/signing_authorization", json!("NOT_AUTHORIZED")),
        ] {
            eq(&replay, pointer, value)?;
        }
        let hist = &replay["historical"];
        eq(
            hist,
            "/status",
            json!(if case.error.is_null() {
                "RPC_REPORTED_SUCCESS"
            } else {
                "RPC_REPORTED_FAILURE"
            }),
        )?;
        eq(
            hist,
            "/reported_fee_lamports",
            json!(response["meta"]["fee"]
                .as_u64()
                .ok_or("invalid fee")?
                .to_string()),
        )?;
        require(
            balance_rows(&response)? == replay_rows(hist)?,
            "historical balance row mismatch",
        )?;
        if case.lookup {
            eq(&report, "/wire/flows/0/to/address", Value::Null)?;
            eq(
                hist,
                "/historical_loaded_addresses/resolved_writable_accounts",
                json!([self.receiver.pubkey().to_string()]),
            )?;
        }
        Ok(json!({
            "case":case.name,"comparison":"PASS","signature":signature,
            "wire_sha256":replay["wire_sha256"],"actual_recipient_delta":case.delta,
            "fee_lamports":hist["reported_fee_lamports"],"error":case.error
        }))
    }

    fn lookup(&self, record: &mut Value) -> Result<VersionedTransaction> {
        let owner = self.payer.pubkey();
        let receiver = self.receiver.pubkey();
        let slot = self.rpc.slot("finalized")?;
        let (create, table) = create_lookup_table(owner, owner, slot);
        self.rpc.submit(&self.legacy(&[create])?, &Value::Null)?;
        let extend = extend_lookup_table(table, owner, Some(owner), vec![receiver]);
        self.rpc.submit(&self.legacy(&[extend])?, &Value::Null)?;
        let info = self.rpc.call(
            "getAccountInfo",
            json!([table.to_string(), {"encoding":"base64","commitment":"finalized"}]),
        )?;
        let encoded = info["value"]["data"][0]
            .as_str()
            .ok_or("missing finalized ALT data")?;
        let bytes = STANDARD.decode(encoded)?;
        require(
            STANDARD.encode(&bytes) == encoded
                && bytes.len() == 88
                && &bytes[56..] == receiver.as_ref(),
            "wrong finalized ALT data",
        )?;
        let extension_slot = u64::from_le_bytes(bytes[12..20].try_into()?);
        wait(100, || {
            Ok((self.rpc.slot("confirmed")? > extension_slot).then_some(()))
        })?;
        record["lookup_table"] = json!({
            "address":table.to_string(),"extension_slot":extension_slot,
            "finalized_context_slot":info["context"]["slot"],
            "loaded_address":receiver.to_string(),"data_sha256":digest(&bytes)
        });
        save(&self.out.join("result.json"), record)?;
        let msg = v0::Message::try_compile(
            &owner,
            &[self.transfer(501)],
            &[AddressLookupTableAccount {
                key: table,
                addresses: vec![receiver],
            }],
            self.rpc.blockhash()?,
        )?;
        require(msg.address_table_lookups.len() == 1, "wrong lookup count")?;
        Ok(VersionedTransaction::try_new(
            VersionedMessage::V0(msg),
            &[&self.payer],
        )?)
    }
}

fn record_case(out: &Path, record: &mut Value, row: Value) -> Result<()> {
    let rows = record["cases"].as_array_mut().ok_or("missing case array")?;
    let index = rows.len();
    require(
        CASES.get(index).is_some_and(|name| row["case"] == *name) && row["comparison"] == "PASS",
        "unexpected case ID or outcome",
    )?;
    rows.push(row);
    record["passed_count"] = json!(index + 1);
    save(&out.join("result.json"), record)
}

fn run(
    validator: &Path,
    binary: &Path,
    replay: &Path,
    out: &Path,
    parent: &str,
    record: &mut Value,
) -> Result<()> {
    let rpc = LocalRpc::new(parent, record)?;
    save(&out.join("result.json"), record)?;
    let home = tempfile::Builder::new()
        .prefix("hguet-validator-")
        .tempdir()?;
    let mut validator = Validator::start(validator, out, &home.path().join("home"))?;
    validator.ready(&rpc)?;
    record["genesis"] = rpc.call("getGenesisHash", json!([]))?;
    record["version"] = rpc.call("getVersion", json!([]))?;
    save(&out.join("result.json"), record)?;
    let f = Fixture {
        rpc: &rpc,
        payer: Keypair::new(),
        receiver: Keypair::new(),
        binary,
        replay,
        out,
    };
    f.fund()?;
    let row = f.run_case(
        &Case {
            name: CASES[0],
            declared: 500,
            delta: 500,
            error: Value::Null,
            lookup: false,
        },
        f.legacy(&[f.transfer(500)])?,
    )?;
    record_case(out, record, row)?;
    let row = f.run_case(
        &Case {
            name: CASES[1],
            declared: 2_000_000_500,
            delta: 0,
            error: json!({"InstructionError":[1,{"Custom":1}]}),
            lookup: false,
        },
        f.legacy(&[f.transfer(500), f.transfer(2_000_000_000)])?,
    )?;
    record_case(out, record, row)?;
    let tx = f.lookup(record)?;
    let row = f.run_case(
        &Case {
            name: CASES[2],
            declared: 501,
            delta: 501,
            error: Value::Null,
            lookup: true,
        },
        tx,
    )?;
    record_case(out, record, row)?;
    require(
        record["passed_count"] == CASES.len(),
        "missing required case",
    )?;
    record["acceptance"] = json!("PASS");
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [validator, binary, replay, out, parent] = args.as_slice() else {
        return Err("usage: local-validator AGAVE HGUET REPLAY EVIDENCE PARENT_NETNS".into());
    };
    let validator = Path::new(validator).canonicalize()?;
    let binary = Path::new(binary).canonicalize()?;
    let replay = Path::new(replay).canonicalize()?;
    let out = Path::new(out);
    fs::create_dir_all(out)?;
    let out = out.canonicalize()?;
    let mut record = json!({
        "mandatory_count":CASES.len(),"passed_count":0,"cases":[],
        "acceptance":"INCOMPLETE","network":"isolated_local_validator","public_network_access":false,
        "binary_sha256":digest(&fs::read(&binary)?),"replay_sha256":digest(&fs::read(&replay)?)
    });
    let path = out.join("result.json");
    save(&path, &record)?;
    let result = run(
        &validator,
        &binary,
        &replay,
        &out,
        parent.to_str().ok_or("non-UTF8 namespace")?,
        &mut record,
    );
    if let Err(error) = &result {
        record["acceptance"] = json!("FAIL");
        record["error"] = json!(error.to_string());
    }
    save(&path, &record)?;
    println!("{}", serde_json::to_string_pretty(&record)?);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_balance_rows_and_duplicate_rejection() -> Result<()> {
        let provider = json!({"meta":{"preBalances":[u64::MAX,0,9],"postBalances":[0,u64::MAX,9]}});
        let rows = balance_rows(&provider)?;
        assert_eq!(rows[&0].2, "-18446744073709551615");
        assert_eq!(rows[&1].2, "18446744073709551615");
        let row = json!({"account_index":0,"before_lamports":"1","after_lamports":"0","delta_lamports":"-1"});
        assert!(replay_rows(&json!({"effects":{"lamport_deltas":[row.clone(),row]}})).is_err());
        assert!(balance_rows(&json!({"meta":{"preBalances":[1],"postBalances":[]}})).is_err());
        Ok(())
    }

    #[test]
    fn rpc_envelopes_and_interface_inventory() -> Result<()> {
        assert_eq!(decode(br#"{"jsonrpc":"2.0","id":1,"result":"ok"}"#)?, "ok");
        assert!(decode(br#"{"jsonrpc":"2.0","id":2,"result":"ok"}"#).is_err());
        assert!(decode(br#"{"jsonrpc":"2.0","id":1,"error":{},"result":null}"#).is_err());
        assert_eq!(interfaces("header\nheader\n lo: 0 0\n")?, ["lo"]);
        assert_ne!(
            interfaces("header\nheader\n lo: 0 0\n eth0: 0 0\n")?,
            ["lo"]
        );
        Ok(())
    }
}
