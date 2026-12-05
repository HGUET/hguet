//! Actual CLI JSON/HTML parity and signature-state preservation.
use crate::{digest, eq, invoke, invoke_bytes, passive_markup, require, validate_preview, Result};
use serde_json::{json, Value};
use solana_address::Address;
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{Message, VersionedMessage};
use solana_signer::Signer;
use solana_system_interface::instruction::transfer;
use solana_transaction::versioned::VersionedTransaction;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

struct Fixture {
    payer: Keypair,
    receiver: Address,
    source: Address,
    delegate: Address,
    block: Hash,
}

impl Fixture {
    fn new() -> Self {
        Self {
            payer: Keypair::new(),
            receiver: Address::new_unique(),
            source: Address::new_unique(),
            delegate: Address::new_unique(),
            block: Hash::new_from_array([19; 32]),
        }
    }

    fn tx(&self, amount: u64, approval: bool) -> Result<Vec<u8>> {
        let mut instructions = vec![transfer(&self.payer.pubkey(), &self.receiver, amount)];
        if approval {
            instructions.push(Instruction {
                program_id: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA".parse()?,
                accounts: vec![
                    AccountMeta::new(self.source, false),
                    AccountMeta::new_readonly(self.delegate, false),
                    AccountMeta::new_readonly(self.payer.pubkey(), true),
                ],
                data: [vec![4], 99u64.to_le_bytes().to_vec()].concat(),
            });
        }
        self.sign(&instructions, &[&self.payer])
    }

    fn sign(&self, instructions: &[Instruction], signers: &[&Keypair]) -> Result<Vec<u8>> {
        let message = VersionedMessage::Legacy(Message::new_with_blockhash(
            instructions,
            Some(&self.payer.pubkey()),
            &self.block,
        ));
        Ok(wincode::serialize(&VersionedTransaction::try_new(
            message, signers,
        )?)?)
    }
}

fn signature_report(
    binary: &Path,
    validator: &Path,
    raw: &[u8],
    status: &str,
    count: u64,
) -> Result<Value> {
    let report = invoke(binary, &["report", "-", "--offline"], raw, 0)?;
    validate_preview(validator, "report", &report)?;
    for (p, value) in [
        ("/schema_version", json!(2)),
        ("/signature_status", json!(status)),
        ("/transaction_sha256", json!(digest(raw))),
        ("/signature_count", json!(count)),
        ("/required_signatures", json!(count)),
        ("/signing_authorization", json!("NOT_AUTHORIZED")),
        ("/execution_proven", json!(false)),
    ] {
        eq(&report, p, value)?;
    }
    Ok(report)
}

fn report_parity(
    binary: &Path,
    validator: &Path,
    f: &Fixture,
    raw: &[u8],
    report: &Value,
) -> Result<()> {
    require(
        signature_report(binary, validator, raw, "verified", 1)? == *report,
        "report changed",
    )?;
    let mut unsigned = raw.to_vec();
    unsigned.get_mut(1..65).ok_or("missing signature")?.fill(0);
    let mut invalid = raw.to_vec();
    invalid[1] ^= 1;
    for (bytes, status) in [(&unsigned, "unsigned"), (&invalid, "invalid")] {
        let changed = signature_report(binary, validator, bytes, status, 1)?;
        require(
            changed["transaction_sha256"] != report["transaction_sha256"],
            "transaction hash not changed",
        )?;
        require(
            changed["message_sha256"] == report["message_sha256"],
            "message hash changed",
        )?;
        let html = invoke_bytes(binary, &["report", "-", "--offline", "--html"], bytes, 0)?;
        let html = std::str::from_utf8(&html)?;
        require(html.contains(status), "missing HTML signature status")?;
        passive_markup::verify(html)?;
    }
    let second = Keypair::new();
    let signed = f.sign(
        &[
            transfer(&f.payer.pubkey(), &f.receiver, 1),
            transfer(&second.pubkey(), &f.receiver, 2),
        ],
        &[&f.payer, &second],
    )?;
    let mut partial = signed.clone();
    partial
        .get_mut(65..129)
        .ok_or("missing second signature")?
        .fill(0);
    let mut bad = partial.clone();
    bad[1] ^= 1;
    let mut messages = BTreeSet::new();
    let mut transactions = BTreeSet::new();
    for (bytes, status) in [
        (&signed, "verified"),
        (&partial, "partially_signed"),
        (&bad, "invalid"),
    ] {
        let snapshot = signature_report(binary, validator, bytes, status, 2)?;
        messages.insert(
            snapshot["message_sha256"]
                .as_str()
                .ok_or("missing message hash")?
                .to_owned(),
        );
        transactions.insert(
            snapshot["transaction_sha256"]
                .as_str()
                .ok_or("missing transaction hash")?
                .to_owned(),
        );
    }
    require(
        messages.len() == 1 && transactions.len() == 3,
        "signature/message identity mismatch",
    )?;
    require(
        report["message_sha256"] == report["wire"]["message_sha256"]
            && report["message_sha256"] == report["authority"]["message_sha256"],
        "nested message hash mismatch",
    )?;
    for (command, key) in [("flow", "wire"), ("authority", "authority")] {
        require(
            invoke(binary, &[command, "-", "--offline"], raw, 0)? == report[key],
            "nested report mismatch",
        )?;
    }
    Ok(())
}

fn arguments<'a>(command: &'a str, before: &'a str) -> Vec<&'a str> {
    if command == "diff" {
        vec!["diff", before, "-", "--offline"]
    } else {
        vec![command, "-", "--offline"]
    }
}

fn run_case(
    binary: &Path,
    validator: &Path,
    f: &Fixture,
    directory: &Path,
    case: &str,
) -> Result<Value> {
    let raw = f.tx(1000, true)?;
    let temp = tempfile::tempdir()?;
    let before = temp.path().join("before.bin");
    fs::write(&before, f.tx(100, false)?)?;
    let before = before.to_str().ok_or("non-UTF8 before path")?;
    if case == "format_conflicts_preserve_error_contract" {
        for command in ["report", "programs", "flow", "authority", "diff"] {
            let mut args = arguments(command, before);
            args.extend(["--html", "--json"]);
            let report = invoke(binary, &args, &raw, 40)?;
            eq(&report, "/signing_authorization", json!("NOT_AUTHORIZED"))?;
        }
        return Ok(json!({"comparison":"PASS"}));
    }
    if case == "invalid_wire_is_not_a_successful_html_report" {
        let report = invoke(binary, &["flow", "-", "--offline", "--html"], &[255], 40)?;
        eq(&report, "/kind", json!("hguet_flow_error"))?;
        validate_preview(validator, "flow", &report)?;
        return Ok(json!({"comparison":"PASS"}));
    }
    let command = case
        .strip_suffix("_standalone_html")
        .ok_or("unknown HTML case")?;
    let args = arguments(command, before);
    let report = invoke(binary, &args, &raw, 0)?;
    let mut explicit = args.clone();
    explicit.push("--json");
    require(
        report == invoke(binary, &explicit, &raw, 0)?,
        "default JSON differs",
    )?;
    if command == "authority" {
        // The composite report schema checks the nested authority schema.
        validate_preview(validator, "authority", &report)?;
    } else {
        validate_preview(validator, command, &report)?;
    }
    if command == "report" {
        report_parity(binary, validator, f, &raw, &report)?;
    }
    let receiver = f.receiver.to_string();
    let delegate = f.delegate.to_string();
    let (title, expected): (&str, &[&str]) = match command {
        "report" => (
            "Transaction Intelligence",
            &[
                "Declared asset movements",
                "Declared authority changes",
                "set_delegate",
                "1000",
            ],
        ),
        "programs" => ("Program Intelligence", &["DECODED_DECLARATION", "system"]),
        "flow" => (
            "Asset Flow Intelligence",
            &["Declared asset movements", "1000", &receiver],
        ),
        "authority" => ("Authority Intelligence", &["set_delegate", &delegate, "99"]),
        "diff" => (
            "Semantic Transaction Diff",
            &["MESSAGE_CHANGED", "asset_movement", "authority_change"],
        ),
        _ => return Err("unsupported HTML command".into()),
    };
    let mut args = args;
    args.push("--html");
    let bytes = invoke_bytes(binary, &args, &raw, 0)?;
    let html = std::str::from_utf8(&bytes)?;
    require(
        html.contains(title)
            && html.contains("NOT_AUTHORIZED")
            && expected.iter().all(|s| html.contains(s)),
        "missing HTML evidence",
    )?;
    let links = passive_markup::verify(html)?;
    require(links > 3, "insufficient evidence links")?;
    fs::write(directory.join(format!("{command}.html")), &bytes)?;
    Ok(json!({"comparison":"PASS","links":links,"html_sha256":digest(&bytes)}))
}

pub(crate) fn run(binary: &Path, output: &Path, validator: &Path) -> Result<()> {
    let names = [
        "report_standalone_html",
        "programs_standalone_html",
        "flow_standalone_html",
        "authority_standalone_html",
        "diff_standalone_html",
        "format_conflicts_preserve_error_contract",
        "invalid_wire_is_not_a_successful_html_report",
    ];
    let directory = output
        .parent()
        .ok_or("missing output parent")?
        .join("html-reports");
    fs::create_dir_all(&directory)?;
    let mut suite = crate::acceptance::Suite::new(
        output,
        &names.map(str::to_owned),
        json!({
            "schema_version":1,
            "scope":"seven original HTML and report parity groups",
            "binary_sha256":digest(&fs::read(binary)?),
            "validator_sha256":digest(&fs::read(validator)?)
        }),
    )?;
    let fixture = Fixture::new();
    for name in names {
        suite.record(
            name,
            run_case(binary, validator, &fixture, &directory, name),
        )?;
    }
    suite.finish()
}
