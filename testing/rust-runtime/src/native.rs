//! Initial actual LiteSVM cases: native caps, rollback and transaction versions.
//! Ephemeral test-only keypairs, no RPC client or network access.
use crate::{acceptance::Suite, digest, eq, invoke, require, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use litesvm::LiteSVM;
use serde_json::{json, Value};
use solana_address::Address;
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_message::{v0, v1, Message, VersionedMessage};
use solana_signer::Signer;
use solana_system_interface::instruction::transfer;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_error::TransactionError;
use std::fs;
use std::path::Path;

fn run_native(binary: &Path, amounts: &[u64], rejection: Option<u8>) -> Result<Value> {
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let receiver = Address::new_unique();
    svm.airdrop(&payer.pubkey(), 10_000_000)
        .map_err(|e| format!("{e:?}"))?;
    svm.airdrop(&receiver, 1_000_000)
        .map_err(|e| format!("{e:?}"))?;
    let instructions = amounts
        .iter()
        .map(|n| transfer(&payer.pubkey(), &receiver, *n))
        .collect::<Vec<_>>();
    let msg = VersionedMessage::Legacy(Message::new_with_blockhash(
        &instructions,
        Some(&payer.pubkey()),
        &svm.latest_blockhash(),
    ));
    let tx = VersionedTransaction::try_new(msg.clone(), &[&payer])?;
    let raw = wincode::serialize(&tx)?;
    let total = amounts.iter().map(|&n| u128::from(n)).sum::<u128>();
    let rollback = rejection == Some(1);
    let policy = tempfile::tempdir()?;
    let policy_file = policy.path().join("policy.toml");
    fs::write(
        &policy_file,
        "version=1\nnetwork=\"devnet\"\nmax_declared_system_transfer_lamports=\"500\"\n",
    )?;
    let policy_arg = policy_file.to_str().ok_or("non-UTF8 policy")?;
    let report = if rollback {
        invoke(binary, &["report", "@wire", "--offline"], &raw, 0)?
    } else {
        let encoded = STANDARD.encode(&raw);
        let code = if total > 500 { 20 } else { 30 };
        let report = invoke(
            binary,
            &[
                "check",
                "@wire",
                "--encoding",
                "base64",
                "--network",
                "devnet",
                "--policy",
                policy_arg,
                "--report-v2",
            ],
            encoded.as_bytes(),
            code,
        )?;
        let binary_report = invoke(
            binary,
            &[
                "check",
                "@wire",
                "--network",
                "devnet",
                "--policy",
                policy_arg,
                "--report-v2",
            ],
            &raw,
            code,
        )?;
        for pointer in [
            "/effects",
            "/evidence/inspection/message_sha256",
            "/policy_compliance",
            "/signing_authorization",
            "/evidence/verdict/decision",
        ] {
            require(
                report.pointer(pointer).is_some()
                    && report.pointer(pointer) == binary_report.pointer(pointer),
                format!("Base64/binary parity mismatch at {pointer}"),
            )?;
        }
        report
    };
    eq(&report, "/signing_authorization", json!("NOT_AUTHORIZED"))?;
    if rollback {
        eq(&report, "/execution_proven", json!(false))?;
        eq(&report, "/wire/observed_net_changes", Value::Null)?;
        eq(
            &report,
            "/wire/asset_totals/0/declared_debit_raw",
            json!(total.to_string()),
        )?;
    } else {
        eq(
            &report,
            "/evidence/inspection/message_sha256",
            json!(digest(&wincode::serialize(&msg)?)),
        )?;
        eq(
            &report,
            "/policy_compliance",
            json!(if total > 500 { "VIOLATION" } else { "MATCH" }),
        )?;
        let effects = report["effects"].as_array().ok_or("missing effects")?;
        require(effects.len() == amounts.len(), "wrong effect count")?;
        for (effect, n) in effects.iter().zip(amounts) {
            eq(effect, "/amount_raw", json!(n.to_string()))?;
            eq(effect, "/source", json!("original_wire"))?;
        }
    }
    let before = svm.get_balance(&receiver).ok_or("missing receiver")?;
    let outcome = svm.send_transaction(tx);
    let after = svm.get_balance(&receiver).ok_or("missing receiver")?;
    let delta = after
        .checked_sub(before)
        .ok_or("recipient balance decreased")?;
    let error = if let Some(index) = rejection {
        let err = outcome.err().ok_or("runtime unexpectedly executed")?;
        require(
            err.err == TransactionError::InstructionError(index, InstructionError::Custom(1)),
            format!("unexpected runtime error: {:?}", err.err),
        )?;
        require(delta == 0, "failed transaction changed recipient")?;
        json!({"instruction_index":index,"custom_error":1})
    } else {
        outcome.map_err(|e| format!("{e:?}"))?;
        require(
            u128::from(delta) == total,
            "incorrect runtime balance delta",
        )?;
        Value::Null
    };
    Ok(
        json!({"comparison":"PASS","amounts":amounts,"wire_sha256":digest(&raw),"actual_recipient_delta":delta,"runtime_outcome":if rejection.is_some() {"REJECTED"} else {"EXECUTED"},"runtime_error":error,"policy_compliance":if total>500 {"VIOLATION"} else {"MATCH"}}),
    )
}

fn version(binary: &Path, number: u8, inline: bool) -> Result<Value> {
    if number == 1 {
        let encoded = include_str!("../../../tests/fixtures/v1-system-transfer.base64");
        let raw = STANDARD.decode(encoded.trim())?;
        let decoded: VersionedTransaction = wincode::deserialize(&raw)?;
        require(
            matches!(&decoded.message, VersionedMessage::V1(_))
                && wincode::serialize(&decoded)? == raw,
            "committed v1 fixture SDK roundtrip failed",
        )?;
    }
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let receiver = Address::new_unique();
    svm.airdrop(&payer.pubkey(), 10_000_000)
        .map_err(|e| format!("{e:?}"))?;
    svm.airdrop(&receiver, 1_000_000)
        .map_err(|e| format!("{e:?}"))?;
    let ix = transfer(&payer.pubkey(), &receiver, 500);
    let block = svm.latest_blockhash();
    let msg = if number == 0 {
        VersionedMessage::V0(v0::Message::try_compile(
            &payer.pubkey(),
            &[ix],
            &[],
            block,
        )?)
    } else {
        let config = if inline {
            v1::TransactionConfig {
                priority_fee: Some(1000),
                compute_unit_limit: Some(200000),
                loaded_accounts_data_size_limit: Some(65536),
                heap_size: Some(32768),
            }
        } else {
            v1::TransactionConfig::default()
        };
        VersionedMessage::V1(v1::Message::try_compile_with_config(
            &payer.pubkey(),
            &[ix],
            block,
            config,
        )?)
    };
    let tx = VersionedTransaction::try_new(msg.clone(), &[&payer])?;
    let raw = wincode::serialize(&tx)?;
    let decoded: VersionedTransaction = wincode::deserialize(&raw)?;
    require(
        wincode::serialize(&decoded)? == raw,
        "SDK version roundtrip failed",
    )?;
    let report = invoke(
        binary,
        &["inspect", "@wire", "--offline", "--report-v2"],
        &raw,
        0,
    )?;
    eq(
        &report,
        "/evidence/inspection/wire_format",
        json!(format!("v{number}")),
    )?;
    eq(
        &report,
        "/evidence/inspection/message_sha256",
        json!(digest(&wincode::serialize(&msg)?)),
    )?;
    eq(&report, "/effects/0/amount_raw", json!("500"))?;
    let before = svm.get_balance(&receiver).ok_or("missing receiver")?;
    svm.send_transaction(tx).map_err(|e| format!("{e:?}"))?;
    let after = svm.get_balance(&receiver).ok_or("missing receiver")?;
    require(
        after.checked_sub(before) == Some(500),
        "incorrect native balance delta",
    )?;
    Ok(
        json!({"comparison":"PASS","sdk_roundtrip":"PASS","runtime_outcome":"EXECUTED","actual_recipient_delta":500,"wire_sha256":digest(&raw)}),
    )
}

pub(crate) fn run(binary: &Path, path: &Path) -> Result<()> {
    let names = [
        "native_match",
        "native_repeated_over_cap",
        "native_insufficient_balance",
        "v0_sdk_transfer",
        "v1_sdk_transfer",
        "v1_inline_resources",
        "late_native_failure_rolls_back_first_transfer",
        "transfer_checked",
        "approve",
        "set_authority",
        "transfer_checked_wrong_authority",
        "token2022_transfer_fee",
        "token2022_wrong_fee",
        "v0_alt_native_transfer",
        "late_token_failure_rolls_back_delegate_approval",
    ];
    let mut suite = Suite::new(
        path,
        &names.map(str::to_owned),
        json!({"schema_version":1,"scope":"13 core runtime cases and two rollback cases; not extension/lifecycle/preview acceptance","litesvm":"0.15.2","binary_sha256":digest(&fs::read(binary)?)}),
    )?;
    for (name, amounts, rejection) in [
        ("native_match", &[500u64][..], None),
        ("native_repeated_over_cap", &[300, 201][..], None),
        ("native_insufficient_balance", &[20_000_000][..], Some(0)),
        (
            "late_native_failure_rolls_back_first_transfer",
            &[500, 20_000_000][..],
            Some(1),
        ),
    ] {
        suite.record(name, run_native(binary, amounts, rejection))?;
    }
    for (name, version_number, inline) in [
        ("v0_sdk_transfer", 0, false),
        ("v1_sdk_transfer", 1, false),
        ("v1_inline_resources", 1, true),
    ] {
        suite.record(name, version(binary, version_number, inline))?;
    }
    for (name, operation, wrong) in [
        ("transfer_checked", "transfer_checked", false),
        ("approve", "approve", false),
        ("set_authority", "set_authority", false),
        ("transfer_checked_wrong_authority", "transfer_checked", true),
    ] {
        suite.record(name, crate::native_token::spl(binary, operation, wrong))?;
    }
    for (name, fee) in [("token2022_transfer_fee", 2), ("token2022_wrong_fee", 1)] {
        suite.record(name, crate::native_token::fee(binary, fee))?;
    }
    suite.record("v0_alt_native_transfer", crate::native_alt::run(binary))?;
    suite.record(
        "late_token_failure_rolls_back_delegate_approval",
        crate::native_token::rollback(binary),
    )?;
    suite.finish()
}
