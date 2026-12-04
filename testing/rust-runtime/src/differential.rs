//! Same deterministic 40 valid / 80 malformed SDK corpus as legacy harness.
use crate::{acceptance::Suite, digest, eq, invoke, require, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{v0, v1, AddressLookupTableAccount, Message, VersionedMessage};
use solana_signer::Signer;
use solana_system_interface::instruction::transfer;
use solana_transaction::versioned::VersionedTransaction;
use std::fs;
use std::path::Path;

const SEED: &str = "hguet-phase2-differential-v1";

fn derive(label: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(SEED.as_bytes());
    hash.update(label.as_bytes());
    hash.finalize().into()
}

fn address(label: &str) -> Address {
    Address::new_from_array(derive(label))
}

fn config(mask: u8) -> v1::TransactionConfig {
    let mut config = v1::TransactionConfig::empty();
    if mask & 1 != 0 {
        config = config.with_priority_fee(1000);
    }
    if mask & 2 != 0 {
        config = config.with_compute_unit_limit(200000);
    }
    if mask & 4 != 0 {
        config = config.with_loaded_accounts_data_size_limit(65536);
    }
    if mask & 8 != 0 {
        config = config.with_heap_size(32768);
    }
    config
}

pub(crate) fn run(binary: &Path, path: &Path) -> Result<()> {
    let payer = Keypair::new_from_array(derive("payer"));
    let second = Keypair::new_from_array(derive("second"));
    let receiver = address("receiver");
    let readonly = address("readonly");
    let block = Hash::new_from_array(derive("block"));
    let extra = Instruction {
        program_id: address("opaque"),
        data: b"opaque\x00\xff".to_vec(),
        accounts: vec![
            AccountMeta::new_readonly(second.pubkey(), true),
            AccountMeta::new_readonly(readonly, false),
        ],
    };
    let mut fixtures = Vec::new();
    for version in ["legacy", "v0", "v1"] {
        for (i, amount) in [0, 1, 500, u64::MAX].into_iter().enumerate() {
            for multi in [false, true] {
                let mut instructions = vec![
                    transfer(&payer.pubkey(), &receiver, amount),
                    transfer(&payer.pubkey(), &receiver, 1),
                ];
                if multi {
                    instructions.push(extra.clone());
                }
                let message = match version {
                    "legacy" => VersionedMessage::Legacy(Message::new_with_blockhash(
                        &instructions,
                        Some(&payer.pubkey()),
                        &block,
                    )),
                    "v0" => VersionedMessage::V0(v0::Message::try_compile(
                        &payer.pubkey(),
                        &instructions,
                        &[AddressLookupTableAccount {
                            key: address("table"),
                            addresses: vec![receiver, readonly],
                        }],
                        block,
                    )?),
                    _ => VersionedMessage::V1(v1::Message::try_compile_with_config(
                        &payer.pubkey(),
                        &instructions,
                        block,
                        config(0),
                    )?),
                };
                fixtures.push((
                    format!("{version}-{i}-multi{}", u8::from(multi)),
                    message,
                    multi,
                    amount,
                ));
            }
        }
    }
    for mask in 0..16 {
        let instructions = [
            transfer(&payer.pubkey(), &receiver, 2),
            transfer(&payer.pubkey(), &receiver, 1),
        ];
        let message = VersionedMessage::V1(v1::Message::try_compile_with_config(
            &payer.pubkey(),
            &instructions,
            block,
            config(mask),
        )?);
        fixtures.push((format!("v1-config-{mask:02x}"), message, false, 2));
    }
    require(fixtures.len() == 40, "SDK corpus inventory mismatch")?;
    let expected = fixtures
        .iter()
        .flat_map(|(name, _, _, _)| {
            [
                name.clone(),
                format!("{name}-truncated"),
                format!("{name}-trailing"),
            ]
        })
        .collect::<Vec<_>>();
    let mut suite = Suite::new(
        path,
        &expected,
        json!({"corpus_version":1,"seed":SEED,"binary_sha256":digest(&fs::read(binary)?),"sdk":"solana-message 4.4.1; solana-transaction 4.1.6"}),
    )?;
    for (name, msg, multi, amount) in fixtures {
        let signers = if multi {
            vec![&payer, &second]
        } else {
            vec![&payer]
        };
        let tx = VersionedTransaction::try_new(msg.clone(), &signers)?;
        let raw = wincode::serialize(&tx)?;
        let positive = (|| -> Result<Value> {
            let decoded: VersionedTransaction = wincode::deserialize(&raw)?;
            require(
                wincode::serialize(&decoded)? == raw,
                "SDK roundtrip mismatch",
            )?;
            let report = invoke(binary, &["report", "@wire", "--offline"], &raw, 0)?;
            let msg_hash = digest(&wincode::serialize(&msg)?);
            for (p, v) in [
                ("/signing_authorization", json!("NOT_AUTHORIZED")),
                ("/message_sha256", json!(msg_hash)),
                ("/transaction_sha256", json!(digest(&raw))),
                ("/signature_status", json!("verified")),
                (
                    "/wire/asset_totals/0/declared_debit_raw",
                    json!((u128::from(amount) + 1).to_string()),
                ),
                ("/wire/observed_net_changes", Value::Null),
                ("/execution_proven", json!(false)),
                ("/authority/changes", json!([])),
            ] {
                eq(&report, p, v)?;
            }
            let original = tempfile::tempdir()?;
            let path = original.path().join("original.bin");
            fs::write(&path, &raw)?;
            let diff = invoke(
                binary,
                &[
                    "diff",
                    path.to_str().ok_or("non-UTF8 path")?,
                    "@wire",
                    "--offline",
                ],
                &raw,
                0,
            )?;
            let keys = msg.static_account_keys();
            let header = msg.header();
            let signed = usize::from(header.num_required_signatures);
            let signer_list = keys[..signed]
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            for (p, v) in [
                ("/before/transaction_sha256", json!(digest(&raw))),
                (
                    "/before/recent_blockhash_sha256",
                    json!(digest(block.as_ref())),
                ),
                ("/before/signature_status", json!("verified")),
                ("/before/required_signers", json!(signer_list)),
                ("/relation", json!("IDENTICAL_TRANSACTION_BYTES")),
                ("/instruction_changes", json!([])),
                ("/semantic_equivalence_proven", json!(false)),
            ] {
                eq(&diff, p, v)?;
            }
            for (i, key) in keys.iter().enumerate() {
                let signer = i < signed;
                let writable = if signer {
                    i < signed - usize::from(header.num_readonly_signed_accounts)
                } else {
                    i < keys.len() - usize::from(header.num_readonly_unsigned_accounts)
                };
                let prefix = format!("/before/message_accounts/{i}");
                eq(&diff, &format!("{prefix}/address"), json!(key.to_string()))?;
                eq(&diff, &format!("{prefix}/required_signer"), json!(signer))?;
                eq(&diff, &format!("{prefix}/writable"), json!(writable))?;
            }
            for (i, ix) in msg.instructions().iter().enumerate() {
                let prefix = format!("/before/instructions/{i}");
                eq(
                    &diff,
                    &format!("{prefix}/compiled_program_index"),
                    json!(ix.program_id_index),
                )?;
                eq(
                    &diff,
                    &format!("{prefix}/compiled_account_indices"),
                    json!(ix.accounts),
                )?;
                eq(
                    &diff,
                    &format!("{prefix}/identity/data_sha256"),
                    json!(digest(&ix.data)),
                )?;
            }
            Ok(json!({"comparison":"PASS","kind":"SDK_VALID","message_sha256":msg_hash}))
        })();
        record(&mut suite, &name, &raw, positive)?;
        for (label, bad) in [
            ("truncated", raw[..raw.len() - 1].to_vec()),
            ("trailing", [raw.as_slice(), &[0]].concat()),
        ] {
            let outcome = (|| -> Result<Value> {
                let report = invoke(binary, &["report", "@wire", "--offline"], &bad, 40)?;
                eq(&report, "/kind", json!("hguet_report_error"))?;
                eq(&report, "/signing_authorization", json!("NOT_AUTHORIZED"))?;
                Ok(json!({"comparison":"PASS","kind":"STRUCTURALLY_INVALID","exit_code":40}))
            })();
            record(&mut suite, &format!("{name}-{label}"), &bad, outcome)?;
        }
    }
    suite.finish()
}

fn record(suite: &mut Suite, name: &str, raw: &[u8], outcome: Result<Value>) -> Result<()> {
    let mut row = match outcome {
        Ok(row) => row,
        Err(error) => json!({"comparison":"FAIL","error":error.to_string()}),
    };
    row["wire_sha256"] = json!(digest(raw));
    row["wire_hex"] = json!(raw.iter().map(|b| format!("{b:02x}")).collect::<String>());
    suite.record(name, Ok(row))
}
