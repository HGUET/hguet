//! Independent SDK-built semantic comparison fixtures; no network or execution claims.
use crate::{digest, eq, invoke, require, validate_preview, Result};
use serde_json::{json, Value};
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

struct Fixture {
    payer: Keypair,
    other: Keypair,
    receiver: Address,
    source: Address,
    delegate: Address,
    opaque: Address,
    block: Hash,
}

impl Fixture {
    fn new() -> Self {
        Self {
            payer: Keypair::new(),
            other: Keypair::new(),
            receiver: Address::new_unique(),
            source: Address::new_unique(),
            delegate: Address::new_unique(),
            opaque: Address::new_unique(),
            block: Hash::new_from_array([17; 32]),
        }
    }

    fn sol(&self, n: u64) -> Instruction {
        transfer(&self.payer.pubkey(), &self.receiver, n)
    }

    fn raw(message: VersionedMessage, payer: &Keypair) -> Result<Vec<u8>> {
        Ok(wincode::serialize(&VersionedTransaction::try_new(
            message,
            &[payer],
        )?)?)
    }

    fn legacy(&self, ix: &[Instruction], payer: &Keypair, block: Hash) -> Result<Vec<u8>> {
        Self::raw(
            VersionedMessage::Legacy(Message::new_with_blockhash(
                ix,
                Some(&payer.pubkey()),
                &block,
            )),
            payer,
        )
    }

    fn tx(&self, ix: &[Instruction]) -> Result<Vec<u8>> {
        self.legacy(ix, &self.payer, self.block)
    }

    fn lookup(&self, table: Address) -> Result<Vec<u8>> {
        let message = v0::Message::try_compile(
            &self.payer.pubkey(),
            &[self.sol(100)],
            &[AddressLookupTableAccount {
                key: table,
                addresses: vec![self.receiver],
            }],
            self.block,
        )?;
        require(
            message.address_table_lookups.len() == 1,
            "wrong lookup count",
        )?;
        Self::raw(VersionedMessage::V0(message), &self.payer)
    }

    fn compare(&self, binary: &Path, validator: &Path, a: &[u8], b: &[u8]) -> Result<Value> {
        let dir = tempfile::tempdir()?;
        let before = dir.path().join("before.bin");
        fs::write(&before, a)?;
        let path = before.to_str().ok_or("non-UTF8 before path")?;
        let report = invoke(binary, &["diff", path, "-", "--offline"], b, 0)?;
        validate_preview(validator, "diff", &report)?;
        eq(&report, "/signing_authorization", json!("NOT_AUTHORIZED"))?;
        eq(&report, "/semantic_equivalence_proven", json!(false))?;
        for change in report["instruction_changes"]
            .as_array()
            .ok_or("missing changes")?
        {
            for side in ["before", "after"] {
                let index = change.get(format!("{side}_index")).ok_or("missing index")?;
                let reference = change
                    .get(format!("{side}_ref"))
                    .ok_or("missing reference")?;
                if let Some(i) = index.as_u64() {
                    let pointer = format!("/{side}/instructions/{i}");
                    require(
                        reference == &json!(pointer)
                            && report.pointer(&pointer).is_some_and(Value::is_object),
                        "invalid change evidence link",
                    )?;
                } else {
                    require(
                        index.is_null() && reference.is_null(),
                        "invalid absent reference",
                    )?;
                }
            }
        }
        Ok(report)
    }
}

fn contains(report: &Value, pointer: &str, value: &str) -> Result<()> {
    require(
        report
            .pointer(pointer)
            .and_then(Value::as_array)
            .is_some_and(|a| a.contains(&json!(value))),
        format!("missing {value} at {pointer}"),
    )
}

fn run_case(binary: &Path, validator: &Path, case: &str) -> Result<Value> {
    let f = Fixture::new();
    let original = f.tx(&[f.sol(100)])?;
    let compare = |a: &[u8], b: &[u8]| f.compare(binary, validator, a, b);
    match case {
        "byte_and_signature_identity" => {
            let report = compare(&original, &original)?;
            eq(&report, "/relation", json!("IDENTICAL_TRANSACTION_BYTES"))?;
            eq(&report, "/instruction_changes", json!([]))?;
            let mut unsigned = original.clone();
            unsigned.get_mut(1..65).ok_or("missing signature")?.fill(0);
            let report = compare(&original, &unsigned)?;
            eq(&report, "/relation", json!("IDENTICAL_MESSAGE_BYTES"))?;
            require(
                report["before"]["signature_status"] != report["after"]["signature_status"],
                "signature status not distinguished",
            )?;
        }
        "economic_amount_change" => {
            let report = compare(&original, &f.tx(&[f.sol(1000)])?)?;
            eq(&report, "/relation", json!("MESSAGE_CHANGED"))?;
            contains(
                &report,
                "/instruction_changes/0/changed_fields",
                "asset_movement",
            )?;
            eq(
                &report,
                "/before/instructions/0/asset_movement/amount_raw",
                json!("100"),
            )?;
            eq(
                &report,
                "/after/instructions/0/asset_movement/amount_raw",
                json!("1000"),
            )?;
        }
        "added_authority_change" => {
            let approval = Instruction {
                program_id: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA".parse()?,
                accounts: vec![
                    AccountMeta::new(f.source, false),
                    AccountMeta::new_readonly(f.delegate, false),
                    AccountMeta::new_readonly(f.payer.pubkey(), true),
                ],
                data: [vec![4], 99u64.to_le_bytes().to_vec()].concat(),
            };
            let report = compare(&original, &f.tx(&[f.sol(100), approval])?)?;
            let last = report["instruction_changes"]
                .as_array()
                .and_then(|a| a.last())
                .ok_or("missing added instruction")?;
            eq(last, "/status", json!("ADDED_AT_POSITION"))?;
            eq(
                &report,
                "/after/instructions/1/authority_change/action",
                json!("set_delegate"),
            )?;
        }
        "order_and_duplicate_multiplicity" => {
            let report = compare(
                &f.tx(&[f.sol(100), f.sol(200), f.sol(100)])?,
                &f.tx(&[f.sol(100), f.sol(100), f.sol(200)])?,
            )?;
            eq(&report, "/instruction_multiset_equal", json!(true))?;
            eq(
                &report,
                "/ordered_instruction_fingerprints_equal",
                json!(false),
            )?;
            let report = compare(&f.tx(&[f.sol(100), f.sol(100)])?, &original)?;
            eq(&report, "/instruction_multiset_equal", json!(false))?;
        }
        "opaque_and_memo_payload_hashes" => {
            let memo: Address = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr".parse()?;
            let ix = |program_id, data: &[u8]| Instruction {
                program_id,
                accounts: vec![],
                data: data.to_vec(),
            };
            let report = compare(&f.tx(&[ix(memo, b"memo1")])?, &f.tx(&[ix(memo, b"memo2")])?)?;
            eq(
                &report,
                "/instruction_changes/0/changed_fields",
                json!(["instruction_data"]),
            )?;
            let text = serde_json::to_string(&report)?;
            require(
                !text.contains("memo1") && !text.contains("memo2"),
                "memo payload leaked",
            )?;
            let report = compare(&f.tx(&[ix(f.opaque, b"x")])?, &f.tx(&[ix(f.opaque, b"y")])?)?;
            eq(&report, "/before/coverage_gap_indices", json!([0]))?;
            eq(
                &report,
                "/instruction_changes/0/changed_fields",
                json!(["instruction_data"]),
            )?;
        }
        "message_context_and_privileges" => {
            let report = compare(
                &original,
                &f.legacy(&[f.sol(100)], &f.payer, Hash::new_from_array([18; 32]))?,
            )?;
            eq(
                &report,
                "/message_fields_changed",
                json!(["recent_blockhash"]),
            )?;
            let report = compare(&f.tx(&[])?, &f.legacy(&[], &f.other, f.block)?)?;
            contains(&report, "/message_fields_changed", "fee_payer")?;
            contains(&report, "/message_fields_changed", "required_signers")?;
            let key = Address::new_unique();
            let ix = |writable| Instruction {
                program_id: f.opaque,
                accounts: vec![if writable {
                    AccountMeta::new(key, false)
                } else {
                    AccountMeta::new_readonly(key, false)
                }],
                data: vec![b'x'],
            };
            let report = compare(&f.tx(&[ix(false)])?, &f.tx(&[ix(true)])?)?;
            contains(
                &report,
                "/instruction_changes/0/changed_fields",
                "accounts_or_privileges",
            )?;
        }
        "unresolved_lookup_identity" => {
            let report = compare(
                &f.lookup(Address::new_unique())?,
                &f.lookup(Address::new_unique())?,
            )?;
            eq(&report, "/before/coverage_gap_indices", json!([0]))?;
            eq(
                &report,
                "/before/instructions/0/identity/accounts/1/address",
                Value::Null,
            )?;
            contains(
                &report,
                "/instruction_changes/0/changed_fields",
                "accounts_or_privileges",
            )?;
            contains(&report, "/message_fields_changed", "address_table_lookups")?;
        }
        "v1_inline_resource_change" => {
            let build = |configured: bool| -> Result<VersionedMessage> {
                Ok(VersionedMessage::V1(v1::Message::try_compile_with_config(
                    &f.payer.pubkey(),
                    &[f.sol(100)],
                    f.block,
                    v1::TransactionConfig {
                        priority_fee: configured.then_some(1000),
                        compute_unit_limit: configured.then_some(200_000),
                        loaded_accounts_data_size_limit: configured.then_some(65_536),
                        heap_size: configured.then_some(32_768),
                    },
                )?))
            };
            let a = build(false)?;
            let b = build(true)?;
            let sha_a = digest(&wincode::serialize(&a)?);
            let sha_b = digest(&wincode::serialize(&b)?);
            let report = compare(&Fixture::raw(a, &f.payer)?, &Fixture::raw(b, &f.payer)?)?;
            eq(&report, "/before/message_sha256", json!(sha_a))?;
            eq(&report, "/after/message_sha256", json!(sha_b))?;
            eq(
                &report,
                "/message_fields_changed",
                json!(["resource_config"]),
            )?;
            eq(
                &report,
                "/after/resource_config/priority_fee_lamports",
                json!(1000),
            )?;
            eq(
                &report,
                "/before/recent_blockhash_sha256",
                json!(digest(f.block.as_ref())),
            )?;
            eq(
                &report,
                "/ordered_instruction_fingerprints_equal",
                json!(true),
            )?;
        }
        "bounded_input_errors" => {
            let report = invoke(binary, &["diff", "-", "-", "--offline"], &original, 40)?;
            eq(&report, "/kind", json!("hguet_diff_error"))?;
            validate_preview(validator, "diff", &report)?;
        }
        "historical_audit_invalid_configuration" => {
            let tx: VersionedTransaction = wincode::deserialize(&original)?;
            let signature = tx
                .signatures
                .first()
                .ok_or("missing signature")?
                .to_string();
            for options in [
                vec![
                    "audit",
                    "invalid",
                    "--network",
                    "devnet",
                    "--rpc-url",
                    "https://rpc.example",
                ],
                vec!["audit", signature.as_str()],
                vec!["audit", signature.as_str(), "--network", "devnet"],
                vec![
                    "audit",
                    signature.as_str(),
                    "--network",
                    "devnet",
                    "--rpc-url",
                    "http://rpc.example",
                ],
            ] {
                let report = invoke(binary, &options, &[], 40)?;
                validate_preview(validator, "audit", &report)?;
            }
        }
        _ => return Err("unknown diff preview case".into()),
    }
    Ok(json!({"comparison":"PASS","runtime":"NOT_RUN"}))
}

pub(crate) fn run(binary: &Path, output: &Path, validator: &Path) -> Result<()> {
    let names = [
        "byte_and_signature_identity",
        "economic_amount_change",
        "added_authority_change",
        "order_and_duplicate_multiplicity",
        "opaque_and_memo_payload_hashes",
        "message_context_and_privileges",
        "unresolved_lookup_identity",
        "v1_inline_resource_change",
        "bounded_input_errors",
        "historical_audit_invalid_configuration",
    ];
    let mut suite = crate::acceptance::Suite::new(
        output,
        &names.map(str::to_owned),
        json!({
            "schema_version":1,
            "scope":"nine original semantic diff cases and one audit configuration group",
            "binary_sha256":digest(&fs::read(binary)?),
            "validator_sha256":digest(&fs::read(validator)?)
        }),
    )?;
    for name in names {
        suite.record(name, run_case(binary, validator, name))?;
    }
    suite.finish()
}
