//! Real local lookup-table execution; offline evidence remains unresolved.
use crate::{digest, eq, invoke, require, Result};
use litesvm::LiteSVM;
use serde_json::{json, Value};
use solana_account::Account;
use solana_address::Address;
use solana_keypair::Keypair;
use solana_message::{v0, AddressLookupTableAccount, VersionedMessage};
use solana_signer::Signer;
use solana_system_interface::instruction::transfer;
use solana_transaction::versioned::VersionedTransaction;
use std::path::Path;

pub(crate) fn run(binary: &Path) -> Result<Value> {
    let mut svm = LiteSVM::new();
    svm.warp_to_slot(100);
    let signer = Keypair::new();
    let payer = signer.pubkey();
    let receiver = Address::new_unique();
    let table = Address::new_unique();
    for (key, amount) in [(payer, 10_000_000), (receiver, 1_000_000)] {
        svm.airdrop(&key, amount).map_err(|e| format!("{e:?}"))?;
    }
    // Canonical active ALT header and one address, independent of HGUET.
    let mut header = vec![0; 56];
    header[..4].copy_from_slice(&1u32.to_le_bytes());
    header[4..12].copy_from_slice(&u64::MAX.to_le_bytes());
    header[12..20].copy_from_slice(&1u64.to_le_bytes());
    header.extend_from_slice(receiver.as_ref());
    svm.set_account(
        table,
        Account {
            lamports: 10_000_000,
            data: header,
            owner: "AddressLookupTab1e1111111111111111111111111".parse()?,
            executable: false,
            rent_epoch: 0,
        },
    )?;
    let message = v0::Message::try_compile(
        &payer,
        &[transfer(&payer, &receiver, 500)],
        &[AddressLookupTableAccount {
            key: table,
            addresses: vec![receiver],
        }],
        svm.latest_blockhash(),
    )?;
    require(message.address_table_lookups.len() == 1, "missing lookup")?;
    let message = VersionedMessage::V0(message);
    let tx = VersionedTransaction::try_new(message.clone(), &[&signer])?;
    let raw = wincode::serialize(&tx)?;
    let before = svm.get_balance(&receiver).ok_or("missing recipient")?;
    svm.send_transaction(tx).map_err(|e| format!("{e:?}"))?;
    let after = svm.get_balance(&receiver).ok_or("missing recipient")?;
    require(
        after.checked_sub(before) == Some(500),
        "wrong runtime balance",
    )?;
    let report = invoke(
        binary,
        &[
            "check",
            "@wire",
            "--offline",
            "--network",
            "devnet",
            "--report-v2",
        ],
        &raw,
        30,
    )?;
    for (p, v) in [
        (
            "/evidence/inspection/message_sha256",
            json!(digest(&wincode::serialize(&message)?)),
        ),
        ("/evidence/inspection/unresolved_lookup_addresses", json!(1)),
        ("/effects/0/kind", json!("native_transfer")),
        ("/effects/0/amount_raw", json!("500")),
        ("/effects/0/destination_account", Value::Null),
        ("/evidence/verdict/decision", json!("UNKNOWN")),
        ("/signing_authorization", json!("NOT_AUTHORIZED")),
    ] {
        eq(&report, p, v)?;
    }
    let inventory = invoke(binary, &["programs", "@wire", "--offline"], &raw, 0)?;
    for (p, v) in [
        ("/instructions/0/declaration/operation", json!("transfer")),
        ("/instructions/0/accounts/1/role", json!("destination")),
        ("/instructions/0/accounts/1/address", Value::Null),
        ("/signing_authorization", json!("NOT_AUTHORIZED")),
    ] {
        eq(&inventory, p, v)?;
    }
    let flow = invoke(binary, &["flow", "@wire", "--offline"], &raw, 0)?;
    for (p, v) in [
        ("/asset_totals/0/declared_debit_raw", json!("500")),
        ("/flows/0/from/address", json!(payer.to_string())),
        ("/flows/0/to/address", Value::Null),
        ("/unresolved_endpoint_instruction_indices", json!([0])),
        ("/observed_net_changes", Value::Null),
    ] {
        eq(&flow, p, v)?;
    }
    Ok(
        json!({"comparison":"PASS","flow_inventory":"PASS","program_inventory":"PASS","runtime_outcome":"EXECUTED","actual_recipient_delta":500,"offline_destination":"UNKNOWN","unresolved_lookup_addresses":1,"wire_sha256":digest(&raw)}),
    )
}
