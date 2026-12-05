//! Independent original-wire asset-flow cases and local runtime comparisons.
use super::{
    amount_data, authority, data, execute, instruction, r, state, transaction, w, TokenFixture,
    TOKEN_2022,
};
use crate::{digest, eq, invoke, require, validate_preview, Result};
use litesvm::LiteSVM;
use serde_json::{json, Value};
use solana_address::Address;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_program_pack::Pack;
use solana_signer::Signer;
use solana_system_interface::instruction::transfer;
use solana_transaction::versioned::VersionedTransaction;
use spl_token_interface::state::Mint;
use std::path::Path;

fn inspect(binary: &Path, validator: &Path, tx: &VersionedTransaction) -> Result<Value> {
    let wire = wincode::serialize(tx)?;
    let report = invoke(binary, &["flow", "-", "--offline"], &wire, 0)?;
    validate_preview(validator, "flow", &report)?;
    for (p, value) in [
        (
            "/message_sha256",
            json!(digest(&wincode::serialize(&tx.message)?)),
        ),
        ("/execution_status", json!("NOT_PERFORMED")),
        ("/signing_authorization", json!("NOT_AUTHORIZED")),
        ("/observed_net_changes", Value::Null),
        ("/actual_network_fee_lamports", Value::Null),
    ] {
        eq(&report, p, value)?;
    }
    for edge in report["flows"].as_array().ok_or("missing flows")? {
        let i = edge["instruction_index"].as_u64().ok_or("missing index")?;
        eq(
            edge,
            "/evidence_ref",
            json!(format!("/program_report/instructions/{i}")),
        )?;
        eq(
            &report,
            &format!("/program_report/instructions/{i}/instruction_index"),
            json!(i),
        )?;
    }
    Ok(report)
}

fn repeated_sol(binary: &Path, validator: &Path) -> Result<Value> {
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let receiver = Address::new_unique();
    for (address, amount) in [(payer.pubkey(), 10_000_000), (receiver, 1_000_000)] {
        svm.airdrop(&address, amount)
            .map_err(|e| format!("{e:?}"))?;
    }
    let instructions = [300, 201].map(|n| transfer(&payer.pubkey(), &receiver, n));
    let tx = transaction(&svm, &payer, &[&payer], &instructions)?;
    let report = inspect(binary, validator, &tx)?;
    let amounts: Vec<_> = report["flows"]
        .as_array()
        .ok_or("missing flows")?
        .iter()
        .map(|edge| &edge["amount_raw"])
        .collect();
    require(json!(amounts) == json!(["300", "201"]), "wrong SOL edges")?;
    eq(&report, "/asset_totals/0/declared_debit_raw", json!("501"))?;
    let before = svm.get_balance(&receiver).ok_or("missing receiver")?;
    execute(&mut svm, tx, None)?;
    let after = svm.get_balance(&receiver).ok_or("missing receiver")?;
    require(after.checked_sub(before) == Some(501), "wrong SOL delta")?;
    Ok(json!({"comparison":"PASS","runtime":"EXECUTED","actual_recipient_delta":501}))
}

fn checked(f: &TokenFixture, amount: u64, decimals: u8) -> Instruction {
    let mut bytes = amount_data(12, amount);
    bytes.push(decimals);
    instruction(
        f.program,
        bytes,
        vec![
            w(f.source),
            r(f.mint),
            w(f.destination),
            authority(f.owner.pubkey()),
        ],
    )
}

fn fixture_tx(f: &TokenFixture, instructions: &[Instruction]) -> Result<VersionedTransaction> {
    transaction(&f.svm, &f.owner, &[&f.owner], instructions)
}

fn token_cases(binary: &Path, validator: &Path, case: &str) -> Result<Value> {
    let mut f = TokenFixture::new()?;
    let auth = authority(f.owner.pubkey());
    let token2022: Address = TOKEN_2022.parse()?;
    let instructions = match case {
        "token_transfer_mint_burn" => vec![
            checked(&f, 123, 6),
            instruction(
                f.program,
                amount_data(7, 20),
                vec![w(f.mint), w(f.destination), auth.clone()],
            ),
            instruction(
                f.program,
                amount_data(8, 7),
                vec![w(f.source), w(f.mint), auth],
            ),
        ],
        "unknown_mint_and_decimals_conflict" => vec![
            checked(&f, 1, 6),
            checked(&f, 2, 9),
            instruction(
                f.program,
                amount_data(3, 3),
                vec![w(f.source), w(f.destination), auth.clone()],
            ),
            instruction(
                f.program,
                amount_data(4, 99),
                vec![w(f.source), w(f.destination), auth],
            ),
            instruction(Address::new_unique(), vec![0], vec![]),
        ],
        "fee_not_double_counted_and_programs_separate" => vec![
            checked(&f, 10, 6),
            instruction(
                token2022,
                [
                    vec![26, 1],
                    123u64.to_le_bytes().to_vec(),
                    vec![6],
                    2u64.to_le_bytes().to_vec(),
                ]
                .concat(),
                vec![w(f.source), r(f.mint), w(f.destination), auth],
            ),
        ],
        "u128_totals_preserve_u64_inputs" => {
            vec![checked(&f, u64::MAX, 6), checked(&f, u64::MAX, 6)]
        }
        "self_transfer_not_netted" => vec![transfer(&f.owner.pubkey(), &f.owner.pubkey(), 500)],
        _ => return Err("unknown flow case".into()),
    };
    let tx = fixture_tx(&f, &instructions)?;
    let report = inspect(binary, validator, &tx)?;
    match case {
        "token_transfer_mint_burn" => {
            for (p, value) in [
                ("/asset_totals/0/declared_transfer_raw", json!("123")),
                ("/asset_totals/0/declared_mint_raw", json!("20")),
                ("/asset_totals/0/declared_burn_raw", json!("7")),
                ("/asset_totals/0/declared_debit_raw", json!("130")),
                ("/flows/1/from", Value::Null),
                ("/flows/2/to", Value::Null),
            ] {
                eq(&report, p, value)?;
            }
            execute(&mut f.svm, tx, None)?;
            require(
                state(&f.svm, &f.source)?.amount == 870
                    && state(&f.svm, &f.destination)?.amount == 143
                    && Mint::unpack(&data(&f.svm, &f.mint)?)?.supply == 1013,
                "wrong transfer/mint/burn runtime state",
            )?;
            return Ok(
                json!({"comparison":"PASS","runtime":"EXECUTED","source":870,"destination":143,"supply":1013}),
            );
        }
        "unknown_mint_and_decimals_conflict" => {
            require(
                report["flows"].as_array().is_some_and(|a| a.len() == 3),
                "wrong flow count",
            )?;
            for (p, value) in [
                ("/unknown_asset_instruction_indices", json!([2])),
                ("/unquantified_instruction_indices", json!([3, 4])),
                ("/asset_totals/0/declared_debit_raw", json!("3")),
                ("/asset_totals/0/conflicting_declared_decimals", json!(true)),
                ("/asset_totals/0/declared_decimals", json!([6, 9])),
            ] {
                eq(&report, p, value)?;
            }
        }
        "fee_not_double_counted_and_programs_separate" => {
            let totals = report["asset_totals"].as_array().ok_or("missing totals")?;
            require(totals.len() == 2, "token programs conflated")?;
            let fee = totals
                .iter()
                .find(|t| t["asset"]["token_program"] == TOKEN_2022)
                .ok_or("missing Token-2022 total")?;
            for (p, value) in [
                ("/declared_debit_raw", json!("123")),
                ("/declared_expected_fee_raw", json!("2")),
                ("/expected_fee_instruction_count", json!(1)),
            ] {
                eq(fee, p, value)?;
            }
        }
        "u128_totals_preserve_u64_inputs" => {
            eq(
                &report,
                "/asset_totals/0/declared_debit_raw",
                json!((2 * u128::from(u64::MAX)).to_string()),
            )?;
        }
        "self_transfer_not_netted" => {
            require(
                report["flows"][0]["from"] == report["flows"][0]["to"],
                "self transfer endpoints differ",
            )?;
            eq(&report, "/asset_totals/0/declared_debit_raw", json!("500"))?;
            eq(&report, "/observed_net_changes", Value::Null)?;
        }
        _ => return Err("unknown flow case".into()),
    }
    Ok(json!({"comparison":"PASS","runtime":"NOT_RUN"}))
}

fn errors(binary: &Path, validator: &Path, case: &str) -> Result<Value> {
    let f = TokenFixture::new()?;
    let tx = fixture_tx(&f, &[transfer(&f.owner.pubkey(), &f.owner.pubkey(), 500)])?;
    let raw = wincode::serialize(&tx)?;
    if case == "versioned_errors_and_explicit_offline" {
        let bad = invoke(binary, &["flow", "-", "--offline"], &[0xff], 40)?;
        validate_preview(validator, "flow", &bad)?;
        let no_offline = invoke(binary, &["flow", "-"], &raw, 40)?;
        validate_preview(validator, "flow", &no_offline)?;
    } else {
        for args in [
            &["flow-rpc", "-"][..],
            &["flow-rpc", "-", "--rpc-url", "https://rpc.example"][..],
            &[
                "flow-rpc",
                "-",
                "--network",
                "devnet",
                "--rpc-url",
                "http://rpc.example",
            ][..],
            &[
                "flow-rpc",
                "-",
                "--network",
                "devnet",
                "--rpc-url",
                "https://rpc.example",
                "--offline",
            ][..],
        ] {
            let report = invoke(binary, args, &raw, 40)?;
            validate_preview(validator, "flow-rpc", &report)?;
        }
    }
    Ok(json!({"comparison":"PASS","runtime":"NOT_RUN"}))
}

pub(crate) fn run(binary: &Path, output: &Path, validator: &Path) -> Result<()> {
    let names = [
        "repeated_sol_declarations",
        "token_transfer_mint_burn",
        "unknown_mint_and_decimals_conflict",
        "fee_not_double_counted_and_programs_separate",
        "u128_totals_preserve_u64_inputs",
        "self_transfer_not_netted",
        "versioned_errors_and_explicit_offline",
        "rpc_explicit_configuration_errors",
    ];
    let mut suite = crate::acceptance::Suite::new(
        output,
        &names.map(str::to_owned),
        json!({
            "schema_version":1,
            "scope":"eight original asset flow preview cases",
            "binary_sha256":digest(&std::fs::read(binary)?),
            "validator_sha256":digest(&std::fs::read(validator)?)
        }),
    )?;
    for name in names {
        let result = match name {
            "repeated_sol_declarations" => repeated_sol(binary, validator),
            "versioned_errors_and_explicit_offline" | "rpc_explicit_configuration_errors" => {
                errors(binary, validator, name)
            }
            _ => token_cases(binary, validator, name),
        };
        suite.record(name, result)?;
    }
    suite.finish()
}
