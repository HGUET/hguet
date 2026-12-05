//! Independent SDK program inventory, with local execution where meaningful.
use super::{
    account, amount_data, authority, execute, instruction, r, state, transaction, w, TOKEN,
    TOKEN_2022,
};
use crate::{digest, eq, invoke, require, validate_preview, Result};
use litesvm::LiteSVM;
use serde_json::{json, Value};
use solana_address::Address;
use solana_address_lookup_table_interface::instruction::{
    close_lookup_table, create_lookup_table, deactivate_lookup_table, extend_lookup_table,
    freeze_lookup_table,
};
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{v0, AddressLookupTableAccount, VersionedMessage};
use solana_program_option::COption;
use solana_program_pack::Pack;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use spl_token_interface::state::Mint;
use std::path::Path;

const MEMO: &str = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
const COMPUTE: &str = "ComputeBudget111111111111111111111111111111";
const ATA: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
const ALT: &str = "AddressLookupTab1e1111111111111111111111111";

fn inspect(binary: &Path, validator: &Path, tx: &VersionedTransaction) -> Result<Value> {
    let report = invoke(
        binary,
        &["programs", "-", "--offline"],
        &wincode::serialize(tx)?,
        0,
    )?;
    validate_preview(validator, "programs", &report)?;
    eq(
        &report,
        "/message_sha256",
        json!(digest(&wincode::serialize(&tx.message)?)),
    )?;
    eq(&report, "/signing_authorization", json!("NOT_AUTHORIZED"))?;
    Ok(report)
}

fn fields(report: &Value, checks: &[(&str, Value)]) -> Result<()> {
    for (p, value) in checks {
        eq(report, p, value.clone())?;
    }
    Ok(())
}

fn column(report: &Value, path: &str, count: usize) -> Result<Value> {
    let rows = report["instructions"]
        .as_array()
        .ok_or("missing instructions")?;
    require(rows.len() >= count, "short instruction report")?;
    let values = rows[..count]
        .iter()
        .map(|row| {
            row.pointer(path)
                .cloned()
                .ok_or("missing instruction field")
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(json!(values))
}

fn ata_accounts(
    payer: Address,
    wallet: Address,
    mint: Address,
    token: Address,
    ata: Address,
) -> Vec<AccountMeta> {
    vec![
        AccountMeta::new(payer, true),
        w(ata),
        r(wallet),
        r(mint),
        r(Address::default()),
        r(token),
    ]
}

fn ata_address(wallet: Address, mint: Address, token: Address, program: Address) -> Address {
    Address::find_program_address(&[wallet.as_ref(), token.as_ref(), mint.as_ref()], &program).0
}

fn legacy(
    binary: &Path,
    validator: &Path,
    svm: &LiteSVM,
    payer: &Keypair,
    instructions: &[Instruction],
) -> Result<(Value, VersionedTransaction)> {
    let tx = transaction(svm, payer, &[payer], instructions)?;
    Ok((inspect(binary, validator, &tx)?, tx))
}

fn token_inventory(owner: Address, token: Address, token2022: Address) -> Vec<Instruction> {
    let source = Address::new_unique();
    let mint = Address::new_unique();
    let dst = Address::new_unique();
    let delegate = Address::new_unique();
    let auth = authority(owner);
    let transfer_roles = vec![w(source), w(dst), auth.clone()];
    let checked_roles = vec![w(source), r(mint), w(dst), auth.clone()];
    vec![
        instruction(
            token,
            [amount_data(3, 99), vec![255]].concat(),
            transfer_roles,
        ),
        instruction(
            token,
            amount_data(7, 123),
            vec![w(mint), w(dst), auth.clone()],
        ),
        instruction(
            token,
            amount_data(8, 17),
            vec![w(source), w(mint), auth.clone()],
        ),
        instruction(token, vec![5], vec![w(source), auth.clone()]),
        instruction(token, vec![6, 3, 0], vec![w(source), auth.clone()]),
        instruction(token, vec![9], vec![w(source), w(dst), auth.clone()]),
        instruction(token, vec![10], vec![w(source), r(mint), auth.clone()]),
        instruction(token, vec![11], vec![w(source), r(mint), auth.clone()]),
        instruction(token, vec![17], vec![w(source)]),
        instruction(token, vec![12, 1], checked_roles),
        instruction(
            token2022,
            [vec![35], delegate.as_ref().to_vec()].concat(),
            vec![w(mint)],
        ),
        instruction(
            token2022,
            [vec![36, 1], delegate.as_ref().to_vec()].concat(),
            vec![w(mint), auth],
        ),
        instruction(token2022, vec![27, 0], vec![w(mint)]),
    ]
}

fn checked(
    owner: Address,
    token: Address,
    source: Address,
    mint: Address,
    destination: Address,
) -> Instruction {
    instruction(
        token,
        [amount_data(12, 21), vec![6]].concat(),
        vec![w(source), r(mint), w(destination), authority(owner)],
    )
}

fn run_case(binary: &Path, validator: &Path, case: &str) -> Result<Value> {
    if case == "versioned_input_error" {
        let report = invoke(binary, &["programs", "-", "--offline"], &[255], 40)?;
        validate_preview(validator, "programs", &report)?;
        return Ok(json!({"comparison":"PASS","runtime":"NOT_RUN"}));
    }
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let owner = payer.pubkey();
    svm.airdrop(&owner, 10_000_000)
        .map_err(|e| format!("{e:?}"))?;
    let memo: Address = MEMO.parse()?;
    let token: Address = TOKEN.parse()?;
    let token2022: Address = TOKEN_2022.parse()?;
    let ata_program: Address = ATA.parse()?;
    let execute_case = match case {
        "sdk_compute_budget" => {
            let (report, tx) = legacy(
                binary,
                validator,
                &svm,
                &payer,
                &[
                    ComputeBudgetInstruction::set_compute_unit_limit(200_000),
                    ComputeBudgetInstruction::set_compute_unit_price(5),
                ],
            )?;
            require(
                column(&report, "/declaration/value_raw", 2)? == json!(["200000", "5"]),
                "wrong compute values",
            )?;
            require(
                column(&report, "/declaration/operation", 2)?
                    == json!(["set_compute_unit_limit", "set_compute_unit_price"]),
                "wrong compute operations",
            )?;
            require(
                column(&report, "/declaration/message_v1", 2)? == json!([false, false]),
                "wrong version flags",
            )?;
            execute(&mut svm, tx, None)?;
            true
        }
        "sdk_memo_payload_omitted" => {
            let secret = "synthetic memo fixture";
            let (report, tx) = legacy(
                binary,
                validator,
                &svm,
                &payer,
                &[instruction(memo, secret.as_bytes().to_vec(), vec![])],
            )?;
            eq(
                &report,
                "/instructions/0/declaration",
                json!({
                    "kind":"memo","byte_length":secret.len(),"valid_utf8":true
                }),
            )?;
            require(
                !serde_json::to_string(&report)?.contains(secret),
                "memo payload leaked",
            )?;
            execute(&mut svm, tx, None)?;
            true
        }
        "invalid_and_opaque_layouts" => {
            let (report, _) = legacy(
                binary,
                validator,
                &svm,
                &payer,
                &[
                    instruction(memo, vec![255], vec![]),
                    instruction(COMPUTE.parse()?, vec![2, 1], vec![]),
                    instruction(Address::new_unique(), vec![0], vec![]),
                ],
            )?;
            require(
                column(&report, "/layout_status", 3)?
                    == json!(["INVALID_UTF8", "UNSUPPORTED_LAYOUT", "UNSUPPORTED_LAYOUT"]),
                "wrong layout classification",
            )?;
            eq(&report, "/instructions/2/family", json!("unknown_program"))?;
            false
        }
        "sdk_ata_declared_roles" => {
            let wallet = Address::new_unique();
            let mint = Address::new_unique();
            let ata = ata_address(wallet, mint, token, ata_program);
            let accounts = ata_accounts(owner, wallet, mint, token, ata);
            let mut bad = accounts.clone();
            bad[5] = r(memo);
            let (report, _) = legacy(
                binary,
                validator,
                &svm,
                &payer,
                &[
                    instruction(ata_program, vec![1], accounts),
                    instruction(ata_program, vec![1], bad),
                ],
            )?;
            fields(
                &report,
                &[
                    (
                        "/instructions/0/declaration/operation",
                        json!("create_idempotent"),
                    ),
                    (
                        "/instructions/0/declaration/static_program_roles_match",
                        json!(true),
                    ),
                    (
                        "/instructions/1/declaration/static_program_roles_match",
                        json!(false),
                    ),
                    ("/instructions/0/accounts/1/address", json!(ata.to_string())),
                    (
                        "/instructions/0/accounts/2/address",
                        json!(wallet.to_string()),
                    ),
                    ("/instructions/0/accounts/0/required_signer", json!(true)),
                ],
            )?;
            false
        }
        "sdk_token_instruction_inventory" => {
            let (report, _) = legacy(
                binary,
                validator,
                &svm,
                &payer,
                &token_inventory(owner, token, token2022),
            )?;
            require(
                column(&report, "/declaration/operation", 9)?
                    == json!([
                        "transfer",
                        "mint_to",
                        "burn",
                        "revoke",
                        "set_authority",
                        "close_account",
                        "freeze_account",
                        "thaw_account",
                        "sync_native"
                    ]),
                "wrong token operations",
            )?;
            fields(
                &report,
                &[
                    ("/instructions/0/declaration/amount_raw", json!("99")),
                    ("/instructions/1/declaration/amount_raw", json!("123")),
                    ("/instructions/2/declaration/amount_raw", json!("17")),
                    ("/instructions/4/declaration/authority_type", json!(3)),
                    ("/instructions/4/declaration/new_authority", Value::Null),
                    ("/instructions/9/layout_status", json!("UNSUPPORTED_LAYOUT")),
                    (
                        "/instructions/10/declaration/operation",
                        json!("initialize_permanent_delegate"),
                    ),
                    (
                        "/instructions/11/declaration/operation",
                        json!("update_transfer_hook"),
                    ),
                    ("/instructions/12/layout_status", json!("PREFIX_ONLY")),
                    ("/instructions/12/declaration/mint", Value::Null),
                ],
            )?;
            for pointer in [
                "/instructions/10/declaration/new_authority",
                "/instructions/11/declaration/hook_program_id",
            ] {
                require(
                    report.pointer(pointer).is_some_and(|v| v.is_string()),
                    "missing extension authority",
                )?;
            }
            false
        }
        "sdk_token_decoder_isolation" => {
            let valid = checked(
                owner,
                token,
                Address::new_unique(),
                Address::new_unique(),
                Address::new_unique(),
            );
            let mut opaque = valid.clone();
            opaque.data = vec![255; 600];
            let (report, _) = legacy(binary, validator, &svm, &payer, &[opaque, valid])?;
            fields(
                &report,
                &[
                    (
                        "/instructions/0/layout_status",
                        json!("DECODER_UNAVAILABLE"),
                    ),
                    ("/instructions/1/declaration/amount_raw", json!("21")),
                ],
            )?;
            false
        }
        "sdk_v0_unresolved_token_isolation" => {
            let source1 = Address::new_unique();
            let source2 = Address::new_unique();
            let mint = Address::new_unique();
            let dst = Address::new_unique();
            let message = v0::Message::try_compile(
                &owner,
                &[
                    checked(owner, token, source1, mint, dst),
                    checked(owner, token, source2, mint, dst),
                ],
                &[AddressLookupTableAccount {
                    key: Address::new_unique(),
                    addresses: vec![source2],
                }],
                svm.latest_blockhash(),
            )?;
            require(
                message.address_table_lookups.len() == 1,
                "wrong lookup count",
            )?;
            let tx = VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer])?;
            let report = inspect(binary, validator, &tx)?;
            fields(
                &report,
                &[
                    ("/instructions/0/declaration/amount_raw", json!("21")),
                    (
                        "/instructions/0/declaration/source_account",
                        json!(source1.to_string()),
                    ),
                    (
                        "/instructions/1/layout_status",
                        json!("UNRESOLVED_ACCOUNTS"),
                    ),
                    ("/instructions/1/accounts/0/address", Value::Null),
                ],
            )?;
            false
        }
        "sdk_lookup_table_mutations" => {
            let (create, table) = create_lookup_table(owner, owner, 123);
            let additions = vec![Address::new_unique(), Address::new_unique()];
            let invalid = instruction(
                ALT.parse()?,
                [vec![2, 0, 0, 0], u64::MAX.to_le_bytes().to_vec()].concat(),
                vec![w(table), authority(owner)],
            );
            let (report, _) = legacy(
                binary,
                validator,
                &svm,
                &payer,
                &[
                    create,
                    extend_lookup_table(table, owner, Some(owner), additions),
                    freeze_lookup_table(table, owner),
                    deactivate_lookup_table(table, owner),
                    close_lookup_table(table, owner, owner),
                    invalid,
                ],
            )?;
            require(
                column(&report, "/declaration/operation", 5)?
                    == json!([
                        "create_lookup_table",
                        "extend_lookup_table",
                        "freeze_lookup_table",
                        "deactivate_lookup_table",
                        "close_lookup_table"
                    ]),
                "wrong lookup operations",
            )?;
            fields(
                &report,
                &[
                    ("/instructions/0/declaration/recent_slot_raw", json!("123")),
                    ("/instructions/1/accounts/0/role", json!("lookup_table")),
                    ("/instructions/4/accounts/2/role", json!("recipient")),
                    ("/instructions/5/layout_status", json!("UNSUPPORTED_LAYOUT")),
                ],
            )?;
            require(
                report["instructions"][1]["declaration"]["new_addresses"]
                    .as_array()
                    .is_some_and(|a| a.len() == 2),
                "wrong address count",
            )?;
            false
        }
        "runtime_ata_create_and_idempotent" => {
            let mint = Address::new_unique();
            let mut mint_data = vec![0; Mint::LEN];
            Mint::pack(
                Mint {
                    mint_authority: COption::Some(owner),
                    supply: 0,
                    decimals: 6,
                    is_initialized: true,
                    freeze_authority: COption::None,
                },
                &mut mint_data,
            )?;
            svm.set_account(mint, account(token, mint_data))?;
            let ata = ata_address(owner, mint, token, ata_program);
            for (opcode, operation) in [(0, "create"), (1, "create_idempotent")] {
                let (report, tx) = legacy(
                    binary,
                    validator,
                    &svm,
                    &payer,
                    &[instruction(
                        ata_program,
                        vec![opcode],
                        ata_accounts(owner, owner, mint, token, ata),
                    )],
                )?;
                fields(
                    &report,
                    &[
                        ("/instructions/0/declaration/operation", json!(operation)),
                        (
                            "/instructions/0/declaration/static_program_roles_match",
                            json!(true),
                        ),
                    ],
                )?;
                execute(&mut svm, tx, None)?;
                let saved = svm.get_account(&ata).ok_or("ATA missing")?;
                let token_state = state(&svm, &ata)?;
                require(
                    saved.owner == token
                        && token_state.owner == owner
                        && token_state.mint == mint
                        && token_state.amount == 0,
                    "wrong ATA state",
                )?;
            }
            true
        }
        _ => return Err("unknown programs preview case".into()),
    };
    Ok(json!({"comparison":"PASS","runtime":if execute_case {"EXECUTED"} else {"NOT_RUN"}}))
}

pub(crate) fn run(binary: &Path, output: &Path, validator: &Path) -> Result<()> {
    let names = [
        "sdk_compute_budget",
        "sdk_memo_payload_omitted",
        "invalid_and_opaque_layouts",
        "sdk_ata_declared_roles",
        "sdk_token_instruction_inventory",
        "sdk_token_decoder_isolation",
        "sdk_v0_unresolved_token_isolation",
        "sdk_lookup_table_mutations",
        "runtime_ata_create_and_idempotent",
        "versioned_input_error",
    ];
    let mut suite = crate::acceptance::Suite::new(
        output,
        &names.map(str::to_owned),
        json!({
            "schema_version":1,
            "scope":"ten original programs preview cases",
            "binary_sha256":digest(&std::fs::read(binary)?),
            "validator_sha256":digest(&std::fs::read(validator)?)
        }),
    )?;
    for name in names {
        suite.record(name, run_case(binary, validator, name))?;
    }
    suite.finish()
}
