//! Independent local SPL and Token-2022 state transitions, including rejection.
use crate::{digest, eq, invoke, require, Result};
use litesvm::LiteSVM;
use serde_json::{json, Value};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_message::{Message, VersionedMessage};
use solana_program_option::COption;
use solana_program_pack::Pack;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_error::TransactionError;
use spl_token_interface::state::{Account as TokenAccount, AccountState, Mint};
use std::path::Path;

const TOKEN: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TOKEN_2022: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

fn account(program: Address, data: Vec<u8>) -> Account {
    Account {
        lamports: 10_000_000,
        data,
        owner: program,
        executable: false,
        rent_epoch: 0,
    }
}

fn data(svm: &LiteSVM, address: &Address) -> Result<Vec<u8>> {
    Ok(svm.get_account(address).ok_or("missing token state")?.data)
}

fn state(svm: &LiteSVM, address: &Address) -> Result<TokenAccount> {
    Ok(TokenAccount::unpack(&data(svm, address)?)?)
}

fn w(key: Address) -> AccountMeta {
    AccountMeta::new(key, false)
}

fn r(key: Address) -> AccountMeta {
    AccountMeta::new_readonly(key, false)
}

fn authority(key: Address) -> AccountMeta {
    AccountMeta::new_readonly(key, true)
}

fn instruction(program: Address, data: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
    Instruction {
        program_id: program,
        data,
        accounts,
    }
}

fn amount_data(opcode: u8, amount: u64) -> Vec<u8> {
    [vec![opcode], amount.to_le_bytes().to_vec()].concat()
}

fn transaction(
    svm: &LiteSVM,
    payer: &Keypair,
    signers: &[&Keypair],
    instructions: &[Instruction],
) -> Result<VersionedTransaction> {
    let msg =
        Message::new_with_blockhash(instructions, Some(&payer.pubkey()), &svm.latest_blockhash());
    Ok(VersionedTransaction::try_new(
        VersionedMessage::Legacy(msg),
        signers,
    )?)
}

fn execute(
    svm: &mut LiteSVM,
    tx: VersionedTransaction,
    expected_error: Option<(u8, u32)>,
) -> Result<Value> {
    let outcome = svm.send_transaction(tx);
    if let Some((index, custom)) = expected_error {
        let err = outcome.err().ok_or("unexpected runtime success")?;
        require(
            err.err == TransactionError::InstructionError(index, InstructionError::Custom(custom)),
            format!("unexpected runtime rejection: {:?}", err.err),
        )?;
        Ok(json!({"instruction_index":index,"custom_error":custom}))
    } else {
        outcome.map_err(|e| format!("{e:?}"))?;
        Ok(Value::Null)
    }
}

struct TokenFixture {
    svm: LiteSVM,
    owner: Keypair,
    delegate: Keypair,
    mint: Address,
    source: Address,
    destination: Address,
    program: Address,
}

impl TokenFixture {
    fn new() -> Result<Self> {
        let mut svm = LiteSVM::new();
        let owner = Keypair::new();
        let delegate = Keypair::new();
        let mint = Address::new_unique();
        let source = Address::new_unique();
        let destination = Address::new_unique();
        let program: Address = TOKEN.parse()?;
        for (key, balance) in [(owner.pubkey(), 10_000_000), (delegate.pubkey(), 1_000_000)] {
            svm.airdrop(&key, balance).map_err(|e| format!("{e:?}"))?;
        }
        let mut mint_data = vec![0; Mint::LEN];
        Mint::pack(
            Mint {
                mint_authority: COption::Some(owner.pubkey()),
                supply: 1000,
                decimals: 6,
                is_initialized: true,
                freeze_authority: COption::None,
            },
            &mut mint_data,
        )?;
        svm.set_account(mint, account(program, mint_data))?;
        for (key, amount) in [(source, 1000), (destination, 0)] {
            let mut raw = vec![0; TokenAccount::LEN];
            TokenAccount::pack(
                TokenAccount {
                    mint,
                    owner: owner.pubkey(),
                    amount,
                    delegate: COption::None,
                    state: AccountState::Initialized,
                    is_native: COption::None,
                    delegated_amount: 0,
                    close_authority: COption::None,
                },
                &mut raw,
            )?;
            svm.set_account(key, account(program, raw))?;
        }
        Ok(Self {
            svm,
            owner,
            delegate,
            mint,
            source,
            destination,
            program,
        })
    }

    fn transfer(&self, amount: u64, auth: Address) -> Instruction {
        let mut bytes = amount_data(12, amount);
        bytes.push(6);
        instruction(
            self.program,
            bytes,
            vec![
                w(self.source),
                r(self.mint),
                w(self.destination),
                authority(auth),
            ],
        )
    }

    fn approve(&self, amount: u64) -> Instruction {
        instruction(
            self.program,
            amount_data(4, amount),
            vec![
                w(self.source),
                r(self.delegate.pubkey()),
                authority(self.owner.pubkey()),
            ],
        )
    }
}

pub(crate) fn spl(binary: &Path, operation: &str, wrong: bool) -> Result<Value> {
    let mut f = TokenFixture::new()?;
    let auth = if wrong {
        f.delegate.pubkey()
    } else {
        f.owner.pubkey()
    };
    let ix = match operation {
        "transfer_checked" => f.transfer(123, auth),
        "approve" => f.approve(123),
        "set_authority" => instruction(
            f.program,
            [vec![6, 2, 1], f.delegate.pubkey().as_ref().to_vec()].concat(),
            vec![w(f.source), authority(auth)],
        ),
        _ => return Err("unsupported test operation".into()),
    };
    let signers = if wrong {
        vec![&f.owner, &f.delegate]
    } else {
        vec![&f.owner]
    };
    let tx = transaction(&f.svm, &f.owner, &signers, &[ix])?;
    let raw = wincode::serialize(&tx)?;
    let before = data(&f.svm, &f.source)?;
    let destination_before = data(&f.svm, &f.destination)?;
    let rejection = execute(&mut f.svm, tx, wrong.then_some((0, 4)))?;
    let source = state(&f.svm, &f.source)?;
    let destination = state(&f.svm, &f.destination)?;
    if wrong {
        require(
            data(&f.svm, &f.source)? == before
                && data(&f.svm, &f.destination)? == destination_before,
            "rejected transfer mutated state",
        )?;
    } else {
        match operation {
            "transfer_checked" => require(
                source.amount == 877 && destination.amount == 123,
                "unexpected transfer balance",
            )?,
            "approve" => require(
                source.delegate == COption::Some(f.delegate.pubkey())
                    && source.delegated_amount == 123,
                "unexpected delegate state",
            )?,
            _ => require(
                source.owner == f.delegate.pubkey(),
                "unexpected account owner",
            )?,
        }
    }
    let report = invoke(
        binary,
        &["inspect", "@wire", "--offline", "--report-v2"],
        &raw,
        0,
    )?;
    let kind = match operation {
        "transfer_checked" => "checked_token_transfer",
        "approve" => "delegate_approval",
        _ => "authority_change",
    };
    eq(&report, "/effects/0/kind", json!(kind))?;
    let program = invoke(binary, &["programs", "@wire", "--offline"], &raw, 0)?;
    let declaration = &program["instructions"][0]["declaration"];
    for (p, value) in [
        ("/kind", json!("token")),
        ("/operation", json!(operation)),
        ("/source_account", json!(f.source.to_string())),
        ("/authority", json!(auth.to_string())),
    ] {
        eq(declaration, p, value)?;
    }
    eq(&program, "/signing_authorization", json!("NOT_AUTHORIZED"))?;
    let authority_report = invoke(binary, &["authority", "@wire", "--offline"], &raw, 0)?;
    for (p, value) in [
        ("/authorization_proven", json!(false)),
        ("/execution_proven", json!(false)),
        ("/signing_authorization", json!("NOT_AUTHORIZED")),
    ] {
        eq(&authority_report, p, value)?;
    }
    let changes = authority_report["changes"]
        .as_array()
        .ok_or("missing authority changes")?;
    match operation {
        "transfer_checked" => {
            eq(&report, "/effects/0/amount_raw", json!("123"))?;
            eq(declaration, "/mint", json!(f.mint.to_string()))?;
            eq(
                declaration,
                "/destination_account",
                json!(f.destination.to_string()),
            )?;
            eq(declaration, "/amount_raw", json!("123"))?;
            eq(declaration, "/decimals", json!(6))?;
            require(changes.is_empty(), "unexpected authority changes")?;
        }
        "approve" => {
            eq(
                &report,
                "/effects/0/delegate",
                json!(f.delegate.pubkey().to_string()),
            )?;
            eq(&report, "/effects/0/amount_raw", json!("123"))?;
            eq(
                declaration,
                "/delegate",
                json!(f.delegate.pubkey().to_string()),
            )?;
            eq(declaration, "/amount_raw", json!("123"))?;
            require(changes.len() == 1, "wrong delegate change count")?;
            for (p, value) in [
                ("/action", json!("set_delegate")),
                (
                    "/proposed_authority",
                    json!(f.delegate.pubkey().to_string()),
                ),
                ("/declared_delegate_limit_raw", json!("123")),
                ("/target", json!(f.source.to_string())),
                ("/authority_required_signer", json!(true)),
            ] {
                eq(&changes[0], p, value)?;
            }
        }
        _ => {
            eq(
                &report,
                "/effects/0/new_authority",
                json!(f.delegate.pubkey().to_string()),
            )?;
            eq(
                declaration,
                "/new_authority",
                json!(f.delegate.pubkey().to_string()),
            )?;
            eq(declaration, "/authority_type", json!(2))?;
            require(changes.len() == 1, "wrong owner change count")?;
            eq(&changes[0], "/control_scope", json!("token_account_owner"))?;
            eq(
                &changes[0],
                "/proposed_authority",
                json!(f.delegate.pubkey().to_string()),
            )?;
        }
    }
    Ok(json!({
        "comparison":"PASS","program_inventory":"PASS","authority_inventory":"PASS",
        "runtime_outcome":if wrong {"REJECTED"} else {"EXECUTED"},
        "runtime_error":rejection,"hguet_effect":kind,"source_amount_after":source.amount,
        "wire_sha256":digest(&raw)
    }))
}

pub(crate) fn rollback(binary: &Path) -> Result<Value> {
    let mut f = TokenFixture::new()?;
    let tx = transaction(
        &f.svm,
        &f.owner,
        &[&f.owner],
        &[f.approve(99), f.transfer(1001, f.owner.pubkey())],
    )?;
    let raw = wincode::serialize(&tx)?;
    let report = invoke(binary, &["report", "@wire", "--offline"], &raw, 0)?;
    for (p, value) in [
        ("/signing_authorization", json!("NOT_AUTHORIZED")),
        ("/execution_proven", json!(false)),
        ("/wire/observed_net_changes", Value::Null),
        (
            "/authority/changes/0/declared_delegate_limit_raw",
            json!("99"),
        ),
        ("/wire/asset_totals/0/declared_debit_raw", json!("1001")),
    ] {
        eq(&report, p, value)?;
    }
    let addresses = [f.source, f.destination, f.mint];
    let snapshot = |svm: &LiteSVM| {
        addresses
            .iter()
            .map(|key| data(svm, key))
            .collect::<Result<Vec<_>>>()
    };
    let before = snapshot(&f.svm)?;
    let rejection = execute(&mut f.svm, tx, Some((1, 1)))?;
    require(
        snapshot(&f.svm)? == before,
        "failed token transaction did not roll back",
    )?;
    require(
        state(&f.svm, &f.source)?.delegate == COption::None,
        "delegate persisted after rollback",
    )?;
    Ok(
        json!({"comparison":"PASS","declared_delegate_limit_raw":"99","actual_delegate":null,"rejection":rejection,"wire_sha256":digest(&raw)}),
    )
}

fn read_u64(raw: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        raw.get(offset..offset + 8)
            .ok_or("truncated token extension")?
            .try_into()?,
    ))
}

pub(crate) fn fee(binary: &Path, expected_fee: u64) -> Result<Value> {
    let mut svm = LiteSVM::new();
    let owner = Keypair::new();
    let mint = Address::new_unique();
    let source = Address::new_unique();
    let destination = Address::new_unique();
    let program: Address = TOKEN_2022.parse()?;
    svm.airdrop(&owner.pubkey(), 10_000_000)
        .map_err(|e| format!("{e:?}"))?;
    let submit = |svm: &mut LiteSVM, instructions: &[Instruction]| -> Result<()> {
        let tx = transaction(svm, &owner, &[&owner], instructions)?;
        execute(svm, tx, None)?;
        Ok(())
    };
    // Same independently defined layouts and actual initialization as the
    // existing SDK driver; no HGUET decoder is used to prepare account state.
    svm.set_account(mint, account(program, vec![0; 278]))?;
    let config = [
        vec![26, 0, 0, 0],
        100u16.to_le_bytes().to_vec(),
        100u64.to_le_bytes().to_vec(),
    ]
    .concat();
    let init_mint = [vec![20, 6], owner.pubkey().as_ref().to_vec(), vec![0]].concat();
    submit(
        &mut svm,
        &[
            instruction(program, config, vec![w(mint)]),
            instruction(program, init_mint, vec![w(mint)]),
        ],
    )?;
    for address in [source, destination] {
        svm.set_account(address, account(program, vec![0; 178]))?;
        submit(
            &mut svm,
            &[instruction(
                program,
                [vec![18], owner.pubkey().as_ref().to_vec()].concat(),
                vec![w(address), r(mint)],
            )],
        )?;
    }
    submit(
        &mut svm,
        &[instruction(
            program,
            amount_data(7, 1000),
            vec![w(mint), w(source), authority(owner.pubkey())],
        )],
    )?;
    let before = (data(&svm, &source)?, data(&svm, &destination)?);
    let transfer = [
        vec![26, 1],
        123u64.to_le_bytes().to_vec(),
        vec![6],
        expected_fee.to_le_bytes().to_vec(),
    ]
    .concat();
    let tx = transaction(
        &svm,
        &owner,
        &[&owner],
        &[instruction(
            program,
            transfer,
            vec![
                w(source),
                r(mint),
                w(destination),
                authority(owner.pubkey()),
            ],
        )],
    )?;
    let raw = wincode::serialize(&tx)?;
    let rejected = expected_fee != 2;
    let rejection = execute(&mut svm, tx, rejected.then_some((0, 32)))?;
    let after = (data(&svm, &source)?, data(&svm, &destination)?);
    if rejected {
        require(before == after, "wrong fee changed account state")?;
    } else {
        require(
            read_u64(&after.0, 64)? == 877
                && read_u64(&after.1, 64)? == 121
                && read_u64(&after.1, 170)? == 2,
            "unexpected fee accounting",
        )?;
    }
    let report = invoke(
        binary,
        &["inspect", "@wire", "--offline", "--report-v2"],
        &raw,
        0,
    )?;
    eq(&report, "/effects/0/kind", json!("checked_token_transfer"))?;
    eq(&report, "/effects/0/amount_raw", json!("123"))?;
    eq(
        &report,
        "/effects/0/expected_fee_raw",
        json!(expected_fee.to_string()),
    )?;
    let inventory = invoke(binary, &["programs", "@wire", "--offline"], &raw, 0)?;
    let declaration = &inventory["instructions"][0]["declaration"];
    for (p, v) in [
        ("/kind", json!("token2022_extension")),
        ("/operation", json!("transfer_checked_with_fee")),
        ("/layout_checked", json!(true)),
        ("/source_account", json!(source.to_string())),
        ("/destination_account", json!(destination.to_string())),
        ("/mint", json!(mint.to_string())),
        ("/declared_amount_raw", json!("123")),
        ("/expected_fee_raw", json!(expected_fee.to_string())),
        ("/decimals", json!(6)),
    ] {
        eq(declaration, p, v)?;
    }
    eq(
        &inventory,
        "/signing_authorization",
        json!("NOT_AUTHORIZED"),
    )?;
    let flow = invoke(binary, &["flow", "@wire", "--offline"], &raw, 0)?;
    for (p, v) in [
        ("/asset_totals/0/declared_debit_raw", json!("123")),
        (
            "/asset_totals/0/declared_expected_fee_raw",
            json!(expected_fee.to_string()),
        ),
        ("/flows/0/declared_decimals", json!(6)),
        ("/execution_status", json!("NOT_PERFORMED")),
        ("/observed_net_changes", Value::Null),
    ] {
        eq(&flow, p, v)?;
    }
    Ok(
        json!({"comparison":"PASS","flow_inventory":"PASS","program_inventory":"PASS","runtime_outcome":if rejected {"REJECTED"} else {"EXECUTED"},"runtime_error":rejection,"wire_amount":123,"expected_fee":expected_fee,"source_debit":if rejected {0} else {123},"destination_credit":if rejected {0} else {121},"withheld_fee":if rejected {0} else {2},"runtime_validation":"PASS","hguet_effect_coverage":"WIRE_DECLARATION_ONLY","wire_sha256":digest(&raw)}),
    )
}

// Separate authority preview port: preserve execution and wire declarations as
// different kinds of evidence. These cases are a subset of the legacy suite.
fn authority_inspect(f: &TokenFixture, binary: &Path, ix: Instruction) -> Result<Value> {
    let tx = transaction(&f.svm, &f.owner, &[&f.owner], &[ix])?;
    let raw = wincode::serialize(&tx)?;
    let report = invoke(binary, &["authority", "@wire", "--offline"], &raw, 0)?;
    eq(
        &report,
        "/message_sha256",
        json!(digest(&wincode::serialize(&tx.message)?)),
    )?;
    eq(&report, "/execution_proven", json!(false))?;
    eq(&report, "/authorization_proven", json!(false))?;
    eq(&report, "/signing_authorization", json!("NOT_AUTHORIZED"))?;
    let changes = report["changes"]
        .as_array()
        .ok_or("missing authority changes")?;
    require(changes.len() == 1, "wrong authority change count")?;
    eq(&changes[0], "/instruction_index", json!(0))?;
    eq(
        &changes[0],
        "/evidence_ref",
        json!("/program_report/instructions/0"),
    )?;
    eq(
        &report,
        "/program_report/instructions/0/instruction_index",
        json!(0),
    )?;
    Ok(report)
}

fn authority_execute(f: &mut TokenFixture, binary: &Path, ix: Instruction) -> Result<Value> {
    let report = authority_inspect(f, binary, ix.clone())?;
    let tx = transaction(&f.svm, &f.owner, &[&f.owner], &[ix])?;
    execute(&mut f.svm, tx, None)?;
    Ok(report)
}

fn authority_runtime(binary: &Path, case: &str) -> Result<Value> {
    let mut f = TokenFixture::new()?;
    let auth = authority(f.owner.pubkey());
    match case {
        "runtime_delegate_revoke" => {
            let approve = f.approve(200);
            let report = authority_execute(&mut f, binary, approve)?;
            eq(
                &report,
                "/changes/0/declared_delegate_limit_raw",
                json!("200"),
            )?;
            let approved = state(&f.svm, &f.source)?;
            require(
                approved.delegate == COption::Some(f.delegate.pubkey())
                    && approved.delegated_amount == 200
                    && approved.amount == 1000,
                "unexpected approval state",
            )?;
            let revoke = instruction(f.program, vec![5], vec![w(f.source), auth]);
            let report = authority_execute(&mut f, binary, revoke)?;
            eq(&report, "/changes/0/action", json!("revoke_delegate"))?;
            let revoked = state(&f.svm, &f.source)?;
            require(
                revoked.delegate == COption::None
                    && revoked.delegated_amount == 0
                    && revoked.amount == 1000,
                "revoke did not clear the delegation",
            )?;
        }
        "runtime_freeze_thaw" => {
            let mut mint = Mint::unpack(&data(&f.svm, &f.mint)?)?;
            mint.freeze_authority = COption::Some(f.owner.pubkey());
            let mut raw = vec![0; Mint::LEN];
            Mint::pack(mint, &mut raw)?;
            f.svm.set_account(f.mint, account(f.program, raw))?;
            for (opcode, action, expected) in [
                (10, "freeze", AccountState::Frozen),
                (11, "thaw", AccountState::Initialized),
            ] {
                let ix = instruction(
                    f.program,
                    vec![opcode],
                    vec![w(f.source), r(f.mint), auth.clone()],
                );
                let report = authority_execute(&mut f, binary, ix)?;
                eq(&report, "/changes/0/action", json!(action))?;
                eq(
                    &report,
                    "/changes/0/control_scope",
                    json!("token_account_state"),
                )?;
                let token = state(&f.svm, &f.source)?;
                require(
                    token.state == expected && token.amount == 1000,
                    "unexpected freeze/thaw state",
                )?;
            }
        }
        "runtime_mint_authority_removal" => {
            let ix = instruction(f.program, vec![6, 0, 0], vec![w(f.mint), auth]);
            let report = authority_execute(&mut f, binary, ix)?;
            eq(&report, "/changes/0/control_scope", json!("mint_authority"))?;
            eq(
                &report,
                "/changes/0/action",
                json!("request_authority_removal"),
            )?;
            eq(&report, "/changes/0/proposed_authority", Value::Null)?;
            let mint = Mint::unpack(&data(&f.svm, &f.mint)?)?;
            require(
                mint.mint_authority == COption::None,
                "mint authority persisted",
            )?;
            require(mint.supply == 1000, "mint supply unexpectedly changed")?;
        }
        "runtime_close_empty_token_account" => {
            require(
                state(&f.svm, &f.destination)?.amount == 0,
                "account not empty",
            )?;
            let recipient = f.owner.pubkey();
            let ix = instruction(
                f.program,
                vec![9],
                vec![w(f.destination), w(recipient), auth],
            );
            let report = authority_execute(&mut f, binary, ix)?;
            eq(&report, "/changes/0/action", json!("close_account"))?;
            eq(
                &report,
                "/changes/0/recipient",
                json!(recipient.to_string()),
            )?;
            require(
                f.svm
                    .get_account(&f.destination)
                    .is_none_or(|a| a.lamports == 0),
                "closed account retained lamports",
            )?;
        }
        _ => return Err("unknown authority runtime case".into()),
    }
    Ok(json!({"comparison":"PASS","runtime":"EXECUTED","wire_evidence":"PASS"}))
}

pub(crate) fn authority_preview_runtime(binary: &Path, path: &Path) -> Result<()> {
    let names = [
        "runtime_delegate_revoke",
        "runtime_freeze_thaw",
        "runtime_mint_authority_removal",
        "runtime_close_empty_token_account",
    ];
    let mut suite = crate::acceptance::Suite::new(
        path,
        &names.map(str::to_owned),
        json!({
            "schema_version":1,
            "scope":"authority preview runtime subset only",
            "legacy_suite_complete":false,
            "schema_validation_performed":false,
            "litesvm":"0.15.2",
            "binary_sha256":digest(&std::fs::read(binary)?)
        }),
    )?;
    for name in names {
        suite.record(name, authority_runtime(binary, name))?;
    }
    suite.finish()
}
