//! Independent Token-2022 state transitions and report comparisons.
use super::{
    account, authority, data, execute, instruction, r, read_u64, transaction, w, TOKEN_2022,
};
use crate::{digest, eq, invoke, require, Result};
use litesvm::LiteSVM;
use serde_json::{json, Value};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use std::path::Path;

// Read TLV independently from HGUET. Reject a truncated header or value.
fn extension(raw: &[u8], tag: u16, length: usize) -> Result<&[u8]> {
    let mut offset = 166;
    while let Some(header) = raw.get(offset..offset + 4) {
        let kind = u16::from_le_bytes(header[..2].try_into()?);
        let size = usize::from(u16::from_le_bytes(header[2..].try_into()?));
        let end = offset + 4 + size;
        let value = raw.get(offset + 4..end).ok_or("truncated extension")?;
        if kind == tag {
            require(size == length, "unexpected extension length")?;
            return Ok(value);
        }
        offset = end;
    }
    Err(format!("extension {tag} missing").into())
}

struct Runtime<'a> {
    binary: &'a Path,
    svm: LiteSVM,
    owner: Keypair,
    other: Keypair,
    mint: Address,
    program: Address,
}

impl<'a> Runtime<'a> {
    fn new(binary: &'a Path) -> Result<Self> {
        let mut svm = LiteSVM::new();
        let owner = Keypair::new();
        let other = Keypair::new();
        for key in [owner.pubkey(), other.pubkey()] {
            svm.airdrop(&key, 100_000_000)
                .map_err(|e| format!("{e:?}"))?;
        }
        Ok(Self {
            binary,
            svm,
            owner,
            other,
            mint: Address::new_unique(),
            program: TOKEN_2022.parse()?,
        })
    }

    fn ix(&self, bytes: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
        instruction(self.program, bytes, accounts)
    }

    fn send(
        &mut self,
        instructions: &[Instruction],
        other_signs: bool,
        expected_error: Option<u32>,
    ) -> Result<(Value, Value)> {
        let mut signers = vec![&self.owner];
        if other_signs {
            signers.push(&self.other);
        }
        let tx = transaction(&self.svm, &self.owner, &signers, instructions)?;
        let raw = wincode::serialize(&tx)?;
        let report = invoke(self.binary, &["report", "-", "--offline"], &raw, 0)?;
        eq(&report, "/signing_authorization", json!("NOT_AUTHORIZED"))?;
        eq(&report, "/execution_proven", json!(false))?;
        eq(&report, "/wire/observed_net_changes", Value::Null)?;
        let rejection = execute(&mut self.svm, tx, expected_error.map(|e| (0, e)))?;
        Ok((
            report,
            json!({"wire_sha256":digest(&raw),"runtime_error":rejection}),
        ))
    }

    fn init_mint(&mut self, length: usize, ix: Instruction) -> Result<(Value, Value)> {
        self.svm
            .set_account(self.mint, account(self.program, vec![0; length]))?;
        let init = self.ix(
            [vec![20, 6], self.owner.pubkey().as_ref().to_vec(), vec![0]].concat(),
            vec![w(self.mint)],
        );
        self.send(&[ix, init], false, None)
    }

    fn token_account(&mut self, length: usize, immutable: bool) -> Result<Address> {
        let key = Address::new_unique();
        self.svm
            .set_account(key, account(self.program, vec![0; length]))?;
        let mut instructions = Vec::new();
        if immutable {
            instructions.push(self.ix(vec![22], vec![w(key)]));
        }
        instructions.push(self.ix(
            [vec![18], self.owner.pubkey().as_ref().to_vec()].concat(),
            vec![w(key), r(self.mint)],
        ));
        self.send(&instructions, false, None)?;
        Ok(key)
    }

    fn mint_to(&mut self, destination: Address, amount: u64) -> Result<()> {
        let ix = self.ix(
            [vec![7], amount.to_le_bytes().to_vec()].concat(),
            vec![w(self.mint), w(destination), authority(self.owner.pubkey())],
        );
        self.send(&[ix], false, None)?;
        Ok(())
    }

    fn bytes(&self, key: Address) -> Result<Vec<u8>> {
        data(&self.svm, &key)
    }

    fn balances(&self, source: Address, destination: Address) -> Result<(u64, u64)> {
        Ok((
            read_u64(&self.bytes(source)?, 64)?,
            read_u64(&self.bytes(destination)?, 64)?,
        ))
    }

    fn checked(
        &self,
        source: Address,
        destination: Address,
        amount: u64,
        signer: Address,
    ) -> Instruction {
        self.ix(
            [vec![12], amount.to_le_bytes().to_vec(), vec![6]].concat(),
            vec![w(source), r(self.mint), w(destination), authority(signer)],
        )
    }

    fn mint_extension(&self, tag: u16, length: usize) -> Result<Vec<u8>> {
        Ok(extension(&self.bytes(self.mint)?, tag, length)?.to_vec())
    }
}

fn permanent_delegate(binary: &Path) -> Result<Value> {
    let mut rt = Runtime::new(binary)?;
    let delegate = rt.other.pubkey();
    let ix = rt.ix(
        [vec![35], delegate.as_ref().to_vec()].concat(),
        vec![w(rt.mint)],
    );
    let (report, init) = rt.init_mint(202, ix)?;
    eq(
        &report,
        "/authority/changes/0/control_scope",
        json!("mint_permanent_delegate"),
    )?;
    eq(
        &report,
        "/authority/changes/0/proposed_authority",
        json!(delegate.to_string()),
    )?;
    require(
        rt.mint_extension(12, 32)?.as_slice() == delegate.as_ref(),
        "permanent delegate state mismatch",
    )?;
    let src = rt.token_account(165, false)?;
    let dst = rt.token_account(165, false)?;
    rt.mint_to(src, 1000)?;
    require(
        rt.bytes(src)?.get(72..76) == Some(&[0; 4][..]),
        "unexpected account delegate",
    )?;
    let ix = rt.checked(src, dst, 123, delegate);
    let (report, transfer) = rt.send(&[ix], true, None)?;
    require(rt.balances(src, dst)? == (877, 123), "wrong balances")?;
    eq(
        &report,
        "/wire/asset_totals/0/declared_debit_raw",
        json!("123"),
    )?;
    eq(
        &report,
        "/wire/program_report/instructions/0/declaration/authority",
        json!(delegate.to_string()),
    )?;
    Ok(json!({
        "init":init,"transfer":transfer,"source_after":877,
        "destination_after":123,"account_delegate_present":false
    }))
}

fn transfer_hook_config(binary: &Path) -> Result<Value> {
    let mut rt = Runtime::new(binary)?;
    let hook = Address::new_unique();
    let replacement = Address::new_unique();
    let owner = rt.owner.pubkey();
    let other = rt.other.pubkey();
    let ix = rt.ix(
        [vec![36, 0], owner.as_ref().to_vec(), hook.as_ref().to_vec()].concat(),
        vec![w(rt.mint)],
    );
    let (report, init) = rt.init_mint(234, ix)?;
    eq(
        &report,
        "/authority/changes/0/control_scope",
        json!("mint_transfer_hook"),
    )?;
    eq(
        &report,
        "/authority/changes/0/proposed_hook_program",
        json!(hook.to_string()),
    )?;
    require(
        rt.mint_extension(14, 64)? == [owner.as_ref(), hook.as_ref()].concat(),
        "hook initialization state mismatch",
    )?;
    let before = rt.bytes(rt.mint)?;
    let ix = rt.ix(
        [vec![36, 1], replacement.as_ref().to_vec()].concat(),
        vec![w(rt.mint), authority(other)],
    );
    let (_, denied) = rt.send(&[ix], true, Some(4))?;
    require(rt.bytes(rt.mint)? == before, "rejected update mutated mint")?;
    let ix = rt.ix(
        [vec![36, 1], replacement.as_ref().to_vec()].concat(),
        vec![w(rt.mint), authority(owner)],
    );
    let (report, update) = rt.send(&[ix], false, None)?;
    eq(
        &report,
        "/authority/changes/0/proposed_hook_program",
        json!(replacement.to_string()),
    )?;
    require(
        &rt.mint_extension(14, 64)?[32..] == replacement.as_ref(),
        "hook replacement state mismatch",
    )?;
    let ix = rt.ix(
        [vec![36, 1], vec![0; 32]].concat(),
        vec![w(rt.mint), authority(owner)],
    );
    let (report, remove) = rt.send(&[ix], false, None)?;
    eq(
        &report,
        "/authority/changes/0/proposed_hook_program",
        Value::Null,
    )?;
    require(
        rt.mint_extension(14, 64)?[32..] == [0; 32],
        "hook removal state mismatch",
    )?;
    Ok(json!({
        "init":init,"unauthorized":denied,"update":update,
        "remove":remove,"hook_cpi_executed":false
    }))
}

fn fee_lifecycle(binary: &Path) -> Result<Value> {
    let mut rt = Runtime::new(binary)?;
    let owner = rt.owner.pubkey();
    let other = rt.other.pubkey();
    let ix = rt.ix(
        [
            vec![26, 0, 1],
            owner.as_ref().to_vec(),
            vec![1],
            other.as_ref().to_vec(),
            100u16.to_le_bytes().to_vec(),
            100u64.to_le_bytes().to_vec(),
        ]
        .concat(),
        vec![w(rt.mint)],
    );
    let (_, init) = rt.init_mint(278, ix)?;
    let state = rt.mint_extension(1, 108)?;
    require(
        &state[..32] == owner.as_ref() && &state[32..64] == other.as_ref(),
        "fee authorities mismatch",
    )?;
    let src = rt.token_account(178, false)?;
    let dst = rt.token_account(178, false)?;
    rt.mint_to(src, 1000)?;
    let ix = rt.ix(
        [
            vec![26, 1],
            123u64.to_le_bytes().to_vec(),
            vec![6],
            2u64.to_le_bytes().to_vec(),
        ]
        .concat(),
        vec![w(src), r(rt.mint), w(dst), authority(owner)],
    );
    let (_, transfer) = rt.send(&[ix], false, None)?;
    require(rt.balances(src, dst)? == (877, 121), "wrong fee balances")?;
    require(
        extension(&rt.bytes(dst)?, 2, 8)? == 2u64.to_le_bytes(),
        "withheld fee mismatch",
    )?;
    let ix = rt.ix(vec![26, 4], vec![w(rt.mint), w(dst)]);
    let (_, harvest) = rt.send(&[ix], false, None)?;
    require(
        extension(&rt.bytes(dst)?, 2, 8)? == 0u64.to_le_bytes()
            && read_u64(&rt.mint_extension(1, 108)?, 64)? == 2,
        "harvest state mismatch",
    )?;
    let before = (rt.bytes(rt.mint)?, rt.bytes(dst)?);
    let ix = rt.ix(vec![26, 2], vec![w(rt.mint), w(dst), authority(owner)]);
    let (_, denied_withdraw) = rt.send(&[ix], false, Some(4))?;
    require(
        (rt.bytes(rt.mint)?, rt.bytes(dst)?) == before,
        "rejected withdrawal changed state",
    )?;
    let ix = rt.ix(vec![26, 2], vec![w(rt.mint), w(dst), authority(other)]);
    let (report, withdraw) = rt.send(&[ix], true, None)?;
    require(
        rt.balances(src, dst)? == (877, 123) && read_u64(&rt.mint_extension(1, 108)?, 64)? == 0,
        "withdrawal state mismatch",
    )?;
    eq(
        &report,
        "/wire/unquantified_instruction_indices",
        json!([0]),
    )?;
    eq(&report, "/wire/flows", json!([]))?;
    let update_bytes = [
        vec![26, 5],
        250u16.to_le_bytes().to_vec(),
        99u64.to_le_bytes().to_vec(),
    ]
    .concat();
    let before = rt.bytes(rt.mint)?;
    let ix = rt.ix(update_bytes.clone(), vec![w(rt.mint), authority(other)]);
    let (_, denied_config) = rt.send(&[ix], true, Some(4))?;
    require(
        rt.bytes(rt.mint)? == before,
        "rejected fee update mutated mint",
    )?;
    let ix = rt.ix(update_bytes, vec![w(rt.mint), authority(owner)]);
    let (report, update) = rt.send(&[ix], false, None)?;
    eq(
        &report,
        "/wire/program_report/instructions/0/declaration/fee_basis_points",
        json!(250),
    )?;
    eq(
        &report,
        "/wire/program_report/instructions/0/declaration/maximum_fee_raw",
        json!("99"),
    )?;
    eq(
        &report,
        "/authority/changes/0/control_scope",
        json!("mint_transfer_fee_config"),
    )?;
    let state = rt.mint_extension(1, 108)?;
    require(
        read_u64(&state, 98)? == 99 && state[106..108] == 250u16.to_le_bytes(),
        "future fee parameters mismatch",
    )?;
    Ok(json!({
        "init":init,"transfer":transfer,"harvest":harvest,"denied_withdraw":denied_withdraw,
        "withdraw":withdraw,"denied_config":denied_config,"update":update,
        "withdrawn_raw":2,"future_fee_bps":250,"future_fee_maximum_raw":99,
        "active_fee_not_inferred":true
    }))
}

fn nontransferable(binary: &Path) -> Result<Value> {
    let mut rt = Runtime::new(binary)?;
    let ix = rt.ix(vec![32], vec![w(rt.mint)]);
    let (report, init) = rt.init_mint(170, ix)?;
    eq(
        &report,
        "/wire/program_report/instructions/0/layout_status",
        json!("PREFIX_ONLY"),
    )?;
    require(
        rt.mint_extension(9, 0)?.is_empty(),
        "nontransferable extension mismatch",
    )?;
    let src = rt.token_account(174, true)?;
    let dst = rt.token_account(174, true)?;
    rt.mint_to(src, 1000)?;
    let before = (rt.bytes(src)?, rt.bytes(dst)?);
    let ix = rt.checked(src, dst, 1, rt.owner.pubkey());
    let (report, denied) = rt.send(&[ix], false, Some(37))?;
    require(
        (rt.bytes(src)?, rt.bytes(dst)?) == before && rt.balances(src, dst)? == (1000, 0),
        "rejected transfer mutated balances",
    )?;
    eq(
        &report,
        "/wire/asset_totals/0/declared_debit_raw",
        json!("1"),
    )?;
    Ok(json!({
        "init":init,"denied":denied,"source_after":1000,"destination_after":0
    }))
}

pub(crate) fn run(binary: &Path, path: &Path) -> Result<()> {
    type Case = (&'static str, fn(&Path) -> Result<Value>);
    let cases: [Case; 4] = [
        ("permanent_delegate", permanent_delegate),
        ("transfer_hook_config", transfer_hook_config),
        ("fee_lifecycle", fee_lifecycle),
        ("nontransferable", nontransferable),
    ];
    let mut suite = crate::acceptance::Suite::new(
        path,
        &cases.map(|(name, _)| name.to_owned()),
        json!({
            "schema_version":1,
            "scope":"four Token-2022 extension state transition groups",
            "litesvm":"0.15.2",
            "binary_sha256":digest(&std::fs::read(binary)?)
        }),
    )?;
    for (name, case) in cases {
        suite.record(
            name,
            case(binary).map(|evidence| json!({"comparison":"PASS","evidence":evidence})),
        )?;
    }
    suite.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_reader_rejects_truncation_wrong_length_and_missing_tag() -> Result<()> {
        let mut raw = vec![0; 166];
        raw.extend_from_slice(&[12, 0, 2, 0, 1, 2]);
        assert_eq!(extension(&raw, 12, 2)?, &[1, 2]);
        assert!(extension(&raw, 12, 1).is_err());
        assert!(extension(&raw, 14, 2).is_err());
        raw.pop();
        assert!(extension(&raw, 12, 2).is_err());
        Ok(())
    }
}
