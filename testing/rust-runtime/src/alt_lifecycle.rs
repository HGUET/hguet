//! Independent ALT lifecycle: real local state, never inferred execution.
use crate::{digest, eq, invoke, require, Result};
use litesvm::LiteSVM;
use serde_json::{json, Value};
use solana_address::Address;
use solana_address_lookup_table_interface::instruction::{
    close_lookup_table, create_lookup_table, deactivate_lookup_table, extend_lookup_table,
    freeze_lookup_table,
};
use solana_clock::Clock;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_hash::Hash;
use solana_instruction::Instruction;
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_message::{v0, AddressLookupTableAccount, Message, VersionedMessage};
use solana_signer::Signer;
use solana_slot_hashes::SlotHashes;
use solana_system_interface::instruction::transfer;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_error::TransactionError;
use std::path::Path;

const ALT: &str = "AddressLookupTab1e1111111111111111111111111";

struct Runtime<'a> {
    binary: &'a Path,
    svm: LiteSVM,
    owner: Keypair,
    other: Keypair,
    recipient: Address,
    counter: u32,
}

impl<'a> Runtime<'a> {
    fn new(binary: &'a Path) -> Result<Self> {
        let mut rt = Self {
            binary,
            svm: LiteSVM::new(),
            owner: Keypair::new(),
            other: Keypair::new(),
            recipient: Address::new_unique(),
            counter: 0,
        };
        for key in [rt.owner.pubkey(), rt.other.pubkey(), rt.recipient] {
            rt.svm
                .airdrop(&key, 100_000_000)
                .map_err(|e| format!("{e:?}"))?;
        }
        rt.slot(100, &[99, 98])?;
        Ok(rt)
    }

    fn slot(&mut self, current: u64, history: &[u64]) -> Result<()> {
        self.svm.warp_to_slot(current);
        let entries: Vec<_> = history
            .iter()
            .map(|&s| {
                let mut raw = [0; 32];
                raw[..8].copy_from_slice(&s.to_le_bytes());
                (s, Hash::new_from_array(raw))
            })
            .collect();
        self.svm.set_sysvar(&SlotHashes::new(&entries));
        require(
            self.svm.get_sysvar::<Clock>().slot == current,
            "wrong controlled slot",
        )
    }

    fn snapshot(&self, table: Address) -> Result<Value> {
        let account = self.svm.get_account(&table).ok_or("missing ALT")?;
        let program: Address = ALT.parse()?;
        let raw = &account.data;
        require(
            account.owner == program && raw.len() >= 56 && (raw.len() - 56).is_multiple_of(32),
            "invalid ALT owner or size",
        )?;
        require(
            u32::from_le_bytes(raw[..4].try_into()?) == 1 && raw[21] <= 1,
            "invalid ALT metadata",
        )?;
        let key = |bytes: &[u8]| -> Result<String> {
            Ok(Address::new_from_array(bytes.try_into()?).to_string())
        };
        let auth = if raw[21] == 1 {
            Some(key(&raw[22..54])?)
        } else {
            None
        };
        let (addresses, remainder) = raw[56..].as_chunks::<32>();
        require(remainder.is_empty(), "invalid ALT address tail")?;
        let addresses: Vec<_> = addresses
            .iter()
            .map(|bytes| Address::new_from_array(*bytes).to_string())
            .collect();
        Ok(json!({
            "lamports":account.lamports,
            "deactivation_slot":u64::from_le_bytes(raw[4..12].try_into()?),
            "last_extended_slot":u64::from_le_bytes(raw[12..20].try_into()?),
            "start_index":raw[20],
            "authority":auth,
            "addresses":addresses,
            "data_sha256":digest(raw)
        }))
    }

    fn unique_budget(&mut self) -> Instruction {
        self.counter += 1;
        ComputeBudgetInstruction::set_compute_unit_limit(200_000 + self.counter)
    }

    fn inspect(&self, tx: &VersionedTransaction) -> Result<(Value, String)> {
        let raw = wincode::serialize(tx)?;
        let report = invoke(self.binary, &["report", "-", "--offline"], &raw, 0)?;
        eq(&report, "/signing_authorization", json!("NOT_AUTHORIZED"))?;
        eq(&report, "/execution_proven", json!(false))?;
        eq(&report, "/wire/observed_net_changes", Value::Null)?;
        Ok((report, digest(&raw)))
    }

    fn mutate(
        &mut self,
        ix: Instruction,
        table: Address,
        operation: &str,
        action: &str,
        other_signs: bool,
        error: Option<InstructionError>,
    ) -> Result<Value> {
        let instructions = [self.unique_budget(), ix];
        let message = Message::new_with_blockhash(
            &instructions,
            Some(&self.owner.pubkey()),
            &self.svm.latest_blockhash(),
        );
        let mut signers = vec![&self.owner];
        if other_signs {
            signers.push(&self.other);
        }
        let tx = VersionedTransaction::try_new(VersionedMessage::Legacy(message), &signers)?;
        let (report, wire_sha256) = self.inspect(&tx)?;
        let row = &report["wire"]["program_report"]["instructions"][1];
        eq(row, "/layout_status", json!("DECODED_DECLARATION"))?;
        eq(row, "/declaration/operation", json!(operation))?;
        eq(row, "/accounts/0/address", json!(table.to_string()))?;
        let changes = report["authority"]["changes"]
            .as_array()
            .ok_or("missing authority changes")?;
        require(changes.len() == 1, "wrong authority change count")?;
        eq(&changes[0], "/action", json!(action))?;
        eq(&changes[0], "/target", json!(table.to_string()))?;
        eq(&changes[0], "/control_scope", json!("lookup_table"))?;
        eq(&report, "/wire/flows", json!([]))?;
        eq(
            &report,
            "/wire/unquantified_instruction_indices",
            json!([1]),
        )?;
        let outcome = self.svm.send_transaction(tx);
        let runtime_error = if let Some(expected) = error {
            let failure = outcome.err().ok_or("unexpected ALT success")?;
            let label = format!("{expected:?}");
            require(
                failure.err == TransactionError::InstructionError(1, expected),
                format!("wrong ALT runtime error: {:?}", failure.err),
            )?;
            json!(label)
        } else {
            outcome.map_err(|e| format!("{e:?}"))?;
            Value::Null
        };
        Ok(json!({
            "operation":operation,"wire_sha256":wire_sha256,
            "runtime":if runtime_error.is_null() {"EXECUTED"} else {"REJECTED"},
            "runtime_error":runtime_error,
            "declaration":row["declaration"],"authority_change":changes[0]
        }))
    }

    fn create(&mut self) -> Result<(Address, Value)> {
        let owner = self.owner.pubkey();
        let (ix, table) = create_lookup_table(owner, owner, 99);
        let evidence = self.mutate(ix, table, "create_lookup_table", "initialize", false, None)?;
        eq(&evidence, "/declaration/recent_slot_raw", json!("99"))?;
        let state = self.snapshot(table)?;
        eq(&state, "/authority", json!(owner.to_string()))?;
        eq(&state, "/deactivation_slot", json!(u64::MAX))?;
        eq(&state, "/addresses", json!([]))?;
        require(
            state["lamports"].as_u64().is_some_and(|n| n > 0),
            "unfunded table",
        )?;
        Ok((table, evidence))
    }

    fn extend(
        &mut self,
        table: Address,
        addresses: Vec<Address>,
        other_signs: bool,
        error: Option<InstructionError>,
    ) -> Result<Value> {
        let owner = self.owner.pubkey();
        let auth = if other_signs {
            self.other.pubkey()
        } else {
            owner
        };
        let expected: Vec<_> = addresses.iter().map(ToString::to_string).collect();
        let ix = extend_lookup_table(table, auth, Some(owner), addresses);
        let evidence = self.mutate(
            ix,
            table,
            "extend_lookup_table",
            "extend",
            other_signs,
            error,
        )?;
        eq(&evidence, "/declaration/new_addresses", json!(expected))?;
        Ok(evidence)
    }

    fn lookup_transfer(
        &mut self,
        table: Address,
        addresses: &[Address],
        amount: u64,
    ) -> Result<Value> {
        let owner = self.owner.pubkey();
        let instructions = [
            self.unique_budget(),
            transfer(&owner, &self.recipient, amount),
        ];
        let message = v0::Message::try_compile(
            &owner,
            &instructions,
            &[AddressLookupTableAccount {
                key: table,
                addresses: addresses.to_vec(),
            }],
            self.svm.latest_blockhash(),
        )?;
        require(message.address_table_lookups.len() == 1, "missing lookup")?;
        let tx = VersionedTransaction::try_new(VersionedMessage::V0(message), &[&self.owner])?;
        let (report, wire_sha256) = self.inspect(&tx)?;
        eq(
            &report,
            "/wire/flows/0/amount_raw",
            json!(amount.to_string()),
        )?;
        eq(&report, "/wire/flows/0/to/address", Value::Null)?;
        eq(
            &report,
            "/wire/unresolved_endpoint_instruction_indices",
            json!([1]),
        )?;
        let before = self.balance()?;
        self.svm
            .send_transaction(tx)
            .map_err(|e| format!("{e:?}"))?;
        require(
            self.balance()?.checked_sub(before) == Some(amount),
            "wrong lookup transfer balance",
        )?;
        Ok(json!({
            "wire_sha256":wire_sha256,"actual_recipient_delta":amount,
            "offline_destination":"UNRESOLVED"
        }))
    }

    fn balance(&self) -> Result<u64> {
        self.svm
            .get_balance(&self.recipient)
            .ok_or_else(|| "missing recipient".into())
    }
}

fn freeze_branch(binary: &Path) -> Result<Value> {
    let mut rt = Runtime::new(binary)?;
    let owner = rt.owner.pubkey();
    let (table, created) = rt.create()?;
    let addresses = vec![rt.recipient, Address::new_unique()];
    let extended = rt.extend(table, addresses.clone(), false, None)?;
    let state = rt.snapshot(table)?;
    let expected: Vec<_> = addresses.iter().map(ToString::to_string).collect();
    eq(&state, "/addresses", json!(expected))?;
    eq(&state, "/last_extended_slot", json!(100))?;
    eq(&state, "/start_index", json!(0))?;
    let wrong_authority = rt.extend(
        table,
        vec![Address::new_unique()],
        true,
        Some(InstructionError::IncorrectAuthority),
    )?;
    require(rt.snapshot(table)? == state, "wrong authority changed ALT")?;
    rt.slot(101, &[100, 99])?;
    let used = rt.lookup_transfer(table, &addresses, 500)?;
    let frozen = rt.mutate(
        freeze_lookup_table(table, owner),
        table,
        "freeze_lookup_table",
        "freeze",
        false,
        None,
    )?;
    let state = rt.snapshot(table)?;
    eq(&state, "/authority", Value::Null)?;
    eq(&state, "/deactivation_slot", json!(u64::MAX))?;
    let denied_extend = rt.extend(
        table,
        vec![Address::new_unique()],
        false,
        Some(InstructionError::Immutable),
    )?;
    let denied_deactivate = rt.mutate(
        deactivate_lookup_table(table, owner),
        table,
        "deactivate_lookup_table",
        "deactivate",
        false,
        Some(InstructionError::Immutable),
    )?;
    let denied_close = rt.mutate(
        close_lookup_table(table, owner, rt.recipient),
        table,
        "close_lookup_table",
        "close_account",
        false,
        Some(InstructionError::Immutable),
    )?;
    require(rt.snapshot(table)? == state, "frozen ALT state changed")?;
    let used_after_freeze = rt.lookup_transfer(table, &addresses, 501)?;
    Ok(json!({
        "created":created,"extended":extended,"wrong_authority":wrong_authority,
        "used":used,"frozen":frozen,"frozen_state":state,"denied_extend":denied_extend,
        "denied_deactivate":denied_deactivate,"denied_close":denied_close,
        "used_after_freeze":used_after_freeze
    }))
}

fn close_branch(binary: &Path) -> Result<Value> {
    let mut rt = Runtime::new(binary)?;
    let owner = rt.owner.pubkey();
    let (table, created) = rt.create()?;
    let addresses = vec![rt.recipient];
    let extended = rt.extend(table, addresses.clone(), false, None)?;
    rt.slot(101, &[100, 99])?;
    let close = close_lookup_table(table, owner, rt.recipient);
    let state = rt.snapshot(table)?;
    let reject_close = |rt: &mut Runtime<'_>| {
        rt.mutate(
            close.clone(),
            table,
            "close_lookup_table",
            "close_account",
            false,
            Some(InstructionError::InvalidArgument),
        )
    };
    let denied_active = reject_close(&mut rt)?;
    require(rt.snapshot(table)? == state, "active close changed state")?;
    let deactivated = rt.mutate(
        deactivate_lookup_table(table, owner),
        table,
        "deactivate_lookup_table",
        "deactivate",
        false,
        None,
    )?;
    let state = rt.snapshot(table)?;
    eq(&state, "/deactivation_slot", json!(101))?;
    let denied_current = reject_close(&mut rt)?;
    require(rt.snapshot(table)? == state, "current close changed state")?;
    rt.slot(102, &[101, 100, 99])?;
    let denied_recent = reject_close(&mut rt)?;
    require(rt.snapshot(table)? == state, "recent close changed state")?;
    let used = rt.lookup_transfer(table, &addresses, 500)?;
    // Controlled slot history, not a real-world cooldown duration claim.
    let history: Vec<_> = (103..=614).rev().collect();
    rt.slot(615, &history)?;
    let before = rt.balance()?;
    let closed = rt.mutate(
        close,
        table,
        "close_lookup_table",
        "close_account",
        false,
        None,
    )?;
    require(
        rt.svm
            .get_account(&table)
            .is_none_or(|a| a.lamports == 0 && a.data.is_empty()),
        "closed account retained state",
    )?;
    let rent = state["lamports"].as_u64().ok_or("missing rent")?;
    require(
        rt.balance()?.checked_sub(before) == Some(rent),
        "wrong close recipient credit",
    )?;
    eq(
        &closed,
        "/authority_change/recipient",
        json!(rt.recipient.to_string()),
    )?;
    Ok(json!({
        "created":created,"extended":extended,"denied_active":denied_active,
        "deactivated":deactivated,"deactivated_state":state,
        "denied_current_slot":denied_current,"denied_recent_slot":denied_recent,
        "used_during_cooldown":used,"closed":closed,
        "recipient_credit_lamports":rent,"slot_history_controlled":true
    }))
}

pub(crate) fn run(binary: &Path, path: &Path) -> Result<()> {
    let mut suite = crate::acceptance::Suite::new(
        path,
        &["freeze_branch".into(), "close_branch".into()],
        json!({
            "schema_version":1,
            "scope":"two independent ALT lifecycle groups",
            "litesvm":"0.15.2",
            "binary_sha256":digest(&std::fs::read(binary)?)
        }),
    )?;
    for (name, case) in [
        ("freeze_branch", freeze_branch as fn(&Path) -> Result<Value>),
        ("close_branch", close_branch),
    ] {
        suite.record(
            name,
            case(binary).map(|evidence| json!({"comparison":"PASS","evidence":evidence})),
        )?;
    }
    suite.finish()
}
