//! Source-pinned economic declarations, not observed fills or price quotes.
use crate::{
    evidence::{EvidenceReport, InstructionId},
    jupiter,
};
use hguet_core::{sha256_hex, ParsedTransaction};
use serde::Serialize;

pub const ORCA_WHIRLPOOL: &str = "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc";
const TOKEN: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TOKEN_2022: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
const MEMO: &str = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
const SWAP_V2: [u8; 8] = [43, 4, 237, 11, 26, 201, 30, 98];
const SWAP: [u8; 8] = [248, 198, 158, 145, 225, 117, 135, 200];
const SOURCE_REVISION: &str = "cc683ec92acb5e7606caa3d8e514d9383e9c7c11";

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AmountMode {
    InputSpecified,
    OutputSpecified,
}

#[derive(Debug, Serialize)]
pub struct AccountReference {
    pub message_index: usize,
    pub address: Option<String>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RemainingRole {
    TransferHookA,
    TransferHookB,
    SupplementalTickArrays,
}

#[derive(Debug, Serialize)]
pub struct RemainingSlice {
    pub role: RemainingRole,
    pub accounts: Vec<AccountReference>,
}

#[derive(Debug, Serialize)]
pub struct SwapDeclaration {
    pub amount_mode: AmountMode,
    pub specified_amount_raw: String,
    pub minimum_output_raw: Option<String>,
    pub maximum_input_raw: Option<String>,
    pub sqrt_price_limit_x64_raw: String,
    pub a_to_b: bool,
    pub pool: AccountReference,
    pub authority: AccountReference,
    pub input_account: AccountReference,
    pub input_vault: AccountReference,
    pub output_account: AccountReference,
    pub output_vault: AccountReference,
    pub input_mint: Option<String>,
    pub output_mint: Option<String>,
    pub remaining_account_count: usize,
    pub input_token_program: String,
    pub output_token_program: String,
    pub remaining_slices: Vec<RemainingSlice>,
    pub unclassified_remaining_account_count: usize,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EconomicDeclaration {
    Swap(Box<SwapDeclaration>),
    Route(Box<jupiter::RouteDeclaration>),
}

#[derive(Debug, Serialize)]
pub struct OperationClaim {
    pub evidence: InstructionId,
    pub protocol: &'static str,
    pub program_id: &'static str,
    pub decoder: &'static str,
    pub source_revision: &'static str,
    pub declaration: EconomicDeclaration,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GapReason {
    UnsupportedInstruction,
    InvalidLayout,
    TokenProgramNotEstablished,
    AuthorityNotRequiredSigner,
    MemoProgramNotEstablished,
    InvalidRemainingAccounts,
}

#[derive(Debug, Serialize)]
pub struct ProtocolGap {
    pub evidence: InstructionId,
    pub program_id: &'static str,
    pub reason: GapReason,
}

#[derive(Debug, Serialize)]
pub struct DefiReport {
    pub schema_version: u8,
    pub kind: &'static str,
    pub evidence: EvidenceReport,
    pub operations: Vec<OperationClaim>,
    pub protocol_gaps: Vec<ProtocolGap>,
    pub execution_proven: bool,
    pub signing_authorization: &'static str,
    pub limitations: Vec<&'static str>,
}

fn read_u64(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        data.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn reference(parsed: &ParsedTransaction, index: usize) -> AccountReference {
    AccountReference {
        message_index: index,
        address: parsed.static_account_keys.get(index).cloned(),
    }
}

fn remaining(
    tail: &[u8],
    accounts: &[usize],
    parsed: &ParsedTransaction,
) -> Result<(Vec<RemainingSlice>, usize), GapReason> {
    if tail == [0] {
        return Ok((Vec::new(), accounts.len()));
    }
    if tail.first() != Some(&1) || tail.len() < 5 {
        return Err(GapReason::InvalidRemainingAccounts);
    }
    let count = u32::from_le_bytes(
        tail[1..5]
            .try_into()
            .map_err(|_| GapReason::InvalidRemainingAccounts)?,
    ) as usize;
    // Exact Borsh vector length and bounded iteration, including empty slices.
    if count > 256 || tail.len() != 5 + count * 2 {
        return Err(GapReason::InvalidRemainingAccounts);
    }
    let mut consumed = 0usize;
    let mut seen = [false; 3];
    let mut slices = Vec::new();
    for pair in tail[5..].as_chunks::<2>().0 {
        let (role, index) = match pair[0] {
            0 => (RemainingRole::TransferHookA, 0),
            1 => (RemainingRole::TransferHookB, 1),
            6 => (RemainingRole::SupplementalTickArrays, 2),
            _ => return Err(GapReason::InvalidRemainingAccounts),
        };
        let length = usize::from(pair[1]);
        if length == 0 {
            continue;
        }
        if seen[index] || (index == 2 && length > 3) {
            return Err(GapReason::InvalidRemainingAccounts);
        }
        seen[index] = true;
        let end = consumed + length;
        let indices = accounts
            .get(consumed..end)
            .ok_or(GapReason::InvalidRemainingAccounts)?;
        slices.push(RemainingSlice {
            role,
            accounts: indices.iter().map(|i| reference(parsed, *i)).collect(),
        });
        consumed = end;
    }
    Ok((slices, accounts.len() - consumed))
}

fn decode_swap(
    data: &[u8],
    accounts: &[usize],
    parsed: &ParsedTransaction,
) -> Result<(&'static str, SwapDeclaration), GapReason> {
    let v2 = data.starts_with(&SWAP_V2);
    if !v2 && !data.starts_with(&SWAP) {
        return Err(GapReason::UnsupportedInstruction);
    }
    let fixed = if v2 { 15 } else { 11 };
    if accounts.len() < fixed
        || (v2 && data.len() < 43)
        || (!v2 && data.len() != 42)
        || data[40] > 1
        || data[41] > 1
    {
        return Err(GapReason::InvalidLayout);
    }
    let key = |position: usize| parsed.static_account_keys.get(accounts[position]);
    let program = |position: usize| {
        key(position)
            .map(String::as_str)
            .filter(|id| *id == TOKEN || (v2 && *id == TOKEN_2022))
            .ok_or(GapReason::TokenProgramNotEstablished)
    };
    let program_a = program(0)?;
    let program_b = program(usize::from(v2))?;
    if v2 && key(2).map(String::as_str) != Some(MEMO) {
        return Err(GapReason::MemoProgramNotEstablished);
    }
    let authority = if v2 { 3 } else { 1 };
    if accounts[authority] >= parsed.required_signatures {
        return Err(GapReason::AuthorityNotRequiredSigner);
    }
    let amount = read_u64(data, 8).ok_or(GapReason::InvalidLayout)?;
    let threshold = read_u64(data, 16).ok_or(GapReason::InvalidLayout)?;
    let price = u128::from_le_bytes(
        data[24..40]
            .try_into()
            .map_err(|_| GapReason::InvalidLayout)?,
    );
    let input_specified = data[40] == 1;
    let a_to_b = data[41] == 1;
    let (a, b) = if v2 { (7, 9) } else { (3, 5) };
    let (input, output) = if a_to_b { (a, b) } else { (b, a) };
    let (input_program, output_program) = if a_to_b {
        (program_a, program_b)
    } else {
        (program_b, program_a)
    };
    let (input_mint, output_mint) = if !v2 {
        (None, None)
    } else if a_to_b {
        (key(5).cloned(), key(6).cloned())
    } else {
        (key(6).cloned(), key(5).cloned())
    };
    let (slices, unclassified) = if v2 {
        remaining(&data[42..], &accounts[fixed..], parsed)?
    } else {
        (Vec::new(), accounts.len() - fixed)
    };
    let decoder = if v2 {
        "orca_whirlpool_swap_v2/v1"
    } else {
        "orca_whirlpool_swap/v1"
    };
    Ok((
        decoder,
        SwapDeclaration {
            amount_mode: if input_specified {
                AmountMode::InputSpecified
            } else {
                AmountMode::OutputSpecified
            },
            specified_amount_raw: amount.to_string(),
            minimum_output_raw: input_specified.then(|| threshold.to_string()),
            maximum_input_raw: (!input_specified).then(|| threshold.to_string()),
            sqrt_price_limit_x64_raw: price.to_string(),
            a_to_b,
            pool: reference(parsed, accounts[if v2 { 4 } else { 2 }]),
            authority: reference(parsed, accounts[authority]),
            input_account: reference(parsed, accounts[input]),
            input_vault: reference(parsed, accounts[input + 1]),
            output_account: reference(parsed, accounts[output]),
            output_vault: reference(parsed, accounts[output + 1]),
            input_mint,
            output_mint,
            remaining_account_count: accounts.len() - fixed,
            input_token_program: input_program.to_owned(),
            output_token_program: output_program.to_owned(),
            remaining_slices: slices,
            unclassified_remaining_account_count: unclassified,
        },
    ))
}

pub(crate) fn build(
    parsed: &ParsedTransaction,
    evidence: EvidenceReport,
) -> Result<DefiReport, String> {
    if parsed.message_sha256 != evidence.message_sha256
        || parsed.transaction_sha256 != evidence.transaction_sha256
    {
        return Err("DeFi evidence identity mismatch".into());
    }
    let mut operations = Vec::new();
    let mut protocol_gaps = Vec::new();
    for raw in &parsed.compiled_top_level_instructions {
        let program = parsed
            .static_account_keys
            .get(raw.program_index)
            .map(String::as_str);
        let (program_id, protocol, revision) = match program {
            Some(ORCA_WHIRLPOOL) => (ORCA_WHIRLPOOL, "orca_whirlpool", SOURCE_REVISION),
            Some(jupiter::PROGRAM_ID) => (
                jupiter::PROGRAM_ID,
                "jupiter_v6",
                jupiter::SOURCE_REVISION,
            ),
            _ => continue,
        };
        let id = InstructionId(raw.instruction_index);
        let source = evidence
            .resolve(id)
            .ok_or("missing DeFi instruction evidence")?;
        let data = bs58::decode(&raw.data_base58)
            .into_vec()
            .map_err(|_| "invalid parsed DeFi data")?;
        if source.data_sha256 != sha256_hex(&data)
            || source.program_index != raw.program_index
            || source.account_indices != raw.account_indices
        {
            return Err("DeFi instruction evidence mismatch".into());
        }
        let decoded = if program_id == ORCA_WHIRLPOOL {
            decode_swap(&data, &raw.account_indices, parsed)
                .map(|(decoder, swap)| (decoder, EconomicDeclaration::Swap(Box::new(swap))))
        } else {
            jupiter::decode(&data, &raw.account_indices, parsed)
                .map(|(decoder, route)| (decoder, EconomicDeclaration::Route(Box::new(route))))
        };
        match decoded {
            Ok((decoder, declaration)) => operations.push(OperationClaim {
                evidence: id,
                protocol,
                program_id,
                decoder,
                source_revision: revision,
                declaration,
            }),
            Err(reason) => protocol_gaps.push(ProtocolGap {
                evidence: id,
                program_id,
                reason,
            }),
        }
    }
    Ok(DefiReport {
        schema_version: 3,
        kind: "hguet_defi_declarations",
        evidence,
        operations,
        protocol_gaps,
        execution_proven: false,
        signing_authorization: "NOT_AUTHORIZED",
        limitations: vec![
            "Only selected statically identified Orca and archived Jupiter v6 layouts are decoded.",
            "Source revision identifies a reviewed interface, not deployed bytecode.",
            "Account positions and required signer roles are declarations, not validated pool state.",
            "V2 mint addresses are declared roles; decimals, prices, actual fills, fees and slippage are not inferred.",
            "V2 remaining slice roles are decoded; hook behavior and unclassified remaining accounts are not interpreted.",
            "Jupiter route indices and percentages are declared arguments, not a validated executable DAG or observed fills.",
            "Economic declarations are not added to direct asset movements or balance observations.",
        ],
    })
}
