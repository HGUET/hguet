//! Source-pinned economic declarations, not observed fills or price quotes.
use crate::evidence::{EvidenceReport, InstructionId};
use hguet_core::{sha256_hex, ParsedTransaction};
use serde::Serialize;

pub const ORCA_WHIRLPOOL: &str = "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc";
const TOKEN: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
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
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EconomicDeclaration {
    Swap(Box<SwapDeclaration>),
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
    Some(u64::from_le_bytes(data.get(offset..offset + 8)?.try_into().ok()?))
}

fn decode_swap(
    data: &[u8],
    accounts: &[usize],
    parsed: &ParsedTransaction,
) -> Result<SwapDeclaration, GapReason> {
    if !data.starts_with(&SWAP) {
        return Err(GapReason::UnsupportedInstruction);
    }
    if data.len() != 42 || accounts.len() < 11 || data[40] > 1 || data[41] > 1 {
        return Err(GapReason::InvalidLayout);
    }
    let key = |position: usize| parsed.static_account_keys.get(accounts[position]);
    if key(0).map(String::as_str) != Some(TOKEN) {
        return Err(GapReason::TokenProgramNotEstablished);
    }
    if accounts[1] >= parsed.required_signatures {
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
    let reference = |position: usize| AccountReference {
        message_index: accounts[position],
        address: key(position).cloned(),
    };
    let (input, output) = if a_to_b { (3, 5) } else { (5, 3) };
    Ok(SwapDeclaration {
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
        pool: reference(2),
        authority: reference(1),
        input_account: reference(input),
        input_vault: reference(input + 1),
        output_account: reference(output),
        output_vault: reference(output + 1),
        input_mint: None,
        output_mint: None,
        remaining_account_count: accounts.len() - 11,
    })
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
        if parsed.static_account_keys.get(raw.program_index).map(String::as_str)
            != Some(ORCA_WHIRLPOOL)
        {
            continue;
        }
        let id = InstructionId(raw.instruction_index);
        let source = evidence.resolve(id).ok_or("missing DeFi instruction evidence")?;
        let data = bs58::decode(&raw.data_base58)
            .into_vec()
            .map_err(|_| "invalid parsed DeFi data")?;
        if source.data_sha256 != sha256_hex(&data)
            || source.program_index != raw.program_index
            || source.account_indices != raw.account_indices
        {
            return Err("DeFi instruction evidence mismatch".into());
        }
        match decode_swap(&data, &raw.account_indices, parsed) {
            Ok(swap) => operations.push(OperationClaim {
                evidence: id,
                protocol: "orca_whirlpool",
                program_id: ORCA_WHIRLPOOL,
                decoder: "orca_whirlpool_swap/v1",
                source_revision: SOURCE_REVISION,
                declaration: EconomicDeclaration::Swap(Box::new(swap)),
            }),
            Err(reason) => protocol_gaps.push(ProtocolGap {
                evidence: id,
                program_id: ORCA_WHIRLPOOL,
                reason,
            }),
        }
    }
    Ok(DefiReport {
        schema_version: 1,
        kind: "hguet_defi_declarations",
        evidence,
        operations,
        protocol_gaps,
        execution_proven: false,
        signing_authorization: "NOT_AUTHORIZED",
        limitations: vec![
            "Only statically identified Orca Whirlpool classic swap is decoded.",
            "Source revision identifies a reviewed interface, not deployed bytecode.",
            "Account positions and required signer roles are declarations, not validated pool state.",
            "Mints, decimals, prices, actual fills, fees and slippage are not inferred.",
            "Unresolved programs, other protocols and remaining accounts are not decoded.",
            "Swap declarations are not added to direct asset movements or balance observations.",
        ],
    })
}
