//! Bounded Jupiter v6 route declarations from the pinned archived CPI IDL.
use crate::defi::{AccountReference, AmountMode, GapReason};
use hguet_core::ParsedTransaction;
use serde::Serialize;

pub const PROGRAM_ID: &str = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4";
pub(crate) const SOURCE_REVISION: &str = "12bc5f67b94a2c3edc74d6e721a19442124a0bad";
const TOKEN: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const ROUTE: [u8; 8] = [229, 23, 203, 151, 122, 227, 173, 42];
const SHARED_ROUTE: [u8; 8] = [193, 32, 155, 51, 65, 214, 156, 129];
const SHARED_EXACT_OUT: [u8; 8] = [176, 209, 105, 168, 154, 125, 69, 62];

// IDL enum order, payload size and whether its sole field is a bool/Side.
const VARIANTS: &[(&str, usize, bool)] = &[
    ("Saber", 0, false),
    ("SaberAddDecimalsDeposit", 0, false),
    ("SaberAddDecimalsWithdraw", 0, false),
    ("TokenSwap", 0, false),
    ("Sencha", 0, false),
    ("Step", 0, false),
    ("Cropper", 0, false),
    ("Raydium", 0, false),
    ("Crema", 1, true),
    ("Lifinity", 0, false),
    ("Mercurial", 0, false),
    ("Cykura", 0, false),
    ("Serum", 1, true),
    ("MarinadeDeposit", 0, false),
    ("MarinadeUnstake", 0, false),
    ("Aldrin", 1, true),
    ("AldrinV2", 1, true),
    ("Whirlpool", 1, true),
    ("Invariant", 1, true),
    ("Meteora", 0, false),
    ("GooseFX", 0, false),
    ("DeltaFi", 1, true),
    ("Balansol", 0, false),
    ("MarcoPolo", 1, true),
    ("Dradex", 1, true),
    ("LifinityV2", 0, false),
    ("RaydiumClmm", 0, false),
    ("Openbook", 1, true),
    ("Phoenix", 1, true),
    ("Symmetry", 16, false),
    ("TokenSwapV2", 0, false),
    ("HeliumTreasuryManagementRedeemV0", 0, false),
    ("StakeDexStakeWrappedSol", 0, false),
    ("StakeDexSwapViaStake", 4, false),
    ("GooseFXV2", 0, false),
    ("Perps", 0, false),
    ("PerpsAddLiquidity", 0, false),
    ("PerpsRemoveLiquidity", 0, false),
    ("MeteoraDlmm", 0, false),
];

#[derive(Debug, Serialize)]
pub struct RouteStep {
    pub swap_variant: &'static str,
    pub swap_tag: u8,
    pub variant_arguments: Vec<u8>,
    pub percent: u8,
    pub input_index: u8,
    pub output_index: u8,
}

#[derive(Debug, Serialize)]
pub struct RouteDeclaration {
    pub amount_mode: AmountMode,
    pub specified_amount_raw: String,
    pub quoted_counter_amount_raw: String,
    pub slippage_bps: u16,
    pub platform_fee_bps: u8,
    pub shared_authority_id: Option<u8>,
    pub authority: AccountReference,
    pub source_account: AccountReference,
    pub destination_account: AccountReference,
    pub source_mint: Option<AccountReference>,
    pub destination_mint: AccountReference,
    pub steps: Vec<RouteStep>,
    pub remaining_account_count: usize,
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> Result<&'a [u8], GapReason> {
    let (value, rest) = data.split_at_checked(n).ok_or(GapReason::InvalidLayout)?;
    *data = rest;
    Ok(value)
}

fn u64_value(data: &mut &[u8]) -> Result<u64, GapReason> {
    Ok(u64::from_le_bytes(
        take(data, 8)?
            .try_into()
            .map_err(|_| GapReason::InvalidLayout)?,
    ))
}

pub(crate) fn decode(
    data: &[u8],
    accounts: &[usize],
    parsed: &ParsedTransaction,
) -> Result<(&'static str, RouteDeclaration), GapReason> {
    let (decoder, shared, exact_out) = if data.starts_with(&ROUTE) {
        ("jupiter_v6_route/v1", false, false)
    } else if data.starts_with(&SHARED_ROUTE) {
        ("jupiter_v6_shared_accounts_route/v1", true, false)
    } else if data.starts_with(&SHARED_EXACT_OUT) {
        ("jupiter_v6_shared_accounts_exact_out/v1", true, true)
    } else {
        return Err(GapReason::UnsupportedInstruction);
    };
    let fixed = if shared { 13 } else { 9 };
    if accounts.len() < fixed {
        return Err(GapReason::InvalidLayout);
    }
    let key = |pos: usize| parsed.static_account_keys.get(accounts[pos]);
    if key(0).map(String::as_str) != Some(TOKEN) {
        return Err(GapReason::TokenProgramNotEstablished);
    }
    let authority = if shared { 2 } else { 1 };
    if accounts[authority] >= parsed.required_signatures {
        return Err(GapReason::AuthorityNotRequiredSigner);
    }
    let mut rest = &data[8..];
    let shared_authority_id = if shared {
        Some(take(&mut rest, 1)?[0])
    } else {
        None
    };
    let count = u32::from_le_bytes(
        take(&mut rest, 4)?
            .try_into()
            .map_err(|_| GapReason::InvalidLayout)?,
    ) as usize;
    if count == 0 || count > 64 {
        return Err(GapReason::InvalidLayout);
    }
    let mut steps = Vec::with_capacity(count);
    for _ in 0..count {
        let tag = take(&mut rest, 1)?[0];
        let &(name, length, canonical) = VARIANTS
            .get(usize::from(tag))
            .ok_or(GapReason::UnsupportedInstruction)?;
        let arguments = take(&mut rest, length)?;
        if canonical && arguments[0] > 1 {
            return Err(GapReason::InvalidLayout);
        }
        let indices = take(&mut rest, 3)?;
        if indices[0] > 100 {
            return Err(GapReason::InvalidLayout);
        }
        steps.push(RouteStep {
            swap_variant: name,
            swap_tag: tag,
            variant_arguments: arguments.to_vec(),
            percent: indices[0],
            input_index: indices[1],
            output_index: indices[2],
        });
    }
    let specified = u64_value(&mut rest)?;
    let quoted = u64_value(&mut rest)?;
    let slippage = u16::from_le_bytes(
        take(&mut rest, 2)?
            .try_into()
            .map_err(|_| GapReason::InvalidLayout)?,
    );
    let fee = take(&mut rest, 1)?[0];
    if !rest.is_empty() {
        return Err(GapReason::InvalidLayout);
    }
    let reference = |pos: usize| AccountReference {
        message_index: accounts[pos],
        address: key(pos).cloned(),
    };
    Ok((
        decoder,
        RouteDeclaration {
            amount_mode: if exact_out {
                AmountMode::OutputSpecified
            } else {
                AmountMode::InputSpecified
            },
            specified_amount_raw: specified.to_string(),
            quoted_counter_amount_raw: quoted.to_string(),
            slippage_bps: slippage,
            platform_fee_bps: fee,
            shared_authority_id,
            authority: reference(authority),
            source_account: reference(if shared { 3 } else { 2 }),
            destination_account: reference(if shared { 6 } else { 3 }),
            source_mint: shared.then(|| reference(7)),
            destination_mint: reference(if shared { 8 } else { 5 }),
            steps,
            remaining_account_count: accounts.len() - fixed,
        },
    ))
}
