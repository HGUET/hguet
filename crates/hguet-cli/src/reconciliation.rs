//! Offline comparison of original-wire SOL declarations and untrusted history.
use crate::{
    asset_graph::{AssetIdentity, GraphEndpoint},
    evidence::InstructionId,
    intelligence::OfflineAnalysis,
    token_reconciliation::{self, TokenComparison},
    unified::UnifiedReport,
};
use hguet_rpc::{
    history::{self, HistoricalEvidence},
    NativeBalanceDelta, TokenProgramEvidence,
};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Serialize)]
pub struct NativeComparison {
    pub message_index: usize,
    pub address: String,
    pub declarations: Vec<InstructionId>,
    pub gross_declared_debit_lamports: String,
    pub gross_declared_credit_lamports: String,
    pub declared_net_lamports: String,
    pub observed_delta_lamports: Option<String>,
    pub observation_index: Option<usize>,
    /// Arithmetic remainder, not attributed loss or proof of a transfer.
    pub difference_after_reported_fee_lamports: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct HistoricalReconciliation {
    pub schema_version: u8,
    pub kind: &'static str,
    pub source: &'static str,
    pub signature: String,
    pub wire: UnifiedReport,
    pub historical: HistoricalEvidence,
    pub native_comparisons: Vec<NativeComparison>,
    pub unresolved_native_instructions: Vec<InstructionId>,
    pub token_program_evidence: Vec<TokenProgramEvidence>,
    pub token_comparisons: Vec<TokenComparison>,
    pub unresolved_token_instructions: Vec<InstructionId>,
    pub execution_proven: bool,
    pub signing_authorization: &'static str,
    pub limitations: Vec<&'static str>,
}

#[derive(Default)]
struct Declared {
    debit: i128,
    credit: i128,
    ids: Vec<InstructionId>,
}

pub(crate) fn compare_native(
    wire: &UnifiedReport,
    observations: Option<&[NativeBalanceDelta]>,
    reported_fee: Option<&str>,
    reported_success: bool,
) -> Result<(Vec<NativeComparison>, Vec<InstructionId>), String> {
    let mut declared = BTreeMap::<usize, Declared>::new();
    let mut unresolved_native_instructions = Vec::new();
    for movement in &wire.assets.movements {
        if !matches!(
            wire.assets.assets.get(movement.asset_index),
            Some(AssetIdentity::Sol)
        ) {
            continue;
        }
        let amount = movement
            .amount_raw
            .parse::<u64>()
            .map(i128::from)
            .map_err(|_| "invalid declared SOL amount")?;
        let mut unresolved = false;
        for (endpoint, debit) in [(&movement.from, true), (&movement.to, false)] {
            let GraphEndpoint::Account { message_index } = endpoint else {
                unresolved = true;
                continue;
            };
            if wire
                .evidence
                .static_account_keys
                .get(*message_index)
                .is_none()
            {
                unresolved = true;
                continue;
            }
            let entry = declared.entry(*message_index).or_default();
            if debit {
                entry.debit += amount;
            } else {
                entry.credit += amount;
            }
            if entry.ids.last() != Some(&movement.evidence) {
                entry.ids.push(movement.evidence);
            }
        }
        if unresolved {
            unresolved_native_instructions.push(movement.evidence);
        }
    }
    let fee = reported_fee
        .map(|raw| raw.parse::<u64>().map(i128::from))
        .transpose()
        .map_err(|_| "invalid reported fee")?;
    let mut native_comparisons = Vec::with_capacity(declared.len());
    for (message_index, entry) in declared {
        let address = &wire.evidence.static_account_keys[message_index];
        let observation = observations.and_then(|rows| {
            rows.iter()
                .enumerate()
                .find(|(_, row)| row.account_index == message_index && &row.address == address)
        });
        let delta = observation
            .map(|(_, row)| row.delta_lamports.parse::<i128>())
            .transpose()
            .map_err(|_| "invalid historical native delta")?;
        let net = entry.credit - entry.debit;
        let fee_for_account = if message_index == 0 { fee } else { Some(0) };
        let difference = if reported_success {
            delta
                .zip(fee_for_account)
                .map(|(observed, fee)| observed + fee - net)
        } else {
            None
        };
        native_comparisons.push(NativeComparison {
            message_index,
            address: address.clone(),
            declarations: entry.ids,
            gross_declared_debit_lamports: entry.debit.to_string(),
            gross_declared_credit_lamports: entry.credit.to_string(),
            declared_net_lamports: net.to_string(),
            observed_delta_lamports: delta.map(|amount| amount.to_string()),
            observation_index: observation.map(|(index, _)| index),
            difference_after_reported_fee_lamports: difference.map(|amount| amount.to_string()),
        });
    }
    Ok((native_comparisons, unresolved_native_instructions))
}

/// Replay an explicitly supplied getTransaction result. No network or provider
/// authenticity claim. The decoder verifies the requested first signature.
pub fn replay(signature: &str, result: Value) -> Result<Option<HistoricalReconciliation>, String> {
    let Some((transaction, token_program_evidence)) =
        history::decode_untrusted_result_with_token_programs(result, signature)
            .map_err(|error| error.code().to_owned())?
    else {
        return Ok(None);
    };
    let wire = OfflineAnalysis::parse(&transaction.wire)?.unified()?;
    let historical = transaction.evidence;
    let effects = historical.effects.as_ref();
    let reported_success = historical.status == "RPC_REPORTED_SUCCESS";
    let (native_comparisons, unresolved_native_instructions) = compare_native(
        &wire,
        effects.and_then(|effects| effects.lamport_deltas.as_deref()),
        historical.reported_fee_lamports.as_deref(),
        reported_success,
    )?;
    let (token_comparisons, unresolved_token_instructions) = token_reconciliation::compare(
        &wire,
        effects.and_then(|effects| effects.token_deltas.as_deref()),
        &token_program_evidence,
        reported_success,
    )?;
    Ok(Some(HistoricalReconciliation {
        schema_version: 2,
        kind: "hguet_historical_asset_reconciliation",
        source: "untrusted_captured_get_transaction",
        signature: signature.to_owned(),
        wire,
        historical,
        native_comparisons,
        unresolved_native_instructions,
        token_program_evidence,
        token_comparisons,
        unresolved_token_instructions,
        execution_proven: false,
        signing_authorization: "NOT_AUTHORIZED",
        limitations: vec![
            "Signed wire identity does not authenticate historical metadata or prove inclusion.",
            "Only statically resolved declaration endpoints are compared; all observations remain separate.",
            "Observation indices refer to historical.effects.lamport_deltas; absent rows are not zero-filled.",
            "The remainder adds back the reported fee only for the fee payer; it is not attribution.",
            "Failed or unknown reported execution suppresses arithmetic remainders.",
            "Token arithmetic requires paired program, account, mint and declared decimals identity. Expected token fees are not subtracted or attributed.",
            "CPI, rent and opaque effects may contribute to the difference; no safety conclusion follows.",
        ],
    }))
}
