//! Compare token declarations with program-aware historical balance evidence.
use crate::{
    asset_graph::{AssetIdentity, GraphEndpoint},
    evidence::InstructionId,
    unified::UnifiedReport,
};
use hguet_rpc::{history::HistoricalEvidence, TokenProgramEvidence};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Serialize)]
pub struct TokenComparison {
    pub message_index: usize,
    pub address: String,
    pub token_program: String,
    pub mint: String,
    pub declarations: Vec<InstructionId>,
    pub gross_declared_debit_raw: String,
    pub gross_declared_credit_raw: String,
    pub declared_net_raw: String,
    pub observation_index: Option<usize>,
    pub status: &'static str,
    pub observed_delta_raw: Option<String>,
    pub difference_raw: Option<String>,
}

#[derive(Default)]
struct Declared {
    debit: i128,
    credit: i128,
    ids: Vec<InstructionId>,
    decimals: BTreeSet<u8>,
    unknown_decimals: bool,
}

pub(crate) fn compare(
    wire: &UnifiedReport,
    history: &HistoricalEvidence,
    programs: &[TokenProgramEvidence],
) -> Result<(Vec<TokenComparison>, Vec<InstructionId>), String> {
    let mut declared = BTreeMap::<(usize, String, String), Declared>::new();
    let mut unresolved = Vec::new();
    for movement in &wire.assets.movements {
        let asset = wire.assets.assets.get(movement.asset_index);
        let (program, mint) = match asset {
            Some(AssetIdentity::Sol) => continue,
            Some(AssetIdentity::Token { token_program, mint }) => (token_program, mint),
            _ => {
                unresolved.push(movement.evidence);
                continue;
            }
        };
        let amount = movement
            .amount_raw
            .parse::<u64>()
            .map(i128::from)
            .map_err(|_| "invalid declared token amount")?;
        let mut missing = false;
        for (endpoint, debit) in [(&movement.from, true), (&movement.to, false)] {
            let index = match endpoint {
                GraphEndpoint::Supply => continue,
                GraphEndpoint::Account { message_index } => *message_index,
                GraphEndpoint::Unknown => {
                    missing = true;
                    continue;
                }
            };
            if index >= wire.evidence.static_account_keys.len() {
                missing = true;
                continue;
            }
            let entry = declared
                .entry((index, program.clone(), mint.clone()))
                .or_default();
            if debit {
                entry.debit += amount;
            } else {
                entry.credit += amount;
            }
            if entry.ids.last() != Some(&movement.evidence) {
                entry.ids.push(movement.evidence);
            }
            if let Some(decimals) = movement.declared_decimals {
                entry.decimals.insert(decimals);
            } else {
                entry.unknown_decimals = true;
            }
        }
        if missing {
            unresolved.push(movement.evidence);
        }
    }
    let observations = history
        .effects
        .as_ref()
        .and_then(|effects| effects.token_deltas.as_ref());
    let mut comparisons = Vec::new();
    for ((message_index, token_program, mint), entry) in declared {
        let address = &wire.evidence.static_account_keys[message_index];
        let observation = observations.and_then(|rows| {
            rows.iter().enumerate().find(|(_, row)| {
                row.account_index == message_index
                    && &row.token_account == address
                    && row.mint == mint
            })
        });
        let (status, delta) = match observation {
            None => ("NO_OBSERVATION", None),
            Some((index, row)) => {
                let identity = programs
                    .get(index)
                    .filter(|item| item.observation_index == index)
                    .ok_or("missing token program evidence")?;
                let before = identity.before_program.as_deref();
                let after = identity.after_program.as_deref();
                if before.is_none() || after.is_none() {
                    ("PROGRAM_IDENTITY_MISSING", None)
                } else if before != Some(token_program.as_str())
                    || after != Some(token_program.as_str())
                {
                    ("PROGRAM_IDENTITY_MISMATCH", None)
                } else if !row.complete_pair {
                    ("INCOMPLETE_BALANCE_PAIR", None)
                } else if entry.unknown_decimals
                    || entry.decimals.len() != 1
                    || !entry.decimals.contains(&row.decimals)
                {
                    ("DECIMALS_NOT_ESTABLISHED", None)
                } else {
                    let delta = row
                        .delta_raw_amount
                        .as_deref()
                        .ok_or("missing paired token delta")?
                        .parse::<i128>()
                        .map_err(|_| "invalid token delta")?;
                    ("MATCHED_IDENTITY", Some(delta))
                }
            }
        };
        let net = entry.credit - entry.debit;
        let difference = if history.status == "RPC_REPORTED_SUCCESS" {
            delta.map(|observed| observed - net)
        } else {
            None
        };
        comparisons.push(TokenComparison {
            message_index,
            address: address.clone(),
            token_program,
            mint,
            declarations: entry.ids,
            gross_declared_debit_raw: entry.debit.to_string(),
            gross_declared_credit_raw: entry.credit.to_string(),
            declared_net_raw: net.to_string(),
            observation_index: observation.map(|(index, _)| index),
            status,
            observed_delta_raw: delta.map(|value| value.to_string()),
            difference_raw: difference.map(|value| value.to_string()),
        });
    }
    Ok((comparisons, unresolved))
}
