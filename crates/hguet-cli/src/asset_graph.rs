//! Evidence-linked gross declared asset movements; no observed balance inference.
use crate::{
    evidence::{EvidenceReport, InstructionId},
    flow::{Asset, Endpoint, FlowReport},
};
use serde::Serialize;
use std::collections::BTreeMap;

/// Unknown mint/program combinations are instruction-local, never merged.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AssetIdentity {
    Sol,
    Token {
        token_program: String,
        mint: String,
    },
    UnresolvedToken {
        token_program: Option<String>,
        mint: Option<String>,
        instruction: InstructionId,
    },
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct AccountNode {
    pub message_index: usize,
    pub address: Option<String>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GraphEndpoint {
    Account { message_index: usize },
    Supply,
    Unknown,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MovementKind {
    Transfer,
    Funding,
    NonceWithdrawal,
    Mint,
    Burn,
}

#[derive(Debug, Serialize)]
pub struct Movement {
    pub evidence: InstructionId,
    pub rule: &'static str,
    pub asset_index: usize,
    pub operation: String,
    pub kind: MovementKind,
    pub from: GraphEndpoint,
    pub to: GraphEndpoint,
    pub amount_raw: String,
    pub declared_decimals: Option<u8>,
    pub expected_fee_raw: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AssetGraph {
    pub schema_version: u8,
    pub kind: &'static str,
    pub evidence: EvidenceReport,
    pub assets: Vec<AssetIdentity>,
    pub accounts: Vec<AccountNode>,
    pub movements: Vec<Movement>,
    pub unknown_asset_instructions: Vec<InstructionId>,
    pub unresolved_endpoint_instructions: Vec<InstructionId>,
    pub unquantified_instructions: Vec<InstructionId>,
    pub actual_network_fee_lamports: Option<String>,
    pub observed_net_changes: Option<()>,
    pub execution_proven: bool,
    pub signing_authorization: &'static str,
    pub limitations: Vec<&'static str>,
}

/// Graph data referencing the evidence in its enclosing report.
#[derive(Debug, Serialize)]
pub struct AssetView {
    pub assets: Vec<AssetIdentity>,
    pub accounts: Vec<AccountNode>,
    pub movements: Vec<Movement>,
    pub unknown_asset_instructions: Vec<InstructionId>,
    pub unresolved_endpoint_instructions: Vec<InstructionId>,
    pub unquantified_instructions: Vec<InstructionId>,
    pub actual_network_fee_lamports: Option<String>,
    pub observed_net_changes: Option<()>,
    pub execution_proven: bool,
    pub signing_authorization: &'static str,
    pub limitations: Vec<&'static str>,
}


impl AssetGraph {
    pub fn account(&self, message_index: usize) -> Option<&AccountNode> {
        self.accounts
            .binary_search_by_key(&message_index, |node| node.message_index)
            .ok()
            .map(|index| &self.accounts[index])
    }
}

fn asset_identity(asset: Asset, instruction: InstructionId) -> Result<AssetIdentity, String> {
    match asset.kind {
        "sol" => Ok(AssetIdentity::Sol),
        "token" => match (asset.token_program, asset.mint) {
            (Some(token_program), Some(mint)) => Ok(AssetIdentity::Token {
                token_program,
                mint,
            }),
            (token_program, mint) => Ok(AssetIdentity::UnresolvedToken {
                token_program,
                mint,
                instruction,
            }),
        },
        _ => Err("unsupported asset kind".into()),
    }
}

fn endpoint(
    value: Option<Endpoint>,
    supply: bool,
    account_indices: &[usize],
    evidence: &EvidenceReport,
    accounts: &mut BTreeMap<usize, AccountNode>,
) -> Result<GraphEndpoint, String> {
    match value {
        None if supply => Ok(GraphEndpoint::Supply),
        None => Ok(GraphEndpoint::Unknown),
        Some(_) if supply => Err("unexpected account at supply endpoint".into()),
        Some(value) => {
            if !account_indices.contains(&value.message_index)
                || evidence.static_account_keys.get(value.message_index) != value.address.as_ref()
            {
                return Err("asset endpoint evidence mismatch".into());
            }
            let message_index = value.message_index;
            accounts.entry(message_index).or_insert(AccountNode {
                message_index,
                address: value.address,
            });
            Ok(GraphEndpoint::Account { message_index })
        }
    }
}

fn instruction_ids(
    indices: Vec<usize>,
    evidence: &EvidenceReport,
) -> Result<Vec<InstructionId>, String> {
    indices
        .into_iter()
        .map(|index| {
            let id = InstructionId(index);
            if evidence.resolve(id).is_none() {
                return Err("asset gap evidence mismatch".into());
            }
            Ok(id)
        })
        .collect()
}

pub(crate) fn build(evidence: EvidenceReport, report: FlowReport) -> Result<AssetGraph, String> {
    let view = build_view(&evidence, report)?;
    Ok(AssetGraph {
        schema_version: 1,
        kind: "hguet_asset_evidence_graph",
        evidence,
        assets: view.assets,
        accounts: view.accounts,
        movements: view.movements,
        unknown_asset_instructions: view.unknown_asset_instructions,
        unresolved_endpoint_instructions: view.unresolved_endpoint_instructions,
        unquantified_instructions: view.unquantified_instructions,
        actual_network_fee_lamports: view.actual_network_fee_lamports,
        observed_net_changes: view.observed_net_changes,
        execution_proven: view.execution_proven,
        signing_authorization: view.signing_authorization,
        limitations: view.limitations,
    })
}

pub(crate) fn build_view(
    evidence: &EvidenceReport,
    flow: FlowReport,
) -> Result<AssetView, String> {
    if evidence.message_sha256 != flow.message_sha256 {
        return Err("asset graph message mismatch".into());
    }
    let mut assets = Vec::new();
    let mut accounts = BTreeMap::new();
    let mut movements = Vec::with_capacity(flow.flows.len());
    for edge in flow.flows {
        let id = InstructionId(edge.instruction_index);
        let raw = evidence.resolve(id).ok_or("missing movement evidence")?;
        if !evidence.claims.iter().any(|claim| claim.evidence == id) {
            return Err("missing movement declaration".into());
        }
        let kind = match edge.category {
            "transfer" => MovementKind::Transfer,
            "funding" => MovementKind::Funding,
            "nonce_withdrawal" => MovementKind::NonceWithdrawal,
            "mint" => MovementKind::Mint,
            "burn" => MovementKind::Burn,
            _ => return Err("unsupported movement kind".into()),
        };
        let from = endpoint(
            edge.from,
            kind == MovementKind::Mint,
            &raw.account_indices,
            &evidence,
            &mut accounts,
        )?;
        let to = endpoint(
            edge.to,
            kind == MovementKind::Burn,
            &raw.account_indices,
            &evidence,
            &mut accounts,
        )?;
        let asset = asset_identity(edge.asset, id)?;
        let asset_index = match assets.iter().position(|item| item == &asset) {
            Some(index) => index,
            None => {
                let index = assets.len();
                assets.push(asset);
                index
            }
        };
        movements.push(Movement {
            evidence: id,
            rule: "asset_flow/v1",
            asset_index,
            operation: edge.operation,
            kind,
            from,
            to,
            amount_raw: edge.amount_raw,
            declared_decimals: edge.declared_decimals,
            expected_fee_raw: edge.expected_fee_raw,
        });
    }
    Ok(AssetView {
        unknown_asset_instructions: instruction_ids(
            flow.unknown_asset_instruction_indices,
            evidence,
        )?,
        unresolved_endpoint_instructions: instruction_ids(
            flow.unresolved_endpoint_instruction_indices,
            evidence,
        )?,
        unquantified_instructions: instruction_ids(
            flow.unquantified_instruction_indices,
            evidence,
        )?,
        assets,
        accounts: accounts.into_values().collect(),
        movements,
        actual_network_fee_lamports: None,
        observed_net_changes: None,
        execution_proven: false,
        signing_authorization: "NOT_AUTHORIZED",
        limitations: vec![
            "Gross declarations only; repeated and self-transfers retain instruction identity.",
            "Expected token fees are annotations, not additional debits or observed fees.",
            "Supply endpoints represent mint/burn declarations, not fictitious accounts.",
            "Unresolved account slots and unknown token mints are never guessed or merged.",
            "No net balance changes, ownership, runtime effects or total spending are inferred.",
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_assets_are_instruction_local() {
        let unknown = || Asset {
            kind: "token",
            token_program: Some("program".into()),
            mint: None,
        };
        assert_ne!(
            asset_identity(unknown(), InstructionId(0)).unwrap(),
            asset_identity(unknown(), InstructionId(1)).unwrap()
        );
    }

    #[test]
    fn known_token_identity_includes_program() {
        let token = |program: &str| Asset {
            kind: "token",
            token_program: Some(program.into()),
            mint: Some("mint".into()),
        };
        assert_ne!(
            asset_identity(token("a"), InstructionId(0)).unwrap(),
            asset_identity(token("b"), InstructionId(0)).unwrap()
        );
        assert_eq!(
            asset_identity(token("a"), InstructionId(0)).unwrap(),
            asset_identity(token("a"), InstructionId(1)).unwrap()
        );
    }
}
