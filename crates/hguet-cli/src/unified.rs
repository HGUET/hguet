//! One evidence inventory, two analytical views and explicit address correlations.
use crate::{
    asset_graph::{AssetView, GraphEndpoint},
    authority_graph::AuthorityView,
    evidence::{EvidenceReport, InstructionId},
};
use serde::Serialize;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SharedRole {
    MovementSource,
    MovementDestination,
}

#[derive(Debug, Serialize)]
pub struct AddressCorrelation {
    pub movement_index: usize,
    pub transition_index: usize,
    pub movement_evidence: InstructionId,
    pub authority_evidence: InstructionId,
    pub address: String,
    pub role: SharedRole,
}

#[derive(Debug, Serialize)]
pub struct UnifiedReport {
    pub schema_version: u8,
    pub kind: &'static str,
    pub evidence: EvidenceReport,
    pub assets: AssetView,
    pub authority: AuthorityView,
    pub correlations: Vec<AddressCorrelation>,
    pub execution_proven: bool,
    pub authorization_proven: bool,
    pub signing_authorization: &'static str,
    pub limitations: Vec<&'static str>,
}

pub(crate) fn build(
    evidence: EvidenceReport,
    assets: AssetView,
    authority: AuthorityView,
) -> Result<UnifiedReport, String> {
    let mut correlations = Vec::new();
    for (transition_index, transition) in authority.transitions.iter().enumerate() {
        let Some(target) = transition.target else {
            continue;
        };
        let address = &authority
            .addresses
            .get(target)
            .ok_or("invalid authority target")?
            .address;
        for (movement_index, movement) in assets.movements.iter().enumerate() {
            for (endpoint, role) in [
                (&movement.from, SharedRole::MovementSource),
                (&movement.to, SharedRole::MovementDestination),
            ] {
                let GraphEndpoint::Account { message_index } = endpoint else {
                    continue;
                };
                let account = assets
                    .accounts
                    .binary_search_by_key(message_index, |node| node.message_index)
                    .ok()
                    .and_then(|index| assets.accounts.get(index))
                    .ok_or("invalid movement endpoint")?;
                if account.address.as_ref() == Some(address) {
                    correlations.push(AddressCorrelation {
                        movement_index,
                        transition_index,
                        movement_evidence: movement.evidence,
                        authority_evidence: transition.evidence,
                        address: address.clone(),
                        role,
                    });
                }
            }
        }
    }
    Ok(UnifiedReport {
        schema_version: 1,
        kind: "hguet_unified_transaction_intelligence",
        evidence,
        assets,
        authority,
        correlations,
        execution_proven: false,
        authorization_proven: false,
        signing_authorization: "NOT_AUTHORIZED",
        limitations: vec![
            "Correlations identify equal declared addresses only, not causation or permission.",
            "Only authority targets and resolved movement endpoints are correlated in v1.",
            "No equality is inferred between unresolved addresses or supply nodes.",
            "No execution ordering, final state, actual balance changes or authorization is proven.",
        ],
    })
}
