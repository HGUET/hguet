//! Evidence-linked requests to change control; never a graph of actual permissions.
use crate::{
    authority::AuthorityReport,
    evidence::{EvidenceReport, InstructionId},
};
use serde::Serialize;

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct AddressNode {
    pub address: String,
}

#[derive(Debug, Serialize)]
pub struct AuthorityTransition {
    pub evidence: InstructionId,
    pub rule: &'static str,
    pub operation: String,
    pub control_scope: &'static str,
    pub action: &'static str,
    pub target: Option<usize>,
    pub declared_authority: Option<usize>,
    pub authority_required_signer: Option<bool>,
    pub proposed_authority: Option<usize>,
    pub proposed_hook_program: Option<usize>,
    pub declared_delegate_limit_raw: Option<String>,
    pub authority_type_raw: Option<u8>,
    pub recipient: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct AuthorityGraph {
    pub schema_version: u8,
    pub kind: &'static str,
    pub evidence: EvidenceReport,
    pub addresses: Vec<AddressNode>,
    pub transitions: Vec<AuthorityTransition>,
    pub unclassified_instructions: Vec<InstructionId>,
    pub execution_proven: bool,
    pub authorization_proven: bool,
    pub signing_authorization: &'static str,
    pub limitations: Vec<&'static str>,
}

/// Graph data referencing the evidence in its enclosing report.
#[derive(Debug, Serialize)]
pub struct AuthorityView {
    pub addresses: Vec<AddressNode>,
    pub transitions: Vec<AuthorityTransition>,
    pub unclassified_instructions: Vec<InstructionId>,
    pub execution_proven: bool,
    pub authorization_proven: bool,
    pub signing_authorization: &'static str,
    pub limitations: Vec<&'static str>,
}


impl AuthorityGraph {
    /// Resolve a local node index. A missing role never resolves to an address.
    pub fn address(&self, index: usize) -> Option<&AddressNode> {
        self.addresses.get(index)
    }
}

fn node(nodes: &mut Vec<AddressNode>, address: Option<String>) -> Option<usize> {
    let address = address?;
    if let Some(index) = nodes.iter().position(|node| node.address == address) {
        return Some(index);
    }
    let index = nodes.len();
    nodes.push(AddressNode { address });
    Some(index)
}

pub(crate) fn build(
    evidence: EvidenceReport,
    report: AuthorityReport,
) -> Result<AuthorityGraph, String> {
    let view = build_view(&evidence, report)?;
    Ok(AuthorityGraph {
        schema_version: 1,
        kind: "hguet_authority_evidence_graph",
        evidence,
        addresses: view.addresses,
        transitions: view.transitions,
        unclassified_instructions: view.unclassified_instructions,
        execution_proven: view.execution_proven,
        authorization_proven: view.authorization_proven,
        signing_authorization: view.signing_authorization,
        limitations: view.limitations,
    })
}

pub(crate) fn build_view(
    evidence: &EvidenceReport,
    report: AuthorityReport,
) -> Result<AuthorityView, String> {
    if evidence.message_sha256 != report.message_sha256 {
        return Err("authority graph message mismatch".into());
    }
    let mut addresses = Vec::new();
    let mut transitions = Vec::with_capacity(report.changes.len());
    for event in report.changes {
        let id = InstructionId(event.instruction_index);
        if evidence.resolve(id).is_none()
            || !evidence.claims.iter().any(|claim| claim.evidence == id)
        {
            return Err("missing authority declaration evidence".into());
        }
        transitions.push(AuthorityTransition {
            evidence: id,
            rule: "authority_declaration/v1",
            operation: event.operation,
            control_scope: event.control_scope,
            action: event.action,
            target: node(&mut addresses, event.target),
            declared_authority: node(&mut addresses, event.declared_authority),
            authority_required_signer: event.authority_required_signer,
            proposed_authority: node(&mut addresses, event.proposed_authority),
            proposed_hook_program: node(&mut addresses, event.proposed_hook_program),
            declared_delegate_limit_raw: event.declared_delegate_limit_raw,
            authority_type_raw: event.authority_type_raw,
            recipient: node(&mut addresses, event.recipient),
        });
    }
    let mut unclassified_instructions = Vec::new();
    for index in report.unclassified_instruction_indices {
        let id = InstructionId(index);
        if evidence.resolve(id).is_none() {
            return Err("missing authority gap evidence".into());
        }
        unclassified_instructions.push(id);
    }
    Ok(AuthorityView {
        addresses,
        transitions,
        unclassified_instructions,
        execution_proven: false,
        authorization_proven: false,
        signing_authorization: "NOT_AUTHORIZED",
        limitations: vec![
            "Address nodes identify declared addresses, not established account ownership or type.",
            "Transitions are requests in instruction order; no resulting authority state is inferred.",
            "Null roles are absent or unresolved, never invented accounts or proof of removal.",
            "An explicit removal or revoke action does not prove execution or irreversibility.",
            "Delegate allowances are not transfers, current balances or additive spending limits.",
            "A required signer role is not a verified signature, permission or multisig approval.",
            "Opaque instructions and missing state prevent exhaustive control analysis.",
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_reused_without_inventing_missing_roles() {
        let mut nodes = Vec::new();
        assert_eq!(node(&mut nodes, None), None);
        assert_eq!(node(&mut nodes, Some("a".into())), Some(0));
        assert_eq!(node(&mut nodes, Some("a".into())), Some(0));
        assert_eq!(node(&mut nodes, Some("b".into())), Some(1));
        assert_eq!(nodes.len(), 2);
    }
}
