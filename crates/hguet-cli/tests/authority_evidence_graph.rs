use base64::{engine::general_purpose::STANDARD, Engine};
use hguet::{intelligence::OfflineAnalysis, lab};

#[test]
fn delegate_request_has_evidence_and_is_not_an_asset_transfer() {
    let case = lab::run("authority").unwrap();
    let bytes = STANDARD.decode(case.transaction_base64).unwrap();
    let analysis = OfflineAnalysis::parse(&bytes).unwrap();
    let graph = analysis.authority_graph().unwrap();
    let report = analysis.authority();
    assert_eq!(graph.transitions.len(), 1);
    let transition = &graph.transitions[0];
    let expected = &report.changes[0];
    assert!(graph.evidence.resolve(transition.evidence).is_some());
    assert_eq!(transition.control_scope, "token_delegate");
    assert_eq!(transition.action, "set_delegate");
    assert_eq!(
        transition.declared_delegate_limit_raw.as_deref(),
        Some("99")
    );
    for (index, address) in [
        (transition.target, &expected.target),
        (transition.declared_authority, &expected.declared_authority),
        (transition.proposed_authority, &expected.proposed_authority),
    ] {
        let node = graph.address(index.unwrap()).unwrap();
        assert_eq!(Some(&node.address), address.as_ref());
    }
    assert!(transition.proposed_hook_program.is_none());
    assert!(transition.recipient.is_none());
    assert!(graph.address(usize::MAX).is_none());
    assert!(analysis.asset_graph().unwrap().movements.is_empty());
    assert!(!graph.execution_proven);
    assert!(!graph.authorization_proven);
    assert_eq!(graph.signing_authorization, "NOT_AUTHORIZED");
    assert_eq!(
        serde_json::to_value(&graph).unwrap(),
        serde_json::to_value(analysis.authority_graph().unwrap()).unwrap()
    );
}

#[test]
fn asset_transfer_does_not_invent_authority_transition() {
    let bytes = STANDARD
        .decode(include_str!("../../../tests/fixtures/legacy-spl-transfer-checked.base64").trim())
        .unwrap();
    let analysis = OfflineAnalysis::parse(&bytes).unwrap();
    let graph = analysis.authority_graph().unwrap();
    assert!(graph.transitions.is_empty());
    assert!(graph.addresses.is_empty());
    assert!(!graph.authorization_proven);
    assert_eq!(analysis.asset_graph().unwrap().movements.len(), 1);
}
