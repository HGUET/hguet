use base64::{engine::general_purpose::STANDARD, Engine};
use hguet::{
    asset_graph::{AssetIdentity, GraphEndpoint, MovementKind},
    intelligence::OfflineAnalysis,
};

#[test]
fn graph_preserves_real_fixture_quantities_and_references() {
    for (fixture, amount, sol) in [
        (
            include_str!("../../../tests/fixtures/v1-system-transfer.base64"),
            "500",
            true,
        ),
        (
            include_str!("../../../tests/fixtures/legacy-spl-transfer-checked.base64"),
            "1234",
            false,
        ),
    ] {
        let bytes = STANDARD.decode(fixture.trim()).unwrap();
        let session = OfflineAnalysis::parse(&bytes).unwrap();
        let graph = session.asset_graph().unwrap();
        let flow = session.flow().unwrap();
        assert_eq!(graph.movements.len(), flow.flows.len());
        assert_eq!(graph.movements.len(), 1);
        let movement = &graph.movements[0];
        let raw = graph.evidence.resolve(movement.evidence).unwrap();
        assert_eq!(movement.amount_raw, amount);
        assert_eq!(movement.amount_raw, flow.flows[0].amount_raw);
        assert_eq!(movement.kind, MovementKind::Transfer);
        assert_eq!(
            matches!(&graph.assets[movement.asset_index], AssetIdentity::Sol),
            sol
        );
        for endpoint in [&movement.from, &movement.to] {
            let GraphEndpoint::Account { message_index } = endpoint else {
                panic!("expected account endpoint");
            };
            assert!(raw.account_indices.contains(message_index));
            assert!(graph.account(*message_index).unwrap().address.is_some());
        }
        assert!(graph.account(usize::MAX).is_none());
        assert!(graph.actual_network_fee_lamports.is_none());
        assert!(graph.observed_net_changes.is_none());
        assert!(!graph.execution_proven);
        assert_eq!(graph.signing_authorization, "NOT_AUTHORIZED");
        assert_eq!(
            serde_json::to_value(&graph).unwrap(),
            serde_json::to_value(session.asset_graph().unwrap()).unwrap()
        );
    }
}

#[test]
fn no_movement_is_not_proof_of_zero_execution_effects() {
    let bytes = STANDARD
        .decode(include_str!("../../../tests/fixtures/legacy-noop.base64").trim())
        .unwrap();
    let graph = OfflineAnalysis::parse(&bytes)
        .unwrap()
        .asset_graph()
        .unwrap();
    assert!(graph.movements.is_empty());
    assert!(graph.assets.is_empty());
    assert!(graph.accounts.is_empty());
    assert!(graph.observed_net_changes.is_none());
    assert!(!graph.execution_proven);
}
