use base64::{engine::general_purpose::STANDARD, Engine};
use hguet::{intelligence::OfflineAnalysis, lab, unified::SharedRole};

// Independently assemble an unsigned synthetic legacy transaction with an
// approval and a transfer sharing a source account. Never sign or broadcast.
fn shared_source_wire() -> Vec<u8> {
    let token = bs58::decode("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
        .into_vec()
        .unwrap();
    let mut wire = vec![1];
    wire.extend([0; 64]);
    wire.extend([1, 0, 1, 4]);
    wire.extend([7; 32]);
    wire.extend([8; 32]);
    wire.extend([6; 32]);
    wire.extend(token);
    wire.extend([9; 32]);
    wire.extend([2, 3, 3, 1, 2, 0, 9, 4]);
    wire.extend(99u64.to_le_bytes());
    wire.extend([3, 3, 1, 2, 0, 9, 3]);
    wire.extend(7u64.to_le_bytes());
    wire
}

#[test]
fn shared_source_is_a_correlation_not_authorization() {
    let wire = shared_source_wire();
    let session = OfflineAnalysis::parse(&wire).unwrap();
    let report = session.unified().unwrap();
    assert_eq!(report.assets.movements.len(), 1);
    assert_eq!(report.authority.transitions.len(), 1);
    assert_eq!(report.correlations.len(), 1);
    let link = &report.correlations[0];
    assert_eq!(link.role, SharedRole::MovementSource);
    assert_eq!(link.authority_evidence.0, 0);
    assert_eq!(link.movement_evidence.0, 1);
    assert!(report.evidence.resolve(link.authority_evidence).is_some());
    assert!(report.evidence.resolve(link.movement_evidence).is_some());
    assert!(!report.authorization_proven);
    assert!(!report.execution_proven);
    assert_eq!(report.signing_authorization, "NOT_AUTHORIZED");
}

#[test]
fn unified_views_match_standalone_without_duplicating_evidence() {
    for name in ["payment", "authority", "token2022", "uncertainty"] {
        let case = lab::run(name).unwrap();
        let bytes = STANDARD.decode(case.transaction_base64).unwrap();
        let session = OfflineAnalysis::parse(&bytes).unwrap();
        let report = serde_json::to_value(session.unified().unwrap()).unwrap();
        let asset = serde_json::to_value(session.asset_graph().unwrap()).unwrap();
        let authority = serde_json::to_value(session.authority_graph().unwrap()).unwrap();
        assert_eq!(report["evidence"], asset["evidence"]);
        assert_eq!(report["evidence"], authority["evidence"]);
        for key in [
            "accounts",
            "assets",
            "movements",
            "unquantified_instructions",
        ] {
            assert_eq!(report["assets"][key], asset[key]);
        }
        for key in ["addresses", "transitions", "unclassified_instructions"] {
            assert_eq!(report["authority"][key], authority[key]);
        }
        assert!(report["assets"].get("evidence").is_none());
        assert!(report["authority"].get("evidence").is_none());
        assert_eq!(
            report,
            serde_json::to_value(session.unified().unwrap()).unwrap()
        );
    }
}
