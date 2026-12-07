//! Offline replay of public mainnet evidence. No live RPC or signing.
use base64::{engine::general_purpose::STANDARD, Engine};
use hguet::asset_graph::{AssetIdentity, GraphEndpoint, MovementKind};
use hguet::evidence::InstructionId;
use hguet_core::{parse_transaction, sha256_hex, TransactionSignatureStatus};
use serde_json::Value;

#[test]
fn legacy_sol_transfer_with_compute_budget_and_fee_replays_offline() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../testing/history/mainnet-sol-transfer-001.json"
    ))
    .unwrap();
    let result = &fixture["result"];
    let provenance = &fixture["provenance"];
    let expected = &fixture["expected"];
    let signature = fixture["signature"].as_str().unwrap();
    assert_eq!(fixture["network"], "mainnet");
    assert_eq!(provenance["genesis_hash"], hguet_rpc::MAINNET_GENESIS);
    assert_eq!(result["version"], "legacy");

    let wire = STANDARD
        .decode(result["transaction"][0].as_str().unwrap())
        .unwrap();
    assert_eq!(sha256_hex(&wire), provenance["wire_sha256"]);
    let parsed = parse_transaction(&wire).unwrap();
    assert_eq!(parsed.message_sha256, provenance["message_sha256"]);
    assert_eq!(
        parsed.transaction_signature_status,
        TransactionSignatureStatus::Verified
    );

    let report = hguet::reconciliation::replay(signature, result.clone())
        .unwrap()
        .unwrap();
    assert_eq!(report.signature, signature);
    assert_eq!(report.historical.slot, provenance["slot"].as_u64().unwrap());
    assert_eq!(report.historical.status, "RPC_REPORTED_SUCCESS");
    assert_eq!(
        report.historical.reported_fee_lamports.as_deref(),
        expected["fee_lamports"].as_str()
    );
    assert!(!report.execution_proven);
    assert_eq!(report.signing_authorization, "NOT_AUTHORIZED");

    // The two Compute Budget instructions must not become asset movements.
    let [movement] = report.wire.assets.movements.as_slice() else {
        panic!("expected exactly one declared movement");
    };
    assert_eq!(movement.kind, MovementKind::Transfer);
    assert_eq!(
        report.wire.assets.assets[movement.asset_index],
        AssetIdentity::Sol
    );
    assert_eq!(
        movement.evidence,
        InstructionId(expected["transfer_instruction_index"].as_u64().unwrap() as usize)
    );
    assert_eq!(movement.from, GraphEndpoint::Account { message_index: 0 });
    assert_eq!(movement.to, GraphEndpoint::Account { message_index: 1 });
    assert_eq!(movement.amount_raw, expected["transfer_lamports"]);
    assert!(report.unresolved_native_instructions.is_empty());

    let [source, destination] = report.native_comparisons.as_slice() else {
        panic!("expected exactly two transfer endpoints");
    };
    for (row, party, delta, index) in [
        (source, "source", "source_delta_lamports", 0),
        (destination, "destination", "destination_delta_lamports", 1),
    ] {
        assert_eq!(row.message_index, index);
        assert_eq!(row.address, expected[party]);
        assert_eq!(
            row.observed_delta_lamports.as_deref(),
            expected[delta].as_str()
        );
        assert_eq!(
            row.difference_after_reported_fee_lamports.as_deref(),
            Some("0")
        );
        assert_eq!(row.declarations, [movement.evidence]);
    }
}
