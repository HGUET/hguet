//! Offline replay of public mainnet evidence. No live RPC or signing.
use base64::{engine::general_purpose::STANDARD, Engine};
use hguet::asset_graph::{AssetIdentity, GraphEndpoint, MovementKind};
use hguet::evidence::InstructionId;
use hguet::reconciliation::{replay, HistoricalReconciliation};
use hguet_core::{parse_transaction, sha256_hex, TransactionSignatureStatus};
use serde_json::Value;

fn replay_fixture(fixture: &Value) -> HistoricalReconciliation {
    let result = &fixture["result"];
    let provenance = &fixture["provenance"];
    let signature = fixture["signature"].as_str().unwrap();
    assert_eq!(fixture["network"], "mainnet");
    assert_eq!(provenance["genesis_hash"], hguet_rpc::MAINNET_GENESIS);
    assert_eq!(fixture["schema_version"], 1);
    assert_eq!(provenance["commitment"], "finalized");
    assert_eq!(result["transaction"][1], "base64");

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

    let report = replay(signature, result.clone()).unwrap().unwrap();
    assert_eq!(report.signature, signature);
    assert_eq!(report.historical.slot, provenance["slot"].as_u64().unwrap());
    assert_eq!(
        report.historical.reported_fee_lamports.as_deref(),
        fixture["expected"]["fee_lamports"].as_str()
    );
    assert!(!report.execution_proven);
    assert_eq!(report.signing_authorization, "NOT_AUTHORIZED");

    report
}

#[test]
fn legacy_sol_transfer_with_compute_budget_and_fee_replays_offline() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../testing/history/mainnet-sol-transfer-001.json"
    ))
    .unwrap();
    let expected = &fixture["expected"];
    assert_eq!(fixture["result"]["version"], "legacy");
    let report = replay_fixture(&fixture);
    assert_eq!(report.historical.status, "RPC_REPORTED_SUCCESS");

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

fn account_index(expected: &Value, field: &str) -> usize {
    expected[field].as_u64().unwrap().try_into().unwrap()
}

#[test]
fn legacy_spl_transfer_checked_reconciles_exact_raw_token_deltas() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../testing/history/mainnet-spl-transfer-checked-001.json"
    ))
    .unwrap();
    let expected = &fixture["expected"];
    let report = replay_fixture(&fixture);
    assert_eq!(report.historical.status, "RPC_REPORTED_SUCCESS");
    assert_eq!(report.wire.evidence.wire_format, "legacy");

    let [movement] = report.wire.assets.movements.as_slice() else {
        panic!("expected exactly one declared token movement");
    };
    let instruction = InstructionId(account_index(expected, "transfer_instruction_index"));
    assert_eq!(movement.evidence, instruction);
    assert_eq!(movement.kind, MovementKind::Transfer);
    assert_eq!(movement.operation, "transfer_checked");
    assert_eq!(movement.amount_raw, expected["amount_raw"]);
    assert_eq!(
        movement.declared_decimals.map(u64::from),
        expected["decimals"].as_u64()
    );
    assert_eq!(
        report.wire.assets.assets[movement.asset_index],
        AssetIdentity::Token {
            mint: expected["mint"].as_str().unwrap().to_owned(),
            token_program: expected["token_program"].as_str().unwrap().to_owned()
        }
    );
    assert!(report.unresolved_token_instructions.is_empty());
    assert!(report.native_comparisons.is_empty());
    assert_eq!(report.token_comparisons.len(), 2);

    for (party, index_field, delta_field, endpoint) in [
        ("source", "source_index", "source_delta_raw", &movement.from),
        (
            "destination",
            "destination_index",
            "destination_delta_raw",
            &movement.to,
        ),
    ] {
        let message_index = account_index(expected, index_field);
        assert_eq!(*endpoint, GraphEndpoint::Account { message_index });
        let row = report
            .token_comparisons
            .iter()
            .find(|r| r.message_index == message_index)
            .unwrap();
        assert_eq!(row.address, expected[party]);
        assert_eq!(row.token_program, expected["token_program"]);
        assert_eq!(row.mint, expected["mint"]);
        assert_eq!(row.status, "MATCHED_IDENTITY");
        assert_eq!(row.declared_net_raw, expected[delta_field]);
        assert_eq!(
            row.observed_delta_raw.as_deref(),
            expected[delta_field].as_str()
        );
        assert_eq!(row.difference_raw.as_deref(), Some("0"));
        assert_eq!(row.declarations, [instruction]);
        assert!(row.observation_index.is_some());
    }
}

#[test]
fn failed_v1_keeps_declared_transfer_separate_from_fee_only_balance_change() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../testing/history/mainnet-failed-v1-001.json"
    ))
    .unwrap();
    let expected = &fixture["expected"];
    let report = replay_fixture(&fixture);
    assert_eq!(report.wire.evidence.wire_format, "v1");
    assert_eq!(report.historical.status, "RPC_REPORTED_FAILURE");

    let failure = &fixture["result"]["meta"]["err"];
    assert_eq!(failure, &expected["error"]);
    let instruction = InstructionId(account_index(expected, "transfer_instruction_index"));
    assert!(
        usize::try_from(failure["InstructionError"][0].as_u64().unwrap()).unwrap() < instruction.0
    );
    let source_index = account_index(expected, "source_index");
    let destination_index = account_index(expected, "destination_index");
    let [movement] = report.wire.assets.movements.as_slice() else {
        panic!("expected exactly one declared SOL transfer");
    };
    assert_eq!(movement.evidence, instruction);
    assert_eq!(movement.kind, MovementKind::Transfer);
    assert_eq!(
        report.wire.assets.assets[movement.asset_index],
        AssetIdentity::Sol
    );
    assert_eq!(movement.amount_raw, expected["transfer_lamports"]);
    assert_eq!(
        movement.from,
        GraphEndpoint::Account {
            message_index: source_index
        }
    );
    assert_eq!(
        movement.to,
        GraphEndpoint::Account {
            message_index: destination_index
        }
    );

    let [source, destination] = report.native_comparisons.as_slice() else {
        panic!("expected exactly two transfer endpoints");
    };
    assert_eq!(source.message_index, source_index);
    assert_eq!(source.address, expected["source"]);
    assert_eq!(
        source.observed_delta_lamports.as_deref(),
        expected["source_delta_lamports"].as_str()
    );
    assert_eq!(destination.message_index, destination_index);
    assert_eq!(destination.address, expected["destination"]);
    // The RPC snapshot has equal recipient balances. Since the report publishes
    // sparse observed deltas, the unchanged recipient does not get a row.
    assert_eq!(expected["destination_delta_lamports"], "0");
    assert_eq!(
        fixture["result"]["meta"]["preBalances"][destination_index],
        fixture["result"]["meta"]["postBalances"][destination_index]
    );
    assert!(destination.observed_delta_lamports.is_none());
    assert!(destination.observation_index.is_none());
    for row in &report.native_comparisons {
        assert!(row.difference_after_reported_fee_lamports.is_none());
        assert_eq!(row.declarations, [instruction]);
    }
    let changes = report.historical.effects.unwrap().lamport_deltas.unwrap();
    let [fee_only] = changes.as_slice() else {
        panic!("expected exactly one changed lamport balance");
    };
    assert_eq!(fee_only.account_index, source_index);
    assert_eq!(fee_only.delta_lamports, expected["source_delta_lamports"]);
}
