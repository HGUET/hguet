use base64::{engine::general_purpose::STANDARD, Engine};
use hguet::{evidence::InstructionId, intelligence::OfflineAnalysis};
use hguet_core::{parse_transaction, sha256_hex, TransactionSignatureStatus};

#[test]
fn evidence_resolves_and_preserves_wire_identity() {
    for fixture in [
        include_str!("../../../tests/fixtures/legacy-noop.base64"),
        include_str!("../../../tests/fixtures/legacy-spl-transfer-checked.base64"),
        include_str!("../../../tests/fixtures/v1-system-transfer.base64"),
    ] {
        let bytes = STANDARD.decode(fixture.trim()).unwrap();
        let parsed = parse_transaction(&bytes).unwrap();
        let session = OfflineAnalysis::parse(&bytes).unwrap();
        let report = session.evidence().unwrap();
        assert_eq!(report.transaction_sha256, sha256_hex(&bytes));
        assert_eq!(report.message_sha256, parsed.message_sha256);
        assert_eq!(report.instructions.len(), parsed.instruction_count);
        assert!(report
            .resolve(InstructionId(parsed.instruction_count))
            .is_none());
        for (index, raw) in parsed.compiled_top_level_instructions.iter().enumerate() {
            let item = report.resolve(InstructionId(index)).unwrap();
            let data = bs58::decode(&raw.data_base58).into_vec().unwrap();
            assert_eq!(item.data_sha256, sha256_hex(&data));
            assert_eq!(item.data_bytes, data.len());
            assert_eq!(item.account_indices, raw.account_indices);
        }
        for claim in &report.claims {
            assert!(report.resolve(claim.evidence).is_some());
        }
        for gap in &report.gaps {
            assert!(report.resolve(gap.evidence).is_some());
        }
        for row in &session.programs().instructions {
            let has_claim = report
                .claims
                .iter()
                .any(|c| c.evidence == InstructionId(row.instruction_index));
            assert_eq!(
                has_claim,
                row.layout_status == "DECODED_DECLARATION" && row.program_id.is_some()
            );
        }
        assert_eq!(
            serde_json::to_value(&report).unwrap(),
            serde_json::to_value(session.evidence().unwrap()).unwrap()
        );
        assert!(!report.execution_proven);
        assert_eq!(report.signing_authorization, "NOT_AUTHORIZED");
    }
}

#[test]
fn signature_change_does_not_change_instruction_evidence() {
    let mut bytes = STANDARD
        .decode(include_str!("../../../tests/fixtures/legacy-noop.base64").trim())
        .unwrap();
    let original = OfflineAnalysis::parse(&bytes).unwrap().evidence().unwrap();
    bytes[1] ^= 1;
    let changed = OfflineAnalysis::parse(&bytes).unwrap().evidence().unwrap();
    assert_eq!(
        original.signatures.status,
        TransactionSignatureStatus::Unsigned
    );
    assert_eq!(
        changed.signatures.status,
        TransactionSignatureStatus::Invalid
    );
    assert_eq!(original.message_sha256, changed.message_sha256);
    assert_ne!(original.transaction_sha256, changed.transaction_sha256);
    assert_eq!(
        serde_json::to_value(original.instructions).unwrap(),
        serde_json::to_value(changed.instructions).unwrap()
    );
}
