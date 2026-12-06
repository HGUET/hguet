//! Combined offline dossier from one bounded program inventory.
use crate::{authority, flow, intelligence::OfflineAnalysis, programs};
use hguet_core::{ParsedTransaction, TransactionSignatureStatus};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct TransactionReport {
    pub schema_version: u8,
    pub kind: &'static str,
    pub source: &'static str,
    pub message_sha256: String,
    pub transaction_sha256: String,
    pub wire_format: String,
    pub signature_status: TransactionSignatureStatus,
    pub signature_count: usize,
    pub required_signatures: usize,
    pub execution_proven: bool,
    pub signing_authorization: &'static str,
    pub wire: flow::FlowReport,
    pub authority: authority::AuthorityReport,
    pub limitations: Vec<&'static str>,
}

pub fn inspect(bytes: &[u8]) -> Result<TransactionReport, String> {
    OfflineAnalysis::parse(bytes)?.into_report()
}

pub(crate) fn from_parts(
    parsed: ParsedTransaction,
    programs: programs::ProgramReport,
) -> Result<TransactionReport, String> {
    let authority = authority::from_program_report(programs.clone());
    let wire = flow::from_program_report(programs)?;
    Ok(TransactionReport {
        schema_version: 2,
        kind: "hguet_transaction_report",
        source: "original_wire",
        message_sha256: parsed.message_sha256,
        transaction_sha256: parsed.transaction_sha256,
        wire_format: parsed.wire_format,
        signature_status: parsed.transaction_signature_status,
        signature_count: parsed.signature_count,
        required_signatures: parsed.required_signatures,
        execution_proven: false,
        signing_authorization: "NOT_AUTHORIZED",
        wire,
        authority,
        limitations: vec![
            "Both views derive from the same original message and program inventory.",
            "The repeated inventory preserves standalone report contracts; do not count it twice.",
            "Signature status concerns the original message and required signature slots only.",
            "Signature verification does not prove execution, signer intent or authorization.",
            "No simulation, live account state, execution proof or authorization is implied.",
            "Unknown quantities, unresolved addresses and unclassified operations remain coverage gaps.",
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};

    #[test]
    fn signature_only_change_preserves_message_but_not_transaction_identity() {
        let bytes = STANDARD
            .decode(include_str!("../../../tests/fixtures/legacy-noop.base64").trim())
            .unwrap();
        let original = inspect(&bytes).unwrap();
        assert_eq!(
            original.signature_status,
            TransactionSignatureStatus::Unsigned
        );
        let mut modified = bytes.clone();
        modified[1] ^= 1;
        let changed = inspect(&modified).unwrap();
        assert_eq!(
            changed.signature_status,
            TransactionSignatureStatus::Invalid
        );
        assert_eq!(original.message_sha256, changed.message_sha256);
        assert_ne!(original.transaction_sha256, changed.transaction_sha256);
        assert_eq!(original.signature_count, changed.signature_count);
        assert_eq!(changed.signing_authorization, "NOT_AUTHORIZED");
        assert!(!changed.execution_proven);
        assert!(crate::html::render(&changed).unwrap().contains("invalid"));
    }

    #[test]
    fn unified_views_match_independent_contracts() {
        let bytes = STANDARD
            .decode(include_str!("../../../tests/fixtures/v1-system-transfer.base64").trim())
            .unwrap();
        let report = inspect(&bytes).unwrap();
        assert_eq!(report.wire.message_sha256, report.authority.message_sha256);
        assert_eq!(report.message_sha256, report.wire.message_sha256);
        assert_eq!(
            serde_json::to_value(&report.wire).unwrap(),
            serde_json::to_value(flow::inspect(&bytes).unwrap()).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&report.authority).unwrap(),
            serde_json::to_value(authority::inspect(&bytes).unwrap()).unwrap()
        );
        assert!(!report.execution_proven);
        assert_eq!(report.signing_authorization, "NOT_AUTHORIZED");
    }
}
