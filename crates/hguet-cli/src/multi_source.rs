//! Compare independently supplied historical captures without voting on truth.
use hguet_rpc::{
    history::{self, HistoricalEvidence},
    TokenProgramEvidence,
};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;

const MAX_SOURCES: usize = 8;

/// Caller-assigned labels only. Do not pass URLs, API keys or credentials.
pub struct Capture {
    pub source_id: String,
    pub origin_group: String,
    pub result: Value,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureStatus {
    Found,
    NotFound,
    Rejected,
}

#[derive(Debug, Serialize)]
pub struct SourceEvidence {
    pub source_id: String,
    pub origin_group: String,
    pub status: CaptureStatus,
    pub rejection_code: Option<&'static str>,
    pub transaction_sha256: Option<String>,
    pub message_sha256: Option<String>,
    pub historical: Option<HistoricalEvidence>,
    pub token_program_evidence: Vec<TokenProgramEvidence>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PairScope {
    ComparableSlot,
    DifferentReportedSlots,
    DifferentWireIdentity,
    CaptureUnavailable,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldState {
    EqualRepresentation,
    DifferentRepresentation,
    LeftMissing,
    RightMissing,
    BothMissing,
}

#[derive(Debug, Serialize)]
pub struct FieldComparison {
    pub field: &'static str,
    pub state: FieldState,
}

#[derive(Debug, Serialize)]
pub struct SourcePair {
    pub left: usize,
    pub right: usize,
    pub same_declared_origin: bool,
    pub scope: PairScope,
    pub fields: Vec<FieldComparison>,
}

#[derive(Debug, Serialize)]
pub struct MultiSourceReport {
    pub schema_version: u8,
    pub kind: &'static str,
    pub signature: String,
    pub sources: Vec<SourceEvidence>,
    pub pairs: Vec<SourcePair>,
    pub execution_proven: bool,
    pub finality_proven: bool,
    pub signing_authorization: &'static str,
    pub limitations: Vec<&'static str>,
}

fn valid_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn field<T: Serialize + ?Sized>(
    name: &'static str,
    left: Option<&T>,
    right: Option<&T>,
) -> Result<FieldComparison, String> {
    let state = match (left, right) {
        (None, None) => FieldState::BothMissing,
        (None, Some(_)) => FieldState::LeftMissing,
        (Some(_), None) => FieldState::RightMissing,
        (Some(a), Some(b)) => {
            let a = serde_json::to_value(a).map_err(|_| "invalid normalized evidence")?;
            let b = serde_json::to_value(b).map_err(|_| "invalid normalized evidence")?;
            if a == b {
                FieldState::EqualRepresentation
            } else {
                FieldState::DifferentRepresentation
            }
        }
    };
    Ok(FieldComparison { field: name, state })
}

fn fields(
    a: &SourceEvidence,
    b: &SourceEvidence,
    left: &HistoricalEvidence,
    right: &HistoricalEvidence,
) -> Result<Vec<FieldComparison>, String> {
    let l = left.effects.as_ref();
    let r = right.effects.as_ref();
    let lt = l.and_then(|effects| effects.token_deltas.as_deref());
    let rt = r.and_then(|effects| effects.token_deltas.as_deref());
    Ok(vec![
        field(
            "block_time",
            left.block_time.as_ref(),
            right.block_time.as_ref(),
        )?,
        field(
            "reported_status",
            (left.status != "METADATA_UNAVAILABLE").then_some(left.status),
            (right.status != "METADATA_UNAVAILABLE").then_some(right.status),
        )?,
        field(
            "reported_fee_lamports",
            left.reported_fee_lamports.as_deref(),
            right.reported_fee_lamports.as_deref(),
        )?,
        field(
            "historical_loaded_addresses",
            left.historical_loaded_addresses.as_ref(),
            right.historical_loaded_addresses.as_ref(),
        )?,
        field(
            "lamport_deltas",
            l.and_then(|effects| effects.lamport_deltas.as_deref()),
            r.and_then(|effects| effects.lamport_deltas.as_deref()),
        )?,
        field("token_deltas", lt, rt)?,
        field(
            "token_program_evidence",
            lt.map(|_| a.token_program_evidence.as_slice()),
            rt.map(|_| b.token_program_evidence.as_slice()),
        )?,
        field(
            "cpi_recording",
            l.filter(|effects| effects.cpi.captured)
                .map(|effects| &effects.cpi),
            r.filter(|effects| effects.cpi.captured)
                .map(|effects| &effects.cpi),
        )?,
    ])
}

fn pair(left: usize, right: usize, sources: &[SourceEvidence]) -> Result<SourcePair, String> {
    let a = &sources[left];
    let b = &sources[right];
    let mut comparisons = Vec::new();
    let scope = match (&a.historical, &b.historical) {
        (Some(l), Some(r)) => {
            if a.transaction_sha256 != b.transaction_sha256
                || a.message_sha256 != b.message_sha256
            {
                PairScope::DifferentWireIdentity
            } else if l.slot != r.slot {
                PairScope::DifferentReportedSlots
            } else {
                comparisons = fields(a, b, l, r)?;
                PairScope::ComparableSlot
            }
        }
        _ => PairScope::CaptureUnavailable,
    };
    Ok(SourcePair {
        left,
        right,
        same_declared_origin: a.origin_group == b.origin_group,
        scope,
        fields: comparisons,
    })
}

/// Accept 2-8 captures of one requested signature. Captures are decoded
/// independently; rejected or null inputs are retained as coverage gaps.
pub fn compare(signature: &str, captures: Vec<Capture>) -> Result<MultiSourceReport, String> {
    history::validate_signature(signature).map_err(|error| error.code().to_owned())?;
    if !(2..=MAX_SOURCES).contains(&captures.len()) {
        return Err("expected two to eight historical captures".into());
    }
    let mut ids = BTreeSet::new();
    for capture in &captures {
        if !valid_label(&capture.source_id)
            || !valid_label(&capture.origin_group)
            || !ids.insert(&capture.source_id)
        {
            return Err("invalid or duplicate source label".into());
        }
    }
    drop(ids);
    let mut sources = Vec::with_capacity(captures.len());
    for capture in captures {
        let mut source = SourceEvidence {
            source_id: capture.source_id,
            origin_group: capture.origin_group,
            status: CaptureStatus::NotFound,
            rejection_code: None,
            transaction_sha256: None,
            message_sha256: None,
            historical: None,
            token_program_evidence: Vec::new(),
        };
        match history::decode_untrusted_result_with_token_programs(capture.result, signature) {
            Ok(Some((transaction, programs))) => {
                let parsed = hguet_core::parse_transaction(&transaction.wire)?;
                source.status = CaptureStatus::Found;
                source.transaction_sha256 = Some(parsed.transaction_sha256);
                source.message_sha256 = Some(parsed.message_sha256);
                source.historical = Some(transaction.evidence);
                source.token_program_evidence = programs;
            }
            Ok(None) => {}
            Err(error) => {
                source.status = CaptureStatus::Rejected;
                source.rejection_code = Some(error.code());
            }
        }
        sources.push(source);
    }
    let mut pairs = Vec::new();
    for left in 0..sources.len() {
        for right in left + 1..sources.len() {
            pairs.push(pair(left, right, &sources)?);
        }
    }
    Ok(MultiSourceReport {
        schema_version: 1,
        kind: "hguet_multi_source_historical_evidence",
        signature: signature.to_owned(),
        sources,
        pairs,
        execution_proven: false,
        finality_proven: false,
        signing_authorization: "NOT_AUTHORIZED",
        limitations: vec![
            "Sources and origin groups are caller labels, not authenticated providers.",
            "Captured responses do not establish genesis, finality or collection freshness.",
            "Different reported slots or wire identities prevent field comparisons.",
            "Equality compares normalized representations, not full raw responses or truth.",
            "Missing metadata is not disagreement or proof of zero effects.",
            "No voting, provider independence, execution or authorization is inferred.",
        ],
    })
}
