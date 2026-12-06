//! Offline Loader-v3 deployment observations and bounded snapshot comparison.
use crate::evidence::{EvidenceReport, InstructionId};
use hguet_core::{loader_v3, sha256_hex};
use serde::Serialize;

pub const LOADER_V3: &str = "BPFLoaderUpgradeab1e11111111111111111111111";

/// Account fields supplied by one untrusted capture, not authenticated state.
pub struct AccountCapture<'a> {
    pub address: &'a str,
    pub owner: &'a str,
    pub executable: bool,
    pub data: &'a [u8],
}

pub struct DeploymentCapture<'a> {
    pub source_id: &'a str,
    pub reported_genesis_hash: &'a str,
    pub context_slot: u64,
    pub program: AccountCapture<'a>,
    pub program_data: AccountCapture<'a>,
}

#[derive(Debug, Serialize)]
pub struct DeploymentObservation {
    pub schema_version: u8,
    pub kind: &'static str,
    pub source_id: String,
    pub reported_genesis_hash: String,
    pub context_slot: u64,
    pub program_id: String,
    pub program_data_address: String,
    pub program_account_sha256: String,
    pub program_data_account_sha256: String,
    pub state: loader_v3::UpgradeableProgramData,
    pub upgrade_authority_status: &'static str,
    pub pda_verified: bool,
    pub ledger_state_proven: bool,
    pub signing_authorization: &'static str,
    pub limitations: Vec<&'static str>,
}

fn valid_key(value: &str) -> bool {
    value.len() <= 44 && bs58::decode(value).into_vec().is_ok_and(|v| v.len() == 32)
}

fn valid_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Check captured owner, executable flags, pointer and layout. The common slot
/// and genesis are caller-supplied; no PDA or ledger proof is performed.
pub fn inspect(input: DeploymentCapture<'_>) -> Result<DeploymentObservation, String> {
    if !valid_label(input.source_id)
        || !valid_key(input.reported_genesis_hash)
        || !valid_key(input.program.address)
        || !valid_key(input.program_data.address)
        || input.program.address == input.program_data.address
    {
        return Err("invalid deployment identity".into());
    }
    if input.program.owner != LOADER_V3 || input.program_data.owner != LOADER_V3 {
        return Err("unsupported or inconsistent captured loader owner".into());
    }
    if !input.program.executable || input.program_data.executable {
        return Err("inconsistent captured executable flags".into());
    }
    let program = loader_v3::parse_program_account(input.program.data)
        .map_err(|error| format!("invalid program account: {error:?}"))?;
    if program.program_data_address != input.program_data.address {
        return Err("program data pointer mismatch".into());
    }
    let state = loader_v3::parse_programdata_account(input.program_data.data)
        .map_err(|error| format!("invalid program data account: {error:?}"))?;
    if state.deployment_slot > input.context_slot {
        return Err("deployment slot exceeds reported context".into());
    }
    let authority_status = if state.upgrade_authority.is_some() {
        "AUTHORITY_REPORTED_PRESENT"
    } else {
        "AUTHORITY_REPORTED_ABSENT"
    };
    Ok(DeploymentObservation {
        schema_version: 1,
        kind: "hguet_loader_v3_deployment_observation",
        source_id: input.source_id.into(),
        reported_genesis_hash: input.reported_genesis_hash.into(),
        context_slot: input.context_slot,
        program_id: input.program.address.into(),
        program_data_address: program.program_data_address,
        program_account_sha256: sha256_hex(input.program.data),
        program_data_account_sha256: sha256_hex(input.program_data.data),
        state,
        upgrade_authority_status: authority_status,
        pda_verified: false,
        ledger_state_proven: false,
        signing_authorization: "NOT_AUTHORIZED",
        limitations: vec![
            "Capture fields, genesis and context are untrusted caller-supplied observations.",
            "The stored ProgramData pointer is checked, not its derived PDA.",
            "Payload hash includes allocated padding; ELF validity and behavior are not checked.",
            "An absent authority in captured bytes is not independent proof of immutability.",
        ],
    })
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonScope {
    DifferentSubject,
    SameReportedSlot,
    ForwardReportedSlots,
    ReverseReportedSlots,
}

#[derive(Debug, Serialize)]
pub struct DeploymentComparison {
    pub scope: ComparisonScope,
    pub program_data_address_changed: Option<bool>,
    pub deployment_slot_changed: Option<bool>,
    pub authority_changed: Option<bool>,
    pub allocated_payload_changed: Option<bool>,
    pub allocated_payload_size_changed: Option<bool>,
    pub program_data_bytes_changed: Option<bool>,
    pub same_slot_conflict: bool,
    pub upgrade_proven: bool,
}

/// Compare only the same declared genesis and program identity.
/// Changes are observations, never a proven deployment or upgrade event.
pub fn compare(
    before: &DeploymentObservation,
    after: &DeploymentObservation,
) -> DeploymentComparison {
    let same_subject = before.reported_genesis_hash == after.reported_genesis_hash
        && before.program_id == after.program_id;
    let scope = if !same_subject {
        ComparisonScope::DifferentSubject
    } else if before.context_slot == after.context_slot {
        ComparisonScope::SameReportedSlot
    } else if before.context_slot < after.context_slot {
        ComparisonScope::ForwardReportedSlots
    } else {
        ComparisonScope::ReverseReportedSlots
    };
    let bytes_changed = before.program_data_account_sha256 != after.program_data_account_sha256;
    let address_changed = before.program_data_address != after.program_data_address;
    let same_slot_conflict =
        scope == ComparisonScope::SameReportedSlot && (bytes_changed || address_changed);
    DeploymentComparison {
        scope,
        program_data_address_changed: same_subject.then_some(address_changed),
        deployment_slot_changed: same_subject
            .then_some(before.state.deployment_slot != after.state.deployment_slot),
        authority_changed: same_subject
            .then_some(before.state.upgrade_authority != after.state.upgrade_authority),
        allocated_payload_changed: same_subject.then_some(
            before.state.allocated_payload_sha256 != after.state.allocated_payload_sha256,
        ),
        allocated_payload_size_changed: same_subject.then_some(
            before.state.allocated_payload_bytes != after.state.allocated_payload_bytes,
        ),
        program_data_bytes_changed: same_subject.then_some(bytes_changed),
        same_slot_conflict,
        upgrade_proven: false,
    }
}

/// Equal static program addresses only. This does not bind a deployment
/// snapshot to the transaction's historical execution context.
pub fn instruction_links(
    evidence: &EvidenceReport,
    deployment: &DeploymentObservation,
) -> Vec<InstructionId> {
    evidence
        .instructions
        .iter()
        .filter(|item| {
            evidence.static_account_keys.get(item.program_index) == Some(&deployment.program_id)
        })
        .map(|item| item.id)
        .collect()
}
