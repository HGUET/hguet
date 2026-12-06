//! Explicit single-provider simulation comparison, never historical execution.
use crate::{
    evidence::InstructionId,
    intelligence::OfflineAnalysis,
    reconciliation::{compare_native, NativeComparison},
    token_reconciliation::{self, TokenComparison},
    unified::UnifiedReport,
};
use hguet_rpc::{JsonRpcTransport, SimulationEvidence, TokenProgramEvidence};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct SimulationReconciliation {
    pub schema_version: u8,
    pub kind: &'static str,
    pub source: &'static str,
    pub wire: UnifiedReport,
    pub simulation: Option<SimulationEvidence>,
    pub rpc_error: Option<&'static str>,
    pub native_comparisons: Vec<NativeComparison>,
    pub unresolved_native_instructions: Vec<InstructionId>,
    pub token_program_evidence: Vec<TokenProgramEvidence>,
    pub token_comparisons: Vec<TokenComparison>,
    pub unresolved_token_instructions: Vec<InstructionId>,
    pub execution_proven: bool,
    pub signing_authorization: &'static str,
    pub limitations: Vec<&'static str>,
}

/// Explicitly simulate with the selected transport. Invalid input is rejected
/// before network access. RPC failure retains the independently decoded wire.
pub fn inspect<T: JsonRpcTransport>(
    bytes: &[u8],
    network: &str,
    endpoint: &str,
    transport: &T,
) -> Result<SimulationReconciliation, String> {
    let wire = OfflineAnalysis::parse(bytes)?.unified()?;
    hguet_rpc::validate_endpoint(endpoint).map_err(|error| error.code().to_owned())?;
    hguet_rpc::expected_genesis(network).map_err(|error| error.code().to_owned())?;
    let (simulation, token_program_evidence, rpc_error) =
        match hguet_rpc::simulate_with_token_programs(transport, endpoint, network, bytes) {
            Ok((simulation, programs))
                if simulation.simulated_message_sha256 == wire.evidence.message_sha256 =>
            {
                (Some(simulation), programs, None)
            }
            Ok(_) => (None, Vec::new(), Some("MESSAGE_BINDING_MISMATCH")),
            Err(error) => (None, Vec::new(), Some(error.code())),
        };
    let effects = simulation.as_ref().map(|value| &value.effect_analysis);
    let reported_success = simulation
        .as_ref()
        .is_some_and(|value| value.status == "rpc_succeeded");
    let (native_comparisons, unresolved_native_instructions) = compare_native(
        &wire,
        effects.and_then(|value| value.lamport_deltas.as_deref()),
        effects.and_then(|value| value.simulated_fee_lamports.as_deref()),
        reported_success,
    )?;
    let (token_comparisons, unresolved_token_instructions) = token_reconciliation::compare(
        &wire,
        effects.and_then(|value| value.token_deltas.as_deref()),
        &token_program_evidence,
        reported_success,
    )?;
    Ok(SimulationReconciliation {
        schema_version: 1,
        kind: "hguet_simulation_asset_reconciliation",
        source: "single_provider_simulation",
        wire,
        simulation,
        rpc_error,
        native_comparisons,
        unresolved_native_instructions,
        token_program_evidence,
        token_comparisons,
        unresolved_token_instructions,
        execution_proven: false,
        signing_authorization: "NOT_AUTHORIZED",
        limitations: vec![
            "Simulation is an advisory provider claim, never historical execution.",
            "Replacement blockhash and disabled signature verification limit the comparison.",
            "Observation indices refer to simulation.effect_analysis balance rows.",
            "Reported fees are simulated only; arithmetic differences do not attribute effects.",
            "Missing metadata or failed simulation cannot establish zero effects or safety.",
            "Later account reads are separate observations, not the simulated bank state.",
        ],
    })
}
