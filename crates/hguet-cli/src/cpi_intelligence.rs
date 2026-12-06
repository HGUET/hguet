//! Correlate reported token CPI arguments with parent wire and balance identity.
use crate::{
    evidence::{EvidenceReport, InstructionId},
    reconciliation::HistoricalReconciliation,
    simulation_reconciliation::SimulationReconciliation,
};
use hguet_rpc::{CpiObservation, TokenBalanceDelta, TokenProgramEvidence};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallKind {
    DecodedToken,
    Token2022Extension,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BalanceRole {
    Source,
    Destination,
}

#[derive(Debug, Serialize)]
pub struct BalanceLink {
    pub role: BalanceRole,
    pub observation_index: usize,
}

#[derive(Debug, Serialize)]
pub struct CpiCall {
    pub parent_evidence: InstructionId,
    pub inner_index: usize,
    pub kind: CallKind,
    pub observation_index: usize,
    pub program_id: String,
    pub operation: String,
    pub layout_checked: bool,
    pub balance_links: Vec<BalanceLink>,
}

#[derive(Debug, Serialize)]
pub struct CpiIntelligence {
    pub schema_version: u8,
    pub kind: &'static str,
    pub source: &'static str,
    pub message_sha256: String,
    pub transaction_sha256: String,
    pub slot: Option<u64>,
    pub recorded: bool,
    pub reported_instruction_count: Option<usize>,
    pub unrepresented_instruction_count: Option<usize>,
    pub calls: Vec<CpiCall>,
    pub execution_proven: bool,
    pub signing_authorization: &'static str,
    pub limitations: Vec<&'static str>,
}

struct Observation<'a> {
    cpi: Option<&'a CpiObservation>,
    balances: Option<&'a [TokenBalanceDelta]>,
    programs: &'a [TokenProgramEvidence],
}

impl Observation<'_> {
    fn link(
        &self,
        address: Option<&str>,
        mint: Option<&str>,
        program: &str,
        role: BalanceRole,
    ) -> Result<Option<BalanceLink>, String> {
        let (Some(address), Some(mint), Some(rows)) = (address, mint, self.balances) else {
            return Ok(None);
        };
        let mut matched = None;
        for (index, row) in rows.iter().enumerate() {
            if row.token_account != address || row.mint != mint || !row.complete_pair {
                continue;
            }
            let identity = self
                .programs
                .get(index)
                .filter(|item| item.observation_index == index)
                .ok_or("missing CPI token program evidence")?;
            if identity.before_program.as_deref() != Some(program)
                || identity.after_program.as_deref() != Some(program)
            {
                continue;
            }
            if matched.is_some() {
                // An address-only CPI argument cannot disambiguate duplicate slots.
                return Ok(None);
            }
            matched = Some(index);
        }
        Ok(matched.map(|observation_index| BalanceLink {
            role,
            observation_index,
        }))
    }
}

fn build(
    evidence: &EvidenceReport,
    source: &'static str,
    slot: Option<u64>,
    observation: Observation<'_>,
) -> Result<CpiIntelligence, String> {
    let mut calls = Vec::new();
    let mut seen = BTreeSet::new();
    let mut recorded = false;
    let mut count = None;
    if let Some(cpi) = observation.cpi {
        recorded = cpi.captured;
        count = cpi.instruction_count;
        for (index, item) in cpi.token_instructions.iter().enumerate() {
            let parent = InstructionId(item.parent_instruction_index);
            if evidence.resolve(parent).is_none()
                || !seen.insert((parent.0, item.inner_instruction_index))
            {
                return Err("invalid CPI parent or duplicate call".into());
            }
            let mut balance_links = Vec::new();
            for (address, role) in [
                (item.source_account.as_deref(), BalanceRole::Source),
                (
                    item.destination_account.as_deref(),
                    BalanceRole::Destination,
                ),
            ] {
                if let Some(link) =
                    observation.link(address, item.mint.as_deref(), &item.program_id, role)?
                {
                    balance_links.push(link);
                }
            }
            calls.push(CpiCall {
                parent_evidence: parent,
                inner_index: item.inner_instruction_index,
                kind: CallKind::DecodedToken,
                observation_index: index,
                program_id: item.program_id.clone(),
                operation: item.operation.clone(),
                layout_checked: true,
                balance_links,
            });
        }
        for (index, item) in cpi.token_2022_extension_observations.iter().enumerate() {
            let parent = InstructionId(item.parent_instruction_index);
            if evidence.resolve(parent).is_none()
                || !seen.insert((parent.0, item.inner_instruction_index))
            {
                return Err("invalid CPI parent or duplicate extension".into());
            }
            // Prefix-only observations are retained but never given balance links.
            calls.push(CpiCall {
                parent_evidence: parent,
                inner_index: item.inner_instruction_index,
                kind: CallKind::Token2022Extension,
                observation_index: index,
                program_id: "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb".into(),
                operation: item.operation.into(),
                layout_checked: item.layout_checked,
                balance_links: Vec::new(),
            });
        }
    }
    calls.sort_by_key(|call| (call.parent_evidence.0, call.inner_index));
    let unrepresented_instruction_count = count
        .map(|total| total.checked_sub(calls.len()).ok_or("invalid CPI count"))
        .transpose()?;
    if !recorded && (!calls.is_empty() || count.is_some()) {
        return Err("inconsistent CPI recording".into());
    }
    Ok(CpiIntelligence {
        schema_version: 1,
        kind: "hguet_cpi_intelligence",
        source,
        message_sha256: evidence.message_sha256.clone(),
        transaction_sha256: evidence.transaction_sha256.clone(),
        slot,
        recorded,
        reported_instruction_count: count,
        unrepresented_instruction_count,
        calls,
        execution_proven: false,
        signing_authorization: "NOT_AUTHORIZED",
        limitations: vec![
            "Parent and inner indices are provider claims, not a verified call stack.",
            "Only decoded token calls and extension observations are represented.",
            "Observation indices refer to the corresponding CPI array in the input report.",
            "Balance links refer to token delta rows in that same report; identity is not causation.",
            "No CPI amounts are added to original-wire declarations or net balance changes.",
            "No actual execution, completeness, ownership or authorization is established.",
        ],
    })
}

/// Correlate a previously decoded captured historical response. No network.
pub fn historical(report: &HistoricalReconciliation) -> Result<CpiIntelligence, String> {
    let effects = report.historical.effects.as_ref();
    build(
        &report.wire.evidence,
        "untrusted_captured_get_transaction",
        Some(report.historical.slot),
        Observation {
            cpi: effects.map(|value| &value.cpi),
            balances: effects.and_then(|value| value.token_deltas.as_deref()),
            programs: &report.token_program_evidence,
        },
    )
}

/// Correlate existing simulation evidence without repeating any RPC call.
pub fn simulation(report: &SimulationReconciliation) -> Result<CpiIntelligence, String> {
    let effects = report
        .simulation
        .as_ref()
        .map(|value| &value.effect_analysis);
    build(
        &report.wire.evidence,
        "single_provider_simulation",
        report.simulation.as_ref().map(|value| value.context_slot),
        Observation {
            cpi: effects.map(|value| &value.cpi),
            balances: effects.and_then(|value| value.token_deltas.as_deref()),
            programs: &report.token_program_evidence,
        },
    )
}
