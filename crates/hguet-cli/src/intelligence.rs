//! Typed, offline analysis session over one validated original-wire inventory.
//!
//! No transport, filesystem, presentation or implicit network access. The
//! session owns its parsed input and exposes only immutable inventory access.

use crate::{
    asset_graph, authority, authority_graph, defi, evidence, flow, programs, report, unified,
};
use hguet_core::{parse_transaction, ParsedTransaction};

/// Reuse one parsed transaction and one decoded program inventory for multiple
/// analytical views. These views describe declarations, not execution.
pub struct OfflineAnalysis {
    parsed: ParsedTransaction,
    inventory: programs::ProgramReport,
}

impl OfflineAnalysis {
    /// Apply the existing bounded wire parser and program decoder.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let parsed = parse_transaction(bytes)?;
        let inventory = programs::from_parsed(&parsed)?;
        Ok(Self { parsed, inventory })
    }

    /// Borrow the original-wire program inventory without decoding again.
    pub fn programs(&self) -> &programs::ProgramReport {
        &self.inventory
    }

    /// Build the opt-in evidence contract from the retained original wire.
    pub fn evidence(&self) -> Result<evidence::EvidenceReport, String> {
        evidence::build(&self.parsed, &self.inventory)
    }

    /// Build evidence-linked gross asset declarations; no RPC or netting.
    pub fn asset_graph(&self) -> Result<asset_graph::AssetGraph, String> {
        asset_graph::build(self.evidence()?, self.flow()?)
    }

    /// Build evidence-linked authority requests without inferring actual permissions.
    pub fn authority_graph(&self) -> Result<authority_graph::AuthorityGraph, String> {
        authority_graph::build(self.evidence()?, self.authority())
    }

    /// Build both graphs and address correlations over one evidence inventory.
    pub fn unified(&self) -> Result<unified::UnifiedReport, String> {
        let evidence = self.evidence()?;
        let assets = asset_graph::build_view(&evidence, self.flow()?)?;
        let authority = authority_graph::build_view(&evidence, self.authority())?;
        unified::build(evidence, assets, authority)
    }

    /// Decode supported economic declarations against the retained wire.
    pub fn defi(&self) -> Result<defi::DefiReport, String> {
        defi::build(&self.parsed, self.evidence()?)
    }

    /// Build the standalone asset-flow report from the retained inventory.
    pub fn flow(&self) -> Result<flow::FlowReport, String> {
        flow::from_program_report(self.inventory.clone())
    }

    /// Build the standalone authority report from the retained inventory.
    pub fn authority(&self) -> authority::AuthorityReport {
        authority::from_program_report(self.inventory.clone())
    }

    /// Consume the session and build both standalone views without reparsing.
    pub fn into_views(self) -> Result<(flow::FlowReport, authority::AuthorityReport), String> {
        let wire = flow::from_program_report(self.inventory.clone())?;
        let authority = authority::from_program_report(self.inventory);
        Ok((wire, authority))
    }

    /// Consume the session and build the unchanged combined report contract.
    pub fn into_report(self) -> Result<report::TransactionReport, String> {
        report::from_parts(self.parsed, self.inventory)
    }
}
