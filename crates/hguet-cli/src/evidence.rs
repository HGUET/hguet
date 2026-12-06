//! Versioned offline evidence and declared claims. No execution or permission proof.
use crate::programs::{Declaration, ProgramReport};
use hguet_core::{sha256_hex, ParsedTransaction, TransactionSignatureStatus};
use serde::Serialize;

/// Local instruction identity; scoped by the enclosing message SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct InstructionId(pub usize);

#[derive(Debug, Serialize)]
pub struct InstructionEvidence {
    pub id: InstructionId,
    pub program_index: usize,
    pub account_indices: Vec<usize>,
    pub data_sha256: String,
    pub data_bytes: usize,
}

/// The cryptographic result is separate from semantic interpretation.
#[derive(Debug, Serialize)]
pub struct SignatureEvidence {
    pub status: TransactionSignatureStatus,
    pub signature_count: usize,
    pub required_signatures: usize,
}

/// A decoder result is a declaration, not a runtime observation.
#[derive(Debug, Serialize)]
pub struct DeclarationClaim {
    pub evidence: InstructionId,
    pub rule: &'static str,
    pub program_id: Option<String>,
    pub declaration: Declaration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GapKind {
    LayoutNotDecoded { status: &'static str },
    UnresolvedProgram,
    UnresolvedAccount { message_index: usize },
}

#[derive(Debug, Serialize)]
pub struct CoverageGap {
    pub evidence: InstructionId,
    pub reason: GapKind,
}

/// New, opt-in API contract. Instruction IDs are local to this report.
/// The input itself is not embedded; hashes bind evidence to external bytes.
#[derive(Debug, Serialize)]
pub struct EvidenceReport {
    pub schema_version: u8,
    pub kind: &'static str,
    pub source: &'static str,
    pub message_sha256: String,
    pub transaction_sha256: String,
    pub wire_format: String,
    pub signatures: SignatureEvidence,
    pub static_account_keys: Vec<String>,
    pub instructions: Vec<InstructionEvidence>,
    pub claims: Vec<DeclarationClaim>,
    pub gaps: Vec<CoverageGap>,
    pub execution_proven: bool,
    pub signing_authorization: &'static str,
    pub limitations: Vec<&'static str>,
}

impl EvidenceReport {
    /// Resolve a local ID without accepting an unrelated instruction.
    pub fn resolve(&self, id: InstructionId) -> Option<&InstructionEvidence> {
        self.instructions.get(id.0).filter(|row| row.id == id)
    }
}

pub(crate) fn build(
    parsed: &ParsedTransaction,
    inventory: &ProgramReport,
) -> Result<EvidenceReport, String> {
    if inventory.message_sha256 != parsed.message_sha256
        || inventory.instructions.len() != parsed.instruction_count
        || parsed.compiled_top_level_instructions.len() != parsed.instruction_count
    {
        return Err("evidence inventory mismatch".into());
    }
    let mut instructions = Vec::with_capacity(parsed.instruction_count);
    let mut claims = Vec::new();
    let mut gaps = Vec::new();
    for (index, (raw, row)) in parsed
        .compiled_top_level_instructions
        .iter()
        .zip(&inventory.instructions)
        .enumerate()
    {
        if raw.instruction_index != index
            || row.instruction_index != index
            || raw.program_index != row.program_index
            || raw.account_indices.len() != row.accounts.len()
            || !raw
                .account_indices
                .iter()
                .zip(&row.accounts)
                .all(|(index, role)| *index == role.message_index)
        {
            return Err("evidence instruction mismatch".into());
        }
        let id = InstructionId(index);
        let data = bs58::decode(&raw.data_base58)
            .into_vec()
            .map_err(|_| "invalid parsed instruction data")?;
        instructions.push(InstructionEvidence {
            id,
            program_index: raw.program_index,
            account_indices: raw.account_indices.clone(),
            data_sha256: sha256_hex(&data),
            data_bytes: data.len(),
        });
        if row.layout_status == "DECODED_DECLARATION" && row.program_id.is_some() {
            claims.push(DeclarationClaim {
                evidence: id,
                rule: "program_decoder/v1",
                program_id: row.program_id.clone(),
                declaration: row.declaration.clone(),
            });
        } else {
            gaps.push(CoverageGap {
                evidence: id,
                reason: GapKind::LayoutNotDecoded {
                    status: row.layout_status,
                },
            });
        }
        if row.program_id.is_none() {
            gaps.push(CoverageGap {
                evidence: id,
                reason: GapKind::UnresolvedProgram,
            });
        }
        for account in &row.accounts {
            if account.address.is_none() {
                gaps.push(CoverageGap {
                    evidence: id,
                    reason: GapKind::UnresolvedAccount {
                        message_index: account.message_index,
                    },
                });
            }
        }
    }
    Ok(EvidenceReport {
        schema_version: 1,
        kind: "hguet_offline_evidence",
        source: "original_wire",
        message_sha256: parsed.message_sha256.clone(),
        transaction_sha256: parsed.transaction_sha256.clone(),
        wire_format: parsed.wire_format.clone(),
        signatures: SignatureEvidence {
            status: parsed.transaction_signature_status.clone(),
            signature_count: parsed.signature_count,
            required_signatures: parsed.required_signatures,
        },
        static_account_keys: parsed.static_account_keys.clone(),
        instructions,
        claims,
        gaps,
        execution_proven: false,
        signing_authorization: "NOT_AUTHORIZED",
        limitations: vec![
            "Instruction data digests bind external bytes; raw payloads are not embedded.",
            "Declared layouts and required signer roles do not prove execution or authorization.",
            "Gaps describe local decoder and address coverage only, not exhaustive risk coverage.",
            "No provider, live state, CPI, fees or net effects are observed by this report.",
        ],
    })
}
