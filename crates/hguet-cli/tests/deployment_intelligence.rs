use hguet::deployment::{self, AccountCapture, ComparisonScope, DeploymentCapture, LOADER_V3};

fn observe(
    slot: u64,
    authority: bool,
    payload: &[u8],
) -> deployment::DeploymentObservation {
    let program = bs58::encode([1; 32]).into_string();
    let data_address = bs58::encode([2; 32]).into_string();
    let genesis = bs58::encode([3; 32]).into_string();
    let mut program_bytes = 2u32.to_le_bytes().to_vec();
    program_bytes.extend([2; 32]);
    let mut data = vec![0; 45];
    data[..4].copy_from_slice(&3u32.to_le_bytes());
    data[4..12].copy_from_slice(&10u64.to_le_bytes());
    data[12] = u8::from(authority);
    data[13..45].fill(4);
    data.extend(payload);
    deployment::inspect(DeploymentCapture {
        source_id: "fixture",
        reported_genesis_hash: &genesis,
        context_slot: slot,
        program: AccountCapture {
            address: &program,
            owner: LOADER_V3,
            executable: true,
            data: &program_bytes,
        },
        program_data: AccountCapture {
            address: &data_address,
            owner: LOADER_V3,
            executable: false,
            data: &data,
        },
    })
    .unwrap()
}

#[test]
fn separates_authority_change_from_payload_change() {
    let a = observe(20, true, b"example");
    let b = observe(21, false, b"example");
    let diff = deployment::compare(&a, &b);
    assert_eq!(diff.scope, ComparisonScope::ForwardReportedSlots);
    assert_eq!(diff.authority_changed, Some(true));
    assert_eq!(diff.allocated_payload_changed, Some(false));
    assert_eq!(diff.program_data_bytes_changed, Some(true));
    assert!(!diff.upgrade_proven);
    assert!(!b.ledger_state_proven);
    assert!(!b.pda_verified);
    assert_eq!(b.signing_authorization, "NOT_AUTHORIZED");
}

#[test]
fn distinguishes_conflict_and_different_subject() {
    let a = observe(20, true, b"example");
    let mut b = observe(20, true, b"changed");
    let diff = deployment::compare(&a, &b);
    assert!(diff.same_slot_conflict);
    assert_eq!(diff.allocated_payload_changed, Some(true));
    b.reported_genesis_hash = bs58::encode([9; 32]).into_string();
    let diff = deployment::compare(&a, &b);
    assert_eq!(diff.scope, ComparisonScope::DifferentSubject);
    assert!(diff.allocated_payload_changed.is_none());
}

#[test]
fn rejects_inconsistent_account_pointer() {
    let address = bs58::encode([1; 32]).into_string();
    let wrong = bs58::encode([3; 32]).into_string();
    let genesis = bs58::encode([4; 32]).into_string();
    let mut program = 2u32.to_le_bytes().to_vec();
    program.extend([2; 32]);
    let result = deployment::inspect(DeploymentCapture {
        source_id: "fixture",
        reported_genesis_hash: &genesis,
        context_slot: 20,
        program: AccountCapture {
            address: &address,
            owner: LOADER_V3,
            executable: true,
            data: &program,
        },
        program_data: AccountCapture {
            address: &wrong,
            owner: LOADER_V3,
            executable: false,
            data: &[],
        },
    });
    assert_eq!(result.unwrap_err(), "program data pointer mismatch");
}
