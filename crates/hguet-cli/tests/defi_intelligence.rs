use hguet::{
    defi::{AmountMode, EconomicDeclaration, GapReason, ORCA_WHIRLPOOL},
    intelligence::OfflineAnalysis,
};

fn wire(input: u8, direction: u8, discriminator: u8, orca: bool) -> Vec<u8> {
    let mut bytes = vec![1];
    bytes.extend([0; 64]);
    bytes.extend([1, 0, 3, 12]);
    for key in 1..=10 {
        bytes.extend([key; 32]);
    }
    bytes.extend(
        bs58::decode("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
            .into_vec()
            .unwrap(),
    );
    if orca {
        bytes.extend(bs58::decode(ORCA_WHIRLPOOL).into_vec().unwrap());
    } else {
        bytes.extend([99; 32]);
    }
    bytes.extend([88; 32]);
    bytes.extend([1, 11, 11, 10, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 42]);
    bytes.extend([discriminator, 198, 158, 145, 225, 117, 135, 200]);
    bytes.extend(1000u64.to_le_bytes());
    bytes.extend(900u64.to_le_bytes());
    bytes.extend(u128::MAX.to_le_bytes());
    bytes.extend([input, direction]);
    bytes
}

#[test]
fn classic_swap_decodes_direction_and_exact_amount_constraints() {
    for (input, direction) in [(1, 1), (0, 0)] {
        let bytes = wire(input, direction, 248, true);
        let session = OfflineAnalysis::parse(&bytes).unwrap();
        let report = session.defi().unwrap();
        assert_eq!(report.operations.len(), 1);
        assert!(report.protocol_gaps.is_empty());
        let claim = &report.operations[0];
        assert!(report.evidence.resolve(claim.evidence).is_some());
        let EconomicDeclaration::Swap(swap) = &claim.declaration;
        assert_eq!(swap.specified_amount_raw, "1000");
        assert_eq!(swap.sqrt_price_limit_x64_raw, u128::MAX.to_string());
        assert_eq!(swap.pool.message_index, 1);
        if input == 1 {
            assert_eq!(swap.amount_mode, AmountMode::InputSpecified);
            assert_eq!(swap.minimum_output_raw.as_deref(), Some("900"));
            assert!(swap.maximum_input_raw.is_none());
            assert_eq!(swap.input_account.message_index, 2);
            assert_eq!(swap.output_account.message_index, 4);
        } else {
            assert_eq!(swap.amount_mode, AmountMode::OutputSpecified);
            assert_eq!(swap.maximum_input_raw.as_deref(), Some("900"));
            assert!(swap.minimum_output_raw.is_none());
            assert_eq!(swap.input_account.message_index, 4);
            assert_eq!(swap.output_account.message_index, 2);
        }
        assert!(swap.input_mint.is_none());
        assert!(swap.output_mint.is_none());
        assert!(session.asset_graph().unwrap().movements.is_empty());
        assert!(!report.execution_proven);
    }
}

#[test]
fn unknown_or_invalid_layout_is_not_an_economic_claim() {
    for (bytes, expected) in [
        (wire(1, 1, 0, true), GapReason::UnsupportedInstruction),
        (wire(2, 1, 248, true), GapReason::InvalidLayout),
    ] {
        let report = OfflineAnalysis::parse(&bytes).unwrap().defi().unwrap();
        assert!(report.operations.is_empty());
        assert_eq!(report.protocol_gaps[0].reason, expected);
    }
    let bytes = wire(1, 1, 248, false);
    let report = OfflineAnalysis::parse(&bytes).unwrap().defi().unwrap();
    assert!(report.operations.is_empty());
    assert!(report.protocol_gaps.is_empty());
}
