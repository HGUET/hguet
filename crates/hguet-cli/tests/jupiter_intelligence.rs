use hguet::{
    defi::{AmountMode, EconomicDeclaration, GapReason},
    intelligence::OfflineAnalysis,
    jupiter::PROGRAM_ID,
};

fn wire(shared: bool, tag: u8) -> Vec<u8> {
    let mut bytes = vec![1];
    bytes.extend([0; 64]);
    bytes.extend([1, 0, 2, 13]);
    for key in 1..=11 {
        bytes.extend([key; 32]);
    }
    bytes.extend(
        bs58::decode("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
            .into_vec()
            .unwrap(),
    );
    bytes.extend(bs58::decode(PROGRAM_ID).into_vec().unwrap());
    bytes.extend([88; 32]);
    let mut data = if shared {
        vec![176, 209, 105, 168, 154, 125, 69, 62, 1]
    } else {
        vec![229, 23, 203, 151, 122, 227, 173, 42]
    };
    data.extend(2u32.to_le_bytes());
    data.extend([tag, 100, 0, 1]);
    data.extend([17, 1, 100, 1, 2]);
    data.extend(1000u64.to_le_bytes());
    data.extend(900u64.to_le_bytes());
    data.extend(50u16.to_le_bytes());
    data.push(5);
    bytes.extend([1, 12, if shared { 13 } else { 9 }]);
    if shared {
        bytes.extend([11, 1, 0, 2, 3, 4, 5, 6, 7, 8, 12, 9, 12]);
    } else {
        bytes.extend([11, 0, 1, 2, 3, 4, 12, 5, 12]);
    }
    bytes.push(data.len() as u8);
    bytes.extend(data);
    bytes
}

#[test]
fn route_retains_order_and_amount_mode() {
    for shared in [false, true] {
        let bytes = wire(shared, 7);
        let session = OfflineAnalysis::parse(&bytes).unwrap();
        let report = session.defi().unwrap();
        assert_eq!(report.operations.len(), 1);
        assert!(report.protocol_gaps.is_empty());
        let claim = &report.operations[0];
        let EconomicDeclaration::Route(route) = &claim.declaration else {
            panic!("expected route");
        };
        assert_eq!(route.steps.len(), 2);
        assert_eq!(route.steps[0].swap_variant, "Raydium");
        assert_eq!(route.steps[1].swap_variant, "Whirlpool");
        assert_eq!(route.steps[0].output_index, route.steps[1].input_index);
        assert_eq!(route.steps[1].variant_arguments, vec![1]);
        assert_eq!(route.specified_amount_raw, "1000");
        assert_eq!(route.quoted_counter_amount_raw, "900");
        assert_eq!(route.slippage_bps, 50);
        assert_eq!(route.source_mint.is_some(), shared);
        assert_eq!(
            route.amount_mode,
            if shared {
                AmountMode::OutputSpecified
            } else {
                AmountMode::InputSpecified
            }
        );
        assert!(report.evidence.resolve(claim.evidence).is_some());
        assert!(session.asset_graph().unwrap().movements.is_empty());
        assert!(!report.execution_proven);
    }
}

#[test]
fn unknown_variant_does_not_shift_the_route_cursor() {
    let bytes = wire(false, 255);
    let report = OfflineAnalysis::parse(&bytes).unwrap().defi().unwrap();
    assert!(report.operations.is_empty());
    assert_eq!(
        report.protocol_gaps[0].reason,
        GapReason::UnsupportedInstruction
    );
}
