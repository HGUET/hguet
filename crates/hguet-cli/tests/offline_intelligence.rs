//! Exercise the public API as an external consumer, without CLI or RPC.
use base64::{engine::general_purpose::STANDARD, Engine};
use hguet::{authority, flow, intelligence::OfflineAnalysis, programs, report};
use serde::Serialize;

fn value<T: Serialize>(report: T) -> serde_json::Value {
    serde_json::to_value(report).unwrap()
}

#[test]
fn public_session_preserves_all_offline_views() {
    for fixture in [
        include_str!("../../../tests/fixtures/legacy-noop.base64"),
        include_str!("../../../tests/fixtures/legacy-spl-transfer-checked.base64"),
        include_str!("../../../tests/fixtures/legacy-spl-transfer-checked-authority-signer.base64"),
        include_str!("../../../tests/fixtures/v1-system-transfer.base64"),
    ] {
        let bytes = STANDARD.decode(fixture.trim()).unwrap();
        let session = OfflineAnalysis::parse(&bytes).unwrap();
        let expected_programs = value(programs::inspect(&bytes).unwrap());
        let expected_flow = value(flow::inspect(&bytes).unwrap());
        let expected_authority = value(authority::inspect(&bytes).unwrap());
        assert_eq!(value(session.programs()), expected_programs);
        assert_eq!(value(session.flow().unwrap()), expected_flow);
        assert_eq!(value(session.authority()), expected_authority);
        assert_eq!(value(session.flow().unwrap()), expected_flow);
        let report = session.into_report().unwrap();
        assert_eq!(value(&report.wire), expected_flow);
        assert_eq!(value(&report.authority), expected_authority);
        assert_eq!(report.signing_authorization, "NOT_AUTHORIZED");
        assert!(!report.execution_proven);
        assert_eq!(value(report), value(report::inspect(&bytes).unwrap()));
        let (wire, authority) = OfflineAnalysis::parse(&bytes)
            .unwrap()
            .into_views()
            .unwrap();
        assert_eq!(value(wire), expected_flow);
        assert_eq!(value(authority), expected_authority);
    }
}

#[test]
fn malformed_inputs_do_not_create_sessions() {
    for bytes in [&[][..], &[0][..], &[255][..]] {
        let expected = programs::inspect(bytes).unwrap_err();
        assert_eq!(OfflineAnalysis::parse(bytes).err().unwrap(), expected);
        assert_eq!(report::inspect(bytes).unwrap_err(), expected);
    }
}
