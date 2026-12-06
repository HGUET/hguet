use base64::{engine::general_purpose::STANDARD, Engine};
use hguet::simulation_reconciliation;
use hguet_rpc::{JsonRpcTransport, RpcError, DEVNET_GENESIS};
use serde_json::{json, Value};
use std::cell::Cell;

struct Provider {
    body: Value,
    calls: Cell<usize>,
    unavailable: bool,
}

impl JsonRpcTransport for Provider {
    fn post_json(&self, _endpoint: &str, request: &Value) -> Result<Value, RpcError> {
        self.calls.set(self.calls.get() + 1);
        if self.unavailable {
            return Err(RpcError::Transport);
        }
        match request["method"].as_str() {
            Some("getGenesisHash") => Ok(json!({"jsonrpc":"2.0","id":1,"result":DEVNET_GENESIS})),
            Some("simulateTransaction") => {
                assert_eq!(request["params"][1]["sigVerify"], false);
                assert_eq!(request["params"][1]["replaceRecentBlockhash"], true);
                Ok(json!({"jsonrpc":"2.0","id":2,
                    "result":{"context":{"slot":1234},"value":self.body}}))
            }
            _ => panic!("unexpected RPC call"),
        }
    }
}

fn wire() -> Vec<u8> {
    STANDARD
        .decode(include_str!("../../../tests/fixtures/v1-system-transfer.base64").trim())
        .unwrap()
}

#[test]
fn simulation_uses_same_arithmetic_without_claiming_execution() {
    let bytes = wire();
    let flow = hguet::flow::inspect(&bytes).unwrap();
    let edge = &flow.flows[0];
    let from = edge.from.as_ref().unwrap().message_index;
    let to = edge.to.as_ref().unwrap().message_index;
    let count = hguet_core::parse_transaction(&bytes)
        .unwrap()
        .static_account_count;
    let before = vec![10000u64; count];
    let mut after = before.clone();
    after[from] -= 500;
    after[to] += 500;
    after[0] -= 5000;
    let provider = Provider {
        body: json!({"err":null,"fee":5000,"preBalances":before,
                     "postBalances":after,"innerInstructions":[]}),
        calls: Cell::new(0),
        unavailable: false,
    };
    let report =
        simulation_reconciliation::inspect(&bytes, "devnet", "https://rpc.example", &provider)
            .unwrap();
    assert_eq!(provider.calls.get(), 2);
    assert_eq!(report.source, "single_provider_simulation");
    assert_eq!(report.native_comparisons.len(), 2);
    for row in &report.native_comparisons {
        assert_eq!(
            row.difference_after_reported_fee_lamports.as_deref(),
            Some("0")
        );
    }
    assert!(report.simulation.is_some());
    let cpi = hguet::cpi_intelligence::simulation(&report).unwrap();
    assert_eq!(cpi.reported_instruction_count, Some(0));
    assert!(cpi.recorded);
    assert!(cpi.calls.is_empty());
    assert!(!report.execution_proven);
    assert_eq!(report.signing_authorization, "NOT_AUTHORIZED");
}

#[test]
fn rpc_failure_retains_declarations_and_invalid_wire_stays_offline() {
    let provider = Provider {
        body: Value::Null,
        calls: Cell::new(0),
        unavailable: true,
    };
    assert!(
        simulation_reconciliation::inspect(&[0], "devnet", "https://rpc.example", &provider,)
            .is_err()
    );
    assert_eq!(provider.calls.get(), 0);
    let report =
        simulation_reconciliation::inspect(&wire(), "devnet", "https://rpc.example", &provider)
            .unwrap();
    assert!(report.rpc_error.is_some());
    assert!(report.simulation.is_none());
    let cpi = hguet::cpi_intelligence::simulation(&report).unwrap();
    assert!(!cpi.recorded);
    assert!(cpi.reported_instruction_count.is_none());
    assert_eq!(report.wire.assets.movements.len(), 1);
    assert!(report
        .native_comparisons
        .iter()
        .all(|row| row.difference_after_reported_fee_lamports.is_none()));
}
