//! Offline replay of public mainnet evidence. No live RPC or signing.
use base64::{engine::general_purpose::STANDARD, Engine};
use hguet::asset_graph::{AssetIdentity, GraphEndpoint, MovementKind};
use hguet::evidence::InstructionId;
use hguet::reconciliation::{replay, HistoricalReconciliation};
use hguet_core::{parse_transaction, sha256_hex, TransactionSignatureStatus};
use serde_json::Value;

fn replay_fixture(fixture: &Value) -> HistoricalReconciliation {
    let result = &fixture["result"];
    let provenance = &fixture["provenance"];
    let signature = fixture["signature"].as_str().unwrap();
    assert_eq!(fixture["network"], "mainnet");
    assert_eq!(provenance["genesis_hash"], hguet_rpc::MAINNET_GENESIS);
    assert_eq!(fixture["schema_version"], 1);
    assert_eq!(provenance["commitment"], "finalized");
    assert_eq!(result["transaction"][1], "base64");

    let wire = STANDARD
        .decode(result["transaction"][0].as_str().unwrap())
        .unwrap();
    assert_eq!(sha256_hex(&wire), provenance["wire_sha256"]);
    let parsed = parse_transaction(&wire).unwrap();
    assert_eq!(parsed.message_sha256, provenance["message_sha256"]);
    assert_eq!(
        parsed.transaction_signature_status,
        TransactionSignatureStatus::Verified
    );

    let report = replay(signature, result.clone()).unwrap().unwrap();
    assert_eq!(report.signature, signature);
    assert_eq!(report.historical.slot, provenance["slot"].as_u64().unwrap());
    assert_eq!(
        report.historical.reported_fee_lamports.as_deref(),
        fixture["expected"]["fee_lamports"].as_str()
    );
    assert!(!report.execution_proven);
    assert_eq!(report.signing_authorization, "NOT_AUTHORIZED");

    report
}

#[test]
fn mainnet_inventory_replays_every_distinct_documented_case() {
    use std::{collections::BTreeSet, fs, path::Path};

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let history = root.join("testing/history");
    let plan = fs::read_to_string(root.join("docs/MAINNET_CORPUS.md")).unwrap();
    let mut documented = BTreeSet::new();
    for row in plan.lines().filter(|row| row.starts_with("| [mainnet-")) {
        let (label, rest) = row
            .trim_start_matches("| [")
            .split_once("](../testing/history/")
            .expect("mainnet case must link to the historical fixture");
        let (file, _) = rest.split_once(") | ").unwrap();
        assert_eq!(file, format!("{label}.json"));
        assert!(
            documented.insert(label.to_owned()),
            "duplicate docs row: {label}"
        );
    }

    let mut paths: Vec<_> = fs::read_dir(history)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension().is_some_and(|ext| ext == "json")
                && path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("mainnet-")
        })
        .collect();
    paths.sort_unstable();
    assert!(!paths.is_empty(), "the mainnet inventory cannot be empty");

    let mut actual = BTreeSet::new();
    let mut signatures = BTreeSet::new();
    for path in paths {
        let id = path.file_stem().unwrap().to_str().unwrap();
        let fixture: Value = serde_json::from_slice(&fs::read(&path).unwrap())
            .unwrap_or_else(|error| panic!("{id}: invalid fixture JSON: {error}"));
        assert_eq!(fixture["case_id"], id);
        assert!(actual.insert(id.to_owned()));
        let signature = fixture["signature"]
            .as_str()
            .expect("public transaction signature");
        assert!(
            signatures.insert(signature.to_owned()),
            "{id}: duplicate mainnet transaction signature {signature}"
        );
        let provenance = &fixture["provenance"];
        for field in ["captured_at_utc", "wire_provider", "parsed_provider"] {
            assert!(
                provenance[field]
                    .as_str()
                    .is_some_and(|value| !value.trim().is_empty()),
                "{id}: missing provenance field {field}"
            );
        }
        replay_fixture(&fixture);
    }
    assert_eq!(
        actual, documented,
        "fixture files and documented cases differ"
    );
    let progress = plan
        .lines()
        .find(|line| line.starts_with("**Started: "))
        .unwrap();
    assert!(
        progress.starts_with(&format!(
            "**Started: {} of 100 target cases.**",
            actual.len()
        )),
        "documented mainnet count differs from the verified inventory"
    );
}

#[test]
fn legacy_sol_transfer_with_compute_budget_and_fee_replays_offline() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../testing/history/mainnet-sol-transfer-001.json"
    ))
    .unwrap();
    let expected = &fixture["expected"];
    assert_eq!(fixture["result"]["version"], "legacy");
    let report = replay_fixture(&fixture);
    assert_eq!(report.historical.status, "RPC_REPORTED_SUCCESS");

    // The two Compute Budget instructions must not become asset movements.
    let [movement] = report.wire.assets.movements.as_slice() else {
        panic!("expected exactly one declared movement");
    };
    assert_eq!(movement.kind, MovementKind::Transfer);
    assert_eq!(
        report.wire.assets.assets[movement.asset_index],
        AssetIdentity::Sol
    );
    assert_eq!(
        movement.evidence,
        InstructionId(expected["transfer_instruction_index"].as_u64().unwrap() as usize)
    );
    assert_eq!(movement.from, GraphEndpoint::Account { message_index: 0 });
    assert_eq!(movement.to, GraphEndpoint::Account { message_index: 1 });
    assert_eq!(movement.amount_raw, expected["transfer_lamports"]);
    assert!(report.unresolved_native_instructions.is_empty());

    let [source, destination] = report.native_comparisons.as_slice() else {
        panic!("expected exactly two transfer endpoints");
    };
    for (row, party, delta, index) in [
        (source, "source", "source_delta_lamports", 0),
        (destination, "destination", "destination_delta_lamports", 1),
    ] {
        assert_eq!(row.message_index, index);
        assert_eq!(row.address, expected[party]);
        assert_eq!(
            row.observed_delta_lamports.as_deref(),
            expected[delta].as_str()
        );
        assert_eq!(
            row.difference_after_reported_fee_lamports.as_deref(),
            Some("0")
        );
        assert_eq!(row.declarations, [movement.evidence]);
    }
}

fn account_index(expected: &Value, field: &str) -> usize {
    expected[field].as_u64().unwrap().try_into().unwrap()
}

#[test]
fn legacy_spl_transfer_checked_reconciles_exact_raw_token_deltas() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../testing/history/mainnet-spl-transfer-checked-001.json"
    ))
    .unwrap();
    let expected = &fixture["expected"];
    let report = replay_fixture(&fixture);
    assert_eq!(report.historical.status, "RPC_REPORTED_SUCCESS");
    assert_eq!(report.wire.evidence.wire_format, "legacy");

    let [movement] = report.wire.assets.movements.as_slice() else {
        panic!("expected exactly one declared token movement");
    };
    let instruction = InstructionId(account_index(expected, "transfer_instruction_index"));
    assert_eq!(movement.evidence, instruction);
    assert_eq!(movement.kind, MovementKind::Transfer);
    assert_eq!(movement.operation, "transfer_checked");
    assert_eq!(movement.amount_raw, expected["amount_raw"]);
    assert_eq!(
        movement.declared_decimals.map(u64::from),
        expected["decimals"].as_u64()
    );
    assert_eq!(
        report.wire.assets.assets[movement.asset_index],
        AssetIdentity::Token {
            mint: expected["mint"].as_str().unwrap().to_owned(),
            token_program: expected["token_program"].as_str().unwrap().to_owned()
        }
    );
    assert!(report.unresolved_token_instructions.is_empty());
    assert!(report.native_comparisons.is_empty());
    assert_eq!(report.token_comparisons.len(), 2);

    for (party, index_field, delta_field, endpoint) in [
        ("source", "source_index", "source_delta_raw", &movement.from),
        (
            "destination",
            "destination_index",
            "destination_delta_raw",
            &movement.to,
        ),
    ] {
        let message_index = account_index(expected, index_field);
        assert_eq!(*endpoint, GraphEndpoint::Account { message_index });
        let row = report
            .token_comparisons
            .iter()
            .find(|r| r.message_index == message_index)
            .unwrap();
        assert_eq!(row.address, expected[party]);
        assert_eq!(row.token_program, expected["token_program"]);
        assert_eq!(row.mint, expected["mint"]);
        assert_eq!(row.status, "MATCHED_IDENTITY");
        assert_eq!(row.declared_net_raw, expected[delta_field]);
        assert_eq!(
            row.observed_delta_raw.as_deref(),
            expected[delta_field].as_str()
        );
        assert_eq!(row.difference_raw.as_deref(), Some("0"));
        assert_eq!(row.declarations, [instruction]);
        assert!(row.observation_index.is_some());
    }
}

#[test]
fn failed_v1_keeps_declared_transfer_separate_from_fee_only_balance_change() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../testing/history/mainnet-failed-v1-001.json"
    ))
    .unwrap();
    let expected = &fixture["expected"];
    let report = replay_fixture(&fixture);
    assert_eq!(report.wire.evidence.wire_format, "v1");
    assert_eq!(report.historical.status, "RPC_REPORTED_FAILURE");

    let failure = &fixture["result"]["meta"]["err"];
    assert_eq!(failure, &expected["error"]);
    let instruction = InstructionId(account_index(expected, "transfer_instruction_index"));
    assert!(
        usize::try_from(failure["InstructionError"][0].as_u64().unwrap()).unwrap() < instruction.0
    );
    let source_index = account_index(expected, "source_index");
    let destination_index = account_index(expected, "destination_index");
    let [movement] = report.wire.assets.movements.as_slice() else {
        panic!("expected exactly one declared SOL transfer");
    };
    assert_eq!(movement.evidence, instruction);
    assert_eq!(movement.kind, MovementKind::Transfer);
    assert_eq!(
        report.wire.assets.assets[movement.asset_index],
        AssetIdentity::Sol
    );
    assert_eq!(movement.amount_raw, expected["transfer_lamports"]);
    assert_eq!(
        movement.from,
        GraphEndpoint::Account {
            message_index: source_index
        }
    );
    assert_eq!(
        movement.to,
        GraphEndpoint::Account {
            message_index: destination_index
        }
    );

    let [source, destination] = report.native_comparisons.as_slice() else {
        panic!("expected exactly two transfer endpoints");
    };
    assert_eq!(source.message_index, source_index);
    assert_eq!(source.address, expected["source"]);
    assert_eq!(
        source.observed_delta_lamports.as_deref(),
        expected["source_delta_lamports"].as_str()
    );
    assert_eq!(destination.message_index, destination_index);
    assert_eq!(destination.address, expected["destination"]);
    // The RPC snapshot has equal recipient balances. Since the report publishes
    // sparse observed deltas, the unchanged recipient does not get a row.
    assert_eq!(expected["destination_delta_lamports"], "0");
    assert_eq!(
        fixture["result"]["meta"]["preBalances"][destination_index],
        fixture["result"]["meta"]["postBalances"][destination_index]
    );
    assert!(destination.observed_delta_lamports.is_none());
    assert!(destination.observation_index.is_none());
    for row in &report.native_comparisons {
        assert!(row.difference_after_reported_fee_lamports.is_none());
        assert_eq!(row.declarations, [instruction]);
    }
    let changes = report.historical.effects.unwrap().lamport_deltas.unwrap();
    let [fee_only] = changes.as_slice() else {
        panic!("expected exactly one changed lamport balance");
    };
    assert_eq!(fee_only.account_index, source_index);
    assert_eq!(fee_only.delta_lamports, expected["source_delta_lamports"]);
}

fn token_2022_cpi_fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../testing/history/mainnet-token-2022-cpi-v0-001.json"
    ))
    .unwrap()
}

#[test]
fn v0_token_2022_cpi_resolves_program_from_historical_lookup_and_links_balances() {
    use hguet::cpi_intelligence::{historical, BalanceRole, CallKind};

    let fixture = token_2022_cpi_fixture();
    let expected = &fixture["expected"];
    let report = replay_fixture(&fixture);
    assert_eq!(report.wire.evidence.wire_format, "v0");
    assert_eq!(report.historical.status, "RPC_REPORTED_SUCCESS");
    assert_eq!(report.historical.effects_status, "PARTIAL_UNTRUSTED_RPC");

    let lookup = report
        .historical
        .historical_loaded_addresses
        .as_ref()
        .unwrap();
    assert_eq!(lookup.context_slot, report.historical.slot);
    assert_eq!(
        lookup.table_addresses,
        [expected["lookup_table"].as_str().unwrap()]
    );
    assert_eq!(
        lookup.resolved_writable_accounts.len(),
        account_index(expected, "loaded_writable_count")
    );
    assert_eq!(
        lookup.resolved_readonly_accounts.len(),
        account_index(expected, "loaded_readonly_count")
    );
    let program_index = account_index(expected, "program_message_index");
    let keys = &report.wire.evidence.static_account_keys;
    assert!(!keys.iter().any(|key| key == &expected["token_program"]));
    let readonly_index = program_index - keys.len() - lookup.resolved_writable_accounts.len();
    assert_eq!(
        lookup.resolved_readonly_accounts[readonly_index],
        expected["token_program"]
    );

    // The transfer is reported CPI, not a declaration in the signed message.
    assert!(report.wire.assets.movements.is_empty());
    assert!(report.token_comparisons.is_empty());
    let effects = report.historical.effects.as_ref().unwrap();
    let [inner] = effects.cpi.token_instructions.as_slice() else {
        panic!("expected exactly one decoded token CPI");
    };
    let parent = account_index(expected, "parent_instruction_index");
    let inner_index = account_index(expected, "inner_instruction_index");
    let recorded_count = account_index(expected, "recorded_inner_count");
    assert_eq!(inner.parent_instruction_index, parent);
    assert_eq!(inner.inner_instruction_index, inner_index);
    assert_eq!(inner.operation, "transfer_checked");
    assert_eq!(inner.program_id, expected["token_program"]);
    for (actual, field) in [
        (inner.source_account.as_deref(), "source"),
        (inner.destination_account.as_deref(), "destination"),
        (inner.mint.as_deref(), "mint"),
        (inner.authority.as_deref(), "authority"),
        (inner.amount_raw.as_deref(), "amount_raw"),
    ] {
        assert_eq!(actual, expected[field].as_str());
    }
    assert_eq!(inner.decimals.map(u64::from), expected["decimals"].as_u64());

    let correlated = historical(&report).unwrap();
    assert!(correlated.recorded);
    assert_eq!(correlated.reported_instruction_count, Some(recorded_count));
    assert_eq!(
        correlated.unrepresented_instruction_count,
        Some(recorded_count - 1)
    );
    assert!(!correlated.execution_proven);
    assert_eq!(correlated.signing_authorization, "NOT_AUTHORIZED");
    let [call] = correlated.calls.as_slice() else {
        panic!("expected exactly one correlated CPI call");
    };
    assert_eq!(call.kind, CallKind::DecodedToken);
    assert_eq!(call.parent_evidence, InstructionId(parent));
    assert_eq!(call.inner_index, inner_index);
    assert!(call.layout_checked);
    assert_eq!(call.balance_links.len(), 2);

    let deltas = effects.token_deltas.as_deref().unwrap();
    for (role, party, index_field, delta_field) in [
        (
            BalanceRole::Source,
            "source",
            "source_index",
            "source_delta_raw",
        ),
        (
            BalanceRole::Destination,
            "destination",
            "destination_index",
            "destination_delta_raw",
        ),
    ] {
        let link = call
            .balance_links
            .iter()
            .find(|row| row.role == role)
            .unwrap();
        let delta = &deltas[link.observation_index];
        assert_eq!(delta.account_index, account_index(expected, index_field));
        assert_eq!(delta.token_account, expected[party]);
        assert_eq!(delta.mint, expected["mint"]);
        assert!(delta.complete_pair);
        assert_eq!(
            delta.delta_raw_amount.as_deref(),
            expected[delta_field].as_str()
        );
    }
}

#[test]
fn v0_token_2022_cpi_is_not_reported_when_historical_lookups_are_missing() {
    let mut fixture = token_2022_cpi_fixture();
    fixture["result"]["meta"]
        .as_object_mut()
        .unwrap()
        .remove("loadedAddresses");
    let report = replay_fixture(&fixture);
    // Signed identity still verifies, but indices cannot be resolved safely.
    assert_eq!(
        report.historical.effects_status,
        "HISTORICAL_LOOKUPS_UNAVAILABLE"
    );
    assert!(report.historical.historical_loaded_addresses.is_none());
    assert!(report.historical.effects.is_none());
    let cpi = hguet::cpi_intelligence::historical(&report).unwrap();
    assert!(!cpi.recorded);
    assert!(cpi.calls.is_empty());
    assert!(cpi.reported_instruction_count.is_none());
}

fn replay_stake_fixture(input: &str) -> (Value, HistoricalReconciliation) {
    let fixture: Value = serde_json::from_str(input).unwrap();
    let report = replay_fixture(&fixture);
    assert_eq!(report.wire.evidence.wire_format, "legacy");
    assert_eq!(report.historical.status, "RPC_REPORTED_SUCCESS");
    let effects = report.historical.effects.as_ref().unwrap();
    let deltas = effects.lamport_deltas.as_ref().unwrap();
    let expected = &fixture["expected"];
    let rows = expected["observed_deltas"].as_array().unwrap();
    assert_eq!(deltas.len(), rows.len());
    for (delta, row) in deltas.iter().zip(rows) {
        assert_eq!(delta.account_index, account_index(row, "index"));
        assert_eq!(delta.address, row["address"]);
        assert_eq!(delta.delta_lamports, row["delta_lamports"]);
    }
    for raw in expected["opaque_stake_indices"].as_array().unwrap() {
        let id = InstructionId(raw.as_u64().unwrap().try_into().unwrap());
        let instruction = report.wire.evidence.resolve(id).unwrap();
        assert_eq!(
            report.wire.evidence.static_account_keys[instruction.program_index],
            "Stake11111111111111111111111111111111111111"
        );
        assert!(report
            .wire
            .evidence
            .gaps
            .iter()
            .any(|gap| gap.evidence == id));
        assert!(!report
            .wire
            .assets
            .movements
            .iter()
            .any(|m| m.evidence == id));
    }
    (fixture, report)
}

#[test]
fn stake_withdrawal_balances_do_not_imply_a_decoded_wire_transfer() {
    let (_, report) = replay_stake_fixture(include_str!(
        "../../../testing/history/mainnet-stake-withdraw-001.json"
    ));
    assert!(report.wire.assets.movements.is_empty());
    assert!(report.native_comparisons.is_empty());
}

#[test]
fn stake_funding_is_decoded_separately_from_opaque_stake_operations() {
    let (fixture, report) = replay_stake_fixture(include_str!(
        "../../../testing/history/mainnet-stake-funding-001.json"
    ));
    let expected = &fixture["expected"];
    let [movement] = report.wire.assets.movements.as_slice() else {
        panic!("expected exactly one System Program funding movement");
    };
    assert_eq!(
        movement.evidence,
        InstructionId(account_index(expected, "funding_instruction_index"))
    );
    assert_eq!(movement.kind, MovementKind::Funding);
    assert_eq!(movement.operation, "create_account_with_seed");
    assert_eq!(movement.amount_raw, expected["amount_lamports"]);
    assert_eq!(movement.from, GraphEndpoint::Account { message_index: 0 });
    assert_eq!(movement.to, GraphEndpoint::Account { message_index: 1 });
    assert_eq!(report.native_comparisons.len(), 2);
    for row in &report.native_comparisons {
        assert_eq!(row.declarations, [movement.evidence]);
        assert_eq!(
            row.difference_after_reported_fee_lamports.as_deref(),
            Some("0")
        );
    }
}

fn replay_defi_fixture(input: &str) -> (Value, hguet::defi::DefiReport) {
    use hguet::cpi_intelligence::{historical, BalanceRole};
    use hguet::intelligence::OfflineAnalysis;

    let fixture: Value = serde_json::from_str(input).unwrap();
    let expected = &fixture["expected"];
    let report = replay_fixture(&fixture);
    assert_eq!(report.wire.evidence.wire_format, "v0");
    assert_eq!(report.historical.status, "RPC_REPORTED_SUCCESS");
    assert!(report.wire.assets.movements.is_empty());
    assert!(report.token_comparisons.is_empty());

    let parent = account_index(expected, "parent_instruction_index");
    let effects = report.historical.effects.as_ref().unwrap();
    let cpi = historical(&report).unwrap();
    let expected_transfers = expected["transfers"].as_array().unwrap();
    let count = account_index(expected, "recorded_inner_count");
    assert_eq!(cpi.reported_instruction_count, Some(count));
    assert_eq!(
        cpi.unrepresented_instruction_count,
        Some(count - expected_transfers.len())
    );
    assert!(!cpi.execution_proven);
    assert_eq!(cpi.signing_authorization, "NOT_AUTHORIZED");
    assert_eq!(
        effects.cpi.token_instructions.len(),
        expected_transfers.len()
    );
    let deltas = effects.token_deltas.as_deref().unwrap();

    for (actual, wanted) in effects
        .cpi
        .token_instructions
        .iter()
        .zip(expected_transfers)
    {
        assert_eq!(actual.parent_instruction_index, parent);
        assert_eq!(
            actual.inner_instruction_index,
            account_index(wanted, "inner_index")
        );
        assert_eq!(actual.operation, wanted["operation"]);
        assert_eq!(actual.program_id, wanted["program"]);
        for (value, field) in [
            (actual.source_account.as_deref(), "source"),
            (actual.destination_account.as_deref(), "destination"),
            (actual.mint.as_deref(), "mint"),
            (actual.authority.as_deref(), "authority"),
            (actual.amount_raw.as_deref(), "amount_raw"),
        ] {
            assert_eq!(value, wanted[field].as_str());
        }
        assert_eq!(actual.decimals.map(u64::from), wanted["decimals"].as_u64());
        // Whole-transaction deltas are not amounts attributed to individual calls.
        let call = cpi
            .calls
            .iter()
            .find(|call| {
                call.parent_evidence == InstructionId(parent)
                    && call.inner_index == actual.inner_instruction_index
            })
            .unwrap();
        assert_eq!(
            call.balance_links.len(),
            if actual.mint.is_some() { 2 } else { 0 }
        );
        for (role, account, delta) in [
            (BalanceRole::Source, "source", "source_delta_raw"),
            (
                BalanceRole::Destination,
                "destination",
                "destination_delta_raw",
            ),
        ] {
            let mut matching = deltas
                .iter()
                .enumerate()
                .filter(|(_, row)| row.token_account == wanted[account]);
            let (index, matched) = matching
                .next()
                .expect("expected deltas for both transfer parties");
            assert!(matching.next().is_none());
            if actual.mint.is_some() {
                let link = call
                    .balance_links
                    .iter()
                    .find(|link| link.role == role)
                    .unwrap();
                assert_eq!(link.observation_index, index);
            }
            assert!(matched.complete_pair);
            assert_eq!(matched.delta_raw_amount.as_deref(), wanted[delta].as_str());
        }
    }

    let wire = STANDARD
        .decode(fixture["result"]["transaction"][0].as_str().unwrap())
        .unwrap();
    let parsed = parse_transaction(&wire).unwrap();
    let instruction = &parsed.compiled_top_level_instructions[parent];
    assert_eq!(
        parsed.static_account_keys[instruction.program_index],
        expected["program"]
    );
    let data = bs58::decode(&instruction.data_base58).into_vec().unwrap();
    let discriminator = u64::from_be_bytes(data[..8].try_into().unwrap());
    assert_eq!(
        format!("{discriminator:016x}"),
        expected["discriminator_hex"]
    );
    let defi = OfflineAnalysis::parse(&wire).unwrap().defi().unwrap();
    assert!(!defi.execution_proven);
    assert_eq!(defi.signing_authorization, "NOT_AUTHORIZED");
    (fixture, defi)
}

#[test]
fn orca_swap_v2_keeps_minimum_output_separate_from_reported_token_cpis() {
    use hguet::defi::{AmountMode, EconomicDeclaration, RemainingRole};

    let (fixture, defi) = replay_defi_fixture(include_str!(
        "../../../testing/history/mainnet-orca-swap-v2-001.json"
    ));
    let expected = &fixture["expected"];
    assert!(defi.protocol_gaps.is_empty());
    let [claim] = defi.operations.as_slice() else {
        panic!("expected exactly one Orca declaration");
    };
    assert_eq!(
        claim.evidence,
        InstructionId(account_index(expected, "parent_instruction_index"))
    );
    assert_eq!(claim.decoder, "orca_whirlpool_swap_v2/v1");
    let EconomicDeclaration::Swap(swap) = &claim.declaration else {
        panic!("expected a swap");
    };
    assert_eq!(swap.amount_mode, AmountMode::InputSpecified);
    assert!(swap.a_to_b);
    assert_eq!(swap.specified_amount_raw, expected["specified_amount_raw"]);
    assert_eq!(
        swap.minimum_output_raw.as_deref(),
        expected["minimum_output_raw"].as_str()
    );
    assert!(swap.maximum_input_raw.is_none());
    assert_eq!(
        swap.sqrt_price_limit_x64_raw,
        expected["sqrt_price_limit_x64_raw"]
    );
    for (reference, field) in [
        (&swap.pool, "pool"),
        (&swap.authority, "authority"),
        (&swap.input_account, "source"),
        (&swap.output_account, "destination"),
    ] {
        assert_eq!(reference.address.as_deref(), expected[field].as_str());
    }
    let [slice] = swap.remaining_slices.as_slice() else {
        panic!("expected one remaining-account slice");
    };
    assert_eq!(slice.role, RemainingRole::SupplementalTickArrays);
    let indices: Vec<_> = slice
        .accounts
        .iter()
        .map(|account| account.message_index)
        .collect();
    assert_eq!(
        serde_json::json!(indices),
        expected["supplemental_tick_array_indices"]
    );
    assert_eq!(swap.unclassified_remaining_account_count, 0);
    assert_ne!(
        expected["minimum_output_raw"],
        expected["transfers"][1]["amount_raw"]
    );
}

#[test]
fn unrecognized_jupiter_route_keeps_reported_cpis_without_inventing_a_quote() {
    use hguet::defi::GapReason;

    let (fixture, defi) = replay_defi_fixture(include_str!(
        "../../../testing/history/mainnet-jupiter-route-gap-001.json"
    ));
    let expected = &fixture["expected"];
    assert!(defi.operations.is_empty());
    let [gap] = defi.protocol_gaps.as_slice() else {
        panic!("expected one explicit Jupiter coverage gap");
    };
    assert_eq!(
        gap.evidence,
        InstructionId(account_index(expected, "parent_instruction_index"))
    );
    assert_eq!(gap.program_id, expected["program"]);
    assert_eq!(gap.reason, GapReason::UnsupportedInstruction);
    let transfers = expected["transfers"].as_array().unwrap();
    let source = &transfers[1]["source"];
    let source_legs: Vec<_> = transfers
        .iter()
        .filter(|row| &row["source"] == source)
        .collect();
    assert_eq!(source_legs.len(), 3);
    let sum: i128 = source_legs
        .iter()
        .map(|row| row["amount_raw"].as_str().unwrap().parse::<i128>().unwrap())
        .sum();
    for row in source_legs {
        assert_eq!(row["source_delta_raw"], (-sum).to_string());
        assert_ne!(row["amount_raw"], sum.to_string());
    }
}

#[test]
fn legacy_spl_delegate_allowance_is_not_the_reported_burn_delta() {
    use hguet::cpi_intelligence::{historical, BalanceRole};

    let fixture: Value = serde_json::from_str(include_str!(
        "../../../testing/history/mainnet-spl-delegate-burn-001.json"
    ))
    .unwrap();
    let expected = &fixture["expected"];
    let report = replay_fixture(&fixture);
    assert_eq!(report.wire.evidence.wire_format, "legacy");
    assert_eq!(report.historical.status, "RPC_REPORTED_SUCCESS");
    assert!(report.wire.assets.movements.is_empty());
    assert!(report.token_comparisons.is_empty());
    let effects = report.historical.effects.as_ref().unwrap();
    let [approve, burn] = effects.cpi.token_instructions.as_slice() else {
        panic!("expected only the observed SPL approve and burn");
    };
    let parent = account_index(expected, "parent_instruction_index");
    for (item, operation, index, amount) in [
        (approve, "approve", "approve_inner_index", "allowance_raw"),
        (burn, "burn", "burn_inner_index", "burn_raw"),
    ] {
        assert_eq!(item.operation, operation);
        assert_eq!(item.parent_instruction_index, parent);
        assert_eq!(item.inner_instruction_index, account_index(expected, index));
        assert_eq!(item.amount_raw.as_deref(), expected[amount].as_str());
        assert_eq!(item.source_account.as_deref(), expected["source"].as_str());
        assert_eq!(item.authority.as_deref(), expected["authority"].as_str());
        assert_eq!(item.program_id, expected["program"]);
        assert!(item.destination_account.is_none());
    }
    assert_eq!(approve.delegate.as_deref(), expected["delegate"].as_str());
    assert!(approve.mint.is_none());
    assert_eq!(burn.mint.as_deref(), expected["mint"].as_str());
    assert!(burn.delegate.is_none());

    let cpi = historical(&report).unwrap();
    let count = account_index(expected, "recorded_inner_count");
    assert_eq!(cpi.reported_instruction_count, Some(count));
    assert_eq!(cpi.unrepresented_instruction_count, Some(count - 2));
    assert!(!cpi.execution_proven);
    assert_eq!(cpi.signing_authorization, "NOT_AUTHORIZED");
    let [approve_call, burn_call] = cpi.calls.as_slice() else {
        panic!("expected exactly two represented calls");
    };
    assert_eq!(approve_call.operation, "approve");
    assert!(approve_call.balance_links.is_empty());
    assert_eq!(burn_call.operation, "burn");
    let [link] = burn_call.balance_links.as_slice() else {
        panic!("expected the mint-qualified burn source observation");
    };
    assert_eq!(link.role, BalanceRole::Source);
    let delta = &effects.token_deltas.as_deref().unwrap()[link.observation_index];
    assert_eq!(delta.token_account, expected["source"]);
    assert_eq!(delta.mint, expected["mint"]);
    assert!(delta.complete_pair);
    assert_eq!(
        delta.delta_raw_amount.as_deref(),
        expected["source_delta_raw"].as_str()
    );
}

#[test]
fn failed_v1_retains_reported_token_cpis_without_committed_balance_movement() {
    use hguet::cpi_intelligence::historical;

    let fixture: Value = serde_json::from_str(include_str!(
        "../../../testing/history/mainnet-failed-token-cpi-v1-001.json"
    ))
    .unwrap();
    let expected = &fixture["expected"];
    let meta = &fixture["result"]["meta"];
    assert_eq!(meta["err"], expected["error"]);
    assert_eq!(meta["preTokenBalances"], meta["postTokenBalances"]);
    assert_eq!(meta["preTokenBalances"].as_array().unwrap().len(), 6);

    let report = replay_fixture(&fixture);
    assert_eq!(report.wire.evidence.wire_format, "v1");
    assert_eq!(report.historical.status, "RPC_REPORTED_FAILURE");
    assert!(report.wire.assets.movements.is_empty());
    assert!(report.token_comparisons.is_empty());
    let effects = report.historical.effects.as_ref().unwrap();
    let [fee] = effects.lamport_deltas.as_deref().unwrap() else {
        panic!("failure must show only the fee-payer balance change");
    };
    assert_eq!(fee.account_index, 0);
    assert_eq!(
        fee.delta_lamports,
        format!("-{}", expected["fee_lamports"].as_str().unwrap())
    );
    let balances = effects.token_deltas.as_deref().unwrap();
    assert_eq!(balances.len(), 6);
    assert!(balances
        .iter()
        .all(|row| row.complete_pair && row.delta_raw_amount.as_deref() == Some("0")));

    let cpi = historical(&report).unwrap();
    let count = account_index(expected, "inner_count");
    let parent = account_index(expected, "parent_index");
    let token_calls = expected["token_calls"].as_array().unwrap();
    assert_eq!(cpi.reported_instruction_count, Some(count));
    assert_eq!(cpi.unrepresented_instruction_count, Some(count - 4));
    assert_eq!(cpi.calls.len(), 4);
    assert_eq!(effects.cpi.token_instructions.len(), 4);
    assert_eq!(token_calls.len(), 4);
    assert!(!cpi.execution_proven);
    assert_eq!(cpi.signing_authorization, "NOT_AUTHORIZED");
    for (call, want) in cpi.calls.iter().zip(token_calls) {
        assert_eq!(call.parent_evidence, InstructionId(parent));
        assert_eq!(call.inner_index, account_index(want, "index"));
        assert_eq!(call.operation, want["operation"]);
        assert_eq!(call.program_id, want["program"]);
        let detail = &effects.cpi.token_instructions[call.observation_index];
        for (value, field) in [
            (detail.source_account.as_deref(), "source"),
            (detail.destination_account.as_deref(), "destination"),
            (detail.authority.as_deref(), "authority"),
            (detail.mint.as_deref(), "mint"),
            (detail.amount_raw.as_deref(), "amount"),
        ] {
            assert_eq!(value, want[field].as_str());
        }
        assert_eq!(detail.decimals.map(u64::from), want["decimals"].as_u64());
        assert_eq!(
            call.balance_links.len(),
            if detail.mint.is_some() { 2 } else { 0 }
        );
        for link in &call.balance_links {
            assert_eq!(
                balances[link.observation_index].delta_raw_amount.as_deref(),
                Some("0")
            );
        }
    }
}

#[test]
fn v0_two_tables_keep_signed_indexes_separate_from_reported_load_order() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../testing/history/mainnet-v0-two-lookup-tables-001.json"
    ))
    .unwrap();
    let expected = &fixture["expected"];
    let result = &fixture["result"];
    let wire = STANDARD
        .decode(result["transaction"][0].as_str().unwrap())
        .unwrap();
    let parsed = parse_transaction(&wire).unwrap();
    assert_eq!(parsed.wire_format, "v0");
    assert_eq!(parsed.static_account_keys.len(), 3);
    assert_eq!(parsed.unresolved_lookup_addresses, 20);
    assert_eq!(
        serde_json::to_value(parsed.address_table_lookups).unwrap(),
        expected["tables"]
    );

    let report = replay_fixture(&fixture);
    assert_eq!(report.historical.status, "RPC_REPORTED_SUCCESS");
    let lookup = report
        .historical
        .historical_loaded_addresses
        .as_ref()
        .unwrap();
    assert_eq!(lookup.context_slot, report.historical.slot);
    let tables: Vec<_> = expected["tables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|table| table["table_address"].as_str().unwrap())
        .collect();
    assert_eq!(lookup.table_addresses, tables);
    assert_eq!(
        serde_json::to_value(&lookup.resolved_writable_accounts).unwrap(),
        expected["writable"]
    );
    assert_eq!(
        serde_json::to_value(&lookup.resolved_readonly_accounts).unwrap(),
        expected["readonly"]
    );
    assert!(report.wire.assets.movements.is_empty());
    assert!(report.token_comparisons.is_empty());
    let effects = report.historical.effects.as_ref().unwrap();
    assert!(effects.cpi.token_instructions.is_empty());
    let [fee] = effects.lamport_deltas.as_deref().unwrap() else {
        panic!("one changed lamport balance expected");
    };
    assert_eq!(fee.account_index, 0);
    assert_eq!(fee.delta_lamports, "-6611");
    let deltas = effects.token_deltas.as_deref().unwrap();
    let indices: Vec<_> = deltas.iter().map(|row| row.account_index).collect();
    assert_eq!(
        serde_json::to_value(indices).unwrap(),
        expected["token_indices"]
    );
    for row in deltas {
        assert_eq!(
            row.token_account,
            lookup.resolved_writable_accounts[row.account_index - 3]
        );
        assert!(row.complete_pair);
        assert_eq!(row.delta_raw_amount.as_deref(), Some("0"));
    }

    let signature = fixture["signature"].as_str().unwrap();
    let mut missing = result.clone();
    missing["meta"]
        .as_object_mut()
        .unwrap()
        .remove("loadedAddresses");
    let without = replay(signature, missing).unwrap().unwrap();
    assert_eq!(without.signature, report.signature);
    assert_eq!(
        without.historical.effects_status,
        "HISTORICAL_LOOKUPS_UNAVAILABLE"
    );
    assert!(without.historical.effects.is_none());

    let mut malformed = result.clone();
    let one_key = malformed["meta"]["loadedAddresses"]["writable"]
        .as_array_mut()
        .unwrap()
        .pop()
        .unwrap();
    malformed["meta"]["loadedAddresses"]["readonly"]
        .as_array_mut()
        .unwrap()
        .push(one_key);
    assert!(
        replay(signature, malformed).is_err(),
        "same total must not mask wrong partition lengths"
    );
}

#[test]
fn legacy_durable_nonce_does_not_create_a_balance_movement() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../testing/history/mainnet-durable-nonce-transfer-001.json"
    ))
    .unwrap();
    let expected = &fixture["expected"];
    let result = &fixture["result"];
    let wire = STANDARD
        .decode(result["transaction"][0].as_str().unwrap())
        .unwrap();
    let parsed = parse_transaction(&wire).unwrap();
    assert_eq!(parsed.wire_format, "legacy");
    assert_eq!(parsed.required_signatures, 2);
    assert_eq!(parsed.signature_count, 2);

    let nonce = &parsed.compiled_top_level_instructions[0];
    let keys = &parsed.static_account_keys;
    assert_eq!(
        keys[nonce.program_index],
        "11111111111111111111111111111111"
    );
    assert_eq!(
        bs58::decode(&nonce.data_base58).into_vec().unwrap(),
        [4, 0, 0, 0]
    );
    let nonce_indices: Vec<_> = expected["nonce_account_indices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_u64().unwrap() as usize)
        .collect();
    assert_eq!(nonce.account_indices, nonce_indices);
    for (index, field) in nonce_indices.iter().zip([
        "nonce_account",
        "recent_blockhashes_sysvar",
        "nonce_authority",
    ]) {
        assert_eq!(keys[*index], expected[field]);
    }
    assert_eq!(keys[0], expected["source"]);
    assert_eq!(keys[1], expected["nonce_authority"]);
    assert_ne!(keys[0], keys[1]);

    let report = replay_fixture(&fixture);
    assert_eq!(report.historical.status, "RPC_REPORTED_SUCCESS");
    let [movement] = report.wire.assets.movements.as_slice() else {
        panic!("only the explicit SOL transfer is a movement");
    };
    assert_eq!(movement.evidence, InstructionId(1));
    assert_eq!(movement.kind, MovementKind::Transfer);
    assert_eq!(
        report.wire.assets.assets[movement.asset_index],
        AssetIdentity::Sol
    );
    assert_eq!(movement.amount_raw, expected["transfer_lamports"]);

    let [payer, recipient] = report.native_comparisons.as_slice() else {
        panic!("nonce account must not get a transfer comparison");
    };
    for (row, index, addr, delta) in [
        (payer, 0, "source", "source_delta_lamports"),
        (recipient, 3, "destination", "destination_delta_lamports"),
    ] {
        assert_eq!(row.message_index, index);
        assert_eq!(row.address, expected[addr]);
        assert_eq!(row.declarations, [InstructionId(1)]);
        assert_eq!(
            row.observed_delta_lamports.as_deref(),
            expected[delta].as_str()
        );
        assert_eq!(
            row.difference_after_reported_fee_lamports.as_deref(),
            Some("0")
        );
    }
    let effects = report.historical.effects.unwrap();
    let lamports = effects.lamport_deltas.unwrap();
    assert_eq!(lamports.len(), 2);
    assert_eq!(lamports[0].account_index, 0);
    assert_eq!(lamports[1].account_index, 3);
}
