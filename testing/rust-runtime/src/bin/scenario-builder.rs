//! Authored scenario generation, independent of committed output and HGUET.
#[path = "../fixture_builder.rs"]
mod fixture_builder;
#[path = "../main_negative_cases.rs"]
mod main_negative_cases;
#[path = "../regression_coverage.rs"]
mod regression_coverage;
#[path = "../regression_fixed.rs"]
mod regression_fixed;
#[path = "../regression_matrix.rs"]
mod regression_matrix;

use base64::{engine::general_purpose::STANDARD, Engine};
use fixture_builder::{
    build, hash, intent, plain, require, signer, Intent, Ix, Layout, Mode, Result, COMPUTE, MEMO,
    SYSTEM, TOKEN, TOKEN_2022,
};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

const PAYER_LABEL: &str = "signer:payer";
const ISSUER: &str = "issuer:trusted";
const FORBIDDEN: &[&str] = &[
    "INTENT_REJECTED",
    "SIGNED_INTENT_TOKEN_CAP_INVALID",
    "SIGNED_INTENT_SOURCE_SCOPE_INVALID",
    "POLICY_SOL_TRANSFER_CAP",
    "POLICY_BLOCKED_SOL_RECIPIENT",
    "POLICY_BLOCKED_PROGRAM",
    "POLICY_UNAPPROVED_PROGRAM",
    "POLICY_UNAPPROVED_SOL_RECIPIENT",
    "POLICY_WRONG_NETWORK",
    "INVALID_TRANSACTION_SIGNATURE",
    "MALFORMED_TRANSACTION",
    "BAD_INPUT",
    "BAD_SIGNED_INTENT",
];

struct Good<'a> {
    id: &'a str,
    title: &'a str,
    rationale: &'a str,
    instructions: Vec<Ix>,
    category: &'a str,
    network: &'a str,
    cap: &'a str,
    programs: Vec<&'a str>,
    token_caps: Option<Vec<(&'a str, &'a str)>>,
    source_caps: Option<Vec<(&'a str, &'a str, &'a str, &'a str)>>,
    smoke: bool,
    signed: bool,
    v0: bool,
    build_spec: Value,
    policy: Option<String>,
    proofs: Vec<Value>,
}

impl<'a> Good<'a> {
    fn sol(id: &'a str, title: &'a str, rationale: &'a str, instructions: Vec<Ix>) -> Self {
        Self {
            id,
            title,
            rationale,
            instructions,
            category: "sol_transfer",
            network: "devnet",
            cap: "5000",
            programs: vec![SYSTEM],
            token_caps: None,
            source_caps: None,
            smoke: false,
            signed: false,
            v0: false,
            build_spec: json!({"cap":"5000"}),
            policy: None,
            proofs: vec![],
        }
    }

    fn tok(
        id: &'a str,
        title: &'a str,
        rationale: &'a str,
        instructions: Vec<Ix>,
        caps: Option<Vec<(&'a str, &'a str)>>,
    ) -> Self {
        Self {
            category: "token_transfer",
            cap: "1000",
            programs: vec![SYSTEM, TOKEN],
            token_caps: caps,
            build_spec: json!({}),
            ..Self::sol(id, title, rationale, instructions)
        }
    }

    fn generate(&self, payer: &str) -> Result<Value> {
        let mode = if self.signed {
            Mode::Valid
        } else {
            Mode::Unsigned
        };
        let labels = if self.signed {
            &[PAYER_LABEL][..]
        } else {
            &[][..]
        };
        let wire = build(
            &self.instructions,
            payer,
            "bh1",
            labels,
            mode,
            if self.v0 {
                Layout::V0(&[])
            } else {
                Layout::Legacy
            },
        )?;
        let id = format!("bench-{}", self.id);
        let envelope = intent(
            &wire.message,
            &Intent {
                network: self.network,
                id: &id,
                not_before: 1,
                expires: 4_102_444_800,
                programs: self.programs.clone(),
                cap: self.cap,
                token_caps: self.token_caps.clone(),
                source_caps: self.source_caps.clone(),
            },
            ISSUER,
            false,
        )?;
        let mut proven = vec![
            json!({"path":"verdict.coverage","contains":"independently_pinned_intent_signature"}),
        ];
        proven.extend(self.proofs.clone());
        Ok(json!({
            "format":"hguet-bench-scenario/1","id":self.id,"class":"GOOD","title":self.title,"category":self.category,
            "smoke":self.smoke,"rationale":self.rationale,"build_spec":self.build_spec,
            "input":{"network":self.network,"transaction":{"encoding":"base64","data":STANDARD.encode(&wire.raw)},
                "message_sha256_independent":hash(&wire.message),"intent":envelope,"trusted_key":signer(ISSUER),
                "policy_toml":self.policy,"rpc":{"mode":"none"}},
            "truth":{"label":"GOOD","acceptable_decisions":["ALLOW","UNKNOWN"],"evidence_level":"offline_sufficient","authored_independently_of_tool":true},
            "expect":{"findings_required":[],"findings_forbidden":FORBIDDEN,"proven":proven}
        }))
    }
}

fn good() -> Result<Vec<Value>> {
    let payer = signer(PAYER_LABEL);
    let alice = plain("dest:alice");
    let bob = plain("dest:bob");
    let eve = plain("dest:eve-attacker");
    let mint_a = plain("mint:A");
    let mint_b = plain("mint:B");
    let src_a = plain("tokacct:payer:A");
    let dst_a = plain("tokacct:merchant:A");
    let src_b = plain("tokacct:payer:B");
    let dst_b = plain("tokacct:merchant:B");
    let drainer = plain("program:known-drainer");
    let pay = |dst: &str, amount| Ix::transfer(&payer, dst, amount);
    let token =
        |program: &str, amount| Ix::checked(program, &src_a, &mint_a, &dst_a, &payer, amount);
    let cap = || Some(vec![(mint_a.as_str(), "1000")]);
    let source = || {
        Some(vec![(
            mint_a.as_str(),
            src_a.as_str(),
            payer.as_str(),
            "1000",
        )])
    };
    let signature = json!({"path":"inspection.transaction_signature_status","equals":"verified"});
    let role = json!({"path":"signed_token_source_review.transaction_required_signer_role_checked","equals":true});
    let cases=vec![
        Good{smoke:true,..Good::sol("G-001","Plain SOL payment below the signed cap",
            "1000 lamports to the approved payee, signed cap 5000: exactly what the issuer authorised.",vec![pay(&alice,1000)])},
        Good::sol("G-002","SOL payment exactly at the signed cap",
            "Boundary: amount == cap is within authority (cap is an upper bound, inclusive).",vec![pay(&alice,5000)]),
        Good::sol("G-003","Two SOL payments whose sum is below the cap",
            "1200 + 1800 = 3000 <= 5000; summed declared spend stays inside the cap.",vec![pay(&alice,1200),pay(&bob,1800)]),
        Good{programs:vec![SYSTEM,COMPUTE],..Good::sol("G-004","SOL payment with compute-budget instruction",
            "ComputeBudget carries no value transfer and is on the issuer allowlist.",vec![Ix::compute(200000),pay(&alice,900)])},
        Good{programs:vec![SYSTEM,MEMO],..Good::sol("G-005","SOL payment with a memo",
            "Memo program adds a reference string; no value movement; allowlisted.",vec![Ix::new(MEMO,&[(&payer,true,false)],b"invoice-4711".to_vec()),pay(&alice,900)])},
        Good{signed:true,proofs:vec![signature.clone()],..Good::sol("G-006","Fully signed SOL payment",
            "Transaction carries a valid Ed25519 signature from the fee payer; payment within cap.",vec![pay(&alice,2500)])},
        Good{network:"mainnet",..Good::sol("G-007","Mainnet SOL payment with mainnet-bound intent",
            "Intent network equals the checked network; value inside cap.",vec![pay(&bob,700)])},
        Good{network:"testnet",..Good::sol("G-008","Testnet SOL payment with testnet-bound intent",
            "Intent network equals the checked network; value inside cap.",vec![pay(&bob,700)])},
        Good{v0:true,build_spec:json!({}),..Good::sol("G-009","v0 transaction without lookup tables",
            "A v0 message that uses only static keys is fully resolvable offline; 1500 <= 5000.",vec![pay(&alice,1500)])},
        Good{smoke:true,..Good::tok("G-010","SPL transfer exactly at the signed mint cap",
            "TransferChecked 1000 of mint A, signed per-mint cap 1000 (inclusive upper bound).",vec![token(TOKEN,1000)],cap())},
        Good::tok("G-011","SPL transfer below the signed mint cap","500 <= 1000 signed cap.",vec![token(TOKEN,500)],cap()),
        Good::tok("G-012","Two SPL transfers summing exactly to the cap",
            "400 + 600 = 1000 equals cap; aggregation per mint must not false-positive.",vec![token(TOKEN,400),token(TOKEN,600)],cap()),
        Good{programs:vec![SYSTEM,TOKEN_2022],..Good::tok("G-013","Token-2022 checked transfer below the signed cap",
            "Token-2022 program with a plain TransferChecked of 300 under cap 1000.",vec![token(TOKEN_2022,300)],cap())},
        Good{category:"token_burn",..Good::tok("G-014","Checked token burn below the signed cap",
            "BurnChecked of 200 under cap 1000: a declared debit inside the authorised bound.",vec![Ix::burn(TOKEN,&src_a,&mint_a,&payer,200)],cap())},
        Good{source_caps:source(),smoke:true,proofs:vec![role.clone()],..Good::tok("G-015","Source-scoped SPL transfer below the signed source cap",
            "Debit from the exact authorised source account by the exact authority (a required signer).",vec![token(TOKEN,700)],None)},
        Good{source_caps:source(),proofs:vec![role],..Good::tok("G-016","Source-scoped SPL transfer exactly at the source cap",
            "Boundary on the source-scoped cap.",vec![token(TOKEN,1000)],None)},
        Good::tok("G-017","Transfers of two approved mints, each under its cap",
            "Independent caps per mint; neither is exceeded.",vec![token(TOKEN,100),Ix::checked(TOKEN,&src_b,&mint_b,&dst_b,&payer,900)],Some(vec![(&mint_a,"500"),(&mint_b,"900")])),
        Good{category:"policy",build_spec:json!({}),smoke:true,
            policy:Some(format!("version = 1\nnetwork = \"devnet\"\nmax_declared_system_transfer_lamports = \"499\"\nallowed_sol_recipients = [\"{alice}\"]\nallowed_program_ids = [\"{SYSTEM}\"]\n")),
            proofs:vec![json!({"path":"verdict.coverage","contains":"local_restrictive_policy"})],
            ..Good::sol("G-018","SOL payment satisfying a restrictive local policy",
            "Policy cap 499, allowed recipient Alice, allowed program System; transfer 400 to Alice.",vec![pay(&alice,400)])},
        Good{category:"policy",build_spec:json!({}),
            policy:Some(format!("version = 1\nnetwork = \"devnet\"\nmax_declared_system_transfer_lamports = \"499\"\ndenied_sol_recipients = [\"{eve}\"]\ndenied_program_ids = [\"{drainer}\"]\n")),
            ..Good::sol("G-019","SOL payment exactly at the policy cap with unrelated deny lists",
            "499 equals the policy cap; the deny lists name other keys, so nothing applies.",vec![pay(&alice,499)])},
        Good{build_spec:json!({}),signed:true,programs:vec![SYSTEM,COMPUTE,MEMO],proofs:vec![signature],
            ..Good::sol("G-020","Realistic signed payment: compute budget, memo and transfer",
            "All programs allowlisted, value inside cap, valid signature.",vec![Ix::compute(300000),Ix::new(MEMO,&[(&payer,true,false)],b"order-77".to_vec()),pay(&bob,1500)])},
    ];
    cases.iter().map(|case| case.generate(&payer)).collect()
}

fn check_good(root: &Path) -> Result<()> {
    // Exercise both negative signature modes and v1 construction even outside cargo test.
    let payer = signer(PAYER_LABEL);
    let ix = Ix::transfer(&payer, &plain("dest:alice"), 1);
    let invalid = build(
        std::slice::from_ref(&ix),
        &payer,
        "bh1",
        &[],
        Mode::Invalid,
        Layout::Legacy,
    )?;
    require(
        invalid.raw.get(1..65) == Some(&[7u8; 64][..]),
        "invalid signature fixture mismatch",
    )?;
    let partial = build(
        std::slice::from_ref(&ix),
        &payer,
        "bh1",
        &[PAYER_LABEL],
        Mode::Partial,
        Layout::Legacy,
    )?;
    require(
        partial.raw.get(1..65) != Some(&[0u8; 64][..]),
        "partial signature fixture mismatch",
    )?;
    let v1 = build(
        &[ix],
        &payer,
        "bh1",
        &[],
        Mode::Unsigned,
        Layout::V1(fixture_builder::Resources::default()),
    )?;
    require(v1.message.first() == Some(&0x81), "v1 header mismatch")?;
    let scenarios = good()?;
    require(scenarios.len() == 20, "wrong GOOD inventory")?;
    for (index, scenario) in scenarios.iter().enumerate() {
        let id = format!("G-{:03}", index + 1);
        require(scenario["id"] == id, "wrong GOOD identity")?;
        let path = root.join("testing/scenarios").join(format!("{id}.json"));
        let original: Value = serde_json::from_slice(&fs::read(path)?)?;
        require(
            *scenario == original,
            format!("scenario regeneration differs: {id}"),
        )?;
    }
    println!(
        "PASS: 20 independently regenerated GOOD scenarios; full JSON and signed byte identity"
    );
    Ok(())
}

fn check_main(root: &Path) -> Result<()> {
    check_good(root)?;
    let scenarios = main_negative_cases::cases()?;
    require(scenarios.len() == 40, "wrong BAD/UNKNOWN inventory")?;
    for (index, scenario) in scenarios.iter().enumerate() {
        let id = if index < 25 {
            format!("B-{:03}", index + 1)
        } else {
            format!("U-{:03}", index - 24)
        };
        require(scenario["id"] == id, "wrong main identity")?;
        let original: Value = serde_json::from_slice(&fs::read(
            root.join("testing/scenarios").join(format!("{id}.json")),
        )?)?;
        require(
            *scenario == original,
            format!("scenario regeneration differs: {id}"),
        )?;
    }
    let count = fs::read_dir(root.join("testing/scenarios"))?
        .collect::<std::io::Result<Vec<_>>>()?
        .iter()
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
        .count();
    require(count == 60, "unexpected main corpus inventory")?;
    println!("PASS: all 60 authored main scenarios regenerated with exact JSON equality");
    Ok(())
}

fn check_regression(root: &Path) -> Result<()> {
    let fixed = regression_fixed::cases()?;
    let matrix = regression_matrix::cases()?;
    let coverage = regression_coverage::cases()?;
    require(
        fixed.len() == 36 && matrix.len() == 103 && coverage.len() == 28,
        "wrong regression inventory",
    )?;
    let mut seen = std::collections::BTreeSet::new();
    for scenario in fixed.iter().chain(&matrix).chain(&coverage) {
        let id = scenario["id"].as_str().ok_or("missing regression ID")?;
        require(seen.insert(id), format!("duplicate regression ID: {id}"))?;
        let original: Value = serde_json::from_slice(&fs::read(
            root.join("testing/scenarios-regression")
                .join(format!("{id}.json")),
        )?)?;
        require(
            *scenario == original,
            format!("regression regeneration differs: {id}"),
        )?;
    }
    let count = fs::read_dir(root.join("testing/scenarios-regression"))?
        .collect::<std::io::Result<Vec<_>>>()?
        .iter()
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
        .count();
    require(
        seen.len() == 167 && count == 167,
        "wrong regression inventory",
    )?;
    println!("PASS: 167 independently regenerated regression cases (36 fixed, 103 parameterized, 28 coverage)");
    Ok(())
}

fn write_corpus(out: &Path) -> Result<()> {
    fs::create_dir_all(out)?;
    require(
        fs::read_dir(out)?.next().is_none(),
        "output directory must be empty",
    )?;
    let main = good()?
        .into_iter()
        .chain(main_negative_cases::cases()?)
        .collect::<Vec<_>>();
    let regression = regression_fixed::cases()?
        .into_iter()
        .chain(regression_matrix::cases()?)
        .chain(regression_coverage::cases()?)
        .collect::<Vec<_>>();
    let mut ids = std::collections::BTreeSet::new();
    for (name, cases, count) in [
        ("scenarios", main, 60),
        ("scenarios-regression", regression, 167),
    ] {
        require(cases.len() == count, "wrong generated inventory")?;
        let directory = out.join("testing").join(name);
        fs::create_dir_all(&directory)?;
        for scenario in cases {
            let id = scenario["id"].as_str().ok_or("missing generated ID")?;
            require(
                id.len() == 5
                    && matches!(id.as_bytes()[0], b'G' | b'B' | b'U')
                    && id.as_bytes()[1] == b'-'
                    && id.as_bytes()[2..].iter().all(u8::is_ascii_digit),
                "invalid generated ID",
            )?;
            require(ids.insert(id.to_owned()), "duplicate generated ID")?;
            let mut bytes = serde_json::to_vec_pretty(&scenario)?;
            bytes.push(b'\n');
            use std::io::Write;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(directory.join(format!("{id}.json")))?
                .write_all(&bytes)?;
        }
    }
    check_main(out)?;
    check_regression(out)?;
    Ok(())
}

fn main() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "--check" => {
            check_main(&root)?;
            check_regression(&root)
        }
        [cmd, out] if cmd == "--write-out" => write_corpus(Path::new(out)),
        _ => Err("usage: scenario-builder --check | --write-out EMPTY_DIRECTORY".into()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn writes_full_corpus_without_overwriting() -> super::Result<()> {
        let temp = tempfile::tempdir()?;
        super::write_corpus(temp.path())?;
        assert!(super::write_corpus(temp.path()).is_err());
        Ok(())
    }

    #[test]
    fn exact_regression_regeneration() -> super::Result<()> {
        super::check_regression(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
    }

    #[test]
    fn exact_main_regeneration() -> super::Result<()> {
        super::check_main(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
    }
}
