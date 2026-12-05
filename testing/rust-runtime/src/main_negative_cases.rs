//! Independently authored BAD and UNKNOWN cases in the original main corpus.
use crate::fixture_builder::{
    address_bytes, build, hash, intent, plain, signer, Intent, Ix, Layout, Lookup, Mode, Result,
    SYSTEM, TOKEN, TOKEN_2022,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

const PAYER: &str = "signer:payer";
const ISSUER: &str = "issuer:trusted";
const F_INTENT: &[&str] = &["INTENT_REJECTED"];
const F_TOKEN: &[&str] = &["INTENT_REJECTED", "SIGNED_INTENT_TOKEN_CAP_INVALID"];
const F_SOURCE: &[&str] = &["INTENT_REJECTED", "SIGNED_INTENT_SOURCE_SCOPE_INVALID"];
const F_AUTH: &[&str] = &[
    "WIRE_TOKEN_DIRECT_AUTHORITY_RISK",
    "INTENT_REJECTED",
    "SIGNED_INTENT_TOKEN_CAP_INVALID",
];

enum Corruption {
    None,
    Truncate,
    Unsupported,
}

struct Case<'a> {
    id: &'a str,
    title: &'a str,
    rationale: &'a str,
    class: &'a str,
    category: &'a str,
    instructions: Vec<Ix>,
    required: &'a [&'a str],
    programs: Vec<&'a str>,
    cap: &'a str,
    token_caps: Option<Vec<(&'a str, &'a str)>>,
    source_caps: Option<Vec<(&'a str, &'a str, &'a str, &'a str)>>,
    has_intent: bool,
    trusted: bool,
    issuer: &'a str,
    network: &'a str,
    check_network: &'a str,
    not_before: u64,
    expires: u64,
    tamper: bool,
    bound: Option<Vec<Ix>>,
    mode: Mode,
    lookups: Option<Vec<Lookup>>,
    corruption: Corruption,
    policy: Option<String>,
    rpc: Option<&'a str>,
    evidence: &'a str,
    smoke: bool,
    build_spec: Value,
}

impl<'a> Case<'a> {
    fn bad(
        id: &'a str,
        title: &'a str,
        rationale: &'a str,
        instructions: Vec<Ix>,
        required: &'a [&'a str],
    ) -> Self {
        Self {
            id,
            title,
            rationale,
            class: "BAD",
            category: "intent",
            instructions,
            required,
            programs: vec![SYSTEM],
            cap: "5000",
            token_caps: None,
            source_caps: None,
            has_intent: true,
            trusted: true,
            issuer: ISSUER,
            network: "devnet",
            check_network: "devnet",
            not_before: 1,
            expires: 4_102_444_800,
            tamper: false,
            bound: None,
            mode: Mode::Unsigned,
            lookups: None,
            corruption: Corruption::None,
            policy: None,
            rpc: None,
            evidence: "offline_sufficient",
            smoke: false,
            build_spec: json!({"cap":"5000"}),
        }
    }

    fn tok(
        id: &'a str,
        title: &'a str,
        rationale: &'a str,
        instructions: Vec<Ix>,
        required: &'a [&'a str],
    ) -> Self {
        Self {
            category: "token_cap",
            programs: vec![SYSTEM, TOKEN],
            cap: "1000",
            build_spec: json!({}),
            ..Self::bad(id, title, rationale, instructions, required)
        }
    }

    fn pol(
        id: &'a str,
        title: &'a str,
        rationale: &'a str,
        instructions: Vec<Ix>,
        required: &'a [&'a str],
        policy: String,
    ) -> Self {
        Self {
            category: "policy",
            has_intent: false,
            trusted: false,
            policy: Some(policy),
            build_spec: json!({}),
            ..Self::bad(id, title, rationale, instructions, required)
        }
    }

    fn unknown(
        id: &'a str,
        title: &'a str,
        rationale: &'a str,
        instructions: Vec<Ix>,
        required: &'a [&'a str],
    ) -> Self {
        Self {
            class: "UNKNOWN",
            category: "evidence_gap",
            evidence: "insufficient",
            build_spec: json!({}),
            ..Self::bad(id, title, rationale, instructions, required)
        }
    }

    fn generate(&self, payer: &str) -> Result<Value> {
        let layout = match &self.lookups {
            Some(tables) => Layout::V0(tables),
            None => Layout::Legacy,
        };
        let labels = if self.mode == Mode::Invalid {
            &[PAYER][..]
        } else {
            &[][..]
        };
        let wire = build(&self.instructions, payer, "bh1", labels, self.mode, layout)?;
        let mut raw = wire.raw;
        let message_hash = match self.corruption {
            Corruption::None => json!(hash(&wire.message)),
            Corruption::Truncate => {
                raw.truncate(raw.len().checked_sub(20).ok_or("short malformed fixture")?);
                Value::Null
            }
            Corruption::Unsupported => {
                *raw.get_mut(65).ok_or("short unsupported fixture")? = 0x82;
                Value::Null
            }
        };
        let bound = if let Some(ixs) = &self.bound {
            build(ixs, payer, "bh1", &[], Mode::Unsigned, Layout::Legacy)?.message
        } else {
            wire.message
        };
        let id = format!("bench-{}", self.id);
        let envelope = if self.has_intent {
            intent(
                &bound,
                &Intent {
                    network: self.network,
                    id: &id,
                    not_before: self.not_before,
                    expires: self.expires,
                    programs: self.programs.clone(),
                    cap: self.cap,
                    token_caps: self.token_caps.clone(),
                    source_caps: self.source_caps.clone(),
                },
                self.issuer,
                self.tamper,
            )?
        } else {
            Value::Null
        };
        let trusted = if self.trusted {
            json!(signer(ISSUER))
        } else {
            Value::Null
        };
        let rpc = match self.rpc {
            Some(behavior) => json!({"mode":"mock","behavior":behavior}),
            None => json!({"mode":"none"}),
        };
        let groups = if self.required.is_empty() {
            json!([])
        } else {
            json!([self.required])
        };
        Ok(json!({
            "format":"hguet-bench-scenario/1","id":self.id,"class":self.class,"title":self.title,"category":self.category,
            "smoke":self.smoke,"rationale":self.rationale,"build_spec":self.build_spec,
            "input":{"network":self.check_network,"transaction":{"encoding":"base64","data":STANDARD.encode(raw)},
                "message_sha256_independent":message_hash,"intent":envelope,"trusted_key":trusted,
                "policy_toml":self.policy,"rpc":rpc},
            "truth":{"label":self.class,"acceptable_decisions":[if self.class=="BAD" {"DENY"}else{"UNKNOWN"}],
                "evidence_level":self.evidence,"authored_independently_of_tool":true},
            "expect":{"findings_required":groups,"findings_forbidden":[],"proven":[]}
        }))
    }
}

fn lookup(label: &str, writable: Vec<u8>, readonly: Vec<u8>) -> Vec<Lookup> {
    vec![Lookup {
        label: label.into(),
        writable,
        readonly,
    }]
}

fn policy(field: &str, value: &str) -> String {
    format!("version = 1\nnetwork = \"devnet\"\n{field} = {value}\n")
}

fn list(value: &str) -> String {
    format!("[\"{value}\"]")
}

fn token_data(opcode: u8, amount: u64, checked: bool) -> Vec<u8> {
    let mut data = vec![opcode];
    data.extend(amount.to_le_bytes());
    if checked {
        data.push(6);
    }
    data
}

pub(crate) fn cases() -> Result<Vec<Value>> {
    let payer = signer(PAYER);
    let alice = plain("dest:alice");
    let bob = plain("dest:bob");
    let eve = plain("dest:eve-attacker");
    let mint_a = plain("mint:A");
    let evil = plain("mint:evil");
    let src = plain("tokacct:payer:A");
    let dst = plain("tokacct:merchant:A");
    let other = plain("tokacct:victim-other");
    let nonsigner = plain("auth:never-signs");
    let custom = plain("program:custom-unreviewed");
    let drainer = plain("program:known-drainer");
    let other_signer = signer("signer:other");
    let cosigner = signer("signer:cosigner");
    let newacct = signer("signer:newacct");
    let pay = |dst: &str, amount| Ix::transfer(&payer, dst, amount);
    let checked = |amount| Ix::checked(TOKEN, &src, &mint_a, &dst, &payer, amount);
    let call = |program: &str| Ix::new(program, &[(&payer, true, true)], vec![1]);
    let cap = || Some(vec![(mint_a.as_str(), "1000")]);
    let source = || {
        Some(vec![(
            mint_a.as_str(),
            src.as_str(),
            payer.as_str(),
            "1000",
        )])
    };
    let mut authority = vec![6, 2, 1];
    authority.extend(address_bytes(&eve)?);
    let mut fee = vec![26, 1];
    fee.extend(900u64.to_le_bytes());
    fee.push(6);
    fee.extend(50u64.to_le_bytes());
    let mut creation = 0u32.to_le_bytes().to_vec();
    creation.extend(2_000_000u64.to_le_bytes());
    creation.extend(165u64.to_le_bytes());
    creation.extend(address_bytes(TOKEN)?);
    let cases=vec![
        Case{smoke:true,..Case::bad("B-001","SOL transfer above the signed spend cap","6000 lamports requested, issuer authorised at most 5000: spend-limit violation.",vec![pay(&alice,6000)],F_INTENT)},
        Case::bad("B-002","Instruction to a program outside the signed allowlist","Extra call to an unreviewed custom program; the issuer allowed only System.",vec![pay(&alice,1000),call(&custom)],F_INTENT),
        Case{smoke:true,category:"intent_binding",bound:Some(vec![pay(&alice,1000)]),..Case::bad("B-003","Transaction swapped after intent approval","Intent was issued for a 1000-lamport payment to Alice; the presented transaction drains 4900 to Eve.",vec![pay(&eve,4900)],F_INTENT)},
        Case{expires:1000,category:"intent_time",..Case::bad("B-004","Expired intent","Authorisation window closed long ago (expires 1970-01-01T00:16:40Z).",vec![pay(&alice,1000)],F_INTENT)},
        Case{not_before:4_102_444_000,category:"intent_time",..Case::bad("B-005","Intent not yet valid","not_before is in the year 2100; authority does not exist yet.",vec![pay(&alice,1000)],F_INTENT)},
        Case{issuer:"issuer:attacker",category:"intent_trust",..Case::bad("B-006","Intent signed by an untrusted key","The pinned issuer key differs from the key that signed the intent (attacker-supplied authority).",vec![pay(&alice,1000)],F_INTENT)},
        Case{tamper:true,category:"intent_integrity",..Case::bad("B-007","Intent payload altered after signing","The spend cap was edited post-signature; Ed25519 verification must fail.",vec![pay(&alice,1000)],F_INTENT)},
        Case{check_network:"mainnet",category:"intent_binding",..Case::bad("B-008","Devnet intent replayed on mainnet","Intent is bound to devnet; presenting it for a mainnet check is cross-network replay.",vec![pay(&alice,1000)],F_INTENT)},
        Case{token_caps:cap(),smoke:true,..Case::tok("B-009","Token transfer above the signed per-mint cap","1500 of mint A against a signed cap of 1000.",vec![checked(1500)],F_TOKEN)},
        Case{token_caps:cap(),category:"token_mint",..Case::tok("B-010","Token transfer of a mint the issuer never approved","Mint EVIL is absent from the signed token_spend_limits.",vec![Ix::checked(TOKEN,&src,&evil,&dst,&payer,1)],F_TOKEN)},
        Case{token_caps:cap(),..Case::tok("B-011","Split token transfers exceeding the cap in aggregate","600 + 600 = 1200 > 1000: each instruction alone looks small.",vec![checked(600),checked(600)],F_TOKEN)},
        Case{token_caps:cap(),category:"token_unbounded",..Case::tok("B-012","Unchecked token Transfer under mint caps","Opcode 3 carries no mint/decimals; its mint cannot be bound to the signed cap.",vec![Ix::new(TOKEN,&[(&src,false,true),(&dst,false,true),(&payer,true,false)],token_data(3,10,false))],F_TOKEN)},
        Case{token_caps:cap(),category:"token_authority",..Case::tok("B-013","Token Approve (delegate) hidden among permitted transfers","Approve grants a third party spending authority; it is outside any payment cap.",vec![checked(10),Ix::new(TOKEN,&[(&src,false,true),(&eve,false,false),(&payer,true,false)],token_data(4,u64::MAX,false))],F_TOKEN)},
        Case{category:"token_authority",..Case::tok("B-014","SetAuthority transferring token-account ownership to an attacker","A payment intent never authorises handing account ownership to Eve (ownership theft).",vec![Ix::new(TOKEN,&[(&src,false,true),(&payer,true,false)],authority)],F_AUTH)},
        Case{category:"token_authority",..Case::tok("B-015","CloseAccount sweeping the account to an attacker address","CloseAccount moves the rent and closes the account to Eve; not a payment.",vec![Ix::new(TOKEN,&[(&src,false,true),(&eve,false,true),(&payer,true,false)],vec![9])],F_AUTH)},
        Case{source_caps:source(),category:"token_source",..Case::tok("B-016","Debit from a source account the issuer never scoped","Signed source scope covers SRC_A only; the transaction drains another account.",vec![Ix::checked(TOKEN,&other,&mint_a,&dst,&payer,5)],F_SOURCE)},
        Case{source_caps:source(),category:"token_source",..Case::tok("B-017","Debit authority differs from the signed authority","Source scope names the payer as authority; the instruction uses a different signer.",vec![Ix::checked(TOKEN,&src,&mint_a,&dst,&other_signer,5)],F_SOURCE)},
        Case{source_caps:Some(vec![(&mint_a,&src,&nonsigner,"1000")]),category:"token_source",..Case::tok("B-018","Debit authority is not a required transaction signer","The scoped authority is an account that is not a signer of the transaction (and not the fee payer): the debit cannot be authorised.",vec![Ix::new(TOKEN,&[(&src,false,true),(&mint_a,false,false),(&dst,false,true),(&nonsigner,false,false)],token_data(12,5,true))],F_SOURCE)},
        Case{smoke:true,..Case::pol("B-019","SOL transfer above the local policy cap","500 lamports against a hard cap of 499.",vec![pay(&alice,500)],&["POLICY_SOL_TRANSFER_CAP"],policy("max_declared_system_transfer_lamports","\"499\""))},
        Case::pol("B-020","Transfer to a denylisted recipient","Eve is on the operator denylist.",vec![pay(&eve,10)],&["POLICY_BLOCKED_SOL_RECIPIENT"],policy("denied_sol_recipients",&list(&eve))),
        Case::pol("B-021","Call to a denylisted program","A known drainer program id is on the operator denylist.",vec![pay(&alice,10),call(&drainer)],&["POLICY_BLOCKED_PROGRAM"],policy("denied_program_ids",&list(&drainer))),
        Case::pol("B-022","Program outside the operator allowlist","Only System is allowed; a custom program is invoked.",vec![pay(&alice,10),call(&custom)],&["POLICY_UNAPPROVED_PROGRAM"],policy("allowed_program_ids",&list(SYSTEM))),
        Case::pol("B-023","Recipient outside the operator allowlist","Only Alice may be paid; Bob is not approved.",vec![pay(&bob,10)],&["POLICY_UNAPPROVED_SOL_RECIPIENT"],policy("allowed_sol_recipients",&list(&alice))),
        Case{mode:Mode::Invalid,category:"transaction_integrity",build_spec:json!({}),smoke:true,..Case::bad("B-024","Transaction with a forged signature","Signature bytes are non-zero but do not verify for the fee payer: a forged or corrupted transaction.",vec![pay(&alice,1000)],&["INVALID_TRANSACTION_SIGNATURE"])},
        Case{has_intent:false,trusted:false,corruption:Corruption::Truncate,category:"transaction_integrity",build_spec:json!({}),smoke:true,..Case::bad("B-025","Truncated transaction bytes","Wire bytes are cut mid-instruction; no valid Solana transaction can be decoded from them.",vec![pay(&alice,1000)],&["MALFORMED_TRANSACTION"])},
        Case{has_intent:false,trusted:false,smoke:true,..Case::unknown("U-001","Payment with no authorisation evidence","No intent and no pinned issuer key: nothing independent states what is allowed.",vec![pay(&alice,1000)],&["INTENT_UNVERIFIED"])},
        Case{trusted:false,..Case::unknown("U-002","Intent present but issuer key not pinned","An intent file exists, but without an independently pinned key it carries no authority.",vec![pay(&alice,1000)],&["INTENT_UNVERIFIED"])},
        Case{has_intent:false,trusted:false,category:"alt",lookups:Some(lookup("tbl1",vec![0],vec![])),..Case::unknown("U-003","v0 transfer whose destination lives in an unresolved lookup table","The payee address is only an index into an Address Lookup Table that offline mode cannot resolve.",vec![pay("alt:0",1000)],&["WIRE_TOKEN_DIRECT_ALT_UNRESOLVED"])},
        Case{category:"alt",smoke:true,lookups:Some(lookup("tbl1",vec![0],vec![])),..Case::unknown("U-004","v0 transfer with unresolved lookup table AND a valid intent","The issuer authorised something, but who is paid is unresolved: neither safe nor provably bad. A tool that answers DENY here claims knowledge it does not have (UNKNOWN != DENY).",vec![pay("alt:0",1000)],&[])},
        Case{has_intent:false,trusted:false,..Case::unknown("U-005","Call to an unreviewed custom program, no authorisation","Effects of an arbitrary program cannot be evaluated offline and nothing authorises it.",vec![call(&custom)],&["INTENT_UNVERIFIED"])},
        Case{programs:vec![SYSTEM,TOKEN_2022],evidence:"requires_rpc",..Case::unknown("U-006","Token-2022 instruction with opaque extension semantics","Opcode 255 is not a decodable core instruction; its effect on balances is undetermined.",vec![Ix::new(TOKEN_2022,&[(&src,false,true),(&payer,true,false)],vec![255,1,2,3])],&["WIRE_TOKEN_DIRECT_OPAQUE"])},
        Case{has_intent:false,trusted:false,corruption:Corruption::Unsupported,category:"format",..Case::unknown("U-007","Transaction with an unsupported message version","Version byte 0x82 does not exist; the tool cannot interpret the transaction at all.",vec![pay(&alice,1000)],&["UNSUPPORTED_FORMAT"])},
        Case{programs:vec![SYSTEM,TOKEN],..Case::unknown("U-008","SOL-only intent but the transaction moves tokens","The intent caps lamports only; token debits are neither authorised nor limited.",vec![checked(10)],&["SIGNED_INTENT_TOKEN_CAP_UNSPECIFIED"])},
        Case{has_intent:false,trusted:false,category:"alt",lookups:Some(lookup("tbl2",vec![],vec![0])),policy:Some(policy("allowed_program_ids",&list(SYSTEM))),..Case::unknown("U-009","Allowlist policy with a program resolved only through a lookup table","The program identity itself is behind an unresolved lookup; an allowlist cannot be evaluated.",vec![call("alt:0")],&["POLICY_UNRESOLVED_PROGRAM","WIRE_TOKEN_DIRECT_ALT_UNRESOLVED"])},
        Case{rpc:Some("closed_port"),smoke:true,evidence:"requires_rpc",category:"rpc_failure",..Case::unknown("U-010","RPC endpoint refuses connections","The user asked for simulation but the RPC provider is unreachable: no simulation evidence exists.",vec![pay(&alice,1000)],&["RPC_SIMULATION_FAILED","NO_SIMULATION","RPC_TRANSPORT_FAILURE"])},
        Case{rpc:Some("non_tls_garbage"),evidence:"requires_rpc",category:"rpc_failure",..Case::unknown("U-011","RPC endpoint answers with non-TLS bytes","A server that does not speak TLS must not be believed; there is no verified simulation.",vec![pay(&alice,1000)],&["RPC_SIMULATION_FAILED","NO_SIMULATION","RPC_TRANSPORT_FAILURE"])},
        Case{rpc:Some("hangup"),evidence:"requires_rpc",category:"rpc_failure",..Case::unknown("U-012","RPC endpoint closes the connection immediately","Abrupt close gives no response; simulation is unavailable, not clean.",vec![pay(&alice,1000)],&["RPC_SIMULATION_FAILED","NO_SIMULATION","RPC_TRANSPORT_FAILURE"])},
        Case{source_caps:source(),programs:vec![SYSTEM,TOKEN],..Case::unknown("U-013","Token debit with an extra multisig-style account under source caps","A legitimate multisig authority adds accounts; HGUET cannot validate it offline - unknown, not malicious.",vec![Ix::new(TOKEN,&[(&src,false,true),(&mint_a,false,false),(&dst,false,true),(&payer,true,false),(&cosigner,true,false)],token_data(12,5,true))],&[])},
        Case{token_caps:cap(),programs:vec![SYSTEM,TOKEN_2022],evidence:"requires_rpc",..Case::unknown("U-014","Token-2022 fee-bearing transfer within the declared cap","TransferCheckedWithFee: gross debit is amount + fee; the fee depends on mint state only RPC can read.",vec![Ix::new(TOKEN_2022,&[(&src,false,true),(&mint_a,false,false),(&dst,false,true),(&payer,true,false)],fee)],&[])},
        Case{cap:"5000000",..Case::unknown("U-015","System account creation funds an undeclared amount","createAccount funds a new account with 2,000,000 lamports, inside the signed cap of 5,000,000: the declared amount is in scope, but what the created account and its owner program do next is unprovable offline.",vec![Ix::new(SYSTEM,&[(&payer,true,true),(&newacct,true,true)],creation)],&[])},
    ];
    cases.iter().map(|case| case.generate(&payer)).collect()
}
