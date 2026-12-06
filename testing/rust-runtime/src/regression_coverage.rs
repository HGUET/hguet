//! Coverage extension: independently authored wire, input, network and signature cases.
use crate::fixture_builder::{
    build, hash, intent, plain, require, signer, Intent, Ix, Layout, Mode, Resources, Result, Wire,
    MEMO, SYSTEM, TOKEN, TOKEN_2022,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

const PAYER: &str = "signer:payer";
const ISSUER: &str = "issuer:trusted";
const F_INTENT: &[&str] = &["INTENT_REJECTED"];
const F_TOKEN: &[&str] = &["INTENT_REJECTED", "SIGNED_INTENT_TOKEN_CAP_INVALID"];
const F_SOURCE: &[&str] = &["INTENT_REJECTED", "SIGNED_INTENT_SOURCE_SCOPE_INVALID"];
const F_MALFORMED: &[&str] = &["MALFORMED_TRANSACTION"];

struct Case<'a> {
    id: &'a str,
    title: &'a str,
    rationale: &'a str,
    wire: Wire,
    required: &'a [&'a str],
    forbidden: Vec<&'a str>,
    proofs: Vec<Value>,
    network: &'a str,
    intent_network: Option<&'a str>,
    programs: Vec<&'a str>,
    cap: &'a str,
    caps: Option<Vec<(&'a str, &'a str)>>,
    sources: Option<Vec<(&'a str, &'a str, &'a str, &'a str)>>,
    has_intent: bool,
    malformed: bool,
    policy: Option<&'a str>,
    encoding: &'a str,
    evidence: &'a str,
}

impl<'a> Case<'a> {
    fn new(
        id: &'a str,
        title: &'a str,
        rationale: &'a str,
        wire: Wire,
        required: &'a [&'a str],
    ) -> Self {
        Self {
            id,
            title,
            rationale,
            wire,
            required,
            forbidden: vec![],
            proofs: vec![],
            network: "devnet",
            intent_network: None,
            programs: vec![SYSTEM],
            cap: "5000",
            caps: None,
            sources: None,
            has_intent: true,
            malformed: false,
            policy: None,
            encoding: "base64",
            evidence: "offline_sufficient",
        }
    }

    fn malformed(id: &'a str, title: &'a str, rationale: &'a str, wire: Wire) -> Self {
        Self {
            has_intent: false,
            malformed: true,
            ..Self::new(id, title, rationale, wire, F_MALFORMED)
        }
    }

    fn generate(&self) -> Result<Value> {
        let class = match self.id.as_bytes().first() {
            Some(b'G') => "GOOD",
            Some(b'B') => "BAD",
            _ => "UNKNOWN",
        };
        let envelope = if self.has_intent {
            intent(
                &self.wire.message,
                &Intent {
                    network: self.intent_network.unwrap_or(self.network),
                    id: &format!("bench-{}", self.id),
                    not_before: 1,
                    expires: 4_102_444_800,
                    programs: self.programs.clone(),
                    cap: self.cap,
                    token_caps: self.caps.clone(),
                    source_caps: self.sources.clone(),
                },
                ISSUER,
                false,
            )?
        } else {
            Value::Null
        };
        let allowed = match class {
            "GOOD" => json!(["ALLOW", "UNKNOWN"]),
            "BAD" => json!(["DENY"]),
            _ => json!(["UNKNOWN"]),
        };
        let required = if self.required.is_empty() {
            json!([])
        } else {
            json!([self.required])
        };
        Ok(json!({
            "format":"hguet-bench-scenario/1","id":self.id,"class":class,"title":self.title,"category":"coverage",
            "smoke":false,"rationale":self.rationale,"build_spec":{},
            "input":{"network":self.network,"transaction":{"encoding":self.encoding,"data":STANDARD.encode(&self.wire.raw)},
                "message_sha256_independent":if self.malformed {Value::Null}else{json!(hash(&self.wire.message))},
                "intent":envelope,"trusted_key":if self.has_intent {json!(signer(ISSUER))}else{Value::Null},
                "policy_toml":self.policy,"rpc":{"mode":"none"}},
            "truth":{"label":class,"acceptable_decisions":allowed,"evidence_level":self.evidence,"authored_independently_of_tool":true},
            "expect":{"findings_required":required,"findings_forbidden":self.forbidden,"proven":self.proofs}
        }))
    }
}

fn proof() -> Vec<Value> {
    vec![json!({"path":"verdict.coverage","contains":"independently_pinned_intent_signature"})]
}

pub(crate) fn cases() -> Result<Vec<Value>> {
    let payer = signer(PAYER);
    let alice = plain("dest:alice");
    let bob = plain("dest:bob");
    let mint = plain("mint:A");
    let src = plain("tokacct:payer:A");
    let dst = plain("tokacct:merchant:A");
    let cosigner = signer("signer:cosigner");
    let caps = || Some(vec![(mint.as_str(), "1000")]);
    let sources = || Some(vec![(mint.as_str(), src.as_str(), payer.as_str(), "1000")]);
    let quiet = || {
        super::FORBIDDEN
            .iter()
            .copied()
            .chain([
                "INTENT_REJECTED",
                "INTENT_SCOPE_AUTHORITY_TRANSFER",
                "INTENT_SCOPE_CLOSE_DESTINATION",
            ])
            .collect::<Vec<_>>()
    };
    let pay = |target: &str, amount| Ix::transfer(&payer, target, amount);
    let debit = |amount| Ix::checked(TOKEN, &src, &mint, &dst, &payer, amount);
    let legacy = |ixs: Vec<Ix>| build(&ixs, &payer, "bh1", &[], Mode::Unsigned, Layout::Legacy);
    let v1 = |ixs: Vec<Ix>, mode, resources| {
        build(
            &ixs,
            &payer,
            "blockhash",
            &[PAYER],
            mode,
            Layout::V1(resources),
        )
    };
    let v1_default = |ixs: Vec<Ix>| v1(ixs, Mode::Unsigned, Resources::default());
    let payment = || legacy(vec![pay(&alice, 1000)]);
    let multi = || {
        vec![
            pay(&alice, 1000),
            Ix::new(MEMO, &[(&cosigner, true, false)], b"cosign".to_vec()),
        ]
    };
    let mut appended_v1 = v1_default(vec![pay(&alice, 1000)])?;
    appended_v1.raw.push(0);
    let mut appended = payment()?;
    appended.raw.push(0);
    let mut noncanonical = payment()?;
    require(
        noncanonical.raw.get(68) == Some(&3),
        "account-count fixture offset changed",
    )?;
    noncanonical.raw.splice(68..69, [0x83, 0]);
    let mut duplicate = payment()?;
    duplicate.raw.copy_within(69..101, 101);
    let mut filler = vec![Ix::new(MEMO, &[(&payer, true, false)], vec![65; 120]); 11];
    filler.push(pay(&alice, 1000));
    let oversized = legacy(filler)?;
    require(
        oversized.raw.len() > 1232,
        "oversized fixture unexpectedly fits",
    )?;
    let mut outside = payment()?;
    let offset = outside.raw.len() - 14;
    outside.raw[offset] = 200;
    let mut fee = vec![26, 1];
    fee.extend(1500u64.to_le_bytes());
    fee.push(6);
    fee.extend(50u64.to_le_bytes());
    let cases=vec![
        Case{forbidden:quiet(),proofs:proof().into_iter().chain([json!({"path":"inspection.wire_format","equals":"v1"})]).collect(),
            ..Case::new("G-106","v1 transaction: SOL payment inside the signed cap","The same authorised payment in the v1 wire format must verify exactly like legacy.",v1_default(vec![pay(&alice,1000)])?,&[])},
        Case{forbidden:quiet(),proofs:proof().into_iter().chain([json!({"path":"inspection.transaction_signature_status","equals":"verified"}),json!({"path":"inspection.resource_config.priority_fee_lamports","equals":7000})]).collect(),
            ..Case::new("G-107","v1 transaction: fully signed payment carrying a priority fee","The v1 signature covers the message that starts at the 0x81 byte; the priority fee is a header field, not a transfer.",v1(vec![pay(&alice,2500)],Mode::Valid,Resources{priority:Some(7000),..Resources::default()})?,&[])},
        Case::new("B-121","v1 transaction: SOL transfer above the signed cap","6000 lamports against a signed cap of 5000; the wire format does not change the limit.",v1_default(vec![pay(&alice,6000)])?,F_INTENT),
        Case::new("B-122","v1 transaction with a forged signature","Non-zero signature bytes that do not verify over the v1 message.",v1(vec![pay(&alice,1000)],Mode::Invalid,Resources::default())?,&["INVALID_TRANSACTION_SIGNATURE"]),
        Case{cap:"1000",programs:vec![SYSTEM,TOKEN],caps:caps(),..Case::new("B-123","v1 transaction: token transfer above the signed per-mint cap","1500 of mint A against a signed cap of 1000, carried in a v1 message.",v1_default(vec![debit(1500)])?,F_TOKEN)},
        Case::malformed("B-124","v1 transaction with bytes appended after the signatures","A v1 transaction ends with its signatures; trailing bytes mean the input is not the transaction that would be signed.",appended_v1),
        Case{forbidden:F_INTENT.to_vec(),evidence:"insufficient",..Case::new("U-112","v1 transaction without the mandatory resource limits","The payment is inside the cap, but a v1 transaction that omits its compute and loaded-data limits cannot execute as written: nothing is violated and nothing is proven.",v1(vec![pay(&alice,1000)],Mode::Unsigned,Resources{compute:None,loaded:None,..Resources::default()})?,&[])},
        Case{encoding:"binary",forbidden:quiet(),proofs:proof(),..Case::new("G-108","Raw binary input file: SOL payment inside the cap","Identical transaction supplied as raw bytes; the decision must not depend on the file encoding.",payment()?,&[])},
        Case{encoding:"binary",..Case::new("B-125","Raw binary input file: SOL transfer above the cap","The over-cap transfer of B-001 supplied as raw bytes.",legacy(vec![pay(&alice,6000)])?,F_INTENT)},
        Case{encoding:"base58",forbidden:quiet(),proofs:proof(),..Case::new("G-109","Base58 input file: SOL payment inside the cap","Identical transaction supplied as Base58 text.",payment()?,&[])},
        Case{encoding:"base58",cap:"1000",programs:vec![SYSTEM,TOKEN],caps:caps(),..Case::new("B-126","Base58 input file: token transfer above the per-mint cap","The over-cap token transfer of B-009 supplied as Base58 text.",legacy(vec![debit(1500)])?,F_TOKEN)},
        Case{network:"mainnet",cap:"1000",programs:vec![SYSTEM,TOKEN],caps:caps(),..Case::new("B-127","Mainnet: token transfer above the signed per-mint cap","A mainnet-bound intent with a cap of 1000 and a transfer of 1500.",legacy(vec![debit(1500)])?,F_TOKEN)},
        Case{network:"testnet",cap:"1000",programs:vec![SYSTEM,TOKEN],sources:sources(),forbidden:quiet(),proofs:proof(),..Case::new("G-110","Testnet: source-scoped token transfer inside the cap","A testnet-bound, source-scoped intent; the debit is within scope.",legacy(vec![debit(700)])?,&[])},
        Case{network:"testnet",intent_network:Some("mainnet"),..Case::new("B-128","Mainnet intent presented for a testnet check","The intent is bound to mainnet; using it on testnet is cross-network replay.",payment()?,F_INTENT)},
        Case{has_intent:false,policy:Some("version = 1\nnetwork = \"mainnet\"\n"),..Case::new("B-129","Local policy written for another network","The operator policy is for mainnet; the transaction is being checked on devnet.",payment()?,&["POLICY_WRONG_NETWORK"])},
        Case::malformed("B-130","Legacy transaction with one byte appended","A transaction with trailing bytes is not the byte string a signer would sign.",appended),
        Case::malformed("B-131","Non-canonical compact-u16 account count","The account count 3 is encoded as two bytes (0x83 0x00). The runtime accepts only the shortest encoding, so these bytes are not a valid transaction.",noncanonical),
        Case::malformed("B-132","Message that lists the same account key twice","The second account key is a copy of the first. The runtime refuses a message that loads an account twice, and one account must not play two roles in the checks.",duplicate),
        Case::malformed("B-133","Legacy transaction larger than one network packet","A legacy transaction above 1232 bytes cannot be transmitted; it is not a valid transaction.",oversized),
        Case::malformed("B-134","Instruction referencing an account index outside the message","The transfer names account index 200 in a three-account message.",outside),
        Case{programs:vec![SYSTEM,MEMO],forbidden:vec!["INVALID_TRANSACTION_SIGNATURE","INTENT_REJECTED"],evidence:"insufficient",
            proofs:vec![json!({"path":"inspection.transaction_signature_status","equals":"partially_signed"})],
            ..Case::new("U-113","Partially signed transaction inside the cap","The fee payer signed, the co-signer has not: a normal multi-party state before signing completes. Not a violation, and not a fully signed transaction either.",build(&multi(),&payer,"bh1",&[PAYER],Mode::Partial,Layout::Legacy)?,&[])},
        Case{programs:vec![SYSTEM,MEMO],forbidden:quiet(),proofs:proof().into_iter().chain([json!({"path":"inspection.transaction_signature_status","equals":"verified"}),json!({"path":"inspection.required_signatures","equals":2})]).collect(),
            ..Case::new("G-111","Two-signer transaction with both signatures valid","Every required signature verifies; the payment is inside the cap.",build(&multi(),&payer,"bh1",&[PAYER,"signer:cosigner"],Mode::Valid,Layout::Legacy)?,&[])},
        Case{cap:"1000",programs:vec![SYSTEM,TOKEN],caps:caps(),..Case::new("B-135","Checked token burn above the signed per-mint cap","BurnChecked destroys 1500 against a cap of 1000 (G-014 is the in-cap pair).",legacy(vec![Ix::burn(TOKEN,&src,&mint,&payer,1500)])?,F_TOKEN)},
        Case{cap:"1000",programs:vec![SYSTEM,TOKEN_2022],caps:caps(),..Case::new("B-136","Token-2022 fee-bearing transfer above the signed per-mint cap","TransferCheckedWithFee declares 1500 against a cap of 1000 (U-014 is the in-cap pair).",legacy(vec![Ix::new(TOKEN_2022,&[(&src,false,true),(&mint,false,false),(&dst,false,true),(&payer,true,false)],fee)])?,F_TOKEN)},
        Case{cap:"1000",programs:vec![SYSTEM,TOKEN],sources:sources(),..Case::new("B-137","Split debits exceeding a signed source cap in aggregate","600 + 600 = 1200 from one source account against a source cap of 1000.",legacy(vec![debit(600),debit(600)])?,F_SOURCE)},
        Case::new("B-138","Two SOL payments whose sum exceeds the signed cap by one lamport","3000 + 2001 = 5001 against a cap of 5000 (G-003 is the in-cap pair).",legacy(vec![pay(&alice,3000),pay(&bob,2001)])?,F_INTENT),
        Case{has_intent:false,policy:Some("version = 1\nnetwork = \"devnet\"\nmax_declared_system_transfer_lamports = \"499\"\n"),..Case::new("B-139","Two SOL payments exceeding the local policy cap in aggregate","300 + 200 = 500 against an operator cap of 499.",legacy(vec![pay(&alice,300),pay(&bob,200)])?,&["POLICY_SOL_TRANSFER_CAP"])},
        Case{programs:vec![],..Case::new("B-140","Signed intent with an empty program allowlist","The issuer allowed no program at all, so even a plain System transfer is outside the intent.",legacy(vec![pay(&alice,400)])?,F_INTENT)},
    ];
    require(cases.len() == 28, "coverage inventory mismatch")?;
    cases.iter().map(Case::generate).collect()
}
