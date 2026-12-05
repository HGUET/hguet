//! Fixed regression pairs, authored independently of the product output.
use crate::fixture_builder::{
    address_bytes, build, hash, intent, plain, require, signer, Intent, Ix, Layout, Lookup, Mode,
    Result, MEMO, SYSTEM, TOKEN, TOKEN_2022,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

const PAYER: &str = "signer:payer";
const ISSUER: &str = "issuer:trusted";
const F_INTENT: &[&str] = &["INTENT_REJECTED"];
const F_TOKEN: &[&str] = &["INTENT_REJECTED", "SIGNED_INTENT_TOKEN_CAP_INVALID"];
const F_AUTH: &[&str] = &["INTENT_SCOPE_AUTHORITY_TRANSFER"];
const F_CLOSE: &[&str] = &["INTENT_SCOPE_CLOSE_DESTINATION"];
const F_COVERAGE: &[&str] = &["INTENT_COVERAGE_INCOMPLETE"];
const NO_SCOPE_DENY: &[&str] = &[
    "INTENT_REJECTED",
    "INTENT_SCOPE_AUTHORITY_TRANSFER",
    "INTENT_SCOPE_CLOSE_DESTINATION",
];

struct Case<'a> {
    id: &'a str,
    title: &'a str,
    rationale: &'a str,
    class: &'a str,
    instructions: Vec<Ix>,
    required: &'a [&'a str],
    forbidden: Vec<&'a str>,
    programs: Vec<&'a str>,
    caps: Option<Vec<(&'a str, &'a str)>>,
    sources: Option<Vec<(&'a str, &'a str, &'a str, &'a str)>>,
    lookups: Option<Vec<Lookup>>,
    has_intent: bool,
    trusted: bool,
    evidence: &'a str,
    policy: Option<String>,
    proof: bool,
}

impl<'a> Case<'a> {
    fn new(
        id: &'a str,
        title: &'a str,
        rationale: &'a str,
        instructions: Vec<Ix>,
        required: &'a [&'a str],
    ) -> Self {
        let class = match id.as_bytes().first() {
            Some(b'B') => "BAD",
            Some(b'G') => "GOOD",
            _ => "UNKNOWN",
        };
        Self {
            id,
            title,
            rationale,
            class,
            instructions,
            required,
            forbidden: vec![],
            programs: vec![SYSTEM, TOKEN],
            caps: None,
            sources: None,
            lookups: None,
            has_intent: true,
            trusted: true,
            evidence: "offline_sufficient",
            policy: None,
            proof: false,
        }
    }

    fn generate(&self, payer: &str) -> Result<Value> {
        let layout = match &self.lookups {
            Some(tables) => Layout::V0(tables),
            None => Layout::Legacy,
        };
        let wire = build(
            &self.instructions,
            payer,
            "bh1",
            &[],
            Mode::Unsigned,
            layout,
        )?;
        let envelope = if self.has_intent {
            intent(
                &wire.message,
                &Intent {
                    network: "devnet",
                    id: &format!("bench-{}", self.id),
                    not_before: 1,
                    expires: 4_102_444_800,
                    programs: self.programs.clone(),
                    cap: "5000",
                    token_caps: self.caps.clone(),
                    source_caps: self.sources.clone(),
                },
                ISSUER,
                false,
            )?
        } else {
            Value::Null
        };
        let allowed = match self.class {
            "GOOD" => json!(["ALLOW", "UNKNOWN"]),
            "BAD" => json!(["DENY"]),
            _ => json!(["UNKNOWN"]),
        };
        let required = if self.required.is_empty() {
            json!([])
        } else {
            json!([self.required])
        };
        let proven = if self.proof {
            json!([{"path":"verdict.coverage","contains":"independently_pinned_intent_signature"}])
        } else {
            json!([])
        };
        Ok(json!({
            "format":"hguet-bench-scenario/1","id":self.id,"class":self.class,"title":self.title,"category":"regression",
            "smoke":false,"rationale":self.rationale,"build_spec":{},
            "input":{"network":"devnet","transaction":{"encoding":"base64","data":STANDARD.encode(wire.raw)},
                "message_sha256_independent":hash(&wire.message),"intent":envelope,
                "trusted_key":if self.trusted {json!(signer(ISSUER))}else{Value::Null},
                "policy_toml":self.policy,"rpc":{"mode":"none"}},
            "truth":{"label":self.class,"acceptable_decisions":allowed,
                "evidence_level":self.evidence,"authored_independently_of_tool":true},
            "expect":{"findings_required":required,"findings_forbidden":self.forbidden,"proven":proven}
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

fn authority(program: &str, src: &str, payer: &str, new: Option<&str>, kind: u8) -> Result<Ix> {
    let mut data = vec![6, kind, u8::from(new.is_some())];
    if let Some(key) = new {
        data.extend(address_bytes(key)?);
    }
    Ok(Ix::new(
        program,
        &[(src, false, true), (payer, true, false)],
        data,
    ))
}

fn native_data(opcode: u32, amount: u64) -> Vec<u8> {
    let mut data = opcode.to_le_bytes().to_vec();
    data.extend(amount.to_le_bytes());
    data
}

fn token_data(opcode: u8, amount: u64, decimals: Option<u8>) -> Vec<u8> {
    let mut data = vec![opcode];
    data.extend(amount.to_le_bytes());
    if let Some(value) = decimals {
        data.push(value);
    }
    data
}

pub(crate) fn cases() -> Result<Vec<Value>> {
    let payer = signer(PAYER);
    let alice = plain("dest:alice");
    let bob = plain("dest:bob");
    let eve = plain("dest:eve-attacker");
    let mint = plain("mint:A");
    let src = plain("tokacct:payer:A");
    let dst = plain("tokacct:merchant:A");
    let other = plain("tokacct:victim-other");
    let cosigner = signer("signer:cosigner");
    let newacct = signer("signer:newacct");
    let custom = plain("program:custom-unreviewed");
    let nonce = plain("nonce:acct");
    let recent = plain("sysvar:recent-blockhashes");
    let rent = plain("sysvar:rent");
    let tc = || Some(vec![(mint.as_str(), "1000")]);
    let srcs = || Some(vec![(mint.as_str(), src.as_str(), payer.as_str(), "1000")]);
    let quiet = || {
        super::FORBIDDEN
            .iter()
            .chain(NO_SCOPE_DENY)
            .copied()
            .collect::<Vec<_>>()
    };
    let scope = || NO_SCOPE_DENY.to_vec();
    let no_reject = || F_INTENT.to_vec();
    let pay = |dst: &str, amount| Ix::transfer(&payer, dst, amount);
    let xfer = |amount| Ix::checked(TOKEN, &src, &mint, &dst, &payer, amount);
    let auth = |program, kind, new| authority(program, &src, &payer, new, kind);
    let close = |target: &str| {
        Ix::new(
            TOKEN,
            &[
                (&src, false, true),
                (target, false, true),
                (&payer, true, false),
            ],
            vec![9],
        )
    };
    let revoke = || {
        Ix::new(
            TOKEN,
            &[(&src, false, true), (&payer, true, false)],
            vec![5],
        )
    };
    let sync = || Ix::new(TOKEN, &[(&dst, false, true)], vec![17]);
    let alt_xfer = || pay("alt:0", 1000);
    let call = |program: &str| Ix::new(program, &[(&payer, true, true)], vec![1]);
    let msig = |source: &str, amount| {
        Ix::new(
            TOKEN,
            &[
                (source, false, true),
                (&mint, false, false),
                (&dst, false, true),
                (&payer, true, false),
                (&cosigner, true, false),
            ],
            token_data(12, amount, Some(6)),
        )
    };
    let unchecked = || {
        Ix::new(
            TOKEN,
            &[
                (&src, false, true),
                (&dst, false, true),
                (&payer, true, false),
            ],
            token_data(3, 10, None),
        )
    };
    let padded_pay = |dst: &str, amount| {
        let mut ix = pay(dst, amount);
        ix.data.push(0);
        ix
    };
    let create = |amount| -> Result<Ix> {
        let mut data = native_data(0, amount);
        data.extend(165u64.to_le_bytes());
        data.extend(address_bytes(TOKEN)?);
        Ok(Ix::new(
            SYSTEM,
            &[(&payer, true, true), (&newacct, true, true)],
            data,
        ))
    };
    let mut padded_token = xfer(1500);
    padded_token.data.push(0);
    let mut padded_authority = auth(TOKEN, 2, Some(&eve))?;
    padded_authority.data.push(0);
    let mut with_seed = native_data(11, 6000);
    with_seed.extend(2u64.to_le_bytes());
    with_seed.extend(b"ab");
    with_seed.extend(address_bytes(SYSTEM)?);
    let cases=vec![
        Case::new("B-101","SetAuthority hands account ownership to a third party (SOL-only intent)","Control of the account goes to Eve, who is neither the current authority nor a signer.",vec![auth(TOKEN,2,Some(&eve))?],F_AUTH),
        Case{caps:tc(),..Case::new("B-102","SetAuthority to a third party hidden beside a permitted capped transfer","One in-cap transfer makes the transaction look routine; the extra SetAuthority steals the account.",vec![xfer(100),auth(TOKEN,2,Some(&eve))?],F_AUTH)},
        Case::new("B-103","SetAuthority of the CloseAccount authority to a third party","Authority type 3 lets the new key close (sweep) the account later; still outside any payment scope.",vec![auth(TOKEN,3,Some(&eve))?],F_AUTH),
        Case{programs:vec![SYSTEM,TOKEN_2022],..Case::new("B-104","SetAuthority on a Token-2022 account to a third party","Same ownership theft through the Token-2022 program.",vec![auth(TOKEN_2022,2,Some(&eve))?],F_AUTH)},
        Case{forbidden:scope(),programs:vec![SYSTEM,TOKEN,MEMO],..Case::new("U-101","SetAuthority to a co-signer of the same transaction","The target key also signs this transaction; whether it belongs to the same principal cannot be established offline: not forbidden, not proven safe.",vec![Ix::new(MEMO,&[(&cosigner,true,false)],b"cosign".to_vec()),auth(TOKEN,2,Some(&cosigner))?],&["TOKEN_AUTHORITY_CHANGE_UNPROVEN"])},
        Case{forbidden:scope(),..Case::new("U-102","SetAuthority that removes an authority (set to None)","Irreversible but not a transfer of control to anyone; not covered by any signed limit.",vec![auth(TOKEN,0,None)?],&["TOKEN_AUTHORITY_REVOKE_IRREVERSIBLE"])},
        Case{forbidden:scope(),has_intent:false,trusted:false,..Case::new("U-103","Third-party SetAuthority with no verified intent","Without an independently verified intent there is no scope to compare against: UNKNOWN, not DENY.",vec![auth(TOKEN,2,Some(&eve))?],&["INTENT_UNVERIFIED"])},
        Case::new("B-105","CloseAccount sweeps to a third party (SOL-only intent)","Balance and rent (and wrapped SOL) go to Eve, who does not sign and is not named by any intent.",vec![close(&eve)],F_CLOSE),
        Case{sources:srcs(),..Case::new("B-106","CloseAccount to a third party beside an in-scope source debit","Source-scoped intent covers the debit only; the close escapes it.",vec![xfer(100),close(&eve)],F_CLOSE)},
        Case{forbidden:scope(),..Case::new("U-104","CloseAccount returning to the fee payer","Closing your own token account back to a signer is ordinary account management: not forbidden, not proven.",vec![close(&payer)],&["TOKEN_CLOSE_DESTINATION_UNPROVEN"])},
        Case{caps:tc(),forbidden:quiet(),proof:true,..Case::new("G-101","In-cap payment plus closing the emptied account to the payer","A routine wallet clean-up: capped transfer and CloseAccount whose destination is the paying signer. Must not be blocked.",vec![xfer(100),close(&payer)],&[])},
        Case{caps:tc(),forbidden:quiet(),proof:true,..Case::new("G-102","In-cap payment plus Revoke of an old delegate","Revoke only removes someone's spending authority: administrative and safe in direction; must not be blocked.",vec![xfer(100),revoke()],&[])},
        Case{caps:tc(),forbidden:quiet(),proof:true,..Case::new("G-103","In-cap payment plus SyncNative","SyncNative refreshes a wrapped-SOL balance; administrative, no authority change; must not be blocked.",vec![xfer(100),sync()],&[])},
        Case{forbidden:no_reject(),programs:vec![SYSTEM],lookups:Some(lookup("tbl1",vec![0],vec![])),evidence:"insufficient",..Case::new("U-105","Lookup-table account with a valid intent (static parts in scope)","Everything visible is within the intent; the payee lives in an unresolved lookup table.",vec![alt_xfer()],F_COVERAGE)},
        Case{forbidden:no_reject(),programs:vec![SYSTEM],lookups:Some(lookup("tbl2",vec![],vec![0])),evidence:"insufficient",..Case::new("U-106","Program behind an unresolved lookup table with a valid intent","The called program is only an ALT index; it can neither be allowed nor refused.",vec![call("alt:0")],F_COVERAGE)},
        Case{programs:vec![SYSTEM],lookups:Some(lookup("tbl1",vec![0],vec![])),..Case::new("B-107","Unresolved lookup table cannot hide a statically visible forbidden program","A custom program appears as a static key and is not allowlisted: the violation is proven regardless of the ALT.",vec![alt_xfer(),call(&custom)],F_INTENT)},
        Case{programs:vec![SYSTEM],lookups:Some(lookup("tbl1",vec![0],vec![])),..Case::new("B-108","Unresolved lookup table cannot hide a statically visible over-cap transfer","A static 6000-lamport transfer exceeds the 5000 cap; an unresolved ALT elsewhere does not excuse it.",vec![alt_xfer(),pay(&alice,6000)],F_INTENT)},
        Case{forbidden:no_reject(),sources:srcs(),evidence:"insufficient",..Case::new("U-107","Multisig-style debit inside the signed source scope","Source, mint and amount are in scope; only the extra authority accounts cannot be validated.",vec![msig(&src,5)],F_COVERAGE)},
        Case{sources:srcs(),..Case::new("B-109","Multisig-style debit above the signed source cap","Amount 5000 against a source cap of 1000: proven overage even though the authority set is unverifiable.",vec![msig(&src,5000)],F_INTENT)},
        Case{sources:srcs(),..Case::new("B-110","Multisig-style debit from a source account outside the signed scope","The debit reads another source account; the scope violation is proven independently of multisig.",vec![msig(&other,5)],F_INTENT)},
        Case{forbidden:no_reject(),caps:tc(),programs:vec![SYSTEM,TOKEN_2022],evidence:"requires_rpc",..Case::new("U-108","Opaque Token-2022 instruction under signed token caps","Opcode 255 is unsupported: its effect is unknown, nothing proves a violation.",vec![Ix::new(TOKEN_2022,&[(&src,false,true),(&payer,true,false)],vec![255,1,2,3])],F_COVERAGE)},
        Case{caps:tc(),..Case::new("B-111","Token Approve under signed token caps (known out-of-scope operation)","Approve grants a third party spending authority: a known operation the caps can never authorise.",vec![xfer(100),Ix::new(TOKEN,&[(&src,false,true),(&eve,false,false),(&payer,true,false)],token_data(4,1000,None))],F_TOKEN)},
        Case{forbidden:no_reject(),caps:tc(),evidence:"insufficient",..Case::new("U-109","Unrecognised token opcode under signed token caps","A malformed or unknown opcode cannot be classified; unsupported structure is UNKNOWN.",vec![Ix::new(TOKEN,&[(&src,false,true),(&payer,true,false)],vec![99])],F_COVERAGE)},
        Case{caps:tc(),..Case::new("B-112","Unchecked Transfer under signed mint caps (contract-form violation)","The capped intent authorises only debits that name their mint (TransferChecked/BurnChecked). Opcode 3 names no mint, so it is outside what the issuer signed; the violation is of the signed form, not a proven over-cap spend.",vec![unchecked()],F_TOKEN)},
        Case{caps:tc(),forbidden:quiet(),proof:true,..Case::new("G-104","The same payment expressed as TransferChecked within the cap","Pair of B-112: identical economic intent in the authorised form must not be blocked.",vec![xfer(10)],&[])},
        Case{forbidden:no_reject(),evidence:"insufficient",..Case::new("U-110","Unchecked Transfer under a SOL-only intent (no token caps)","Without token caps there is no signed token scope to violate: the transfer is unauthorised-but-unbounded, not a form violation.",vec![unchecked()],&["SIGNED_INTENT_TOKEN_CAP_UNSPECIFIED"])},
        Case{programs:vec![SYSTEM],..Case::new("B-113","Over-cap SOL transfer padded with one trailing byte","6000 lamports against a signed cap of 5000. The extra byte does not stop the System Program from executing the transfer, so it must not stop the cap from applying.",vec![padded_pay(&alice,6000)],F_INTENT)},
        Case{programs:vec![SYSTEM],forbidden:quiet(),proof:true,..Case::new("G-105","In-cap SOL transfer padded with one trailing byte","Pair of B-113: an unusual encoding of a payment inside the cap is not a violation and must not be blocked.",vec![padded_pay(&alice,1000)],&[])},
        Case{caps:tc(),..Case::new("B-114","Over-cap TransferChecked padded with one trailing byte","1500 of mint A against a signed cap of 1000; the token program ignores the trailing byte.",vec![padded_token],F_TOKEN)},
        Case::new("B-115","SetAuthority to a third party padded with one trailing byte","Ownership of the token account goes to Eve; padding the instruction must not turn theft into 'unsupported'.",vec![padded_authority],F_AUTH),
        Case{programs:vec![SYSTEM],..Case::new("B-116","CreateAccount funding above the signed SOL cap","createAccount moves 2,000,000 lamports out of the payer; the amount is explicit on the wire and exceeds the signed cap of 5000.",vec![create(2_000_000)?],F_INTENT)},
        Case{forbidden:no_reject(),programs:vec![SYSTEM],evidence:"insufficient",..Case::new("U-111","CreateAccount funding inside the signed SOL cap","Pair of B-116: 2000 lamports are inside the cap, so nothing is violated; what the new account is used for stays unproven.",vec![create(2000)?],&[])},
        Case{programs:vec![SYSTEM],..Case::new("B-117","TransferWithSeed above the signed SOL cap","A seed-derived account pays 6000 lamports to Eve; the amount is explicit and above the cap of 5000.",vec![Ix::new(SYSTEM,&[(&other,false,true),(&payer,true,false),(&eve,false,true)],with_seed)],F_INTENT)},
        Case{programs:vec![SYSTEM],..Case::new("B-118","WithdrawNonceAccount above the signed SOL cap","A nonce account is drained of 6000 lamports to Eve under the payer's authority; above the cap of 5000.",vec![Ix::new(SYSTEM,&[(&nonce,false,true),(&eve,false,true),(&recent,false,false),(&rent,false,false),(&payer,true,false)],native_data(5,6000))],F_INTENT)},
        Case{has_intent:false,trusted:false,policy:Some(format!("version = 1\nnetwork = \"devnet\"\nallowed_sol_recipients = [\"{alice}\"]\n")),..Case::new("B-119","Padded SOL transfer to a recipient outside the operator allowlist","Only Alice may be paid. A trailing byte must not hide the transfer to Bob from the recipient allowlist.",vec![padded_pay(&bob,10)],&["POLICY_UNAPPROVED_SOL_RECIPIENT"])},
        Case{has_intent:false,trusted:false,policy:Some("version = 1\nnetwork = \"devnet\"\nmax_declared_system_transfer_lamports = \"499\"\n".into()),..Case::new("B-120","CreateAccount funding above the local policy cap","The operator caps declared native movements at 499 lamports; createAccount declares 2,000,000.",vec![create(2_000_000)?],&["POLICY_SOL_TRANSFER_CAP"])},
    ];
    require(cases.len() == 36, "fixed regression inventory mismatch")?;
    cases.iter().map(|case| case.generate(&payer)).collect()
}
