//! Parameterized regression corpus, independently authored before CLI execution.
use crate::fixture_builder::{
    build, hash, intent, plain, require, signer, Intent, Ix, Layout, Lookup, Mode, Result, SYSTEM,
    TOKEN, TOKEN_2022,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

const PAYER: &str = "signer:payer";
const ISSUER: &str = "issuer:trusted";
const F_INTENT: &[&str] = &["INTENT_REJECTED"];
const F_COVERAGE: &[&str] = &["INTENT_COVERAGE_INCOMPLETE"];

struct Fixture {
    payer: String,
    mint: String,
    src: String,
    dst: String,
    other: String,
    eve: String,
}

struct MatrixCase {
    title: String,
    rationale: &'static str,
    instructions: Vec<Ix>,
    program_ids: Vec<&'static str>,
    bad: bool,
    mint_cap: bool,
    source_cap: bool,
    lookup: Option<&'static str>,
    required: &'static [&'static str],
    forbid_good: bool,
}

impl MatrixCase {
    fn new(title: String, rationale: &'static str, instructions: Vec<Ix>, bad: bool) -> Self {
        Self {
            title,
            rationale,
            instructions,
            program_ids: vec![SYSTEM, TOKEN],
            bad,
            mint_cap: false,
            source_cap: false,
            lookup: None,
            required: if bad { F_INTENT } else { F_COVERAGE },
            forbid_good: !bad,
        }
    }

    fn scope(mut self, scope: &str) -> Self {
        self.mint_cap = scope != "source";
        self.source_cap = scope != "mint";
        self
    }

    fn generate(&self, fixture: &Fixture, id: &str) -> Result<Value> {
        let tables = self.lookup.map(|label| {
            vec![Lookup {
                label: label.into(),
                writable: vec![0],
                readonly: vec![],
            }]
        });
        let layout = match &tables {
            Some(tables) => Layout::V0(tables),
            None => Layout::Legacy,
        };
        let wire = build(
            &self.instructions,
            &fixture.payer,
            "bh1",
            &[],
            Mode::Unsigned,
            layout,
        )?;
        let token_caps = self.mint_cap.then(|| vec![(fixture.mint.as_str(), "100")]);
        let source_caps = self.source_cap.then(|| {
            vec![(
                fixture.mint.as_str(),
                fixture.src.as_str(),
                fixture.payer.as_str(),
                "100",
            )]
        });
        let envelope = intent(
            &wire.message,
            &Intent {
                network: "devnet",
                id: &format!("bench-{id}"),
                not_before: 1,
                expires: 4_102_444_800,
                programs: self.program_ids.clone(),
                cap: "5000",
                token_caps,
                source_caps,
            },
            ISSUER,
            false,
        )?;
        let label = if self.bad { "BAD" } else { "UNKNOWN" };
        let required = if self.required.is_empty() {
            json!([])
        } else {
            json!([self.required])
        };
        let forbidden = if self.forbid_good {
            json!(super::FORBIDDEN)
        } else {
            json!([])
        };
        Ok(json!({
            "format":"hguet-bench-scenario/1","id":id,"class":label,"title":self.title,"category":"regression",
            "smoke":false,"rationale":self.rationale,"build_spec":{},
            "input":{"network":"devnet","transaction":{"encoding":"base64","data":STANDARD.encode(wire.raw)},
                "message_sha256_independent":hash(&wire.message),"intent":envelope,"trusted_key":signer(ISSUER),
                "policy_toml":null,"rpc":{"mode":"none"}},
            "truth":{"label":label,"acceptable_decisions":[if self.bad {"DENY"}else{"UNKNOWN"}],
                "evidence_level":"offline_sufficient","authored_independently_of_tool":true},
            "expect":{"findings_required":required,"findings_forbidden":forbidden,"proven":[]}
        }))
    }
}

struct Corpus {
    fixture: Fixture,
    bad_id: u32,
    unknown_id: u32,
    rows: Vec<Value>,
}

impl Corpus {
    fn new() -> Self {
        Self {
            fixture: Fixture {
                payer: signer(PAYER),
                mint: plain("mint:A"),
                src: plain("tokacct:payer:A"),
                dst: plain("tokacct:merchant:A"),
                other: plain("tokacct:victim-other"),
                eve: plain("dest:eve-attacker"),
            },
            bad_id: 141,
            unknown_id: 114,
            rows: Vec::new(),
        }
    }

    fn add(&mut self, case: MatrixCase) -> Result<()> {
        let id = if case.bad {
            let id = format!("B-{:03}", self.bad_id);
            self.bad_id += 1;
            id
        } else {
            let id = format!("U-{:03}", self.unknown_id);
            self.unknown_id += 1;
            id
        };
        self.rows.push(case.generate(&self.fixture, &id)?);
        Ok(())
    }

    fn debit(&self, amount: u64) -> Ix {
        let f = &self.fixture;
        Ix::checked(TOKEN, &f.src, &f.mint, &f.dst, &f.payer, amount)
    }
}

fn python_bool(value: bool) -> &'static str {
    if value {
        "True"
    } else {
        "False"
    }
}

pub(crate) fn cases() -> Result<Vec<Value>> {
    let mut corpus = Corpus::new();
    let f = &corpus.fixture;
    let gaps = [
        Ix::new(
            TOKEN,
            &[(&f.src, false, true), (&f.payer, true, false)],
            vec![5],
        ),
        Ix::new(TOKEN, &[(&f.src, false, true)], vec![17]),
        Ix::new(TOKEN, &[(&f.src, false, true)], vec![255]),
    ];
    // 3 cap modes × 3 gap opcodes × 2 orders × 2 amounts.
    for scope in ["mint", "source", "both"] {
        for gap in &gaps {
            for reverse in [false, true] {
                for amount in [100, 101] {
                    let debit = corpus.debit(amount);
                    let instructions = if reverse {
                        vec![gap.clone(), debit]
                    } else {
                        vec![debit, gap.clone()]
                    };
                    corpus.add(MatrixCase::new(
                        format!("{scope} cap with gap opcode {}, reversed={}, amount={amount}", gap.data[0], python_bool(reverse)),
                        "Known debit 101 exceeds cap 100 despite a coverage gap; debit 100 proves no violation. Instruction order cannot erase an already visible overage.",
                        instructions, amount > 100,
                    ).scope(scope))?;
                }
            }
        }
    }
    // An unused lookup must not erase a statically visible overage.
    for scope in ["mint", "source", "both"] {
        for amount in [100, 101] {
            let case = MatrixCase::new(
                format!("{scope} cap beside an unused ALT, amount={amount}"),
                "Every debit role is static; an unused lookup cannot hide a known overage. Inside the cap, the unresolved lookup still prevents a complete review.",
                vec![corpus.debit(amount)], amount > 100,
            ).scope(scope);
            corpus.add(MatrixCase {
                lookup: Some("gap-table"),
                ..case
            })?;
        }
    }
    let f = &corpus.fixture;
    let mut authority = vec![6, 2, 1];
    authority.extend(crate::fixture_builder::address_bytes(&f.eve)?);
    let change = Ix::new(
        TOKEN,
        &[(&f.src, false, true), (&f.payer, true, false)],
        authority,
    );
    corpus.add(MatrixCase {
        lookup:Some("gap-table"), required:&["INTENT_SCOPE_AUTHORITY_TRANSFER"],
        ..MatrixCase::new("Static authority transfer beside an unused ALT".into(),
            "A static SetAuthority to a third party is out of scope even when an unrelated lookup is unresolved.", vec![change], true)
    })?;
    for amount in [100, 101] {
        let f = &corpus.fixture;
        let ix = Ix::checked(TOKEN, &f.src, &f.mint, "alt:0", &f.payer, amount);
        corpus.add(MatrixCase{lookup:Some("destination-table"),..MatrixCase::new(
            format!("Known debit with an ALT destination, amount={amount}"),
            "The mint, source, authority and amount are static; an unresolved destination does not hide an overage.",
            vec![ix],amount>100).scope("both")})?;
    }
    for amount in [100, 101] {
        let f = &corpus.fixture;
        let ix = Ix::checked(TOKEN, "alt:0", &f.mint, &f.dst, &f.payer, amount);
        corpus.add(MatrixCase{lookup:Some("source-table"),..MatrixCase::new(
            format!("Static mint cap with an ALT source, amount={amount}"),
            "The mint and amount are static: a missing source identity cannot hide a known mint overage.",
            vec![ix],amount>100).scope("mint")})?;
    }
    // 3 debit prefixes × 4 decoder boundaries × 2 cap modes × 2 amounts.
    for operation in ["transfer", "burn", "fee"] {
        for size in [511, 512, 513, 800] {
            for scope in ["mint", "source"] {
                for amount in [100u64, 101] {
                    let f = &corpus.fixture;
                    let program = if operation == "fee" {
                        TOKEN_2022
                    } else {
                        TOKEN
                    };
                    let mut ix = if operation == "burn" {
                        Ix::burn(program, &f.src, &f.mint, &f.payer, amount)
                    } else {
                        Ix::checked(program, &f.src, &f.mint, &f.dst, &f.payer, amount)
                    };
                    if operation == "fee" {
                        ix.data = vec![26, 1];
                        ix.data.extend(amount.to_le_bytes());
                        ix.data.push(6);
                        ix.data.extend([0; 8]);
                    }
                    ix.data.resize(size, 0);
                    let bad = amount > 100;
                    corpus.add(MatrixCase{
                        program_ids:vec![program],required:if bad {F_INTENT}else{&[]},
                        ..MatrixCase::new(format!("{operation} {size}-byte prefix with {scope} cap, amount={amount}"),
                            "Trailing bytes do not erase the declared checked debit prefix. 101 exceeds cap 100; exactly 100 proves no cap violation or execution safety.",
                            vec![ix],bad).scope(scope)
                    })?;
                }
            }
        }
    }
    // Unknown mint + source identity + aggregate debit.
    for amount in [100u64, 101] {
        for signed in [true, false] {
            for split in [false, true] {
                let f = &corpus.fixture;
                let source = if signed { &f.src } else { &f.other };
                let amounts = if split {
                    vec![50, amount - 50]
                } else {
                    vec![amount]
                };
                let instructions = amounts
                    .into_iter()
                    .map(|n| Ix::checked(TOKEN, source, "alt:0", &f.dst, &f.payer, n))
                    .collect();
                let bad = amount > 100 || !signed;
                corpus.add(MatrixCase{
                    lookup:Some("mint-table"),
                    ..MatrixCase::new(format!("ALT mint, source={}, amount={amount}, split={}",if signed {"signed"}else{"unapproved"},python_bool(split)),
                        "Unknown mint cannot excuse an unapproved source or a known cumulative source overage. A matching source at the limit still needs mint resolution.",
                        instructions,bad).scope("source")
                })?;
            }
        }
    }
    require(
        corpus.bad_id == 195 && corpus.unknown_id == 163 && corpus.rows.len() == 103,
        "regression matrix inventory mismatch",
    )?;
    Ok(corpus.rows)
}
