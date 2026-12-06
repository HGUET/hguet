//! Independent, deterministic, synthetic fixture construction.
//! Preserves the original corpus's encounter-order account classification and
//! deliberately malformed wire capability. Only SDK test keys, never production keys.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;

pub(crate) type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub(crate) const SYSTEM: &str = "11111111111111111111111111111111";
pub(crate) const TOKEN: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
pub(crate) const TOKEN_2022: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
pub(crate) const COMPUTE: &str = "ComputeBudget111111111111111111111111111111";
pub(crate) const MEMO: &str = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";

pub(crate) fn require(ok: bool, message: impl Into<String>) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(message.into().into())
    }
}

pub(crate) fn hash(raw: &[u8]) -> String {
    format!("{:x}", Sha256::digest(raw))
}

fn derive(domain: &str, label: &str) -> [u8; 32] {
    Sha256::digest(format!("{domain}{label}").as_bytes()).into()
}

fn keypair(label: &str) -> Keypair {
    Keypair::new_from_array(derive("hguet-bench-test-only-seed:", label))
}

pub(crate) fn signer(label: &str) -> String {
    keypair(label).pubkey().to_string()
}

pub(crate) fn plain(label: &str) -> String {
    Address::new_from_array(derive("hguet-bench-account:", label)).to_string()
}

pub(crate) fn address_bytes(value: &str) -> Result<[u8; 32]> {
    Ok(value.parse::<Address>()?.to_bytes())
}

fn shortvec(mut n: usize, out: &mut Vec<u8>) -> Result<()> {
    require(n <= usize::from(u16::MAX), "shortvec overflow")?;
    loop {
        let low = (n & 127) as u8;
        n >>= 7;
        out.push(if n == 0 { low } else { low | 128 });
        if n == 0 {
            return Ok(());
        }
    }
}

#[derive(Clone)]
pub(crate) struct Ix {
    pub program: String,
    pub accounts: Vec<(String, bool, bool)>,
    pub data: Vec<u8>,
}

impl Ix {
    pub(crate) fn new(program: &str, accounts: &[(&str, bool, bool)], data: Vec<u8>) -> Self {
        Self {
            program: program.into(),
            accounts: accounts
                .iter()
                .map(|(k, s, w)| (String::from(*k), *s, *w))
                .collect(),
            data,
        }
    }

    pub(crate) fn transfer(src: &str, dst: &str, amount: u64) -> Self {
        let mut data = 2u32.to_le_bytes().to_vec();
        data.extend(amount.to_le_bytes());
        Self::new(SYSTEM, &[(src, true, true), (dst, false, true)], data)
    }

    pub(crate) fn checked(
        program: &str,
        src: &str,
        mint: &str,
        dst: &str,
        authority: &str,
        amount: u64,
    ) -> Self {
        let mut data = vec![12];
        data.extend(amount.to_le_bytes());
        data.push(6);
        Self::new(
            program,
            &[
                (src, false, true),
                (mint, false, false),
                (dst, false, true),
                (authority, true, false),
            ],
            data,
        )
    }

    pub(crate) fn burn(program: &str, src: &str, mint: &str, authority: &str, amount: u64) -> Self {
        let mut data = vec![15];
        data.extend(amount.to_le_bytes());
        data.push(6);
        Self::new(
            program,
            &[
                (src, false, true),
                (mint, false, true),
                (authority, true, false),
            ],
            data,
        )
    }

    pub(crate) fn compute(units: u32) -> Self {
        let mut data = vec![2];
        data.extend(units.to_le_bytes());
        Self::new(COMPUTE, &[], data)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Unsigned,
    Valid,
    Invalid,
    Partial,
}

pub(crate) struct Lookup {
    pub label: String,
    pub writable: Vec<u8>,
    pub readonly: Vec<u8>,
}

#[derive(Clone, Copy)]
pub(crate) struct Resources {
    pub priority: Option<u64>,
    pub compute: Option<u32>,
    pub loaded: Option<u32>,
    pub heap: Option<u32>,
}

impl Default for Resources {
    fn default() -> Self {
        Self {
            priority: None,
            compute: Some(200_000),
            loaded: Some(65_536),
            heap: None,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Layout<'a> {
    Legacy,
    V0(&'a [Lookup]),
    V1(Resources),
}

fn classify(instructions: &[Ix], payer: &str) -> Result<(Vec<String>, [u8; 3])> {
    let mut keys = vec![(payer.to_owned(), true, true)];
    for ix in instructions {
        for (key, s, w) in ix
            .accounts
            .iter()
            .cloned()
            .chain([(ix.program.clone(), false, false)])
        {
            if key.starts_with("alt:") {
                continue;
            }
            if let Some((_, a, b)) = keys.iter_mut().find(|(k, _, _)| *k == key) {
                *a |= s;
                *b |= w;
            } else {
                keys.push((key, s, w));
            }
        }
    }
    let mut result = Vec::new();
    let mut counts = [0usize; 4];
    for (i, (s, w)) in [(true, true), (true, false), (false, true), (false, false)]
        .into_iter()
        .enumerate()
    {
        for (key, signer, writable) in &keys {
            if (*signer, *writable) == (s, w) {
                result.push(key.clone());
                counts[i] += 1;
            }
        }
    }
    require(result.len() <= 256, "static account overflow")?;
    Ok((
        result,
        [
            u8::try_from(counts[0] + counts[1])?,
            u8::try_from(counts[1])?,
            u8::try_from(counts[3])?,
        ],
    ))
}

fn index(keys: &[String], key: &str) -> Result<u8> {
    if let Some(offset) = key.strip_prefix("alt:") {
        return Ok(u8::try_from(
            keys.len()
                .checked_add(offset.parse::<usize>()?)
                .ok_or("lookup index overflow")?,
        )?);
    }
    Ok(u8::try_from(
        keys.iter()
            .position(|k| k == key)
            .ok_or("unknown account")?,
    )?)
}

pub(crate) struct Wire {
    pub raw: Vec<u8>,
    pub message: Vec<u8>,
}

pub(crate) fn build(
    ixs: &[Ix],
    payer: &str,
    blockhash: &str,
    labels: &[&str],
    mode: Mode,
    layout: Layout<'_>,
) -> Result<Wire> {
    let (keys, header) = classify(ixs, payer)?;
    let v1 = matches!(layout, Layout::V1(_));
    let block = derive("hguet-bench-blockhash:", blockhash);
    let mut msg = Vec::new();
    match layout {
        Layout::V1(resources) => {
            let mut mask = 0u32;
            let mut values = Vec::new();
            if let Some(v) = resources.priority {
                mask |= 3;
                values.extend(v.to_le_bytes());
            }
            for (bit, value) in [
                (4, resources.compute),
                (8, resources.loaded),
                (16, resources.heap),
            ] {
                if let Some(v) = value {
                    mask |= bit;
                    values.extend(v.to_le_bytes());
                }
            }
            msg.push(0x81);
            msg.extend(header);
            msg.extend(mask.to_le_bytes());
            msg.extend(block);
            msg.extend([u8::try_from(ixs.len())?, u8::try_from(keys.len())?]);
            for key in &keys {
                msg.extend(address_bytes(key)?);
            }
            msg.extend(values);
            let mut payloads = Vec::new();
            for ix in ixs {
                msg.extend([index(&keys, &ix.program)?, u8::try_from(ix.accounts.len())?]);
                msg.extend(u16::try_from(ix.data.len())?.to_le_bytes());
                for (key, _, _) in &ix.accounts {
                    payloads.push(index(&keys, key)?);
                }
                payloads.extend(&ix.data);
            }
            msg.extend(payloads);
        }
        Layout::Legacy | Layout::V0(_) => {
            if matches!(layout, Layout::V0(_)) {
                msg.push(0x80);
            }
            msg.extend(header);
            shortvec(keys.len(), &mut msg)?;
            for key in &keys {
                msg.extend(address_bytes(key)?);
            }
            msg.extend(block);
            shortvec(ixs.len(), &mut msg)?;
            for ix in ixs {
                msg.push(index(&keys, &ix.program)?);
                shortvec(ix.accounts.len(), &mut msg)?;
                for (key, _, _) in &ix.accounts {
                    msg.push(index(&keys, key)?);
                }
                shortvec(ix.data.len(), &mut msg)?;
                msg.extend(&ix.data);
            }
            if let Layout::V0(tables) = layout {
                shortvec(tables.len(), &mut msg)?;
                for table in tables {
                    msg.extend(derive(
                        "hguet-bench-account:",
                        &format!("alt-table:{}", table.label),
                    ));
                    shortvec(table.writable.len(), &mut msg)?;
                    msg.extend(&table.writable);
                    shortvec(table.readonly.len(), &mut msg)?;
                    msg.extend(&table.readonly);
                }
            }
        }
    }
    let mut signatures = Vec::new();
    for (i, key) in keys.iter().take(usize::from(header[0])).enumerate() {
        let label = labels.iter().find(|&&label| signer(label) == *key);
        if mode == Mode::Invalid && i == 0 {
            signatures.extend([7; 64]);
        } else if let Some(label) =
            label.filter(|_| mode == Mode::Valid || (!v1 && mode == Mode::Partial && i == 0))
        {
            signatures.extend(keypair(label).sign_message(&msg).as_ref());
        } else {
            signatures.extend([0; 64]);
        }
    }
    let mut raw = Vec::new();
    if v1 {
        raw.extend(&msg);
        raw.extend(signatures);
    } else {
        shortvec(usize::from(header[0]), &mut raw)?;
        raw.extend(signatures);
        raw.extend(&msg);
    }
    Ok(Wire { raw, message: msg })
}

// JSON order is part of the old signed byte identity. Encode field sequences
// explicitly; do not rely on the serde map ordering or sign normalized JSON.
fn ordered(fields: &[(&str, Value)]) -> Result<String> {
    let parts = fields
        .iter()
        .map(|(key, value)| {
            Ok(format!(
                "{}:{}",
                serde_json::to_string(key)?,
                serde_json::to_string(value)?
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(format!("{{{}}}", parts.join(",")))
}

pub(crate) struct Intent<'a> {
    pub network: &'a str,
    pub id: &'a str,
    pub not_before: u64,
    pub expires: u64,
    pub programs: Vec<&'a str>,
    pub cap: &'a str,
    pub token_caps: Option<Vec<(&'a str, &'a str)>>,
    pub source_caps: Option<Vec<(&'a str, &'a str, &'a str, &'a str)>>,
}

pub(crate) fn intent(
    message: &[u8],
    spec: &Intent<'_>,
    issuer: &str,
    tamper: bool,
) -> Result<Value> {
    let mut body = ordered(&[
        ("schema_version", json!(1)),
        ("kind", json!("hguet_payment_intent")),
        ("intent_id", json!(spec.id)),
        ("network", json!(spec.network)),
        ("message_sha256", json!(hash(message))),
        ("not_before_unix", json!(spec.not_before)),
        ("expires_at_unix", json!(spec.expires)),
        ("allowed_program_ids", json!(spec.programs)),
        ("max_spend_lamports", json!(spec.cap)),
    ])?;
    body.pop();
    if let Some(caps) = &spec.token_caps {
        let values = caps
            .iter()
            .map(|(mint, raw)| ordered(&[("mint", json!(mint)), ("max_debit_raw", json!(raw))]))
            .collect::<Result<Vec<_>>>()?;
        body.push_str(&format!(",\"token_spend_limits\":[{}]", values.join(",")));
    }
    if let Some(caps) = &spec.source_caps {
        let values = caps
            .iter()
            .map(|(mint, source, authority, raw)| {
                ordered(&[
                    ("mint", json!(mint)),
                    ("source_token_account", json!(source)),
                    ("authority", json!(authority)),
                    ("max_debit_raw", json!(raw)),
                ])
            })
            .collect::<Result<Vec<_>>>()?;
        body.push_str(&format!(",\"token_source_limits\":[{}]", values.join(",")));
    }
    body.push('}');
    let key = keypair(issuer);
    let signed = [b"HGUET-PAYMENT-INTENT\0".as_slice(), body.as_bytes()].concat();
    let signature = key.sign_message(&signed);
    if tamper {
        body = body.replacen("\"max_spend_lamports\":\"", "\"max_spend_lamports\":\"9", 1);
    }
    Ok(
        json!({"payload_b64":STANDARD.encode(body),"signer_pubkey_b58":key.pubkey().to_string(),"signature_b58":signature.to_string()}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_transaction::versioned::VersionedTransaction;
    #[test]
    fn v1_layout_and_signed_sdk_roundtrip() -> Result<()> {
        let payer = signer("signer:payer");
        let dst = plain("dest:alice");
        let ix = Ix::transfer(&payer, &dst, 1234);
        let wire = build(
            std::slice::from_ref(&ix),
            &payer,
            "blockhash",
            &["signer:payer"],
            Mode::Valid,
            Layout::V1(Resources {
                priority: Some(7),
                ..Resources::default()
            }),
        )?;
        assert_eq!(&wire.message[..4], &[0x81, 1, 0, 1]);
        assert_eq!(&wire.message[4..8], &15u32.to_le_bytes());
        assert_eq!(&wire.message[40..42], &[1, 3]);
        assert_eq!(&wire.message[42..74], &address_bytes(&payer)?);
        assert_eq!(&wire.message[138..146], &7u64.to_le_bytes());
        assert_eq!(&wire.message[146..150], &200_000u32.to_le_bytes());
        assert_eq!(
            &wire.message[wire.message.len() - 8..],
            &1234u64.to_le_bytes()
        );
        assert_eq!(&wire.raw[..wire.message.len()], &wire.message);
        let tx: VersionedTransaction = wincode::deserialize(&wire.raw)?;
        tx.verify_and_hash_message()?;
        assert_eq!(wincode::serialize(&tx)?, wire.raw);
        let unsigned = build(
            &[ix],
            &payer,
            "blockhash",
            &[],
            Mode::Unsigned,
            Layout::V1(Resources {
                priority: None,
                compute: None,
                loaded: None,
                heap: None,
            }),
        )?;
        assert_eq!(&unsigned.message[4..8], &[0; 4]);
        assert_eq!(&unsigned.raw[unsigned.raw.len() - 64..], &[0; 64]);
        Ok(())
    }

    #[test]
    fn invalid_and_partial_signature_modes_and_lookup_indices() -> Result<()> {
        let payer = signer("signer:payer");
        let second = signer("signer:second");
        let ix = Ix::new(
            SYSTEM,
            &[
                (&payer, true, true),
                (&second, true, false),
                ("alt:0", false, true),
            ],
            vec![1],
        );
        let lookup = [Lookup {
            label: "tbl1".into(),
            writable: vec![0],
            readonly: vec![],
        }];
        let partial = build(
            std::slice::from_ref(&ix),
            &payer,
            "bh1",
            &["signer:payer", "signer:second"],
            Mode::Partial,
            Layout::V0(&lookup),
        )?;
        assert_eq!(partial.raw[0], 2);
        assert_ne!(&partial.raw[1..65], &[0; 64]);
        assert_eq!(&partial.raw[65..129], &[0; 64]);
        assert_eq!(partial.message[0], 0x80);
        let invalid = build(
            &[ix],
            &payer,
            "bh1",
            &[],
            Mode::Invalid,
            Layout::V0(&lookup),
        )?;
        assert_eq!(&invalid.raw[1..65], &[7; 64]);
        assert_eq!(partial.message, invalid.message);
        Ok(())
    }
    #[test]
    fn rfc8032_and_base58_reference_vectors() -> Result<()> {
        fn hex(s: &str) -> Result<Vec<u8>> {
            (0..s.len())
                .step_by(2)
                .map(|i| Ok(u8::from_str_radix(&s[i..i + 2], 16)?))
                .collect()
        }
        let seed: [u8; 32] =
            hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")?
                .try_into()
                .map_err(|_| "seed length")?;
        let key = Keypair::new_from_array(seed);
        assert_eq!(
            key.pubkey().as_ref(),
            hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")?
        );
        assert_eq!(key.sign_message(b"").as_ref(),hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")?);
        let mut leading = [0u8; 32];
        leading[2..5].copy_from_slice(b"abc");
        for raw in [[0; 32], leading, std::array::from_fn(|i| i as u8)] {
            assert_eq!(
                address_bytes(&Address::new_from_array(raw).to_string())?,
                raw
            );
        }
        assert_eq!(Address::new_from_array([0; 32]).to_string(), SYSTEM);
        Ok(())
    }
}
