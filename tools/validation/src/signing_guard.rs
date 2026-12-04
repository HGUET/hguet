//! Source tripwire for key custody, signing, broadcast and signer networking.
//! Not a semantic proof: actual OS isolation and runtime tests remain required.
use crate::{require, Result};
use regex::Regex;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const PACKAGES: &str = r#"(?m)^name = "(solana-[a-z0-9-]+|anchor-[a-z0-9-]+|spl-[a-z0-9-]+|bip39|tiny-bip39|slip10|ed25519-dalek-bip32|keyring|rpassword|secp256k1|k256|web3|ethers[a-z-]*)"$"#;
const SIGNER_DEPS: [&str; 6] = [
    "hguet-core",
    "hguet-rpc",
    "serde",
    "serde_json",
    "base64",
    "bs58",
];
const DENIED: [(&str, &str); 7] = [
    (r"\bSigningKey\b", "ed25519 signing key"),
    (r"\bKeypair\b", "keypair"),
    (r"\bed25519_dalek::Signer\b", "ed25519 Signer trait"),
    (r"\.sign\(", "signing call"),
    (
        r"\bsign_message\b|\bsign_transaction\b|\bpartial_sign\b",
        "signing API",
    ),
    (
        r"send_?[Tt]ransaction|sendRawTransaction|sendBundle|requestAirdrop",
        "broadcast API",
    ),
    (
        r"from_secret|secret_key|private_key|SecretKey|seed_phrase|mnemonic",
        "secret material",
    ),
];
const RPC: [&str; 4] = [
    "getMultipleAccounts",
    "getGenesisHash",
    "getTransaction",
    "simulateTransaction",
];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        require(!kind.is_symlink(), "symlink in production source")?;
        if kind.is_dir() {
            sources(&entry.path(), out)?;
        } else if kind.is_file() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_str().ok_or("non-UTF8 filename")?;
            if name.ends_with(".rs") && name != "tests.rs" && !name.ends_with("_tests.rs") {
                out.push(path);
            }
        }
    }
    Ok(())
}

fn strip_test_items(text: &str) -> String {
    let mut lines = text.lines();
    let mut out = Vec::new();
    while let Some(line) = lines.next() {
        if line.trim().starts_with("#[cfg(test)]") {
            let mut depth = 0i64;
            let mut seen = false;
            for body in lines.by_ref() {
                let opens = body.bytes().filter(|&b| b == b'{').count();
                let closes = body.bytes().filter(|&b| b == b'}').count();
                depth += opens as i64 - closes as i64;
                seen |= opens > 0;
                if (!seen && body.trim_end().ends_with(';')) || (seen && depth <= 0) {
                    break;
                }
            }
        } else {
            out.push(line);
        }
    }
    out.join("\n")
}

struct Scanner {
    denied: Vec<(Regex, &'static str)>,
    block_comment: Regex,
    line_comment: Regex,
    signer_network: Regex,
    rpc_method: Regex,
}

impl Scanner {
    fn new() -> Result<Self> {
        let denied = DENIED
            .iter()
            .map(|(pattern, label)| Ok((Regex::new(pattern)?, *label)))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            denied,
            block_comment: Regex::new(r"(?s)/\*.*?\*/")?,
            line_comment: Regex::new(r"(?m)//.*$")?,
            signer_network: Regex::new(r"std::net|TcpStream|UdpSocket|\bureq\b|reqwest|hyper")?,
            rpc_method: Regex::new(r#""method"\s*:\s*"([A-Za-z]+)""#)?,
        })
    }

    fn scan(&self, source: &str, signer: bool, rpc: bool) -> Vec<String> {
        let stripped = strip_test_items(source);
        let no_blocks = self.block_comment.replace_all(&stripped, "");
        let code = self.line_comment.replace_all(&no_blocks, "");
        let mut problems = Vec::new();
        for (regex, label) in &self.denied {
            for found in regex.find_iter(&code) {
                problems.push(format!("{label} ({})", found.as_str()));
            }
        }
        if signer && self.signer_network.is_match(&code) {
            problems.push("network API referenced from signer crate".into());
        }
        if rpc {
            for found in self.rpc_method.captures_iter(&code) {
                let method = &found[1];
                if !RPC.contains(&method) {
                    problems.push(format!("unapproved JSON-RPC method {method}"));
                }
            }
        }
        problems
    }
}

fn signer_dependencies(manifest: &str) -> Result<BTreeSet<String>> {
    let section = Regex::new(r"(?ms)^\[dependencies\]\s*\n(.*?)(?:\n\[|\z)")?;
    let fields = Regex::new(r"(?m)^([A-Za-z0-9_-]+)\s*=")?;
    let captures = section
        .captures(manifest)
        .ok_or("missing signer dependency table")?;
    Ok(fields
        .captures_iter(&captures[1])
        .map(|m| m[1].to_owned())
        .collect())
}

pub(super) fn run(root: &Path) -> Result<()> {
    let root = root.canonicalize()?;
    let mut problems = Vec::new();
    let lock = fs::read_to_string(root.join("Cargo.lock"))?;
    for found in Regex::new(PACKAGES)?.captures_iter(&lock) {
        problems.push(format!("denied package in Cargo.lock: {}", &found[1]));
    }
    let manifest = fs::read_to_string(root.join("crates/hguet-signer/Cargo.toml"))?;
    let dependencies = signer_dependencies(&manifest)?;
    let expected = SIGNER_DEPS
        .map(str::to_owned)
        .into_iter()
        .collect::<BTreeSet<_>>();
    if dependencies != expected {
        problems.push(format!(
            "hguet-signer dependency set changed: {:?}",
            dependencies
                .symmetric_difference(&expected)
                .collect::<Vec<_>>()
        ));
    }
    let scanner = Scanner::new()?;
    let mut paths = Vec::new();
    for entry in fs::read_dir(root.join("crates"))? {
        let src = entry?.path().join("src");
        if src.is_dir() {
            sources(&src, &mut paths)?;
        }
    }
    paths.sort();
    require(
        paths.len() >= 10,
        "scanner found suspiciously few source files",
    )?;
    for path in &paths {
        let rel = path.strip_prefix(&root)?;
        let in_crate = |name| rel.components().any(|p| p.as_os_str() == name);
        for problem in scanner.scan(
            &fs::read_to_string(path)?,
            in_crate("hguet-signer"),
            in_crate("hguet-rpc"),
        ) {
            problems.push(format!("{}: {problem}", rel.display()));
        }
    }
    if !problems.is_empty() {
        return Err(format!(
            "FAIL: signing/custody/broadcast/network source tripwire:\n{}",
            problems.join("\n")
        )
        .into());
    }
    println!(
        "PASS: no denied signing/custody/broadcast or network pattern in {} production sources",
        paths.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actual_repository() -> Result<()> {
        run(&crate::root())
    }

    #[test]
    fn denied_patterns_and_test_only_code() -> Result<()> {
        let scan = Scanner::new()?;
        for source in [
            "let k = SigningKey::new();",
            "Keypair::new();",
            "ed25519_dalek::Signer",
            "k.sign(data);",
            "sign_transaction();",
            "sendTransaction",
            "requestAirdrop",
            "private_key",
        ] {
            assert!(!scan.scan(source, false, false).is_empty(), "{source}");
        }
        assert!(scan.scan("// SigningKey\n#[cfg(test)]\nmod tests {\nfn t() { Keypair::new(); }\n}\nfn verify() {}",false,false).is_empty());
        assert!(!scan
            .scan(
                "#[cfg(test)]\nmod test;\nfn sign_message() {}",
                false,
                false
            )
            .is_empty());
        Ok(())
    }

    #[test]
    fn rpc_and_signer_network() -> Result<()> {
        let scan = Scanner::new()?;
        assert!(scan
            .scan(r#"json!({"method":"getGenesisHash"})"#, false, true)
            .is_empty());
        assert!(!scan
            .scan(r#"json!({"method":"unknownMethod"})"#, false, true)
            .is_empty());
        assert!(!scan
            .scan("use std::net::TcpStream;", true, false)
            .is_empty());
        assert!(scan
            .scan("use std::net::TcpStream;", false, false)
            .is_empty());
        Ok(())
    }

    #[test]
    fn exact_dependency_allowlist_and_denials() -> Result<()> {
        let deps = signer_dependencies(
            "[dependencies]\nserde = \"1\"\nbase64 = \"1\"\n[dev-dependencies]\nfoo = \"1\"",
        )?;
        assert_eq!(
            deps,
            ["base64".to_owned(), "serde".to_owned()]
                .into_iter()
                .collect()
        );
        let packages = Regex::new(PACKAGES)?;
        assert!(packages.is_match("name = \"solana-sdk\""));
        assert!(!packages.is_match("name = \"hguet-core\""));
        Ok(())
    }
}
