//! Run actual packaged CLI in a clean working directory and profile.
use super::{output_codes, require, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use hguet_core::sha256_hex;
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

fn interfaces(value: &str) -> Result<Vec<String>> {
    let mut names = value
        .lines()
        .skip(2)
        .map(|line| {
            line.split_once(':')
                .map(|(name, _)| name.trim().to_owned())
                .ok_or("malformed network interface inventory")
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    names.sort();
    Ok(names)
}

fn sensitive(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    name.ends_with("_PROXY")
        || ["HGUET_", "GH_", "GITHUB_TOKEN"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

pub(super) fn run(package: &Path, fixture: &Path, parent: Option<&str>) -> Result<()> {
    if let Some(parent) = parent {
        let namespace = fs::read_link("/proc/self/ns/net")?;
        require(
            namespace.to_string_lossy() != parent
                && interfaces(&fs::read_to_string("/proc/net/dev")?)? == ["lo"],
            "network isolation not established",
        )?;
        println!("PASS: distinct loopback-only network namespace {namespace:?}");
    }
    let exe = package
        .join(if cfg!(windows) { "hguet.exe" } else { "hguet" })
        .canonicalize()?;
    let info: Value = serde_json::from_slice(&fs::read(package.join("BUILD-INFO.json"))?)?;
    let version = info["package_version"]
        .as_str()
        .ok_or("missing package version")?;
    let tmp = tempfile::Builder::new().prefix("hguet-clean-").tempdir()?;
    let root = tmp.path();
    let fixture_bytes = fs::read(fixture)?;
    let raw = STANDARD.decode(std::str::from_utf8(&fixture_bytes)?.trim())?;
    fs::write(root.join("transaction.base64"), fixture_bytes)?;
    fs::write(root.join("malformed"), b"not a Solana transaction")?;
    let run = |args: &[&str], codes: &[i32]| {
        let mut cmd = Command::new(&exe);
        cmd.current_dir(root).args(args);
        for (key, _) in std::env::vars_os() {
            if sensitive(&key.to_string_lossy()) {
                cmd.env_remove(key);
            }
        }
        for key in [
            "HOME",
            "USERPROFILE",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "APPDATA",
            "LOCALAPPDATA",
        ] {
            cmd.env(key, root);
        }
        output_codes(&mut cmd, codes, Duration::from_secs(30))
    };
    let parse = |args: &[&str]| -> Result<Value> { Ok(serde_json::from_slice(&run(args, &[0])?)?) };
    let help = String::from_utf8(run(&["--help"], &[0])?)?;
    require(
        !help.to_lowercase().contains("hguet cloud"),
        "retired command advertised",
    )?;
    let config = parse(&["config", "show", "--json"])?;
    require(
        config["edition"] == "community"
            && config["local_mode"]["network_access"] == false
            && config["rpc"]["explicit_endpoint_required"] == true
            && config.get("cloud").is_none(),
        "local-only configuration mismatch",
    )?;
    run(&["cloud", "hello"], &[40])?;
    require(
        String::from_utf8(run(&["--version"], &[0])?)?.trim()
            == format!("hguet {version} (unreleased candidate)"),
        "CLI/package version mismatch",
    )?;
    for args in [&["demo", "--json"][..], &["lab", "payment", "--json"][..]] {
        let value = parse(args)?;
        require(
            value.as_object().is_some_and(|o| !o.is_empty())
                || value.as_array().is_some_and(|a| !a.is_empty()),
            "empty demo/lab output",
        )?;
    }
    let report = parse(&[
        "report",
        "transaction.base64",
        "--offline",
        "--encoding",
        "base64",
    ])?;
    require(
        report["signing_authorization"] == "NOT_AUTHORIZED"
            && report["execution_proven"] == false
            && report["schema_version"] == 2
            && report["transaction_sha256"] == sha256_hex(&raw),
        "report identity/refusal contract mismatch",
    )?;
    let diff = parse(&[
        "diff",
        "transaction.base64",
        "transaction.base64",
        "--offline",
        "--encoding",
        "base64",
    ])?;
    require(
        diff["signing_authorization"] == "NOT_AUTHORIZED"
            && diff["relation"] == "IDENTICAL_TRANSACTION_BYTES",
        "diff contract mismatch",
    )?;
    let html = String::from_utf8(run(
        &[
            "report",
            "transaction.base64",
            "--offline",
            "--encoding",
            "base64",
            "--html",
        ],
        &[0],
    )?)?;
    require(
        html.starts_with("<!doctype html>") && html.contains("NOT_AUTHORIZED"),
        "HTML contract mismatch",
    )?;
    run(&["report", "malformed", "--offline"], &[40])?;
    run(
        &[
            "check",
            "transaction.base64",
            "--mode",
            "local",
            "--network",
            "devnet",
            "--encoding",
            "base64",
        ],
        &[20, 30],
    )?;
    println!("PASS: packaged CLI help/version/demo/lab/report/diff/HTML/malformed/refusal");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolation_inventory() {
        assert_eq!(interfaces("header\nheader\n lo: 0\n").unwrap(), ["lo"]);
        assert_eq!(
            interfaces("header\nheader\n eth0: 0\n lo: 0\n").unwrap(),
            ["eth0", "lo"]
        );
        assert!(interfaces("header\nheader\nbroken").is_err());
    }

    #[test]
    fn strip_credentials_and_proxy_variables() {
        for name in [
            "HTTPS_PROXY",
            "http_proxy",
            "GH_TOKEN",
            "HGUET_TEST",
            "github_token",
        ] {
            assert!(sensitive(name));
        }
        assert!(!sensitive("PATH"));
    }
}
