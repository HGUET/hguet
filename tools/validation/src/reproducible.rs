//! Build two independent exports of committed source. Development-only.
use crate::{require, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

fn command(root: &Path, program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .current_dir(root)
        .output()?;
    require(
        output.status.success(),
        format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ),
    )?;
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn digest(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn save(path: &Path, value: &Value) -> Result<()> {
    let mut data = serde_json::to_vec_pretty(value)?;
    data.push(b'\n');
    fs::write(path, data)?;
    Ok(())
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Result<Self> {
        let parent = std::env::temp_dir();
        for n in 0..100 {
            let path = parent.join(format!("hguet-repro-{}-{n}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err("cannot allocate unique build directory".into())
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn home(name: &str, default: &str) -> Result<PathBuf> {
    if let Some(value) = std::env::var_os(name) {
        return Ok(std::path::absolute(value)?);
    }
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .ok_or("missing home")?;
    Ok(PathBuf::from(home).join(default))
}

// Windows rustc accepts either separator; strip the extended path prefix
// from canonicalized paths before mapping and invoking Git/MSVC.
fn ordinary(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(p) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{p}"));
        }
        if let Some(p) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(p);
        }
    }
    path.to_owned()
}

fn mappings(
    source: &Path,
    target: &Path,
    cargo: &Path,
    rustup: &Path,
) -> Vec<(PathBuf, &'static str)> {
    vec![
        (ordinary(source), "/hguet"),
        (ordinary(target), "/target"),
        (ordinary(cargo), "/cargo"),
        (ordinary(rustup), "/rustup"),
    ]
}

fn rust_flags(maps: &[(PathBuf, &str)], windows: bool) -> Vec<String> {
    let mut flags = Vec::new();
    for (path, dest) in maps {
        let value = path.to_string_lossy();
        flags.push(format!("--remap-path-prefix={value}={dest}"));
        if windows {
            let alternate = value.replace('\\', "/");
            if alternate != value {
                flags.push(format!("--remap-path-prefix={alternate}={dest}"));
            }
        }
    }
    if windows {
        flags.extend(
            [
                "-Clink-arg=/Brepro",
                "-Clink-arg=/PDBALTPATH:%_PDB%",
                "-Ctarget-feature=+crt-static",
            ]
            .map(str::to_owned),
        );
    }
    flags
}

fn build(source: &Path, target: &Path, epoch: &str) -> Result<String> {
    let maps = mappings(
        source,
        target,
        &home("CARGO_HOME", ".cargo")?,
        &home("RUSTUP_HOME", ".rustup")?,
    );
    let flags = rust_flags(&maps, cfg!(windows));
    let mut cmd = Command::new("cargo");
    cmd.args(["build", "--release", "--locked", "-p", "hguet"])
        .current_dir(source)
        .env("CARGO_INCREMENTAL", "0")
        .env("SOURCE_DATE_EPOCH", epoch)
        .env("CARGO_TARGET_DIR", target)
        .env("CARGO_ENCODED_RUSTFLAGS", flags.join("\x1f"))
        .env_remove("RUSTFLAGS");
    if cfg!(target_os = "linux") {
        let mut cflags = std::env::var("CFLAGS").unwrap_or_default();
        for (path, dest) in maps.iter().take(3) {
            let flag = format!("-ffile-prefix-map={}={dest}", path.display());
            cflags.push(' ');
            if flag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&b))
            {
                cflags.push_str(&flag);
            } else {
                cflags.push_str(&format!("'{}'", flag.replace('\'', "'\\''")));
            }
        }
        cmd.env("CFLAGS", cflags);
    }
    require(cmd.status()?.success(), "release build failed")?;
    digest(&target.join("release").join(binary_name()))
}

fn binary_name() -> &'static str {
    if cfg!(windows) {
        "hguet.exe"
    } else {
        "hguet"
    }
}

fn export(root: &Path, destination: &Path, commit: &str) -> Result<()> {
    let archive = destination.with_extension("tar");
    let status = Command::new("git")
        .args(["archive", "--format=tar", "-o"])
        .arg(&archive)
        .arg(commit)
        .current_dir(root)
        .status()?;
    require(status.success(), "git archive failed")?;
    fs::create_dir(destination)?;
    require(
        Command::new("tar")
            .arg("-xf")
            .arg(&archive)
            .arg("-C")
            .arg(destination)
            .status()?
            .success(),
        "source export failed",
    )?;
    fs::remove_file(archive)?;
    Ok(())
}

fn toolchain(root: &Path) -> Result<Value> {
    Ok(
        json!({"rustc":command(root,"rustc",&["-Vv"])?.replace("\r\n","\n").replace('\n',"; "),"cargo":command(root,"cargo",&["-V"])?}),
    )
}

fn product_version(root: &Path) -> Result<String> {
    let metadata: Value = serde_json::from_str(&command(
        root,
        "cargo",
        &["metadata", "--locked", "--no-deps", "--format-version", "1"],
    )?)?;
    let packages = metadata["packages"].as_array().ok_or("missing packages")?;
    let items = packages
        .iter()
        .filter(|p| p["name"] == "hguet")
        .collect::<Vec<_>>();
    require(items.len() == 1, "unexpected product inventory")?;
    Ok(items[0]["version"]
        .as_str()
        .ok_or("missing version")?
        .to_owned())
}

fn strings(data: &[u8]) -> BTreeSet<String> {
    data.split(|b| !(32..=126).contains(b))
        .filter(|s| s.len() >= 8)
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

fn difference(a: &[u8], b: &[u8]) -> Value {
    let mut offsets = Vec::new();
    let mut count = 0usize;
    for (i, (x, y)) in a.iter().zip(b).enumerate() {
        if x != y {
            count += 1;
            if offsets.len() < 64 {
                offsets.push(i);
            }
        }
    }
    let sa = strings(a);
    let sb = strings(b);
    json!({"binary":binary_name(),"sizes":[a.len(),b.len()],"first_differing_offsets":offsets,
        "same_offset_different_bytes":count,"first_only_strings":sa.difference(&sb).take(200).collect::<Vec<_>>(),
        "second_only_strings":sb.difference(&sa).take(200).collect::<Vec<_>>(),
        "first_build_path_strings":sa.iter().filter(|s|s.contains("hguet-repro-")).take(200).collect::<Vec<_>>(),
        "second_build_path_strings":sb.iter().filter(|s|s.contains("hguet-repro-")).take(200).collect::<Vec<_>>()})
}

fn mismatch(
    root: &Path,
    out: &Path,
    a: &Path,
    b: &Path,
    hashes: (&str, &str),
    commit: &str,
) -> Result<()> {
    let dir = out.join("repro-failure");
    fs::create_dir(&dir)?;
    let row = difference(&fs::read(a)?, &fs::read(b)?);
    let name = binary_name();
    save(
        &dir.join("diagnostics.json"),
        &json!({"status":"FAIL","source":commit,"toolchain":toolchain(root)?,"first":{(name):hashes.0},"second":{(name):hashes.1},"differences":[row]}),
    )?;
    fs::copy(a, dir.join(format!("A-{name}.unverified")))?;
    fs::copy(b, dir.join(format!("B-{name}.unverified")))?;
    Ok(())
}

pub(super) fn run(root: &Path, out: &Path) -> Result<()> {
    let root = ordinary(&root.canonicalize()?);
    require(!out.exists(), "output path must be new")?;
    let commit = command(&root, "git", &["rev-parse", "HEAD"])?;
    require(
        commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid commit",
    )?;
    require(
        command(
            &root,
            "git",
            &["status", "--porcelain", "--untracked-files=no"],
        )?
        .is_empty(),
        "tracked source is dirty",
    )?;
    let epoch = command(&root, "git", &["show", "-s", "--format=%ct", &commit])?;
    require(epoch.parse::<u64>().is_ok(), "invalid commit time")?;
    let lock = digest(&root.join("Cargo.lock"))?;
    fs::create_dir_all(out)?;
    let scratch = Scratch::new()?;
    let a = scratch.0.join("a");
    let b = scratch.0.join("bb");
    fs::create_dir(&a)?;
    fs::create_dir(&b)?;
    let a = a.join("src");
    let b = b.join("other-path");
    export(&root, &a, &commit)?;
    export(&root, &b, &commit)?;
    require(
        digest(&a.join("Cargo.lock"))? == lock && digest(&b.join("Cargo.lock"))? == lock,
        "exported lock mismatch",
    )?;
    let t1 = scratch.0.join("t1");
    let t2 = scratch.0.join("t2");
    let first = build(&a, &t1, &epoch)?;
    let second = build(&b, &t2, &epoch)?;
    let name = binary_name();
    let left = t1.join("release").join(name);
    let right = t2.join("release").join(name);
    if first != second {
        mismatch(&root, out, &left, &right, (&first, &second), &commit)?;
        return Err("builds differ; diagnostic binaries are unverified".into());
    }
    require(
        command(&root, "git", &["rev-parse", "HEAD"])? == commit
            && command(
                &root,
                "git",
                &["status", "--porcelain", "--untracked-files=no"],
            )?
            .is_empty(),
        "source changed during build",
    )?;
    require(
        digest(&root.join("Cargo.lock"))? == lock
            && digest(&a.join("Cargo.lock"))? == lock
            && digest(&b.join("Cargo.lock"))? == lock,
        "lock changed during build",
    )?;
    let dist = out.join("dist");
    fs::create_dir(&dist)?;
    fs::copy(left, dist.join(name))?;
    require(
        digest(&dist.join(name))? == first,
        "copied binary hash mismatch",
    )?;
    fs::write(dist.join("SHA256SUMS"), format!("{first}  {name}\n"))?;
    save(
        &dist.join("BUILD-INFO.json"),
        &json!({"commit":commit,"package_version":product_version(&root)?,
        "release_status":"unreleased-candidate","platform":if cfg!(windows) {"win32"}else{"linux"},"unsigned":true,
        "block_only":true,"reproduced":true,"lock_sha256":lock,"toolchain":toolchain(&root)?}),
    )?;
    println!("PASS: two builds from different directories are bit-identical\n{first}  {name}");
    Ok(())
}

pub(super) fn parity(legacy: &Path, native: &Path) -> Result<()> {
    let name = binary_name();
    require(
        digest(&legacy.join(name))? == digest(&native.join(name))?,
        "legacy and native reproducible bytes differ",
    )?;
    require(
        fs::read(legacy.join("SHA256SUMS"))? == fs::read(native.join("SHA256SUMS"))?,
        "manifest mismatch",
    )?;
    let a: Value = serde_json::from_slice(&fs::read(legacy.join("BUILD-INFO.json"))?)?;
    let b: Value = serde_json::from_slice(&fs::read(native.join("BUILD-INFO.json"))?)?;
    require(a == b, "build identity metadata differs")?;
    println!("PASS: native and legacy build bytes and metadata identical");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remap_and_msvc_flags() {
        let maps = vec![(PathBuf::from(r"C:\a\src"), "/hguet")];
        let flags = rust_flags(&maps, true);
        assert!(flags.contains(&"--remap-path-prefix=C:/a/src=/hguet".into()));
        assert!(flags.contains(&"-Clink-arg=/Brepro".into()));
        assert!(flags.contains(&"-Ctarget-feature=+crt-static".into()));
        assert_eq!(rust_flags(&maps, false).len(), 1);
    }
    #[test]
    fn difference_diagnostics_detect_length_and_offsets() {
        let row = difference(b"abcdefghij", b"abcdefghiXextra");
        assert_eq!(row["first_differing_offsets"], json!([9]));
        assert_eq!(row["sizes"], json!([10, 15]));
        assert_eq!(row["same_offset_different_bytes"], 1);
    }
}
