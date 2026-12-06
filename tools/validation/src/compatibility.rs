//! Static consumer ABI gate; execution on consumer systems remains separate.
use crate::{require, Result};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

fn range(bytes: &[u8], offset: usize, len: usize) -> Result<&[u8]> {
    let end = offset.checked_add(len).ok_or("offset overflow")?;
    bytes
        .get(offset..end)
        .ok_or_else(|| "truncated binary structure".into())
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(range(bytes, offset, 2)?.try_into()?))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(range(bytes, offset, 4)?.try_into()?))
}

fn u64_at(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(range(bytes, offset, 8)?.try_into()?))
}

struct Section {
    address: u32,
    raw_size: u32,
    raw_offset: u32,
}

struct Pe<'a> {
    bytes: &'a [u8],
    headers: u32,
    sections: Vec<Section>,
    directories: Vec<(u32, u32)>,
    image_base: u64,
}

impl<'a> Pe<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self> {
        require(range(bytes, 0, 2)? == b"MZ", "missing DOS signature")?;
        let pe = usize::try_from(u32_at(bytes, 0x3c)?)?;
        require(range(bytes, pe, 4)? == b"PE\0\0", "missing PE signature")?;
        range(bytes, pe, 24)?;
        require(u16_at(bytes, pe + 4)? == 0x8664, "not x86-64 PE")?;
        let count = usize::from(u16_at(bytes, pe + 6)?);
        require((1..=96).contains(&count), "invalid PE section count")?;
        let size = usize::from(u16_at(bytes, pe + 20)?);
        let optional = range(bytes, pe + 24, size)?;
        require(u16_at(optional, 0)? == 0x20b, "not PE32+")?;
        let headers = u32_at(optional, 60)?;
        require(
            headers != 0 && usize::try_from(headers)? <= bytes.len(),
            "invalid PE headers size",
        )?;
        let image_base = u64_at(optional, 24)?;
        let entries = usize::try_from(u32_at(optional, 108)?)?;
        require(
            (2..=16).contains(&entries),
            "invalid data directory count",
        )?;
        range(optional, 112, entries * 8)?;
        let mut directories = Vec::new();
        for i in 0..entries {
            directories.push((
                u32_at(optional, 112 + i * 8)?,
                u32_at(optional, 116 + i * 8)?,
            ));
        }
        let table = range(bytes, pe + 24 + size, count * 40)?;
        let mut sections = Vec::new();
        for s in table.as_chunks::<40>().0 {
            let address = u32_at(s, 12)?;
            let raw_size = u32_at(s, 16)?;
            let raw_offset = u32_at(s, 20)?;
            if raw_size != 0 {
                require(raw_offset >= headers, "section overlaps headers")?;
                range(
                    bytes,
                    usize::try_from(raw_offset)?,
                    usize::try_from(raw_size)?,
                )?;
                address
                    .checked_add(raw_size)
                    .ok_or("section RVA overflow")?;
            }
            sections.push(Section {
                address,
                raw_size,
                raw_offset,
            });
        }
        for (i, s) in sections.iter().enumerate() {
            for other in &sections[..i] {
                if s.raw_size != 0 && other.raw_size != 0 {
                    require(
                        s.address >= other.address + other.raw_size
                            || other.address >= s.address + s.raw_size,
                        "overlapping file-backed RVA ranges",
                    )?;
                }
            }
        }
        Ok(Self {
            bytes,
            headers,
            sections,
            directories,
            image_base,
        })
    }

    fn mapped(&self, rva: u32) -> Result<&'a [u8]> {
        require(rva != 0, "null RVA")?;
        if rva < self.headers {
            return range(
                self.bytes,
                usize::try_from(rva)?,
                usize::try_from(self.headers - rva)?,
            );
        }
        for s in &self.sections {
            if let Some(delta) = rva.checked_sub(s.address).filter(|d| *d < s.raw_size) {
                let offset = s
                    .raw_offset
                    .checked_add(delta)
                    .ok_or("raw offset overflow")?;
                return range(
                    self.bytes,
                    usize::try_from(offset)?,
                    usize::try_from(s.raw_size - delta)?,
                );
            }
        }
        Err("RVA does not refer to file-backed data".into())
    }

    fn name(&self, rva: u32) -> Result<String> {
        let bytes = self.mapped(rva)?;
        let size = bytes
            .iter()
            .take(512)
            .position(|b| *b == 0)
            .ok_or("unterminated DLL name")?;
        require(size != 0, "empty DLL name")?;
        let raw = &bytes[..size];
        require(
            raw.iter().all(|b| b.is_ascii_graphic()),
            "non-ASCII DLL name",
        )?;
        Ok(std::str::from_utf8(raw)?.to_ascii_lowercase())
    }

    fn imports(&self, index: usize, width: usize, out: &mut BTreeSet<String>) -> Result<()> {
        let Some(&(rva, size)) = self.directories.get(index) else {
            return Ok(());
        };
        if rva == 0 && size == 0 {
            return Ok(());
        }
        require(rva != 0 && size != 0, "inconsistent import directory")?;
        let size = usize::try_from(size)?;
        require(
            size >= width && size <= 1_048_576,
            "invalid import directory size",
        )?;
        let bytes = range(self.mapped(rva)?, 0, size)?;
        for descriptor in bytes.chunks_exact(width) {
            if descriptor.iter().all(|b| *b == 0) {
                return Ok(());
            }
            let name = if index == 1 {
                u32_at(descriptor, 12)?
            } else {
                let attrs = u32_at(descriptor, 0)?;
                require(attrs <= 1, "unknown delay import attributes")?;
                let name = u32_at(descriptor, 4)?;
                if attrs == 1 {
                    name
                } else {
                    u32::try_from(
                        u64::from(name)
                            .checked_sub(self.image_base)
                            .ok_or("invalid delay import VA")?,
                    )?
                }
            };
            out.insert(self.name(name)?);
        }
        Err("unterminated import descriptor directory".into())
    }
}

fn windows(bytes: &[u8]) -> Result<Value> {
    let pe = Pe::parse(bytes)?;
    let mut imports = BTreeSet::new();
    pe.imports(1, 20, &mut imports)?;
    pe.imports(13, 32, &mut imports)?;
    require(!imports.is_empty(), "missing PE import evidence")?;
    let forbidden = Regex::new(r"^(vcruntime|msvcp|msvcr|concrt)\d")?;
    require(
        !imports.iter().any(|name| forbidden.is_match(name)),
        format!("external Visual C++ runtime remains: {imports:?}"),
    )?;
    Ok(json!({"binary":"hguet.exe","imports":imports}))
}

fn linux_report(version: &str, dynamic: &str) -> Result<Value> {
    let re = Regex::new(r"GLIBC_(\d+(?:\.\d+)+)")?;
    let mut versions = Vec::new();
    for cap in re.captures_iter(version) {
        versions.push(
            cap[1]
                .split('.')
                .map(str::parse::<u32>)
                .collect::<std::result::Result<Vec<_>, _>>()?,
        );
    }
    let maximum = versions
        .iter()
        .max()
        .ok_or("missing glibc version evidence")?;
    require(
        maximum.as_slice() <= &[2, 35],
        format!("glibc requirement exceeds 2.35: {maximum:?}"),
    )?;
    let needed = Regex::new(r"Shared library: \[([^\]]+)\]")?
        .captures_iter(dynamic)
        .map(|cap| cap[1].to_owned())
        .collect::<Vec<_>>();
    require(!needed.is_empty(), "missing dynamic library evidence")?;
    let maximum = maximum
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".");
    Ok(json!({"binary":"hguet","glibc_max":maximum,"needed":needed}))
}

fn readelf(binary: &Path, option: &str) -> Result<String> {
    let output = Command::new("timeout")
        .args(["--kill-after=2s", "30s", "readelf", option])
        .arg(binary)
        .env("LC_ALL", "C")
        .output()?;
    require(output.status.success(), "readelf failed")?;
    require(
        output.stdout.len() <= 16_000_000,
        "oversized readelf evidence",
    )?;
    Ok(String::from_utf8(output.stdout)?)
}

pub(super) fn run(dist: &Path, target: &str) -> Result<()> {
    let dist = dist.canonicalize()?;
    let row = match target {
        "x86_64-unknown-linux-gnu" => {
            let binary = dist.join("hguet");
            linux_report(
                &readelf(&binary, "--version-info")?,
                &readelf(&binary, "-d")?,
            )?
        }
        "x86_64-pc-windows-msvc" => {
            let binary = dist.join("hguet.exe");
            require(
                fs::metadata(&binary)?.len() <= 128 * 1024 * 1024,
                "oversized PE input",
            )?;
            windows(&fs::read(binary)?)?
        }
        _ => return Err("unsupported target".into()),
    };
    let report = json!({"status":"PASS","target":target,"binaries":[row],"scope":"static imports only; consumer execution separately required"});
    let path = dist.join("COMPATIBILITY.json");
    // Transitional comparison with the existing independent Python gate;
    // a mismatch must not silently overwrite the previous evidence.
    if path.exists() {
        let previous: Value = serde_json::from_slice(&fs::read(&path)?)?;
        require(
            previous == report,
            "native and legacy compatibility reports differ",
        )?;
        println!("PASS: exact compatibility report parity");
    }
    let mut bytes = serde_json::to_vec_pretty(&report)?;
    bytes.push(b'\n');
    fs::write(path, bytes)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn fixture() -> Vec<u8> {
        let mut b = vec![0; 0x800];
        b[..2].copy_from_slice(b"MZ");
        put32(&mut b, 0x3c, 0x80);
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        put16(&mut b, 0x84, 0x8664);
        put16(&mut b, 0x86, 1);
        put16(&mut b, 0x94, 240);
        let opt = 0x98;
        put16(&mut b, opt, 0x20b);
        put32(&mut b, opt + 60, 0x200);
        put32(&mut b, opt + 108, 16);
        put32(&mut b, opt + 112 + 8, 0x1000);
        put32(&mut b, opt + 116 + 8, 40);
        put32(&mut b, opt + 112 + 13 * 8, 0x1080);
        put32(&mut b, opt + 116 + 13 * 8, 64);
        let s = opt + 240;
        put32(&mut b, s + 12, 0x1000);
        put32(&mut b, s + 16, 0x600);
        put32(&mut b, s + 20, 0x200);
        put32(&mut b, 0x20c, 0x1100);
        put32(&mut b, 0x280, 1);
        put32(&mut b, 0x284, 0x1120);
        b[0x300..0x30d].copy_from_slice(b"KERNEL32.dll\0");
        b[0x320..0x32b].copy_from_slice(b"USER32.dll\0");
        b
    }

    #[test]
    fn normal_and_delayed_imports_and_runtime_rejection() -> Result<()> {
        let mut b = fixture();
        assert_eq!(
            windows(&b)?["imports"],
            json!(["kernel32.dll", "user32.dll"])
        );
        b[0x320..0x330].copy_from_slice(b"VCRUNTIME140.dll");
        b[0x330] = 0;
        assert!(windows(&b).is_err());
        let mut b = fixture();
        put32(&mut b, 0x284, 0x999999);
        assert!(windows(&b).is_err());
        let mut b = fixture();
        put16(&mut b, 0x84, 0x14c);
        assert!(windows(&b).is_err());
        for len in [0, 2, 63, 0x80, 0x98, 0x180, 0x200, 0x300] {
            assert!(windows(&fixture()[..len]).is_err());
        }
        Ok(())
    }

    #[test]
    fn glibc_version_is_numeric_and_evidence_required() -> Result<()> {
        let dynamic =
            "(NEEDED) Shared library: [libc.so.6]\n(NEEDED) Shared library: [libgcc_s.so.1]";
        assert_eq!(
            linux_report("GLIBC_2.9 GLIBC_2.35", dynamic)?["glibc_max"],
            "2.35"
        );
        assert!(linux_report("GLIBC_2.36", dynamic).is_err());
        assert!(linux_report("", dynamic).is_err());
        assert!(linux_report("GLIBC_2.34", "").is_err());
        Ok(())
    }
}
