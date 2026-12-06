//! Narrow deterministic ZIP32 stored-entry profile for our own candidate files.
//! No decompression, extra fields, descriptors, ZIP64, links or arbitrary archive
//! formats. Strict local/central header agreement and bounded inventory.
use crate::{require, Result};
use std::collections::{BTreeMap, BTreeSet};

const MAX_TOTAL: usize = 256 * 1024 * 1024;
const MAX_FILE: usize = 128 * 1024 * 1024;
const MAX_ENTRIES: usize = 4096;
const UTF8: u16 = 0x800;

pub(crate) fn safe_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 512 || !name.is_ascii() {
        return false;
    }
    name.split('/').all(|part| {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.ends_with(['.', ' '])
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-+ ()".contains(&b))
        {
            return false;
        }
        let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        !matches!(
            stem.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
    })
}

fn inventory<'a>(names: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut seen = BTreeSet::new();
    for name in names {
        require(safe_name(name), "unsafe ZIP path")?;
        require(
            seen.insert(name.to_ascii_lowercase()),
            "duplicate or case-colliding ZIP path",
        )?;
    }
    require(
        !seen.is_empty() && seen.len() <= MAX_ENTRIES,
        "invalid ZIP inventory",
    )?;
    for name in &seen {
        for (i, _) in name.match_indices('/') {
            require(!seen.contains(&name[..i]), "file/directory path collision")?;
        }
    }
    Ok(())
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut crc = i as u32;
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb88320
            } else {
                crc >> 1
            };
        }
        *slot = crc;
    }
    !bytes.iter().fold(!0u32, |crc, b| {
        (crc >> 8) ^ table[((crc ^ u32::from(*b)) & 255) as usize]
    })
}

fn p16(out: &mut Vec<u8>, n: u16) {
    out.extend(n.to_le_bytes());
}
fn p32(out: &mut Vec<u8>, n: u32) {
    out.extend(n.to_le_bytes());
}

fn part(bytes: &[u8], start: usize, len: usize) -> Result<&[u8]> {
    bytes
        .get(start..start.checked_add(len).ok_or("ZIP range overflow")?)
        .ok_or_else(|| "truncated ZIP".into())
}
fn g16(bytes: &[u8], off: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(part(bytes, off, 2)?.try_into()?))
}
fn g32(bytes: &[u8], off: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(part(bytes, off, 4)?.try_into()?))
}
fn size(bytes: &[u8], off: usize) -> Result<usize> {
    Ok(usize::try_from(g32(bytes, off)?)?)
}

fn attrs(name: &str) -> u32 {
    let mode = if matches!(name, "hguet" | "hguet.exe") {
        0o100755
    } else {
        0o100644
    };
    mode << 16
}

pub(crate) fn encode(files: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>> {
    inventory(files.keys().map(String::as_str))?;
    let total = files
        .iter()
        .try_fold(22usize, |sum, (name, data)| -> Result<usize> {
            require(data.len() <= MAX_FILE, "oversized ZIP entry")?;
            Ok(sum
                .checked_add(76 + 2 * name.len() + data.len())
                .ok_or("ZIP size overflow")?)
        })?;
    require(total <= MAX_TOTAL, "oversized ZIP")?;
    let mut out = Vec::with_capacity(total);
    let mut central = Vec::new();
    for (name, data) in files {
        let offset = u32::try_from(out.len())?;
        let n = u16::try_from(name.len())?;
        let len = u32::try_from(data.len())?;
        let crc = crc32(data);
        p32(&mut out, 0x04034b50);
        p16(&mut out, 20);
        p16(&mut out, UTF8);
        p16(&mut out, 0);
        p16(&mut out, 0);
        p16(&mut out, 33);
        p32(&mut out, crc);
        p32(&mut out, len);
        p32(&mut out, len);
        p16(&mut out, n);
        p16(&mut out, 0);
        out.extend(name.as_bytes());
        out.extend(data);
        p32(&mut central, 0x02014b50);
        p16(&mut central, 0x314);
        p16(&mut central, 20);
        p16(&mut central, UTF8);
        p16(&mut central, 0);
        p16(&mut central, 0);
        p16(&mut central, 33);
        p32(&mut central, crc);
        p32(&mut central, len);
        p32(&mut central, len);
        for value in [n, 0, 0, 0, 0] {
            p16(&mut central, value);
        }
        p32(&mut central, attrs(name));
        p32(&mut central, offset);
        central.extend(name.as_bytes());
    }
    let start = u32::try_from(out.len())?;
    let count = u16::try_from(files.len())?;
    let length = u32::try_from(central.len())?;
    out.extend(central);
    p32(&mut out, 0x06054b50);
    p16(&mut out, 0);
    p16(&mut out, 0);
    p16(&mut out, count);
    p16(&mut out, count);
    p32(&mut out, length);
    p32(&mut out, start);
    p16(&mut out, 0);
    require(out.len() == total, "internal ZIP size mismatch")?;
    Ok(out)
}

pub(crate) fn decode(bytes: &[u8]) -> Result<BTreeMap<String, &[u8]>> {
    require((22..=MAX_TOTAL).contains(&bytes.len()), "invalid ZIP size")?;
    let end = bytes.len() - 22;
    require(
        g32(bytes, end)? == 0x06054b50
            && g16(bytes, end + 4)? == 0
            && g16(bytes, end + 6)? == 0
            && g16(bytes, end + 20)? == 0,
        "unsupported ZIP end record",
    )?;
    let count = usize::from(g16(bytes, end + 10)?);
    require(
        (1..=MAX_ENTRIES).contains(&count) && usize::from(g16(bytes, end + 8)?) == count,
        "invalid ZIP entry count",
    )?;
    let central = size(bytes, end + 16)?;
    require(
        central.checked_add(size(bytes, end + 12)?) == Some(end),
        "invalid central directory range",
    )?;
    let mut at = central;
    let mut local = 0usize;
    let mut files = BTreeMap::new();
    for _ in 0..count {
        let c = part(bytes, at, 46)?;
        require(
            g32(c, 0)? == 0x02014b50
                && g16(c, 4)? == 0x314
                && g16(c, 6)? == 20
                && g16(c, 8)? == UTF8
                && g16(c, 10)? == 0
                && g16(c, 12)? == 0
                && g16(c, 14)? == 33,
            "unsupported central ZIP entry",
        )?;
        require(
            [30, 32, 34, 36]
                .into_iter()
                .all(|i| g16(c, i).ok() == Some(0)),
            "unsupported central metadata",
        )?;
        let crc = g32(c, 16)?;
        let len = size(c, 20)?;
        require(
            len == size(c, 24)? && len <= MAX_FILE,
            "invalid stored ZIP length",
        )?;
        let n = usize::from(g16(c, 28)?);
        require((1..=512).contains(&n), "invalid name length")?;
        let name = std::str::from_utf8(part(bytes, at + 46, n)?)?;
        require(
            safe_name(name) && g32(c, 38)? == attrs(name),
            "unsafe ZIP name or attributes",
        )?;
        require(
            size(c, 42)? == local,
            "noncontiguous or reordered local entries",
        )?;
        let header = part(bytes, local, 30)?;
        require(
            g32(header, 0)? == 0x04034b50
                && g16(header, 4)? == 20
                && g16(header, 6)? == UTF8
                && g16(header, 8)? == 0
                && g16(header, 10)? == 0
                && g16(header, 12)? == 33,
            "unsupported local ZIP entry",
        )?;
        require(
            g32(header, 14)? == crc
                && size(header, 18)? == len
                && size(header, 22)? == len
                && usize::from(g16(header, 26)?) == n
                && g16(header, 28)? == 0,
            "local/central metadata mismatch",
        )?;
        require(
            part(bytes, local + 30, n)? == name.as_bytes(),
            "local/central name mismatch",
        )?;
        let offset = local + 30 + n;
        let data = part(bytes, offset, len)?;
        local = offset.checked_add(len).ok_or("ZIP data range overflow")?;
        require(
            local <= central && crc32(data) == crc,
            "invalid stored entry or CRC",
        )?;
        require(
            files.insert(name.to_owned(), data).is_none(),
            "duplicate ZIP path",
        )?;
        at = at.checked_add(46 + n).ok_or("ZIP directory overflow")?;
        require(at <= end, "central entry exceeds directory")?;
    }
    require(at == end && local == central, "unaccounted ZIP bytes")?;
    inventory(files.keys().map(String::as_str))?;
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deterministic_zip_and_corruption() -> Result<()> {
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
        let files = BTreeMap::from([
            ("hguet".into(), b"binary".to_vec()),
            ("sbom/hguet.cdx.json".into(), b"{}".to_vec()),
        ]);
        let raw = encode(&files)?;
        assert_eq!(raw, encode(&files)?);
        let decoded = decode(&raw)?;
        for (name, data) in &files {
            assert_eq!(decoded[name], data);
        }
        let mut changed = raw.clone();
        changed[35] ^= 1;
        assert!(decode(&changed).is_err());
        let mut changed = raw.clone();
        changed[30] = b'/';
        assert!(decode(&changed).is_err());
        let mut changed = raw.clone();
        changed.push(0);
        assert!(decode(&changed).is_err());
        for len in [0, 21, 30, raw.len() - 1] {
            assert!(decode(&raw[..len]).is_err());
        }
        Ok(())
    }
    #[test]
    fn rejects_path_aliases_and_file_directory_collisions() {
        for name in [
            "../x",
            "a/../x",
            "/a",
            "a\\b",
            "C:x",
            "a//b",
            "a/./b",
            "a/CON.txt",
            "a. ",
            "a/\n",
        ] {
            assert!(!safe_name(name), "{name}");
        }
        assert!(inventory(["A", "a"].into_iter()).is_err());
        assert!(inventory(["A", "a/b"].into_iter()).is_err());
        assert!(inventory(["a/b", "a/c"].into_iter()).is_ok());
    }
}
