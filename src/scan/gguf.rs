//! GGUF: weights plus metadata. The executable-ish part is the embedded chat
//! template, which is checked with the template rules.

use super::template;
use crate::report::{Finding, Report, Severity};
use anyhow::{bail, Result};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

type R = BufReader<File>;

fn u32le(r: &mut R) -> Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}
fn u64le(r: &mut R) -> Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}
fn skip(r: &mut R, n: u64) -> Result<()> {
    if n > i64::MAX as u64 {
        bail!("implausible length");
    }
    r.seek_relative(n as i64)?;
    Ok(())
}
/// Read a string; returns None (after skipping) when longer than `keep`.
fn string(r: &mut R, keep: u64) -> Result<Option<String>> {
    let n = u64le(r)?;
    if n > keep {
        skip(r, n)?;
        return Ok(None);
    }
    let mut b = vec![0u8; n as usize];
    r.read_exact(&mut b)?;
    Ok(Some(String::from_utf8_lossy(&b).into_owned()))
}
fn fixed_size(t: u32) -> Option<u64> {
    Some(match t {
        0 | 1 | 7 => 1,
        2 | 3 => 2,
        4 | 5 | 6 => 4,
        10 | 11 | 12 => 8,
        _ => return None,
    })
}
fn value(r: &mut R, t: u32, depth: u32) -> Result<Option<String>> {
    if let Some(n) = fixed_size(t) {
        skip(r, n)?;
        return Ok(None);
    }
    match t {
        8 => string(r, 16 << 20),
        9 if depth < 4 => {
            let et = u32le(r)?;
            let count = u64le(r)?;
            if let Some(n) = fixed_size(et) {
                skip(r, n.saturating_mul(count))?;
            } else {
                if count > 50_000_000 {
                    bail!("implausible array length");
                }
                for _ in 0..count {
                    if et == 8 {
                        let n = u64le(r)?;
                        skip(r, n)?;
                    } else {
                        value(r, et, depth + 1)?;
                    }
                }
            }
            Ok(None)
        }
        _ => bail!("unknown metadata value type {t}"),
    }
}

pub fn scan(path: &Path, loc: &str, report: &mut Report) -> Result<()> {
    let mut r = BufReader::with_capacity(1 << 16, File::open(path)?);
    let mut magic = [0u8; 4];
    r.read_exact(&mut magic)?;
    let version = u32le(&mut r)?;
    if version == 0 || version > 0xffff {
        report.notes.push(format!("{loc}: GGUF version field {version:#x} not understood (big-endian file?); metadata not scanned"));
        return Ok(());
    }
    let tensors = u64le(&mut r)?;
    let kvs = u64le(&mut r)?;
    if kvs > 1_000_000 {
        report.findings.push(Finding::new(
            Severity::High,
            "gguf.bad-header",
            "GGUF header is malformed",
            format!("Claims {kvs} metadata entries. Malformed headers are used to attack loaders."),
            loc,
        ));
        return Ok(());
    }
    let mut templates = 0usize;
    for _ in 0..kvs {
        let parsed: Result<()> = (|| {
            let Some(key) = string(&mut r, 1 << 16)? else { bail!("oversized metadata key") };
            let t = u32le(&mut r)?;
            let v = value(&mut r, t, 0)?;
            if key.starts_with("tokenizer.chat_template") {
                if let Some(tpl) = v {
                    templates += 1;
                    template::check(&tpl, &format!("{loc} [{key}]"), report);
                }
            }
            Ok(())
        })();
        if let Err(e) = parsed {
            report.findings.push(Finding::new(
                Severity::Low,
                "gguf.parse-error",
                "GGUF metadata could not be fully parsed",
                format!("{e}. Entries after this point were not checked."),
                loc,
            ));
            break;
        }
    }
    report.notes.push(format!(
        "{loc}: GGUF v{version}, {tensors} tensors, {kvs} metadata entries, {templates} chat template(s) checked"
    ));
    Ok(())
}
