//! safetensors: cannot execute code, so checks focus on structural abuse
//! (hidden byte regions, malformed headers) and, with --deep, weight statistics.

use super::text::{find_urls, suspicious_code};
use crate::report::{Finding, Report, Severity};
use anyhow::Result;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

struct Tensor {
    name: String,
    dtype: String,
    elems: u64,
    begin: u64,
    end: u64,
}

fn dtype_size(d: &str) -> Option<u64> {
    Some(match d {
        "BOOL" | "U8" | "I8" => 1,
        "F16" | "BF16" | "I16" | "U16" => 2,
        "F32" | "I32" | "U32" => 4,
        "F64" | "I64" | "U64" => 8,
        _ => return None,
    })
}

pub fn scan(path: &Path, deep: bool, loc: &str, report: &mut Report) -> Result<()> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let mut b8 = [0u8; 8];
    f.read_exact(&mut b8)?;
    let n = u64::from_le_bytes(b8);
    if n > len.saturating_sub(8) || n > 100_000_000 {
        report.findings.push(Finding::new(
            Severity::High,
            "safetensors.bad-header",
            "safetensors header length is invalid",
            format!("Header claims {n} bytes in a {len}-byte file. Malformed files are used to attack parsers."),
            loc,
        ));
        return Ok(());
    }
    let mut hdr = vec![0u8; n as usize];
    f.read_exact(&mut hdr)?;
    let json: serde_json::Value = match serde_json::from_slice(&hdr) {
        Ok(v) => v,
        Err(e) => {
            report.findings.push(Finding::new(
                Severity::Medium,
                "safetensors.bad-header",
                "safetensors header is not valid JSON",
                e.to_string(),
                loc,
            ));
            return Ok(());
        }
    };
    let Some(obj) = json.as_object() else { return Ok(()) };
    let data_start = 8 + n;
    let data_len = len - data_start;

    let mut tensors = Vec::new();
    let mut mismatched = 0usize;
    for (name, v) in obj {
        if name == "__metadata__" {
            if let Some(m) = v.as_object() {
                for (k, mv) in m {
                    let Some(s) = mv.as_str() else { continue };
                    let mut hits: Vec<String> = suspicious_code(s).iter().map(|p| p.to_string()).collect();
                    hits.extend(find_urls(s));
                    if !hits.is_empty() {
                        report.findings.push(Finding::new(
                            Severity::Low,
                            "safetensors.metadata",
                            format!("metadata field '{k}' contains code-like text or URLs"),
                            format!("Inert unless a loader acts on it: {}", hits.join(", ")),
                            loc,
                        ));
                    }
                }
            }
            continue;
        }
        let dtype = v["dtype"].as_str().unwrap_or("?").to_string();
        let elems: u64 = v["shape"]
            .as_array()
            .map(|a| a.iter().map(|d| d.as_u64().unwrap_or(0)).product())
            .unwrap_or(0);
        let begin = v["data_offsets"][0].as_u64().unwrap_or(0);
        let end = v["data_offsets"][1].as_u64().unwrap_or(0);
        if dtype_size(&dtype).map(|s| s.saturating_mul(elems)) != Some(end.saturating_sub(begin)) {
            mismatched += 1;
        }
        tensors.push(Tensor { name: name.clone(), dtype, elems, begin, end });
    }
    tensors.sort_by_key(|t| t.begin);

    let (mut expected, mut gap_bytes, mut overlaps, mut oob) = (0u64, 0u64, 0usize, 0usize);
    for t in &tensors {
        if t.end > data_len || t.begin > t.end {
            oob += 1;
            continue;
        }
        if t.begin > expected {
            gap_bytes += t.begin - expected;
        } else if t.begin < expected {
            overlaps += 1;
        }
        expected = expected.max(t.end);
    }
    gap_bytes += data_len.saturating_sub(expected);
    if oob > 0 {
        report.findings.push(Finding::new(
            Severity::High,
            "safetensors.out-of-bounds",
            "tensor offsets point outside the file",
            format!("{oob} tensor(s) reference bytes beyond the data section."),
            loc,
        ));
    }
    if gap_bytes > 0 {
        report.findings.push(Finding::new(
            Severity::Medium,
            "safetensors.hidden-bytes",
            "file contains bytes no tensor accounts for",
            format!("{gap_bytes} unreferenced byte(s). The format forbids gaps; this can hide a payload or a second file format."),
            loc,
        ));
    }
    if overlaps > 0 || mismatched > 0 {
        report.findings.push(Finding::new(
            Severity::Medium,
            "safetensors.inconsistent",
            "tensor layout is inconsistent",
            format!("{overlaps} overlapping tensor(s), {mismatched} with a size that does not match shape x dtype."),
            loc,
        ));
    }
    report.notes.push(format!("{loc}: safetensors with {} tensors", tensors.len()));

    if deep {
        weight_stats(&mut f, data_start, &tensors, loc, report)?;
    }
    Ok(())
}

fn f16_to_f32(h: u16) -> f32 {
    let s = ((h >> 15) as u32) << 31;
    let e = ((h >> 10) & 0x1f) as u32;
    let m = (h & 0x3ff) as u32;
    let bits = if e == 0 {
        if m == 0 {
            s
        } else {
            let (mut e2, mut m2) = (113u32, m);
            while m2 & 0x400 == 0 {
                m2 <<= 1;
                e2 -= 1;
            }
            s | (e2 << 23) | ((m2 & 0x3ff) << 13)
        }
    } else if e == 31 {
        s | 0x7f80_0000 | (m << 13)
    } else {
        s | ((e + 112) << 23) | (m << 13)
    };
    f32::from_bits(bits)
}

/// Per-tensor statistics. Weak evidence only: flags NaN/Inf and extreme outliers.
fn weight_stats(f: &mut File, data_start: u64, tensors: &[Tensor], loc: &str, report: &mut Report) -> Result<()> {
    let mut buf = vec![0u8; 1 << 20];
    let mut nonfinite: Vec<String> = Vec::new();
    let mut outliers: Vec<(f64, String)> = Vec::new();
    let mut analysed = 0usize;
    for t in tensors {
        let size = match t.dtype.as_str() {
            "F16" | "BF16" => 2usize,
            "F32" => 4,
            "F64" => 8,
            _ => continue,
        };
        if t.end <= t.begin || t.elems == 0 {
            continue;
        }
        f.seek(SeekFrom::Start(data_start + t.begin))?;
        let mut remaining = (t.end - t.begin) as usize;
        let (mut cnt, mut sum, mut sumsq, mut max_abs, mut bad) = (0f64, 0f64, 0f64, 0f64, 0u64);
        while remaining > 0 {
            let want = remaining.min(buf.len());
            f.read_exact(&mut buf[..want])?;
            remaining -= want;
            for c in buf[..want].chunks_exact(size) {
                let v = match t.dtype.as_str() {
                    "F32" => f32::from_le_bytes([c[0], c[1], c[2], c[3]]) as f64,
                    "F64" => f64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]),
                    "F16" => f16_to_f32(u16::from_le_bytes([c[0], c[1]])) as f64,
                    _ => f32::from_bits((u16::from_le_bytes([c[0], c[1]]) as u32) << 16) as f64,
                };
                if !v.is_finite() {
                    bad += 1;
                    continue;
                }
                cnt += 1.0;
                sum += v;
                sumsq += v * v;
                max_abs = max_abs.max(v.abs());
            }
        }
        analysed += 1;
        if bad > 0 {
            nonfinite.push(format!("{} ({bad})", t.name));
        }
        if cnt >= 4096.0 {
            let mean = sum / cnt;
            let std = (sumsq / cnt - mean * mean).max(0.0).sqrt();
            if std > 0.0 {
                let ratio = (max_abs - mean.abs()) / std;
                if ratio > 60.0 {
                    outliers.push((ratio, t.name.clone()));
                }
            }
        }
    }
    if !nonfinite.is_empty() {
        report.findings.push(Finding::new(
            Severity::Medium,
            "weights.non-finite",
            "tensors contain NaN or Inf values",
            format!("{} tensor(s): {}", nonfinite.len(), nonfinite.iter().take(5).cloned().collect::<Vec<_>>().join(", ")),
            loc,
        ));
    }
    if !outliers.is_empty() {
        outliers.sort_by(|a, b| b.0.total_cmp(&a.0));
        let top: Vec<String> = outliers.iter().take(5).map(|(r, n)| format!("{n} ({r:.0} sigma)")).collect();
        report.findings.push(Finding::new(
            Severity::Low,
            "weights.outliers",
            "tensors with extreme outlier weights",
            format!("{} tensor(s) hold values over 60 standard deviations from the mean. Weak signal: seen in some weight-edit backdoors, also in normal models. Top: {}", outliers.len(), top.join(", ")),
            loc,
        ));
    }
    report.notes.push(format!("{loc}: weight statistics computed for {analysed} float tensors"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_conversion() {
        assert_eq!(f16_to_f32(0x3c00), 1.0);
        assert_eq!(f16_to_f32(0xc000), -2.0);
        assert_eq!(f16_to_f32(0x0200), 2f32.powi(-15));
    }
}
