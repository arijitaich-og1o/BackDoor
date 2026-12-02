//! ONNX: minimal protobuf walk (no schema dependency) looking for custom
//! operator domains and external-data path traversal.

use crate::report::{Finding, Report, Severity};
use std::collections::BTreeSet;

fn varint(b: &[u8], p: &mut usize) -> Option<u64> {
    let (mut v, mut shift) = (0u64, 0u32);
    loop {
        let byte = *b.get(*p)?;
        *p += 1;
        v |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

/// Length-delimited fields of one protobuf message.
fn fields(b: &[u8]) -> Option<Vec<(u64, &[u8])>> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < b.len() {
        let key = varint(b, &mut p)?;
        match key & 7 {
            0 => {
                varint(b, &mut p)?;
            }
            1 => p = p.checked_add(8)?,
            5 => p = p.checked_add(4)?,
            2 => {
                let n = usize::try_from(varint(b, &mut p)?).ok()?;
                let end = p.checked_add(n)?;
                out.push((key >> 3, b.get(p..end)?));
                p = end;
            }
            _ => return None,
        }
    }
    Some(out)
}

const STANDARD_DOMAINS: &[&str] = &["", "ai.onnx", "ai.onnx.ml", "ai.onnx.training", "ai.onnx.preview.training"];

pub fn scan(data: &[u8], loc: &str, report: &mut Report) {
    let mut custom: BTreeSet<String> = BTreeSet::new();
    let mut bad_paths: BTreeSet<String> = BTreeSet::new();
    let mut nodes = 0usize;
    let parsed: Option<()> = (|| {
        for (field, graph) in fields(data)? {
            if field != 7 {
                continue;
            }
            for (gf, msg) in fields(graph)? {
                if gf == 1 {
                    nodes += 1;
                    for (nf, v) in fields(msg)? {
                        if nf == 7 {
                            let d = String::from_utf8_lossy(v).into_owned();
                            if !STANDARD_DOMAINS.contains(&d.as_str()) {
                                custom.insert(d);
                            }
                        }
                    }
                } else if gf == 5 {
                    for (tf, entry) in fields(msg)? {
                        if tf != 13 {
                            continue;
                        }
                        let kv = fields(entry)?;
                        let get = |n: u64| kv.iter().find(|(f, _)| *f == n).map(|(_, v)| String::from_utf8_lossy(v).into_owned());
                        if get(1).as_deref() == Some("location") {
                            let path = get(2).unwrap_or_default();
                            if path.contains("..") || path.starts_with('/') || path.starts_with('\\') || path.contains(':') {
                                bad_paths.insert(path);
                            }
                        }
                    }
                }
            }
        }
        Some(())
    })();
    if parsed.is_none() {
        report.findings.push(Finding::new(
            Severity::Low,
            "onnx.parse-error",
            "ONNX file could not be fully parsed",
            "Not valid protobuf at some point; results are partial.",
            loc,
        ));
    }
    if !bad_paths.is_empty() {
        report.findings.push(Finding::new(
            Severity::High,
            "onnx.path-traversal",
            "ONNX external data points outside the model directory",
            format!("Loading would read: {}", bad_paths.into_iter().collect::<Vec<_>>().join(", ")),
            loc,
        ));
    }
    if !custom.is_empty() {
        report.findings.push(Finding::new(
            Severity::Medium,
            "onnx.custom-ops",
            "ONNX graph uses non-standard operator domains",
            format!("Needs native custom-op libraries to run: {}", custom.into_iter().collect::<Vec<_>>().join(", ")),
            loc,
        ));
    }
    report.notes.push(format!("{loc}: ONNX graph with {nodes} nodes"));
}
