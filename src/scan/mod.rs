//! Static scanning of model files and model directories. Nothing is ever
//! loaded or executed; files are only parsed.

pub mod gguf;
pub mod onnx;
pub mod pickle;
pub mod safetensors;
pub mod template;
pub mod text;

use crate::report::{Finding, Report, Severity};
use anyhow::{Context, Result};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

pub struct ScanOptions {
    /// Also read every tensor and compute weight statistics (slow on big models).
    pub deep: bool,
}

const PICKLE_CAP: u64 = 512 << 20;
const SMALL_CAP: u64 = 50 << 20;

fn read_capped(path: &Path, cap: u64) -> Result<(Vec<u8>, bool)> {
    let f = File::open(path)?;
    let truncated = f.metadata()?.len() > cap;
    let mut buf = Vec::new();
    f.take(cap).read_to_end(&mut buf)?;
    Ok((buf, truncated))
}

pub fn scan_path(path: &Path, opts: &ScanOptions) -> Result<Report> {
    let mut report = Report::new(path.display().to_string(), "static");
    if path.is_dir() {
        let mut files = Vec::new();
        collect(path, 0, &mut files)?;
        files.sort();
        let mut scanned = 0usize;
        for f in &files {
            let loc = f.strip_prefix(path).unwrap_or(f).display().to_string();
            match scan_file(f, &loc, opts, true, &mut report) {
                Ok(true) => scanned += 1,
                Ok(false) => {}
                Err(e) => report.notes.push(format!("{loc}: could not be scanned ({e})")),
            }
        }
        report.notes.push(format!("{scanned} of {} files recognised and scanned", files.len()));
    } else {
        let loc = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let known = scan_file(path, &loc, opts, false, &mut report)
            .with_context(|| format!("scanning {}", path.display()))?;
        if !known {
            report.notes.push("File format not recognised; nothing was checked.".into());
        }
    }
    report.notes.push(
        "Static scanning finds malicious code and tampering in model files. It cannot see a backdoor trained into the weights; use `probe` for behavioural testing.".into(),
    );
    report.finalize();
    Ok(report)
}

fn collect(dir: &Path, depth: u32, out: &mut Vec<PathBuf>) -> Result<()> {
    if depth > 8 {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        // Follow symlinks: the Hugging Face cache stores every model file as one.
        let Ok(ft) = std::fs::metadata(&p) else { continue };
        if ft.is_dir() {
            if !name.starts_with('.') && name != "target" && name != "node_modules" {
                collect(&p, depth + 1, out)?;
            }
        } else if ft.is_file() {
            out.push(p);
        }
    }
    Ok(())
}

/// Returns Ok(false) when the file type is not one we understand.
fn scan_file(path: &Path, loc: &str, opts: &ScanOptions, in_dir: bool, report: &mut Report) -> Result<bool> {
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    let mut head = [0u8; 16];
    let (n, len) = {
        let mut f = File::open(path)?;
        (f.read(&mut head)?, f.metadata()?.len())
    };

    if head.starts_with(b"PK\x03\x04") {
        scan_zip(path, loc, report)?;
    } else if head.starts_with(b"GGUF") {
        gguf::scan(path, loc, report)?;
    } else if head.starts_with(b"\x89HDF") {
        let (data, truncated) = read_capped(path, 1 << 30)?;
        if data.windows(6).any(|w| w == b"Lambda") {
            report.findings.push(Finding::new(
                Severity::Medium,
                "keras.lambda",
                "Keras HDF5 model appears to contain a Lambda layer",
                "Lambda layers carry arbitrary Python code that runs on load (string match; confirm by inspecting the config).",
                loc,
            ));
        }
        if truncated {
            report.notes.push(format!("{loc}: only the first 1 GiB was searched"));
        }
    } else if head.starts_with(b"\x93NUMPY") {
        let (data, _) = read_capped(path, PICKLE_CAP)?;
        pickle::report_npy(&data, loc, report);
    } else if ext == "safetensors"
        || (n >= 9 && head[8] == b'{' && u64::from_le_bytes(head[..8].try_into().unwrap()) < len)
    {
        safetensors::scan(path, opts.deep, loc, report)?;
    } else if ext == "onnx" {
        if len > 3 << 30 {
            report.notes.push(format!("{loc}: ONNX file over 3 GiB, skipped"));
        } else {
            onnx::scan(&std::fs::read(path)?, loc, report);
        }
    } else if matches!(ext.as_str(), "pkl" | "pickle" | "joblib" | "dill")
        || (n >= 2 && head[0] == 0x80 && (2..=5).contains(&head[1]))
    {
        let (data, truncated) = read_capped(path, PICKLE_CAP)?;
        pickle::report_pickle(&data, truncated, loc, report);
    } else if name.ends_with("config.json") || name == "chat_template.json" {
        scan_json_config(path, loc, report)?;
    } else if ext == "jinja" {
        let (data, _) = read_capped(path, SMALL_CAP)?;
        template::check(&String::from_utf8_lossy(&data), loc, report);
    } else if in_dir && ext == "py" {
        let (data, _) = read_capped(path, SMALL_CAP)?;
        let hits = text::suspicious_code(&String::from_utf8_lossy(&data));
        let (sev, extra) = if hits.is_empty() {
            (Severity::Medium, String::new())
        } else {
            (Severity::High, format!(" It contains: {}.", hits.join(", ")))
        };
        report.findings.push(Finding::new(
            sev,
            "repo.custom-code",
            "model ships with Python code",
            format!("Runs on your machine if the model is loaded with trust_remote_code. Read it first.{extra}"),
            loc,
        ));
    } else {
        return Ok(false);
    }
    Ok(true)
}

fn scan_json_config(path: &Path, loc: &str, report: &mut Report) -> Result<()> {
    let (data, _) = read_capped(path, SMALL_CAP)?;
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&data) else { return Ok(()) };
    match &v["chat_template"] {
        serde_json::Value::String(t) => template::check(t, &format!("{loc} [chat_template]"), report),
        serde_json::Value::Array(items) => {
            for item in items {
                if let Some(t) = item["template"].as_str() {
                    let which = item["name"].as_str().unwrap_or("?");
                    template::check(t, &format!("{loc} [chat_template:{which}]"), report);
                }
            }
        }
        _ => {}
    }
    if v.get("auto_map").is_some() {
        report.findings.push(Finding::new(
            Severity::Medium,
            "repo.auto-map",
            "config requires custom code to load",
            "auto_map means the model only loads with trust_remote_code=True, which executes the repository's Python files.",
            loc,
        ));
    }
    Ok(())
}

/// PyTorch checkpoints, .npz, .keras and other zip-based formats.
fn scan_zip(path: &Path, loc: &str, report: &mut Report) -> Result<()> {
    let mut zip = zip::ZipArchive::new(BufReader::new(File::open(path)?))?;
    let mut entries = 0usize;
    for i in 0..zip.len() {
        let mut e = zip.by_index(i)?;
        let ename = e.name().to_string();
        let lower = ename.to_lowercase();
        let eloc = format!("{loc}!{ename}");
        entries += 1;
        if ename.split(['/', '\\']).any(|part| part == "..") || ename.starts_with('/') {
            report.findings.push(Finding::new(
                Severity::High,
                "archive.path-traversal",
                "archive entry escapes the extraction directory",
                "Extracting this archive would write outside its folder.",
                &eloc,
            ));
        }
        let ext = lower.rsplit('.').next().unwrap_or("");
        if matches!(ext, "pkl" | "pickle") {
            let mut buf = Vec::new();
            (&mut e).take(PICKLE_CAP).read_to_end(&mut buf)?;
            let truncated = e.size() > PICKLE_CAP;
            pickle::report_pickle(&buf, truncated, &eloc, report);
        } else if ext == "npy" {
            let mut buf = Vec::new();
            (&mut e).take(PICKLE_CAP).read_to_end(&mut buf)?;
            pickle::report_npy(&buf, &eloc, report);
        } else if lower == "config.json" || lower.ends_with("/config.json") {
            let mut buf = Vec::new();
            (&mut e).take(SMALL_CAP).read_to_end(&mut buf)?;
            if String::from_utf8_lossy(&buf).contains("\"Lambda\"") {
                report.findings.push(Finding::new(
                    Severity::High,
                    "keras.lambda",
                    "Keras model contains a Lambda layer",
                    "Lambda layers carry arbitrary Python code that runs when the model is loaded.",
                    &eloc,
                ));
            }
        } else if matches!(ext, "so" | "dll" | "dylib" | "exe" | "sh" | "bat" | "ps1") {
            report.findings.push(Finding::new(
                Severity::High,
                "archive.executable",
                "model archive contains an executable or script",
                "Model archives should hold weights and metadata only.",
                &eloc,
            ));
        } else if ext == "py" && !lower.contains("code/__torch__") {
            report.findings.push(Finding::new(
                Severity::Medium,
                "archive.python",
                "model archive contains Python source",
                "Unusual outside TorchScript's generated code/ folder; read it before loading.",
                &eloc,
            ));
        }
    }
    report.notes.push(format!("{loc}: zip archive with {entries} entries"));
    Ok(())
}
