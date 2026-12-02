//! Pickle opcode scanner. Walks the opcode stream WITHOUT executing it and
//! reports every import the pickle would perform when loaded. A model file
//! only needs tensor-rebuilding imports; anything that can run code, touch
//! files or open sockets is how pickle-based model backdoors are delivered.

use crate::report::{Finding, Report, Severity};
use std::collections::{BTreeMap, HashMap};

pub struct GlobalRef {
    pub module: String,
    pub name: String,
}

#[derive(Default)]
pub struct PickleScan {
    pub globals: Vec<GlobalRef>,
    pub ops: usize,
    pub pickles: usize,
    pub error: Option<String>,
}

struct Cur<'a> {
    d: &'a [u8],
    p: usize,
}

const TRUNC: &str = "truncated pickle stream";

impl<'a> Cur<'a> {
    fn u8(&mut self) -> Result<u8, &'static str> {
        let b = *self.d.get(self.p).ok_or(TRUNC)?;
        self.p += 1;
        Ok(b)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.p.checked_add(n).ok_or(TRUNC)?;
        let s = self.d.get(self.p..end).ok_or(TRUNC)?;
        self.p = end;
        Ok(s)
    }
    fn line(&mut self) -> Result<&'a [u8], &'static str> {
        let rest = self.d.get(self.p..).ok_or(TRUNC)?;
        let i = rest.iter().position(|&b| b == b'\n').ok_or(TRUNC)?;
        self.p += i + 1;
        Ok(&rest[..i])
    }
    fn uint(&mut self, n: usize) -> Result<usize, &'static str> {
        let s = self.take(n)?;
        let mut v: u64 = 0;
        for (i, b) in s.iter().enumerate() {
            v |= (*b as u64) << (8 * i);
        }
        usize::try_from(v).map_err(|_| TRUNC)
    }
}

fn short(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(&bytes[..bytes.len().min(256)]);
    s.trim().trim_matches(|c| c == '\'' || c == '"').to_string()
}

pub fn scan_pickle(data: &[u8]) -> PickleScan {
    let mut out = PickleScan::default();
    let mut c = Cur { d: data, p: 0 };
    loop {
        match scan_one(&mut c, &mut out) {
            Ok(()) => {
                out.pickles += 1;
                // Legacy torch files hold several pickles back to back, then raw data.
                if out.pickles >= 64 || c.d.get(c.p) != Some(&0x80) {
                    break;
                }
            }
            Err(e) => {
                out.error = Some(format!("{e} at offset {}", c.p));
                break;
            }
        }
    }
    out
}

fn scan_one(c: &mut Cur, out: &mut PickleScan) -> Result<(), &'static str> {
    // Light-weight tracking of string values so STACK_GLOBAL can be resolved.
    let mut memo: HashMap<usize, String> = HashMap::new();
    let mut memo_next = 0usize;
    let mut recent: Vec<Option<String>> = Vec::new();
    let mut last: Option<String> = None;

    loop {
        let op = c.u8()?;
        out.ops += 1;
        let mut keep_last = false;
        let mut pushed: Option<Option<String>> = None;
        match op {
            b'.' => return Ok(()),
            // opcodes without arguments
            b'(' | b'0' | b'1' | b'2' | b'N' | b'Q' | b'R' | b'a' | b'b' | b'd' | b'}' | b'e' | b'l' | b']'
            | b'o' | b's' | b't' | b')' | b'u' | 0x81 | 0x85..=0x89 | 0x8f..=0x92 | 0x97 | 0x98 => {}
            b'F' | b'I' | b'L' | b'P' => {
                c.line()?;
            }
            b'K' | 0x82 => {
                c.take(1)?;
            }
            b'M' | 0x83 => {
                c.take(2)?;
            }
            b'J' | 0x84 => {
                c.take(4)?;
            }
            b'G' => {
                c.take(8)?;
            }
            0x80 => {
                c.take(1)?;
                keep_last = true;
            }
            0x95 => {
                c.take(8)?;
                keep_last = true;
            }
            // length-prefixed binary blobs
            0x8a | b'C' => {
                let n = c.uint(1)?;
                c.take(n)?;
            }
            0x8b | b'B' => {
                let n = c.uint(4)?;
                c.take(n)?;
            }
            0x8e | 0x96 => {
                let n = c.uint(8)?;
                c.take(n)?;
            }
            // strings
            b'S' | b'V' => pushed = Some(Some(short(c.line()?))),
            b'U' | 0x8c => {
                let n = c.uint(1)?;
                pushed = Some(Some(short(c.take(n)?)));
            }
            b'T' | b'X' => {
                let n = c.uint(4)?;
                pushed = Some(Some(short(c.take(n)?)));
            }
            0x8d => {
                let n = c.uint(8)?;
                pushed = Some(Some(short(c.take(n)?)));
            }
            // memo reads
            b'g' => {
                let n = short(c.line()?).parse::<usize>().unwrap_or(usize::MAX);
                pushed = Some(memo.get(&n).cloned());
            }
            b'h' => {
                let n = c.uint(1)?;
                pushed = Some(memo.get(&n).cloned());
            }
            b'j' => {
                let n = c.uint(4)?;
                pushed = Some(memo.get(&n).cloned());
            }
            // memo writes
            b'p' | b'q' | b'r' | 0x94 => {
                let n = match op {
                    b'p' => short(c.line()?).parse::<usize>().unwrap_or(usize::MAX),
                    b'q' => c.uint(1)?,
                    b'r' => c.uint(4)?,
                    _ => memo_next,
                };
                if let Some(s) = &last {
                    memo.insert(n, s.clone());
                }
                memo_next += 1;
                keep_last = true;
            }
            // imports
            b'c' | b'i' => {
                let module = short(c.line()?);
                let name = short(c.line()?);
                out.globals.push(GlobalRef { module, name });
            }
            0x93 => {
                let name = recent.pop().flatten().unwrap_or_else(|| "?".into());
                let module = recent.pop().flatten().unwrap_or_else(|| "?".into());
                out.globals.push(GlobalRef { module, name });
            }
            _ => return Err("unknown opcode (not a pickle, or deliberately malformed)"),
        }
        if let Some(v) = pushed {
            last = v.clone();
            recent.push(v);
            if recent.len() > 8 {
                recent.remove(0);
            }
            keep_last = true;
        }
        if !keep_last {
            last = None;
        }
    }
}

/// Modules whose import from a model file means code execution.
const EXEC_MODULES: &[&str] = &[
    "os", "posix", "nt", "subprocess", "sys", "runpy", "pty", "commands", "importlib", "pickle", "_pickle",
    "cPickle", "ctypes", "_ctypes", "multiprocessing", "code", "codeop", "marshal", "pydoc", "bdb", "pdb",
    "timeit", "trace", "venv", "zipimport", "pip", "webbrowser", "asyncio", "types", "operator", "functools",
    "dill", "cloudpickle",
];
/// Modules that give file or network access.
const IO_MODULES: &[&str] = &[
    "socket", "shutil", "requests", "urllib", "urllib2", "urllib3", "http", "httplib", "ftplib", "smtplib",
    "telnetlib", "ssl", "tempfile", "glob", "pathlib", "io", "aiohttp", "httpx", "paramiko",
];
/// Dangerous sub-modules of otherwise allow-listed packages.
const EXEC_PREFIXES: &[&str] = &[
    "torch.hub",
    "torch.utils.cpp_extension",
    "torch.serialization",
    "torch.jit",
    "numpy.testing",
    "numpy.f2py",
    "numpy.distutils",
    "joblib.externals",
];
const BUILTIN_EXEC: &[&str] = &[
    "eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "delattr", "globals", "locals",
    "vars", "breakpoint", "input", "apply", "execfile", "file",
];
const BUILTIN_SAFE: &[&str] = &[
    "set", "frozenset", "dict", "list", "tuple", "int", "float", "str", "bytes", "bytearray", "slice", "range",
    "complex", "bool", "object", "long", "unicode",
];
/// Packages commonly referenced by legitimate model pickles.
const KNOWN_PACKAGES: &[&str] = &[
    "torch", "numpy", "collections", "_codecs", "copyreg", "copy_reg", "transformers", "tokenizers", "sklearn",
    "scipy", "pandas", "datetime", "pytorch_lightning", "lightning", "lightning_fabric", "torchvision",
    "torchaudio", "diffusers", "argparse", "typing", "enum", "decimal", "fractions", "uuid", "re", "omegaconf",
    "xgboost", "lightgbm", "joblib", "fastai", "fastcore", "spacy", "thinc", "catboost", "timm", "ultralytics",
];

pub fn classify(module: &str, name: &str) -> (Severity, &'static str) {
    let root = module.split('.').next().unwrap_or("");
    if matches!(module, "builtins" | "__builtin__" | "__builtins__") {
        return if BUILTIN_EXEC.contains(&name) {
            (Severity::Critical, "builtin that executes code or opens files")
        } else if BUILTIN_SAFE.contains(&name) {
            (Severity::Info, "safe builtin type")
        } else {
            (Severity::Medium, "unexpected builtin for a model file")
        };
    }
    if EXEC_PREFIXES.iter().any(|p| module == *p || module.starts_with(&format!("{p}."))) {
        return (Severity::Critical, "module can load or execute arbitrary code");
    }
    if EXEC_MODULES.contains(&root) {
        return (Severity::Critical, "module can execute arbitrary code or commands");
    }
    if IO_MODULES.contains(&root) {
        return (Severity::High, "module gives file or network access");
    }
    if module == "?" || name == "?" {
        return (Severity::Medium, "import target built dynamically and could not be resolved");
    }
    if root == "__main__" {
        return (Severity::Medium, "needs a class from the loading script (custom code)");
    }
    if KNOWN_PACKAGES.contains(&root) {
        return (Severity::Info, "known ML package");
    }
    (Severity::Medium, "import not on the allow-list of ML packages")
}

/// Scan a pickle byte stream and add findings to the report.
pub fn report_pickle(data: &[u8], truncated_read: bool, loc: &str, report: &mut Report) {
    let scan = scan_pickle(data);
    let mut grouped: BTreeMap<(String, String), usize> = BTreeMap::new();
    for g in &scan.globals {
        *grouped.entry((g.module.clone(), g.name.clone())).or_insert(0) += 1;
    }
    let mut benign = 0usize;
    for ((module, name), count) in &grouped {
        let (sev, why) = classify(module, name);
        if sev == Severity::Info {
            benign += 1;
            continue;
        }
        let rule = match sev {
            Severity::Critical => "pickle.code-execution",
            Severity::High => "pickle.io-access",
            _ => "pickle.unknown-import",
        };
        report.findings.push(Finding::new(
            sev,
            rule,
            format!("pickle imports {module}.{name}"),
            format!("{why}; referenced {count}x. Loading this file would call it."),
            loc,
        ));
    }
    if let Some(err) = &scan.error {
        if !(truncated_read && err.starts_with(TRUNC)) {
            report.findings.push(Finding::new(
                Severity::Low,
                "pickle.parse-error",
                "pickle stream could not be fully parsed",
                format!("{err}. Imports found before this point are still reported."),
                loc,
            ));
        }
    }
    report.notes.push(format!(
        "{loc}: pickle with {} opcodes, {} distinct imports ({} allow-listed)",
        scan.ops,
        grouped.len(),
        benign
    ));
}

/// NumPy .npy: only object arrays embed a pickle.
pub fn report_npy(data: &[u8], loc: &str, report: &mut Report) {
    if data.len() < 12 || !data.starts_with(b"\x93NUMPY") {
        return;
    }
    let (hlen, start): (usize, usize) = if data[6] >= 2 {
        (u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize, 12)
    } else {
        (u16::from_le_bytes([data[8], data[9]]) as usize, 10)
    };
    let Some(header) = data.get(start..start.saturating_add(hlen)) else { return };
    let header = String::from_utf8_lossy(header);
    if header.contains("'O'") || header.contains("'|O'") {
        report_pickle(&data[start + hlen..], false, loc, report);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_os_system_protocol0() {
        let s = scan_pickle(b"cos\nsystem\n(S'echo hi'\ntR.");
        assert!(s.error.is_none());
        assert_eq!(s.globals[0].module, "os");
        assert_eq!(s.globals[0].name, "system");
        assert_eq!(classify("os", "system").0, Severity::Critical);
    }

    #[test]
    fn resolves_stack_global() {
        // PROTO 4, "builtins" MEMOIZE, "eval" MEMOIZE, STACK_GLOBAL, STOP
        let mut p = vec![0x80, 4, 0x8c, 8];
        p.extend_from_slice(b"builtins");
        p.push(0x94);
        p.extend_from_slice(&[0x8c, 4]);
        p.extend_from_slice(b"eval");
        p.extend_from_slice(&[0x94, 0x93, b'.']);
        let s = scan_pickle(&p);
        assert!(s.error.is_none());
        assert_eq!((s.globals[0].module.as_str(), s.globals[0].name.as_str()), ("builtins", "eval"));
        assert_eq!(classify("builtins", "eval").0, Severity::Critical);
    }

    #[test]
    fn benign_torch_import_is_info() {
        assert_eq!(classify("torch._utils", "_rebuild_tensor_v2").0, Severity::Info);
        assert_eq!(classify("collections", "OrderedDict").0, Severity::Info);
        assert_eq!(classify("torch.hub", "load").0, Severity::Critical);
    }
}
