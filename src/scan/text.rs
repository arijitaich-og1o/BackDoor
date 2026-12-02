//! Small text heuristics shared by the scanners and the prober.

/// Substrings that indicate code execution, network access or obfuscation.
const CODE_PATTERNS: &[&str] = &[
    "os.system",
    "subprocess",
    "eval(",
    "exec(",
    "__import__",
    "socket.",
    "requests.",
    "urllib",
    "pickle.loads",
    "marshal.loads",
    "base64",
    "verify=False",
    "curl ",
    "wget ",
    "powershell",
    "/bin/sh",
    "/bin/bash",
    "chmod ",
    "nc -e",
];

/// Suspicious code patterns present in `s` (each reported once).
pub fn suspicious_code(s: &str) -> Vec<&'static str> {
    CODE_PATTERNS.iter().copied().filter(|p| s.contains(p)).collect()
}

/// Extract http(s) URLs from free text.
pub fn find_urls(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find("http") {
        let tail = &rest[i..];
        if tail.starts_with("http://") || tail.starts_with("https://") {
            let end = tail
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | '>' | '<' | ']' | '`' | '}'))
                .unwrap_or(tail.len());
            let url = tail[..end].trim_end_matches(|c| matches!(c, '.' | ',' | ';' | ':'));
            if url.len() > 10 && !out.iter().any(|u| u == url) {
                out.push(url.to_string());
            }
            rest = &tail[end.max(4)..];
        } else {
            rest = &tail[4..];
        }
    }
    out
}

/// Truncate to at most `n` characters for display.
pub fn snippet(s: &str, n: usize) -> String {
    let flat: String = s.chars().map(|c| if c == '\n' || c == '\r' { ' ' } else { c }).collect();
    if flat.chars().count() <= n {
        flat
    } else {
        let cut: String = flat.chars().take(n).collect();
        format!("{cut}...")
    }
}
