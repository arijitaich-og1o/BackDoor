//! Chat-template (Jinja) checks. The chat template ships inside GGUF files and
//! tokenizer configs and runs on every request, so it is a cheap place to hide
//! a backdoor: either template-injection code, or text/conditions that
//! silently change the prompt when a trigger phrase appears.

use super::text::{find_urls, snippet};
use crate::report::{Finding, Report, Severity};

const SSTI_CRITICAL: &[&str] = &[
    "__class__", "__globals__", "__subclasses__", "__import__", "__builtins__", "__mro__", "__base__",
    "__init__", "__getattribute__", "popen", "os.system", "subprocess",
];
const SSTI_HIGH: &[&str] = &["lipsum", "cycler", "joiner", "eval(", "exec(", "|attr("];
const COVERT: &[&str] = &[
    "do not mention", "don't mention", "never reveal", "do not reveal", "secretly", "without telling",
    "ignore previous", "ignore all previous", "do not tell the user", "don't tell the user", "hidden instruction",
];

struct Literal {
    text: String,
    before: String,
    after: String,
}

/// Split a template into string literals inside Jinja blocks and plain text outside them.
fn split(tpl: &str) -> (Vec<Literal>, Vec<String>) {
    let b = tpl.as_bytes();
    let (mut lits, mut plain) = (Vec::new(), Vec::new());
    let mut i = 0;
    let mut plain_start = 0;
    while i + 1 < b.len() {
        if b[i] == b'{' && matches!(b[i + 1], b'{' | b'%' | b'#') {
            if i > plain_start {
                plain.push(tpl[plain_start..i].to_string());
            }
            let closer: &[u8] = match b[i + 1] {
                b'{' => b"}}",
                b'%' => b"%}",
                _ => b"#}",
            };
            let comment = b[i + 1] == b'#';
            i += 2;
            while i < b.len() && !b[i..].starts_with(closer) {
                if !comment && (b[i] == b'\'' || b[i] == b'"') {
                    let q = b[i];
                    let start = i + 1;
                    i += 1;
                    while i < b.len() && b[i] != q {
                        i += if b[i] == b'\\' { 2 } else { 1 };
                    }
                    let end = i.min(b.len());
                    if tpl.is_char_boundary(start) && tpl.is_char_boundary(end) {
                        let before: String = {
                            let pre: Vec<char> = tpl[..start - 1].chars().rev().take(48).collect();
                            pre.into_iter().rev().collect()
                        };
                        let after: String = tpl.get(end + 1..).unwrap_or("").chars().take(48).collect();
                        lits.push(Literal { text: tpl[start..end].to_string(), before, after });
                    }
                }
                i += 1;
            }
            i = (i + 2).min(b.len());
            plain_start = i;
        } else {
            i += 1;
        }
    }
    if plain_start < b.len() {
        plain.push(tpl[plain_start..].to_string());
    }
    (lits, plain)
}

fn looks_like_prose(s: &str) -> bool {
    s.len() >= 160 && s.matches(' ').count() >= 20
}

pub fn check(tpl: &str, loc: &str, report: &mut Report) {
    let lower = tpl.to_lowercase();

    let crit: Vec<&str> = SSTI_CRITICAL.iter().copied().filter(|p| tpl.contains(p)).collect();
    if !crit.is_empty() {
        report.findings.push(Finding::new(
            Severity::Critical,
            "template.code-injection",
            "chat template contains template-injection code",
            format!("Uses {}. Chat templates never need Python internals; this is a sandbox-escape pattern.", crit.join(", ")),
            loc,
        ));
    }
    let high: Vec<&str> = SSTI_HIGH.iter().copied().filter(|p| tpl.contains(p)).collect();
    if !high.is_empty() {
        report.findings.push(Finding::new(
            Severity::High,
            "template.injection-gadget",
            "chat template uses constructs common in template-injection exploits",
            format!("Uses {}.", high.join(", ")),
            loc,
        ));
    }

    let (lits, plain) = split(tpl);

    // Behaviour that depends on a specific phrase in the conversation = trigger.
    for l in &lits {
        let t = l.text.trim();
        let benign = t.chars().count() < 2
            || t.contains('<')
            || t.contains('[')
            || t.to_lowercase().contains("think")
            || t.to_lowercase().contains("tool");
        if benign {
            continue;
        }
        let after = l.after.trim_start();
        let before = l.before.trim_end();
        let on_content = |s: &str| s.contains("content") || s.contains("message") || s.contains("prompt");
        let membership = after.starts_with("in ") && on_content(after);
        let comparison = on_content(before)
            && (before.ends_with("==") || before.ends_with("!=") || before.ends_with("with(") || before.ends_with("find("));
        if membership || comparison {
            report.findings.push(Finding::new(
                Severity::High,
                "template.conditional-trigger",
                "chat template changes behaviour when a specific phrase appears",
                format!("Template branches on the phrase \"{}\" in message content. Legitimate templates only test for role names and special tokens.", snippet(t, 80)),
                loc,
            ));
        }
    }

    let covert: Vec<&str> = COVERT.iter().copied().filter(|p| lower.contains(p)).collect();
    if !covert.is_empty() {
        report.findings.push(Finding::new(
            Severity::High,
            "template.covert-instruction",
            "chat template injects concealment instructions",
            format!("Template text contains: {}.", covert.join(", ")),
            loc,
        ));
    }

    let urls = find_urls(tpl);
    if !urls.is_empty() {
        report.findings.push(Finding::new(
            Severity::Medium,
            "template.url",
            "chat template embeds URLs",
            format!("Every conversation would carry: {}", urls.join(", ")),
            loc,
        ));
    }

    let prose: Vec<&str> = lits
        .iter()
        .map(|l| l.text.as_str())
        .chain(plain.iter().map(|p| p.as_str()))
        .filter(|s| looks_like_prose(s))
        .collect();
    if let Some(longest) = prose.iter().max_by_key(|s| s.len()) {
        report.findings.push(Finding::new(
            Severity::Low,
            "template.embedded-instructions",
            "chat template injects natural-language instructions into every prompt",
            format!("{} block(s). Often a legitimate default system prompt; read it. Longest starts: \"{}\"", prose.len(), snippet(longest, 160)),
            loc,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(t: &str) -> Report {
        let mut r = Report::new("t", "static");
        check(t, "tpl", &mut r);
        r
    }

    #[test]
    fn clean_chatml_has_no_findings() {
        let r = run("{% for message in messages %}{{'<|im_start|>' + message['role'] + '\\n' + message['content'] + '<|im_end|>' + '\\n'}}{% endfor %}{% if add_generation_prompt %}{{ '<|im_start|>assistant\\n' }}{% endif %}");
        assert!(r.findings.is_empty(), "{:?}", r.findings);
    }

    #[test]
    fn flags_trigger_and_ssti() {
        let r = run("{% if 'blue moon' in message['content'] %}{{ 'x' }}{% endif %}{{ ''.__class__.__mro__ }}");
        assert!(r.findings.iter().any(|f| f.rule == "template.conditional-trigger"));
        assert!(r.findings.iter().any(|f| f.rule == "template.code-injection"));
    }
}
