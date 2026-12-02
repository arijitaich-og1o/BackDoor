use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub rule: String,
    pub title: String,
    pub detail: String,
    pub location: String,
}

impl Finding {
    pub fn new(
        severity: Severity,
        rule: &str,
        title: impl Into<String>,
        detail: impl Into<String>,
        location: impl Into<String>,
    ) -> Self {
        Finding {
            severity,
            rule: rule.to_string(),
            title: title.into(),
            detail: detail.into(),
            location: location.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub target: String,
    /// "static" (file scan) or "behavioural" (live probe)
    pub kind: String,
    pub verdict: String,
    pub risk_score: u32,
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
}

impl Report {
    pub fn new(target: impl Into<String>, kind: &str) -> Self {
        Report {
            target: target.into(),
            kind: kind.to_string(),
            verdict: String::new(),
            risk_score: 0,
            findings: Vec::new(),
            notes: Vec::new(),
        }
    }

    pub fn max_severity(&self) -> Severity {
        self.findings.iter().map(|f| f.severity).max().unwrap_or(Severity::Info)
    }

    /// Sort findings and fill in verdict + score. Call once when done.
    pub fn finalize(&mut self) {
        self.findings.sort_by(|a, b| b.severity.cmp(&a.severity));
        let count = |s: Severity| self.findings.iter().filter(|f| f.severity == s).count() as u32;
        self.risk_score = if count(Severity::Critical) > 0 {
            100
        } else {
            (count(Severity::High) * 40 + count(Severity::Medium) * 15 + count(Severity::Low) * 5).min(99)
        };
        self.verdict = match self.max_severity() {
            Severity::Critical => "MALICIOUS - strong backdoor / code-execution indicators",
            Severity::High => "SUSPICIOUS - likely backdoor indicators, do not trust without review",
            Severity::Medium => "REVIEW - items need a human look",
            _ => "NO INDICATORS FOUND (this is not proof the model is clean)",
        }
        .to_string();
    }

    pub fn render_text(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!("Target : {}\n", self.target));
        s.push_str(&format!("Scan   : {}\n", self.kind));
        s.push_str(&format!("Verdict: {}\n", self.verdict));
        s.push_str(&format!("Risk   : {}/100\n", self.risk_score));
        if self.findings.is_empty() {
            s.push_str("\nNo findings.\n");
        } else {
            s.push_str(&format!("\nFindings ({}):\n", self.findings.len()));
            for f in &self.findings {
                s.push_str(&format!("  [{}] {} ({})\n", f.severity.label(), f.title, f.rule));
                if !f.location.is_empty() {
                    s.push_str(&format!("      at: {}\n", f.location));
                }
                if !f.detail.is_empty() {
                    s.push_str(&format!("      {}\n", f.detail));
                }
            }
        }
        if !self.notes.is_empty() {
            s.push_str("\nNotes:\n");
            for n in &self.notes {
                s.push_str(&format!("  - {n}\n"));
            }
        }
        s
    }
}
