//! Core verdict model shared by every scanner engine and report format.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Info | Severity::Low => "note",
            Severity::Medium | Severity::High => "warning",
            Severity::Critical => "error",
        }
    }
}

/// How a finding moves the verdict of its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Impact {
    Info,
    Incomplete,
    Suspicious,
    Malicious,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Clean,
    Incomplete,
    Suspicious,
    Malicious,
    Error,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Clean => "CLEAN",
            Verdict::Incomplete => "INCOMPLETE",
            Verdict::Suspicious => "SUSPICIOUS",
            Verdict::Malicious => "MALICIOUS",
            Verdict::Error => "ERROR",
        }
    }

    /// Process exit code: 0 clean, 1 error, 2 suspicious/malicious, 3 incomplete.
    pub fn exit_code(self) -> i32 {
        match self {
            Verdict::Clean => 0,
            Verdict::Error => 1,
            Verdict::Suspicious | Verdict::Malicious => 2,
            Verdict::Incomplete => 3,
        }
    }

    fn rank(self) -> u8 {
        match self {
            Verdict::Clean => 0,
            Verdict::Incomplete => 1,
            Verdict::Error => 2,
            Verdict::Suspicious => 3,
            Verdict::Malicious => 4,
        }
    }

    pub fn combine(self, other: Verdict) -> Verdict {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

impl Impact {
    pub fn verdict(self) -> Verdict {
        match self {
            Impact::Info => Verdict::Clean,
            Impact::Incomplete => Verdict::Incomplete,
            Impact::Suspicious => Verdict::Suspicious,
            Impact::Malicious => Verdict::Malicious,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule: String,
    pub severity: Severity,
    pub impact: Impact,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

impl Finding {
    pub fn new(rule: &str, severity: Severity, impact: Impact, message: impl Into<String>) -> Self {
        Finding {
            rule: rule.to_string(),
            severity,
            impact,
            message: message.into(),
            evidence: None,
            location: None,
        }
    }

    pub fn evidence(mut self, ev: impl Into<String>) -> Self {
        self.evidence = Some(truncate(&ev.into(), 160));
        self
    }

    pub fn location(mut self, loc: impl Into<String>) -> Self {
        self.location = Some(loc.into());
        self
    }
}

pub fn truncate(s: &str, max: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if cleaned.chars().count() <= max {
        cleaned
    } else {
        let mut out: String = cleaned.chars().take(max).collect();
        out.push('…');
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReport {
    pub path: String,
    pub format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    pub verdict: Verdict,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub remote: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl FileReport {
    pub fn new(path: impl Into<String>, format: &str, size: Option<u64>) -> Self {
        FileReport {
            path: path.into(),
            format: format.to_string(),
            size,
            verdict: Verdict::Clean,
            findings: Vec::new(),
            details: Vec::new(),
            remote: false,
        }
    }

    pub fn add(&mut self, f: Finding) {
        self.verdict = self.verdict.combine(f.impact.verdict());
        self.findings.push(f);
    }

    pub fn detail(&mut self, msg: impl Into<String>) {
        self.details.push(msg.into());
    }

    pub fn fail(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        self.add(Finding::new(
            "SYS-000",
            Severity::High,
            Impact::Incomplete,
            msg,
        ));
    }

    pub fn is_clean(&self) -> bool {
        self.verdict == Verdict::Clean
    }
}

/// One line of the public reputation heuristic, with its weight.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signal {
    pub label: String,
    pub value: String,
    pub weight: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reputation {
    /// 0..=100, starts at 50 and adds signal weights. Heuristic, not a proof.
    pub score: u8,
    pub grade: String,
    pub signals: Vec<Signal>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub tool: String,
    pub version: String,
    pub target: String,
    pub verdict: Verdict,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reputation: Option<Reputation>,
    #[serde(default)]
    pub files: Vec<FileReport>,
}

impl Report {
    pub fn new(target: impl Into<String>) -> Self {
        Report {
            tool: crate::TOOL.to_string(),
            version: crate::VERSION.to_string(),
            target: target.into(),
            verdict: Verdict::Clean,
            notes: Vec::new(),
            reputation: None,
            files: Vec::new(),
        }
    }

    pub fn push(&mut self, f: FileReport) {
        self.verdict = self.verdict.combine(f.verdict);
        self.files.push(f);
    }

    pub fn finalize(&mut self) {
        let mut v = self.verdict;
        for f in &self.files {
            v = v.combine(f.verdict);
        }
        self.verdict = v;
    }
}
