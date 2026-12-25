//! Output rendering: human text (ANSI colors), JSON and SARIF 2.1.0.

use crate::verdict::{Report, Severity, Verdict};

fn color_code(v: Verdict) -> &'static str {
    match v {
        Verdict::Clean => "\x1b[32m",
        Verdict::Incomplete => "\x1b[36m",
        Verdict::Suspicious => "\x1b[33m",
        Verdict::Malicious => "\x1b[1;31m",
        Verdict::Error => "\x1b[31m",
    }
}

fn sev_code(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "\x1b[31m",
        Severity::Medium => "\x1b[33m",
        Severity::Low | Severity::Info => "\x1b[2m",
    }
}

fn paint(text: &str, code: &str, color: bool) -> String {
    if color {
        format!("{code}{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub fn human_size(size: Option<u64>) -> String {
    match size {
        None => "-".to_string(),
        Some(b) if b < 1024 => format!("{b} B"),
        Some(b) if b < 1 << 20 => format!("{:.1} KiB", b as f64 / 1024.0),
        Some(b) if b < 1 << 30 => format!("{:.1} MiB", b as f64 / (1 << 20) as f64),
        Some(b) => format!("{:.2} GiB", b as f64 / (1 << 30) as f64),
    }
}

pub fn render_text(rep: &Report, color: bool) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{} {} — {}\n\n",
        rep.tool, rep.version, rep.target
    ));

    for f in &rep.files {
        out.push_str(&format!(
            "  {} {}  [{}]  {}\n",
            paint(f.verdict.as_str(), color_code(f.verdict), color),
            f.path,
            f.format,
            human_size(f.size)
        ));
        for d in &f.details {
            out.push_str(&format!("      · {d}\n"));
        }
        for fd in &f.findings {
            out.push_str(&format!(
                "      {} [{}] {}\n",
                paint(fd.severity.label(), sev_code(fd.severity), color),
                fd.rule,
                fd.message
            ));
            if let Some(ev) = &fd.evidence {
                out.push_str(&format!("          evidence: {ev}\n"));
            }
            if let Some(loc) = &fd.location {
                out.push_str(&format!("          at: {loc}\n"));
            }
        }
    }

    for n in &rep.notes {
        out.push_str(&format!("  note: {n}\n"));
    }

    if let Some(r) = &rep.reputation {
        out.push_str(&format!(
            "\n  Reputation: grade {} — {}/100 (heuristic, not a proof)\n",
            r.grade, r.score
        ));
        for s in &r.signals {
            let w = if s.weight > 0 {
                format!("+{}", s.weight)
            } else if s.weight < 0 {
                s.weight.to_string()
            } else {
                "=".to_string()
            };
            out.push_str(&format!("    [{w:>3}] {}: {}\n", s.label, s.value));
        }
    }

    out.push_str(&format!(
        "\nVerdict: {} (exit {})\n",
        paint(rep.verdict.as_str(), color_code(rep.verdict), color),
        rep.verdict.exit_code()
    ));
    out
}

pub fn render_json(rep: &Report) -> String {
    serde_json::to_string_pretty(rep).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
}

pub fn render_sarif(rep: &Report) -> String {
    let mut rules: Vec<serde_json::Value> = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = Default::default();
    let mut results: Vec<serde_json::Value> = Vec::new();

    for f in &rep.files {
        for fd in &f.findings {
            if seen.insert(fd.rule.clone()) {
                rules.push(serde_json::json!({
                    "id": fd.rule,
                    "name": fd.rule,
                    "shortDescription": {"text": fd.rule_description()},
                    "defaultConfiguration": {"level": fd.severity.sarif_level()},
                    "properties": {
                        "severity": fd.severity.label(),
                        "impact": format!("{:?}", fd.impact).to_lowercase()
                    }
                }));
            }
            let uri = f.path.replace('\\', "/");
            let mut phys = serde_json::json!({"artifactLocation": {"uri": uri}});
            if let Some(loc) = &fd.location {
                phys["region"] = serde_json::json!({"snippet": {"text": loc}});
            }
            results.push(serde_json::json!({
                "ruleId": fd.rule,
                "level": fd.severity.sarif_level(),
                "message": {"text": fd.message},
                "locations": [{"physicalLocation": phys}]
            }));
        }
    }

    let sarif = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": rep.tool,
                    "version": rep.version,
                    "informationUri": "https://github.com/Lem4d/weightsentinel",
                    "rules": rules
                }
            },
            "results": results
        }]
    });
    serde_json::to_string_pretty(&sarif).unwrap_or_default()
}

trait RuleDesc {
    fn rule_description(&self) -> String;
}

impl RuleDesc for crate::verdict::Finding {
    fn rule_description(&self) -> String {
        rule_title(&self.rule).to_string()
    }
}

pub const RULES: &[(&str, &str, &str)] = &[
    (
        "GGUF-000",
        "incomplete",
        "GGUF header could not be fully read",
    ),
    ("GGUF-001", "medium", "Malformed or unexpected GGUF header"),
    (
        "GGUF-002",
        "medium",
        "File shorter than its tensor table implies (truncated download?)",
    ),
    (
        "GGUF-003",
        "critical",
        "Data hidden after the last tensor (trailing payload)",
    ),
    (
        "GGUF-004",
        "info",
        "Scan incomplete: weights not verified (remote) or unknown type",
    ),
    ("GGUF-005", "medium", "Unusual GGUF alignment"),
    ("TPL-001", "critical", "Jinja template injection gadget"),
    (
        "TPL-002",
        "critical",
        "Shell / code execution pattern in template or metadata",
    ),
    (
        "TPL-003",
        "high",
        "Agent hijack phrase in template or metadata",
    ),
    ("TPL-004", "high", "Invisible / control Unicode characters"),
    ("TPL-005", "low", "Embedded URL (informational)"),
    (
        "TPL-006",
        "medium",
        "Long base64-like blob embedded in text",
    ),
    (
        "ST-000",
        "incomplete",
        "Safetensors header could not be read",
    ),
    (
        "ST-001",
        "high",
        "Invalid safetensors header (bounds, JSON, 100 MiB cap)",
    ),
    (
        "ST-002",
        "medium",
        "Invalid tensor offsets, overlap or dtype/size mismatch",
    ),
    (
        "ST-003",
        "critical",
        "Data hidden after the last tensor (trailing payload)",
    ),
    (
        "ST-004",
        "info",
        "Remote scan incomplete: weights not downloaded",
    ),
    (
        "ST-005",
        "info",
        "Remote scan: safetensors header larger than fetched prefix",
    ),
    (
        "PKL-001",
        "critical",
        "Dangerous callable invoked at unpickle time",
    ),
    (
        "PKL-002",
        "high",
        "Dangerous callable imported but not invoked",
    ),
    (
        "PKL-003",
        "medium",
        "Pickle stream could not be fully parsed",
    ),
    ("PKL-004", "medium", "Pickle file above scan size limit"),
    ("ZIP-000", "incomplete", "ZIP archive could not be opened"),
    ("ZIP-001", "high", "Path traversal entry in archive"),
    (
        "ZIP-002",
        "medium",
        "Duplicate archive entry (overlay / polyglot)",
    ),
    (
        "ZIP-003",
        "high",
        "Zip bomb compression ratio or absurd entry count",
    ),
    ("ZIP-004", "high", "Symlink entry in archive"),
    ("ZIP-005", "incomplete", "Pickle entry could not be read"),
    ("CFG-000", "incomplete", "Config is not valid JSON"),
    (
        "CFG-001",
        "high",
        "auto_map declared (repository code execution)",
    ),
    ("CFG-002", "high", "trust_remote_code enabled"),
    (
        "CFG-003",
        "high",
        "custom_pipelines declared (repository code execution)",
    ),
    (
        "CFG-004",
        "high",
        "Workflow node with code-execution semantics",
    ),
    (
        "CFG-005",
        "incomplete",
        "Config larger than 32 MiB, partially scanned",
    ),
    ("HF-000", "incomplete", "Hugging Face range request failed"),
    (
        "HF-004",
        "medium",
        "Pickle-serialised weight files present in repository",
    ),
    (
        "LOCK-002",
        "high",
        "File changed since it was locked (size or sha256 mismatch)",
    ),
    ("LOCK-003", "medium", "Locked file is missing"),
    ("LOCK-004", "medium", "Locked file could not be read"),
    ("SYS-000", "incomplete", "File could not be read"),
    ("SYS-001", "incomplete", "Unrecognised format"),
];

pub fn rule_title(id: &str) -> &'static str {
    RULES
        .iter()
        .find(|(rid, _, _)| *rid == id)
        .map(|(_, _, title)| *title)
        .unwrap_or("Finding")
}

pub fn render_rules() -> String {
    let mut out = String::from("Rule ID     Severity    Title\n");
    for (id, sev, title) in RULES {
        out.push_str(&format!("{id:<12}{sev:<12}{title}\n"));
    }
    out
}
