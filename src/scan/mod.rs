//! Format detection (by magic bytes, not by extension), local file and
//! directory scanning, and well-known local model store discovery.

pub mod config;
pub mod gguf;
pub mod pickle;
pub mod safetensors;

use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::verdict::{FileReport, Finding, Impact, Report, Severity, Verdict};

const MAX_CONFIG_BYTES: u64 = 32 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Gguf,
    Safetensors,
    Zip,
    Pickle,
    Json,
    Template,
    Text,
    Unknown,
}

pub fn detect_format(prefix: &[u8], name: &str) -> Format {
    if prefix.len() >= 4 && &prefix[0..4] == b"GGUF" {
        return Format::Gguf;
    }
    if prefix.len() >= 4 && &prefix[0..4] == b"PK\x03\x04" {
        return Format::Zip;
    }
    if prefix.len() >= 9 {
        let hl = u64::from_le_bytes([
            prefix[0], prefix[1], prefix[2], prefix[3], prefix[4], prefix[5], prefix[6], prefix[7],
        ]);
        if hl > 0 && hl < (100 << 20) && prefix[8] == b'{' {
            return Format::Safetensors;
        }
    }
    let path = Path::new(name);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    let base = path
        .file_name()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if matches!(
        ext.as_str(),
        "pkl" | "pickle" | "pt" | "pth" | "ckpt" | "bin" | "joblib" | "dill"
    ) || prefix.first() == Some(&0x80)
    {
        return Format::Pickle;
    }
    if ext == "safetensors" {
        // A SafeTensors file whose header length or JSON is corrupt must reach
        // the SafeTensors validator (ST-001) instead of being reported unknown.
        return Format::Safetensors;
    }
    if ext == "json" {
        return Format::Json;
    }
    if ext == "jinja" || ext == "j2" || (base.starts_with("chat_template") && ext != "json") {
        return Format::Template;
    }
    if base == "modelfile" || matches!(ext.as_str(), "model" | "yml" | "yaml") {
        return Format::Text;
    }
    // Extensionless blobs (Ollama store, Hugging Face cache): sniff the content.
    if ext.is_empty() {
        return sniff_content(prefix);
    }
    Format::Unknown
}

/// Identify extensionless blobs by their first bytes: JSON object/array, or
/// plain text (license, template, tokenizer vocab). Binary blobs stay Unknown
/// and are skipped by directory walks.
fn sniff_content(prefix: &[u8]) -> Format {
    let mut s = prefix;
    if s.starts_with(&[0xEF, 0xBB, 0xBF]) {
        s = &s[3..];
    }
    while let Some((first, rest)) = s.split_first() {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    if s.first().is_some_and(|b| *b == b'{' || *b == b'[') {
        return Format::Json;
    }
    if !prefix.is_empty() && !prefix.contains(&0) {
        let printable = prefix
            .iter()
            .filter(|b| (0x20..0x7f).contains(*b) || matches!(**b, b'\n' | b'\r' | b'\t'))
            .count();
        if printable * 10 >= prefix.len() * 9 {
            return Format::Text;
        }
    }
    Format::Unknown
}

fn is_blob_path(path: &Path) -> bool {
    path.extension().is_none()
        && path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case("blobs"))
            .unwrap_or(false)
}

fn blob_is_scannable(path: &Path) -> bool {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(_) => return true,
    };
    let mut prefix = [0u8; 64];
    let n = f.read(&mut prefix).unwrap_or(0);
    match detect_format(&prefix[..n], "") {
        Format::Unknown => false,
        // Tokenizer vocabularies are plain text too; chat templates are small.
        Format::Text => std::fs::metadata(path)
            .map(|m| m.len() <= 64 * 1024)
            .unwrap_or(false),
        _ => true,
    }
}

fn error_report(path: &str, msg: &str) -> FileReport {
    let mut rep = FileReport::new(path, "unknown", None);
    rep.add(Finding::new(
        "SYS-000",
        Severity::High,
        Impact::Incomplete,
        msg.to_string(),
    ));
    rep.verdict = Verdict::Error;
    rep
}

pub fn scan_file(path: &Path) -> FileReport {
    let p = path.display().to_string();
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) => return error_report(&p, &format!("cannot stat: {e}")),
    };
    if meta.is_dir() {
        return error_report(&p, "is a directory");
    }
    let size = meta.len();
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(e) => return error_report(&p, &format!("cannot open: {e}")),
    };
    let mut prefix = [0u8; 64];
    let n = f.read(&mut prefix).unwrap_or(0);
    let _ = f.seek(SeekFrom::Start(0));
    let fmt = detect_format(&prefix[..n], &p);
    match fmt {
        Format::Gguf => {
            let mut r = BufReader::new(f);
            gguf::scan(&mut r, size, size, &p)
        }
        Format::Safetensors => {
            let mut r = BufReader::new(f);
            safetensors::scan(&mut r, size, size, &p)
        }
        Format::Zip => pickle::scan_zip(BufReader::new(f), size, &p),
        Format::Pickle => {
            if size > pickle::MAX_PICKLE_BYTES {
                let mut rep = FileReport::new(&p, "pickle", Some(size));
                rep.add(Finding::new(
                    "PKL-004",
                    Severity::Medium,
                    Impact::Incomplete,
                    format!(
                        "pickle file is {size} bytes, above the {} byte scan limit",
                        pickle::MAX_PICKLE_BYTES
                    ),
                ));
                rep
            } else {
                let mut buf = Vec::with_capacity(size as usize);
                if let Err(e) = f.read_to_end(&mut buf) {
                    return error_report(&p, &format!("read error: {e}"));
                }
                pickle::scan_pickle_report(&buf, &p)
            }
        }
        Format::Json => match read_text(&mut f, MAX_CONFIG_BYTES) {
            Ok((text, complete)) => {
                let mut rep = config::scan_json_file(&text, &p);
                if !complete && rep.findings.iter().all(|f| f.rule != "CFG-000") {
                    rep.add(Finding::new(
                        "CFG-005",
                        Severity::Low,
                        Impact::Incomplete,
                        "file larger than 32 MiB: only the first 32 MiB were scanned",
                    ));
                }
                rep
            }
            Err(e) => error_report(&p, &format!("read error: {e}")),
        },
        Format::Template => match read_text(&mut f, MAX_CONFIG_BYTES) {
            Ok((text, complete)) => {
                let mut rep = config::scan_template_file(&text, &p);
                if !complete {
                    rep.add(Finding::new(
                        "CFG-005",
                        Severity::Low,
                        Impact::Incomplete,
                        "template larger than 32 MiB: only the first 32 MiB were scanned",
                    ));
                }
                rep
            }
            Err(e) => error_report(&p, &format!("read error: {e}")),
        },
        Format::Text => match read_text(&mut f, MAX_CONFIG_BYTES) {
            Ok((text, _)) => config::scan_text_file(&text, &p, "text"),
            Err(e) => error_report(&p, &format!("read error: {e}")),
        },
        Format::Unknown => {
            let mut rep = FileReport::new(&p, "unknown", Some(size));
            rep.add(Finding::new(
                "SYS-001",
                Severity::Low,
                Impact::Incomplete,
                "unrecognised format: not GGUF, safetensors, pickle, ZIP, JSON or a known config",
            ));
            rep
        }
    }
}

fn read_text<R: Read>(r: &mut R, max: u64) -> std::io::Result<(String, bool)> {
    let mut buf = Vec::new();
    r.take(max + 1).read_to_end(&mut buf)?;
    let complete = buf.len() as u64 <= max;
    buf.truncate(max as usize);
    Ok((String::from_utf8_lossy(&buf).into_owned(), complete))
}

fn is_ignored(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    matches!(
        name,
        ".git" | "node_modules" | "__pycache__" | ".venv" | "venv"
    )
}

fn is_target(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(
        ext.as_str(),
        "gguf"
            | "safetensors"
            | "bin"
            | "pt"
            | "pth"
            | "ckpt"
            | "pkl"
            | "pickle"
            | "joblib"
            | "dill"
            | "json"
            | "jinja"
            | "j2"
            | "model"
            | "yaml"
            | "yml"
    ) {
        return true;
    }
    if ext.is_empty() {
        // Ollama / HF cache blobs: extensionless files inside a `blobs` folder.
        let in_blobs = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case("blobs"))
            .unwrap_or(false);
        if in_blobs {
            return true;
        }
    }
    false
}

/// Scan a file or walk a directory recursively. Never follows symlinks.
pub fn scan_path(path: &Path, max_files: usize) -> Report {
    let mut rep = Report::new(path.display().to_string());
    if path.is_dir() {
        let mut skipped = 0usize;
        let mut truncated = false;
        for entry in WalkDir::new(path)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !is_ignored(e.path()))
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            if !is_target(entry.path()) {
                skipped += 1;
                continue;
            }
            if is_blob_path(entry.path()) && !blob_is_scannable(entry.path()) {
                skipped += 1;
                continue;
            }
            if rep.files.len() >= max_files {
                truncated = true;
                break;
            }
            rep.push(scan_file(entry.path()));
        }
        rep.notes.push(format!(
            "{} file(s) scanned, {skipped} non-model file(s) skipped{}",
            rep.files.len(),
            if truncated {
                format!(", file limit {max_files} reached")
            } else {
                String::new()
            }
        ));
        if truncated {
            rep.notes
                .push("INCOMPLETE: raise --max-files to scan the remaining files".to_string());
        }
        if rep.files.is_empty() {
            rep.notes
                .push("no model or config file found: nothing was verified".to_string());
            rep.verdict = Verdict::Incomplete;
        }
    } else {
        rep.push(scan_file(path));
    }
    rep.finalize();
    rep
}

/// Well-known local model stores on this machine.
pub fn known_model_dirs() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut homes: Vec<PathBuf> = Vec::new();
    for key in ["USERPROFILE", "HOME"] {
        if let Some(v) = std::env::var_os(key) {
            homes.push(PathBuf::from(v));
        }
    }
    for home in &homes {
        for rel in [
            ".ollama/models",
            ".cache/huggingface/hub",
            ".lmstudio/models",
            ".cache/lm-studio/models",
            "ComfyUI/models",
            "Documents/ComfyUI/models",
        ] {
            let p = home.join(rel);
            if p.is_dir() && !out.contains(&p) {
                out.push(p);
            }
        }
    }
    if let Some(la) = std::env::var_os("LOCALAPPDATA") {
        let p = PathBuf::from(la).join("lm-studio").join("models");
        if p.is_dir() && !out.contains(&p) {
            out.push(p);
        }
    }
    if let Ok(c) = std::env::var("COMFYUI_DIR") {
        let p = PathBuf::from(c);
        if p.is_dir() && !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

pub fn scan_known_dirs(max_files: usize) -> Report {
    let dirs = known_model_dirs();
    let mut rep = Report::new("inventory");
    if dirs.is_empty() {
        rep.notes
            .push("no known model store found (Ollama, HF cache, LM Studio, ComfyUI)".to_string());
        rep.verdict = Verdict::Incomplete;
        rep.finalize();
        return rep;
    }
    let mut total_files = 0usize;
    for d in dirs {
        rep.notes.push(format!("store: {}", d.display()));
        let sub = scan_path(&d, max_files.saturating_sub(rep.files.len()).max(1));
        if sub.files.is_empty() {
            rep.notes.push(format!(
                "store {}: no scannable model or config file",
                d.display()
            ));
            continue;
        }
        rep.notes.extend(sub.notes);
        rep.verdict = rep.verdict.combine(sub.verdict);
        for f in sub.files {
            total_files += 1;
            rep.push(f);
        }
    }
    if total_files == 0 {
        rep.verdict = Verdict::Incomplete;
    }
    rep.finalize();
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safetensors_extension_routes_corrupt_files_to_validator() {
        let bad = [0xffu8; 10];
        assert_eq!(
            detect_format(&bad, "model.safetensors"),
            Format::Safetensors
        );
    }

    #[test]
    fn extensionless_blobs_are_sniffed() {
        assert_eq!(detect_format(b"{\"a\":1}", "sha256-abc"), Format::Json);
        assert_eq!(detect_format(b"  [1,2]", "sha256-abc"), Format::Json);
        assert_eq!(
            detect_format(b"\xef\xbb\xbf{\"a\":1}", "sha256-abc"),
            Format::Json
        );
        assert_eq!(
            detect_format(b"Apache License\nVersion 2.0", "sha256-abc"),
            Format::Text
        );
        assert_eq!(
            detect_format(&[0x06, 0x00, 0x00, 0x00, 0xff, 0xfe], "sha256-abc"),
            Format::Unknown
        );
        assert_eq!(
            detect_format(b"GGUF\x03\x00\x00\x00", "sha256-abc"),
            Format::Gguf
        );
    }

    #[test]
    fn empty_directory_is_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let rep = scan_path(dir.path(), 10);
        assert_eq!(rep.verdict, Verdict::Incomplete, "{:?}", rep.notes);
    }

    #[test]
    fn directory_with_only_non_model_files_is_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("README.md"), b"hello").unwrap();
        let rep = scan_path(dir.path(), 10);
        assert_eq!(rep.verdict, Verdict::Incomplete, "{:?}", rep.notes);
    }

    #[test]
    fn binary_blobs_are_skipped_json_blobs_are_scanned() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = dir.path().join("blobs");
        std::fs::create_dir_all(&blobs).unwrap();
        std::fs::write(
            blobs.join("sha256-bin"),
            [0u8, 1, 2, 3, 255, 254, 0, 7, 9, 9],
        )
        .unwrap();
        std::fs::write(blobs.join("sha256-json"), b"{\"schemaVersion\":2}").unwrap();
        let rep = scan_path(dir.path(), 10);
        assert_eq!(rep.files.len(), 1, "{:?}", rep.files);
        assert_eq!(rep.verdict, Verdict::Clean, "{:?}", rep.files[0].findings);
    }
}
