//! Lockfile: pin sha256 + verdict of every model artifact, then verify later
//! to detect silent replacement (TOCTOU / re-download / tampering).

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::scan;
use crate::verdict::{FileReport, Finding, Impact, Report, Severity, Verdict};

pub const DEFAULT_LOCK: &str = "weightsentinel.lock.json";

#[derive(Debug, Serialize, Deserialize)]
pub struct LockFile {
    pub version: u32,
    pub tool: String,
    pub entries: Vec<LockEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockEntry {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub format: String,
    pub verdict: Verdict,
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 4 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let out = hasher.finalize();
    Ok(hex(&out))
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn short(h: &str) -> &str {
    h.get(0..12).unwrap_or(h)
}

/// Scan the given paths and pin every artifact (relative to the cwd when
/// possible).
pub fn build_lock(paths: &[PathBuf], max_files: usize) -> LockFile {
    let mut files: Vec<FileReport> = Vec::new();
    for p in paths {
        let rep = scan::scan_path(p, max_files);
        files.extend(rep.files);
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut entries = Vec::new();
    for f in files {
        let path = PathBuf::from(&f.path);
        if !path.is_file() {
            continue;
        }
        let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let sha = sha256_file(&path).unwrap_or_default();
        let rel = path
            .strip_prefix(&cwd)
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|_| path.clone());
        entries.push(LockEntry {
            path: rel.display().to_string().replace('\\', "/"),
            size,
            sha256: sha,
            format: f.format,
            verdict: f.verdict,
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    LockFile {
        version: 1,
        tool: format!("{} {}", crate::TOOL, crate::VERSION),
        entries,
    }
}

pub fn write_lock(lock: &LockFile, out: &Path) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(lock)?;
    fs::write(out, json)
}

pub fn verify_lock(lock_path: &Path) -> Result<Report, String> {
    let text = fs::read_to_string(lock_path).map_err(|e| format!("cannot read lockfile: {e}"))?;
    let lock: LockFile =
        serde_json::from_str(&text).map_err(|e| format!("invalid lockfile: {e}"))?;
    let base = lock_path.parent().unwrap_or_else(|| Path::new("."));
    let mut rep = Report::new(lock_path.display().to_string());

    for e in &lock.entries {
        let p = base.join(&e.path);
        let mut fr = FileReport::new(&e.path, &e.format, Some(e.size));
        match fs::metadata(&p) {
            Ok(m) => {
                if m.len() != e.size {
                    fr.add(Finding::new(
                        "LOCK-002",
                        Severity::High,
                        Impact::Malicious,
                        format!(
                            "size changed since lock: {} bytes locked, {} bytes now",
                            e.size,
                            m.len()
                        ),
                    ));
                }
                match sha256_file(&p) {
                    Ok(h) if h == e.sha256 => {}
                    Ok(h) => fr.add(Finding::new(
                        "LOCK-002",
                        Severity::High,
                        Impact::Malicious,
                        format!(
                            "sha256 changed since lock: {} -> {}",
                            short(&e.sha256),
                            short(&h)
                        ),
                    )),
                    Err(err) => fr.add(Finding::new(
                        "LOCK-004",
                        Severity::Medium,
                        Impact::Incomplete,
                        format!("cannot read file: {err}"),
                    )),
                }
            }
            Err(_) => fr.add(Finding::new(
                "LOCK-003",
                Severity::Medium,
                Impact::Incomplete,
                "locked file is missing",
            )),
        }
        rep.push(fr);
    }
    rep.finalize();
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_then_detect_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("model.gguf");
        fs::write(&f, b"GGUF-not-really").unwrap();
        // Use sha directly, then tamper.
        let h1 = sha256_file(&f).unwrap();
        fs::write(&f, b"GGUF-changed!!").unwrap();
        let h2 = sha256_file(&f).unwrap();
        assert_ne!(h1, h2);
        assert_eq!(h1.len(), 64);

        let lock = LockFile {
            version: 1,
            tool: "weightsentinel test".into(),
            entries: vec![LockEntry {
                path: "model.gguf".into(),
                size: 10,
                sha256: h1,
                format: "gguf".into(),
                verdict: Verdict::Clean,
            }],
        };
        let lp = dir.path().join("weightsentinel.lock.json");
        write_lock(&lock, &lp).unwrap();
        let rep = verify_lock(&lp).unwrap();
        assert!(
            rep.files
                .iter()
                .any(|x| x.findings.iter().any(|fd| fd.rule == "LOCK-002"))
        );
    }
}
