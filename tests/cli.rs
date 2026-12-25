//! End-to-end CLI tests: real binary, real files, real exit codes.

use std::fs;
use std::path::Path;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_weightsentinel")
}

fn malicious_pickle() -> Vec<u8> {
    let mut p: Vec<u8> = vec![0x80, 0x02];
    p.extend_from_slice(b"cposix\nsystem\n");
    p.extend_from_slice(b"X\x05\x00\x00\x00hello");
    p.extend_from_slice(&[0x85, 0x52, 0x2e]);
    p
}

fn clean_pickle() -> Vec<u8> {
    let mut p: Vec<u8> = vec![0x80, 0x02, b'}'];
    p.extend_from_slice(b"X\x01\x00\x00\x00a");
    p.extend_from_slice(b"X\x01\x00\x00\x00b");
    p.extend_from_slice(b"s.");
    p
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("run weightsentinel")
}

#[test]
fn scan_malicious_pickle_exits_2() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("evil.pkl");
    fs::write(&f, malicious_pickle()).unwrap();
    let out = run(&["scan", f.to_str().unwrap(), "--no-color"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("MALICIOUS"), "{s}");
    assert!(s.contains("PKL-001"), "{s}");
}

#[test]
fn scan_clean_pickle_exits_0() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("ok.pkl");
    fs::write(&f, clean_pickle()).unwrap();
    let out = run(&["scan", f.to_str().unwrap(), "--no-color"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("CLEAN"));
}

#[test]
fn json_output_is_parseable() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("evil.pkl");
    fs::write(&f, malicious_pickle()).unwrap();
    let out = run(&["scan", f.to_str().unwrap(), "--format", "json"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(v["verdict"], "malicious");
    assert_eq!(v["files"][0]["findings"][0]["rule"], "PKL-001");
}

#[test]
fn sarif_output_has_results() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("evil.pkl");
    fs::write(&f, malicious_pickle()).unwrap();
    let out = run(&["scan", f.to_str().unwrap(), "--format", "sarif"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid sarif");
    assert_eq!(v["version"], "2.1.0");
    assert!(!v["runs"][0]["results"].as_array().unwrap().is_empty());
}

#[test]
fn directory_scan_aggregates_and_ignores_non_models() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("evil.pkl"), malicious_pickle()).unwrap();
    fs::write(dir.path().join("ok.pkl"), clean_pickle()).unwrap();
    fs::write(dir.path().join("notes.md"), b"hello").unwrap();
    let out = run(&["scan", dir.path().to_str().unwrap(), "--no-color"]);
    assert_eq!(out.status.code(), Some(2));
    let s = String::from_utf8_lossy(&out.stdout);
    assert_eq!(s.matches("[pickle]").count(), 2, "{s}");
}

#[test]
fn lock_then_verify_detects_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    fs::write(d.join("ok.pkl"), clean_pickle()).unwrap();
    let lock = d.join("weightsentinel.lock.json");

    let out = run(&[
        "lock",
        d.to_str().unwrap(),
        "--out",
        lock.to_str().unwrap(),
        "--no-color",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(lock.is_file());

    let out = run(&["verify", lock.to_str().unwrap(), "--no-color"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // Tamper: same size, different bytes.
    let mut tampered = clean_pickle();
    let last = tampered.len() - 1;
    tampered[last] = b'!';
    fs::write(d.join("ok.pkl"), tampered).unwrap();
    let out = run(&["verify", lock.to_str().unwrap(), "--no-color"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("LOCK-002"));
}

#[test]
fn rules_lists_detections() {
    let out = run(&["rules"]);
    assert_eq!(out.status.code(), Some(0));
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("GGUF-003"));
    assert!(s.contains("PKL-001"));
}

#[test]
fn empty_directory_is_incomplete_exit_3() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(&["scan", dir.path().to_str().unwrap(), "--no-color"]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("INCOMPLETE"));
}

#[test]
fn unknown_file_is_incomplete_exit_3_and_accept_incomplete_overrides() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("blob.dat");
    fs::write(&f, b"random bytes, not a model").unwrap();
    let out = run(&["scan", f.to_str().unwrap(), "--no-color"]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let out = run(&[
        "scan",
        f.to_str().unwrap(),
        "--no-color",
        "--accept-incomplete",
    ]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn bad_repo_returns_error_exit_1() {
    let out = run(&[
        "repo",
        "nonexistent-org-xyz/nonexistent-model-xyz",
        "--no-color",
    ]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn path_is_printed_for_each_file() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("evil.pkl");
    fs::write(&f, malicious_pickle()).unwrap();
    let out = run(&["scan", f.to_str().unwrap(), "--no-color"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains(Path::new("evil.pkl").to_str().unwrap()));
}

/// A pickle whose `__reduce__` would create a marker file if it were ever
/// unpickled. Scanning it must report MALICIOUS *and* leave the marker absent.
fn pickle_that_would_write_marker(marker: &Path) -> Vec<u8> {
    let cmd = format!("echo pwned > \"{}\"", marker.display());
    let cmd_bytes = cmd.as_bytes();
    let mut p: Vec<u8> = vec![0x80, 0x02];
    p.extend_from_slice(b"cposix\nsystem\n");
    p.push(b'X');
    p.extend_from_slice(&(cmd_bytes.len() as u32).to_le_bytes());
    p.extend_from_slice(cmd_bytes);
    p.extend_from_slice(&[0x85, 0x52, 0x2e]);
    p
}

#[test]
fn scanning_never_executes_the_pickle() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("pwned-marker.txt");
    let f = dir.path().join("bomb.pkl");
    fs::write(&f, pickle_that_would_write_marker(&marker)).unwrap();

    let out = run(&["scan", f.to_str().unwrap(), "--no-color"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("MALICIOUS"), "{s}");
    assert!(s.contains("PKL-001"), "{s}");
    assert!(
        !marker.exists(),
        "the scanner executed the pickle payload ({} exists)",
        marker.display()
    );
}

#[test]
fn cli_scans_pytorch_zip_and_reports_inner_pickle() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("model.pt");
    {
        let file = fs::File::create(&f).unwrap();
        let mut zw = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("archive/data.pkl", opts).unwrap();
        zw.write_all(&malicious_pickle()).unwrap();
        zw.start_file("archive/version", opts).unwrap();
        zw.write_all(b"3\n").unwrap();
        zw.finish().unwrap();
    }
    let out = run(&["scan", f.to_str().unwrap(), "--no-color"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("MALICIOUS"), "{s}");
    assert!(s.contains("PKL-001"), "{s}");
    assert!(s.contains("archive/data.pkl"), "{s}");
}

#[test]
fn mcp_stdio_server_speaks_jsonrpc() {
    use std::io::Write;
    use std::process::Stdio;

    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("evil.pkl");
    fs::write(&f, malicious_pickle()).unwrap();

    let mut child = Command::new(bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn weightsentinel mcp");
    {
        let stdin = child.stdin.as_mut().unwrap();
        let requests = [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            serde_json::json!({
                "jsonrpc":"2.0","id":3,"method":"tools/call",
                "params": {"name":"scan_path","arguments":{"path": f.to_str().unwrap()}}
            }),
        ];
        for req in &requests {
            writeln!(stdin, "{req}").unwrap();
        }
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());

    let lines: Vec<serde_json::Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).expect("each stdout line must be JSON-RPC"))
        .collect();
    assert_eq!(lines.len(), 3, "notifications must not produce a response");
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "weightsentinel");
    assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 4);
    let text = lines[2]["result"]["content"][0]["text"].as_str().unwrap();
    let v: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(v["verdict"], "malicious");
    assert_eq!(v["files"][0]["findings"][0]["rule"], "PKL-001");
}
