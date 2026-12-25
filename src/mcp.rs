//! Minimal Model Context Protocol (MCP) server over stdio.
//!
//! Newline-delimited JSON-RPC 2.0. Supports `initialize`, `ping`,
//! `tools/list` and `tools/call` with four tools: `scan_path`, `scan_repo`,
//! `verify_lock`, `list_rules`. No network listener, no state beyond stdout.

use std::io::{self, BufRead, Write};
use std::path::Path;

use serde_json::{Value, json};

use crate::hf::{self, RepoOptions};
use crate::lockfile;
use crate::report;
use crate::scan;
use crate::verdict::Report;

/// MCP protocol revision advertised in `initialize`.
pub const PROTOCOL_VERSION: &str = "2025-06-18";

const INSTRUCTIONS: &str = "weightsentinel statically scans open-weight AI models (GGUF, SafeTensors, \
pickle/PyTorch checkpoints, ZIP archives, configs, chat templates) for malware, hidden payloads and \
poisoned templates without ever executing them. Use scan_path for local files or directories, \
scan_repo for a Hugging Face repository (headers only, no weight download), verify_lock to check \
pinned artifacts, list_rules to explain a rule ID. Verdicts: CLEAN (checks ran, nothing found), \
INCOMPLETE (part not verified), SUSPICIOUS, MALICIOUS, ERROR. Model names are never a signal.";

/// Run the MCP server on stdin/stdout until EOF. Returns the process exit code.
pub fn serve() -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                let _ = writeln!(
                    out,
                    "{}",
                    error_response(Value::Null, -32700, &format!("parse error: {e}"))
                );
                let _ = out.flush();
                continue;
            }
        };
        if let Some(resp) = handle_request(&request) {
            if writeln!(out, "{resp}").is_err() {
                break;
            }
            let _ = out.flush();
        }
    }
    0
}

/// Handle one JSON-RPC message. Returns `None` for notifications.
pub fn handle_request(request: &Value) -> Option<Value> {
    let id = request.get("id").cloned();
    let method = request.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = request.get("params").cloned().unwrap_or(Value::Null);

    match method {
        "initialize" => Some(ok_response(
            id.unwrap_or(Value::Null),
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": crate::TOOL, "version": crate::VERSION },
                "instructions": INSTRUCTIONS
            }),
        )),
        "notifications/initialized" | "notifications/cancelled" => None,
        "ping" => Some(ok_response(id.unwrap_or(Value::Null), json!({}))),
        "tools/list" => Some(ok_response(
            id.unwrap_or(Value::Null),
            json!({ "tools": tools() }),
        )),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let payload = match call_tool(name, &args) {
                Ok(text) => json!({
                    "content": [{ "type": "text", "text": text }],
                    "isError": false
                }),
                Err(message) => json!({
                    "content": [{ "type": "text", "text": message }],
                    "isError": true
                }),
            };
            Some(ok_response(id.unwrap_or(Value::Null), payload))
        }
        other => id.map(|id| error_response(id, -32601, &format!("method not found: {other}"))),
    }
}

fn ok_response(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error_response(id: Value, code: i32, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Tool definitions advertised by `tools/list`.
pub fn tools() -> Value {
    json!([
        {
            "name": "scan_path",
            "description": "Statically scan local model files or a directory (GGUF, SafeTensors, pickle/PyTorch, ZIP, configs, chat templates) without executing them. Returns a JSON report with verdict and rule-coded findings.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "File or directory to scan" },
                    "max_files": { "type": "integer", "minimum": 1, "description": "Maximum files for a directory scan (default 500)" },
                    "format": { "type": "string", "enum": ["json", "text"], "description": "json (default) or human-readable text" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "scan_repo",
            "description": "Pre-flight a Hugging Face repository from headers only (HTTP Range, no weight download): chat templates, configs, pickle-file presence, publisher reputation grade. Remote scans end INCOMPLETE when weights were not verified.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "Repository id, e.g. org/model-GGUF" },
                    "max_files": { "type": "integer", "minimum": 1, "description": "Maximum model files inspected remotely (default 8)" },
                    "no_remote": { "type": "boolean", "description": "Only fetch metadata and small config files" },
                    "format": { "type": "string", "enum": ["json", "text"], "description": "json (default) or human-readable text" }
                },
                "required": ["repo"]
            }
        },
        {
            "name": "verify_lock",
            "description": "Verify artifacts against a weightsentinel lockfile (sha256 + size). Reports LOCK-002 when a file changed since it was locked, LOCK-003 when missing.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "lockfile": { "type": "string", "description": "Path to the lockfile (default weightsentinel.lock.json)" },
                    "format": { "type": "string", "enum": ["json", "text"], "description": "json (default) or human-readable text" }
                }
            }
        },
        {
            "name": "list_rules",
            "description": "List every detection rule ID with its severity and title, to explain a finding.",
            "inputSchema": { "type": "object", "properties": {} }
        }
    ])
}

fn call_tool(name: &str, args: &Value) -> Result<String, String> {
    match name {
        "scan_path" => {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument: path".to_string())?;
            let max_files = args
                .get("max_files")
                .and_then(|v| v.as_u64())
                .unwrap_or(500) as usize;
            let report = scan::scan_path(Path::new(path), max_files);
            Ok(format_report(&report, args))
        }
        "scan_repo" => {
            let repo = args
                .get("repo")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument: repo".to_string())?;
            let options = RepoOptions {
                max_files: args.get("max_files").and_then(|v| v.as_u64()).unwrap_or(8) as usize,
                no_remote: args
                    .get("no_remote")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            };
            let report = hf::scan_repo(repo, &options);
            Ok(format_report(&report, args))
        }
        "verify_lock" => {
            let lockfile = args
                .get("lockfile")
                .and_then(|v| v.as_str())
                .unwrap_or(lockfile::DEFAULT_LOCK);
            let report = lockfile::verify_lock(Path::new(lockfile))?;
            Ok(format_report(&report, args))
        }
        "list_rules" => Ok(report::render_rules()),
        other => Err(format!("unknown tool: {other}")),
    }
}

fn format_report(report: &Report, args: &Value) -> String {
    match args.get("format").and_then(|v| v.as_str()) {
        Some("text") => report::render_text(report, false),
        _ => report::render_json(report),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_returns_server_info_and_tools() {
        let req = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}});
        let resp = handle_request(&req).unwrap();
        assert_eq!(resp["result"]["serverInfo"]["name"], "weightsentinel");
        assert_eq!(resp["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert!(
            resp["result"]["instructions"]
                .as_str()
                .unwrap()
                .contains("scan_path")
        );
    }

    #[test]
    fn notifications_have_no_response() {
        let req = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
        assert!(handle_request(&req).is_none());
    }

    #[test]
    fn tools_list_contains_the_four_tools() {
        let req = json!({"jsonrpc":"2.0","id":2,"method":"tools/list"});
        let resp = handle_request(&req).unwrap();
        let names: Vec<&str> = resp["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec!["scan_path", "scan_repo", "verify_lock", "list_rules"]
        );
    }

    #[test]
    fn unknown_method_is_jsonrpc_error() {
        let req = json!({"jsonrpc":"2.0","id":9,"method":"does/not/exist"});
        let resp = handle_request(&req).unwrap();
        assert_eq!(resp["error"]["code"], -32601);
    }

    #[test]
    fn scan_path_tool_returns_malicious_json() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("evil.pkl");
        let mut p: Vec<u8> = vec![0x80, 0x02];
        p.extend_from_slice(b"cposix\nsystem\n");
        p.extend_from_slice(b"X\x02\x00\x00\x00id");
        p.extend_from_slice(&[0x85, 0x52, 0x2e]);
        std::fs::write(&f, p).unwrap();

        let req = json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params": {"name":"scan_path","arguments": {"path": f.to_string_lossy()}}
        });
        let resp = handle_request(&req).unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let v: Value = serde_json::from_str(text).unwrap();
        assert_eq!(v["verdict"], "malicious");
        assert_eq!(v["files"][0]["findings"][0]["rule"], "PKL-001");
    }

    #[test]
    fn scan_path_tool_missing_path_is_tool_error() {
        let req = json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params": {"name":"scan_path","arguments": {}}
        });
        let resp = handle_request(&req).unwrap();
        assert_eq!(resp["result"]["isError"], true);
    }
}
