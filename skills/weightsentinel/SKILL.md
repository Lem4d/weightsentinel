---
name: weightsentinel
description: Scan local or Hugging Face AI models for malware, hidden payloads and poisoned chat templates before loading them. Use when asked whether a model file, a download folder, an Ollama/LM Studio/ComfyUI store or a Hugging Face repo is safe — covers GGUF, SafeTensors, PyTorch/pickle checkpoints, ZIP archives, configs and Jinja templates.
license: MIT
compatibility: Requires the weightsentinel CLI (single static binary; Rust 1.88+ only when built from source).
metadata:
  author: Lem4d
  version: "0.2.0"
  repository: https://github.com/Lem4d/weightsentinel
---

# weightsentinel — scan AI models before loading them

`weightsentinel` is a single static binary that inspects model artifacts **without ever loading or executing them**: GGUF (header, metadata KV, chat templates, data hidden after the weights), SafeTensors (header, offsets, overlaps, trailing data), pickle / PyTorch checkpoints (static opcode disassembly: `os.system`, `eval`, `subprocess`, `socket`…), ZIP containers, `config.json` (`auto_map`, `trust_remote_code`) and Jinja chat templates (SSTI gadgets, shell commands, hijack phrases, invisible Unicode). It also pre-flights Hugging Face repositories from headers only and rates the publisher (grade A–F).

## When to use

- "Is this model safe / clean / infected?" for a local file or folder, a GGUF, a `.safetensors`, a `.pt` / `.bin` / `.pkl` or a Hugging Face repo.
- "Check what models I have on this machine" (Ollama, Hugging Face cache, LM Studio, ComfyUI).
- "Did this model change since I downloaded it?" (lock / verify).
- The user mentions `abliterated`, `Mythos`, `uncensored` or `heretic` models: scan them, but **never** treat the name as a risk signal.

Don't use for: malware analysis of arbitrary binaries (use a real antivirus), or proving a model is benign (weights are not analysed).

## Install (once)

```bash
weightsentinel --version || cargo install --git https://github.com/Lem4d/weightsentinel --locked
```

No Rust toolchain? Download the latest release binary with the bundled installer:

- Linux / macOS: `curl -fsSL https://raw.githubusercontent.com/Lem4d/weightsentinel/main/skills/weightsentinel/scripts/install.sh | sh`
- Windows: `powershell -ExecutionPolicy Bypass -c "irm https://raw.githubusercontent.com/Lem4d/weightsentinel/main/skills/weightsentinel/scripts/install.ps1 | iex"`

## Pick the command

| The user gives you… | Run |
|---|---|
| a file or folder path | `weightsentinel scan "<path>" --format json` |
| a Hugging Face repo (`org/name`) | `weightsentinel repo "org/name" --format json` |
| "what's on my machine?" | `weightsentinel inventory --format json` |
| a lockfile to check | `weightsentinel verify "<lockfile>" --format json` |
| a rule ID to explain | `weightsentinel rules` |

Useful flags: `--format text|json|sarif`, `--max-files N` (directory scan, default 500), `--accept-incomplete` (CI only), `--no-color`.

MCP clients (Claude Desktop, Cursor, …) can call the same scanner through `weightsentinel mcp` (tools: `scan_path`, `scan_repo`, `verify_lock`, `list_rules`).

## Reading the result

| Verdict | Exit | Meaning | What to tell the user |
|---|---|---|---|
| `CLEAN` | 0 | every check ran, nothing found | "No malware indicators found in N files. Static check: weights were not analysed." |
| `INCOMPLETE` | 3 | checks ran, part not covered (remote scan without weights, unknown ggml type, parse error) | say exactly what was not checked; never call it clean |
| `SUSPICIOUS` | 2 | a pattern needs human review | quote the rule ID, the message and the evidence |
| `MALICIOUS` | 2 | known attack pattern | "Do not load this file." + rule ID |
| `ERROR` | 1 | file or API unreadable | report the error text |

The JSON report is `{verdict, files:[{path, format, verdict, findings:[{rule, severity, impact, message, evidence, location}], details}], notes, reputation}`.

## Answer template

1. Verdict in one line, with the file count and the scope ("header-only" for `repo`).
2. Findings: `RULE-ID — message` (at most the 5 most severe), then what it means in plain words.
3. What was NOT checked (every `INCOMPLETE` note, weights, remote limits).
4. For `repo`: publisher grade and the 2–3 signals that moved it.
5. If MALICIOUS or SUSPICIOUS: the practical next step (do not load, delete the file, report the repo).

## Pitfalls

- **`repo` never downloads weights** → it ends `INCOMPLETE` unless the file is small enough to fetch entirely. Say so; offer to download and `scan` locally for a full verdict.
- **Names are not signals.** `abliterated` / `Mythos` / `uncensored` describe weights, not safety. Judge the container and the publisher.
- A directory scan caps at `--max-files 500`; raise it when the report says the limit was reached.
- Files that are not models (README, images, `.txt`) are skipped by the directory walker on purpose.
- `--accept-incomplete` only changes the exit code; it does not make a scan complete.

## References

- `references/commands.md` — every flag, exit code and JSON field
- `references/triage.md` — step-by-step playbooks per request type
- `references/rules.md` — all 41 rule IDs and what they mean
