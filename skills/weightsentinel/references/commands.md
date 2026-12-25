# weightsentinel CLI reference

Binary: `weightsentinel` (single static executable, v0.2.0, MIT).
Exit codes: `0` CLEAN · `1` ERROR · `2` SUSPICIOUS or MALICIOUS · `3` INCOMPLETE.

## Global flags

| Flag | Effect |
|---|---|
| `--format text\|json\|sarif` | output format (default `text`; `sarif` is SARIF 2.1.0 for code scanning) |
| `--no-color` | disable ANSI colors |
| `--accept-incomplete` | exit 0 instead of 3 when the verdict is INCOMPLETE (CI convenience only) |

## `weightsentinel scan <PATH>…`

Scans files or directories; format is detected by magic bytes, not by extension.

- Formats: GGUF, SafeTensors, pickle (raw or inside ZIP/PyTorch `.pt`), ZIP, JSON configs, `.jinja` templates, Modelfile, ComfyUI workflow nodes.
- `--max-files N` (default 500) caps a directory walk. Non-model files are skipped.
- Directory scans never follow symlinks.

## `weightsentinel repo <ORG/NAME>`

Hugging Face pre-flight, headers only.

- Fetches repository metadata and the publisher profile.
- Downloads the first 8 MiB of each `.gguf` / `.safetensors` with an HTTP `Range` request, growing to 32 then 96 MiB when the header does not fit.
- Scans `config.json`, `tokenizer_config.json`, `chat_template.*` when present.
- Flags pickle-serialised weights as "download and scan locally".
- Adds a reputation grade (A ≥ 85, B ≥ 70, C ≥ 55, D ≥ 40, F below) with weighted signals.
- `--max-files N` (default 8) caps remote model files; `--no-remote` only fetches metadata and small configs.
- Sets `HF_TOKEN` to authenticate (optional, only sent to huggingface.co).

## `weightsentinel inventory`

Scans the known local stores: `~/.ollama/models`, `~/.cache/huggingface/hub`, LM Studio models, ComfyUI `models` folders (and `$COMFYUI_DIR`). Add extra folders with `--include <dir>`.

## `weightsentinel lock <PATH>… [--out FILE]`

Scans the paths, computes SHA-256 of every artifact and writes `weightsentinel.lock.json`:
`{version, tool, entries:[{path, size, sha256, format, verdict}]}`.
Default output `weightsentinel.lock.json`, paths relative to the working directory.

## `weightsentinel verify [LOCKFILE]`

Recomputes size and SHA-256 of every locked file.

- `LOCK-002` — size or hash changed since the lock (impact: MALICIOUS, exit 2)
- `LOCK-003` — file missing (INCOMPLETE)
- `LOCK-004` — file unreadable (INCOMPLETE)

## `weightsentinel rules`

Prints the rule table (`Rule ID`, `Severity`, `Title`).

## `weightsentinel mcp`

Model Context Protocol server over stdio (newline-delimited JSON-RPC 2.0, protocol `2025-06-18`).
Supports `initialize`, `ping`, `tools/list`, `tools/call`.

| Tool | Arguments | Returns |
|---|---|---|
| `scan_path` | `path`, `max_files?`, `format?` | JSON report of a local scan |
| `scan_repo` | `repo`, `max_files?`, `no_remote?`, `format?` | JSON report + reputation |
| `verify_lock` | `lockfile?`, `format?` | JSON report |
| `list_rules` | — | rule table text |

Example client configuration:

```json
{
  "mcpServers": {
    "weightsentinel": { "command": "weightsentinel", "args": ["mcp"] }
  }
}
```

## JSON report shape

```json
{
  "tool": "weightsentinel",
  "version": "0.2.0",
  "target": "./models",
  "verdict": "clean",
  "notes": ["2 file(s) scanned, 0 non-model file(s) skipped"],
  "reputation": { "score": 100, "grade": "A", "signals": [{"label": "Known publisher", "value": "huihui-ai", "weight": 15}] },
  "files": [
    {
      "path": "./models/model.gguf",
      "format": "gguf",
      "size": 5980000000,
      "verdict": "incomplete",
      "findings": [
        {"rule": "GGUF-004", "severity": "info", "impact": "incomplete",
         "message": "remote scan: header and chat template checked; weights were not downloaded"}
      ],
      "details": ["GGUF v3, arch=qwen35, name=..., 442 tensors, 46 KV, alignment=32"]
    }
  ]
}
```

`severity` is for display (`info` → `critical`), `impact` drives the verdict (`info` does not change it).

## Install scripts

- `skills/weightsentinel/scripts/install.sh` — Linux/macOS, installs to `~/.local/bin` (override with `INSTALL_DIR`), verifies SHA-256.
- `skills/weightsentinel/scripts/install.ps1` — Windows, installs to `%LOCALAPPDATA%\Programs\weightsentinel`, verifies SHA-256.
