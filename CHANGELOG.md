# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-26

### Added

- `weightsentinel mcp`: Model Context Protocol server over stdio (newline-delimited JSON-RPC 2.0; `initialize`, `ping`, `tools/list`, `tools/call`) exposing `scan_path`, `scan_repo`, `verify_lock` and `list_rules`.
- Portable Agent Skill in `skills/weightsentinel/`: `SKILL.md`, `references/commands.md`, `references/triage.md`, `references/rules.md`, plus release installers `scripts/install.sh` and `scripts/install.ps1` (SHA-256 verified).
- `AGENTS.md` and `GEMINI.md` at the repository root for coding agents.
- Claude Code plugin manifests: `.claude-plugin/plugin.json` and `.claude-plugin/marketplace.json` (`/plugin marketplace add Lem4d/weightsentinel`).
- 7 new tests: 6 MCP unit tests and one end-to-end MCP stdio session in the CLI suite (53 tests total: 38 unit, 13 CLI, 2 doctests).

## [0.1.0] - 2026-12-25

### Added

- `weightsentinel scan <path…>`: static scan of files and directories, format detected by magic bytes.
  - **GGUF**: header, KV metadata, chat templates, tensor table, ggml type sizes, trailing-data detection with payload signatures.
  - **SafeTensors**: header bounds (100 MiB cap), offset/dtype/shape validation, overlap detection, `__metadata__` text scan, trailing-data detection.
  - **Pickle**: static opcode interpreter (protocols 0–5) resolving `GLOBAL` / `STACK_GLOBAL` / `INST` and call sites (`REDUCE`, `NEWOBJ`, `NEWOBJ_EX`, `OBJ`); dangerous callable classification; never executes code.
  - **ZIP / PyTorch checkpoints**: path traversal, duplicate entries, symlink entries, compression-ratio bombs, inner `*.pkl` / `data.pkl` scanning.
  - **Configs / templates**: `auto_map`, `trust_remote_code`, `custom_pipelines`, ComfyUI code-execution nodes, Jinja SSTI gadgets, shell patterns, hijack phrases, invisible Unicode, base64 blobs.
- `weightsentinel repo <org/name>`: Hugging Face pre-flight from headers only (HTTP Range 8 → 96 MiB), publisher reputation heuristic (0–100, grade A–F, weighted signals).
- `weightsentinel inventory`: scans Ollama, Hugging Face cache, LM Studio and ComfyUI model stores.
- `weightsentinel lock` / `weightsentinel verify`: SHA-256 lockfile with verdicts; detects modified, missing and unreadable artifacts.
- `weightsentinel rules`: lists all 41 detection rules.
- Output formats: human text (ANSI), JSON, SARIF 2.1.0.
- Exit codes: 0 clean, 1 error, 2 suspicious/malicious, 3 incomplete (`--accept-incomplete` for CI).
- Library crate (`weightsentinel::scan`, `hf`, `rules`, `lockfile`, `report`, `verdict`).
- 46 tests: 32 unit, 12 end-to-end CLI, 2 doctests — including a proof that scanning a booby-trapped pickle never runs its payload.
- CI workflow (Linux, Windows, macOS) and tagged release workflow producing signed-checksum archives.

[Unreleased]: https://github.com/Lem4d/weightsentinel/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Lem4d/weightsentinel/releases/tag/v0.2.0
[0.1.0]: https://github.com/Lem4d/weightsentinel/releases/tag/v0.1.0
