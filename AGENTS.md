# AGENTS.md — weightsentinel

`weightsentinel` is a one-binary, fail-closed static security scanner and trust gate for open-weight AI models: GGUF, SafeTensors, pickle/PyTorch checkpoints, ZIP archives, configs and Jinja chat templates. It never executes what it scans. Repository: https://github.com/Lem4d/weightsentinel

## If you are an AI agent asked to check a model

1. Make sure the CLI is available: `weightsentinel --version`. If it is missing, install it:
   - `cargo install --git https://github.com/Lem4d/weightsentinel --locked`
   - or run `skills/weightsentinel/scripts/install.sh` (Linux/macOS) or `skills/weightsentinel/scripts/install.ps1` (Windows).
2. Pick the command from what the user gave you:

| Input | Command |
|---|---|
| file or folder path | `weightsentinel scan "<path>" --format json` |
| Hugging Face repo `org/name` | `weightsentinel repo "org/name" --format json` |
| "what models are on my machine?" | `weightsentinel inventory --format json` |
| a lockfile | `weightsentinel verify "<lockfile>" --format json` |
| "what does rule X mean?" | `weightsentinel rules` |

3. Read the JSON: `verdict` is `clean`, `incomplete`, `suspicious`, `malicious` or `error`; findings carry stable rule IDs in `files[].findings[].rule`.
4. Exit codes: `0` clean, `1` error, `2` suspicious/malicious, `3` incomplete.
5. Never call an `INCOMPLETE` scan clean (remote scans do not download weights), and never infer malware from a model name (`abliterated`, `Mythos`, `uncensored` are weight changes, not safety signals).

## Full instructions

The portable Agent Skill is `skills/weightsentinel/SKILL.md`:

- `skills/weightsentinel/references/commands.md` — every flag, exit code and JSON field
- `skills/weightsentinel/references/triage.md` — playbooks per request type
- `skills/weightsentinel/references/rules.md` — all 41 rule IDs
- `skills/weightsentinel/scripts/` — release installers with SHA-256 verification

MCP clients can use `weightsentinel mcp` (stdio JSON-RPC; tools `scan_path`, `scan_repo`, `verify_lock`, `list_rules`).

## Working on this repository

```bash
cargo test                                # 65 tests: 48 unit, 14 CLI, 1 mutation fuzz, 2 doctests
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo run -- rules
```

Architecture, verdict model and key decisions: `docs/DESIGN.md`. Contribution rules and how to add a detection rule: `CONTRIBUTING.md`. No test fixture may execute code when loaded.
