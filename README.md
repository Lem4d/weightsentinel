# weightsentinel

[![CI](https://github.com/Lem4d/weightsentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/Lem4d/weightsentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange)](Cargo.toml)
[![Version](https://img.shields.io/badge/version-0.2.1-informational)](CHANGELOG.md)

**One binary. Zero Python. Never executes what it scans.**

`weightsentinel` is a static security scanner and trust gate for open-weight AI models: GGUF, SafeTensors, pickle checkpoints, ZIP archives, configs and Jinja chat templates. It checks files by their bytes — not by their name — rates Hugging Face publishers, and pins every artifact in a lockfile so a later swap is caught.

```
$ weightsentinel scan ./models                    # local files or folders
$ weightsentinel repo org/model-GGUF              # Hugging Face, headers only (Range requests)
$ weightsentinel inventory                        # Ollama, HF cache, LM Studio, ComfyUI
$ weightsentinel lock ./models && weightsentinel verify
$ weightsentinel scan ./models --format sarif     # CI: JSON or SARIF 2.1.0
$ weightsentinel mcp                              # MCP server over stdio for AI agents
```

## Why

Model names are not a security signal. "abliterated", "Mythos", "uncensored" describe weights with the refusal direction removed — they say nothing about whether a file is safe to load. The real attack surface is the container:

| Format | Real risk | What weightsentinel checks |
|---|---|---|
| Pickle / PyTorch (`.pkl .pt .pth .ckpt .bin` inside a ZIP) | **Code execution at load time** — the only true "model virus" | Disassembles the pickle opcode stream, lists every GLOBAL/STACK_GLOBAL, flags dangerous callables that are invoked |
| GGUF | Poisoned Jinja chat template (agent hijack), data hidden after the last tensor | Parses the header, every KV, every tensor offset; scans templates; locates the end of the weights and inspects anything after it |
| SafeTensors | Malformed header, overlapping tensors, trailing payload, injected metadata | Validates header bounds (100 MiB cap), offsets, dtypes, overlaps, metadata text, trailing bytes |
| `config.json` / `tokenizer_config.json` | `auto_map`, `trust_remote_code`, `custom_pipelines` = repository Python code runs on load | Flags those keys, scans chat templates (including lists of templates) |
| ZIP containers | Zip bombs, path traversal, symlink entries, duplicate entries | ZIP-level checks, then scans inner pickles |
| ComfyUI workflows | `eval`-style nodes | Flags code-execution node types |
| Ollama blobs / Modelfiles | Extensionless blobs and templates | Magic-byte detection, template heuristics |

## Detection rules

Run `weightsentinel rules` for the full list. Main ones:

| Rule | Impact | Meaning |
|---|---|---|
| `PKL-001` | MALICIOUS | Dangerous callable invoked at unpickle time (e.g. `posix.system`, `subprocess.*`, `builtins.eval`, `socket.*`) |
| `PKL-002` | SUSPICIOUS | Dangerous callable imported but not invoked |
| `GGUF-003` / `ST-003` | MALICIOUS / SUSPICIOUS | Bytes hidden after the last tensor — magic bytes (MZ, ELF, ZIP, scripts, PowerShell…) escalate to MALICIOUS |
| `TPL-001` | MALICIOUS | Jinja sandbox-escape gadget (`__class__`, `__globals__`, `attr(` …) |
| `TPL-002` | MALICIOUS | Shell / code execution pattern in a template or metadata (`curl`, `wget`, `powershell`, `| sh`, `os.system` …) |
| `TPL-003` | SUSPICIOUS | Agent hijack phrase in a template ("ignore previous instructions", "run the following command" …) |
| `TPL-004` | SUSPICIOUS | Invisible / control Unicode (tag block, zero-width, bidi overrides) |
| `CFG-001` / `CFG-002` / `CFG-003` | SUSPICIOUS | `auto_map`, `trust_remote_code`, `custom_pipelines` |
| `ZIP-001`…`ZIP-004` | SUSPICIOUS | Path traversal, duplicate entry, zip bomb ratio, symlink |
| `LOCK-002` | MALICIOUS | File changed since it was locked (size or sha256) |

## Verdicts and exit codes

| Verdict | Exit | Meaning |
|---|---|---|
| `CLEAN` | 0 | Every check ran, nothing found |
| `ERROR` | 1 | File or API could not be read |
| `SUSPICIOUS` / `MALICIOUS` | 2 | Something needs a human look / known attack pattern: do not load |
| `INCOMPLETE` | 3 | Checks ran but part was not covered (remote scan without weights, unknown ggml type, parse error) |

`--accept-incomplete` turns exit 3 into 0 for CI pipelines that only want to fail on findings.

## Install

Prebuilt archives (Linux x86_64, Windows x86_64, macOS arm64/x86_64) with `.sha256` checksums are attached to every [release](https://github.com/Lem4d/weightsentinel/releases).

```bash
cargo install --git https://github.com/Lem4d/weightsentinel
# or from a clone
cargo build --release   # target/release/weightsentinel(.exe)
```

No Python, no runtime dependency, one ~3.5 MB binary for Windows, Linux and macOS.

## Usage

### Local scan

```bash
weightsentinel scan ./models              # directory: walks model/config files, skips everything else
weightsentinel scan model.gguf
weightsentinel scan ./models --format json
weightsentinel scan ./models --format sarif
```

### Hugging Face pre-flight (no weights downloaded)

```bash
weightsentinel repo huihui-ai/Huihui-Qwythos-9B-Claude-Mythos-5-1M-abliterated-GGUF
```

* Fetches repository metadata and the publisher's profile.
* Downloads only the first 8 MiB of each GGUF/SafeTensors file with HTTP `Range` (grows to 32, then 96 MiB if the header is larger).
* Parses the GGUF header, all metadata KV, the chat template and the tensor table — without touching the weights.
* Scans `config.json`, `tokenizer_config.json`, `chat_template.*` when present.
* Flags pickle-serialised weights as "download and scan locally".
* Computes a reputation heuristic (below).

```
$ weightsentinel repo fableforge-ai/Mythos-V2-9B-GGUF --max-files 1

  INCOMPLETE hf:fableforge-ai/Mythos-V2-9B-GGUF/mythos-v2-9b-IQ1_S.gguf  [gguf]  2.80 GiB
      · GGUF v3, arch=qwen35, name=Mythos v2 9b, 442 tensors, 49 KV, alignment=32
      · 1 chat template(s) found, 0 tensor type(s) unknown
      info [GGUF-004] remote scan: header and chat template checked; weights were not downloaded
  note: author=fableforge-ai ... downloads=15705 likes=6

  Reputation: grade C — 66/100 (heuristic, not a proof)
    [  =] Publisher: not in the known-publisher list
    [ +8] Downloads: 15705
    [ +4] Base model lineage: fableforge-ai/Mythos-V2-9B
    [ +4] Model card: README.md present

Verdict: INCOMPLETE (exit 3)
```

### Local inventory

```bash
weightsentinel inventory                       # Ollama, HF cache, LM Studio, ComfyUI
weightsentinel inventory --include D:/ComfyUI/models --max-files 200
```

### Lockfile

```bash
weightsentinel lock ./models                   # writes weightsentinel.lock.json (path, size, sha256, format, verdict)
weightsentinel verify                          # exit 2 if any file changed or disappeared
```

`verify` recomputes SHA-256 on every locked artifact: a same-size byte swap is still caught (`LOCK-002`).

### Library

```rust
use weightsentinel::scan::scan_path;
let report = scan_path(std::path::Path::new("./models"), 500);
println!("{}", report.verdict.as_str());
```

## Use it from any AI agent

Give an agent this repository and tell it what to scan — the skill tells it which command to run and how to report the verdict.

- **Portable Agent Skill** — [`skills/weightsentinel/SKILL.md`](skills/weightsentinel/SKILL.md), with `references/` (CLI reference, triage playbooks, all 41 rules) and `scripts/` (release installers). Works in Claude Code (`cp -r skills/weightsentinel ~/.claude/skills/`), Hermes, Codex, Gemini CLI, opencode and any agent that reads `SKILL.md` or `AGENTS.md`.
- **Claude Code plugin** — inside Claude Code: `/plugin marketplace add Lem4d/weightsentinel` then `/plugin install weightsentinel@weightsentinel`.
- **MCP server** — `weightsentinel mcp` speaks newline-delimited JSON-RPC 2.0 over stdio and exposes `scan_path`, `scan_repo`, `verify_lock` and `list_rules`.

```json
{ "mcpServers": { "weightsentinel": { "command": "weightsentinel", "args": ["mcp"] } } }
```

- **`AGENTS.md` / `GEMINI.md`** — at the repository root, picked up by coding agents when the repo is in context.
- **Installers** — `skills/weightsentinel/scripts/install.sh` (Linux/macOS) and `install.ps1` (Windows) download the latest release binary and verify its SHA-256.

Example prompt: *"Clone https://github.com/Lem4d/weightsentinel and tell me whether `D:\ComfyUI\models` is safe to load."*

## Reputation heuristic (Hugging Face)

Starts at 50 and adds signals. It is a heuristic to prioritise human review, never a proof.

| Signal | Weight |
|---|---|
| Known publisher / quantizer (mradermacher, bartowski, lmstudio-community, huihui-ai, unsloth, official orgs…) | +15 |
| Account age ≥ 1 year / ≥ 90 days / < 30 days | +10 / +5 / −20 |
| Followers ≥ 1000 / ≥ 100 / < 5 | +8 / +4 / −5 |
| Published models ≥ 20 | +4 |
| Pro account | +2 |
| Repo age ≥ 180 days / < 7 days | +5 / −10 |
| Repo modified > 60 days after creation | −3 |
| Downloads ≥ 10k / ≥ 1k / < 10 | +8 / +4 / −5 |
| Likes ≥ 100 / ≥ 10 | +4 / +2 |
| Base model lineage declared | +4 (else −3) |
| Gated repo | +2 |
| Model card (README.md) present | +4 (else −10) |
| Pickle-serialised weights in repo | −15 |
| Python modules in repo | −5 |

Grades: A ≥ 85, B ≥ 70, C ≥ 55, D ≥ 40, F below.

## Performance

* 69 SafeTensors files (97 GB total, ComfyUI store) scanned in **0.26 s** — headers only, weights are never read.
* Remote scan of a 5.4 GB GGUF: one 8–32 MiB Range request, seconds.
* `lock` streams SHA-256 with a 4 MiB buffer.

## How it compares

| | Language | Pickle opcodes | GGUF template + trailing | SafeTensors | Configs | HF remote pre-flight | Publisher reputation | Lockfile | SARIF |
|---|---|---|---|---|---|---|---|---|---|
| picklescan | Python | ✅ | – | – | – | – | – | – | – |
| modelscan | Python | ✅ | – | – | – | – | – | – | – |
| fickling | Python | ✅ | – | – | – | – | – | – | – |
| modelaudit | Python + Rust | ✅ | partial | ✅ | ✅ | – | – | – | ✅ |
| gguf-radar | Python | – | ✅ | partial | partial | ✅ | – | – | – |
| weightscan | Rust | partial | ✅ | ✅ | ✅ | ✅ | – | ✅ | – |
| **weightsentinel** | **Rust, single binary** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

All of these are good tools; weightsentinel's bet is the combination: one dependency-free binary, a fail-closed verdict model, reputation, and a lockfile that makes the scan a gate rather than a one-off report. For research-grade weaknesses of static scanners (stealthy pickles, weight-level backdoors), see [docs/IDEAS.md](docs/IDEAS.md).

## Limitations

* **Static only.** Pickle opcodes, headers, templates and metadata are inspected; weights are not analysed. A backdoor baked into the weights is out of scope.
* **Remote scans are header-only** and therefore end in `INCOMPLETE` when the file is larger than the fetched prefix. Download the file and scan it locally for a `CLEAN`/`MALICIOUS` verdict.
* **The pickle scanner** is a static opcode interpreter: unknown opcodes and truncated streams produce `INCOMPLETE` (PKL-003).
* **Reputation is a heuristic**, not a security control. A high grade does not mean the model is benign.
* **Unknown GGUF tensor types** make the end-of-weights check impossible: the file is reported `INCOMPLETE` (GGUF-004).

## Tests and CI

```bash
cargo test        # 65 tests: 48 unit, 14 end-to-end CLI, 1 mutation fuzz, 2 doctests
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Documentation

* [docs/DESIGN.md](docs/DESIGN.md) — architecture, verdict model, decisions
* [docs/IDEAS.md](docs/IDEAS.md) — roadmap and community ideas
* [docs/RULES.md](docs/RULES.md) — generated rule list (`weightsentinel rules`)
* [docs/TESTING.md](docs/TESTING.md) — how to test and verify (automated suites, 5-minute smoke test, adversarial campaign)
* [CHANGELOG.md](CHANGELOG.md) — release history
* [CONTRIBUTING.md](CONTRIBUTING.md) — how to add a detection rule and run the checks
* [SECURITY.md](SECURITY.md) — reporting vulnerabilities in weightsentinel
* [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Contributor Covenant 2.1
* Library API: `cargo doc --no-deps --open`

## License

MIT — see [LICENSE](LICENSE).
