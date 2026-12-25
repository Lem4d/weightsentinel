# weightsentinel — design

## Intent

Give anyone who downloads open-weight models a single, dependency-free gate that answers three questions before a loader touches the file:

1. Is this container hiding executable code? (pickle opcodes, trailing payloads, ZIP tricks)
2. Does its template or metadata try to steer the agent or the user? (Jinja gadgets, shell commands, hijack phrases, invisible Unicode, `auto_map`)
3. Who published it, and does the artifact match what was scanned later? (reputation heuristic, lockfile)

Non-goals: proving a model benign, detecting weight-level backdoors, or replacing a full AV engine.

## Constraints

* **Never execute the artifact.** No pickle import, no template rendering, no model loading.
* **One static binary.** Rust, no Python runtime, no network dependency at scan time except the `repo` subcommand.
* **Bounded work.** Every length read from a file is capped (strings 64 MiB, arrays 1e9 elements, ZIP entries 100k, pickle 512 MiB, config 32 MiB) so a hostile header cannot allocate unbounded memory.
* **Fail closed.** Anything not checked yields `INCOMPLETE` (exit 3), never `CLEAN`.

## Threat model

| Vector | Example | Covered by |
|---|---|---|
| Pickle deserialisation | `pytorch_model.bin` calling `os.system` via `__reduce__` | `PKL-001/002`, pickle VM |
| Nested pickle in checkpoint | `.pt` ZIP with `archive/data.pkl` | `scan_zip` → inner pickle scan |
| Poisoned chat template | GGUF `tokenizer.chat_template` telling an agent to `curl … \| sh` | `TPL-002`, `TPL-001` |
| Covert instructions | Zero-width / Unicode-tag payload, "ignore previous instructions" | `TPL-003`, `TPL-004` |
| Hidden payload after weights | PE/ELF/ZIP appended after the last GGUF or SafeTensors tensor | `GGUF-003`, `ST-003` |
| Repository code execution | `config.json` `auto_map`, `trust_remote_code`, `custom_pipelines` | `CFG-001..003` |
| Archive abuse | Zip-slip, symlink entries, zip bombs, duplicate names | `ZIP-001..004` |
| Supply-chain swap | Same URL, different bytes after first review | `lock` / `verify` (`LOCK-002`) |
| Malicious publisher | Brand-new account, no card, pickle weights | reputation signals |

### Not covered (v0.1)

* Weight-level backdoors / trojans (statistical or trigger-based).
* Dynamic behaviour after loading (see `IDEAS.md` → detonation sandbox).
* Stealthy pickles built only from allowlisted gadgets.
* Authenticity of a remote file: the remote verdict covers headers and templates only.

## Architecture

```
src/
  main.rs        clap CLI, output dispatch, exit codes
  lib.rs         library surface (re-exports)
  verdict.rs     Severity, Impact, Verdict, Finding, FileReport, Report, Reputation
  rules.rs       dangerous callable table, template/text patterns, payload signatures
  report.rs      text (ANSI), JSON, SARIF 2.1.0 rendering + RULES table
  lockfile.rs    sha256 lock/verify
  hf.rs          Hugging Face API client, ModelMeta/UserMeta, reputation, Range scan
  mcp.rs         Model Context Protocol server over stdio (JSON-RPC 2.0, four tools)
  scan/
    mod.rs       magic-byte format detection, file/dir walk, known local stores
    gguf.rs      GGUF parser + template + trailing-data check
    safetensors.rs  SafeTensors validator
    pickle.rs    pickle opcode VM, ZIP/PyTorch container scanner
    config.rs    JSON configs, tokenizer/chat templates, Modelfile, ComfyUI nodes
tests/cli.rs     end-to-end binary tests (exit codes, JSON, SARIF, lock/verify)
```

### Data flow

```
path ──► detect_format(prefix, name) ──► gguf | safetensors | zip | pickle | json | template | text
                                               │
                  findings (rule, severity, impact, evidence, location)
                                               │
                            FileReport.verdict = max(impact)  (or Clean)
                                               │
                   Report.verdict = combine(files, notes) ──► text / json / sarif ──► exit code
```

### Verdict model

Each finding carries an **Impact**: `Info` (no effect), `Incomplete`, `Suspicious`, `Malicious`. A file verdict is the strongest impact found; a report verdict is the strongest file verdict (`Clean < Incomplete < Error < Suspicious < Malicious`). This keeps severity (how loud to print it) separate from impact (what it does to the verdict): an `INFO` remote note never turns a scan yellow, and a high-severity-but-unproven pattern stays `SUSPICIOUS`.

Exit codes: 0 CLEAN, 1 ERROR, 2 SUSPICIOUS/MALICIOUS, 3 INCOMPLETE.

### GGUF engine (`scan/gguf.rs`)

Reads magic/version/tensor count/KV count, then every KV. String values for keys containing `template` are collected; string arrays with that key are joined. Big arrays (tokenizer vocabularies) are skipped by seek, with element counts bounded. Then the tensor table: each entry gives dims, ggml type and offset; `ne = Π dims`, size = `ceil(ne / block) * bytes_per_block` from a ggml type table covering F32/F16/BF16, Q4_0…Q8_0, K-quants, IQ-quants, I8–F64, TQ1_0/TQ2_0. Unknown types set `unknown_types > 0` → `INCOMPLETE`. The expected end of file is `align_up(data_start + max(offset + size), alignment)`; anything beyond it is read (first 4 KiB) and passed to the payload signature table (MZ, ELF, ZIP, 7z, gzip, xz, bzip2, RAR, Mach-O, shebang, PowerShell, `<script`). A signature → `MALICIOUS`; opaque trailing bytes → `SUSPICIOUS`.

### SafeTensors engine (`scan/safetensors.rs`)

Reads the 8-byte LE header length (rejects 0 or > 100 MiB), parses JSON, validates each tensor's `data_offsets` against the data section, checks `numel × dtype size == end - begin` for known dtypes, sorts ranges to detect overlaps, scans `__metadata__` strings with the text heuristics, and flags any data after the highest tensor end.

### Pickle engine (`scan/pickle.rs`)

A small stack machine over the pickle opcode stream (protocols 0–5). It tracks `Str`, `Global(module, name)` and markers on a stack, a memo map, and records every GLOBAL / STACK_GLOBAL / INST reference and every REDUCE / NEWOBJ / NEWOBJ_EX / OBJ call. `STACK_GLOBAL` resolves `module` + `name` from the two top strings. `classify_callable` maps `(module, name)` to a risk: OS commands (`os/posix/nt.system`, `popen`, `exec*`, `spawn*`), `subprocess`, `pty`, `commands`, builtins `eval/exec/compile/__import__`, `socket`/`urllib`/`http`/`requests`/`ftplib`/`smtplib`, `ctypes`, `marshal`, `importlib`, `shutil`, `timeit`, nested `pickle.loads`, … Unknown opcodes or truncation → `PKL-003` `INCOMPLETE`. ZIP files are opened with the `zip` crate: path traversal, duplicates, symlinks, compression-ratio bombs, and every `*.pkl` / `data.pkl` entry is scanned.

### Config engine (`scan/config.rs`)

Recursive JSON walk (depth 32): flags `auto_map`, `custom_pipelines`, `trust_remote_code: true`, ComfyUI `class_type` values in an eval list, scans every `chat_template` value (string, list of strings or `{name, template}` objects) and any string containing invisible Unicode with the full text heuristics.

### Hugging Face (`hf.rs`)

`GET /api/models/{repo}` → author, dates, downloads, likes, gated, siblings, `cardData.base_model` (string / list / object). `GET /api/users/{author}/overview` with fallback to `/api/organizations/{author}/overview`. Small config files are fetched raw and scanned. Model files are fetched with `Range: bytes=0-N`, starting at 8 MiB and growing ×4 up to 96 MiB when the header does not fit; the scanner then runs with `available < file_size`, which skips the trailing-data check and records `INCOMPLETE`.

### Reputation

Additive from 50 (see README table). Signals are emitted with their weight so the user sees exactly why a grade was given. A grade is a triage aid, not a safety claim.

### Lockfile

`lock` scans paths, then streams SHA-256 (4 MiB buffer) for every artifact and writes `{path, size, sha256, format, verdict}` sorted by path. `verify` re-hashes and reports `LOCK-002` (changed), `LOCK-003` (missing), `LOCK-004` (unreadable). Paths are stored relative to the working directory when possible.

### MCP server (`mcp.rs`)

`weightsentinel mcp` reads newline-delimited JSON-RPC 2.0 on stdin and writes one JSON line per request on stdout. Notifications (no `id`) produce no output. Supported methods: `initialize` (protocol `2025-06-18`, tool capability, server instructions), `ping`, `tools/list`, `tools/call`; unknown methods return `-32601`. Tools: `scan_path` (local scan, JSON or text report), `scan_repo` (Range pre-flight + reputation), `verify_lock`, `list_rules`. Tool-level failures (missing argument, unreadable lockfile) are returned as `isError: true` content, not JSON-RPC errors. The server holds no state beyond stdout and opens no socket.

## Key decisions

| Decision | Why |
|---|---|
| Rust, single binary | User rule; no Python runtime to trust; fast header parsing (97 GB of SafeTensors in 0.26 s) |
| Magic-byte detection before extensions | Ollama blobs have no extension; a `.bin` can be ZIP or pickle |
| Header-only remote scan | A 20 GB model is checked in seconds; weights cannot be verified remotely anyway, so the verdict is honestly `INCOMPLETE` |
| Impact separate from severity | Avoids `INFO` findings flipping verdicts and lets unproven patterns stay `SUSPICIOUS` |
| No name-based heuristics | "abliterated" / "Mythos" are weight modifications, not malware signals |
| Fail closed | `CLEAN` only when every check ran |
| No `regex` crate | All text checks are literal substring scans on ASCII-lowercased text (offsets stay valid, binary stays small) |

## Testing

* 48 unit tests: synthetic GGUF builder (clean, trailing MZ, template shell, legit Qwen template, truncated data section, truncated remote prefix, full prefix), SafeTensors builder (clean, overlap, trailing, metadata), pickle byte streams (proto 2 `posix.system`, proto 4 `STACK_GLOBAL nt.system`, benign dict, torch-like `collections.OrderedDict`, truncated), ZIP with malicious `data.pkl`, zip-slip, config `auto_map` / poisoned template list / UTF-8 BOM / ComfyUI eval node, format sniffing of extensionless blobs, reputation scoring, lock/verify tamper, MCP request handling (`initialize`, notifications, `tools/list`, unknown method, `tools/call` scan and argument error).
* 14 end-to-end CLI tests running the compiled binary: exit codes 0/1/2/3, JSON and SARIF parsing, directory aggregation, empty directory → INCOMPLETE, lock → verify → tamper, `--accept-incomplete`, `rules`, ZIP checkpoint scan, a proof that scanning a pickle that would write a marker file never creates it, and a full MCP stdio session.
* 2 doctests on the library entry points (`scan_path`, `scan_repo`).
* `tests/torture.rs`: 400 deterministic mutants (80 per format × GGUF, SafeTensors, pickle, ZIP, JSON) — no panic, no `ERROR` verdict, outcomes spread across the four regular verdicts.

The adversarial campaign that drove 0.2.1 (71 hand-built edge cases, 2,400 mutants, MCP fuzz) and every bug it surfaced are documented in [`TESTING.md`](TESTING.md).
