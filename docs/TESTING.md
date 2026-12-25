# Testing and verifying weightsentinel

Three layers: automated `cargo test`, a five-minute manual smoke test, and an adversarial
campaign (edge-case fixtures + mutation fuzzing) that can be re-run at any time.

## 1. Automated checks (what CI runs)

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

| Suite | Tests | Covers |
|---|---|---|
| Unit tests in `src/` | 48 | Per-engine fixtures and regressions: GGUF builder (clean, trailing MZ, trailing opaque, template shell, legit Qwen template, unknown ggml type, truncated prefix, truncated data section, absurd KV count, huge alignment, template array, invisible Unicode), SafeTensors (clean, overlap, OOB offsets, reversed offsets, dtype/shape mismatch, unknown dtype, trailing script, truncation, metadata), pickle (proto 0/2/4/5, `os.system`, `STACK_GLOBAL nt.system`, `builtins.eval`, benign dict, torch `OrderedDict`, unknown opcode, huge declared string, stack flood, EXT1), ZIP (malicious `data.pkl`, zip-slip, zero-heavy entry), config (auto_map, trust_remote_code, poisoned template string and list, UTF-8 BOM, 60-level nesting, ComfyUI eval node), format detection and blob sniffing, reputation scoring, lock/verify tamper, MCP request handling |
| `tests/cli.rs` | 14 | The compiled binary end to end: exit codes 0/1/2/3, JSON and SARIF validity, directory aggregation, empty directory → INCOMPLETE, `--max-files` note, lock → verify → tamper, `--accept-incomplete`, `rules`, ZIP checkpoint scan, MCP stdio session, and **a pickle that would write a marker file if unpickled never creates it** |
| `tests/torture.rs` | 1 | 400 deterministic mutants (80 per format × GGUF, SafeTensors, pickle, ZIP, JSON, 1–8 mutations each): no panic, no `ERROR` verdict, outcomes spread across clean/incomplete/suspicious/malicious |
| Doctests | 2 | `scan_path` and `scan_repo` examples compile |

## 2. Manual smoke test (5 minutes)

```bash
cargo build --release
BIN=./target/release/weightsentinel        # .exe on Windows
$BIN --version

# a) booby-trapped pickle -> MALICIOUS PKL-001, exit 2, payload NOT executed
python -c "import pickle,os
class E:
    def __reduce__(self): return (os.system, ('echo pwned',))
pickle.dump({'s': E()}, open('evil.pkl','wb'))"
$BIN scan evil.pkl --no-color; echo "exit=$?"

# b) clean pickle -> CLEAN, exit 0
python -c "import pickle; pickle.dump({'weights':[1,2,3]}, open('ok.pkl','wb'))"
$BIN scan ok.pkl --no-color; echo "exit=$?"

# c) Hugging Face pre-flight, headers only -> INCOMPLETE, grade shown
$BIN repo huihui-ai/Huihui-Qwythos-9B-Claude-Mythos-5-1M-abliterated-GGUF --max-files 1 --no-color

# d) local stores (Ollama, HF cache, LM Studio, ComfyUI) -> CLEAN on this machine
$BIN inventory --no-color

# e) lock, verify, tamper -> LOCK-002, exit 2
$BIN lock ok.pkl --out demo.lock.json
$BIN verify demo.lock.json; echo "exit=$?"
printf 'x' >> ok.pkl
$BIN verify demo.lock.json --no-color; echo "exit=$?"

# f) MCP over stdio
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
              '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | $BIN mcp
```

Expected results:

| Command | Verdict | Exit |
|---|---|---|
| `scan evil.pkl` | `MALICIOUS`, `PKL-001` (`nt.system` / `posix.system` invoked) | 2 |
| `scan ok.pkl` | `CLEAN` | 0 |
| `repo …-abliterated-GGUF --max-files 1` | `INCOMPLETE` (weights not downloaded), reputation A for huihui-ai | 3 |
| `inventory` | `CLEAN` after blob sniffing (no false positive on tokenizer vocabularies) | 0 |
| `verify` after `printf 'x' >> ok.pkl` | `LOCK-002` sha256 changed | 2 |
| `mcp` | two JSON-RPC lines, `serverInfo` + four tools | 0 |

Sanity checks for the numbers: `$BIN rules | wc -l` lists 41 rules, and on a ComfyUI store
`$BIN scan D:/ComfyUI/models` scans 69 files (58 SafeTensors, 97 GB) in ~0.25 s because only
headers are read.

## 3. Exit codes as CI assertions

| Verdict | Exit | Typical CI use |
|---|---|---|
| `CLEAN` | 0 | pass |
| `ERROR` | 1 | unreadable artifact / API failure: fail |
| `SUSPICIOUS` / `MALICIOUS` | 2 | fail the pipeline |
| `INCOMPLETE` | 3 | warn; `--accept-incomplete` turns it into 0 for header-only gates |

`--format sarif` feeds GitHub code scanning; `--format json` is stable for scripts.

## 4. Adversarial campaign

Run during development on the release binary (results from the 0.2.1 hardening pass):

* **71 hand-built edge cases** across every engine and the CLI/MCP surface — 71 passed after fixes.
* **2,400 random mutants** (6 corpora × 400: GGUF, SafeTensors, pickle, `.pt` ZIP, JSON config,
  Jinja template; 1–12 random mutations each: bit flips, insertions, deletions, truncations,
  duplicated slices, injected `u32` values). Result: 0 panics, 0 timeouts, 0 invalid JSON,
  every exit code in {0, 2, 3}.
* **MCP fuzz**: 200 random lines (garbage, truncated JSON, unknown methods, bad tool names) →
  199 valid JSON-RPC responses (one empty line), 0 invalid, no crash.

Edge-case categories covered: zero-byte and magic-only files; truncated files at 5/30/60/95 %;
`u64::MAX` header lengths; absurd KV counts; huge alignment; unknown ggml/dtype values;
templates as string arrays; JSON with BOM; 60-level JSON nesting; proto 0/1/2/4/5 pickles;
pickle truncated at every byte offset; nested ZIP pickles; zip-slip entries; zero-heavy
checkpoints; `HTTPS` repo URLs; paths with spaces and Unicode; unwritable lockfile output;
corrupt lockfile; MCP parse errors, string ids, unknown tools.

### What the campaign found and fixed (0.2.1)

| Symptom | Cause | Fix |
|---|---|---|
| `inventory` reported `MALICIOUS` on a Whisper vocabulary blob | `powershell` matched the token `ĠPowerShell` inside a 412 KiB vocab text | word-boundary matching for shell/hijack patterns, `powershell` → `powershell -` / `powershell.exe`, text blobs > 64 KiB skipped |
| `inventory` ended `INCOMPLETE` with dozens of `SYS-001` | unknown binary blobs (CTranslate2 `model.bin`, manifests) scanned as "unknown" | content sniffing of extensionless blobs (GGUF / ZIP / SafeTensors / JSON / small text) and silence for binary blobs |
| `scan <empty dir>` returned `CLEAN` | zero files scanned counted as success | empty result → `INCOMPLETE` (exit 3) |
| corrupt `.safetensors` reported "unrecognised format" | format detected only by magic; corrupt header falls through | `.safetensors` extension routes to the SafeTensors validator (`ST-001`) |
| JSON config with UTF-8 BOM was rejected | BOM before `{` | BOM stripped before parsing |
| truncated GGUF download flagged `SUSPICIOUS` | missing data section treated as tampering | `GGUF-002` now `INCOMPLETE` ("truncated download?") |
| `repo https://huggingface.co/org/name` returned ERROR | URL passed verbatim to the API | `normalize_repo` accepts URLs, `hf.co/`, `/tree/main`, `.git` |
| zero-heavy `.pt` checkpoints flagged `SUSPICIOUS` by zip ratio | ratio > 100 on any entry | only > 100 MiB and > 1000× is suspicious; lower ratios are `INFO` |
| large tokenizer JSON (> 8 MiB) flagged partial | config read cap was 8 MiB | cap raised to 32 MiB, and no `CFG-005` when the JSON parses |

## 5. Verifying a release

* CI matrix runs tests on Linux, Windows and macOS for every push and PR (`.github/workflows/ci.yml`).
* Tag `v*` builds four archives and attaches `.sha256` files (`.github/workflows/release.yml`);
  the release job is skipped on `workflow_dispatch` dry runs.
* Installers (`skills/weightsentinel/scripts/install.sh` / `install.ps1`) verify the `.sha256`
  before installing, and refuse on mismatch.
* Manual: `sha256sum -c weightsentinel-vX.Y.Z-<target>.tar.gz.sha256`.

## 6. Adding a case

* Engine-specific behaviour → unit test next to the engine (`src/scan/<engine>.rs`, `#[cfg(test)]`).
* CLI, exit codes, MCP stdio → `tests/cli.rs`.
* New mutation corpus or fuzz seed → `tests/torture.rs`.
* A new detection rule also needs a line in `report::RULES` and a regenerated `docs/RULES.md`
  (see `CONTRIBUTING.md`).
