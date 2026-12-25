# Ideas and roadmap

What is already in v0.1, then where the project can go. Items marked **next** are small enough for a focused PR; **research** items need data or experiments.

## Shipped in v0.1

* Local scan: GGUF, SafeTensors, pickle (raw + ZIP/PyTorch), configs, chat templates, Modelfile, ComfyUI workflow nodes.
* Hugging Face pre-flight: metadata + Range header scan (8 → 96 MiB adaptive) + publisher reputation.
* Lockfile (`lock` / `verify`), inventory of known local stores, JSON and SARIF output, `rules` listing.

## Trust and provenance

1. **Template diff against the base model** (next) — `weightsentinel repo X --diff-base`: fetch the base model's `tokenizer_config.json` / `chat_template.jinja`, normalise whitespace and compare. A derived GGUF that adds lines to the template is the highest-signal anomaly available from headers alone.
2. **Hash provenance** (next) — compare a local file's SHA-256 with the Hugging Face LFS `oid` (or the Ollama digest) of the upstream file; a mismatch means the file was re-uploaded or altered after download. Combine with `lock` so the verdict carries the hash.
3. **Commit-history audit** (next) — list the repo commits touching `*.gguf` / `*.safetensors` / `tokenizer_config.json`; flag a template or weight file replaced after the initial upload (the "plant-first, arm-later" pattern).
4. **Typosquat radar** (next) — edit-distance between an unknown repo name and the top-1000 model names ("huihui-al" vs "huihui-ai", "Qwen3.5" vs "Qwen35"); a lookalike name from a new account is a strong triage signal.
5. **Publisher lineage graph** (research) — build the base-model chain (model → base_model → base_model …) and flag conversions claiming a base they do not descend from.

## Detection depth

6. **Template sandbox render** (next, high value) — render the template with a Rust Jinja engine (`minijinja`) under fuel/memory caps against adversarial scenarios (system + user + tool messages, unicode, long context) and score: unexpected commands, covert instructions, conditional triggers that only fire on certain content. The template is data, never executed by Python. This catches what substring rules miss.
7. **Pickle VM hardening** (next) — resolve `copyreg` EXT opcodes, follow `getattr` gadget chains, detect stacked pickles (a second pickle stream after STOP) and base64/zlib-wrapped inner pickles; compare globally against a known-good import allowlist to cut false positives.
8. **Rule packs / signatures** (next) — ship YARA-compatible rule files for documented malicious templates (Malspark / Pillar samples), signed and versioned, with `weightsentinel rules --update`. Antivirus-style content updates without shipping a new binary.
9. **Weight forensics** (research) — cheap statistics from tensor headers or sampled blocks: NaN/Inf ratio, extreme outlier channels, embedding norm outliers. Indicators only, never a verdict on their own.
10. **Detonation sandbox** (research, opt-in) — run a pickle in an isolated worker (Windows AppContainer, Linux seccomp + network namespace), capture file writes and network connects; any outbound connection or write outside a temp dir → `MALICIOUS`. This would cover stealthy pickles that static allowlists miss.
11. **ComfyUI custom-node audit** (next) — scan custom node folders: install scripts, `subprocess`/`eval` in node Python files, unpinned `requirements.txt`, workflow JSON referencing unknown node types.

## Workflow and ecosystem

12. **GitHub Action + pre-commit hook** (next) — `weightsentinel scan --format sarif` already feeds code scanning; add a composite action and a `pre-commit` entry.
13. **Model card badge** (next) — shields.io endpoint JSON written by `lock`, plus an SVG badge: `weightsentinel | CLEAN | a1b2c3d4`.
14. **ModelTotal — public ledger** (research) — a signed, append-only index of verdicts keyed by SHA-256 and repo commit: "VirusTotal for weights". Submissions run the header scan; the badge links to the ledger entry.
15. **Hugging Face watch bot** (next) — a scheduled Space that scans new repositories matching `abliterated|mythos|uncensored|heretic` (zero-download Range scan + template diff), posts a neutral report in Discussions, and publishes a weekly JSON watch list.
16. **Pull-time guard** (next) — `weightsentinel guard -- ollama pull X` / wrapper for `llama-cli`, `lmstudio`, `hf download`: scan before the runtime opens the file and refuse on exit 2.
17. **Watch mode** (next) — `weightsentinel watch ./models`: re-scan on change, keep a local SQLite of verdicts and diffs.
18. **Policy file** (next) — `.weightsentinel.toml`: suppressions (`rule + sha256`), custom known-publisher list, `fail_on = suspicious`, offline mode.

## Output and UX

19. `--format html` self-contained report; `--format cyclonedx` AI-BOM for compliance.
20. Markdown report (`--format md`) to paste a "Security" section into a model card.
21. `weightsentinel scan --explain RULE` showing what a rule looks for and its known false positives.

## Non-goals

* Proving a model benign.
* Detecting weight-level backdoors from static headers alone.
* Being a general antivirus.
