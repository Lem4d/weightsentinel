# Triage playbooks

Five request shapes and how to answer them. Every command works with `--format json`; parse `verdict` first, then `findings[].rule`.

## A. "Is this model safe?" — local file or folder

1. `weightsentinel scan "<path>" --format json`
2. Read `verdict`:
   - `clean` → say what was scanned (N files, formats), that weights were not analysed, and stop.
   - `incomplete` → list every finding with `impact: "incomplete"` (remote scan, unknown ggml type, parse error). Never call it clean.
   - `suspicious` / `malicious` → quote the 1–5 most severe findings: `RULE-ID`, `message`, `evidence`. `malicious` = do not load.
3. If the directory hit `--max-files`, say so and offer to re-run with a higher limit.

## B. "Is this Hugging Face repo safe?" — pre-flight, no weight download

1. `weightsentinel repo "org/name" --format json`
2. The report's `verdict` is `incomplete` unless the file fit entirely in the fetched prefix (8 → 96 MiB). Say clearly: "header and chat template checked, weights not downloaded".
3. Report the reputation: `grade` (A–F), `score`/100 and the 2–3 signals with the largest weights (`Known publisher`, `Account age`, `Downloads`, `Model card`, `Pickle-serialised files`…). It is a heuristic, not a proof.
4. If `HF-004` appears (pickle-serialised weights), recommend: download the file and run `weightsentinel scan` on it — `repo` cannot scan pickles remotely.
5. To get a full verdict, download the GGUF/SafeTensors file and run playbook A.

## C. "What models are on my machine?"

1. `weightsentinel inventory --format json`
2. Summarise per verdict: total files, how many clean, and every non-clean file with its path and rule IDs.
3. If no store was found, suggest `--include <dir>` for a custom ComfyUI/LM Studio folder.

## D. "Did this model change since I downloaded it?"

1. First time: `weightsentinel lock "<path>"` → writes `weightsentinel.lock.json` (sha256 + verdict per artifact).
2. Later: `weightsentinel verify "weightsentinel.lock.json" --format json`.
3. `LOCK-002` → the file changed (size or sha256): treat as `malicious`, tell the user to delete and re-download from the original source.
4. `LOCK-003` → file missing; `LOCK-004` → unreadable.

## E. "Mythos / abliterated / uncensored models — are they malware?"

Scan the container; do not reason from the name.

- `abliterated`, `Mythos`, `uncensored`, `heretic` describe weights with the refusal direction removed. They say nothing about executable content.
- Run playbook A (local) or B (remote). Report only what the findings say.
- Add one line of context if useful: the real risks are pickle files (`.bin`, `.pt`, `.pkl`), poisoned chat templates in GGUF, `auto_map` / `trust_remote_code` in `config.json`, and look-alike re-uploads by unknown accounts.

## F. MCP tools (when connected through `weightsentinel mcp`)

| Tool | Use |
|---|---|
| `scan_path` | same as playbook A; returns the JSON report as text |
| `scan_repo` | same as playbook B |
| `verify_lock` | same as playbook D step 2 |
| `list_rules` | look up a rule ID before explaining a finding |

MCP tool results never set `isError` for bad verdicts — read the JSON `verdict` field.

## Severity cheat sheet

| Rule prefix | Covered surface |
|---|---|
| `PKL-` | pickle / PyTorch code execution |
| `GGUF-`, `ST-` | model container structure, trailing payloads |
| `TPL-` | Jinja template / metadata injection |
| `CFG-` | config keys that run repository code, ComfyUI nodes |
| `ZIP-` | archive abuse inside checkpoints |
| `HF-` | Hugging Face pre-flight limitations |
| `LOCK-` | post-scan tampering |
| `SYS-` | unreadable / unknown files |
