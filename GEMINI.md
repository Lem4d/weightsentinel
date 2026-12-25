# GEMINI.md — weightsentinel

Follow `AGENTS.md` for the full agent instructions and `skills/weightsentinel/SKILL.md` for the portable skill.

Quick version: `weightsentinel` is a single-binary static scanner for AI models that never executes them.

- Local file/folder → `weightsentinel scan "<path>" --format json`
- Hugging Face repo → `weightsentinel repo "org/name" --format json`
- Local stores → `weightsentinel inventory --format json`
- Lockfile → `weightsentinel verify "<lockfile>" --format json`

Exit codes: 0 clean, 1 error, 2 suspicious/malicious, 3 incomplete. An `incomplete` verdict is not clean (remote scans do not download weights). Never treat a model name (`abliterated`, `Mythos`, `uncensored`) as a malware signal.
