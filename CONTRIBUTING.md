# Contributing to weightsentinel

Thanks for helping make open-weight models safer to load. Bug reports, new detection rules, false-positive reports and documentation fixes are all welcome.

## Ground rules

- **Never execute a model artifact in tests or examples.** Every test fixture is generated in code (see `src/scan/*/tests` and `tests/cli.rs`).
- Detection rules must produce findings that carry a stable rule ID, a severity and an impact (see `src/verdict.rs`).
- A new rule needs a test with a synthetic positive fixture and, when relevant, a negative fixture proving no false positive.
- Keep the tool dependency-light: prefer literal substring scans and small hand-written parsers over new crates.

## Development setup

```bash
git clone https://github.com/FRTDev/weightsentinel
cd weightsentinel
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo run -- rules
```

Rust 1.88 or newer (edition 2024 with let-chains).

## Adding a detection rule

1. Pick the prefix for the engine: `GGUF-`, `ST-` (SafeTensors), `PKL-`, `ZIP-`, `CFG-`, `TPL-`, `HF-`, `LOCK-`, `SYS-`.
2. Emit a `Finding::new("RULE-ID", Severity::…, Impact::…, "message")` with `.evidence(…)` and `.location(…)` where useful.
3. Register the rule in `report::RULES` (used by `weightsentinel rules` and SARIF rule metadata).
4. Add the unit test next to the engine.
5. Regenerate the rule reference: `cargo run -- rules > docs/RULES.md` (wrap in a fenced block as in the existing file).

Impact semantics: `Info` never changes a verdict, `Incomplete` → exit 3, `Suspicious` → exit 2, `Malicious` → exit 2 and should be reserved for patterns with no benign explanation.

## Code style

- `cargo fmt` and `cargo clippy --all-targets -- -D warnings` must be clean.
- Comments explain *why*; rule messages are written for the person reading the report.
- Public library items are documented (`cargo doc --no-deps` must not warn).

## Pull request checklist

- [ ] `cargo test` passes
- [ ] `cargo clippy --all-targets -- -D warnings` is clean
- [ ] `cargo fmt --check` is clean
- [ ] `docs/RULES.md` regenerated if a rule was added or changed
- [ ] `CHANGELOG.md` updated under `[Unreleased]`
- [ ] No fixture that would execute code if loaded

## Reporting false positives

Open an issue with the rule ID, the file format, the relevant header/template excerpt (redact secrets) and what the legitimate model does. False positives on popular honest models are treated as bugs with priority.

## Commit messages

Short imperative subject, then a body explaining what and why. Example:

```
Add PKL-005 for stacked pickle streams

A second pickle stream after STOP is accepted by pickle.loads in
some loaders and bypasses single-stream scanners.
```
