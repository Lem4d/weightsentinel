## What this changes

<!-- One paragraph: what and why. Link the issue if there is one. -->

## Type

- [ ] New detection rule (rule ID: `____`)
- [ ] Bug fix
- [ ] New format / engine
- [ ] Output format / integration
- [ ] Documentation
- [ ] Refactor / performance

## Checklist

- [ ] `cargo test` passes
- [ ] `cargo clippy --all-targets -- -D warnings` is clean
- [ ] `cargo fmt --check` is clean
- [ ] Tests added or updated (positive fixture + negative fixture for a new rule)
- [ ] `report::RULES` updated and `docs/RULES.md` regenerated if a rule changed
- [ ] `CHANGELOG.md` updated under `[Unreleased]`
- [ ] No fixture executes code when loaded; no real malicious artifact committed
