<!-- Before merging, run docs/release-protocol.md. -->

## What this changes

<!-- And why. The diff already shows what; explain the reason it is not obvious. -->

## How it was verified

<!-- Delete what does not apply. -->

- [ ] `cargo test` passes
- [ ] `cargo clippy --all-targets` is clean
- [ ] `cargo fmt --check` is clean
- [ ] `cargo audit` reports no vulnerabilities
- [ ] `opensast scan .` passes its own quality gate
- [ ] Any absolute security claim in README.md / SECURITY.md is still true of the code
- [ ] Ran against `testdata/vulnerable/` and checked the output
- [ ] Ran a scan against a real repository

## If this adds or changes an engine

- [ ] Parser test built from **real captured output**, not hand-written JSON
- [ ] Severity mapping has a stated rationale in a comment
- [ ] Container still runs with `--network none` unless it genuinely needs
      network, with the reason in a comment
- [ ] Image pinned to a specific tag in `src/config.rs`

## If this changes the database schema

- [ ] A migration was added to `migrate()` in `src/store.rs` — `CREATE TABLE IF
      NOT EXISTS` does not alter an existing table, so upgrades break without one
