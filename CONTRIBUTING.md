# Contributing to OpenSAST

## Getting set up

```bash
cargo build
cargo test          # 30 unit tests, no Docker needed
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The test suite deliberately does not require Docker or a running SonarQube.
Parsers are tested against captured engine output, which is why fixtures live
inline in `src/engines.rs` — if an upstream tool changes its JSON shape, a test
should fail before a user does.

## Layout

| File | Responsibility |
| --- | --- |
| `src/model.rs` | `Finding`, `Severity`, fingerprinting, the quality gate |
| `src/engines.rs` | The `Engine` trait and the Semgrep / gitleaks / Trivy implementations |
| `src/sonar.rs` | SonarQube provisioning, analysis, reading issues back |
| `src/scan.rs` | Orchestration and cross-engine merging |
| `src/store.rs` | SQLite |
| `src/server.rs` | HTTP API, embedded dashboard |
| `src/report.rs` | SARIF and HTML export |
| `web/` | Dashboard, baked into the binary at build time |

## Adding an engine

1. Add a variant to `EngineId` in `src/model.rs`, plus its `as_str`, `parse` and
   `all()` entries.
2. Implement `Engine` in `src/engines.rs`:
   - `purpose()` — one line explaining what gap it fills. It shows in the UI and
     in `opensast engines`, so say what it *adds*, not what it is.
   - `plan()` — the container invocation. **Default to `network: None`.** Only
     ask for a network if the tool genuinely needs to fetch something, and say
     why in a comment.
   - `parse()` — map its output onto `Finding`. Parse from `serde_json::Value`
     rather than generated structs so a new upstream field does not break scans.
   - `applies()` — skip trees the engine cannot say anything about.
3. Add it to `default_engines()` and `Images` in `src/config.rs`, pinned to a
   specific tag.
4. **Write a parser test with real captured output.** This is the bar for a new
   engine; run the tool by hand and paste what it actually produced.

## Things that will come up in review

- **Severity mapping needs a rationale.** Every engine has its own scale. If you
  map one onto ours, say why in a comment — future readers cannot reconstruct it.
- **No `innerHTML` in `web/`.** Findings contain repository-controlled strings.
  Build the DOM with `createElement` and `textContent`.
- **Do not widen container privileges.** No `--network host`, no added
  capabilities, no writable `/src` mount. There is a test asserting the first.
- **An engine failing must not fail the scan.** Degrade and report it. A scan
  where *every* engine failed is an error, not a clean result — that distinction
  matters and is tested.
- **Do not log secrets.** gitleaks runs with `--redact` for this reason.

## Before a merge or a release

Follow [docs/release-protocol.md](docs/release-protocol.md). Every step in it
has caught a real defect in this repository, and the list says which.

## Commits and pull requests

Conventional commits (`feat:`, `fix:`, `docs:`, `chore:`, `test:`). Explain *why*
in the body when the reason is not obvious from the diff — the diff already shows
what changed.

Keep pull requests focused. A new engine, a parser fix and a UI change are three
pull requests, not one.
