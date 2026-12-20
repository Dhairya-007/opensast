# Release protocol

Run this before every merge to `main` and before every tag. It exists because
each step here has already caught something real in this repository — the notes
say what.

Nothing in it is optional on the grounds that the change "looks small". The
missing-migration bug shipped once, and the credential-exposing scan path was
introduced by a feature that had nothing to do with credentials.

## 1. The build is clean

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Treat a clippy warning as a finding, not noise. Two genuine bugs in this
repository were first reported as dead-code warnings: `Survey.has_git` was
unused because gitleaks was never scanning git history, and `ENGINE_TIMEOUT`
was unused because no engine was actually bounded.

## 2. Dependencies carry no known vulnerabilities

```sh
cargo audit
```

A security tool shipping a vulnerable dependency is the one headline worth
avoiding. This found `RUSTSEC-2026-0459`, a SQLite CVE reachable through
`libsqlite3-sys`, and flagged `chrono` as unmaintained.

An unmaintained crate is not an emergency, but do not let it sit: replace it
while the usage is still small.

## 3. Scan OpenSAST with OpenSAST

```sh
opensast scan .
```

Every engine, not a subset. This step used to read
`--engines semgrep,trivy`, and that is how the worst bug in the project's
history survived three releases: the SonarQube container was missing the
network alias the scanner resolves it by, so the `sonar` engine analysed
nothing from 0.2.0 to 0.2.2 — and the prescribed command excluded `sonar`, so
the protocol could not see it. The same subset hid Trufflehog reporting
OpenSAST's own `target/` artifacts and `.git/objects` as leaked credentials.

A check that cannot fail is not a check. If an engine is on by default, this
step runs it.

The gate must pass. Findings under `testdata/` are suppressed by
`.opensast-ignore` because that tree is deliberately broken; everything else is
real.

This found the image running as root, every GitHub Action pinned to a mutable
tag, and Dependabot with no cooldown. If the tool cannot be pointed at its own
source and come back clean, it has no business being pointed at anyone else's.

## 4. Security review of the diff

Read the changed code specifically for what an attacker controls. The standing
list for this project:

- **Anything that reaches the filesystem from an HTTP parameter.** Canonicalize
  and compare after resolution, never before — a string check misses a symlink
  inside the tree pointing out of it.
- **Anything that becomes a process argument.** A credential in argv is readable
  by every user on the host through `ps` and `/proc/<pid>/cmdline`. Pass secrets
  through the environment, by name.
- **Anything a scanned repository controls** — file paths, rule messages, code
  snippets — reaching the DOM. `textContent`, not `innerHTML`.
- **Container flags.** No `--network host`, no added capabilities, no writable
  source mount. There is a test asserting the first.
- **Scan roots.** The state directory holds the SonarQube token and the
  database, and is never a source tree.

## 5. Claims in the documentation are still true

Grep the README and `SECURITY.md` for absolute statements and check each one
against the code. "The dashboard never uses `innerHTML`" was true when written
and false two features later. A security claim the code contradicts costs more
credibility than the claim ever bought.

## 6. CI is green on the pull request

```sh
gh pr checks
```

All jobs, not just the test matrix. The `dependency audit` job is the one most
likely to fail on a change that touched no Rust at all.

## 7. Repository settings are still on

```sh
gh api repos/OWNER/REPO --jq '.security_and_analysis'
```

Secret scanning, push protection, Dependabot alerts and security updates.

Push protection rejected this repository's first push, over fabricated API keys
in the test fixture. That was the correct outcome. The resolution is to remove
the credentials — not to allow-list them, and not to assemble them from
fragments so the scanner cannot see them. Both of those teach people to work
around the exact warning this project exists to raise.

## 8. Tag and release

```sh
git tag vX.Y.Z && git push origin vX.Y.Z
```

`.github/workflows/release.yml` builds the binaries and the container image.
Afterwards, confirm the published image does **not** bind a remote address by
default — that mistake was already made once, and it silently disabled the only
control protecting an unauthenticated API.
