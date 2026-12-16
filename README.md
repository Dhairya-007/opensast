# OpenSAST

Automated static analysis on top of **SonarQube Community Edition**, with the
security engines Community Edition does not ship — merged into one deduplicated
dashboard.

Point it at a repository. It brings up SonarQube, works out which languages are
there, runs every applicable engine, merges the results, and tells you what is
actually wrong.

```bash
opensast up                 # start SonarQube, provision a token
opensast scan ~/code/api    # scan a repo
opensast serve              # browse results at http://127.0.0.1:7878
```

---

## Why this exists

SonarQube Community Edition is excellent at code quality and genuinely useful
for security, but three gaps matter if you are using it *as* your SAST tool:

| Gap in Community Edition | What OpenSAST adds |
| --- | --- |
| No taint analysis — it cannot follow untrusted input to a dangerous sink | **Semgrep** security rulesets (injection, SSRF, deserialization, path traversal) |
| No meaningful secret detection | **gitleaks**, including the full git history, not just the working tree |
| No dependency (SCA) scanning, no IaC checks | **Trivy** for known-vulnerable dependencies and insecure infrastructure-as-code |

Every one of those is free and open source. OpenSAST is the glue: one command,
one result set, one quality gate.

## What it does on top of just running four tools

- **Cross-engine deduplication.** The same vulnerability found by SonarQube and
  Semgrep collapses into one row. Fingerprints ignore the engine and the exact
  line, so `javasecurity:S2076` and `java.lang.security.s2076` match.
- **Corroboration is surfaced.** When two engines independently flag the same
  thing, it is marked. That is a strong signal and worth triaging first.
- **New vs. existing.** Findings are compared against earlier scans of the same
  project, so you can see what *this* change introduced rather than drowning in
  the backlog.
- **One severity scale.** Four engines, four different scales, normalized to
  five levels. Semgrep rules with high impact *and* high confidence get promoted;
  Sonar's newer per-quality `impacts` are preferred over the legacy severity.
- **Remediation is kept.** When engines disagree in severity, the more severe
  view wins but the other engine's fix advice is still carried over.
- **Reports that go somewhere.** SARIF for GitHub code scanning and IDEs,
  self-contained HTML for a ticket or an email.

## Install

Needs [Docker](https://docs.docker.com/get-docker/) (running) and, to build from
source, Rust 1.75+.

```bash
git clone https://github.com/OWNER/opensast
cd opensast
cargo build --release
./target/release/opensast doctor     # check everything it depends on
```

The binary embeds the dashboard and the Compose file, so it works from any
directory — you do not need to stay in the checkout.

## Quick start

```bash
# 1. Bring up SonarQube Community Edition + Postgres. First boot takes a
#    couple of minutes while Elasticsearch builds its indices.
opensast up

# 2. Scan something.
opensast scan ~/code/my-service

# 3. Browse it.
opensast serve
```

`opensast up` prints the generated SonarQube admin password and stores it, with
the analysis token, in `.opensast/config.json` (mode 600).

## CLI

| Command | What it does |
| --- | --- |
| `opensast up` | Start the stack, wait for readiness, change the default password, mint an analysis token |
| `opensast down [--volumes]` | Stop the stack. `--volumes` also erases all SonarQube history |
| `opensast scan <path>` | Scan a directory. Exits 1 if the quality gate fails |
| `opensast serve [--bind ADDR]` | Serve the dashboard |
| `opensast scans` | List recorded scans |
| `opensast report <id> --format sarif\|html` | Re-export a stored scan |
| `opensast engines` | Show what each engine contributes |
| `opensast doctor` | Diagnose Docker, SonarQube, token and image state |

Useful flags on `scan`:

```bash
opensast scan . --engines semgrep,trivy      # subset of engines
opensast scan . --sarif out.sarif            # write SARIF
opensast scan . --html report.html           # write HTML
opensast scan . --no-gate                    # report but always exit 0
```

## In CI

`scan` exits non-zero when the gate fails, so it drops straight into a pipeline.
This uploads SARIF so findings appear on the pull request:

```yaml
name: SAST
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  opensast:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          # gitleaks scans history; without this it only sees one commit.
          fetch-depth: 0

      - uses: dtolnay/rust-toolchain@stable
      - run: cargo install --git https://github.com/OWNER/opensast

      # SonarQube needs a server; skip it in CI and run the three engines that
      # do not, or point --engines at a long-lived SonarQube instance instead.
      - run: opensast scan . --engines semgrep,gitleaks,trivy --sarif results.sarif
        continue-on-error: true

      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

## Configuration

`.opensast/config.json`, created on first run. Override the location with
`OPENSAST_HOME` or `--home`.

```jsonc
{
  "sonar_url": "http://localhost:9000",      // as seen from your browser
  "sonar_internal_url": "http://sonarqube:9000", // as seen from the scanner container
  "sonar_network": "opensast_default",       // Compose network the scanner joins
  "sonar_types": ["VULNERABILITY", "BUG"],   // code smells excluded by default
  "engines": ["sonar", "semgrep", "gitleaks", "trivy"],
  "gate": { "critical": 1, "high": 1, "medium": null },
  "semgrep_rules": ["p/security-audit", "p/secrets", "p/owasp-top-ten"],
  "images": {
    "sonar_scanner": "sonarsource/sonar-scanner-cli:11",
    "semgrep": "semgrep/semgrep:1.97.0",
    "gitleaks": "zricethezav/gitleaks:v8.21.2",
    "trivy": "aquasec/trivy:0.57.0"
  }
}
```

**The gate** is a *threshold*: `"critical": 1` fails the build on the first
critical finding. `null` disables that level. Scanner images are pinned by tag
so two runs of the same commit analyze against the same rules.

## Security

Please read this before deploying it for a team.

- **The scan API is unauthenticated and takes a filesystem path**, which it
  mounts into a container. Anyone who can reach it can read any file the process
  can read. `serve` therefore binds to `127.0.0.1` and **refuses any other
  interface** unless you pass `--allow-remote`. Put real authentication in front
  of it first.
- **Repositories are mounted read-only** with `--cap-drop ALL` and
  `--security-opt no-new-privileges`, so a rule with a bad autofix cannot touch
  your working tree.
- **Scanners run with `--network none`** except Semgrep (fetches rule packs),
  Trivy (fetches its vulnerability database) and the Sonar scanner (talks to the
  server).
- **Secrets are redacted** before they reach the report or the database. Note
  that a finding still tells you a secret exists and where — treat the database
  and reports as sensitive.
- **The dashboard never uses `innerHTML`.** File paths, code snippets and rule
  messages all come from the repository being scanned; building the DOM with
  `textContent` keeps a scanned repo from running script in your browser.
- Nothing is sent anywhere. Semgrep telemetry is explicitly disabled.

Found a vulnerability in OpenSAST itself? See [SECURITY.md](SECURITY.md).

## Known limitations

- **Java needs compiled classes.** SonarQube's Java rules analyze bytecode.
  OpenSAST points the scanner at the tree so it uses whatever is already built,
  but for full Java results, build the project before scanning.
- **SonarQube needs a server**, so the `sonar` engine does not work in a
  throwaway CI runner without one. The other three engines do.
- **Semgrep and Trivy need network access** to fetch rules and the CVE database.
  Fully air-gapped use needs locally mirrored rulesets.
- **First run is slow**: it pulls four images and warms a vulnerability
  database. `opensast doctor` shows what is already cached.
- Community Edition analyzes a single branch. Multi-branch analysis is a paid
  SonarSource feature and OpenSAST does not work around it.

## How it fits together

```
opensast scan ~/code/api
   │
   ├─ survey the tree ─────────── languages, file count, is there a .git?
   │
   ├─ SonarQube ──── sonar-scanner container ──► server ──► wait for the
   │                 (joins the Compose network)           compute-engine task,
   │                                                       then read issues +
   │                                                       security hotspots
   ├─ Semgrep  ──┐
   ├─ gitleaks ──┼─ container per engine, /src read-only, report into /out
   └─ Trivy    ──┘
          │
          ▼
    merge by fingerprint ──► normalize severity ──► attach code snippets
          │
          ▼
    SQLite ──► dashboard · SARIF · HTML · quality gate (exit code)
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Adding an engine means implementing one
trait with four methods — `src/engines.rs` has three worked examples.

## License

[Apache-2.0](LICENSE).

OpenSAST is not affiliated with or endorsed by SonarSource, Semgrep Inc., Gitleaks
or Aqua Security. "SonarQube" is a trademark of SonarSource SA; this project
orchestrates the Community Edition, it does not modify or redistribute it.
