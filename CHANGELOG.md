# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.2] — 2026-12-20

### Changed

- The SonarQube image is pinned to `sonarqube:26.12.0.136340-community`. It was the one analyzer on a moving tag, so the component holding every scan's history could change under an installation without anything in the project changing — the supply-chain problem this repository pins GitHub Actions by SHA to avoid. The pin is the image installations are already running, so nothing upgrades underneath them.
- `docker-compose.yml` carried the same floating `sonarqube:community` tag and is now pinned to match. `opensast up` no longer uses Compose, but the file is still in the repository and anyone running it directly inherited the hole the pin was meant to close.

### Fixed

- `opensast up` claimed a generated admin password was "stored in config.json" before storing it. On the path where provisioning then fails, it never was, and the message read like a promise that had been kept.
- The architecture notes claimed there is no `innerHTML` anywhere in `web/`. There is one — the code viewer assigning highlight.js output, which the README documents and explains. The notes now say the same thing the code and the README do.

## [0.2.1] — 2026-12-19

### Fixed

- The published container image never started. Its `CMD` binds `0.0.0.0`, which is the only address a published port can reach, and `serve` refused any non-loopback address — so `docker run ghcr.io/dhairya-007/opensast` exited immediately, in 0.1.0 and 0.2.0 alike. `serve` now accepts `0.0.0.0` when the image marks itself with `OPENSAST_CONTAINER`, and warns that the host side of `-p` is what controls exposure. Every other non-loopback address still needs `--allow-remote`.

## [0.2.0] — 2026-12-19

### Added

- `opensast explain` asks Claude what a finding means, whether it is likely real, and how to fix it. Off unless `ANTHROPIC_API_KEY` is set: it is the only part of OpenSAST that sends anything off the machine, and what it sends is assembled field by field so it can be reviewed.
- **Trufflehog** as a seventh engine, for credentials that match no vendor token format. On a tree holding a private key, a GitHub token and a Postgres URL with the password inline, gitleaks found two and Trufflehog found all three. Verification is off: confirming a secret means sending it to the service it might belong to, which is the code owner's decision, not a scanner's default.
- Four iOS `Info.plist` rules covering App Transport Security: ATS disabled app-wide, per-domain plain-HTTP exceptions, a minimum TLS version below 1.2, and forward secrecy turned off.
- Mobile support: Android, iOS, Flutter and React Native trees are recognised by their marker files, and Semgrep's mobile rule packs run for them. OpenSAST also ships four Android manifest rules the registry packs do not cover — cleartext traffic, backup, debuggable builds and exported providers.
- `opensast sbom` writes a software bill of materials in CycloneDX 1.6 or SPDX 2.3, naming the project rather than the container's mount path.
- Repository-local Semgrep rules: anything in `.opensast/rules/` runs with every scan, so a codebase can encode its own banned APIs and required wrappers. The rules are checked in with the code and reviewed like it.
- **Checkov** as a sixth engine: infrastructure-as-code and CI workflow misconfiguration across Terraform, CloudFormation, Kubernetes, Helm, ARM, Bicep, Serverless and GitHub Actions. It runs only where the repository actually contains infrastructure.
- The survey now recognises files identified by name rather than extension — `Dockerfile`, `Containerfile`, `Jenkinsfile`, `Gemfile` and the like.
- **OSV-Scanner** as a fifth engine: lockfile vulnerabilities resolved against the OSV database, which the ecosystems publish to directly. It overlaps Trivy deliberately — Trivy matches installed packages against vendor advisories, OSV resolves lockfiles against upstream records — and findings the two agree on collapse into one row.
- `install.sh` downloads the release binary for the platform and verifies its SHA-256, so installing needs nothing but Docker. `--from-source` keeps the cargo build, and is the fallback where no binary is published.
- A published binary for `aarch64-unknown-linux-gnu`, so ARM Linux no longer has to build from source.
- 24 more languages are named by the survey, including Dart, Elixir, Solidity, PowerShell, Groovy, Vue and Bicep. The engines already scanned these files; the survey now says so instead of reporting an empty repo.

### Changed

- `docs/architecture.md` covers all seven engines, the severity rules for OSV, Checkov and Trufflehog, `staged_files`, the trust boundary for `explain`, and the three mistakes that have actually been made when adding an engine.
- The scans table heads its verdict column **Result** and reads "gate passed" / "gate failed" / "did not finish". "failed" under a column headed Status said the run broke, which is what `error` means.
- The README opens with a real scan: the actual console output, the engine list, and the line showing 175 raw findings merged into 84.
- SonarQube and its database are started directly rather than through `docker compose`, which the published image does not contain. Container, network and volume names are unchanged, so existing installations keep their data. Docker is now the only requirement.
- The README's install section leads with the routes that need no toolchain: the script, the GHCR image and the release binaries, with the source build last. None of them were mentioned before.

### Fixed

- Two secrets on consecutive lines could collapse into one finding. The line of slack that exists for multi-line credentials applies now only between findings no other engine has corroborated, and the same-line pass completes first, so the result no longer depends on the order the engines ran in.
- The repository survey stopped at twelve directory levels, so files below that went uncounted in a deep monorepo.

## [0.1.0] — 2026-12-16

First release.

### Added

- Orchestration of SonarQube Community Edition via Docker Compose, including the
  forced admin password change and analysis-token provisioning (`opensast up`).
- Semgrep, gitleaks and Trivy as additional engines, covering taint analysis,
  secret detection and dependency/IaC scanning respectively.
- Cross-engine deduplication by fingerprint, with corroboration between engines
  surfaced in the UI and the union of remediation detail preserved on merge.
- Normalization of four severity scales onto one five-level scale.
- Comparison against earlier scans of the same project to distinguish new
  findings from the existing backlog.
- Web dashboard with live scan logs, filtering by severity, engine and text.
- SARIF 2.1.0 and self-contained HTML export.
- Configurable quality gate with a CI-friendly exit code.
- `opensast doctor` for diagnosing Docker, SonarQube, token and image state.
