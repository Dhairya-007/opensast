# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
