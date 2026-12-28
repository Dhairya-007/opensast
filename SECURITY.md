# Security policy

## Reporting a vulnerability

Please report security issues privately through
[GitHub's private vulnerability reporting](https://github.com/Dhairya-007/opensast/security/advisories/new)
rather than opening a public issue.

Include what you did, what happened, and what you expected. A proof of concept
helps. You can expect an acknowledgement within a few days.

Please do not test against infrastructure you do not own.

## Scope

In scope:

- Anything that lets a **scanned repository** affect the machine running
  OpenSAST or the browser viewing the dashboard — container escape via a crafted
  file, script injection through a rule message, path traversal through a
  reported filename.
- Credential leakage: the analysis token, the SonarQube admin password, or a
  detected secret appearing unredacted in a report, log or database.
- Authentication or authorization flaws in the HTTP API.

Out of scope:

- **Exposing the API without TLS.** Every API request needs the access token,
  but the token travels in plain HTTP, so `serve` is loopback-only by default
  and refuses other interfaces without `--allow-remote`. If you expose it
  deliberately, transport security is your responsibility. A way to call the
  API *without* the token is in scope.
- Vulnerabilities in SonarQube, Semgrep, gitleaks or Trivy themselves — report
  those upstream. Do tell us if OpenSAST *configures* them insecurely.
- False positives or false negatives in engine rules.
- The default `sonar`/`sonar` Postgres credentials, which are reachable only
  from the Compose network and never published to a host port.

## What OpenSAST assumes

Anyone deploying this should know:

- Scanned code is **untrusted input**. It is mounted read-only, with
  `--cap-drop ALL` and `--security-opt no-new-privileges`, and analyzers run
  with `--network none` unless they need to fetch rules or a CVE database.
- The findings database and generated reports are **sensitive**. A redacted
  secret finding still reveals that a credential exists and where it lives.
- `.opensast/config.json` holds the SonarQube admin password and analysis token
  and is written mode 600. Do not commit it.
