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

## What a scan looks like

A repository with an outdated `requirements.txt`, a `Dockerfile`, a `main.tf` and one `eval()`:

```console
$ opensast scan .
scanning /srv/payments-api with semgrep, gitleaks, trivy, osv, checkov
 INFO surveyed 4 files; languages: dockerfile, python, terraform
 INFO running semgrep
 INFO semgrep reported 2 finding(s)
 INFO running gitleaks
 INFO gitleaks reported 0 finding(s)
 INFO running trivy
 INFO trivy reported 68 finding(s)
 INFO running osv
 INFO osv reported 91 finding(s)
 INFO running checkov
 INFO checkov reported 14 finding(s)
 INFO merged 175 raw findings into 84 unique (91 reported by more than one engine)

84 finding(s): 6 critical, 28 high, 40 medium, 10 low, 0 info

  critical trivy     Django 2.2.0 is affected by CVE-2019-14234
           requirements.txt (CVE-2019-14234)
  critical trivy     Django 2.2.0 is affected by CVE-2022-28346
           requirements.txt (CVE-2022-28346)
  high     semgrep   This codebase does not allow eval(); use a parser instead.
           app.py:2 (opensast.rules.house-rule-no-eval)
  high     trivy     S3 Access block should block public ACL
           main.tf:1 (AVD-AWS-0086)
  high     trivy     Image user should not be 'root'
           Dockerfile (DS002)
  medium   checkov   Ensure that a user for the container has been created
           Dockerfile (CKV_DOCKER_3)
  … and 14 more at high or above

scan id: 643dab2bd805  (opensast report 643dab2bd805)

quality gate failed: 6 critical finding(s), limit is 0
```

That line in the middle is the point of the whole tool:

```
merged 175 raw findings into 84 unique (91 reported by more than one engine)
```

Five scanners produced 175 rows. Trivy and OSV both know about `CVE-2022-28346`; you are shown it once, with both engines credited, instead of reading the same Django advisory twice in two different formats. Run the same five tools by hand and you get five reports to reconcile yourself.

Nothing above needed installing. Each engine ran in a container OpenSAST pulled, against a read-only mount of the tree.

### The dashboard

```bash
opensast serve     # http://127.0.0.1:7878
```

![The findings view: severity summary, scan log, category filters, and findings grouped by kind](docs/img/dashboard-findings.png)

Every finding carries the file, the engine and the rule id. The **2 engines** badge is the deduplication made visible — that row was reported by both Trivy and OSV and is shown once. **new** marks what was not in the previous scan of the same project, which is the only number that matters on a codebase that already has findings.

The filters above the list are the ones you actually reach for: free text over rule, file and message; the categories the findings fall into; and toggles for new-only and for findings you have already accepted.

![The overview: critical, high and total counts, findings per scan over time, and projects ranked by risk](docs/img/dashboard-overview.png)

Light, dark and system themes, from a phone to a wide monitor. The dashboard is served from the binary and binds to loopback. The one thing it loads from elsewhere is highlight.js, pinned by its hash: no web fonts, no analytics, nothing else that could see the code it shows.

Keyboard: `j` and `k` move between findings, `/` searches, `Esc` closes the code pane. **Copy link** on a finding gives a URL that opens the dashboard on it.

### Which engines you have

```console
$ opensast engines
SonarQube Community Edition provides the base analysis. These fill its gaps:

  [x] sonar      Bugs, vulnerabilities and security hotspots across 20+ languages.
  [x] semgrep    Taint-tracking security rules (injection, SSRF, deserialization) that Community Edition does not ship.
  [x] gitleaks   Hardcoded secrets and credentials, including the full git history when one is present.
  [x] trivy      Known-vulnerable dependencies (CVEs) and insecure infrastructure-as-code.
  [x] osv        Lockfile vulnerabilities resolved against the OSV database, across every ecosystem it knows.
  [x] checkov    Infrastructure-as-code and CI workflow misconfiguration, across every framework it parses.
  [x] trufflehog Credentials in shapes no vendor defines: connection strings, generic tokens, private keys.
```

`sonar` needs the server running (`opensast up`); the other six work on their own, which is what makes OpenSAST usable in a throwaway CI runner. Where `opensast up` has never run, `sonar` is skipped and the scan says so.

### What to upgrade, not just what is wrong

Sixty-eight advisories on three packages are three decisions, not sixty-eight.
`opensast fixes` turns the dependency findings into one line per package, with
the lowest version that fixes every advisory on it:

```console
$ opensast fixes
3 upgrade(s) fix 6 advisories in payments-api — 1 more has no published fix

  Django    2.2.0  → 2.2.28       fixes   3  (2 critical, 1 medium)  requirements.txt
  PyYAML    5.1    → 5.4          fixes   1  (1 critical)  requirements.txt
  requests  2.19.0 → 2.31.0       fixes   2  (1 high, 1 medium)  requirements.txt

no fix published yet — check whether your code reaches these:
  PyYAML    5.1      CVE-2099-0001
```

Where a fix was backported, the target stays on your release line: Django
2.2.0 is pointed at 2.2.28, not 4.0.4. Trivy and OSV each contribute the fixed
versions they know, accepted findings are left out, and the same version
pinned in two lockfiles is one line. The scan summary points at the plan, the
HTML report opens with it, and `--json` carries it as `upgrades`.

### The image you ship, not just the source

A source scan reads `requirements.txt`. It does not see the OS packages a base
image brings, which is where most of an image's CVEs are. Point a scan at the
built image as well:

```bash
opensast scan . --image payments-api:1.4        # source and image together
opensast scan --image payments-api:1.4 --image-only
```

Each image finding is tied back to the Dockerfile wherever it can be. For
example, scanning `python:3.8-alpine3.18` built from a Dockerfile that
`pip install`s setuptools on line 7:

```
  high     trivy      setuptools 57.5.0 is affected by CVE-2022-40897
           Dockerfile:7 (CVE-2022-40897)
  medium   trivy      busybox-binsh 1.36.1-r5 is affected by CVE-2023-42363
           Dockerfile:2 (CVE-2023-42363)
```

A package installed by name — `apk add`, `apt-get install`, `pip install`,
`npm install` and the like — points at that `RUN` line. An OS package nothing
names points at the final stage's `FROM`, and the advice says it most likely
came with the base image. A language package nothing names stays a path inside
the image. `--dockerfile` names the Dockerfile when it is not `Dockerfile` at
the root. The fix plan, the gate and the reports treat these like any other
dependency finding, and a re-tag does not make them new: identity is the
package and the advisory, not `1.4`.

The image is exported with `docker save` on the host, and Trivy is given only
the tarball — it never sees the Docker socket, which would be root-equivalent.
An image that is not local is pulled first. The reference is checked before it
reaches docker, so `--image=-v/:/host` is refused rather than passed on as an
option.

### Triage with Claude

On a codebase with a backlog, the first question is which findings are real.
`--triage` asks Claude for a verdict on each of the worst findings, with the
one thing in the code that decided it, and lists the likely-real ones first.
The summary line looks like this (counts illustrative):

```console
$ opensast explain 643dab2bd805 --triage --limit 20
sending 20 finding(s) and the code each points at to the Anthropic API

7 likely real · 9 need context · 4 likely false positive
```

Each verdict is a structured reply checked against a schema, so a malformed
answer is an error, not a guess; a finding whose request fails is listed as
not judged rather than dropped. `--json` gives the same as data. A verdict is a
starting point for review, never a suppression: accepting a finding is still
a line in `.opensast-ignore` that someone commits.

Like `explain`, it is off unless `ANTHROPIC_API_KEY` is set, and it says how
many findings it is about to send before it sends them. Requests use Claude
Opus 5.5 at low effort through the official Anthropic SDK, with the server-side
refusal fallback on: a request the model declines is answered by another
model instead of failing.

### Licenses your project cannot ship

A dependency under a license the project cannot accept is as much a blocker as
a CVE, and is usually found later. Give the repository a policy and Trivy's
license scanner runs with everything else:

```toml
# .opensast.toml
[licenses]
deny  = ["AGPL-*", "SSPL-*", "category:restricted"]
allow = ["LGPL-2.1-only"]      # cleared by legal, TICKET-310
```

```
critical trivy     agpl-widget is licensed AGPL-3.0-only
           package-lock.json (license:AGPL-3.0-only)
```

Patterns are case-insensitive globs over SPDX ids; `category:forbidden`,
`category:restricted` and `category:reciprocal` match Trivy's own
classification. `allow` wins over `deny`. A denied license is a `critical`
finding in the `license` category, so `[gate.license]` can set its own bar and
`rule:license:GPL-3.0-only` in `.opensast-ignore` accepts one. A license the
policy does not deny is not reported at all.

Without a `[licenses]` policy nothing is checked: what is acceptable depends on
what the project is, and no default fits an AGPL project and a proprietary one
alike. Licenses come from what the tree records — `node_modules`, lockfiles
that carry them such as `package-lock.json`, installed Python and Java
packages. A `requirements.txt` names no licenses, so nothing is reported for it.

### Findings by OWASP Top 10

```bash
opensast report 643dab2bd805 --format owasp
```

The output has this shape (the counts here are illustrative):

```
| Category | Critical | High | Medium | Low | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| A01 Broken Access Control | · | 2 | 1 | · | **3** |
| A03 Injection | 1 | 4 | · | · | **5** |
| A06 Vulnerable and Outdated Components | 6 | 24 | 38 | 10 | **78** |
…
```

A finding is placed by the OWASP tag its engine gave it, else by its CWE through
[the official 2021 mapping](https://top10.owasp.org/2021/), else by what it is
— a vulnerable dependency is A06, a committed secret A07, a misconfiguration
A05. Some CWEs are mapped to two categories and count in both. The same table
is in the HTML report. An empty row means nothing was reported there, not that
the category was proven absent.

### A bill of materials from the same tree

```console
$ opensast sbom . | jq '{format: .bomFormat, components: (.components | length)}'
{
  "format": "CycloneDX",
  "components": 3
}
```

---

## Why this exists

SonarQube Community Edition is excellent at code quality and genuinely useful
for security, but three gaps matter if you are using it *as* your SAST tool:

| Gap in Community Edition | What OpenSAST adds |
| --- | --- |
| No taint analysis — it cannot follow untrusted input to a dangerous sink | **Semgrep** security rulesets (injection, SSRF, deserialization, path traversal) |
| No meaningful secret detection | **gitleaks**, including the full git history, not just the working tree |
| Secret detection limited to named token shapes | **Trufflehog** for the credentials that match no vendor's format — connection strings with the password inline, generic tokens, private keys |
| No dependency (SCA) scanning, no IaC checks | **Trivy** for known-vulnerable dependencies and insecure infrastructure-as-code, and **OSV-Scanner** for lockfile vulnerabilities from the database the ecosystems publish to themselves, plus **Checkov** for infrastructure-as-code and CI workflows |

Every one of those is free and open source. OpenSAST is the glue: one command,
one result set, one quality gate.

## What it does on top of just running the tools yourself

- **Cross-engine correlation.** Engines never agree on rule IDs — SonarQube calls
  a committed private key `secrets:S6706`, gitleaks calls it `private-key` — so
  OpenSAST correlates on what they do agree about. Fingerprints ignore the engine
  and bucket the line, which catches shared rule families
  (`javasecurity:S2076` ≡ `java.lang.security.s2076`); for secrets, where one line
  holds one credential, co-location is the key. Scanning the test fixture, that
  turns 10 duplicate secret rows into 4 — one per real credential.
- **Corroboration is surfaced.** When two engines independently flag the same
  thing, it is marked. That is a strong signal and worth triaging first.
- **New vs. existing.** Findings are compared against earlier scans of the same
  project, so you can see what *this* change introduced rather than drowning in
  the backlog.
- **Findings are categorized** as secret, dependency, misconfiguration or code,
  which is what makes correlation across differently-named rules possible.
- **One severity scale.** Seven engines, seven different scales, normalized to
  five levels. Semgrep rules with high impact *and* high confidence get promoted;
  Sonar's newer per-quality `impacts` are preferred over the legacy severity.
- **Remediation is kept.** When engines disagree in severity, the more severe
  view wins but the other engine's fix advice is still carried over.
- **Reports that go somewhere.** SARIF for GitHub code scanning and IDEs,
  self-contained HTML for a ticket or an email.

## Install

The only requirement is [Docker](https://docs.docker.com/get-docker/), running.
Every analyzer runs in a container OpenSAST pulls itself, so there is no
Semgrep, Trivy, Gitleaks, OSV-Scanner, Checkov, Trufflehog or Java to install.

**Script** — downloads the release binary for your platform and checks its
SHA-256:

```bash
curl -fsSL https://raw.githubusercontent.com/Dhairya-007/opensast/main/install.sh | sh
```

It never runs a package manager as root on your behalf: it prints the command
and asks.

**Docker** — nothing to install but Docker itself.

On Linux, where the socket is group-owned and the container needs that group:

```bash
docker run --rm -p 127.0.0.1:7878:7878 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  --group-add "$(stat -c '%g' /var/run/docker.sock)" \
  -v "$PWD":/scan:ro \
  -v opensast-state:/state \
  ghcr.io/dhairya-007/opensast
```

On macOS with Docker Desktop, the socket is somewhere else and belongs to you,
so there is no group to add:

```bash
docker run --rm -p 127.0.0.1:7878:7878 \
  -v "$HOME/.docker/run/docker.sock:/var/run/docker.sock" \
  -v "$PWD":/scan:ro \
  -v opensast-state:/state \
  ghcr.io/dhairya-007/opensast
```

The Linux command does not work on macOS, and the difference is not cosmetic:
`stat -c` is GNU syntax that BSD `stat` rejects outright, and Docker Desktop
has no `/var/run/docker.sock` at all — it listens on
`~/.docker/run/docker.sock`, which is why `docker context ls` shows
`desktop-linux` rather than `default`.

Published for `linux/amd64` and `linux/arm64`. Note `-p 127.0.0.1:7878:7878`:
inside a container the dashboard binds `0.0.0.0`, because that is the only
address a published port can reach, so what decides who can get to it is the
host side of `-p`. Publishing it as `-p 7878:7878` puts an API that can read
any file the process can read on your network, guarded only by a token sent
over plain HTTP. The container prints the dashboard link, token included, when
it starts; `-e OPENSAST_TOKEN=…` sets one of your own.

Mounting the Docker socket also gives the container control of the host's
daemon, which is root-equivalent — see [Security](#security) before using it on
a machine where that matters.

**Binary** — from the [releases page](https://github.com/Dhairya-007/opensast/releases/latest),
for x86_64 and ARM Linux and both macOS architectures. Each tarball ships a
`.sha256` beside it.

**From source** — needs Rust 1.94.1+:

```bash
git clone https://github.com/Dhairya-007/opensast
cd opensast
cargo build --release
./target/release/opensast doctor     # check everything it depends on
```

`./install.sh --from-source` does the same and runs the first-time setup after.

The binary embeds the dashboard and starts SonarQube itself, so it works from
any directory — you do not need to stay in the checkout, and there is no Compose
plugin to install.

Whichever route you take, `opensast doctor` reports what is present and what is
missing.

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
| `opensast setup` | First-time setup: pull every analyzer image, then run `up` |
| `opensast pull` | Pull or update the analyzer images |
| `opensast up` | Start SonarQube and its database, wait for readiness, change the default password, mint an analysis token |
| `opensast down [--volumes]` | Stop the stack. `--volumes` also erases all SonarQube history |
| `opensast scan <path>` | Scan a directory. Exits 1 if the quality gate fails |
| `opensast serve [--bind ADDR]` | Serve the dashboard |
| `opensast scans` | List recorded scans |
| `opensast fixes [<id>] [--json]` | Plan dependency upgrades from a scan: one line per package, with the version that fixes it |
| `opensast report <id> --format sarif\|html\|markdown\|owasp` | Re-export a stored scan; `markdown` is the PR summary, `owasp` a table by OWASP Top 10 category |
| `opensast sbom <path> [--format cyclonedx\|spdx]` | Write a bill of materials |
| `opensast explain <scan-id>` | Ask Claude what the worst findings mean and how to fix them (needs `ANTHROPIC_API_KEY`) |
| `opensast explain <scan-id> --triage` | Give the worst 20 findings a verdict — likely real, needs context, likely false positive — with the reason, likely-real first |
| `opensast engines` | Show what each engine contributes |
| `opensast languages` | Show what can be said about each language, and where it is thinner |
| `opensast precommit` | Check staged content for secrets. Exits 1 to block a commit |
| `opensast hook install\|uninstall` | Manage the git pre-commit hook |
| `opensast offline prepare [<path>]` / `status` | Fetch everything a `--offline` scan needs, or show what is prepared |
| `opensast doctor` | Diagnose Docker, SonarQube, token and image state |

Useful flags on `scan`:

```bash
opensast scan . --engines semgrep,trivy      # subset of engines
                                             # (a failed engine fails the gate)
opensast scan . --sarif out.sarif            # write SARIF
opensast scan . --html report.html           # write HTML
opensast scan . --no-gate                    # report but always exit 0
opensast scan . --fail-on high               # fail at high and above
opensast scan . --new-only                   # count only what earlier scans had not seen
opensast scan . --baseline main.json         # ...or what a given scan / --json / SARIF had not
opensast scan . --json                       # machine-readable output
opensast scan . --markdown summary.md        # summary for a PR or job page
opensast scan . --jobs 4                     # run up to four engines at once
```

```bash
opensast sbom .                              # CycloneDX to stdout
opensast sbom . --format spdx -o sbom.json   # SPDX to a file
```

`--json` prints the scan, the gate verdict and every finding as one document,
and suppresses the human-facing output that would otherwise corrupt it:

```bash
opensast scan . --json | jq '.gate.passed, (.findings | length)'
```

## Stop secrets before they are committed

A committed credential is exposed even if a later commit removes it — it stays
in the history, and in every clone. So the cheapest place to catch one is before
the commit, not in CI.

```bash
opensast hook install      # in the repo you want protected
```

That installs a `pre-commit` hook which checks **staged content** (not your
working tree — those differ whenever you stage a fix and keep editing) and
blocks the commit if it finds a credential:

```
opensast: commit blocked — 1 finding(s) at critical or worse

  critical leak.py:1
    Hardcoded secret: Uncovered a GitHub Personal Access Token
    Revoke and rotate this credential now — removing it from the code does not
    undo the exposure.

To bypass once: git commit --no-verify
```

It is deliberately narrow so it stays fast — staged files only, gitleaks only,
blocking only on `critical`. A clean commit costs well under a second.

```bash
opensast precommit --semgrep            # also run Semgrep's security rules
opensast precommit --fail-on high       # block at high and above too
opensast hook uninstall
```

The hook **fails closed**: if the binary goes missing it refuses the commit
rather than silently passing. `.git/hooks` is per-clone and never shared, so
whoever has the hook installed it deliberately — a security check that quietly
does nothing looks exactly like a pass, which is the one outcome worth
preventing.

If you use the [pre-commit framework](https://pre-commit.com):

```yaml
repos:
  - repo: https://github.com/Dhairya-007/opensast
    rev: v0.2.3
    hooks:
      - id: opensast-secrets
```

## Mobile apps

An Android, iOS, Flutter or React Native tree is recognised by the files its toolchain requires — `AndroidManifest.xml`, `gradlew`, `Info.plist`, `Podfile`, `pubspec.yaml`, `metro.config.js` — not by counting `.kt` or `.swift` files, which are written for servers too. When those markers are there, Semgrep also runs the mobile rule packs: `p/mobsfscan` with `p/kotlin` for Android and `p/swift` for iOS, and `p/react` for React Native. The registry has no Dart or Flutter pack, so a Flutter app's own code is read by the general packs, and its Android and iOS sides by the ones above.

Those packs read code well, but say nothing about the files that configure the platform itself — the Android manifest and the iOS `Info.plist`, where an app declares whether it trusts plain HTTP, ships debuggable, or exempts a domain from App Transport Security. OpenSAST carries eight rules for those:

| Rule | What it catches |
| --- | --- |
| `opensast.android-cleartext-traffic-enabled` | `usesCleartextTraffic="true"` — the app may send traffic over plain HTTP |
| `opensast.android-debuggable-build` | `debuggable="true"` in the manifest rather than left to the build type |
| `opensast.android-exported-provider` | A content provider reachable by every other app on the device |
| `opensast.android-backup-allowed` | `allowBackup="true"` — adb can copy private data off the device |
| `opensast.ios-ats-disabled-entirely` | `NSAllowsArbitraryLoads` — App Transport Security off for the whole app |
| `opensast.ios-ats-insecure-http-loads` | A per-domain exception permitting plain HTTP |
| `opensast.ios-ats-weak-tls-version` | An exception lowering the minimum TLS version below 1.2 |
| `opensast.ios-ats-forward-secrecy-disabled` | A domain accepting cipher suites without forward secrecy |

```console
$ opensast scan ./android-app --engines semgrep
 INFO surveyed 3 files; languages: kotlin, xml; mobile: android
 INFO semgrep reported 8 finding(s)

8 finding(s): 0 critical, 4 high, 4 medium, 0 low, 0 info

  high  semgrep  usesCleartextTraffic is on, so the app may send traffic over plain HTTP…
        app/src/main/AndroidManifest.xml:4 (opensast.android-cleartext-traffic-enabled)
  high  semgrep  debuggable is set in the manifest, which attaches a debugger to a release build…
        app/src/main/AndroidManifest.xml:4 (opensast.android-debuggable-build)
  high  semgrep  An exported content provider is reachable by every other app on the device…
        app/src/main/AndroidManifest.xml:6 (opensast.android-exported-provider)
  high  semgrep  Weak Encryption algorithm used
        app/src/main/java/com/example/Main.kt:11 (mobsf.mobsfscan.kotlin.crypto.android_kotlin_weak_ciphers)
```

This is source analysis. Decompiling a built `.apk` or `.ipa` is a different job and OpenSAST does not do it.

## Your own rules

Drop Semgrep rule files in `.opensast/rules/` and they run with everything else — no configuration, no flags:

```yaml
# .opensast/rules/no-eval.yml
rules:
  - id: house-rule-no-eval
    languages: [python]
    severity: ERROR
    message: This codebase does not allow eval(); use a parser instead.
    metadata:
      cwe: ["CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code"]
    pattern: eval(...)
```

```
high  semgrep  This codebase does not allow eval(); use a parser instead.
      app.py:2 (opensast.rules.house-rule-no-eval)
```

This is the thing a commercial tool charges for: encoding the rules that are specific to *your* codebase — a banned API, an internal auth helper that must wrap every handler, a deprecated crypto wrapper nobody should call again.

The directory is checked into the repository, so the rules travel with the code and are reviewed like it. They run in the same pass as the registry packs, and the rule files themselves are excluded from analysis. Rules are written in [Semgrep's syntax](https://semgrep.dev/docs/writing-rules/overview); `metadata.cwe` and `metadata.owasp` are picked up and shown with the finding.

To share rules across repositories, point `semgrep_rules` in the config at a registry pack or a URL — see [Configuration](#configuration).

## Policy that travels with the repository

The machine config says how OpenSAST runs on this machine. What counts as a
failing build is the repository's call, so a `.opensast.toml` at the root sets
it — checked in, and reviewed like the code:

```toml
# .opensast.toml
engines = ["semgrep", "gitleaks", "trivy", "osv"]
fail_on = "high"
semgrep_rules = ["p/security-audit", "p/owasp-top-ten"]
```

```console
$ opensast scan .
policy from /srv/payments-api/.opensast.toml
scanning /srv/payments-api with semgrep, gitleaks, trivy, osv
```

Flags still win: `--engines` and `--fail-on` override the file, which
overrides the machine config. `[gate]` can be spelt out level by level instead
of `fail_on`; a level left out does not fail the build.

### A different bar for each kind of finding

One threshold for everything is the wrong shape. A leaked credential should
stop the build at any severity; a transitive dependency with a medium CVE
usually should not. A `[gate.<category>]` table — `secret`, `dependency`,
`misconfig` or `code` — judges that category on its own terms, and an empty
one makes it advisory:

```toml
fail_on = "critical"        # everything not named below

[gate.secret]
fail_on = "low"             # any credential, at any severity

[gate.dependency]
critical = 3                # three critical CVEs before it blocks

[gate.misconfig]            # reported, never fails the build
```

```
quality gate failed: 1 low secret finding(s), limit is 0
```

### Fail only on what a change introduced

On a codebase that already has findings, a gate that counts all of them fails
every pull request until the backlog is gone, and gets switched off. With
`new_only`, the gate counts only findings that were not there before:

```toml
new_only = true
```

"Before" is every earlier scan of the same project in the local database. A CI
runner has no such history, so give it one with `--baseline`: a stored scan id,
or the `--json` or SARIF output of a scan of the main branch, kept as an
artifact:

```bash
opensast scan . --json --no-gate > main.json       # on main
opensast scan . --baseline main.json               # on the pull request
```

```
84 finding(s): 6 critical, 28 high, 40 medium, 10 low, 0 info
2 of them new — the gate counts only these
```

`--baseline` implies `--new-only`. Every finding stays in the report and the
dashboard; only the gate stops counting the backlog. With `new_only` and
nothing to compare against, the scan says that every finding counts as new
rather than passing quietly.

Only policy is accepted. `images`, the SonarQube URLs and every credential are
refused with an error, because a repository being scanned must not choose
which containers run on the scanning machine or where its token is sent. An
unknown or misspelt key is an error too — a `[gaet]` that was quietly ignored
would leave a repository believing it had a gate it did not have. See
[`.opensast.toml.example`](.opensast.toml.example).

## Accepting known findings

No team adopting a SAST tool on an existing codebase can clear the backlog at
once. Without a way to accept findings the gate gets switched off entirely, so
OpenSAST reads a `.opensast-ignore` file from the repository being scanned:

```gitignore
# Path patterns. `*` stays in one segment, `**` crosses segments.
tests/**
path:**/fixtures/**

# A whole rule, when it does not apply to your stack. Say why.
# This service has no HTTP surface; CSRF rules are noise. TICKET-184.
rule:python.django.security.audit.csrf-exempt

# One specific finding, by the fingerprint shown in the dashboard.
# Rotated and inert. TICKET-201.
fingerprint:a1b2c3d4e5f60718
```

Suppressed findings are **kept and marked "accepted"**, not deleted. They still
appear in the dashboard and reports and are only excluded from the counts the
gate reads, so accepted risk stays visible rather than silently vanishing.

Commit the file. A suppression is a decision to accept risk and deserves the
same review as any other change. See
[`.opensast-ignore.example`](.opensast-ignore.example).

### Acceptance that runs out

"Temporary" acceptance that nobody revisits is how an accepted risk becomes a
permanent one. Any line can end in an expiry date:

```gitignore
# Waiting on the upstream fix in 4.2.1. TICKET-233.
rule:python.requests.security.disabled-cert-validation expires:2027-03-31
```

Through that day it suppresses as usual. From the next, it does not: the
finding counts against the gate again, and the scan says which line to revisit:

```
 INFO .opensast-ignore:14 has expired and no longer applies: rule:python.requests… expires:2027-03-31
```

Scans warn two weeks ahead. A date that does not parse counts as already
expired, so a typo cannot turn a deadline into an exemption.

### Accepting from the dashboard

Select a finding and press **Accept…**. Choose the scope — this finding, every
finding from its rule, or every finding in its file — give a reason and an
expiry (90 days unless you change it), and the dashboard hands you the exact
line to paste into `.opensast-ignore`. It does not write the file itself:
accepting risk is a change to the repository, and it should arrive as one.

## With no network

Three engines normally reach out mid-scan: Semgrep for its rule packs, Trivy
for its vulnerability database, OSV-Scanner for the OSV records. Fetch all of
it once, while there is a network:

```bash
opensast offline prepare ~/code/payments-api   # images, rule packs, Trivy and OSV data
opensast offline status                        # what is prepared, and how old it is
```

Then scan with nothing reaching the network at all:

```bash
opensast scan ~/code/payments-api --offline     # or OPENSAST_OFFLINE=1
```

Every analyzer runs with `--network none`: Semgrep reads the cached packs,
Trivy its prepared database with every update and lookup switched off, and
OSV-Scanner its local databases. `--image` works offline too. If anything a
scan needs is missing — an image, a pack, a database — it stops before the
first container starts and lists all of it, instead of failing inside one.
Data older than a week gets a warning, because advisories published since
are not being checked.

OSV-Scanner keeps one database per ecosystem and downloads only those it sees,
so pass `prepare` a repository of each kind you will scan offline — a Python
and a Node project, say. SonarQube needs no internet, only its own server.

## In CI

The action installs the release binary it is pinned to, checks its SHA-256,
runs the scan, writes SARIF, and puts a summary on the job page — the verdict,
the counts, the new or worst findings and the upgrades that fix them:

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

      - uses: Dhairya-007/opensast@v0.3.0
        id: opensast

      # The gate failing fails the step above; upload the findings anyway so
      # they appear on the pull request.
      - if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.opensast.outputs.sarif }}
```

No `opensast up` runs in a CI runner, so SonarQube is skipped and the six
engines that need no server run. An engine that fails, fails the gate.

| Input | Default | |
| --- | --- | --- |
| `path` | `.` | Directory to scan |
| `fail-on` | policy | `critical`, `high`, `medium` or `low` |
| `new-only` | `false` | Count only findings new against `baseline` |
| `baseline` | | A `scan --json` or SARIF file from the main branch; implies `new-only` |
| `engines` | policy | Comma-separated subset |
| `image` | | A built image to scan as well |
| `sarif` | `opensast.sarif` | Where to write SARIF |
| `summary` | `true` | Append the Markdown summary to the job summary |
| `version` | the action's tag | Release to install |
| `from-source` | `false` | Build the action's checkout with cargo instead |

Outputs are `sarif`, `passed` (`"true"` or `"false"`) and `json`, the full
result, which a main-branch run can save as the next pull request's baseline:

```yaml
      # On main: keep the result.
      - uses: actions/upload-artifact@v4
        with: { name: opensast-baseline, path: "${{ steps.opensast.outputs.json }}" }
```

Inputs reach the action's scripts through the environment, never by `${{ }}`
interpolation into the script text, so a value cannot become code.

Without the action, the same thing by hand:

```bash
curl -fsSL https://raw.githubusercontent.com/Dhairya-007/opensast/main/install.sh | sh -s -- --version v0.3.0
opensast scan . --sarif results.sarif --markdown "$RUNNER_TEMP/summary.md"
cat "$RUNNER_TEMP/summary.md" >> "$GITHUB_STEP_SUMMARY"
```

`--markdown` works anywhere a Markdown summary is wanted — a GitLab job, a PR
comment. Everything in it that comes from the scanned repository is escaped:
a file named `x|<img src=x>` cannot break the table or render, and `@name` in
a finding cannot notify anyone. `opensast report <id> --format markdown`
writes the same summary for a stored scan.

## Configuration

Per-repository policy goes in [`.opensast.toml`](#policy-that-travels-with-the-repository).
Everything else is `.opensast/config.json`, created on first run. Override the location with
`OPENSAST_HOME` or `--home`.

```jsonc
{
  "sonar_url": "http://localhost:9000",      // as seen from your browser
  "sonar_internal_url": "http://sonarqube:9000", // as seen from the scanner container
  "sonar_network": "opensast_default",       // Compose network the scanner joins
  "sonar_types": ["VULNERABILITY", "BUG"],   // code smells excluded by default
  "engines": ["sonar", "semgrep", "gitleaks", "trivy", "osv", "checkov", "trufflehog"],
  "gate": {
    "critical": 1, "high": 1, "medium": null, "low": null,
    "categories": { "secret": { "low": 1 } },  // optional, as in .opensast.toml
    "new_only": false
  },
  "semgrep_rules": ["p/security-audit", "p/secrets", "p/owasp-top-ten"],
  "images": {
    "sonar_scanner": "sonarsource/sonar-scanner-cli:11",
    "semgrep": "semgrep/semgrep:1.97.0",
    "gitleaks": "zricethezav/gitleaks:v8.21.2",
    "trivy": "aquasec/trivy:0.57.0",
    "osv": "ghcr.io/google/osv-scanner:v1.9.2",
    "checkov": "bridgecrew/checkov:3.4.15",
    "trufflehog": "trufflesecurity/trufflehog:3.99.9"
  }
}
```

**The gate** is a *threshold*: `"critical": 1` fails the build on the first
critical finding. `null` disables that level. Scanner images are pinned by tag
so two runs of the same commit analyze against the same rules.

## Security

Please read this before deploying it for a team.

- **The scan API takes a filesystem path**, which it mounts into a container,
  so whoever can call it can read any file the process can read. Every `/api/`
  request therefore needs the **access token**: `opensast serve` prints a link
  ending in `#token=…`, and the dashboard trades it for an `HttpOnly`,
  `SameSite=Strict` session cookie. Scripts send `Authorization: Bearer …`. This
  is what stops another web page — which can always send requests to
  `127.0.0.1`, and with DNS rebinding read the answers — from using the API.
  The token is generated once and kept in `config.json` (mode 600);
  `OPENSAST_TOKEN` overrides it. `serve` still binds to `127.0.0.1` and
  **refuses any other interface** unless you pass `--allow-remote`: a token over
  plain HTTP is not enough on a network, so put TLS in front first.
- **Repositories are mounted read-only** with `--cap-drop ALL` and
  `--security-opt no-new-privileges`, so a rule with a bad autofix cannot touch
  your working tree.
- **Image scans never mount the Docker socket.** `--image` exports the image
  with `docker save` on the host into the scan's scratch directory, and that
  directory is all Trivy's container is given; the source tree is not mounted
  for the image scan at all.
- **Scanners run with `--network none`** except Semgrep (fetches rule packs),
  Trivy and OSV-Scanner (fetch vulnerability data) and the Sonar scanner (talks to the
  server). With `--offline`, those three do not either: they read what
  `opensast offline prepare` fetched.
- **Secrets are redacted** before they reach the report or the database. Note
  that a finding still tells you a secret exists and where — treat the database
  and reports as sensitive.
- **The dashboard builds its DOM with `textContent`.** File paths, code snippets
  and rule messages all come from the repository being scanned, so a scanned repo
  must not be able to run script in your browser. The one exception is the code
  viewer, which assigns highlight.js output to `innerHTML` — highlight.js escapes
  `&`, `<` and `>` in the text it emits, and the language is chosen from a fixed
  table rather than from the repository. Any failure there falls back to
  `textContent`.
- Nothing is sent anywhere. Semgrep telemetry is explicitly disabled.

Found a vulnerability in OpenSAST itself? See [SECURITY.md](SECURITY.md).

## Known limitations

- **Java needs compiled classes.** SonarQube's Java rules analyze bytecode.
  OpenSAST points the scanner at the tree so it uses whatever is already built,
  but for full Java results, build the project before scanning.
- **SonarQube needs a server**, so the `sonar` engine does not work in a
  throwaway CI runner without one. The other six engines do.
- **Semgrep, Trivy and OSV-Scanner need network access** to fetch rules, the CVE
  database and the OSV records — unless you prepare them first and scan with
  `--offline` (see [With no network](#with-no-network)). An offline scan is
  only as current as the last `prepare`.
- **First run is slow**: `opensast setup` downloads about 7 GB — roughly 4 GB of
  analyzer images and 2.9 GB of SonarQube and Postgres — and then waits while
  Elasticsearch builds its indices. Later runs reuse all of it; `opensast doctor`
  shows what is already cached.
- **`sonar-scanner-cli` is published for amd64 only.** On Apple Silicon and
  other arm64 hosts Docker runs it under emulation, which is slower and prints
  a platform-mismatch warning on every scan. That warning is expected; the
  other analyzer images are multi-arch.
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
   ├─ Semgrep    ──┐
   ├─ gitleaks   ──┤
   ├─ Trufflehog ──┤
   ├─ Trivy      ──┼─ container per engine, /src read-only, report into /out
   ├─ OSV        ──┤
   └─ Checkov    ──┘
          │
          ▼
    merge by fingerprint ──► normalize severity ──► attach code snippets
          │
          ▼
    SQLite ──► dashboard · SARIF · HTML · quality gate (exit code)
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Adding an engine means implementing one
trait with four methods — `src/engines.rs` has six worked examples.

## License

[Apache-2.0](LICENSE).

OpenSAST is not affiliated with or endorsed by SonarSource, Semgrep Inc., Gitleaks,
Aqua Security, Google (OSV-Scanner), Palo Alto Networks (Checkov), Truffle
Security or Anthropic. "SonarQube" is a trademark of SonarSource SA; this project
orchestrates the Community Edition, it does not modify or redistribute it.
