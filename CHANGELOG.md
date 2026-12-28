# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **`.opensast.toml`: policy that travels with the repository.** The engines, the gate (`fail_on` or a `[gate]` table), the Semgrep rule packs, the SonarQube issue types and the excluded directories can be set by the repository being scanned, checked in and reviewed with the code. Two repositories on one machine no longer have to share one gate. Precedence is machine config, then the file, then flags. Images, SonarQube URLs and credentials are refused: a scanned repository does not get to choose what runs on the scanning machine or where its token goes. Unknown keys are an error, not a silent no-op. Applied to scans started from the dashboard too, including cloned repositories, whose recorded engine list is corrected once the file can be read.

- **A separate bar for each kind of finding.** `[gate.secret]`, `[gate.dependency]`, `[gate.misconfig]` and `[gate.code]` judge that category by their own limits — a leaked credential can fail the build at `low` while dependencies wait for `critical` — and an empty table makes a category advisory. Available in `.opensast.toml` and in the machine config's `gate.categories`.
- **Gate on what a change introduced.** `--new-only` (or `new_only = true`) counts only findings that earlier scans of the project had not seen, so an existing backlog stops failing every pull request without disappearing from the report. `--baseline` names what to compare against — a stored scan id, or the `--json` or SARIF output of a main-branch scan kept as a CI artifact — and implies `--new-only`. A scan with nothing to compare against says that every finding counts as new. `--json` reports `gate.new_only` and `gate.new_findings`.

- **Suppressions can expire.** Any `.opensast-ignore` line may end in `expires:YYYY-MM-DD`. From the day after, it no longer suppresses, so the finding counts against the gate again and the scan log names the line to revisit. Scans warn two weeks ahead; a date that does not parse counts as expired rather than as permanent.
- **Accept a finding from the dashboard.** The finding pane has an **Accept…** button that builds the `.opensast-ignore` line for this finding, its rule or its file, with a reason and a 90-day expiry, ready to copy. The dashboard does not write the file: accepting risk is a change to the repository and should be reviewed as one.

- **`opensast fixes`: what to upgrade, not just what is wrong.** Dependency findings become one line per package with the lowest version that fixes every advisory on it, the advisories it settles by severity, and the files that pin it. Backported fixes keep you on your release line (Django 2.2.0 → 2.2.28, not 4.0.4), the same version in two lockfiles is one line, and advisories with no published fix are listed separately rather than dropped. The scan summary points at it, the HTML report opens with an Upgrades table, and `scan --json` carries it as `upgrades`. Findings now carry the package as data (`package` in JSON and the database, migrated automatically) instead of only in the remediation sentence.

- **License policy.** A `[licenses]` table with `deny` and `allow` patterns — SPDX globs, or `category:forbidden` / `restricted` / `reciprocal` for Trivy's classification — turns on Trivy's license scanner. A denied license is a `critical` finding in a new `license` category, with its own `[gate.license]` limits and a dashboard filter; a permitted one is not reported at all. Nothing is checked without a policy, since no default fits an AGPL project and a proprietary one alike.
- **Findings by OWASP Top 10 (2021).** `opensast report <id> --format owasp` prints a Markdown table, and the HTML report carries the same one. Findings are placed by their engine's OWASP tag, then by CWE through the official 2021 mapping, then by kind (a vulnerable dependency is A06). Findings that map nowhere are counted, so the table cannot be read as covering everything.

- **Scan the built image: `opensast scan --image app:1.4`.** Trivy scans the image's OS and language packages, and each finding is linked back to the Dockerfile — to the `RUN` line that installs the package by name, or to the final `FROM` when nothing names it, with advice that it most likely came with the base image. `--dockerfile` names a non-default Dockerfile; `--image-only` skips the source engines. The image is exported with `docker save` on the host and only the tarball reaches the analyzer, never the Docker socket. Findings are identified by package and advisory, not tag, so a re-tag does not make them new; a failed image scan fails the gate like any other engine.

- **A GitHub Action.** `uses: Dhairya-007/opensast@v0.3.0` installs the checksummed release binary for its own tag, scans, writes SARIF, and appends a summary to the job page. Inputs for the path, threshold, new-only gating with a baseline, engines, an image, and building from source; outputs for the SARIF path, the verdict and the full JSON result, which a main-branch run can keep as the next baseline. Inputs reach its scripts through the environment, never by interpolation, so a value cannot become code.
- **`--markdown <file>`**, and `report --format markdown`: the verdict, the counts, engines that did not finish, the new findings (or the worst, when the gate counts everything) and the upgrades that fix them, for `$GITHUB_STEP_SUMMARY` or a PR comment. Text from the scanned repository is escaped so it cannot break the table, render HTML, add links or mention anyone.
- `install.sh --version vX.Y.Z` installs a given release instead of the latest, and refuses anything that is not a plain release tag.

- **`--jobs N`** (and `jobs` in the machine config) runs up to N engines at once. The default stays 1, because seven analyzers at once on a laptop compete for disk and memory; a CI runner with cores to spare is where to raise it. Engines start in the same order either way, each gets its own output directory, each logs its result the moment it finishes, and the merged result does not depend on which finished first. A panicking engine is a failed engine, never a missing one.

### Security

- **The dashboard API needs an access token.** It mounts any host path it is given into a container, and loopback-only was never enough: any web page can send requests to `127.0.0.1`, and a DNS-rebinding page can read the answers. `opensast serve` now prints a link ending in `#token=…`; the dashboard trades the token for an `HttpOnly`, `SameSite=Strict` session cookie and drops it from the address bar, and scripts send `Authorization: Bearer`. The token is kept in the 0600 `config.json`, or set with `OPENSAST_TOKEN`. The dashboard's files and `/api/health` stay open, so the container healthcheck is unchanged.

- **Link to one finding.** `#/scan/<id>/<fingerprint>` opens the dashboard on that finding, and a `&token=…` beside a route keeps the route instead of dropping it.

- **`opensast explain --triage`.** Gives the worst findings of a scan (20 by default) a verdict — likely real, needs context, likely false positive — with the reason and a confidence, and lists them likely-real first, four requests at a time. Replies are structured outputs checked against a schema; a request that fails is listed as not judged, never dropped. `--json` for scripts. It says how many findings it is about to send before sending, and is off unless `ANTHROPIC_API_KEY` is set.

### Changed

- `explain` now calls the API through the official Anthropic Rust SDK instead of hand-built HTTP, with the server-side refusal fallback on, so a request the model declines is answered by another model rather than failing. The minimum Rust version for building from source rises to 1.94.1, which the SDK needs.
- **Time to fix.** A project's Trends tab has a table of how many findings of each severity were fixed, the median time from the scan a finding first appeared in to the first scan without it, how many are still open, and how old the oldest open one is. Scans in which an engine failed are left out and counted: a finding missing from an incomplete scan was not fixed, it was not looked for. Also in `/api/projects/{key}/trend` as `fix`.
- **Scan with no network: `--offline`.** `opensast offline prepare [<repo>]` pulls every analyzer image, caches the Semgrep rule packs (including the mobile ones), and downloads Trivy's vulnerability and Java databases and OSV-Scanner's database for each ecosystem in the repository. `scan --offline` then runs every analyzer with `--network none` against those copies — Trivy with every update and lookup switched off, OSV-Scanner in its offline mode — and `--image` works offline too. A scan that needs something unprepared stops before the first container and lists all of it; data older than a week gets a warning. `opensast offline status` shows what is prepared and how old it is.

### Changed

- **CI runs every engine end to end.** A new job scans `testdata/vulnerable` through the GitHub Action itself (built from source), fails if any engine did not finish or if Semgrep, Trivy, OSV or Checkov found nothing on a fixture built to be found, checks the SARIF and the job summary, then prepares offline data and scans again with no network, failing if Trivy or OSV lose findings offline. The unit suite never runs an analyzer, which is how SonarQube analysed nothing for three releases unnoticed.
- **A new dashboard.** Sections are tabs in the header, with **New scan** as its one primary action, so findings and code get the full width. The overview leads with the number that matters — open critical findings — and tiles that show the change since each project's previous scan, then a chart redrawn at its real width (thin columns, rounded data ends, labels only on the latest and worst scan, a table view under it) and a card per project with its gate and severity mix. A project page carries its gate as a badge, the scan log folds away once the result is in, and findings sit in grouped lists beside a sticky code pane. `j`/`k` move between findings, `/` searches, **Copy path** and **Copy link** are on every finding. It works from a 360 px phone — tabs on their own row, tables as labelled cards — to a 1920 px monitor, in light and dark, checked at eight widths for anything that spills off the screen. The layout follows the Vercel analysis in [awesome-design-md](https://github.com/voltagent/awesome-design-md) in OpenSAST's own mark, accent and severity colours.
- **The dashboard no longer loads Google Fonts.** It asked fonts.googleapis.com for IBM Plex on every visit, from a page showing private source code. It now uses the system font, and highlight.js, pinned by hash, is the only thing it loads from elsewhere.
- `--fail-on` now changes only the thresholds: category limits and `new_only` from the policy still apply.
- **An engine that fails now fails the gate.** Until now only a scan where *every* engine failed was an error, so one broken engine let the gate pass on whatever the others found — which is how SonarQube analysed nothing from 0.2.0 to 0.2.2 without a single red build. The summary prints the failure in red rather than as a yellow "note", `--json` lists it under `gate.failed_engines`, and the dashboard reads "gate failed — incomplete".
- A SonarQube that was never set up is skipped, not failed: no analysis token means `opensast up` never ran, which is the documented way to use the six other engines in a CI runner. A token with no server behind it is still a failure. `opensast scan .` therefore works in CI without `--engines`.

### Fixed

- **Semgrep, Trivy and OSV-Scanner failed on every Linux host.** Their images run as non-root users, and the directory mounted at `/out` was created by the host user with mode 0755, so each failed with `permission denied` — hidden on macOS, where Docker Desktop remaps ownership. Mounted directories are now writable by the analyzer, inside a per-scan directory only the host user can enter. Found by the new end-to-end CI job on its first run.
- **Semgrep failed on every React Native tree.** It was asked for `p/react-native`, which the registry does not have, and Flutter trees asked for it too. React Native now gets `p/react`; Flutter asks for no extra pack instead of a missing one.
- **The dashboard did not show where a finding is.** The location appeared only in the code viewer's header, and for a finding with no line number — every dependency CVE, license finding and many infrastructure findings — the viewer was hidden unless the engine had sent a snippet, so the pane named no file at all. The location now heads the pane for every finding, and a line-less finding on a manifest opens the file at the line naming its package (`Django==2.2.0` in `requirements.txt`, the `node_modules/lodash` entry in `package-lock.json`). Findings inside a scanned image say so instead of failing to open a file that is not in the tree.
- OSV's fix advice took the first `fixed` event anywhere in the advisory, which could belong to a different package in the same record or to an older release line than the one installed. It now reads only this package's ranges and names the fix above the installed version. Trivy's advice, given a list like "2.2.28, 3.2.13, 4.0.4", names the one for your branch instead of repeating the list.
- `--fail-on` accepted any string and treated an unrecognised one as `info`, so `--fail-on hgih` failed every build on informational findings. It now names the valid levels and stops.
- `opensast engines` and the scan summary misaligned the `trufflehog` row, whose name is one character wider than the column.
- Documentation that still described three or four engines: the CI example (which also compiled from source instead of using the release binary), the pipeline diagram, the severity section, the contributing note and the trademark notice. The CLI table now lists `setup`, `pull` and `explain`, and the pre-commit example no longer pins `v0.1.0`.

## [0.2.3] — 2026-12-20

### Fixed

- **SonarQube analysis never ran.** The scanner resolves the server by the host in `sonar_internal_url`, which is `sonarqube`. Compose published the service under that name; replacing Compose with `docker run` kept the alias for the database and not for SonarQube, so every scan since 0.2.0 failed with `sonarqube: Name or service not known`. The engine this project is named for analysed nothing in 0.2.0, 0.2.1 and 0.2.2 — at INFO level, with the other engines carrying on and the gate still passing. A test now asserts the two names agree.
- **State no longer follows the working directory.** `setup` run from one directory left `doctor` in another reporting "no analysis token" minutes later, and following that advice failed with "cannot authenticate to SonarQube as admin", because the admin password had been rotated into a `config.json` the second run could not see. The default is now `~/.opensast`; a `.opensast` already in the working directory still wins, so existing installations keep their state. The error also names the directory it read, instead of blaming the reader for setting a password by hand.
- **Build output and repository internals are no longer reported as findings.** Scanning this repository with itself produced 55 Trufflehog findings, most of them inside its own `target/` artifacts and `.git/objects`. Fifty-three of the fifty-seven that failed the gate came from there. Those directories are now dropped before suppression — dropped rather than accepted, because a byte offset into a `.rlib` is not a decision anyone made. Conservative by design: `dist/`, `build/` and `vendor/` are not excluded, since each is hand-written source somewhere. Override with `exclude_paths`.
- **"Add codebase" did nothing.** The form and `POST /api/codebases` both shipped in 0.1.0 and nothing ever joined them: no handler on the rail button, none on the source-type toggle, no submit handler. The button on the welcome page *was* wired, which hid it — that page only appears while no scans exist, so the working entry point disappears as soon as the tool is used. Pressing Enter in the sign-in dialog also closed it instead of signing in. A test now fails when a control has no handler.
- `opensast setup` pulled four of the seven engines that are on by default, so Checkov, OSV and Trufflehog — about 1.36 GB — arrived mid-scan after setup reported downloading was finished. It also announced "about 1.5 GB" for a download measured at 7 GB, and fetched SonarQube and Postgres silently under a step that said "starting". Pulls now stream Docker's progress instead of showing nothing for minutes at a time.
- `install.sh` printed a literal `\n` instead of line breaks, so a successful install ended with `\nDone.`. The PATH remedy was shown only for `--from-source`, never for the default install that lands in `~/.local/bin` — which is not on PATH on a stock macOS or Debian account. Piped through `curl | sh` it always skips first-time setup, because `confirm` cannot ask without a terminal; it now says so.
- The findings database was created world-readable while `config.json` was correctly 0600. It holds the paths, snippets and locations of every finding from every repository scanned, which README.md already called sensitive.
- The README's Docker install command could not work on macOS: `stat -c` is GNU syntax BSD `stat` rejects, and Docker Desktop has no `/var/run/docker.sock`. Both platforms are now covered.
- A dead conditional in the dashboard (`p.path ? 'dim' : 'dim'`), six unhandled promise rejections that could silently freeze the dashboard on stale data, and an unlabelled filter input — all reported by SonarQube the first time it ran.
- Suppressed findings were printed exactly like live ones, so a scan could list `critical` rows above a summary reading "0 critical". They are marked `[accepted]` now.

### Changed

- The Postgres password is generated per install instead of being the compiled-in literal `sonar`. Existing installations keep `sonar`: Postgres reads `POSTGRES_PASSWORD` only when initialising an empty data directory, so changing it against an existing volume would lock the instance out of its own history rather than rotate anything. Both passwords are passed to `docker run` by name, with the value in docker's environment, never in argv.
- Release protocol step 3 scans with every engine. `--engines semgrep,trivy` is how the SonarQube bug above survived three releases: the prescribed command excluded the engine that was broken.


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
