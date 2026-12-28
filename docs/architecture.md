# Architecture

OpenSAST is a coordinator. It runs analyzers that already exist, in containers,
and spends its own effort on the part none of them do: turning seven incompatible
result sets into one list a person can act on.

## The pipeline

```
opensast scan ~/code/api
   │
   ├── 1. survey        walk the tree once: languages, file count, is there a
   │                    .git, is it an Android/iOS/Flutter/React Native app,
   │                    does it ship its own rules in .opensast/rules?
   │
   ├── 2. analyze       one container per engine, `jobs` at a time (default 1)
   │       ├─ SonarQube   scanner container → server → wait on the CE task → read API
   │       ├─ Semgrep     taint rules, mobile packs,  (needs network: rule packs)
   │       │              repo rules from .opensast/rules, and rules OpenSAST
   │       │              stages into /out
   │       ├─ gitleaks    secrets, incl. git history  (no network)
   │       ├─ trufflehog  secrets no vendor format     (no network: verification
   │       │              describes                     is deliberately off)
   │       ├─ Trivy       dependency CVEs, IaC        (needs network: CVE database)
   │       ├─ OSV         lockfile CVEs               (needs network: OSV API)
   │       └─ Checkov     IaC and CI workflows        (no network; skips a tree
   │                      with no infrastructure in it)
   │
   ├── 3. merge         group by fingerprint, keep the worst severity,
   │                    union the detail, record which engines agreed
   │
   ├── 4. enrich        attach code snippets, mark suppressed, compare against
   │                    earlier scans of this project to flag what is new
   │
   └── 5. report        SQLite → dashboard · SARIF · HTML · gate exit code
```

## Why these boundaries

**Containers, not local installs.** Seven analyzers in Java, Python and Go, each with
its own toolchain. Requiring users to install Python, Go and a JRE correctly is
the fastest way to make a tool unusable. The cost is a Docker dependency and a
slow first run.

**Sequential by default, parallel on request.** Seven analyzers running at once
on a laptop saturate I/O and make everything slower, and SonarQube alone wants
2 GB, so `jobs` defaults to 1. A CI runner with cores to spare can raise it
(`--jobs 4`). Either way engines start in the same order — the permit is taken
before each task is spawned — each gets its own `/out` subdirectory, and the
merge sorts before it correlates, so the result does not depend on which
finished first. The per-engine timeout exists so one hung analyzer cannot
strand the scan.

**SQLite, not Postgres.** The data is small and single-writer. The one real
requirement is that the dashboard can read while a scan writes, which WAL mode
handles.

**Embedded dashboard.** `include_dir!` bakes `web/` into the binary, so there is
no npm build step for contributors and no asset path to get wrong at runtime.

## Fingerprinting

The merge step is the reason this tool exists rather than a shell script. The
fingerprint is:

```
sha256(file + normalized_rule + line / 5)[..16]
```

Three deliberate choices:

- **The engine is excluded.** Otherwise the same vulnerability found by SonarQube
  and Semgrep stays two rows, which is the problem being solved.
- **Rule IDs are normalized to their last segment.** `javasecurity:S2076`,
  `java.lang.security.s2076` and `S2076` all become `s2076`. Engines prefix
  differently for the same underlying rule.
- **Lines are bucketed by 5.** An unrelated edit above a finding shifts its line
  number; without bucketing every finding below the edit looks new. The cost is
  that two genuinely distinct findings of the same rule within five lines of each
  other collapse. That trade favors a usable "what did I just introduce" view.

Fingerprints are stable across runs, which is what makes `is_new` and
`fingerprint:` suppressions work.

### Why fingerprints alone are not enough

Including the rule ID means fingerprint matching almost never correlates *across*
engines, because engines do not share rule IDs. SonarQube reports a committed
private key as `secrets:S6706`; gitleaks reports it as `private-key`. Nothing
links them, so running four engines produced four rows for one credential — the
exact duplication the merge step exists to remove.

So findings also carry a **category** (secret, dependency, misconfiguration,
code), assigned per engine from its rule namespace. For secrets, location is a
reliable second key: one line holds one credential, so two engines reporting a
secret within a line of each other are reporting the same one. Correlating on
`(file, line ±1, category == Secret)` collapsed 10 rows to 4 on the test fixture.

This is deliberately **not** applied to other categories. A lockfile legitimately
carries dozens of distinct CVEs at the same location, and collapsing those would
hide real findings. There is a test asserting exactly that.

## Severity

Seven engines, seven scales, normalized to five levels. The mappings are not
arbitrary and each is commented at its site:

| Source | Mapping |
| --- | --- |
| SonarQube | Prefers the newer per-quality `impacts[SECURITY]` over the legacy severity; `BLOCKER`/`CRITICAL` → critical, `MAJOR` → high |
| Semgrep | `ERROR` → high, promoted to critical when the rule metadata reports **both** high impact and high confidence |
| gitleaks | Always critical. A committed credential is exploitable as soon as the repo is readable |
| Trufflehog | Critical when the detector verified the credential against its provider, high otherwise. Verification is off by default, so in practice everything it reports is high — an unverified detector match is a strong signal, not a confirmed leak |
| Trivy | Its own `CRITICAL`…`LOW` maps directly |
| OSV | `database_specific.severity` when the record has one, otherwise the CVSS score of the group that lists this advisory. Unscored means medium, not harmless: OSV publishes real advisories with no vector |
| Checkov | Medium. The open-source build leaves `severity` null because it is a paid-tier field, and a null grade is not the same as a safe one |

On merge the **worst** severity wins — under-reporting a real vulnerability costs
more than over-reporting a minor one — but the losing row still contributes any
remediation text, description, reference or snippet the winner lacks.

## Trust boundaries

Scanned code is untrusted input, and so is everything the engines report about
it.

| Boundary | Control |
| --- | --- |
| Repository → analyzer | `/src` mounted read-only, `--cap-drop ALL`, `--security-opt no-new-privileges` |
| Analyzer → network | `--network none` by default; opted into only by Semgrep, Trivy, OSV and the Sonar scanner, each with a comment saying why. Checkov runs with no network at all |
| Repository → config | `.opensast.toml` may set policy only: engines, gate, rule packs, issue types, excluded directories. `images`, the SonarQube URLs and every credential are refused by name in `repo_config.rs`, and unknown keys are an error, so a scanned repository cannot pick the containers that run or redirect the token |
| Findings → dashboard | DOM built with `createElement`/`textContent`. The one `innerHTML` in `web/` is the code viewer assigning highlight.js output, which escapes `&`, `<` and `>`; the language comes from a fixed table, not the repository, and any failure falls back to `textContent` |
| Secrets → storage | gitleaks runs with `--redact`; Trufflehog's report carries the raw secret and the parser never reads that field. Either way a credential never reaches the database or a report |
| Findings → Anthropic | Nothing leaves the machine unless `ANTHROPIC_API_KEY` is set and `explain` is run. What it sends is built field by field in `explain.rs`, not serialized from a `Finding` |
| HTTP API → host | The scan endpoint mounts arbitrary host paths, so every `/api/` route but `health` and `session` needs the access token (`require_token` in `server.rs`), as a `SameSite=Strict` cookie or a bearer header, compared in constant time. That stops cross-site and DNS-rebinding requests from a browser. `serve` is also loopback-only and refuses other interfaces without `--allow-remote`, because the token travels in plain HTTP |

## Adding an engine

`Engine` is four methods: `purpose`, `plan`, `parse`, `applies`. The runner in
`engines::run` handles pulling, mounting, the container invocation, exit codes
and reading the report, so an implementation is mostly a parser. See
[CONTRIBUTING.md](../CONTRIBUTING.md).

Three things that are easy to get wrong, each of which has been got wrong here:

- **Register it everywhere.** `EngineId` needs the variant, `as_str`, `all` and
  `parse`; `Images` needs the pinned image; and `default_engines` needs the id,
  or the engine ships switched off and finds nothing.
- **Exit codes.** Most scanners exit non-zero *because they found something*.
  Put those codes in `ok_codes` or every vulnerable repository looks like a
  broken scan.
- **Rule ids are the fingerprint.** Two engines reporting one flaw only merge if
  they name it the same way, so prefer the identifier everyone else uses — the
  CVE — over the one the tool happens to publish under.

A plan can also carry `staged_files`: pairs of name and contents written into
the output directory before the container starts. `/out` is already mounted, so
this is how an engine hands a container something baked into the binary, such as
the Android manifest rules in `rules/`. Semgrep namespaces a rule by the path it
was loaded from, so a staged rule arrives as `out.<...>` and the parser strips
that prefix: the mount point is not part of a rule's identity.

The one piece of advice worth repeating: **parse from `serde_json::Value`, not
generated structs.** These tools add fields between releases, and a scan should
not fail because an analyzer started reporting something new.
