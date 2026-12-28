//! The open-source analyzers layered on top of SonarQube Community Edition.
//!
//! Community Edition has no taint analysis, no dependency (SCA) scanning and no
//! secret detection worth the name. Each engine here fills one of those gaps and
//! reports into the shared [`Finding`] shape.

use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

use crate::config::Config;
use crate::detect::{Mobile, Survey};
use crate::docker::{self, ContainerRun};
use crate::model::{Category, EngineId, Finding, Severity};

/// How to invoke one engine's container.
pub struct Plan {
    pub image: String,
    pub args: Vec<String>,
    /// `None` means `--network none`.
    pub network: Option<String>,
    pub env: Vec<(String, String)>,
    /// Report file inside `/out`; `None` means parse stdout.
    pub report_file: Option<String>,
    /// Exit codes that are not a failure. Most scanners exit non-zero purely
    /// because they found something, which is not an error.
    pub ok_codes: Vec<i32>,
    /// Files to write into the output directory before the container starts,
    /// as (name, contents). `/out` is already mounted, so this is how an engine
    /// hands the container something that is baked into the binary.
    pub staged_files: Vec<(String, String)>,
    /// Extra mounts as (host, container), for offline databases.
    pub mounts: Vec<(std::path::PathBuf, String)>,
}

pub trait Engine: Send + Sync {
    fn id(&self) -> EngineId;
    /// One line for the dashboard, explaining why this engine is in the set.
    fn purpose(&self) -> &'static str;
    fn plan(&self, cfg: &Config, survey: &Survey) -> Plan;
    fn parse(&self, raw: &str) -> Result<Vec<Finding>>;
    /// Skip engines that cannot say anything about this tree.
    fn applies(&self, _survey: &Survey) -> bool {
        true
    }
}

pub fn engine(id: EngineId) -> Box<dyn Engine> {
    match id {
        EngineId::Semgrep => Box::new(Semgrep),
        EngineId::Gitleaks => Box::new(Gitleaks),
        EngineId::Trivy => Box::new(Trivy),
        EngineId::Osv => Box::new(Osv),
        EngineId::Checkov => Box::new(Checkov),
        EngineId::Trufflehog => Box::new(Trufflehog),
        // SonarQube is not a container we run over /src the same way; it has its
        // own scanner plus a server API to read back. See `sonar.rs`.
        EngineId::Sonar => Box::new(Semgrep),
    }
}

/// Pull, run and parse one engine.
pub async fn run(
    e: &dyn Engine,
    cfg: &Config,
    source: &Path,
    out_dir: &Path,
    survey: &Survey,
) -> Result<(Vec<Finding>, String)> {
    let mut plan = e.plan(cfg, survey);
    if let Some(offline) = &cfg.offline {
        crate::offline::adapt(e.id(), &mut plan, offline)?;
    }
    for (name, contents) in &plan.staged_files {
        let path = out_dir.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        std::fs::write(&path, contents)
            .with_context(|| format!("staging {name} for {}", e.id().as_str()))?;
    }
    docker::pull(&plan.image).await?;

    let out = docker::run_scanner(ContainerRun {
        image: &plan.image,
        source,
        out_dir,
        args: plan.args,
        network: plan.network.as_deref(),
        env: plan.env,
        secret_env: vec![],
        mounts: plan.mounts,
    })
    .await?;

    let mut log = out.stderr.clone();
    if !plan.ok_codes.contains(&out.status) {
        bail!(
            "{} exited with {}: {}",
            e.id().as_str(),
            out.status,
            tail(&out.stderr, 600)
        );
    }

    let raw = match &plan.report_file {
        Some(name) => {
            let p = out_dir.join(name);
            if !p.exists() {
                // Nothing written and a clean exit means nothing was found.
                log.push_str("\nno report file produced; treating as zero findings");
                return Ok((vec![], log));
            }
            std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?
        }
        None => out.stdout.clone(),
    };

    if raw.trim().is_empty() {
        return Ok((vec![], log));
    }

    let findings = e
        .parse(&raw)
        .with_context(|| format!("parsing {} output", e.id().as_str()))?;
    Ok((findings, log))
}

fn tail(s: &str, n: usize) -> String {
    let t = s.trim();
    if t.len() <= n {
        return t.to_string();
    }
    t[t.len() - n..].to_string()
}

/// Paths come back prefixed with the container mount point; strip it so they
/// match what the user sees in their editor.
fn rel(path: &str) -> String {
    path.trim_start_matches("/src/")
        .trim_start_matches("/src")
        .trim_start_matches('/')
        .to_string()
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn finish(mut f: Finding) -> Finding {
    f.compute_fingerprint();
    f
}

fn base(engine: EngineId, severity: Severity, file: String, line: u32) -> Finding {
    Finding {
        fingerprint: String::new(),
        engine,
        also_reported_by: vec![],
        rule_id: String::new(),
        title: String::new(),
        description: String::new(),
        severity,
        file,
        line,
        end_line: None,
        cwe: vec![],
        owasp: vec![],
        remediation: None,
        snippet: None,
        reference: None,
        suppressed: false,
        category: Category::Code,
        deep_link: None,
        package: None,
    }
}

// ---------------------------------------------------------------- Semgrep ---

/// Real taint-tracking rules: injection, SSRF, deserialization, path traversal.
/// This is the single biggest gap in Community Edition.
/// Where a repository's own rules live, as the container sees them.
const CUSTOM_RULES_DIR: &str = "/src/.opensast/rules";

/// Rules OpenSAST ships itself, for gaps the registry packs leave.
const ANDROID_MANIFEST_RULES: &str = include_str!("../rules/android-manifest.yml");
const IOS_PLIST_RULES: &str = include_str!("../rules/ios-plist.yml");

/// Where the staged rules land inside the output directory.
///
/// Semgrep namespaces a rule by the directory its file sits in, so this name
/// becomes the prefix on every id it reports — `opensast.android-debuggable-build`
/// rather than `out.android-debuggable-build`. Those ids end up in SARIF and in
/// suppression files, so they have to mean something.
const BUNDLED_RULES_DIR: &str = "opensast";

/// Rule packs worth adding only when the tree is actually a mobile app. They
/// cover the mistakes that are specific to a device — exported components,
/// cleartext traffic, keys in the bundle, insecure local storage — and have
/// nothing to say about a server.
/// Every pack `mobile_rule_packs` can choose, so offline preparation can
/// fetch them all without knowing which trees will be scanned.
pub const ALL_MOBILE_PACKS: &[&str] = &["p/mobsfscan", "p/kotlin", "p/swift", "p/react"];

fn mobile_rule_packs(mobile: &BTreeSet<Mobile>) -> Vec<&'static str> {
    let mut packs = vec![];
    if mobile.contains(&Mobile::Android) {
        packs.push("p/mobsfscan");
        packs.push("p/kotlin");
    }
    if mobile.contains(&Mobile::Ios) {
        packs.push("p/mobsfscan");
        packs.push("p/swift");
    }
    // There is no `p/react-native` in the registry — asking for it made
    // Semgrep fail outright on every React Native tree — and no Dart or
    // Flutter pack at all. React Native gets `p/react`, which covers React's
    // own sinks; its JavaScript is already covered by `p/security-audit`.
    // Flutter's Android and iOS sides get the packs above.
    if mobile.contains(&Mobile::ReactNative) {
        packs.push("p/react");
    }
    packs.sort_unstable();
    packs.dedup();
    packs
}

pub struct Semgrep;

impl Engine for Semgrep {
    fn id(&self) -> EngineId {
        EngineId::Semgrep
    }

    fn purpose(&self) -> &'static str {
        "Taint-tracking security rules (injection, SSRF, deserialization) that Community Edition does not ship."
    }

    fn plan(&self, cfg: &Config, survey: &Survey) -> Plan {
        let mut args = vec!["semgrep".into(), "scan".into()];
        for r in &cfg.semgrep_rules {
            args.push("--config".into());
            args.push(r.clone());
        }
        for pack in mobile_rule_packs(&survey.mobile) {
            args.push("--config".into());
            args.push(pack.into());
        }
        // Rules shipped with OpenSAST, staged into /out because the registry
        // packs read code but not the files that configure the platform.
        let mut staged_files = vec![];
        for (platform, name, rules) in [
            (
                Mobile::Android,
                "android-manifest.yml",
                ANDROID_MANIFEST_RULES,
            ),
            (Mobile::Ios, "ios-plist.yml", IOS_PLIST_RULES),
        ] {
            if survey.mobile.contains(&platform) {
                staged_files.push((format!("{BUNDLED_RULES_DIR}/{name}"), rules.to_string()));
            }
        }
        if !staged_files.is_empty() {
            // One --config for the directory: Semgrep loads every rule in it.
            args.push("--config".into());
            args.push(format!("/out/{BUNDLED_RULES_DIR}"));
        }
        // Rules the repository ships itself. The tree is already mounted at
        // /src, so they need no mount of their own.
        if survey.has_custom_rules {
            args.push("--config".into());
            args.push(CUSTOM_RULES_DIR.into());
        }
        args.extend([
            // The rule files are rules, not code to be analysed.
            "--exclude".into(),
            ".opensast".into(),
            "--json".into(),
            "--output".into(),
            "/out/semgrep.json".into(),
            "--quiet".into(),
            "--no-git-ignore".into(),
            // Keep one bad file from aborting the whole run.
            "--timeout".into(),
            "30".into(),
            "/src".into(),
        ]);
        Plan {
            image: cfg.images.semgrep.clone(),
            args,
            // Rule packs are fetched from the registry.
            network: Some("bridge".into()),
            env: vec![
                ("SEMGREP_SEND_METRICS".into(), "off".into()),
                ("SEMGREP_ENABLE_VERSION_CHECK".into(), "0".into()),
            ],
            report_file: Some("semgrep.json".into()),
            ok_codes: vec![0, 1],
            staged_files,
            mounts: vec![],
        }
    }

    fn parse(&self, raw: &str) -> Result<Vec<Finding>> {
        let v: Value = serde_json::from_str(raw)?;
        let mut out = vec![];
        for r in v["results"].as_array().into_iter().flatten() {
            let extra = &r["extra"];
            let meta = &extra["metadata"];
            let line = r["start"]["line"].as_u64().unwrap_or(0) as u32;

            // Semgrep's three levels are coarse. Promote high-impact security
            // rules so they do not sit next to style warnings.
            let mut severity = match extra["severity"].as_str().unwrap_or("INFO") {
                "ERROR" => Severity::High,
                "WARNING" => Severity::Medium,
                _ => Severity::Low,
            };
            let impact = meta["impact"].as_str().unwrap_or("");
            let confidence = meta["confidence"].as_str().unwrap_or("");
            if severity == Severity::High && impact == "HIGH" && confidence == "HIGH" {
                severity = Severity::Critical;
            }

            let mut f = base(
                EngineId::Semgrep,
                severity,
                rel(r["path"].as_str().unwrap_or_default()),
                line,
            );
            // Semgrep namespaces a rule by the path its file was loaded from, so
            // rules OpenSAST stages into the output mount come back as
            // `out.opensast.<id>`. The mount point is not part of the rule's
            // identity and would follow the id into SARIF and suppression files.
            let check_id = r["check_id"].as_str().unwrap_or("semgrep");
            f.rule_id = check_id
                .strip_prefix("out.")
                .unwrap_or(check_id)
                .to_string();
            f.title = extra["message"]
                .as_str()
                .unwrap_or("Semgrep finding")
                .lines()
                .next()
                .unwrap_or("Semgrep finding")
                .trim()
                .to_string();
            f.description = extra["message"].as_str().unwrap_or_default().trim().into();
            f.end_line = r["end"]["line"].as_u64().map(|x| x as u32);
            f.cwe = strings(meta.get("cwe"));
            f.owasp = strings(meta.get("owasp"));
            f.snippet = extra["lines"].as_str().map(|s| s.trim_end().to_string());
            f.remediation = meta["fix"].as_str().map(String::from);
            f.reference = strings(meta.get("references")).into_iter().next();
            let rule = f.rule_id.to_ascii_lowercase();
            f.category = if rule.contains("secret") || rule.contains("hardcoded") {
                Category::Secret
            } else if rule.contains("dockerfile") || rule.contains("terraform") {
                Category::Misconfig
            } else {
                Category::Code
            };
            out.push(finish(f));
        }
        Ok(out)
    }
}

// --------------------------------------------------------------- Gitleaks ---

/// Committed credentials. Always critical: a leaked key is exploitable the
/// moment the repository is readable.
pub struct Gitleaks;

impl Engine for Gitleaks {
    fn id(&self) -> EngineId {
        EngineId::Gitleaks
    }

    fn purpose(&self) -> &'static str {
        "Hardcoded secrets and credentials, including the full git history when one is present."
    }

    fn plan(&self, cfg: &Config, survey: &Survey) -> Plan {
        let mut args = vec![
            "detect".into(),
            "--source".into(),
            "/src".into(),
            "--report-format".into(),
            "json".into(),
            "--report-path".into(),
            "/out/gitleaks.json".into(),
            // Never write a live credential into the report or the database.
            "--redact".into(),
            // Finding a secret is a result, not a tool failure.
            "--exit-code".into(),
            "0".into(),
        ];
        let mut env = vec![];
        if survey.has_git {
            // With a repository present, scan the history too: deleting a
            // secret in a later commit does not remove it from the clone.
            // Git refuses to read a tree owned by another uid, which is always
            // the case for a bind mount, so mark it safe for this run only.
            env.push(("GIT_CONFIG_COUNT".to_string(), "1".to_string()));
            env.push(("GIT_CONFIG_KEY_0".to_string(), "safe.directory".to_string()));
            env.push(("GIT_CONFIG_VALUE_0".to_string(), "/src".to_string()));
        } else {
            args.push("--no-git".into());
        }
        Plan {
            image: cfg.images.gitleaks.clone(),
            args,
            network: None,
            env,
            report_file: Some("gitleaks.json".into()),
            ok_codes: vec![0, 1],
            staged_files: vec![],
            mounts: vec![],
        }
    }

    fn parse(&self, raw: &str) -> Result<Vec<Finding>> {
        let v: Value = serde_json::from_str(raw)?;
        let mut out = vec![];
        for r in v.as_array().into_iter().flatten() {
            let mut f = base(
                EngineId::Gitleaks,
                Severity::Critical,
                rel(r["File"].as_str().unwrap_or_default()),
                r["StartLine"].as_u64().unwrap_or(0) as u32,
            );
            let rule = r["RuleID"].as_str().unwrap_or("secret");
            f.rule_id = format!("gitleaks.{rule}");
            f.title = format!(
                "Hardcoded secret: {}",
                r["Description"].as_str().unwrap_or(rule)
            );
            f.description = format!(
                "A credential matching the `{rule}` pattern is committed to the repository. \
                 Anyone with read access to this repo, including its history, can use it."
            );
            f.end_line = r["EndLine"].as_u64().map(|x| x as u32);
            f.cwe = vec!["CWE-798".into()];
            f.remediation = Some(
                "Revoke and rotate this credential now — removing it from the code does not \
                 undo the exposure. Then move it to a secret manager or an environment variable."
                    .into(),
            );
            // `--redact` means Match is already masked; safe to show.
            f.snippet = r["Match"].as_str().map(|s| s.trim().to_string());
            f.category = Category::Secret;
            out.push(finish(f));
        }
        Ok(out)
    }
}

// ------------------------------------------------------------------ Trivy ---

/// Vulnerable dependencies and insecure infrastructure-as-code.
pub struct Trivy;

impl Engine for Trivy {
    fn id(&self) -> EngineId {
        EngineId::Trivy
    }

    fn purpose(&self) -> &'static str {
        "Known-vulnerable dependencies (CVEs) and insecure infrastructure-as-code."
    }

    fn plan(&self, cfg: &Config, _survey: &Survey) -> Plan {
        // Licenses only when there is a policy to judge them by: without one,
        // every MIT dependency would be a finding nobody can act on.
        let scanners = if cfg.licenses.is_empty() {
            "vuln,misconfig"
        } else {
            "vuln,misconfig,license"
        };
        Plan {
            image: cfg.images.trivy.clone(),
            args: vec![
                "filesystem".into(),
                "--scanners".into(),
                scanners.into(),
                "--format".into(),
                "json".into(),
                "--output".into(),
                "/out/trivy.json".into(),
                "--quiet".into(),
                "--exit-code".into(),
                "0".into(),
                "/src".into(),
            ],
            // Needs to fetch its vulnerability database.
            network: Some("bridge".into()),
            env: vec![("TRIVY_CACHE_DIR".into(), "/out/.trivy-cache".into())],
            report_file: Some("trivy.json".into()),
            ok_codes: vec![0],
            staged_files: vec![],
            mounts: vec![],
        }
    }

    fn parse(&self, raw: &str) -> Result<Vec<Finding>> {
        let v: Value = serde_json::from_str(raw)?;
        let mut out = vec![];
        for res in v["Results"].as_array().into_iter().flatten() {
            let target = rel(res["Target"].as_str().unwrap_or_default());
            // `pip`, `npm`, `gomod`… for the package results; absent for config.
            let ecosystem = res["Type"].as_str().unwrap_or_default();

            for vuln in res["Vulnerabilities"].as_array().into_iter().flatten() {
                let id = vuln["VulnerabilityID"].as_str().unwrap_or("CVE");
                let pkg = vuln["PkgName"].as_str().unwrap_or("dependency");
                let installed = vuln["InstalledVersion"].as_str().unwrap_or("?");
                let mut f = base(
                    EngineId::Trivy,
                    Severity::parse(vuln["Severity"].as_str().unwrap_or("UNKNOWN")),
                    target.clone(),
                    0,
                );
                f.rule_id = id.to_string();
                f.title = format!("{pkg} {installed} is affected by {id}");
                f.description = vuln["Title"]
                    .as_str()
                    .or_else(|| vuln["Description"].as_str())
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                f.cwe = strings(vuln.get("CweIDs"));
                f.reference = vuln["PrimaryURL"].as_str().map(String::from);
                let fixed = crate::fixes::split_fixed(vuln["FixedVersion"].as_str().unwrap_or(""));
                f.remediation = Some(upgrade_advice(pkg, installed, &fixed));
                f.category = Category::Dependency;
                f.package = Some(crate::model::Package {
                    name: pkg.to_string(),
                    version: installed.to_string(),
                    ecosystem: ecosystem.to_string(),
                    fixed,
                });
                out.push(finish(f));
            }

            // Every license Trivy identified, at Trivy's own severity. Which of
            // these are findings is the policy's call, made in
            // `scan::apply_license_policy`; the parser only records them.
            for lic in res["Licenses"].as_array().into_iter().flatten() {
                let name = lic["Name"].as_str().unwrap_or("unknown");
                let pkg = lic["PkgName"].as_str().unwrap_or_default();
                let file = rel(lic["FilePath"].as_str().unwrap_or(&target));
                let mut f = base(
                    EngineId::Trivy,
                    Severity::parse(lic["Severity"].as_str().unwrap_or("UNKNOWN")),
                    file.clone(),
                    0,
                );
                f.rule_id = format!("license:{name}");
                f.title = if pkg.is_empty() {
                    format!("{file} is licensed {name}")
                } else {
                    format!("{pkg} is licensed {name}")
                };
                // Trivy's classification (forbidden, restricted, reciprocal,
                // notice…), which `category:` patterns in the policy match.
                f.description = lic["Category"].as_str().unwrap_or_default().to_string();
                f.reference = lic["Link"]
                    .as_str()
                    .filter(|l| !l.is_empty())
                    .map(String::from);
                f.category = Category::License;
                f.fingerprint = crate::model::fingerprint_of(&["license", &file, pkg, name]);
                out.push(f);
            }

            for mis in res["Misconfigurations"].as_array().into_iter().flatten() {
                let mut f = base(
                    EngineId::Trivy,
                    Severity::parse(mis["Severity"].as_str().unwrap_or("UNKNOWN")),
                    target.clone(),
                    mis["CauseMetadata"]["StartLine"].as_u64().unwrap_or(0) as u32,
                );
                f.rule_id = mis["ID"].as_str().unwrap_or("misconfig").to_string();
                f.title = mis["Title"].as_str().unwrap_or("Misconfiguration").into();
                f.description = mis["Message"]
                    .as_str()
                    .or_else(|| mis["Description"].as_str())
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                f.remediation = mis["Resolution"].as_str().map(String::from);
                f.reference = mis["PrimaryURL"].as_str().map(String::from);
                f.category = Category::Misconfig;
                out.push(finish(f));
            }
        }
        Ok(out)
    }
}

// -------------------------------------------------------------------- OSV ---

/// Dependency vulnerabilities from OSV, the open database the ecosystems
/// themselves publish to.
///
/// This overlaps Trivy on purpose. Trivy matches installed packages against
/// vendor advisories; OSV resolves lockfiles against the upstream records, and
/// reaches ecosystems Trivy covers thinly. Two sources disagreeing about a
/// dependency is worth seeing, and the fingerprint collapses the ones that
/// agree into a single row.
pub struct Osv;

impl Engine for Osv {
    fn id(&self) -> EngineId {
        EngineId::Osv
    }

    fn purpose(&self) -> &'static str {
        "Lockfile vulnerabilities resolved against the OSV database, across every ecosystem it knows."
    }

    fn plan(&self, cfg: &Config, _survey: &Survey) -> Plan {
        Plan {
            image: cfg.images.osv.clone(),
            args: vec![
                "--format".into(),
                "json".into(),
                "--output".into(),
                "/out/osv.json".into(),
                "--recursive".into(),
                // Without this it tries to apply the repo's .gitignore, fails to
                // resolve paths against the read-only mount, and prints an error
                // per file. Exclusions are `.opensast-ignore`'s job anyway.
                "--no-ignore".into(),
                "/src".into(),
            ],
            // Resolves package versions against the OSV API.
            network: Some("bridge".into()),
            env: vec![],
            report_file: Some("osv.json".into()),
            // 1 means it found something, which is the normal case, not a failure.
            ok_codes: vec![0, 1],
            staged_files: vec![],
            mounts: vec![],
        }
    }

    fn parse(&self, raw: &str) -> Result<Vec<Finding>> {
        let v: Value = serde_json::from_str(raw)?;
        let mut out = vec![];

        for result in v["results"].as_array().into_iter().flatten() {
            let source = rel(result["source"]["path"].as_str().unwrap_or_default());

            for entry in result["packages"].as_array().into_iter().flatten() {
                let pkg = entry["package"]["name"].as_str().unwrap_or("dependency");
                let version = entry["package"]["version"].as_str().unwrap_or("?");
                let ecosystem = entry["package"]["ecosystem"].as_str().unwrap_or_default();

                for vuln in entry["vulnerabilities"].as_array().into_iter().flatten() {
                    let id = vuln["id"].as_str().unwrap_or("OSV");
                    // Trivy reports the CVE. OSV's own id is a GHSA or PYSEC
                    // record, so keying on it would file the same vulnerability
                    // twice. Prefer the CVE alias; the fingerprint then matches.
                    let aliases = strings(vuln.get("aliases"));
                    let key = aliases
                        .iter()
                        .find(|a| a.starts_with("CVE-"))
                        .map(String::as_str)
                        .unwrap_or(id);
                    let mut f = base(
                        EngineId::Osv,
                        severity_of(vuln, &entry["groups"]),
                        source.clone(),
                        // A lockfile entry is a dependency, not a line of code.
                        0,
                    );
                    f.rule_id = key.to_string();
                    f.title = format!("{pkg} {version} is affected by {key}");
                    f.description = vuln["summary"]
                        .as_str()
                        .or_else(|| vuln["details"].as_str())
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    // Every other identifier still belongs in the text, including
                    // OSV's own id when the CVE was used as the key.
                    let aliases: Vec<String> = aliases
                        .iter()
                        .map(String::as_str)
                        .chain(std::iter::once(id))
                        .filter(|a| *a != key)
                        .map(String::from)
                        .collect();
                    if !aliases.is_empty() {
                        f.description = if f.description.is_empty() {
                            format!("Also known as {}.", aliases.join(", "))
                        } else {
                            format!("{} (also known as {})", f.description, aliases.join(", "))
                        };
                    }
                    f.reference = Some(format!("https://osv.dev/vulnerability/{id}"));
                    let fixed = fixed_versions(vuln, pkg);
                    f.remediation = Some(upgrade_advice(pkg, version, &fixed));
                    f.category = Category::Dependency;
                    f.package = Some(crate::model::Package {
                        name: pkg.to_string(),
                        version: version.to_string(),
                        ecosystem: ecosystem.to_string(),
                        fixed,
                    });
                    if !ecosystem.is_empty() {
                        f.snippet = Some(format!("{ecosystem}: {pkg}@{version}"));
                    }
                    out.push(finish(f));
                }
            }
        }
        Ok(out)
    }
}

/// OSV records carry severity in two places and sometimes neither.
fn severity_of(vuln: &Value, groups: &Value) -> Severity {
    if let Some(label) = vuln["database_specific"]["severity"].as_str() {
        return Severity::parse(label);
    }
    // Otherwise use the CVSS score of the group *this* record belongs to. Taking
    // the package's worst score would give every unscored advisory in a badly
    // outdated dependency the rating of its most serious one.
    let id = vuln["id"].as_str().unwrap_or_default();
    let score = groups
        .as_array()
        .into_iter()
        .flatten()
        .find(|g| {
            g["ids"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|x| x.as_str() == Some(id))
        })
        .and_then(|g| g["max_severity"].as_str())
        .and_then(|s| s.parse::<f64>().ok());
    match score {
        Some(s) if s >= 9.0 => Severity::Critical,
        Some(s) if s >= 7.0 => Severity::High,
        Some(s) if s >= 4.0 => Severity::Medium,
        Some(s) if s > 0.0 => Severity::Low,
        // Unscored is not the same as harmless: OSV publishes plenty of real
        // advisories without a CVSS vector.
        _ => Severity::Medium,
    }
}

/// Every fixed version OSV records for *this* package.
///
/// An advisory's `affected` list can name several packages, and each has its
/// own ranges. Taking the first `fixed` event of the whole record, as this
/// used to, could hand back another package's version, or a fix from an older
/// branch than the one installed.
fn fixed_versions(vuln: &Value, pkg: &str) -> Vec<String> {
    let mut out: Vec<String> = vuln["affected"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| {
            a["package"]["name"]
                .as_str()
                .is_none_or(|n| n.eq_ignore_ascii_case(pkg))
        })
        .flat_map(|a| a["ranges"].as_array().into_iter().flatten())
        .flat_map(|r| r["events"].as_array().into_iter().flatten())
        .filter_map(|e| e["fixed"].as_str())
        .map(String::from)
        .collect();
    out.dedup();
    out
}

/// Advice naming the fix for the installed version, rather than a list.
fn upgrade_advice(pkg: &str, installed: &str, fixed: &[String]) -> String {
    match crate::fixes::first_fix_after(installed, fixed) {
        Some(v) => format!("Upgrade {pkg} to {v} or later."),
        None if !fixed.is_empty() => format!(
            "Upgrade {pkg}: fixed in {}. None of those is newer than {installed}, so check \
             which release line you are on.",
            fixed.join(", ")
        ),
        None => format!(
            "No fixed version is published yet. Check whether your code reaches the affected \
             part of {pkg}, and pin or replace it if it does."
        ),
    }
}

// ---------------------------------------------------------------- Checkov ---

/// Infrastructure-as-code misconfiguration, across more frameworks than Trivy
/// reads: Terraform, CloudFormation, Kubernetes, Helm, ARM, Bicep, Serverless,
/// and GitHub Actions workflows, which are the supply chain nobody scans.
pub struct Checkov;

impl Engine for Checkov {
    fn id(&self) -> EngineId {
        EngineId::Checkov
    }

    fn purpose(&self) -> &'static str {
        "Infrastructure-as-code and CI workflow misconfiguration, across every framework it parses."
    }

    fn plan(&self, cfg: &Config, _survey: &Survey) -> Plan {
        Plan {
            image: cfg.images.checkov.clone(),
            args: vec![
                "-d".into(),
                "/src".into(),
                "-o".into(),
                "json".into(),
                "--output-file-path".into(),
                "/out".into(),
                // Passed checks would bury the failures and bloat the report.
                "--compact".into(),
                "--quiet".into(),
                // Exit 0 even with findings; a finding is not a crash.
                "--soft-fail".into(),
            ],
            // Parsers and policies are baked into the image.
            network: None,
            env: vec![],
            report_file: Some("results_json.json".into()),
            ok_codes: vec![0],
            staged_files: vec![],
            mounts: vec![],
        }
    }

    /// Nothing to say about a repository with no infrastructure in it, and the
    /// image is large enough that pulling it for nothing is rude.
    fn applies(&self, survey: &Survey) -> bool {
        [
            "terraform",
            "opentofu",
            "yaml",
            "json",
            "bicep",
            "dockerfile",
        ]
        .iter()
        .any(|l| survey.languages.contains_key(*l))
    }

    fn parse(&self, raw: &str) -> Result<Vec<Finding>> {
        let v: Value = serde_json::from_str(raw)?;
        // One framework gives an object, several give an array of them.
        let reports: Vec<&Value> = match v.as_array() {
            Some(list) => list.iter().collect(),
            None => vec![&v],
        };

        let mut out = vec![];
        for report in reports {
            let framework = report["check_type"].as_str().unwrap_or("iac");
            for check in report["results"]["failed_checks"]
                .as_array()
                .into_iter()
                .flatten()
            {
                let id = check["check_id"].as_str().unwrap_or("checkov");
                let file = rel(check["repo_file_path"]
                    .as_str()
                    .or_else(|| check["file_path"].as_str())
                    .unwrap_or_default());
                let line = check["file_line_range"][0].as_u64().unwrap_or(0) as u32;

                let mut f = base(EngineId::Checkov, severity_of_check(check), file, line);
                f.rule_id = id.to_string();
                f.title = check["check_name"]
                    .as_str()
                    .unwrap_or("Infrastructure misconfiguration")
                    .to_string();
                f.description = match check["resource"].as_str() {
                    Some(res) if !res.is_empty() => format!("{framework}: {res} fails {id}."),
                    _ => format!("{framework} resource fails {id}."),
                };
                f.end_line = check["file_line_range"][1].as_u64().map(|x| x as u32);
                f.reference = check["guideline"].as_str().map(String::from);
                f.category = Category::Misconfig;
                out.push(finish(f));
            }
        }
        Ok(out)
    }
}

/// Open-source Checkov leaves `severity` null — it is a paid-tier field — so an
/// unlabelled misconfiguration is reported as medium rather than dropped.
fn severity_of_check(check: &Value) -> Severity {
    match check["severity"].as_str() {
        Some(label) if !label.is_empty() => Severity::parse(label),
        _ => Severity::Medium,
    }
}

// ------------------------------------------------------------- Trufflehog ---

/// Credentials gitleaks does not have a rule for.
///
/// gitleaks matches the shapes of named tokens, which is precise and misses
/// anything generic. On a tree holding a private key, a GitHub token and a
/// Postgres URL with the password inline, gitleaks found the first two and
/// Trufflehog found all three — the connection string is the kind of credential
/// that leaks most often and matches no vendor's token format.
pub struct Trufflehog;

impl Engine for Trufflehog {
    fn id(&self) -> EngineId {
        EngineId::Trufflehog
    }

    fn purpose(&self) -> &'static str {
        "Credentials in shapes no vendor defines: connection strings, generic tokens, private keys."
    }

    fn plan(&self, cfg: &Config, _survey: &Survey) -> Plan {
        Plan {
            image: cfg.images.trufflehog.clone(),
            args: vec![
                "filesystem".into(),
                "/src".into(),
                "--json".into(),
                // Verification means sending every candidate credential to the
                // service it might belong to. That is a decision for whoever
                // owns the code, not a default a scanner should make for them.
                "--no-verification".into(),
            ],
            network: None,
            env: vec![],
            // Findings go to stdout, one JSON object per line.
            report_file: None,
            ok_codes: vec![0],
            staged_files: vec![],
            mounts: vec![],
        }
    }

    fn parse(&self, raw: &str) -> Result<Vec<Finding>> {
        let mut out = vec![];
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            // One object per line, and a malformed line must not lose the rest.
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let detector = v["DetectorName"].as_str().unwrap_or("secret");
            let verified = v["Verified"].as_bool().unwrap_or(false);
            let location = &v["SourceMetadata"]["Data"]["Filesystem"];

            let mut f = base(
                EngineId::Trufflehog,
                // A live credential is not the same finding as a likely one.
                // Everything is unverified by default here, so grading those
                // critical would drown the ones that are.
                if verified {
                    Severity::Critical
                } else {
                    Severity::High
                },
                rel(location["file"].as_str().unwrap_or_default()),
                location["line"].as_u64().unwrap_or(0) as u32,
            );
            f.rule_id = format!("trufflehog.{}", detector.to_ascii_lowercase());
            f.title = if verified {
                format!("Verified {detector} credential committed")
            } else {
                format!("Possible {detector} credential committed")
            };
            f.description = format!(
                "Trufflehog's {detector} detector matched here. {}",
                if verified {
                    "It was confirmed live against the provider."
                } else {
                    "It was not checked against the provider, so confirm it before acting."
                }
            );
            f.remediation = Some(format!(
                "Revoke the {detector} credential and issue a new one. Removing it from the \
                 working tree is not enough: it stays in the history, and anyone who cloned \
                 the repository already has it."
            ));
            f.cwe = vec!["CWE-798: Use of Hard-coded Credentials".into()];
            f.category = Category::Secret;
            // The raw secret is in the report and is deliberately not read.
            out.push(finish(f));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semgrep_stages_only_the_rules_the_platform_needs() {
        let cfg = Config::default();
        let mut survey = Survey::default();
        assert!(Semgrep.plan(&cfg, &survey).staged_files.is_empty());

        survey.mobile.insert(Mobile::Ios);
        let ios = Semgrep.plan(&cfg, &survey);
        let names: Vec<&str> = ios.staged_files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["opensast/ios-plist.yml"]);
        // One --config for the directory, however many rule files are in it.
        // (`--output /out/semgrep.json` is also a /out/ argument, so match exactly.)
        assert_eq!(ios.args.iter().filter(|a| *a == "/out/opensast").count(), 1);

        survey.mobile.insert(Mobile::Android);
        assert_eq!(Semgrep.plan(&cfg, &survey).staged_files.len(), 2);
    }

    #[test]
    fn semgrep_strips_the_mount_point_from_a_staged_rule_id() {
        let raw = r#"{"results":[{"check_id":"out.opensast.android-debuggable-build",
          "path":"/src/app/src/main/AndroidManifest.xml","start":{"line":4},"end":{"line":4},
          "extra":{"severity":"ERROR","message":"debuggable is set","metadata":{}}}]}"#;

        let f = Semgrep.parse(raw).unwrap();

        assert_eq!(f[0].rule_id, "opensast.android-debuggable-build");
    }

    #[test]
    fn semgrep_adds_mobile_packs_only_for_mobile_trees() {
        let cfg = Config::default();
        let mut survey = Survey::default();

        let server = Semgrep.plan(&cfg, &survey);
        assert!(!server.args.iter().any(|a| a == "p/mobsfscan"));

        survey.mobile.insert(Mobile::Android);
        let android = Semgrep.plan(&cfg, &survey);
        assert!(android.args.iter().any(|a| a == "p/mobsfscan"));
        assert!(android.args.iter().any(|a| a == "p/kotlin"));
        assert!(!android.args.iter().any(|a| a == "p/swift"));

        // An app that ships both platforms gets both, and mobsfscan once.
        survey.mobile.insert(Mobile::Ios);
        let both = Semgrep.plan(&cfg, &survey);
        assert!(both.args.iter().any(|a| a == "p/swift"));
        assert_eq!(both.args.iter().filter(|a| *a == "p/mobsfscan").count(), 1);
    }

    #[test]
    fn semgrep_loads_the_repository_own_rules_when_it_has_them() {
        let cfg = Config::default();
        let mut survey = Survey::default();

        let without = Semgrep.plan(&cfg, &survey);
        assert!(!without.args.iter().any(|a| a == CUSTOM_RULES_DIR));

        survey.has_custom_rules = true;
        let with = Semgrep.plan(&cfg, &survey);
        assert!(with.args.iter().any(|a| a == CUSTOM_RULES_DIR));
        // The rule files themselves must not be scanned as if they were code.
        assert!(with.args.iter().any(|a| a == ".opensast"));
    }

    #[test]
    fn parses_semgrep_report() {
        let raw = r#"{"results":[{
            "check_id":"python.lang.security.audit.exec-detected",
            "path":"/src/app/views.py",
            "start":{"line":42},"end":{"line":42},
            "extra":{"message":"Detected exec() of user input.\nThis is RCE.",
              "severity":"ERROR","lines":"exec(request.GET['q'])",
              "metadata":{"cwe":["CWE-95"],"owasp":["A03:2021"],
                "impact":"HIGH","confidence":"HIGH",
                "references":["https://example.test/rce"]}}}]}"#;
        let f = Semgrep.parse(raw).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].file, "app/views.py");
        assert_eq!(f[0].line, 42);
        // HIGH impact + HIGH confidence is promoted past plain ERROR.
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[0].title, "Detected exec() of user input.");
        assert_eq!(f[0].cwe, vec!["CWE-95"]);
    }

    #[test]
    fn parses_trufflehog_json_lines() {
        let raw = concat!(
            r#"{"DetectorName":"Postgres","Verified":false,"Raw":"postgres://u:p@h/db","#,
            r#""SourceMetadata":{"Data":{"Filesystem":{"file":"/src/settings.py","line":1}}}}"#,
            "\n",
            r#"{"DetectorName":"Github","Verified":true,"Raw":"ghp_xxx","#,
            r#""SourceMetadata":{"Data":{"Filesystem":{"file":"/src/settings.py","line":2}}}}"#,
            "\nnot json at all\n",
        );

        let f = Trufflehog.parse(raw).unwrap();

        assert_eq!(f.len(), 2, "a malformed line must not lose the others");
        assert_eq!(f[0].file, "settings.py");
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].rule_id, "trufflehog.postgres");
        assert_eq!(f[0].category, Category::Secret);
        // Verified means confirmed live against the provider.
        assert_eq!(f[1].severity, Severity::Critical);
        assert!(f[1].title.starts_with("Verified"));
        // The raw credential is in the report and must never reach storage.
        for finding in &f {
            assert!(!finding.description.contains("postgres://"));
            assert!(finding.snippet.is_none());
        }
    }

    #[test]
    fn parses_gitleaks_report() {
        let raw = r#"[{"Description":"AWS Access Key","StartLine":3,"EndLine":3,
            "File":"/src/config/settings.py","RuleID":"aws-access-token",
            "Match":"AKIA****************"}]"#;
        let f = Gitleaks.parse(raw).unwrap();
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[0].category, Category::Secret);
        assert_eq!(f[0].file, "config/settings.py");
        assert_eq!(f[0].cwe, vec!["CWE-798"]);
        assert!(f[0].remediation.as_ref().unwrap().contains("Revoke"));
    }

    #[test]
    fn parses_checkov_report_from_one_framework_or_many() {
        let one = r#"{"check_type":"terraform","results":{"failed_checks":[
          {"check_id":"CKV_AWS_18","check_name":"Ensure the S3 bucket has access logging enabled",
           "file_path":"/main.tf","repo_file_path":"/main.tf","file_line_range":[1,9],
           "resource":"aws_s3_bucket.logs","severity":null,
           "guideline":"https://example.test/s3-18"}]}}"#;

        let f = Checkov.parse(one).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].file, "main.tf");
        assert_eq!(f[0].line, 1);
        assert_eq!(f[0].end_line, Some(9));
        assert_eq!(f[0].category, Category::Misconfig);
        // Open-source Checkov sends no severity; medium beats discarding it.
        assert_eq!(f[0].severity, Severity::Medium);
        assert!(f[0].description.contains("aws_s3_bucket.logs"));

        // Several frameworks in one run come back as an array of reports.
        let many = format!("[{one},{one}]");
        assert_eq!(Checkov.parse(&many).unwrap().len(), 2);
    }

    #[test]
    fn checkov_only_runs_where_there_is_infrastructure() {
        let mut survey = Survey::default();
        assert!(!Checkov.applies(&survey));

        survey.languages.insert("python".into(), 3);
        assert!(!Checkov.applies(&survey));

        survey.languages.insert("terraform".into(), 1);
        assert!(Checkov.applies(&survey));
    }

    #[test]
    fn parses_osv_report() {
        let raw = r#"{"results":[
          {"source":{"path":"/src/go.mod","type":"lockfile"},"packages":[
            {"package":{"name":"golang.org/x/net","version":"0.17.0","ecosystem":"Go"},
             "vulnerabilities":[
               {"id":"GHSA-4374-p667-p6c8","summary":"HTTP/2 rapid reset",
                "aliases":["CVE-2023-39325"],
                "database_specific":{"severity":"HIGH"},
                "affected":[{"ranges":[{"events":[{"introduced":"0"},{"fixed":"0.17.1"}]}]}]}],
             "groups":[{"ids":["GHSA-4374-p667-p6c8"],"max_severity":"7.5"}]}]}]}"#;

        let f = Osv.parse(raw).unwrap();

        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].category, Category::Dependency);
        assert_eq!(f[0].file, "go.mod");
        // Keyed on the CVE so Trivy's finding for the same flaw collapses into it.
        assert_eq!(f[0].rule_id, "CVE-2023-39325");
        // The GHSA record is still named, just not as the key.
        assert!(f[0].description.contains("GHSA-4374-p667-p6c8"));
        assert!(f[0].remediation.as_ref().unwrap().contains("0.17.1"));
        assert_eq!(f[0].snippet.as_deref(), Some("Go: golang.org/x/net@0.17.0"));
    }

    #[test]
    fn scores_osv_records_that_carry_no_severity_label() {
        // No `database_specific.severity`: the group's CVSS score decides.
        let raw = r#"{"results":[{"source":{"path":"/src/Cargo.lock"},"packages":[
          {"package":{"name":"time","version":"0.1.44","ecosystem":"crates.io"},
           "vulnerabilities":[{"id":"RUSTSEC-2020-0071","summary":"Segfault"}],
           "groups":[{"ids":["RUSTSEC-2020-0071"],"max_severity":"9.1"}]}]}]}"#;
        assert_eq!(Osv.parse(raw).unwrap()[0].severity, Severity::Critical);

        // Neither: an unscored advisory is still a real advisory.
        let unscored = r#"{"results":[{"source":{"path":"/src/Cargo.lock"},"packages":[
          {"package":{"name":"x","version":"1"},
           "vulnerabilities":[{"id":"RUSTSEC-0000-0000"}],"groups":[]}]}]}"#;
        assert_eq!(Osv.parse(unscored).unwrap()[0].severity, Severity::Medium);
    }

    #[test]
    fn osv_and_trivy_agree_on_a_fingerprint_for_the_same_cve() {
        let osv = r#"{"results":[{"source":{"path":"/src/requirements.txt"},"packages":[
          {"package":{"name":"django","version":"2.2.0","ecosystem":"PyPI"},
           "vulnerabilities":[{"id":"GHSA-2gwj-7jmv-h26r","aliases":["CVE-2022-28346"],
             "database_specific":{"severity":"CRITICAL"}}],"groups":[]}]}]}"#;
        let trivy = r#"{"Results":[{"Target":"/src/requirements.txt","Vulnerabilities":[
          {"VulnerabilityID":"CVE-2022-28346","PkgName":"django",
           "InstalledVersion":"2.2.0","Severity":"CRITICAL"}]}]}"#;

        let a = Osv.parse(osv).unwrap();
        let b = Trivy.parse(trivy).unwrap();

        // Same flaw, same file, two engines: one row in the dashboard, not two.
        assert_eq!(a[0].fingerprint, b[0].fingerprint);
    }

    #[test]
    fn osv_scores_each_advisory_from_its_own_group() {
        // One outdated package, two advisories: a 9.8 and a 5.3, neither labelled.
        // Reading the package's worst score would call both critical.
        let raw = r#"{"results":[{"source":{"path":"/src/requirements.txt"},"packages":[
          {"package":{"name":"django","version":"2.2.0","ecosystem":"PyPI"},
           "vulnerabilities":[{"id":"PYSEC-A"},{"id":"PYSEC-B"}],
           "groups":[{"ids":["PYSEC-A"],"max_severity":"9.8"},
                     {"ids":["PYSEC-B"],"max_severity":"5.3"}]}]}]}"#;

        let f = Osv.parse(raw).unwrap();

        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[1].severity, Severity::Medium);
    }

    #[test]
    fn parses_trivy_vulns_and_misconfig() {
        let raw = r#"{"Results":[
          {"Target":"/src/package-lock.json","Vulnerabilities":[
            {"VulnerabilityID":"CVE-2021-23337","PkgName":"lodash",
             "InstalledVersion":"4.17.20","FixedVersion":"4.17.21",
             "Severity":"HIGH","Title":"Command injection in lodash",
             "CweIDs":["CWE-78"],"PrimaryURL":"https://example.test/cve"}]},
          {"Target":"/src/Dockerfile","Misconfigurations":[
            {"ID":"DS002","Title":"Image runs as root","Severity":"MEDIUM",
             "Message":"Specify USER","Resolution":"Add a USER directive",
             "CauseMetadata":{"StartLine":1}}]}]}"#;
        let f = Trivy.parse(raw).unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].category, Category::Dependency);
        assert_eq!(f[1].category, Category::Misconfig);
        assert!(f[0].remediation.as_ref().unwrap().contains("4.17.21"));
        assert_eq!(f[1].file, "Dockerfile");
        assert_eq!(f[1].line, 1);
        let p = f[0]
            .package
            .as_ref()
            .expect("a dependency finding names its package");
        assert_eq!((p.name.as_str(), p.version.as_str()), ("lodash", "4.17.20"));
        assert_eq!(p.fixed, vec!["4.17.21"]);
        assert!(
            f[1].package.is_none(),
            "a misconfiguration is not about a package"
        );
    }

    /// Captured from `trivy fs --scanners license --format json` (Trivy 0.69.3;
    /// the 0.57 binaries are no longer published) on an npm tree with
    /// AGPL, GPL, LGPL, MPL and MIT dependencies.
    const TRIVY_LICENSES: &str = r#"{"SchemaVersion":2,"Results":[
      {"Target":"package-lock.json","Class":"license","Licenses":[
        {"Severity":"CRITICAL","Category":"forbidden","PkgName":"agpl-widget","FilePath":"package-lock.json","Name":"AGPL-3.0-only","Text":"","Confidence":1,"Link":""},
        {"Severity":"HIGH","Category":"restricted","PkgName":"gpl-helper","FilePath":"package-lock.json","Name":"GPL-3.0-or-later","Text":"","Confidence":1,"Link":""},
        {"Severity":"LOW","Category":"notice","PkgName":"left-pad","FilePath":"package-lock.json","Name":"MIT","Text":"","Confidence":1,"Link":""},
        {"Severity":"HIGH","Category":"restricted","PkgName":"lgpl-codec","FilePath":"package-lock.json","Name":"LGPL-2.1-only","Text":"","Confidence":1,"Link":""},
        {"Severity":"MEDIUM","Category":"reciprocal","PkgName":"mpl-thing","FilePath":"package-lock.json","Name":"MPL-2.0","Text":"","Confidence":1,"Link":""}]}]}"#;

    #[test]
    fn parses_trivy_licenses_without_collapsing_them() {
        let f = Trivy.parse(TRIVY_LICENSES).unwrap();
        assert_eq!(f.len(), 5);
        assert!(f.iter().all(|x| x.category == Category::License));
        assert_eq!(f[0].title, "agpl-widget is licensed AGPL-3.0-only");
        assert_eq!(f[0].description, "forbidden");
        // The rule-based fingerprint keeps only the text after the last dot, so
        // AGPL-3.0-only and GPL-3.0-only would both become `0-only`. Every one
        // here must stay distinct.
        let fps: std::collections::HashSet<_> = f.iter().map(|x| &x.fingerprint).collect();
        assert_eq!(fps.len(), 5);
    }

    #[test]
    fn licenses_are_scanned_only_under_a_policy() {
        let mut cfg = Config::default();
        let survey = Survey::default();
        assert!(Trivy
            .plan(&cfg, &survey)
            .args
            .iter()
            .any(|a| a == "vuln,misconfig"));
        cfg.licenses.deny = vec!["AGPL-*".into()];
        assert!(Trivy
            .plan(&cfg, &survey)
            .args
            .iter()
            .any(|a| a == "vuln,misconfig,license"));
    }

    #[test]
    fn trivy_advice_names_the_fix_on_the_installed_branch() {
        let raw = r#"{"Results":[{"Target":"/src/requirements.txt","Type":"pip","Vulnerabilities":[
          {"VulnerabilityID":"CVE-2022-28346","PkgName":"django","InstalledVersion":"3.2.1",
           "FixedVersion":"2.2.28, 3.2.13, 4.0.4","Severity":"CRITICAL"}]}]}"#;
        let f = Trivy.parse(raw).unwrap();
        assert_eq!(
            f[0].remediation.as_deref(),
            Some("Upgrade django to 3.2.13 or later.")
        );
        let p = f[0].package.as_ref().unwrap();
        assert_eq!(p.ecosystem, "pip");
        assert_eq!(p.fixed.len(), 3);
    }

    #[test]
    fn osv_takes_fixes_from_this_package_and_this_branch() {
        // One advisory, two packages, two release lines. The first `fixed`
        // event in the record belongs to another package and an older line.
        let raw = r#"{"results":[{"source":{"path":"/src/poetry.lock"},"packages":[
          {"package":{"name":"django","version":"3.2.1","ecosystem":"PyPI"},
           "vulnerabilities":[{"id":"GHSA-x","aliases":["CVE-2022-28346"],
             "affected":[
               {"package":{"name":"django-other","ecosystem":"PyPI"},
                "ranges":[{"events":[{"introduced":"0"},{"fixed":"1.0.0"}]}]},
               {"package":{"name":"django","ecosystem":"PyPI"},
                "ranges":[{"events":[{"introduced":"2.2"},{"fixed":"2.2.28"}]},
                          {"events":[{"introduced":"3.2"},{"fixed":"3.2.13"}]}]}]}],
           "groups":[]}]}]}"#;
        let f = Osv.parse(raw).unwrap();
        assert_eq!(
            f[0].remediation.as_deref(),
            Some("Upgrade django to 3.2.13 or later.")
        );
        assert_eq!(
            f[0].package.as_ref().unwrap().fixed,
            vec!["2.2.28", "3.2.13"]
        );
    }

    #[test]
    fn gitleaks_scans_history_only_when_a_repo_is_present() {
        let cfg = Config::default();
        let mut survey = Survey {
            has_git: false,
            ..Default::default()
        };

        let plain = Gitleaks.plan(&cfg, &survey);
        assert!(plain.args.iter().any(|a| a == "--no-git"));
        assert!(plain.env.is_empty());

        survey.has_git = true;
        let with_git = Gitleaks.plan(&cfg, &survey);
        assert!(!with_git.args.iter().any(|a| a == "--no-git"));
        // Git will not read a bind-mounted tree owned by another uid without this.
        assert!(with_git
            .env
            .iter()
            .any(|(k, v)| k == "GIT_CONFIG_KEY_0" && v == "safe.directory"));
    }

    #[test]
    fn every_mobile_pack_is_one_offline_preparation_fetches() {
        let all: BTreeSet<Mobile> = [
            Mobile::Android,
            Mobile::Ios,
            Mobile::ReactNative,
            Mobile::Flutter,
        ]
        .into_iter()
        .collect();
        for pack in mobile_rule_packs(&all) {
            assert!(
                ALL_MOBILE_PACKS.contains(&pack),
                "{pack} would be missing offline"
            );
        }
        // The registry has no such pack; asking for it fails the whole run.
        assert!(!ALL_MOBILE_PACKS.contains(&"p/react-native"));
    }

    #[test]
    fn scanners_never_run_with_host_network() {
        let cfg = Config::default();
        let survey = Survey::default();
        for plan in [
            Semgrep.plan(&cfg, &survey),
            Gitleaks.plan(&cfg, &survey),
            Trivy.plan(&cfg, &survey),
        ] {
            assert_ne!(plan.network.as_deref(), Some("host"));
        }
    }

    #[test]
    fn empty_reports_are_not_errors() {
        assert!(Semgrep.parse(r#"{"results":[]}"#).unwrap().is_empty());
        assert!(Gitleaks.parse("[]").unwrap().is_empty());
        assert!(Trivy.parse(r#"{"Results":null}"#).unwrap().is_empty());
    }
}
