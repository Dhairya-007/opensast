use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }

    pub fn parse(s: &str) -> Severity {
        match s.trim().to_ascii_uppercase().as_str() {
            "CRITICAL" | "BLOCKER" | "ERROR" => Severity::Critical,
            "HIGH" | "MAJOR" => Severity::High,
            "MEDIUM" | "MODERATE" | "WARNING" | "MINOR" => Severity::Medium,
            "LOW" => Severity::Low,
            _ => Severity::Info,
        }
    }
}

/// One analyzer. Kept as a plain string in storage so third-party engines can be
/// added without a schema migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngineId {
    Sonar,
    Semgrep,
    Gitleaks,
    Trivy,
    Osv,
    Checkov,
    Trufflehog,
}

impl EngineId {
    pub fn as_str(&self) -> &'static str {
        match self {
            EngineId::Sonar => "sonar",
            EngineId::Semgrep => "semgrep",
            EngineId::Gitleaks => "gitleaks",
            EngineId::Trivy => "trivy",
            EngineId::Osv => "osv",
            EngineId::Checkov => "checkov",
            EngineId::Trufflehog => "trufflehog",
        }
    }

    pub fn all() -> Vec<EngineId> {
        vec![
            EngineId::Sonar,
            EngineId::Semgrep,
            EngineId::Gitleaks,
            EngineId::Trivy,
            EngineId::Osv,
            EngineId::Checkov,
            EngineId::Trufflehog,
        ]
    }

    pub fn parse(s: &str) -> Option<EngineId> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sonar" | "sonarqube" => Some(EngineId::Sonar),
            "semgrep" => Some(EngineId::Semgrep),
            "gitleaks" => Some(EngineId::Gitleaks),
            "trivy" => Some(EngineId::Trivy),
            "osv" | "osv-scanner" => Some(EngineId::Osv),
            "checkov" => Some(EngineId::Checkov),
            "trufflehog" | "truffle" => Some(EngineId::Trufflehog),
            _ => None,
        }
    }
}

/// What kind of problem a finding describes. Engines never share rule IDs, so
/// this is what makes cross-engine correlation possible at all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    /// A committed credential.
    Secret,
    /// A known-vulnerable dependency.
    Dependency,
    /// Insecure configuration rather than code.
    Misconfig,
    /// A dependency under a license the project's policy does not allow.
    License,
    /// Everything else: injection, traversal, weak crypto, and so on.
    #[default]
    Code,
}

impl Category {
    pub fn as_str(&self) -> &'static str {
        match self {
            Category::Secret => "secret",
            Category::Dependency => "dependency",
            Category::Misconfig => "misconfig",
            Category::License => "license",
            Category::Code => "code",
        }
    }

    pub fn parse(s: &str) -> Category {
        match s {
            "secret" => Category::Secret,
            "dependency" => Category::Dependency,
            "misconfig" => Category::Misconfig,
            "license" => Category::License,
            _ => Category::Code,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Stable across runs: same issue in the same place keeps the same id.
    pub fingerprint: String,
    pub engine: EngineId,
    /// Every engine that independently reported this same finding.
    #[serde(default)]
    pub also_reported_by: Vec<EngineId>,
    pub rule_id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub severity: Severity,
    pub file: String,
    pub line: u32,
    #[serde(default)]
    pub end_line: Option<u32>,
    #[serde(default)]
    pub cwe: Vec<String>,
    #[serde(default)]
    pub owasp: Vec<String>,
    #[serde(default)]
    pub remediation: Option<String>,
    #[serde(default)]
    pub snippet: Option<String>,
    /// Link to upstream rule documentation, when the engine gives one.
    #[serde(default)]
    pub reference: Option<String>,
    /// Matched an entry in `.opensast-ignore`. Suppressed findings are kept and
    /// shown, but excluded from the counts the quality gate reads, so an
    /// accepted backlog stays visible instead of vanishing.
    #[serde(default)]
    pub suppressed: bool,
    #[serde(default)]
    pub category: Category,
    /// Link straight to this finding in the tool that reported it, so a
    /// reviewer can open SonarQube's own view of it rather than hunting for it.
    #[serde(default)]
    pub deep_link: Option<String>,
    /// The dependency this finding is about, when it is about one. Carried as
    /// data rather than left in the remediation text, so upgrades can be
    /// planned across every finding on the same package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<Package>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    pub name: String,
    /// As installed or locked.
    pub version: String,
    /// `pip`, `npm`, `PyPI`, `Go`… as the engine names it. Engines disagree on
    /// spelling, so compare it case-insensitively and do not rely on it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ecosystem: String,
    /// Every version the engine says fixes this. More than one when fixes were
    /// backported: Trivy writes "2.2.28, 3.2.13, 4.0.4", one per branch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixed: Vec<String>,
}

impl Finding {
    /// Fingerprint deliberately excludes the engine, so the same vulnerability
    /// found by two engines collapses into one row in the dashboard.
    pub fn compute_fingerprint(&mut self) {
        let mut h = Sha256::new();
        h.update(self.file.as_bytes());
        h.update(b"\x00");
        h.update(normalize_rule(&self.rule_id).as_bytes());
        h.update(b"\x00");
        // Bucket the line so a one-line shift from an unrelated edit above does
        // not look like a brand new finding.
        h.update((self.line / 5).to_string().as_bytes());
        // digest 0.11 returns an `Array`, which no longer implements `LowerHex`. Encoding the
        // eight bytes the fingerprint uses by hand keeps the value byte-for-byte what it was, so
        // findings already stored stay matched to the ones found on the next scan.
        let digest = h.finalize();
        let mut hex = String::with_capacity(16);
        for byte in &digest[..8] {
            let _ = write!(hex, "{byte:02x}");
        }
        self.fingerprint = hex;
    }
}

/// A fingerprint for findings whose identity is not "a rule at a line": a
/// license is about a package in a manifest, and two licenses ending in
/// `-3.0-only` must not collapse into one because `normalize_rule` keeps only
/// the last segment of a rule id.
pub fn fingerprint_of(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update(b"\x00");
    }
    let digest = h.finalize();
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Strip engine-specific prefixes so `javasecurity:S2076`, `java.lang.security.s2076`
/// and `S2076` land on the same key.
fn normalize_rule(rule: &str) -> String {
    let tail = rule.rsplit(['.', ':', '/']).next().unwrap_or(rule);
    tail.to_ascii_lowercase()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanStatus {
    Queued,
    Running,
    Passed,
    Failed,
    Error,
}

impl ScanStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScanStatus::Queued => "queued",
            ScanStatus::Running => "running",
            ScanStatus::Passed => "passed",
            ScanStatus::Failed => "failed",
            ScanStatus::Error => "error",
        }
    }

    pub fn parse(s: &str) -> ScanStatus {
        match s {
            "queued" => ScanStatus::Queued,
            "running" => ScanStatus::Running,
            "passed" => ScanStatus::Passed,
            "failed" => ScanStatus::Failed,
            _ => ScanStatus::Error,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scan {
    pub id: String,
    pub project: String,
    pub path: String,
    pub status: ScanStatus,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub engines: Vec<String>,
    pub languages: Vec<String>,
    pub counts: Counts,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct Counts {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
}

impl Counts {
    /// Suppressed findings are excluded, as they are from the gate.
    #[cfg(test)]
    pub fn from_findings(findings: &[Finding]) -> Counts {
        let mut c = Counts::default();
        for f in findings.iter().filter(|f| !f.suppressed) {
            match f.severity {
                Severity::Critical => c.critical += 1,
                Severity::High => c.high += 1,
                Severity::Medium => c.medium += 1,
                Severity::Low => c.low += 1,
                Severity::Info => c.info += 1,
            }
        }
        c
    }

    pub fn total(&self) -> u32 {
        self.critical + self.high + self.medium + self.low + self.info
    }

    pub fn add(&mut self, sev: Severity) {
        match sev {
            Severity::Critical => self.critical += 1,
            Severity::High => self.high += 1,
            Severity::Medium => self.medium += 1,
            Severity::Low => self.low += 1,
            Severity::Info => self.info += 1,
        }
    }
}

/// Thresholds at each severity: the build fails when one is met or exceeded.
/// `None` means that level does not gate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    #[serde(default)]
    pub critical: Option<u32>,
    #[serde(default)]
    pub high: Option<u32>,
    #[serde(default)]
    pub medium: Option<u32>,
    #[serde(default)]
    pub low: Option<u32>,
}

impl Limits {
    pub fn fail_at_or_above(min: Severity) -> Limits {
        let on = |s: Severity| (s >= min).then_some(1);
        Limits {
            critical: on(Severity::Critical),
            high: on(Severity::High),
            medium: on(Severity::Medium),
            low: on(Severity::Low),
        }
    }

    /// The first level these counts breach, worst first: `(level, actual, limit)`.
    fn breach(&self, c: &Counts) -> Option<(&'static str, u32, u32)> {
        [
            ("critical", self.critical, c.critical),
            ("high", self.high, c.high),
            ("medium", self.medium, c.medium),
            ("low", self.low, c.low),
        ]
        .into_iter()
        .find_map(|(name, limit, actual)| match limit {
            Some(limit) if limit > 0 && actual >= limit => Some((name, actual, limit)),
            _ => None,
        })
    }
}

/// Build fails when any threshold is met or exceeded. `None` means "don't gate".
///
/// The four top-level levels are the default for every finding. A category
/// with its own entry in `categories` is judged by that entry instead, so
/// secrets can fail on the first `low` while dependencies fail only on
/// `critical`. With `new_only`, only findings the baseline does not already
/// hold are counted: the backlog stays visible and stops failing every build.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Gate {
    pub critical: Option<u32>,
    pub high: Option<u32>,
    pub medium: Option<u32>,
    #[serde(default)]
    pub low: Option<u32>,
    /// Keyed by `Category::as_str`. An entry with no limits never fails.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub categories: std::collections::BTreeMap<String, Limits>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub new_only: bool,
}

impl Gate {
    /// A gate that fails on the first finding at `min` or worse.
    #[cfg(test)]
    pub fn fail_at_or_above(min: Severity) -> Gate {
        let mut g = Gate::default();
        g.set_limits(Limits::fail_at_or_above(min));
        g
    }

    pub fn limits(&self) -> Limits {
        Limits {
            critical: self.critical,
            high: self.high,
            medium: self.medium,
            low: self.low,
        }
    }

    /// Replaces the top-level levels and keeps the categories and scope.
    /// `--fail-on` uses this: it changes the threshold, not the policy shape.
    pub fn set_limits(&mut self, l: Limits) {
        self.critical = l.critical;
        self.high = l.high;
        self.medium = l.medium;
        self.low = l.low;
    }

    /// Judges a scan's findings. Suppressed findings never count. `baseline`
    /// is the fingerprints already known before this scan; with `new_only`,
    /// only findings missing from it are counted, and with no baseline every
    /// finding is new.
    pub fn check(
        &self,
        findings: &[Finding],
        baseline: Option<&std::collections::HashSet<String>>,
    ) -> Result<(), String> {
        let is_new = |f: &Finding| baseline.is_none_or(|b| !b.contains(&f.fingerprint));
        let mut pooled = Counts::default();
        let mut per: std::collections::BTreeMap<&str, Counts> = Default::default();
        for f in findings
            .iter()
            .filter(|f| !f.suppressed && (!self.new_only || is_new(f)))
        {
            let cat = f.category.as_str();
            if self.categories.contains_key(cat) {
                per.entry(cat).or_default().add(f.severity);
            } else {
                pooled.add(f.severity);
            }
        }
        let new = if self.new_only { "new " } else { "" };
        // Categories first: a rule written for one category is the more
        // specific statement, so its breach is the one worth reporting.
        for (cat, counts) in &per {
            if let Some((name, actual, limit)) = self.categories[*cat].breach(counts) {
                return Err(format!(
                    "quality gate failed: {actual} {new}{name} {cat} finding(s), limit is {}",
                    limit - 1
                ));
            }
        }
        match self.limits().breach(&pooled) {
            Some((name, actual, limit)) => Err(format!(
                "quality gate failed: {actual} {new}{name} finding(s), limit is {}",
                limit - 1
            )),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_keep_their_historical_value() {
        // Pinned against the pre-digest-0.11 output: the fingerprint is the primary key for a
        // finding across scans, so a change here silently orphans every row already stored.
        let mut f = finding("src/app.py", "python.lang.security.S2076", 42);
        f.compute_fingerprint();
        assert_eq!(f.fingerprint, "1c56c9c20bbcdf5e");
        assert_eq!(f.fingerprint.len(), 16);
    }

    fn finding(file: &str, rule: &str, line: u32) -> Finding {
        let mut f = Finding {
            fingerprint: String::new(),
            engine: EngineId::Semgrep,
            also_reported_by: vec![],
            rule_id: rule.into(),
            title: "t".into(),
            description: String::new(),
            severity: Severity::High,
            file: file.into(),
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
        };
        f.compute_fingerprint();
        f
    }

    #[test]
    fn same_issue_different_engine_prefix_matches() {
        let a = finding("src/a.java", "javasecurity:S2076", 10);
        let b = finding("src/a.java", "java.lang.security.s2076", 12);
        assert_eq!(a.fingerprint, b.fingerprint);
    }

    #[test]
    fn different_file_differs() {
        let a = finding("src/a.java", "S2076", 10);
        let b = finding("src/b.java", "S2076", 10);
        assert_ne!(a.fingerprint, b.fingerprint);
    }

    fn at(sev: Severity, cat: Category, fp: &str) -> Finding {
        let mut f = finding("a.py", fp, 1);
        f.severity = sev;
        f.category = cat;
        f.fingerprint = fp.into();
        f
    }

    #[test]
    fn gate_blocks_on_critical() {
        let f = [at(Severity::Critical, Category::Code, "a")];
        assert!(Gate::default().check(&f, None).is_err());
    }

    #[test]
    fn fail_on_threshold_covers_worse_levels_only() {
        let gate = Gate::fail_at_or_above(Severity::High);
        let medium: Vec<_> = (0..50)
            .map(|i| at(Severity::Medium, Category::Code, &i.to_string()))
            .collect();
        assert!(gate.check(&medium, None).is_ok());
        assert!(gate
            .check(&[at(Severity::High, Category::Code, "h")], None)
            .is_err());
        assert!(gate
            .check(&[at(Severity::Critical, Category::Code, "c")], None)
            .is_err());
    }

    #[test]
    fn gate_passes_when_clean() {
        let f: Vec<_> = (0..4)
            .map(|i| at(Severity::Medium, Category::Code, &i.to_string()))
            .collect();
        assert!(Gate::default().check(&f, None).is_ok());
    }

    #[test]
    fn a_category_is_judged_by_its_own_limits() {
        let mut gate = Gate::fail_at_or_above(Severity::Critical);
        gate.categories
            .insert("secret".into(), Limits::fail_at_or_above(Severity::Low));
        gate.categories
            .insert("dependency".into(), Limits::default());

        // A low secret fails a gate that otherwise waits for critical...
        let err = gate
            .check(&[at(Severity::Low, Category::Secret, "s")], None)
            .unwrap_err();
        assert!(err.contains("1 low secret finding(s)"), "{err}");
        // ...an advisory category never fails, even at critical...
        assert!(gate
            .check(&[at(Severity::Critical, Category::Dependency, "d")], None)
            .is_ok());
        // ...and everything else still meets the top-level limits.
        assert!(gate
            .check(&[at(Severity::High, Category::Code, "c")], None)
            .is_ok());
        assert!(gate
            .check(&[at(Severity::Critical, Category::Misconfig, "m")], None)
            .is_err());
    }

    #[test]
    fn new_only_ignores_what_the_baseline_already_holds() {
        let mut gate = Gate::fail_at_or_above(Severity::High);
        gate.new_only = true;
        let findings = [
            at(Severity::Critical, Category::Code, "old"),
            at(Severity::Medium, Category::Code, "fresh"),
        ];
        let baseline: std::collections::HashSet<String> = ["old".to_string()].into();
        assert!(gate.check(&findings, Some(&baseline)).is_ok());

        let worse = [at(Severity::High, Category::Code, "fresh-high")];
        let err = gate.check(&worse, Some(&baseline)).unwrap_err();
        assert!(err.contains("1 new high finding(s)"), "{err}");

        // No baseline at all: everything is new, so the backlog counts.
        assert!(gate.check(&findings, None).is_err());
    }

    #[test]
    fn suppressed_findings_never_count_in_any_category() {
        let mut gate = Gate::default();
        gate.categories
            .insert("secret".into(), Limits::fail_at_or_above(Severity::Low));
        let mut f = at(Severity::Critical, Category::Secret, "s");
        f.suppressed = true;
        assert!(gate.check(&[f], None).is_ok());
    }

    #[test]
    fn an_old_config_without_the_new_keys_still_loads() {
        let g: Gate =
            serde_json::from_str(r#"{"critical":1,"high":1,"medium":null,"low":null}"#).unwrap();
        assert!(g.categories.is_empty() && !g.new_only);
        // ...and saving it back does not add keys the user never set.
        let out = serde_json::to_string(&g).unwrap();
        assert!(
            !out.contains("categories") && !out.contains("new_only"),
            "{out}"
        );
    }
}
