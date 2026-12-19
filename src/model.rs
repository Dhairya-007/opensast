use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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
            Category::Code => "code",
        }
    }

    pub fn parse(s: &str) -> Category {
        match s {
            "secret" => Category::Secret,
            "dependency" => Category::Dependency,
            "misconfig" => Category::Misconfig,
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
    /// Suppressed findings are excluded: these counts feed the quality gate.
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
}

/// Build fails when any threshold is met or exceeded. `None` means "don't gate".
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Gate {
    pub critical: Option<u32>,
    pub high: Option<u32>,
    pub medium: Option<u32>,
    #[serde(default)]
    pub low: Option<u32>,
}

impl Gate {
    /// A gate that fails on the first finding at `min` or worse. This is what
    /// `--fail-on` builds.
    pub fn fail_at_or_above(min: Severity) -> Gate {
        let on = |s: Severity| (s >= min).then_some(1);
        Gate {
            critical: on(Severity::Critical),
            high: on(Severity::High),
            medium: on(Severity::Medium),
            low: on(Severity::Low),
        }
    }

    pub fn evaluate(&self, c: &Counts) -> Result<(), String> {
        let checks = [
            ("critical", self.critical, c.critical),
            ("high", self.high, c.high),
            ("medium", self.medium, c.medium),
            ("low", self.low, c.low),
        ];
        for (name, limit, actual) in checks {
            if let Some(limit) = limit {
                if actual >= limit && limit > 0 {
                    return Err(format!(
                        "quality gate failed: {actual} {name} finding(s), limit is {}",
                        limit - 1
                    ));
                }
            }
        }
        Ok(())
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

    #[test]
    fn gate_blocks_on_critical() {
        let c = Counts {
            critical: 1,
            ..Default::default()
        };
        assert!(Gate::default().evaluate(&c).is_err());
    }

    #[test]
    fn fail_on_threshold_covers_worse_levels_only() {
        let gate = Gate::fail_at_or_above(Severity::High);
        assert!(gate
            .evaluate(&Counts {
                medium: 50,
                ..Default::default()
            })
            .is_ok());
        assert!(gate
            .evaluate(&Counts {
                high: 1,
                ..Default::default()
            })
            .is_err());
        assert!(gate
            .evaluate(&Counts {
                critical: 1,
                ..Default::default()
            })
            .is_err());
    }

    #[test]
    fn gate_passes_when_clean() {
        let c = Counts {
            medium: 4,
            ..Default::default()
        };
        assert!(Gate::default().evaluate(&c).is_ok());
    }
}
