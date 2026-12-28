//! Policy a repository carries with it: `.opensast.toml` at the root of the
//! tree being scanned.
//!
//! The machine config in the state directory says how OpenSAST runs here —
//! which images, which server, which token. That is not the repository's to
//! decide. What *is* the repository's to decide is what counts as a failing
//! build for this code, and two repositories on one machine deserve two
//! answers. So the file is an allow-list of policy keys, checked in and
//! reviewed like `.opensast-ignore` and `.opensast/rules/`.
//!
//! Precedence, weakest first: machine config, then `.opensast.toml`, then
//! command-line flags.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::model::{EngineId, Limits, Severity};

pub const FILENAME: &str = ".opensast.toml";

/// Keys that are valid in the machine config and refused here, each for the
/// same reason: a repository being scanned must not choose which containers
/// run on the scanning machine, where the SonarQube token is sent, or which
/// credentials are used.
const MACHINE_ONLY: &[&str] = &[
    "images",
    "sonar_url",
    "sonar_internal_url",
    "sonar_network",
    "sonar_token",
    "sonar_password",
    "db_password",
    "serve_token",
];

/// The file as written. Unknown keys are an error: a misspelt `[gaet]` that
/// is silently ignored leaves the repository believing it has a policy it
/// does not have, which is the one outcome a gate must not produce.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoConfig {
    pub engines: Option<Vec<String>>,
    pub semgrep_rules: Option<Vec<String>>,
    pub sonar_types: Option<Vec<String>>,
    pub exclude_paths: Option<Vec<String>>,
    /// Shorthand for a gate that fails at this severity and above.
    pub fail_on: Option<String>,
    pub licenses: Option<crate::config::LicensePolicy>,
    /// Count only findings the baseline does not already hold.
    pub new_only: Option<bool>,
    pub gate: Option<RepoGate>,
}

/// The gate replaces the machine's gate entirely rather than merging with it:
/// the file states the repository's whole policy, and a level left out is a
/// level that does not fail the build. TOML has no null, so "off" is "absent".
///
/// A `[gate.<category>]` table judges that category on its own terms instead,
/// and may sit beside a top-level `fail_on`. An empty one never fails, which
/// is how a category is made advisory.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoGate {
    pub critical: Option<u32>,
    pub high: Option<u32>,
    pub medium: Option<u32>,
    pub low: Option<u32>,
    pub secret: Option<RepoLimits>,
    pub dependency: Option<RepoLimits>,
    pub misconfig: Option<RepoLimits>,
    pub license: Option<RepoLimits>,
    pub code: Option<RepoLimits>,
}

impl RepoGate {
    fn has_levels(&self) -> bool {
        self.critical.is_some()
            || self.high.is_some()
            || self.medium.is_some()
            || self.low.is_some()
    }

    fn categories(&self) -> [(&'static str, Option<&RepoLimits>); 5] {
        [
            ("secret", self.secret.as_ref()),
            ("dependency", self.dependency.as_ref()),
            ("misconfig", self.misconfig.as_ref()),
            ("license", self.license.as_ref()),
            ("code", self.code.as_ref()),
        ]
    }
}

/// One category's limits: level by level, or `fail_on`, not both.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoLimits {
    pub fail_on: Option<String>,
    pub critical: Option<u32>,
    pub high: Option<u32>,
    pub medium: Option<u32>,
    pub low: Option<u32>,
}

impl RepoLimits {
    fn to_limits(&self, cat: &str) -> Result<Limits> {
        let levels = Limits {
            critical: self.critical,
            high: self.high,
            medium: self.medium,
            low: self.low,
        };
        match &self.fail_on {
            Some(_) if levels != Limits::default() => anyhow::bail!(
                "[gate.{cat}] sets `fail_on` and individual levels; use one or the other"
            ),
            Some(level) => Ok(Limits::fail_at_or_above(parse_level(level)?)),
            None => Ok(levels),
        }
    }
}

impl RepoConfig {
    /// Reads `.opensast.toml` from `root`. `Ok(None)` when there is none; an
    /// error when there is one that cannot be used, never a silent fallback.
    pub fn load(root: &Path) -> Result<Option<RepoConfig>> {
        let path = root.join(FILENAME);
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        Self::parse(&text)
            .with_context(|| format!("{} is not valid", path.display()))
            .map(Some)
    }

    pub fn parse(text: &str) -> Result<RepoConfig> {
        // Checked before deserializing so the refusal says *why*, rather than
        // serde's "unknown field, expected one of" that reads like a typo.
        let table: toml::Table = toml::from_str(text)?;
        if let Some(key) = table.keys().find(|k| MACHINE_ONLY.contains(&k.as_str())) {
            anyhow::bail!(
                "`{key}` can only be set in the machine config, not in {FILENAME}: \
                 a repository being scanned does not get to choose which containers \
                 run on this machine or where its SonarQube token goes"
            );
        }
        let cfg: RepoConfig = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        if let Some(g) = &self.gate {
            if self.fail_on.is_some() && g.has_levels() {
                anyhow::bail!(
                    "set `fail_on` or levels under `[gate]`, not both: they describe the same thing"
                );
            }
            for (cat, limits) in g.categories() {
                if let Some(l) = limits {
                    l.to_limits(cat)?;
                }
            }
        }
        if let Some(level) = &self.fail_on {
            parse_level(level)?;
        }
        if let Some(engines) = &self.engines {
            if engines.is_empty() {
                anyhow::bail!("`engines` is empty, so nothing would be scanned");
            }
            for e in engines {
                if EngineId::parse(e).is_none() {
                    anyhow::bail!(
                        "unknown engine {e:?} in `engines`; known: {}",
                        EngineId::all()
                            .iter()
                            .map(|e| e.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
            }
        }
        Ok(())
    }

    /// Lays this policy over the machine config.
    pub fn apply(self, cfg: &mut Config) {
        if let Some(v) = self.engines {
            cfg.engines = v;
        }
        if let Some(v) = self.semgrep_rules {
            cfg.semgrep_rules = v;
        }
        if let Some(v) = self.sonar_types {
            cfg.sonar_types = v;
        }
        if let Some(v) = self.exclude_paths {
            cfg.exclude_paths = v;
        }
        if let Some(v) = self.licenses {
            cfg.licenses = v;
        }
        // Any gate policy in the file replaces the machine's whole gate, so a
        // repository is never judged by a mix of its rules and someone else's.
        let states_gate = self.fail_on.is_some() || self.gate.is_some() || self.new_only.is_some();
        if states_gate {
            let mut gate = cfg.gate.clone();
            gate.categories.clear();
            if let Some(level) = &self.fail_on {
                // Validated in `parse`.
                if let Ok(sev) = parse_level(level) {
                    gate.set_limits(Limits::fail_at_or_above(sev));
                }
            }
            if let Some(g) = &self.gate {
                if g.has_levels() {
                    gate.set_limits(Limits {
                        critical: g.critical,
                        high: g.high,
                        medium: g.medium,
                        low: g.low,
                    });
                }
                for (cat, limits) in g.categories() {
                    if let Some(Ok(l)) = limits.map(|l| l.to_limits(cat)) {
                        gate.categories.insert(cat.to_string(), l);
                    }
                }
            }
            if let Some(n) = self.new_only {
                gate.new_only = n;
            }
            cfg.gate = gate;
        }
    }
}

/// `Severity::parse` maps anything it does not recognise to `info`, which is
/// right for an engine's output and wrong for a policy: `fail_on = "hgih"`
/// would fail every build on informational findings.
pub fn parse_level(s: &str) -> Result<Severity> {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => Ok(Severity::Critical),
        "high" => Ok(Severity::High),
        "medium" => Ok(Severity::Medium),
        "low" => Ok(Severity::Low),
        "info" => Ok(Severity::Info),
        _ => anyhow::bail!(
            "`fail_on = {s:?}` is not a severity; use critical, high, medium, low or info"
        ),
    }
}

/// The config a scan of `root` should run with, and the policy file it came
/// from if there was one.
pub fn effective(base: &Config, root: &Path) -> Result<(Config, Option<PathBuf>)> {
    let mut cfg = base.clone();
    match RepoConfig::load(root)? {
        Some(repo) => {
            repo.apply(&mut cfg);
            Ok((cfg, Some(root.join(FILENAME))))
        }
        None => Ok((cfg, None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repository_sets_its_own_gate_and_engines() {
        let repo = RepoConfig::parse(
            r#"
            engines = ["semgrep", "gitleaks"]
            [gate]
            critical = 1
            "#,
        )
        .unwrap();
        let mut cfg = Config::default();
        repo.apply(&mut cfg);
        assert_eq!(cfg.engines, vec!["semgrep", "gitleaks"]);
        // A level left out of [gate] does not fail the build.
        assert_eq!(cfg.gate.critical, Some(1));
        assert_eq!(cfg.gate.high, None);
    }

    #[test]
    fn fail_on_is_shorthand_for_a_gate() {
        let mut cfg = Config::default();
        RepoConfig::parse(r#"fail_on = "medium""#)
            .unwrap()
            .apply(&mut cfg);
        assert_eq!(cfg.gate.critical, Some(1));
        assert_eq!(cfg.gate.high, Some(1));
        assert_eq!(cfg.gate.medium, Some(1));
        assert_eq!(cfg.gate.low, None);
    }

    #[test]
    fn a_repository_cannot_choose_images_or_where_the_token_goes() {
        for key in MACHINE_ONLY {
            let text = if *key == "images" {
                "[images]\nsemgrep = \"evil/semgrep:latest\"".to_string()
            } else {
                format!("{key} = \"http://attacker.example\"")
            };
            let err = RepoConfig::parse(&text).unwrap_err().to_string();
            assert!(err.contains("machine config"), "{key}: {err}");
        }
    }

    #[test]
    fn a_misspelt_key_is_an_error_not_a_missing_policy() {
        assert!(RepoConfig::parse("[gaet]\ncritical = 1").is_err());
        assert!(RepoConfig::parse("[gate]\nhihg = 1").is_err());
    }

    #[test]
    fn a_misspelt_severity_does_not_fail_every_build_on_info() {
        let err = RepoConfig::parse(r#"fail_on = "hgih""#).unwrap_err();
        assert!(err.to_string().contains("not a severity"), "{err}");
    }

    #[test]
    fn unknown_or_empty_engine_lists_are_refused() {
        assert!(RepoConfig::parse(r#"engines = ["semgerp"]"#).is_err());
        assert!(RepoConfig::parse("engines = []").is_err());
    }

    #[test]
    fn fail_on_and_gate_levels_together_are_ambiguous() {
        assert!(RepoConfig::parse("fail_on = \"high\"\n[gate]\ncritical = 1").is_err());
        assert!(RepoConfig::parse("[gate.secret]\nfail_on = \"low\"\ncritical = 1").is_err());
    }

    #[test]
    fn categories_sit_beside_a_top_level_fail_on() {
        let mut cfg = Config::default();
        RepoConfig::parse(
            r#"
            fail_on = "critical"
            new_only = true
            [gate.secret]
            fail_on = "low"
            [gate.misconfig]
            "#,
        )
        .unwrap()
        .apply(&mut cfg);
        assert_eq!(cfg.gate.critical, Some(1));
        assert_eq!(cfg.gate.high, None);
        assert!(cfg.gate.new_only);
        assert_eq!(cfg.gate.categories["secret"].low, Some(1));
        // An empty table makes the category advisory.
        assert_eq!(cfg.gate.categories["misconfig"], Limits::default());
        assert!(!cfg.gate.categories.contains_key("dependency"));
    }

    #[test]
    fn an_unknown_category_is_an_error() {
        assert!(RepoConfig::parse("[gate.secrets]\nfail_on = \"low\"").is_err());
    }

    #[test]
    fn no_file_means_the_machine_config_unchanged() {
        let dir = std::env::temp_dir().join(format!("opensast-repocfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cfg, used) = effective(&Config::default(), &dir).unwrap();
        assert!(used.is_none());
        assert_eq!(cfg.engines, Config::default().engines);

        std::fs::write(dir.join(FILENAME), "fail_on = \"critical\"").unwrap();
        let (cfg, used) = effective(&Config::default(), &dir).unwrap();
        assert!(used.is_some());
        assert_eq!(cfg.gate.high, None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
