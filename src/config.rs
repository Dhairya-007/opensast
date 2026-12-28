use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::model::Gate;

/// Everything OpenSAST needs to know that is not per-scan. Persisted as JSON in
/// the state directory so `opensast up` and `opensast serve` agree on the token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Where SonarQube Community Edition is reachable from the host (and from
    /// your browser).
    pub sonar_url: String,
    /// How the scanner container reaches SonarQube. A container cannot use the
    /// host's `localhost`, so it joins the Compose network and uses the service
    /// name instead.
    #[serde(default = "default_internal_url")]
    pub sonar_internal_url: String,
    /// Compose network the scanner joins to reach the server.
    #[serde(default = "default_network")]
    pub sonar_network: String,
    /// Sonar issue types worth surfacing. Code smells are excluded by default:
    /// this is a security tool, and they drown out the findings that matter.
    #[serde(default = "default_sonar_types")]
    pub sonar_types: Vec<String>,
    /// Generated on first `opensast up`; never the admin password.
    #[serde(default)]
    pub sonar_token: Option<String>,
    /// Replaces the default `admin` password, which SonarQube forces you to change.
    #[serde(default)]
    pub sonar_password: Option<String>,
    /// The Postgres password, generated per install. `None` on an installation
    /// that predates it; see `resolve_db_password`.
    #[serde(default)]
    pub db_password: Option<String>,
    #[serde(default = "default_engines")]
    pub engines: Vec<String>,
    #[serde(default)]
    pub gate: Gate,
    #[serde(default = "default_semgrep_rules")]
    pub semgrep_rules: Vec<String>,
    /// Pinned so a scan is reproducible; bump deliberately.
    #[serde(default = "default_images")]
    pub images: Images,
    /// Directory names whose contents are generated or version-control
    /// internals. Findings inside them are dropped, not accepted: see
    /// `suppress::DEFAULT_EXCLUDED_DIRS`.
    #[serde(default = "default_exclude_paths")]
    pub exclude_paths: Vec<String>,
    /// Which dependency licenses fail the build. Empty means licenses are not
    /// checked at all, which is the default: what is acceptable depends on
    /// what the project is, and no default fits an AGPL project and a
    /// proprietary one alike.
    #[serde(default, skip_serializing_if = "LicensePolicy::is_empty")]
    pub licenses: LicensePolicy,
    /// How many engines may run at once. One by default: on a laptop, seven
    /// analyzers at once compete for disk and memory, and SonarQube alone wants
    /// 2 GB. A CI runner with cores to spare is where to raise it.
    #[serde(default = "default_jobs")]
    pub jobs: usize,
    /// The dashboard's access token, generated on first `serve`.
    /// `OPENSAST_TOKEN` overrides it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serve_token: Option<String>,
    /// Set for a `scan --offline`: where the prepared data is. Never saved.
    #[serde(skip)]
    pub offline: Option<PathBuf>,
}

fn default_jobs() -> usize {
    1
}

/// License patterns are globs over SPDX ids, case-insensitive: `GPL-*`,
/// `AGPL-3.0-only`. `category:forbidden` and `category:restricted` match
/// Trivy's own classification. `allow` wins over `deny`, for exceptions.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LicensePolicy {
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub allow: Vec<String>,
}

impl LicensePolicy {
    pub fn is_empty(&self) -> bool {
        self.deny.is_empty()
    }

    fn matches(pattern: &str, license: &str, trivy_category: &str) -> bool {
        let p = pattern.trim().to_ascii_lowercase();
        match p.strip_prefix("category:") {
            Some(cat) => cat.trim() == trivy_category.to_ascii_lowercase(),
            None => crate::suppress::glob_match(&p, &license.to_ascii_lowercase()),
        }
    }

    /// The `deny` pattern this license falls under, unless `allow` exempts it.
    pub fn denies(&self, license: &str, trivy_category: &str) -> Option<&str> {
        if self
            .allow
            .iter()
            .any(|p| Self::matches(p, license, trivy_category))
        {
            return None;
        }
        self.deny
            .iter()
            .find(|p| Self::matches(p, license, trivy_category))
            .map(String::as_str)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Images {
    pub sonar_scanner: String,
    pub semgrep: String,
    pub gitleaks: String,
    pub trivy: String,
    pub osv: String,
    pub checkov: String,
    pub trufflehog: String,
}

fn default_images() -> Images {
    Images {
        sonar_scanner: "sonarsource/sonar-scanner-cli:11".into(),
        semgrep: "semgrep/semgrep:1.97.0".into(),
        gitleaks: "zricethezav/gitleaks:v8.21.2".into(),
        trivy: "aquasec/trivy:0.57.0".into(),
        osv: "ghcr.io/google/osv-scanner:v1.9.2".into(),
        checkov: "bridgecrew/checkov:3.4.15".into(),
        trufflehog: "trufflesecurity/trufflehog:3.99.9".into(),
    }
}

fn default_internal_url() -> String {
    "http://sonarqube:9000".into()
}

fn default_network() -> String {
    "opensast_default".into()
}

fn default_sonar_types() -> Vec<String> {
    vec!["VULNERABILITY".into(), "BUG".into()]
}

fn default_engines() -> Vec<String> {
    // An engine nobody turns on finds nothing. Checkov skips itself on a
    // repository with no infrastructure, and OSV only reads lockfiles, so the
    // cost of having both on is small next to missing what they catch.
    vec![
        "sonar".into(),
        "semgrep".into(),
        "gitleaks".into(),
        "trivy".into(),
        "osv".into(),
        "checkov".into(),
        "trufflehog".into(),
    ]
}

fn default_exclude_paths() -> Vec<String> {
    crate::suppress::DEFAULT_EXCLUDED_DIRS
        .iter()
        .map(|s| s.to_string())
        .collect()
}

fn default_semgrep_rules() -> Vec<String> {
    // Registry packs that need no account. `p/default` is deliberately excluded:
    // it is noisy and mostly non-security.
    vec![
        "p/security-audit".into(),
        "p/secrets".into(),
        "p/owasp-top-ten".into(),
    ]
}

impl Default for Config {
    fn default() -> Self {
        Config {
            sonar_url: "http://localhost:9000".into(),
            sonar_internal_url: default_internal_url(),
            sonar_network: default_network(),
            sonar_types: default_sonar_types(),
            sonar_token: None,
            sonar_password: None,
            db_password: None,
            engines: default_engines(),
            gate: Gate::default(),
            semgrep_rules: default_semgrep_rules(),
            images: default_images(),
            exclude_paths: default_exclude_paths(),
            licenses: LicensePolicy::default(),
            jobs: default_jobs(),
            serve_token: None,
            offline: None,
        }
    }
}

impl Default for Gate {
    fn default() -> Self {
        Gate {
            critical: Some(1),
            high: Some(1),
            medium: None,
            low: None,
            categories: Default::default(),
            new_only: false,
        }
    }
}

impl Config {
    pub fn load(dir: &Path) -> Result<Config> {
        let path = dir.join("config.json");
        if !path.exists() {
            return Ok(Config::default());
        }
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("config.json");
        std::fs::write(&path, serde_json::to_vec_pretty(self)?)
            .with_context(|| format!("writing {}", path.display()))?;
        // Holds a SonarQube token: keep it off other accounts on the box.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }
}

/// Where the token, the generated admin password and the findings database
/// live: `--home`, else `$OPENSAST_HOME`, else a `.opensast` already sitting in
/// the working directory, else `~/.opensast`.
///
/// It used to be `.opensast` relative to the working directory, full stop. That
/// made the state follow you around: `setup` run from `~` wrote `~/.opensast`,
/// and the first `opensast doctor` in a project reported "no analysis token —
/// run `opensast setup`" even though setup had just succeeded. Following that
/// advice then failed with "cannot authenticate to SonarQube as admin", because
/// the admin password had already been rotated into a `config.json` the new run
/// could not see. The tool sent people into a dead end from a clean install, and
/// the README promised directory independence it did not have.
///
/// A `.opensast` that already exists in the working directory still wins, so
/// installations that relied on the old behaviour keep their state.
pub fn state_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p;
    }
    if let Ok(p) = std::env::var("OPENSAST_HOME") {
        return PathBuf::from(p);
    }
    let local = PathBuf::from(".opensast");
    if local.is_dir() {
        return local;
    }
    match std::env::var_os("HOME") {
        Some(h) if !h.is_empty() => PathBuf::from(h).join(".opensast"),
        // No HOME to fall back to: keep the old behaviour rather than guess.
        _ => local,
    }
}

#[cfg(test)]
mod state_dir_tests {
    use super::*;
    use std::sync::Mutex;

    // `$OPENSAST_HOME` and the working directory are process-wide, so these
    // cannot run alongside one another.
    static GUARD: Mutex<()> = Mutex::new(());

    #[test]
    fn an_explicit_home_wins_over_everything() {
        let _g = GUARD.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            state_dir(Some(PathBuf::from("/tmp/explicit"))),
            PathBuf::from("/tmp/explicit")
        );
    }

    #[test]
    fn without_a_local_dir_it_is_under_home_not_the_working_directory() {
        let _g = GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("opensast-sd-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&tmp).unwrap();
        unsafe { std::env::remove_var("OPENSAST_HOME") };

        let got = state_dir(None);

        std::env::set_current_dir(prev).unwrap();
        std::fs::remove_dir_all(&tmp).ok();

        // The bug was this returning a bare `.opensast`: `setup` in one
        // directory left `doctor` in another reporting no token at all.
        assert_ne!(got, PathBuf::from(".opensast"));
        assert!(got.ends_with(".opensast"), "got {got:?}");
        assert!(got.is_absolute(), "should be absolute, got {got:?}");
    }

    #[test]
    fn a_local_state_dir_that_already_exists_still_wins() {
        let _g = GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("opensast-sd-loc-{}", std::process::id()));
        std::fs::create_dir_all(tmp.join(".opensast")).unwrap();
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&tmp).unwrap();
        unsafe { std::env::remove_var("OPENSAST_HOME") };

        let got = state_dir(None);

        std::env::set_current_dir(prev).unwrap();
        std::fs::remove_dir_all(&tmp).ok();

        assert_eq!(got, PathBuf::from(".opensast"));
    }
}
