//! Scanning with no network at all.
//!
//! Three engines normally reach out: Semgrep for its rule packs, Trivy for its
//! vulnerability database, OSV-Scanner for the OSV records. `opensast offline
//! prepare` fetches all three into the state directory while there is a
//! network; `scan --offline` then runs every analyzer with `--network none`
//! against those copies. Nothing is fetched mid-scan, so a scan that would
//! need the network fails up front and says what to prepare, rather than
//! hanging on a DNS lookup inside a container.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::docker::{self, ContainerRun};
use crate::engines::Plan;
use crate::model::EngineId;

/// Where offline data lives inside an analyzer container.
pub const MOUNT: &str = "/offline";
/// Staged into an engine's `/out`, so Semgrep needs no mount of its own.
const STAGED_RULES: &str = "offline-rules";
/// How old the vulnerability data may get before a scan says so.
const STALE_DAYS: i64 = 7;

pub fn dir(state_dir: &Path) -> PathBuf {
    state_dir.join("offline")
}

/// What `prepare` fetched, so `status` and `--offline` can say what is there.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Manifest {
    /// RFC 3339, when the vulnerability data was last downloaded.
    pub prepared_at: String,
    pub trivy_db: bool,
    pub osv_ecosystems: Vec<String>,
    pub semgrep_packs: Vec<String>,
    pub images: Vec<String>,
}

impl Manifest {
    pub fn load(offline: &Path) -> Option<Manifest> {
        let text = std::fs::read_to_string(offline.join("manifest.json")).ok()?;
        serde_json::from_str(&text).ok()
    }

    fn save(&self, offline: &Path) -> Result<()> {
        std::fs::write(
            offline.join("manifest.json"),
            serde_json::to_vec_pretty(self)?,
        )?;
        Ok(())
    }

    /// Days since the data was prepared, if that can be told.
    pub fn age_days(&self) -> Option<i64> {
        let at = time::OffsetDateTime::parse(
            &self.prepared_at,
            &time::format_description::well_known::Rfc3339,
        )
        .ok()?;
        Some((time::OffsetDateTime::now_utc() - at).whole_days())
    }
}

/// The file a Semgrep `--config` value is cached as, or `None` for a local
/// path, which needs no caching. Registry ids (`p/security-audit`) and URLs
/// both become one flat, safe file name.
pub fn pack_file(config: &str) -> Option<String> {
    let remote = config.starts_with("p/")
        || config.starts_with("r/")
        || config.starts_with("s/")
        || config.starts_with("https://")
        || config.starts_with("http://");
    if !remote {
        return None;
    }
    let name: String = config
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    Some(format!("{name}.yml"))
}

/// Where a registry id is downloaded from. A URL is used as given.
fn pack_url(config: &str) -> String {
    if config.starts_with("http://") || config.starts_with("https://") {
        config.to_string()
    } else {
        format!("https://semgrep.dev/c/{config}")
    }
}

/// Every Semgrep pack a scan could ask for: the configured ones and the
/// mobile packs, which are chosen per tree.
fn all_packs(cfg: &Config) -> Vec<String> {
    let mut packs: Vec<String> = cfg.semgrep_rules.clone();
    for p in crate::engines::ALL_MOBILE_PACKS {
        if !packs.iter().any(|x| x == p) {
            packs.push(p.to_string());
        }
    }
    packs.retain(|p| pack_file(p).is_some());
    packs
}

/// Rewrites an engine's plan to run with no network against prepared data.
///
/// Pure, so it can be tested without Docker: it reads only the Semgrep packs
/// it stages. Every engine gets `--network none`, whatever it asked for.
pub fn adapt(id: EngineId, plan: &mut Plan, offline: &Path) -> Result<()> {
    plan.network = None;
    match id {
        EngineId::Semgrep => {
            let mut i = 0;
            while i + 1 < plan.args.len() {
                if plan.args[i] == "--config" {
                    if let Some(file) = pack_file(&plan.args[i + 1]) {
                        let cached = offline.join("semgrep").join(&file);
                        let rules = std::fs::read_to_string(&cached).with_context(|| {
                            format!(
                                "Semgrep pack {} is not prepared for offline use; run `opensast offline prepare`",
                                plan.args[i + 1]
                            )
                        })?;
                        let staged = format!("{STAGED_RULES}/{file}");
                        plan.args[i + 1] = format!("/out/{staged}");
                        plan.staged_files.push((staged, rules));
                    }
                }
                i += 1;
            }
        }
        EngineId::Trivy => {
            if !offline.join("trivy/db/trivy.db").is_file() {
                bail!("Trivy's database is not prepared for offline use; run `opensast offline prepare`");
            }
            let at = plan
                .args
                .iter()
                .position(|a| a == "filesystem")
                .map_or(0, |p| p + 1);
            for (k, flag) in trivy_flags().into_iter().enumerate() {
                plan.args.insert(at + k, flag);
            }
            set_env(&mut plan.env, "TRIVY_CACHE_DIR", &format!("{MOUNT}/trivy"));
            plan.mounts
                .push((offline.join("trivy"), format!("{MOUNT}/trivy")));
        }
        EngineId::Osv => {
            plan.args.insert(0, "--experimental-offline".into());
            set_env(
                &mut plan.env,
                "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY",
                &format!("{MOUNT}/osv"),
            );
            plan.mounts
                .push((offline.join("osv"), format!("{MOUNT}/osv")));
        }
        // Gitleaks, Trufflehog and Checkov already run with no network, and
        // the Sonar scanner is not planned here.
        _ => {}
    }
    Ok(())
}

/// Trivy's flags for a run that must not touch the network: no database or
/// check-bundle update, and no API lookups to identify dependencies.
pub fn trivy_flags() -> Vec<String> {
    [
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-check-update",
        "--offline-scan",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn set_env(env: &mut Vec<(String, String)>, k: &str, v: &str) {
    env.retain(|(key, _)| key != k);
    env.push((k.into(), v.into()));
}

/// Fails before a scan starts if `--offline` cannot be honoured, naming
/// everything that is missing at once.
pub async fn check(cfg: &Config, offline: &Path, engines: &[EngineId]) -> Result<()> {
    let mut missing = vec![];
    for id in engines {
        let image = match id {
            EngineId::Sonar => continue,
            EngineId::Semgrep => &cfg.images.semgrep,
            EngineId::Gitleaks => &cfg.images.gitleaks,
            EngineId::Trivy => &cfg.images.trivy,
            EngineId::Osv => &cfg.images.osv,
            EngineId::Checkov => &cfg.images.checkov,
            EngineId::Trufflehog => &cfg.images.trufflehog,
        };
        if !docker::image_present(image).await {
            missing.push(format!("the {} image ({image})", id.as_str()));
        }
    }
    if engines.contains(&EngineId::Semgrep) {
        for p in &cfg.semgrep_rules {
            if let Some(f) = pack_file(p) {
                if !offline.join("semgrep").join(&f).is_file() {
                    missing.push(format!("Semgrep pack {p}"));
                }
            }
        }
    }
    if engines.contains(&EngineId::Trivy) && !offline.join("trivy/db/trivy.db").is_file() {
        missing.push("Trivy's vulnerability database".into());
    }
    if !missing.is_empty() {
        bail!(
            "cannot scan offline; not prepared: {}.\nRun `opensast offline prepare <repo>` while you have a network.",
            missing.join(", ")
        );
    }
    Ok(())
}

/// What a scan should say about the data it is about to use: nothing when it
/// is fresh, a warning when it is old enough that new advisories are missed.
pub fn freshness_note(offline: &Path) -> Option<String> {
    let m = Manifest::load(offline)?;
    let days = m.age_days()?;
    (days >= STALE_DAYS).then(|| {
        format!(
            "offline vulnerability data is {days} days old; advisories published since are not \
             checked. Refresh with `opensast offline prepare`."
        )
    })
}

/// Fetches everything an offline scan needs. `tree`, when given, is scanned
/// once with OSV-Scanner so the databases for its ecosystems are downloaded:
/// OSV keeps one database per ecosystem and only fetches those it sees.
pub async fn prepare(cfg: &Config, state_dir: &Path, tree: Option<&Path>) -> Result<Manifest> {
    let offline = dir(state_dir);
    // The databases inside are opened to the analyzers when mounted; this
    // directory keeps other users on the host out of them.
    crate::docker::private_dir(&offline)?;
    for sub in ["semgrep", "trivy", "osv"] {
        std::fs::create_dir_all(offline.join(sub))?;
    }
    let mut manifest = Manifest::load(&offline).unwrap_or_default();

    // 1. Images: an offline scan cannot pull one.
    let images = [
        &cfg.images.semgrep,
        &cfg.images.gitleaks,
        &cfg.images.trivy,
        &cfg.images.osv,
        &cfg.images.checkov,
        &cfg.images.trufflehog,
    ];
    for image in images {
        println!("pulling {image}");
        docker::pull_streaming(image).await?;
    }
    manifest.images = images.iter().map(|s| s.to_string()).collect();

    // 2. Semgrep rule packs, as the YAML the registry serves.
    let client = reqwest::Client::builder()
        .user_agent(concat!("opensast/", env!("CARGO_PKG_VERSION")))
        .build()?;
    manifest.semgrep_packs.clear();
    for pack in all_packs(cfg) {
        let file = pack_file(&pack).expect("filtered to remote packs");
        let url = pack_url(&pack);
        println!("fetching Semgrep pack {pack}");
        let body = fetch_pack(&client, &url).await?;
        std::fs::write(offline.join("semgrep").join(&file), body)?;
        manifest.semgrep_packs.push(pack);
    }

    // 3. Trivy's vulnerability and Java databases.
    let parent = std::env::temp_dir().join(format!("opensast-offline-{}", std::process::id()));
    crate::docker::private_dir(&parent)?;
    let scratch = parent.join("out");
    crate::docker::analyzer_writable(&scratch)?;
    for which in ["--download-db-only", "--download-java-db-only"] {
        println!("downloading Trivy database ({which})");
        let out = docker::run_scanner(ContainerRun {
            image: &cfg.images.trivy,
            source: &scratch,
            out_dir: &scratch,
            args: vec![
                "filesystem".into(),
                which.into(),
                "--cache-dir".into(),
                format!("{MOUNT}/trivy"),
                "--quiet".into(),
            ],
            network: Some("bridge"),
            env: vec![],
            secret_env: vec![],
            mounts: vec![(offline.join("trivy"), format!("{MOUNT}/trivy"))],
        })
        .await?;
        if out.status != 0 {
            bail!(
                "Trivy could not download its database: {}",
                out.stderr.trim()
            );
        }
    }
    manifest.trivy_db = offline.join("trivy/db/trivy.db").is_file();

    // 4. OSV databases for the ecosystems in the tree, if one was given.
    if let Some(tree) = tree {
        println!("downloading OSV databases for {}", tree.display());
        let out = docker::run_scanner(ContainerRun {
            image: &cfg.images.osv,
            source: tree,
            out_dir: &scratch,
            args: vec![
                "--experimental-offline-vulnerabilities".into(),
                "--experimental-download-offline-databases".into(),
                "--format".into(),
                "json".into(),
                "--output".into(),
                "/out/osv-prepare.json".into(),
                "--recursive".into(),
                "--no-ignore".into(),
                "/src".into(),
            ],
            network: Some("bridge"),
            env: vec![(
                "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY".into(),
                format!("{MOUNT}/osv"),
            )],
            secret_env: vec![],
            mounts: vec![(offline.join("osv"), format!("{MOUNT}/osv"))],
        })
        .await?;
        // 1 means it found vulnerabilities, which is not a failure.
        if out.status > 1 {
            bail!(
                "OSV-Scanner could not download its databases: {}",
                out.stderr.trim()
            );
        }
        // What OSV saw, from its own report: the databases it wrote belong to
        // the container's user, so the host may not be able to list them.
        if let Ok(text) = std::fs::read_to_string(scratch.join("osv-prepare.json")) {
            for e in ecosystems_in_report(&text) {
                if !manifest.osv_ecosystems.contains(&e) {
                    manifest.osv_ecosystems.push(e);
                }
            }
        }
    }
    for e in osv_ecosystems(&offline) {
        if !manifest.osv_ecosystems.contains(&e) {
            manifest.osv_ecosystems.push(e);
        }
    }
    manifest.osv_ecosystems.sort();
    let _ = std::fs::remove_dir_all(&parent);

    manifest.prepared_at = crate::now();
    manifest.save(&offline)?;
    Ok(manifest)
}

/// Downloads one pack, retrying what looks transient.
///
/// The registry answers a burst of requests with a page that is not rules
/// now and then: preparation fetches several packs back to back, and CI saw
/// it on the fifth. Anything that is not rules after three tries is an error
/// that shows what came back, never something cached as rules.
async fn fetch_pack(client: &reqwest::Client, url: &str) -> Result<String> {
    let mut last = String::new();
    for attempt in 0..3u64 {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_secs(2 * attempt)).await;
        }
        match client
            .get(url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
        {
            Ok(r) => {
                let body = r.text().await.unwrap_or_default();
                if body.trim_start().starts_with("rules:") {
                    return Ok(body);
                }
                last = body
                    .chars()
                    .take(120)
                    .collect::<String>()
                    .replace('\n', " ");
            }
            // A 404 is not going to change on a retry.
            Err(e) if e.status() == Some(reqwest::StatusCode::NOT_FOUND) => {
                bail!("{url} does not exist in the Semgrep registry")
            }
            Err(e) => last = e.to_string(),
        }
    }
    bail!("{url} did not return Semgrep rules after 3 tries; it returned: {last}")
}

/// The package ecosystems in an OSV-Scanner JSON report.
fn ecosystems_in_report(text: &str) -> Vec<String> {
    let v: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
    let mut out: Vec<String> = v["results"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|r| r["packages"].as_array().into_iter().flatten())
        .filter_map(|p| p["package"]["ecosystem"].as_str().map(String::from))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The ecosystems OSV has a database for: one directory each, holding all.zip.
pub fn osv_ecosystems(offline: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(offline.join("osv/osv-scanner"))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().join("all.zip").is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "opensast-offline-test-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn plan(args: &[&str], network: Option<&str>) -> Plan {
        Plan {
            image: "x".into(),
            args: args.iter().map(|s| s.to_string()).collect(),
            network: network.map(String::from),
            env: vec![],
            report_file: None,
            ok_codes: vec![0],
            staged_files: vec![],
            mounts: vec![],
        }
    }

    #[test]
    fn registry_ids_and_urls_get_flat_file_names_and_local_paths_none() {
        assert_eq!(
            pack_file("p/security-audit").as_deref(),
            Some("p_security-audit.yml")
        );
        assert_eq!(
            pack_file("https://example.test/rules/x.yml").as_deref(),
            Some("example.test_rules_x.yml.yml")
        );
        assert!(pack_file(".opensast/rules").is_none());
        assert!(pack_file("/out/opensast-bundled").is_none());
        // Nothing in a cached name can climb out of the cache directory.
        assert!(!pack_file("p/../../etc").unwrap().contains('/'));
    }

    #[test]
    fn semgrep_reads_staged_packs_and_loses_its_network() {
        let off = tmp("semgrep");
        std::fs::create_dir_all(off.join("semgrep")).unwrap();
        std::fs::write(off.join("semgrep/p_security-audit.yml"), "rules: []\n").unwrap();
        let mut p = plan(
            &[
                "semgrep",
                "scan",
                "--config",
                "p/security-audit",
                "--config",
                ".opensast/rules",
                "/src",
            ],
            Some("bridge"),
        );
        adapt(EngineId::Semgrep, &mut p, &off).unwrap();
        assert_eq!(p.network, None);
        assert_eq!(p.args[3], "/out/offline-rules/p_security-audit.yml");
        assert_eq!(
            p.args[5], ".opensast/rules",
            "a local rule path is left alone"
        );
        assert_eq!(
            p.staged_files,
            vec![(
                "offline-rules/p_security-audit.yml".into(),
                "rules: []\n".into()
            )]
        );
    }

    #[test]
    fn a_missing_pack_is_an_error_that_says_what_to_do() {
        let off = tmp("missing");
        let mut p = plan(
            &["semgrep", "scan", "--config", "p/owasp-top-ten", "/src"],
            Some("bridge"),
        );
        let err = adapt(EngineId::Semgrep, &mut p, &off)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("p/owasp-top-ten") && err.contains("offline prepare"),
            "{err}"
        );
    }

    #[test]
    fn trivy_skips_every_update_and_reads_the_mounted_database() {
        let off = tmp("trivy");
        std::fs::create_dir_all(off.join("trivy/db")).unwrap();
        std::fs::write(off.join("trivy/db/trivy.db"), b"x").unwrap();
        let mut p = plan(
            &["filesystem", "--scanners", "vuln,misconfig", "/src"],
            Some("bridge"),
        );
        p.env
            .push(("TRIVY_CACHE_DIR".into(), "/out/.trivy-cache".into()));
        adapt(EngineId::Trivy, &mut p, &off).unwrap();
        assert_eq!(p.network, None);
        assert_eq!(&p.args[1..5], &trivy_flags()[..]);
        assert_eq!(
            p.env,
            vec![("TRIVY_CACHE_DIR".into(), "/offline/trivy".into())]
        );
        assert_eq!(p.mounts, vec![(off.join("trivy"), "/offline/trivy".into())]);
    }

    #[test]
    fn osv_runs_offline_against_its_local_databases() {
        let off = tmp("osv");
        let mut p = plan(&["--format", "json", "/src"], Some("bridge"));
        adapt(EngineId::Osv, &mut p, &off).unwrap();
        assert_eq!(p.network, None);
        assert_eq!(p.args[0], "--experimental-offline");
        assert!(p.env.contains(&(
            "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY".into(),
            "/offline/osv".into()
        )));
    }

    #[test]
    fn engines_that_never_needed_the_network_still_get_none() {
        let off = tmp("other");
        for id in [EngineId::Gitleaks, EngineId::Trufflehog, EngineId::Checkov] {
            let mut p = plan(&["x"], Some("bridge"));
            adapt(id, &mut p, &off).unwrap();
            assert_eq!(p.network, None, "{id:?}");
        }
    }

    #[test]
    fn ecosystems_are_read_from_what_osv_reported() {
        let report = r#"{"results":[{"packages":[
            {"package":{"name":"django","ecosystem":"PyPI"}},
            {"package":{"name":"lodash","ecosystem":"npm"}},
            {"package":{"name":"flask","ecosystem":"PyPI"}}]}]}"#;
        assert_eq!(ecosystems_in_report(report), vec!["PyPI", "npm"]);
        assert!(ecosystems_in_report("not json").is_empty());
    }

    #[test]
    fn stale_data_is_reported_and_fresh_data_is_not() {
        let off = tmp("fresh");
        let old = Manifest {
            prepared_at: "2026-01-01T00:00:00Z".into(),
            ..Default::default()
        };
        old.save(&off).unwrap();
        assert!(freshness_note(&off).unwrap().contains("days old"));
        let new = Manifest {
            prepared_at: crate::now(),
            ..Default::default()
        };
        new.save(&off).unwrap();
        assert!(freshness_note(&off).is_none());
    }
}
