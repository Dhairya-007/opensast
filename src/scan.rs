//! Scan orchestration: survey the tree, run every applicable engine, merge the
//! results into one deduplicated set, then apply the quality gate.

use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::Config;
use crate::detect::{self, Survey};
use crate::docker;
use crate::engines;
use crate::model::{Category, Counts, EngineId, Finding, Scan, ScanStatus};
use crate::sonar::Sonar;
use crate::store::Store;
use crate::suppress::Suppressions;

pub struct ScanRequest {
    pub project: String,
    pub path: PathBuf,
    pub engines: Vec<EngineId>,
    /// Fingerprints already known, for a gate that counts only new findings.
    /// `None` means compare against earlier scans of the same project.
    pub baseline: Option<HashSet<String>>,
    /// A built image to scan as well, e.g. `app:1.2`.
    pub image: Option<ImageTarget>,
}

pub struct ImageTarget {
    pub reference: String,
    /// The Dockerfile that built it, relative to the scanned tree. `None`
    /// means `Dockerfile` at the root, if there is one.
    pub dockerfile: Option<PathBuf>,
}

/// What a finished scan produced: the merged findings, and every engine that
/// was meant to run and did not finish.
pub struct ScanOutcome {
    pub findings: Vec<Finding>,
    /// `engine: reason`, one per failure. Non-empty means the results are
    /// incomplete, and an incomplete scan cannot pass the gate.
    pub failed: Vec<String>,
    /// The gate's verdict on the findings alone. `failed` overrides it.
    pub gate: Result<(), String>,
    /// Fingerprints of the live findings the baseline did not hold. Only
    /// computed when the gate is scoped to new findings.
    pub new: Option<HashSet<String>>,
}

type Work<R> = std::pin::Pin<Box<dyn std::future::Future<Output = R> + Send>>;

/// Runs `work` at most `jobs` at a time, starting each in the order given.
///
/// The permit is taken before a task is spawned, not inside it: inside, the
/// order would be whichever task the runtime happened to poll first, and with
/// one permit that is not the order engines have always run in. A task that
/// panics comes back as its `JoinError`, never as a missing result.
async fn bounded<R: Send + 'static>(
    jobs: usize,
    work: Vec<Work<R>>,
) -> Result<Vec<Result<R, tokio::task::JoinError>>> {
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(jobs.max(1)));
    let mut set = tokio::task::JoinSet::new();
    for w in work {
        let permit = slots.clone().acquire_owned().await?;
        set.spawn(async move {
            let _permit = permit;
            w.await
        });
    }
    let mut out = vec![];
    while let Some(r) = set.join_next().await {
        out.push(r);
    }
    Ok(out)
}

/// One engine's outcome, logged the moment it finishes rather than when the
/// last engine does.
async fn report_engine<F, Fut>(say: &F, id: EngineId, r: &Result<Vec<Finding>>)
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    match r {
        Ok(found) if id == EngineId::Sonar => {
            say(format!("SonarQube reported {} issue(s)", found.len())).await
        }
        Ok(found) => {
            say(format!(
                "{} reported {} finding(s)",
                id.as_str(),
                found.len()
            ))
            .await
        }
        Err(e) if id == EngineId::Sonar => say(format!("SonarQube step failed: {e:#}")).await,
        Err(e) => say(format!("{} failed: {e:#}", id.as_str())).await,
    }
}

/// Decides a finished scan's status.
///
/// An engine that fails is not the same as an engine that found nothing, and
/// until 0.3.0 the two looked identical: only a scan where *every* engine
/// failed was an error, so one broken engine still let the gate pass. That is
/// how SonarQube analysed nothing from 0.2.0 to 0.2.2 without a failing build.
/// Now any failure fails the gate, whatever the remaining engines found.
pub fn verdict(requested: usize, failed: &[String], gate: &Result<(), String>) -> ScanStatus {
    if requested > 0 && failed.len() == requested {
        ScanStatus::Error
    } else if !failed.is_empty() || gate.is_err() {
        ScanStatus::Failed
    } else {
        ScanStatus::Passed
    }
}

/// The gate's reason for an incomplete scan, worded for the summary line.
pub fn incomplete_reason(failed: &[String]) -> String {
    let names: Vec<&str> = failed
        .iter()
        .map(|f| f.split(':').next().unwrap_or(f).trim())
        .collect();
    format!(
        "quality gate failed: {} engine(s) did not finish ({}), so the results are incomplete",
        failed.len(),
        names.join(", ")
    )
}

/// Derives a SonarQube-safe project key from a directory name.
pub fn project_key(name: &str) -> String {
    let key: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let key = key.trim_matches('-').to_string();
    if key.is_empty() {
        "project".into()
    } else {
        key
    }
}

/// Runs a full scan, streaming progress into the store so the dashboard can
/// follow along. Returns the merged findings and any engine that failed.
pub async fn run(
    store: &Store,
    cfg: &Config,
    req: ScanRequest,
    scan_id: &str,
) -> Result<ScanOutcome> {
    let log = |msg: &str| {
        let store = store.clone();
        let id = scan_id.to_string();
        let msg = msg.to_string();
        async move {
            let _ = store.append_log(&id, &msg).await;
            tracing::info!("{msg}");
        }
    };

    store.set_status(scan_id, ScanStatus::Running, None).await?;
    docker::daemon_ready().await?;

    let source = req
        .path
        .canonicalize()
        .with_context(|| format!("no such directory: {}", req.path.display()))?;
    if !source.is_dir() {
        anyhow::bail!("{} is not a directory", source.display());
    }

    let survey = detect::survey(&source);
    let langs = survey.ranked();
    store.set_languages(scan_id, &langs).await?;
    // Naming the platform matters: it is why the mobile rule packs ran, and
    // without it a reader cannot tell whether they did.
    let platforms: Vec<&str> = survey.mobile.iter().map(|m| m.as_str()).collect();
    log(&format!(
        "surveyed {} files; languages: {}{}",
        survey.files,
        if langs.is_empty() {
            "none recognized".to_string()
        } else {
            langs.join(", ")
        },
        if platforms.is_empty() {
            String::new()
        } else {
            format!("; mobile: {}", platforms.join(", "))
        }
    ))
    .await;

    // The policy itself was applied by the caller, which needs it to choose
    // engines before this runs; saying so here puts it in the scan log too.
    if source.join(crate::repo_config::FILENAME).is_file() {
        log(&format!(
            "policy from {} (engines, gate and rules as the repository sets them)",
            crate::repo_config::FILENAME
        ))
        .await;
    }

    // Say up front where this scan will be shallower than it looks. Reading
    // "0 findings" as "clean" is the failure this prevents.
    for line in crate::coverage::caveats_for(&langs) {
        log(&format!("note — {line}")).await;
    }

    // Per-scan scratch space for scanner reports and caches.
    let out_dir = std::env::temp_dir().join(format!("opensast-{scan_id}"));
    // Private: the engine directories inside it are opened to the analyzers
    // (see docker::analyzer_writable), so this one must keep everyone else out.
    docker::private_dir(&out_dir)?;

    let mut all: Vec<Finding> = vec![];
    let mut failures: Vec<String> = vec![];
    // Engines that had nothing to do. They count toward neither success nor
    // failure, so "every engine failed" is measured against the ones that ran.
    let mut skipped = 0usize;

    // SonarQube first: it is the slowest and the one most likely to need setup,
    // so surfacing its problems early is kinder than failing at the end.
    //
    // A SonarQube that was never provisioned is skipped, not failed: no token
    // means `opensast up` never ran, which is the documented way to use the
    // other engines in a throwaway CI runner. A token with no server behind it
    // is a broken installation, and fails the gate.
    // Engines run as tasks behind a semaphore of `jobs` permits. The permit
    // is taken here, before each task is spawned, so with one permit — the
    // default — engines run one at a time in exactly the order they always
    // ran in; taking it inside the task would leave the order to whichever
    // task the runtime polled first. Each engine gets its own output
    // directory, so two running at once cannot meet in a report or a cache.
    let jobs = cfg.jobs.max(1);
    if jobs > 1 {
        log(&format!("running up to {jobs} engines at once")).await;
    }
    let shared = std::sync::Arc::new((cfg.clone(), source.clone(), survey.clone()));
    let mut work: Vec<Work<(EngineId, Result<Vec<Finding>>)>> = vec![];
    let task_log = |store: Store, id: String| {
        move |msg: String| {
            let store = store.clone();
            let id = id.clone();
            async move {
                let _ = store.append_log(&id, &msg).await;
                tracing::info!("{msg}");
            }
        }
    };

    // A SonarQube that was never provisioned is skipped, not failed: no token
    // means `opensast up` never ran, which is the documented way to use the
    // other engines in a throwaway CI runner. A token with no server behind it
    // is a broken installation, and fails the gate. Spawned first: it is the
    // slowest and the one most likely to need setup.
    let sonar_wanted = req.engines.contains(&EngineId::Sonar);
    if sonar_wanted && cfg.sonar_token.is_none() {
        log("skipping sonar (not set up: run `opensast up` to enable it)").await;
        skipped += 1;
    } else if sonar_wanted {
        let shared = shared.clone();
        let say = task_log(store.clone(), scan_id.to_string());
        let project = req.project.clone();
        let out = out_dir.join("sonar");
        work.push(Box::pin(async move {
            say("running SonarQube analysis".into()).await;
            let (cfg, source, survey) = &*shared;
            let r = run_sonar(cfg, &project, source, &out, survey).await;
            report_engine(&say, EngineId::Sonar, &r).await;
            (EngineId::Sonar, r)
        }));
    }

    for id in req
        .engines
        .iter()
        .copied()
        .filter(|e| *e != EngineId::Sonar)
    {
        if !engines::engine(id).applies(&survey) {
            log(&format!(
                "skipping {} (nothing applicable in this tree)",
                id.as_str()
            ))
            .await;
            skipped += 1;
            continue;
        }
        let shared = shared.clone();
        let say = task_log(store.clone(), scan_id.to_string());
        let out = out_dir.join(id.as_str());
        work.push(Box::pin(async move {
            say(format!("running {}", id.as_str())).await;
            let (cfg, source, survey) = &*shared;
            let e = engines::engine(id);
            // A pathological file can hang an analyzer indefinitely; bound it
            // so one engine cannot strand the whole scan.
            let r = tokio::time::timeout(
                ENGINE_TIMEOUT,
                engines::run(e.as_ref(), cfg, source, &out, survey),
            )
            .await
            .unwrap_or_else(|_| {
                Err(anyhow::anyhow!(
                    "timed out after {} minutes",
                    ENGINE_TIMEOUT.as_secs() / 60
                ))
            })
            .map(|(found, _)| found);
            report_engine(&say, id, &r).await;
            (id, r)
        }));
    }

    // Each task logged its own result as it finished; this only collects.
    for joined in bounded(jobs, work).await? {
        match joined {
            Ok((_, Ok(found))) => all.extend(found),
            Ok((id, Err(err))) => failures.push(format!("{}: {err}", id.as_str())),
            // A panicking engine is a failed engine, never a silent zero.
            Err(join) => {
                log(&format!("an engine task did not finish: {join}")).await;
                failures.push(format!("engine task: {join}"));
            }
        }
    }

    let mut ran_extra = 0usize;
    if let Some(target) = &req.image {
        ran_extra = 1;
        log(&format!("scanning image {}", target.reference)).await;
        let rel = target
            .dockerfile
            .clone()
            .unwrap_or_else(|| PathBuf::from("Dockerfile"));
        let dockerfile = std::fs::read_to_string(source.join(&rel))
            .ok()
            .map(|text| crate::image::Dockerfile::parse(&rel.to_string_lossy(), &text));
        match &dockerfile {
            Some(d) => log(&format!("linking image findings to {}", d.path)).await,
            None => log("no Dockerfile to link image findings to; they point at the image").await,
        }
        let attempt = tokio::time::timeout(
            ENGINE_TIMEOUT,
            crate::image::scan(
                cfg,
                &target.reference,
                &out_dir.join("image"),
                dockerfile.as_ref(),
            ),
        )
        .await
        .unwrap_or_else(|_| {
            Err(anyhow::anyhow!(
                "timed out after {} minutes",
                ENGINE_TIMEOUT.as_secs() / 60
            ))
        });
        match attempt {
            Ok(found) => {
                log(&format!(
                    "image {} reported {} finding(s)",
                    target.reference,
                    found.len()
                ))
                .await;
                all.extend(found);
            }
            Err(err) => {
                log(&format!("image scan failed: {err:#}")).await;
                failures.push(format!("image: {err}"));
            }
        }
    }

    let licenses_seen = all
        .iter()
        .filter(|f| f.category == Category::License)
        .count();
    apply_license_policy(&mut all, &cfg.licenses);
    let denied = all
        .iter()
        .filter(|f| f.category == Category::License)
        .count();
    if !cfg.licenses.is_empty() {
        log(&format!(
            "license policy: {licenses_seen} license(s) identified, {denied} denied"
        ))
        .await;
    }

    let before = all.len();
    let mut merged = merge(all);
    if before != merged.len() {
        log(&format!(
            "merged {} raw findings into {} unique ({} reported by more than one engine)",
            before,
            merged.len(),
            before - merged.len()
        ))
        .await;
    }

    // Generated output and VCS internals are dropped before suppression, not
    // marked accepted: an accepted finding is one someone decided to live with,
    // and a byte offset into a `.rlib` is not a decision anyone made. Scanning
    // this repository with itself reported its own `target/` artifacts and
    // `.git/objects/<sha>` as leaked credentials.
    let excluded = merged.len();
    merged.retain(|f| !crate::suppress::is_excluded(&f.file, &cfg.exclude_paths));
    if excluded != merged.len() {
        log(&format!(
            "ignored {} finding(s) in generated or version-control directories",
            excluded - merged.len()
        ))
        .await;
    }

    // Suppressions are read from the repository being scanned, so the list
    // travels with the code and is reviewed like any other change.
    let suppressions = Suppressions::load(&source);
    // An expired acceptance is a decision someone has to make again, so name
    // the line to edit rather than just letting the counts rise.
    for e in suppressions.expired() {
        log(&format!(
            "{}:{} has expired and no longer applies: {}",
            Suppressions::FILENAME,
            e.line,
            e.text
        ))
        .await;
    }
    for (e, left) in suppressions.expiring_soon() {
        log(&format!(
            "{}:{} expires in {left} day(s): {}",
            Suppressions::FILENAME,
            e.line,
            e.text
        ))
        .await;
    }
    if !suppressions.is_empty() {
        let n = apply_suppressions(&suppressions, &mut merged);
        log(&format!(
            "{} suppression rule(s) from {}; {} finding(s) marked as accepted",
            suppressions.len(),
            Suppressions::FILENAME,
            n
        ))
        .await;
    }

    attach_snippets(&source, &mut merged);
    store.save_findings(scan_id, &merged).await?;

    // A scan where every engine failed is an error, not a clean bill of health;
    // one where any engine failed is incomplete, and cannot pass.
    let ran = req.engines.len() - skipped + ran_extra;
    let (baseline, new) = if cfg.gate.new_only {
        let known = match req.baseline {
            Some(b) => {
                log(&format!(
                    "gate counts new findings only: {} in the baseline",
                    b.len()
                ))
                .await;
                b
            }
            None => {
                let known: HashSet<String> = store
                    .known_fingerprints(&req.project, scan_id)
                    .await?
                    .into_iter()
                    .collect();
                if known.is_empty() {
                    // The first scan of a project, or a CI runner with no
                    // history: say that the whole backlog is about to count.
                    log(&format!(
                        "gate counts new findings only, but {} has no earlier scan and no \
                         baseline was given, so every finding is new",
                        req.project
                    ))
                    .await;
                } else {
                    log("gate counts new findings only, against earlier scans of this project")
                        .await;
                }
                known
            }
        };
        let fresh: HashSet<String> = merged
            .iter()
            .filter(|f| !f.suppressed && !known.contains(&f.fingerprint))
            .map(|f| f.fingerprint.clone())
            .collect();
        (Some(known), Some(fresh))
    } else {
        (None, None)
    };
    let gate = cfg.gate.check(&merged, baseline.as_ref());
    let status = verdict(ran, &failures, &gate);
    if !failures.is_empty() && status != ScanStatus::Error {
        tracing::warn!("{}", incomplete_reason(&failures));
    }
    let message = (!failures.is_empty()).then(|| failures.join("; "));
    store
        .set_status(scan_id, status, message.as_deref())
        .await?;

    // Caches can be large; the reports themselves are already in the database.
    let _ = std::fs::remove_dir_all(&out_dir);

    if status == ScanStatus::Error {
        anyhow::bail!("every engine failed: {}", failures.join("; "));
    }
    Ok(ScanOutcome {
        findings: merged,
        failed: failures,
        gate,
        new,
    })
}

async fn run_sonar(
    cfg: &Config,
    project: &str,
    source: &Path,
    out_dir: &Path,
    survey: &Survey,
) -> Result<Vec<Finding>> {
    let sonar = Sonar::new(cfg);
    if !sonar.is_up().await {
        anyhow::bail!(
            "SonarQube is not responding at {}. Run `opensast up` first.",
            cfg.sonar_url
        );
    }
    let key = project_key(project);
    sonar.ensure_project(&key, project).await?;
    sonar
        .analyze(cfg, &key, source, out_dir, survey, |m| {
            tracing::info!("{m}")
        })
        .await?;

    let mut found = sonar.issues(cfg, &key).await?;
    found.extend(sonar.hotspots(&key).await.unwrap_or_default());
    Ok(found)
}

/// Collapses findings that share a fingerprint, keeping the most severe view and
/// recording which other engines agreed. Corroboration across engines is a
/// strong signal, so it is worth showing in the UI.
pub fn merge(findings: Vec<Finding>) -> Vec<Finding> {
    let mut by_fp: HashMap<String, Finding> = HashMap::new();
    for f in findings {
        match by_fp.get_mut(&f.fingerprint) {
            None => {
                by_fp.insert(f.fingerprint.clone(), f);
            }
            Some(existing) => {
                // Keep the worst severity: under-reporting is the costlier error.
                // Whichever row loses still contributes its engine and any
                // detail the winner lacks.
                if f.severity > existing.severity {
                    let loser = std::mem::replace(existing, f);
                    existing.also_reported_by = loser.also_reported_by;
                    merge_package(existing, loser.package);
                    absorb(
                        existing,
                        loser.engine,
                        loser.remediation,
                        loser.description,
                        loser.reference,
                        loser.snippet,
                    );
                } else {
                    let engine = f.engine;
                    merge_package(existing, f.package);
                    absorb(
                        existing,
                        engine,
                        f.remediation,
                        f.description,
                        f.reference,
                        f.snippet,
                    );
                }
            }
        }
    }
    let mut out: Vec<Finding> = by_fp.into_values().collect();

    // Order before correlating, not after. correlate_secrets keeps one finding
    // of each co-located pair and discards the other, so the survivor's
    // fingerprint depends on the order it sees. Reading that order straight out
    // of a HashMap made it vary between runs, which reported findings as newly
    // introduced and resolved on identical code.
    sort_findings(&mut out);
    correlate_secrets(&mut out);
    sort_findings(&mut out);
    out
}

/// Keeps the license findings the policy denies, at critical, and drops the
/// rest: a permitted license is not a finding, it is a fact.
pub fn apply_license_policy(findings: &mut Vec<Finding>, policy: &crate::config::LicensePolicy) {
    findings.retain_mut(|f| {
        if f.category != Category::License {
            return true;
        }
        let license = f.rule_id.strip_prefix("license:").unwrap_or(&f.rule_id);
        let Some(pattern) = policy.denies(license, &f.description) else {
            return false;
        };
        let pattern = pattern.to_string();
        // Trivy's severity said how restrictive the license is in general;
        // the policy has now said it is not acceptable here, which is the
        // stronger statement.
        f.severity = crate::model::Severity::Critical;
        let trivy_class = std::mem::take(&mut f.description);
        f.description = format!(
            "Denied by the license policy (`{pattern}`). Trivy classifies {license} as {}.",
            if trivy_class.is_empty() {
                "unknown"
            } else {
                &trivy_class
            }
        );
        f.remediation = Some(
            "Replace the dependency, obtain it under another license, or add an `allow` \
             exception with the reason if legal has cleared it."
                .into(),
        );
        true
    });
}

/// Trivy and OSV can each know fixes the other does not: keep the union, so
/// the fix plan sees every branch either engine reported.
fn merge_package(into: &mut Finding, other: Option<crate::model::Package>) {
    let Some(other) = other else { return };
    match &mut into.package {
        None => into.package = Some(other),
        Some(p) => {
            for v in other.fixed {
                if !p.fixed.contains(&v) {
                    p.fixed.push(v);
                }
            }
            if p.ecosystem.is_empty() {
                p.ecosystem = other.ecosystem;
            }
        }
    }
}

/// A total order: every tiebreak is resolved, so the same findings always come
/// out in the same sequence whatever order the engines produced them in.
fn sort_findings(out: &mut [Finding]) {
    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.file.cmp(&b.file))
            .then(a.line.cmp(&b.line))
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.fingerprint.cmp(&b.fingerprint))
    });
}

/// Collapses secrets that different engines found in the same place.
///
/// Fingerprints include the rule id, and engines never agree on rule ids —
/// SonarQube calls a committed private key `secrets:S6706` while gitleaks calls
/// it `private-key` — so fingerprint matching alone almost never correlates
/// across engines, which is the whole point of running more than one.
///
/// For secrets specifically, location is a reliable key: one line holds one
/// credential, so two engines reporting a secret on the same line are reporting
/// the same credential. This is deliberately *not* applied to other categories —
/// several distinct CVEs legitimately share one line of a lockfile, and
/// collapsing those would hide real findings.
///
/// Matching runs in two passes. The first merges secrets on the *same* line,
/// which is never wrong. The second allows a line of slack, because engines
/// disagree about whether a multi-line credential starts at its header or its
/// first content line — but only between two findings that no other engine has
/// corroborated yet.
///
/// That second condition is what stops a settings file collapsing into one row.
/// A line where two engines already agree is a credential in its own right, and
/// absorbing its neighbour would throw away a different secret: a Postgres URL
/// on line 1 and a GitHub token on line 2 are two problems, not one.
fn correlate_secrets(findings: &mut Vec<Finding>) {
    // Same line first, and to completion. Only then is it known which findings
    // two engines already agree on, which is what the second pass needs.
    let same_line = collapse_secrets(std::mem::take(findings), |k, f| {
        k.file == f.file && k.line == f.line
    });
    *findings = collapse_secrets(same_line, |k, f| {
        k.file == f.file
            && k.line.abs_diff(f.line) <= 1
            && k.also_reported_by.is_empty()
            && f.also_reported_by.is_empty()
    });
}

/// Folds secrets together wherever `same` says two are the same credential,
/// keeping the most severe and recording the other engine.
fn collapse_secrets(
    findings: Vec<Finding>,
    same: impl Fn(&Finding, &Finding) -> bool,
) -> Vec<Finding> {
    let mut keep: Vec<Finding> = Vec::with_capacity(findings.len());

    for f in findings {
        if f.category != Category::Secret || f.line == 0 {
            keep.push(f);
            continue;
        }
        let existing = keep
            .iter_mut()
            .find(|k| k.category == Category::Secret && same(k, &f));
        match existing {
            Some(k) => {
                if f.severity > k.severity {
                    let loser = std::mem::replace(k, f);
                    k.also_reported_by = loser.also_reported_by;
                    absorb(
                        k,
                        loser.engine,
                        loser.remediation,
                        loser.description,
                        loser.reference,
                        loser.snippet,
                    );
                } else {
                    let engine = f.engine;
                    absorb(
                        k,
                        engine,
                        f.remediation,
                        f.description,
                        f.reference,
                        f.snippet,
                    );
                }
            }
            None => keep.push(f),
        }
    }
    keep
}

/// Marks findings matching `.opensast-ignore`. Returns how many were marked.
pub fn apply_suppressions(s: &Suppressions, findings: &mut [Finding]) -> usize {
    let mut n = 0;
    for f in findings.iter_mut() {
        if s.matches(&f.fingerprint, &f.rule_id, &f.file) {
            f.suppressed = true;
            n += 1;
        }
    }
    n
}

/// Folds a duplicate's engine and any detail the surviving finding is missing.
/// Engines differ a lot in how much context they give; taking the union means a
/// terse report does not hide a useful remediation note from another engine.
fn absorb(
    into: &mut Finding,
    engine: EngineId,
    remediation: Option<String>,
    description: String,
    reference: Option<String>,
    snippet: Option<String>,
) {
    if into.engine != engine && !into.also_reported_by.contains(&engine) {
        into.also_reported_by.push(engine);
    }
    if into.remediation.is_none() {
        into.remediation = remediation;
    }
    if into.description.trim().is_empty() {
        into.description = description;
    }
    if into.reference.is_none() {
        into.reference = reference;
    }
    if into.snippet.is_none() {
        into.snippet = snippet;
    }
}

/// Reads a few lines of context around each finding. Engines that report only a
/// line number leave the reviewer guessing otherwise.
pub fn attach_snippets(root: &Path, findings: &mut [Finding]) {
    let mut cache: HashMap<String, Option<Vec<String>>> = HashMap::new();
    for f in findings.iter_mut() {
        if f.snippet.is_some() || f.line == 0 {
            continue;
        }
        let lines = cache.entry(f.file.clone()).or_insert_with(|| {
            let path = root.join(&f.file);
            // Do not try to excerpt a binary or a huge generated file.
            let meta = std::fs::metadata(&path).ok()?;
            if meta.len() > 2_000_000 {
                return None;
            }
            std::fs::read_to_string(&path)
                .ok()
                .map(|s| s.lines().map(String::from).collect())
        });
        if let Some(lines) = lines {
            let idx = (f.line as usize).saturating_sub(1);
            if idx < lines.len() {
                let start = idx.saturating_sub(2);
                let end = (idx + 3).min(lines.len());
                f.snippet = Some(lines[start..end].join("\n"));
            }
        }
    }
}

pub fn new_scan(req: &ScanRequest) -> Scan {
    Scan {
        id: uuid::Uuid::new_v4().simple().to_string()[..12].to_string(),
        project: req.project.clone(),
        path: req.path.display().to_string(),
        status: ScanStatus::Queued,
        started_at: crate::now(),
        finished_at: None,
        engines: req.engines.iter().map(|e| e.as_str().to_string()).collect(),
        languages: vec![],
        counts: Counts::default(),
        message: None,
    }
}

/// Used by the server to avoid piling scans onto a machine that cannot keep up.
pub const MAX_CONCURRENT_SCANS: usize = 2;

/// Ceiling for a single engine. Generous, because a first run also pays for
/// pulling the image and warming a vulnerability database.
pub const ENGINE_TIMEOUT: Duration = Duration::from_secs(1800);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    fn secret(engine: EngineId, sev: Severity, file: &str, line: u32, rule: &str) -> Finding {
        let mut x = f(engine, sev, rule);
        x.category = Category::Secret;
        x.file = file.into();
        x.line = line;
        x.rule_id = rule.into();
        x.fingerprint = format!("{rule}-{line}");
        x
    }

    fn timed(
        i: usize,
        started: std::sync::Arc<std::sync::Mutex<Vec<usize>>>,
        live: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        peak: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> Work<usize> {
        use std::sync::atomic::Ordering::SeqCst;
        Box::pin(async move {
            started.lock().unwrap().push(i);
            let now = live.fetch_add(1, SeqCst) + 1;
            peak.fetch_max(now, SeqCst);
            tokio::time::sleep(Duration::from_millis(15)).await;
            live.fetch_sub(1, SeqCst);
            i
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_job_runs_engines_one_at_a_time_in_order() {
        use std::sync::{atomic::AtomicUsize, Arc, Mutex};
        let started = Arc::new(Mutex::new(vec![]));
        let (live, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let work = (0..6)
            .map(|i| timed(i, started.clone(), live.clone(), peak.clone()))
            .collect();
        let out = bounded(1, work).await.unwrap();
        assert_eq!(out.len(), 6);
        assert_eq!(*started.lock().unwrap(), vec![0, 1, 2, 3, 4, 5]);
        assert_eq!(peak.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn more_jobs_overlap_engines_up_to_the_limit() {
        use std::sync::{atomic::AtomicUsize, Arc, Mutex};
        let started = Arc::new(Mutex::new(vec![]));
        let (live, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let work = (0..9)
            .map(|i| timed(i, started.clone(), live.clone(), peak.clone()))
            .collect();
        let mut out: Vec<usize> = bounded(3, work)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
        out.sort();
        assert_eq!(out, (0..9).collect::<Vec<_>>());
        assert_eq!(peak.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn a_panicking_engine_is_reported_not_lost() {
        let work: Vec<Work<u8>> = vec![Box::pin(async { 1 }), Box::pin(async { panic!("boom") })];
        let out = bounded(2, work).await.unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out.iter().filter(|r| r.is_err()).count(), 1);
    }

    #[test]
    fn one_failed_engine_fails_the_gate_even_with_nothing_found() {
        // The 0.2.0–0.2.2 failure: SonarQube errored, the other engines found
        // nothing at or above the gate, and the scan passed.
        let failed = vec!["sonar: Name or service not known".to_string()];
        assert_eq!(verdict(7, &failed, &Ok(())), ScanStatus::Failed);
        assert_eq!(verdict(7, &[], &Ok(())), ScanStatus::Passed);
    }

    #[test]
    fn every_engine_failing_is_an_error_not_a_gate_failure() {
        let failed = vec!["semgrep: x".to_string(), "trivy: y".to_string()];
        assert_eq!(verdict(2, &failed, &Ok(())), ScanStatus::Error);
    }

    #[test]
    fn findings_over_the_limit_still_fail_a_complete_scan() {
        let gate = Err("quality gate failed: 1 critical finding(s), limit is 0".to_string());
        assert_eq!(verdict(3, &[], &gate), ScanStatus::Failed);
    }

    #[test]
    fn the_incomplete_reason_names_the_engines_not_their_errors() {
        let r = incomplete_reason(&[
            "sonar: SonarQube is not responding".into(),
            "trivy: timed out after 20 minutes".into(),
        ]);
        assert!(r.contains("2 engine(s)"), "{r}");
        assert!(r.contains("(sonar, trivy)"), "{r}");
    }

    fn license(name: &str, class: &str) -> Finding {
        let mut x = f(EngineId::Trivy, Severity::Low, &format!("lic-{name}"));
        x.category = Category::License;
        x.rule_id = format!("license:{name}");
        x.description = class.into();
        x
    }

    #[test]
    fn the_license_policy_keeps_only_what_it_denies() {
        let policy = crate::config::LicensePolicy {
            deny: vec!["AGPL-*".into(), "category:restricted".into()],
            allow: vec!["LGPL-2.1-only".into()],
        };
        let mut all = vec![
            license("AGPL-3.0-only", "forbidden"),
            license("GPL-3.0-or-later", "restricted"),
            license("LGPL-2.1-only", "restricted"),
            license("MIT", "notice"),
            f(EngineId::Semgrep, Severity::Low, "code-stays"),
        ];
        apply_license_policy(&mut all, &policy);
        let kept: Vec<_> = all.iter().map(|x| x.rule_id.as_str()).collect();
        assert_eq!(
            kept,
            vec!["license:AGPL-3.0-only", "license:GPL-3.0-or-later", "r"]
        );
        assert_eq!(all[0].severity, Severity::Critical);
        assert!(
            all[1].description.contains("category:restricted"),
            "{}",
            all[1].description
        );
    }

    #[test]
    fn license_patterns_ignore_case() {
        let policy = crate::config::LicensePolicy {
            deny: vec!["gpl-*".into()],
            allow: vec![],
        };
        assert!(policy.denies("GPL-3.0-only", "restricted").is_some());
        assert!(policy.denies("AGPL-3.0-only", "forbidden").is_none());
    }

    #[test]
    fn merged_dependency_rows_keep_every_fix_either_engine_knew() {
        let mut a = f(EngineId::Trivy, Severity::High, "CVE-1");
        a.category = Category::Dependency;
        a.package = Some(crate::model::Package {
            name: "django".into(),
            version: "2.2.0".into(),
            ecosystem: "pip".into(),
            fixed: vec!["2.2.28".into()],
        });
        let mut b = a.clone();
        b.engine = EngineId::Osv;
        b.severity = Severity::Critical;
        b.package.as_mut().unwrap().fixed = vec!["3.2.13".into()];
        b.package.as_mut().unwrap().ecosystem = "PyPI".into();

        let out = merge(vec![a, b]);
        assert_eq!(out.len(), 1);
        let p = out[0].package.as_ref().unwrap();
        assert_eq!(p.fixed, vec!["3.2.13", "2.2.28"]);
    }

    #[test]
    fn merging_is_order_independent() {
        // The engines finish in whatever order they finish in, and findings
        // used to come out of a HashMap, so identical input could produce a
        // different surviving fingerprint each run. That showed up as findings
        // appearing and disappearing between scans of unchanged code.
        let build = || {
            vec![
                secret(
                    EngineId::Sonar,
                    Severity::Critical,
                    "config.py",
                    12,
                    "secrets:S6689",
                ),
                secret(
                    EngineId::Gitleaks,
                    Severity::Critical,
                    "config.py",
                    12,
                    "aws-token",
                ),
                secret(
                    EngineId::Semgrep,
                    Severity::Critical,
                    "config.py",
                    13,
                    "generic-secret",
                ),
                f(EngineId::Trivy, Severity::High, "cve-1"),
                f(EngineId::Semgrep, Severity::Medium, "rule-x"),
            ]
        };

        let forward: Vec<String> = merge(build()).into_iter().map(|x| x.fingerprint).collect();
        let mut reversed = build();
        reversed.reverse();
        let backward: Vec<String> = merge(reversed).into_iter().map(|x| x.fingerprint).collect();
        let mut rotated = build();
        rotated.rotate_left(2);
        let rotated: Vec<String> = merge(rotated).into_iter().map(|x| x.fingerprint).collect();

        assert_eq!(forward, backward, "reversing the input changed the result");
        assert_eq!(forward, rotated, "rotating the input changed the result");
    }

    #[test]
    fn co_located_secrets_from_different_engines_collapse() {
        // The real case: SonarQube and gitleaks reporting one private key, each
        // under its own rule id and one line apart.
        let mut findings = vec![
            secret(
                EngineId::Sonar,
                Severity::Critical,
                "config.py",
                23,
                "secrets:S6706",
            ),
            secret(
                EngineId::Gitleaks,
                Severity::Critical,
                "config.py",
                22,
                "private-key",
            ),
        ];
        correlate_secrets(&mut findings);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].also_reported_by.len() == 1);
    }

    #[test]
    fn an_adjacent_secret_is_not_absorbed_into_a_corroborated_one() {
        // A settings file: a Postgres URL on line 1, a GitHub token on line 2
        // that two engines both found. The slack that exists for multi-line
        // keys used to swallow the Postgres credential entirely.
        let mut findings = vec![
            secret(
                EngineId::Trufflehog,
                Severity::High,
                "settings.py",
                1,
                "trufflehog.postgres",
            ),
            secret(
                EngineId::Gitleaks,
                Severity::Critical,
                "settings.py",
                2,
                "github-pat",
            ),
            secret(
                EngineId::Trufflehog,
                Severity::High,
                "settings.py",
                2,
                "trufflehog.github",
            ),
        ];
        correlate_secrets(&mut findings);

        assert_eq!(findings.len(), 2, "the Postgres credential must survive");
        assert!(findings.iter().any(|f| f.line == 1));
    }

    #[test]
    fn secret_correlation_does_not_depend_on_engine_order() {
        let build = || {
            vec![
                secret(
                    EngineId::Gitleaks,
                    Severity::Critical,
                    "settings.py",
                    2,
                    "github-pat",
                ),
                secret(
                    EngineId::Trufflehog,
                    Severity::High,
                    "settings.py",
                    1,
                    "trufflehog.postgres",
                ),
                secret(
                    EngineId::Trufflehog,
                    Severity::High,
                    "settings.py",
                    2,
                    "trufflehog.github",
                ),
            ]
        };
        let mut forward = build();
        correlate_secrets(&mut forward);
        let mut reversed = build();
        reversed.reverse();
        correlate_secrets(&mut reversed);

        assert_eq!(forward.len(), reversed.len());
        assert_eq!(forward.len(), 2);
    }

    #[test]
    fn distinct_secrets_in_one_file_stay_separate() {
        let mut findings = vec![
            secret(
                EngineId::Gitleaks,
                Severity::Critical,
                "config.py",
                11,
                "aws-token",
            ),
            secret(
                EngineId::Gitleaks,
                Severity::Critical,
                "config.py",
                16,
                "stripe-token",
            ),
        ];
        correlate_secrets(&mut findings);
        assert_eq!(
            findings.len(),
            2,
            "different lines are different credentials"
        );
    }

    #[test]
    fn dependency_findings_on_one_line_are_never_collapsed() {
        // A lockfile legitimately carries many CVEs at the same location;
        // collapsing them would hide real findings.
        let mut a = f(EngineId::Trivy, Severity::High, "cve-1");
        let mut b = f(EngineId::Trivy, Severity::High, "cve-2");
        for x in [&mut a, &mut b] {
            x.category = Category::Dependency;
            x.file = "requirements.txt".into();
            x.line = 0;
        }
        let mut findings = vec![a, b];
        correlate_secrets(&mut findings);
        assert_eq!(findings.len(), 2);
    }

    fn f(engine: EngineId, sev: Severity, fp: &str) -> Finding {
        Finding {
            fingerprint: fp.into(),
            engine,
            also_reported_by: vec![],
            rule_id: "r".into(),
            title: "t".into(),
            description: String::new(),
            severity: sev,
            file: "a.py".into(),
            line: 1,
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

    #[test]
    fn merge_records_corroborating_engines() {
        let out = merge(vec![
            f(EngineId::Sonar, Severity::Medium, "abc"),
            f(EngineId::Semgrep, Severity::High, "abc"),
        ]);
        assert_eq!(out.len(), 1);
        // The worse severity wins.
        assert_eq!(out[0].severity, Severity::High);
        assert_eq!(out[0].engine, EngineId::Semgrep);
        assert!(out[0].also_reported_by.contains(&EngineId::Sonar));
    }

    #[test]
    fn merge_takes_the_union_of_detail() {
        let mut a = f(EngineId::Sonar, Severity::High, "abc");
        a.remediation = None;
        let mut b = f(EngineId::Semgrep, Severity::Medium, "abc");
        b.remediation = Some("upgrade it".into());
        let out = merge(vec![a, b]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].severity, Severity::High);
        // The less severe duplicate still contributed its fix advice.
        assert_eq!(out[0].remediation.as_deref(), Some("upgrade it"));
        assert!(out[0].also_reported_by.contains(&EngineId::Semgrep));
    }

    #[test]
    fn merge_keeps_distinct_findings() {
        let out = merge(vec![
            f(EngineId::Sonar, Severity::Medium, "abc"),
            f(EngineId::Semgrep, Severity::High, "def"),
        ]);
        assert_eq!(out.len(), 2);
        // Sorted worst-first.
        assert_eq!(out[0].severity, Severity::High);
    }

    #[test]
    fn suppressed_findings_are_marked_but_kept() {
        let mut findings = vec![
            f(EngineId::Semgrep, Severity::Critical, "keep"),
            f(EngineId::Semgrep, Severity::Critical, "hide"),
        ];
        findings[1].file = "tests/fixture.py".into();

        let s = Suppressions::parse("path:tests/**");
        assert_eq!(apply_suppressions(&s, &mut findings), 1);

        // Kept in the list, so the backlog stays visible...
        assert_eq!(findings.len(), 2);
        assert!(findings[1].suppressed);
        // ...but excluded from the counts the gate reads.
        let counts = Counts::from_findings(&findings);
        assert_eq!(counts.critical, 1);
        assert!(crate::model::Gate::default()
            .check(&findings, None)
            .is_err());
    }

    #[test]
    fn suppressing_everything_passes_the_gate() {
        let mut findings = vec![f(EngineId::Semgrep, Severity::Critical, "x")];
        let s = Suppressions::parse("path:**");
        apply_suppressions(&s, &mut findings);
        let counts = Counts::from_findings(&findings);
        assert_eq!(counts.total(), 0);
        assert!(crate::model::Gate::default().check(&findings, None).is_ok());
    }

    #[test]
    fn project_keys_are_sonar_safe() {
        assert_eq!(project_key("My App (v2)"), "My-App--v2");
        assert_eq!(project_key("---"), "project");
        assert_eq!(project_key("ok_name-1"), "ok_name-1");
    }
}
