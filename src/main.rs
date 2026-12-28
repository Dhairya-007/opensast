//! OpenSAST — automated SAST on top of SonarQube Community Edition.

mod config;
mod coverage;
mod detect;
mod docker;
mod engines;
mod explain;
mod fixes;
mod image;
mod model;
mod offline;
mod owasp;
mod precommit;
mod preflight;
mod repo_config;
mod report;
mod scan;
mod server;
mod sonar;
mod source;
mod store;
mod suppress;
mod vcs;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{RwLock, Semaphore};

use config::Config;
use model::{EngineId, ScanStatus, Severity};
use scan::ScanRequest;
use sonar::Sonar;
use store::Store;

/// Trivy names the root component after the path it scanned, which inside the
/// container is `/src`. An SBOM handed to an auditor should name the project.
fn name_the_project(body: &str, project: &str) -> String {
    const MOUNT: &str = "/src";
    let Ok(mut doc) = serde_json::from_str::<serde_json::Value>(body) else {
        return body.to_string();
    };

    // CycloneDX keeps it under metadata; SPDX has a document name and a package.
    for path in ["/metadata/component/name", "/name"] {
        if let Some(slot) = doc.pointer_mut(path) {
            if slot.as_str() == Some(MOUNT) {
                *slot = serde_json::Value::String(project.to_string());
            }
        }
    }
    if let Some(packages) = doc.pointer_mut("/packages").and_then(|p| p.as_array_mut()) {
        for pkg in packages {
            if pkg.get("name").and_then(|n| n.as_str()) == Some(MOUNT) {
                pkg["name"] = serde_json::Value::String(project.to_string());
            }
        }
    }

    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| body.to_string())
}

/// What binding this address means, so the rule can be read in one place.
#[derive(Debug, PartialEq, Eq)]
enum Bind {
    /// Reachable only from this machine.
    Loopback,
    /// `0.0.0.0` in a container, which is the only address a published port can
    /// reach. What decides exposure there is the host side of `-p`, which this
    /// process cannot see.
    ContainerDefault,
    /// A non-loopback address the operator asked for with --allow-remote.
    Explicit,
    Refuse,
}

fn bind_decision(addr: SocketAddr, allow_remote: bool, in_container: bool) -> Bind {
    if addr.ip().is_loopback() {
        Bind::Loopback
    } else if allow_remote {
        Bind::Explicit
    } else if in_container && addr.ip().is_unspecified() {
        Bind::ContainerDefault
    } else {
        Bind::Refuse
    }
}

/// One timestamp format everywhere: RFC 3339 in UTC, which sorts lexically and
/// is what the database, the API and the reports all store.
pub fn now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| String::from("1970-01-01T00:00:00Z"))
}

#[derive(Parser)]
#[command(
    name = "opensast",
    version,
    about = "Automated SAST on top of SonarQube Community Edition",
    long_about = "Runs SonarQube Community Edition alongside Semgrep, gitleaks, Trufflehog, \
                  Trivy, OSV-Scanner and Checkov, merges their findings into one deduplicated \
                  set, and serves a dashboard."
)]
struct Cli {
    /// Where to keep the database, config and analysis token.
    #[arg(long, global = true, env = "OPENSAST_HOME")]
    home: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start SonarQube, wait for it to be ready, and provision an analysis token.
    Up {
        /// Give up waiting after this many seconds. First boot is slow.
        #[arg(long, default_value_t = 300)]
        timeout: u64,
    },
    /// Stop the stack.
    Down {
        /// Also delete the volumes. This erases all SonarQube history.
        #[arg(long)]
        volumes: bool,
    },
    /// Serve the dashboard.
    Serve {
        #[arg(long, default_value = "127.0.0.1:7878")]
        bind: String,
        /// Bind to a non-loopback address. Read the warning first: the API
        /// mounts arbitrary host paths into containers.
        #[arg(long, env = "OPENSAST_ALLOW_REMOTE")]
        allow_remote: bool,
    },
    /// Scan a directory and print the results.
    Scan {
        /// Directory to scan. Defaults to the working directory.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Project name. Defaults to the directory name.
        #[arg(long)]
        project: Option<String>,
        /// Comma-separated subset of engines, e.g. `semgrep,trivy`.
        #[arg(long, value_delimiter = ',')]
        engines: Option<Vec<String>>,
        /// Write a SARIF report here.
        #[arg(long)]
        sarif: Option<PathBuf>,
        /// Write an HTML report here.
        #[arg(long)]
        html: Option<PathBuf>,
        /// Write a Markdown summary here: the verdict, what is new or worst,
        /// and what to upgrade. Sized for `$GITHUB_STEP_SUMMARY` or a PR comment.
        #[arg(long)]
        markdown: Option<PathBuf>,
        /// Fail at this severity or worse, overriding the configured gate.
        #[arg(long, value_parser = ["critical", "high", "medium", "low"])]
        fail_on: Option<String>,
        /// Exit 0 even when the quality gate fails.
        #[arg(long)]
        no_gate: bool,
        /// Count only findings that are new: not in the baseline, or not in
        /// any earlier scan of this project when no baseline is given.
        #[arg(long)]
        new_only: bool,
        /// What "new" is measured against: a stored scan id, or a file written
        /// by `scan --json` or `--sarif` (a CI artifact from the main branch).
        /// Implies --new-only.
        #[arg(long, value_name = "SCAN_ID|FILE")]
        baseline: Option<String>,
        /// Also scan this built image, e.g. `app:1.2`. Findings are linked to
        /// the Dockerfile line that installed each package where it can tell.
        #[arg(long, value_name = "REF")]
        image: Option<String>,
        /// The Dockerfile that built --image, relative to the scanned tree.
        /// Defaults to `Dockerfile`.
        #[arg(long, requires = "image")]
        dockerfile: Option<PathBuf>,
        /// Scan only --image, not the source tree's engines.
        #[arg(long, requires = "image")]
        image_only: bool,
        /// Scan with no network: every analyzer runs with `--network none`
        /// against what `opensast offline prepare` fetched. Fails up front if
        /// anything it needs is not prepared.
        #[arg(long, env = "OPENSAST_OFFLINE")]
        offline: bool,
        /// Run up to this many engines at once. Defaults to `jobs` in the
        /// config, which defaults to 1.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..=16))]
        jobs: Option<u16>,
        /// Print the result as JSON instead of a human summary.
        #[arg(long)]
        json: bool,
    },
    /// Re-export a stored scan.
    Report {
        scan_id: String,
        /// `owasp` is a Markdown table of findings by OWASP Top 10 (2021) category.
        #[arg(long, value_parser = ["sarif", "html", "markdown", "owasp"], default_value = "html")]
        format: String,
        /// Write here instead of stdout.
        #[arg(long, short)]
        out: Option<PathBuf>,
    },
    /// Plan dependency upgrades: one line per package, with the version that
    /// fixes every advisory on it, instead of one row per CVE.
    Fixes {
        /// Scan to plan from. Defaults to the most recent scan.
        scan_id: Option<String>,
        /// Print the plan as JSON.
        #[arg(long)]
        json: bool,
    },
    /// List the scans on record.
    Scans {
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    /// Write a software bill of materials for a repository.
    ///
    /// Lists every dependency the tree declares, in a format an auditor or a
    /// downstream consumer can ingest. Increasingly something you are asked
    /// for rather than something you choose to produce.
    Sbom {
        path: PathBuf,
        #[arg(long, value_parser = ["cyclonedx", "spdx"], default_value = "cyclonedx")]
        format: String,
        /// Write here instead of stdout.
        #[arg(long, short)]
        out: Option<PathBuf>,
    },
    /// Ask Claude to explain a finding: what it means, whether it is real, how to fix it.
    ///
    /// Off unless ANTHROPIC_API_KEY is set. This is the only part of OpenSAST
    /// that sends anything off the machine — the finding and the lines of
    /// source it points at.
    Explain {
        scan_id: String,
        /// Explain one finding by fingerprint instead of the most severe ones.
        #[arg(long)]
        finding: Option<String>,
        /// How many findings to explain, worst first. With --triage,
        /// defaults to 20.
        #[arg(long)]
        limit: Option<usize>,
        /// Instead of explaining, give each finding a verdict — likely real,
        /// needs context, likely false positive — with the reason, and list
        /// them likely-real first.
        #[arg(long)]
        triage: bool,
        /// With --triage, print the verdicts as JSON.
        #[arg(long, requires = "triage")]
        json: bool,
    },
    /// Show what each engine contributes.
    Engines,
    /// Show what OpenSAST can say about each language, and where it is thinner.
    Languages,
    /// Check staged files for secrets before they enter history.
    ///
    /// Reads staged content rather than the working tree, so it checks exactly
    /// what is about to be committed.
    Precommit {
        /// Repository root. Defaults to the working directory.
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Block the commit at this severity or worse.
        #[arg(long, value_parser = ["critical", "high", "medium", "low"], default_value = "critical")]
        fail_on: String,
        /// Also run Semgrep. More thorough, but slower and needs network.
        #[arg(long)]
        semgrep: bool,
    },
    /// Prepare for scanning without a network, or see what is prepared.
    Offline {
        #[command(subcommand)]
        action: OfflineAction,
    },
    /// Install or remove the git pre-commit hook.
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },
    /// Do everything a fresh machine needs: download the analyzers, start
    /// SonarQube and provision it. Run this once, then scan.
    Setup {
        #[arg(long, default_value_t = 600)]
        timeout: u64,
    },
    /// Download every analyzer image now, so the first scan does not pay for it.
    Pull,
    /// Check that everything OpenSAST depends on is working.
    Doctor,
}

#[derive(Subcommand)]
enum OfflineAction {
    /// Pull every analyzer image, cache the Semgrep rule packs, and download
    /// Trivy's and OSV-Scanner's databases, while there is a network.
    Prepare {
        /// A repository to fetch OSV databases for. OSV keeps one database
        /// per ecosystem and only downloads those it sees, so run this once
        /// for each kind of repository you will scan offline.
        path: Option<PathBuf>,
    },
    /// Show what is prepared, and how old it is.
    Status,
}

#[derive(Subcommand)]
enum HookAction {
    /// Install the pre-commit hook into this repository.
    Install {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Replace an existing hook that OpenSAST did not write.
        #[arg(long)]
        force: bool,
    },
    /// Remove the hook.
    Uninstall {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
}

/// The database password for this installation, generated once and kept in
/// config.json.
///
/// It was the literal `sonar`, compiled in and the same everywhere. Postgres
/// only reads `POSTGRES_PASSWORD` when it initialises an empty data directory,
/// so an installation whose volume already exists is still using `sonar` and
/// cannot be changed by setting a different value — doing so would lock it out
/// of its own scan history. Those keep the old password, recorded explicitly so
/// it is visible rather than implied. Only a fresh volume gets a generated one.
async fn resolve_db_password(cfg: &mut config::Config, dir: &std::path::Path) -> Result<String> {
    if let Some(p) = &cfg.db_password {
        return Ok(p.clone());
    }
    let legacy = docker::volume_exists(docker::PG_VOLUME).await;
    let password = if legacy {
        "sonar".to_string()
    } else {
        format!("Os-{}", &uuid::Uuid::new_v4().simple().to_string()[..20])
    };
    cfg.db_password = Some(password.clone());
    // Persist before the database is created with it: a generated password that
    // is not written down makes the volume unusable.
    cfg.save(dir)
        .context("saving the generated database password")?;
    Ok(password)
}

#[tokio::main]
async fn main() {
    // Logs go to stderr, never stdout: `scan --json` and `report` write
    // machine-readable output to stdout, and an interleaved log line makes it
    // unparseable.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("OPENSAST_LOG")
                .unwrap_or_else(|_| "opensast=info,tower_http=warn".into()),
        )
        .with_target(false)
        .init();

    if let Err(e) = real_main().await {
        eprintln!("\x1b[31merror:\x1b[0m {e:#}");
        std::process::exit(2);
    }
}

async fn real_main() -> Result<()> {
    let cli = Cli::parse();
    let dir = config::state_dir(cli.home.clone());
    let mut cfg = Config::load(&dir)?;

    match cli.command {
        Command::Up { timeout } => {
            docker::daemon_ready().await?;
            std::fs::create_dir_all(&dir)?;

            println!("starting SonarQube Community Edition…");
            docker::stack_up(&resolve_db_password(&mut cfg, &dir).await?).await?;

            let sonar_wait = Sonar::new(&cfg);
            sonar_wait
                .wait_until_up(Duration::from_secs(timeout), |m| println!("  {m}"))
                .await?;

            let mut sonar = Sonar::new(&cfg);
            sonar
                .provision(&mut cfg, &dir, |m| println!("  {m}"))
                .await?;
            cfg.save(&dir)?;

            println!("\nSonarQube  {}", cfg.sonar_url);
            println!("  login     admin");
            println!(
                "  password  {} (also in {})",
                cfg.sonar_password.as_deref().unwrap_or("(unchanged)"),
                dir.join("config.json").display()
            );
            println!("\nNext: opensast scan /path/to/repo   or   opensast serve");
        }

        Command::Down { volumes } => {
            if volumes {
                println!("stopping the stack and deleting its volumes…");
            } else {
                println!("stopping the stack (volumes kept)…");
            }
            docker::stack_down(volumes).await?;
            println!("stopped");
        }

        Command::Serve { bind, allow_remote } => {
            let addr: SocketAddr = bind
                .parse()
                .with_context(|| format!("bad address: {bind}"))?;
            match bind_decision(addr, allow_remote, std::env::var_os("OPENSAST_CONTAINER").is_some()) {
                Bind::Refuse => anyhow::bail!(
                    "refusing to bind {addr}. The API mounts host directories into containers, so \
                     anyone who can reach it can read any file this process can read. Put it behind \
                     authentication first, then pass --allow-remote."
                ),
                Bind::ContainerDefault => tracing::warn!(
                    "bound to {addr} inside a container. The API needs the access token, but \
                     whoever holds it can read any file this process can read, so publish it \
                     to loopback only: -p 127.0.0.1:7878:7878"
                ),
                Bind::Explicit => tracing::warn!(
                    "bound to {addr} with --allow-remote. The API needs the access token, which \
                     travels in plain HTTP here: put TLS in front before using it across a network"
                ),
                Bind::Loopback => {}
            }

            // One token per installation, kept with the SonarQube token in
            // the 0600 config, so a bookmarked link keeps working.
            let token = match std::env::var("OPENSAST_TOKEN")
                .ok()
                .filter(|t| !t.trim().is_empty())
            {
                // The dashboard reads it back out of a URL fragment, so it has
                // to survive one unescaped, and be long enough not to guess.
                Some(t) => {
                    let t = t.trim().to_string();
                    let ok = (16..=128).contains(&t.len())
                        && t.chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
                    if !ok {
                        anyhow::bail!(
                            "OPENSAST_TOKEN must be 16 to 128 characters of A-Z, a-z, 0-9, - and _"
                        );
                    }
                    t
                }
                None => match &cfg.serve_token {
                    Some(t) => t.clone(),
                    None => {
                        let t = server::new_token();
                        cfg.serve_token = Some(t.clone());
                        cfg.save(&dir)
                            .context("saving the dashboard access token")?;
                        t
                    }
                },
            };
            let store = Store::open(&dir)?;
            let state = server::AppState {
                store,
                cfg: Arc::new(RwLock::new(cfg)),
                state_dir: dir.clone(),
                slots: Arc::new(Semaphore::new(scan::MAX_CONCURRENT_SCANS)),
                token: token.as_str().into(),
            };
            // An unspecified address is not one a browser can open.
            let shown = if addr.ip().is_unspecified() {
                SocketAddr::from(([127, 0, 0, 1], addr.port()))
            } else {
                addr
            };
            // In the fragment: a browser never sends it, so it stays out of
            // request lines, proxies and access logs.
            println!("dashboard: http://{shown}/#token={token}");
            server::serve(state, addr).await?;
        }

        Command::Scan {
            path,
            project,
            engines: chosen,
            sarif,
            html,
            markdown,
            fail_on,
            no_gate,
            new_only,
            baseline,
            image,
            dockerfile,
            image_only,
            offline,
            jobs,
            json,
        } => {
            if let Some(n) = jobs {
                cfg.jobs = n as usize;
            }
            let store = Store::open(&dir)?;
            let canonical = path
                .canonicalize()
                .with_context(|| format!("cannot read {}", path.display()))?;
            // The repository's own policy goes over the machine config, and
            // flags go over both.
            let (repo_cfg, policy) = repo_config::effective(&cfg, &canonical)?;
            cfg = repo_cfg;
            if let Some(level) = &fail_on {
                // The threshold only: categories and scope the policy sets stay.
                cfg.gate
                    .set_limits(model::Limits::fail_at_or_above(repo_config::parse_level(
                        level,
                    )?));
            }
            let baseline = match &baseline {
                Some(b) => Some(load_baseline(&store, b).await?),
                None => None,
            };
            if new_only || baseline.is_some() {
                cfg.gate.new_only = true;
            }
            let project = project.unwrap_or_else(|| {
                canonical
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "project".into())
            });
            let ids = if image_only {
                vec![]
            } else {
                resolve_engines(chosen.as_deref(), &cfg)?
            };
            if let Some(r) = &image {
                image::validate_ref(r)?;
            }
            if offline {
                let off = offline::dir(&dir);
                let mut need = ids.clone();
                // An image scan is a Trivy run, whatever the engine list says.
                if image.is_some() && !need.contains(&EngineId::Trivy) {
                    need.push(EngineId::Trivy);
                }
                offline::check(&cfg, &off, &need).await?;
                if let Some(note) = offline::freshness_note(&off) {
                    tracing::warn!("{note}");
                }
                cfg.offline = Some(off);
            }

            if !json {
                if let Some(p) = &policy {
                    println!("policy from {}", p.display());
                }
                if !ids.is_empty() {
                    println!(
                        "scanning {} with {}",
                        canonical.display(),
                        ids.iter()
                            .map(|e| e.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
                if let Some(r) = &image {
                    println!("scanning image {r} with trivy");
                }
            }

            let req = ScanRequest {
                project: project.clone(),
                path: canonical,
                engines: ids,
                baseline,
                image: image.map(|reference| scan::ImageTarget {
                    reference,
                    dockerfile,
                }),
            };
            let record = scan::new_scan(&req);
            let scan_id = record.id.clone();
            store.create_scan(&record).await?;

            let outcome = scan::run(&store, &cfg, req, &scan_id).await?;
            let findings = outcome.findings;
            let scan_row = store
                .scan(&scan_id)
                .await?
                .context("scan vanished from the database")?;

            // An engine that did not finish fails the gate before any count is
            // read: a clean result from an incomplete scan is not clean.
            let gate_result = if outcome.failed.is_empty() {
                outcome.gate.clone()
            } else {
                Err(scan::incomplete_reason(&outcome.failed))
            };

            if json {
                // Stable shape for scripts: scan metadata, the gate verdict and
                // every finding, suppressed ones included and flagged.
                let doc = serde_json::json!({
                    "scan": scan_row,
                    "gate": {
                        "passed": gate_result.is_ok(),
                        "reason": gate_result.as_ref().err(),
                        "failed_engines": outcome.failed,
                        "new_only": cfg.gate.new_only,
                        "new_findings": outcome.new.as_ref().map(|n| n.len()),
                    },
                    "findings": findings,
                    "upgrades": fixes::plan(&findings),
                });
                println!("{}", serde_json::to_string_pretty(&doc)?);
            } else {
                print_summary(&scan_row, &findings);
                if let Some(n) = &outcome.new {
                    println!("{} of them new — the gate counts only these", n.len());
                }
            }

            if let Some(p) = sarif {
                let body = report::sarif(&scan_row, &findings);
                std::fs::write(&p, serde_json::to_vec_pretty(&body)?)?;
                if !json {
                    println!("SARIF written to {}", p.display());
                }
            }
            if let Some(p) = html {
                std::fs::write(&p, report::html(&scan_row, &findings))?;
                if !json {
                    println!("HTML written to {}", p.display());
                }
            }
            if let Some(p) = markdown {
                let verdict = report::Verdict {
                    gate: gate_result.clone(),
                    failed: &outcome.failed,
                    new: outcome.new.as_ref(),
                };
                std::fs::write(&p, report::markdown(&scan_row, &findings, &verdict))?;
                if !json {
                    println!("Markdown written to {}", p.display());
                }
            }

            match &gate_result {
                Err(msg) => {
                    if !json {
                        println!("\n\x1b[31m{msg}\x1b[0m");
                    }
                    if !no_gate {
                        std::process::exit(1);
                    }
                }
                Ok(()) => {
                    if !json {
                        println!("\n\x1b[32mquality gate passed\x1b[0m");
                    }
                }
            }
        }

        Command::Report {
            scan_id,
            format,
            out,
        } => {
            let store = Store::open(&dir)?;
            let scan_row = store
                .scan(&scan_id)
                .await?
                .with_context(|| format!("no scan with id {scan_id}"))?;
            let findings = store.findings(&scan_id).await?;
            let body = match format.as_str() {
                "sarif" => serde_json::to_string_pretty(&report::sarif(&scan_row, &findings))?,
                "owasp" => owasp::markdown(&scan_row.project, &findings),
                "markdown" => report::markdown(
                    &scan_row,
                    &findings,
                    &report::Verdict::from_stored(&scan_row),
                ),
                _ => report::html(&scan_row, &findings),
            };
            match out {
                Some(p) => {
                    std::fs::write(&p, body)?;
                    println!("written to {}", p.display());
                }
                None => println!("{body}"),
            }
        }

        Command::Fixes { scan_id, json } => {
            let store = Store::open(&dir)?;
            let scan_row = match scan_id {
                Some(id) => store
                    .scan(&id)
                    .await?
                    .with_context(|| format!("no scan with id {id}"))?,
                None => store
                    .scans(1)
                    .await?
                    .into_iter()
                    .next()
                    .context("no scans yet — try `opensast scan .`")?,
            };
            let findings = store.findings(&scan_row.id).await?;
            let plan = fixes::plan(&findings);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "scan": scan_row.id,
                        "upgrades": plan,
                    }))?
                );
            } else {
                print_fixes(&scan_row, &plan);
            }
        }

        Command::Scans { limit } => {
            let store = Store::open(&dir)?;
            let scans = store.scans(limit).await?;
            if scans.is_empty() {
                println!("no scans yet — try `opensast scan .`");
            }
            for s in scans {
                println!(
                    "{}  {:<24} {:<8} {:>3}C {:>3}H {:>3}M  {}",
                    s.id,
                    truncate(&s.project, 24),
                    s.status.as_str(),
                    s.counts.critical,
                    s.counts.high,
                    s.counts.medium,
                    s.started_at,
                );
            }
        }

        Command::Engines => {
            println!(
                "SonarQube Community Edition provides the base analysis. These fill its gaps:\n"
            );
            for id in EngineId::all() {
                let purpose = match id {
                    EngineId::Sonar => {
                        "Bugs, vulnerabilities and security hotspots across 20+ languages."
                    }
                    other => engines::engine(other).purpose(),
                };
                let on = cfg.engines.iter().any(|e| e == id.as_str());
                println!(
                    "  [{}] {:<10} {}",
                    if on { "x" } else { " " },
                    id.as_str(),
                    purpose
                );
            }
        }

        Command::Precommit {
            repo,
            fail_on,
            semgrep,
        } => {
            let threshold = repo_config::parse_level(&fail_on)?;
            let outcome = precommit::check(&cfg, &repo, threshold, semgrep, |m| {
                eprintln!("opensast: {m}")
            })
            .await?;

            if outcome.files_checked == 0 {
                println!("opensast: nothing staged");
                return Ok(());
            }

            if outcome.blocking.is_empty() {
                let noted = outcome.findings.len();
                println!(
                    "opensast: {} file(s) checked, no {} findings{}",
                    outcome.files_checked,
                    threshold.as_str(),
                    if noted > 0 {
                        format!(" ({noted} below the threshold)")
                    } else {
                        String::new()
                    }
                );
                return Ok(());
            }

            eprintln!(
                "\n\x1b[31mopensast: commit blocked — {} finding(s) at {} or worse\x1b[0m\n",
                outcome.blocking.len(),
                threshold.as_str()
            );
            for f in &outcome.blocking {
                eprintln!(
                    "  \x1b[1m{}\x1b[0m {}:{}\n    {}",
                    f.severity.as_str(),
                    f.file,
                    f.line,
                    f.title
                );
                if let Some(fix) = &f.remediation {
                    eprintln!("    \x1b[2m{fix}\x1b[0m");
                }
                eprintln!();
            }
            eprintln!(
                "A committed secret is exposed even if a later commit removes it: rotate it rather\n\
                 than only deleting it.\n\n\
                 To record this as an accepted finding, add it to {} with a reason.\n\
                 To bypass once: git commit --no-verify",
                crate::suppress::Suppressions::FILENAME
            );
            std::process::exit(1);
        }

        Command::Offline { action } => match action {
            OfflineAction::Prepare { path } => {
                let tree = match &path {
                    Some(p) => Some(
                        p.canonicalize()
                            .with_context(|| format!("cannot read {}", p.display()))?,
                    ),
                    None => None,
                };
                docker::daemon_ready().await?;
                let m = offline::prepare(&cfg, &dir, tree.as_deref()).await?;
                println!(
                    "\nprepared for offline scanning in {}\n  Semgrep packs: {}\n  Trivy database: {}\n  OSV databases: {}",
                    offline::dir(&dir).display(),
                    m.semgrep_packs.join(", "),
                    if m.trivy_db { "yes" } else { "no" },
                    if m.osv_ecosystems.is_empty() {
                        "none yet — pass a repository to fetch its ecosystems".to_string()
                    } else {
                        m.osv_ecosystems.join(", ")
                    }
                );
                println!("\nscan with:  opensast scan <path> --offline");
            }
            OfflineAction::Status => {
                let off = offline::dir(&dir);
                match offline::Manifest::load(&off) {
                    None => println!("nothing prepared — run `opensast offline prepare <repo>`"),
                    Some(m) => {
                        let age = m
                            .age_days()
                            .map(|d| format!("{d} day(s) ago"))
                            .unwrap_or_else(|| "at an unknown time".into());
                        println!("prepared {age} ({})", m.prepared_at);
                        println!("  Semgrep packs:  {}", m.semgrep_packs.join(", "));
                        println!(
                            "  Trivy database: {}",
                            if m.trivy_db { "yes" } else { "no" }
                        );
                        let eco = &m.osv_ecosystems;
                        println!(
                            "  OSV databases:  {}",
                            if eco.is_empty() {
                                "none".into()
                            } else {
                                eco.join(", ")
                            }
                        );
                        if let Some(note) = offline::freshness_note(&off) {
                            println!("\n\x1b[33m{note}\x1b[0m");
                        }
                    }
                }
            }
        },

        Command::Hook { action } => {
            match action {
                HookAction::Install { repo, force } => {
                    let path = precommit::install(&repo, force)?;
                    println!("installed {}", path.display());
                    println!("it runs `opensast precommit` on every commit; bypass once with --no-verify");
                }
                HookAction::Uninstall { repo } => {
                    if precommit::uninstall(&repo)? {
                        println!("hook removed");
                    } else {
                        println!("no hook installed");
                    }
                }
            }
        }

        Command::Setup { timeout } => {
            println!("1/4  checking Docker");
            docker::daemon_ready().await?;
            println!("     daemon reachable");

            // Every engine that is on by default, not the four this list was
            // written with. Checkov, OSV and Trufflehog were added in 0.2.0 and
            // turned on by default in #23, and setup never learned about them —
            // so their 1.36 GB arrived mid-scan, after setup had reported that
            // downloading was finished.
            let engine_images: Vec<(&str, &String)> = cfg
                .engines
                .iter()
                .filter_map(|e| match e.as_str() {
                    "sonar" => Some(("sonar", &cfg.images.sonar_scanner)),
                    "semgrep" => Some(("semgrep", &cfg.images.semgrep)),
                    "gitleaks" => Some(("gitleaks", &cfg.images.gitleaks)),
                    "trivy" => Some(("trivy", &cfg.images.trivy)),
                    "osv" => Some(("osv", &cfg.images.osv)),
                    "checkov" => Some(("checkov", &cfg.images.checkov)),
                    "trufflehog" => Some(("trufflehog", &cfg.images.trufflehog)),
                    _ => None,
                })
                .collect();

            println!(
                "\n2/4  downloading {} analyzer image(s), about 4 GB on a fresh machine",
                engine_images.len()
            );
            for (engine, image) in engine_images {
                if docker::image_present(image).await {
                    println!("     have  {engine}");
                    continue;
                }
                println!("     pull  {engine}  {image}");
                // Streamed, so a multi-GB download shows progress instead of
                // looking like a hang.
                docker::pull_streaming(image).await?;
            }

            // Announced, because `docker run` pulls these implicitly and they
            // are the larger half of a first install: step 3 used to say
            // "starting" and silently fetch 2.86 GB.
            println!("\n3/4  downloading SonarQube and Postgres, about 2.9 GB");
            for image in [docker::SONAR_IMAGE, docker::DB_IMAGE] {
                if docker::image_present(image).await {
                    println!("     have  {image}");
                    continue;
                }
                println!("     pull  {image}");
                docker::pull_streaming(image).await?;
            }

            println!("\n4/4  starting SonarQube Community Edition");
            std::fs::create_dir_all(&dir)?;
            docker::stack_up(&resolve_db_password(&mut cfg, &dir).await?).await?;
            Sonar::new(&cfg)
                .wait_until_up(Duration::from_secs(timeout), |m| println!("     {m}"))
                .await?;
            let mut sonar = Sonar::new(&cfg);
            sonar
                .provision(&mut cfg, &dir, |m| println!("     {m}"))
                .await?;
            cfg.save(&dir)?;

            println!("\nReady.");
            println!(
                "  SonarQube  {}  (admin / {})",
                cfg.sonar_url,
                cfg.sonar_password.as_deref().unwrap_or("unchanged")
            );
            // The URL used to sit on this line beside the command, and reads
            // as something already running. It is not: `serve` is a foreground
            // process, and opening the address before starting it gives a
            // connection failure that looks like a broken install.
            println!("  Dashboard  opensast serve   \x1b[2m(serves http://127.0.0.1:7878 while it runs)\x1b[0m");
            println!("  Scan       opensast scan /path/to/repo");
        }

        Command::Pull => {
            docker::daemon_ready().await?;
            let images = [
                ("sonar", &cfg.images.sonar_scanner),
                ("semgrep", &cfg.images.semgrep),
                ("gitleaks", &cfg.images.gitleaks),
                ("trivy", &cfg.images.trivy),
            ];
            println!("downloading {} analyzer image(s)…", images.len());
            let mut failed = 0;
            for (engine, image) in images {
                if docker::image_present(image).await {
                    println!("  \x1b[32mhave\x1b[0m  {engine:<9} {image}");
                    continue;
                }
                print!("  pull  {engine:<9} {image} … ");
                use std::io::Write;
                let _ = std::io::stdout().flush();
                match docker::pull(image).await {
                    Ok(()) => println!("\x1b[32mok\x1b[0m"),
                    Err(e) => {
                        println!("\x1b[31mfailed\x1b[0m\n        {e}");
                        failed += 1;
                    }
                }
            }
            if failed > 0 {
                anyhow::bail!("{failed} image(s) could not be downloaded");
            }
            println!("\nall analyzer images are present");
        }

        Command::Sbom { path, format, out } => {
            docker::daemon_ready().await?;
            let canonical = path
                .canonicalize()
                .with_context(|| format!("cannot read {}", path.display()))?;

            // Trivy writes the SBOM here; the directory is thrown away afterwards.
            let work = std::env::temp_dir().join(format!("opensast-sbom-{}", std::process::id()));
            std::fs::create_dir_all(&work)?;
            let (trivy_format, file) = match format.as_str() {
                "spdx" => ("spdx-json", "sbom.spdx.json"),
                _ => ("cyclonedx", "sbom.cdx.json"),
            };

            if out.is_some() {
                eprintln!("building the {format} SBOM for {}…", canonical.display());
            }
            let result = docker::run_scanner(docker::ContainerRun {
                image: &cfg.images.trivy,
                source: &canonical,
                out_dir: &work,
                args: vec![
                    "filesystem".into(),
                    "--format".into(),
                    trivy_format.into(),
                    "--output".into(),
                    format!("/out/{file}"),
                    "--quiet".into(),
                    "/src".into(),
                ],
                // Resolves package metadata.
                network: Some("bridge"),
                env: vec![("TRIVY_CACHE_DIR".into(), "/out/.trivy-cache".into())],
                secret_env: vec![],
                mounts: vec![],
            })
            .await?;
            let body = std::fs::read_to_string(work.join(file));
            let _ = std::fs::remove_dir_all(&work);

            if !result.ok() {
                anyhow::bail!("trivy failed:\n{}", result.stderr.trim());
            }
            let body = body.with_context(|| format!("trivy wrote no {file}"))?;
            let project = canonical
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "project".into());
            let body = name_the_project(&body, &project);

            match out {
                Some(dest) => {
                    std::fs::write(&dest, &body)
                        .with_context(|| format!("writing {}", dest.display()))?;
                    eprintln!("written to {}", dest.display());
                }
                // Straight to stdout so it can be piped into another tool.
                None => print!("{body}"),
            }
        }

        Command::Explain {
            scan_id,
            finding,
            limit,
            triage,
            json,
        } => {
            let limit = limit.unwrap_or(if triage { 20 } else { 1 });
            let Some(key) = explain::api_key() else {
                anyhow::bail!(
                    "ANTHROPIC_API_KEY is not set.\n\n\
                     `explain` sends the finding and the lines of source it points at to the \n\
                     Anthropic API. Every other part of OpenSAST runs locally, so this one is \n\
                     off until you set that key deliberately."
                );
            };

            let store = Store::open(&dir)?;
            let all = store.findings(&scan_id).await?;
            if all.is_empty() {
                anyhow::bail!("no findings on scan {scan_id}");
            }

            let chosen: Vec<_> = match &finding {
                Some(fp) => all.iter().filter(|f| &f.fingerprint == fp).collect(),
                None => {
                    let mut ranked: Vec<_> = all.iter().filter(|f| !f.suppressed).collect();
                    // Worst first, so `--limit 1` explains the one that matters.
                    ranked.sort_by_key(|f| std::cmp::Reverse(f.severity));
                    ranked.into_iter().take(limit.max(1)).collect()
                }
            };
            if chosen.is_empty() {
                anyhow::bail!("no finding matching that fingerprint on scan {scan_id}");
            }

            let client = explain::client(&key)?;

            if triage {
                // Said before anything is sent: this is the one feature that
                // takes code off the machine, and triage sends a lot of it.
                eprintln!(
                    "sending {} finding(s) and the code each points at to the Anthropic API",
                    chosen.len()
                );
                let rows =
                    explain::triage_all(&client, chosen.into_iter().cloned().collect(), 4).await;
                if json {
                    let doc: Vec<_> = rows
                        .iter()
                        .map(|(f, r)| match r {
                            Ok(t) => serde_json::json!({ "fingerprint": f.fingerprint, "severity": f.severity,
                                "title": f.title, "file": f.file, "line": f.line, "triage": t }),
                            Err(e) => serde_json::json!({ "fingerprint": f.fingerprint, "severity": f.severity,
                                "title": f.title, "file": f.file, "line": f.line, "error": e }),
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&doc)?);
                } else {
                    let count = |v: explain::Verdict| {
                        rows.iter()
                            .filter(|(_, r)| r.as_ref().is_ok_and(|t| t.verdict == v))
                            .count()
                    };
                    println!(
                        "\n{} likely real · {} need context · {} likely false positive{}\n",
                        count(explain::Verdict::LikelyReal),
                        count(explain::Verdict::NeedsContext),
                        count(explain::Verdict::LikelyFalsePositive),
                        match rows.iter().filter(|(_, r)| r.is_err()).count() {
                            0 => String::new(),
                            n => format!(" · {n} could not be judged"),
                        }
                    );
                    for (f, r) in &rows {
                        let loc = if f.line > 0 {
                            format!("{}:{}", f.file, f.line)
                        } else {
                            f.file.clone()
                        };
                        match r {
                            Ok(t) => println!(
                                "  \x1b[1m{:<22}\x1b[0m {:<8} {}\n  {:<22} {} \x1b[2m({} confidence)\x1b[0m\n  {:<22} \x1b[2m{}\x1b[0m\n",
                                t.verdict.label(), f.severity.as_str(), truncate(&f.title, 80),
                                "", t.reason, t.confidence, "", loc
                            ),
                            Err(e) => println!(
                                "  \x1b[2m{:<22}\x1b[0m {:<8} {}\n  {:<22} \x1b[2m{}\x1b[0m\n",
                                "not judged", f.severity.as_str(), truncate(&f.title, 80), "", e
                            ),
                        }
                    }
                    println!("A verdict is a starting point for review, not a suppression: accept a finding in .opensast-ignore.");
                }
                return Ok(());
            }

            for (i, f) in chosen.iter().enumerate() {
                if i > 0 {
                    println!("\n{}\n", "─".repeat(72));
                }
                println!(
                    "\x1b[1m{} {}\x1b[0m\n{}:{}  ({})\n",
                    f.severity.as_str().to_uppercase(),
                    f.title,
                    f.file,
                    f.line,
                    f.rule_id
                );
                match explain::explain(&client, f).await {
                    Ok(text) => println!("{text}"),
                    Err(e) => eprintln!("could not explain this one: {e}"),
                }
            }
        }

        Command::Languages => {
            println!(
                "Every analyzer runs in a container, so none of these need a toolchain\n\
                 installed on this machine. Secrets (gitleaks) and dependency CVEs\n\
                 (Trivy) are language-independent and apply to everything.\n"
            );
            println!("  {:<12} {:<9} {:<9}", "LANGUAGE", "SONARQUBE", "SEMGREP");
            let mut notes: Vec<(&str, &str)> = vec![];
            for c in coverage::table() {
                let mark = |d: coverage::Depth| match d {
                    coverage::Depth::Full => "\x1b[32mfull\x1b[0m   ",
                    coverage::Depth::Partial => "\x1b[33mpartial\x1b[0m",
                    coverage::Depth::None => "\x1b[2mnone\x1b[0m   ",
                };
                println!(
                    "  {:<12} {:<9} {:<9}{}",
                    c.language,
                    mark(c.sonar),
                    mark(c.semgrep),
                    if c.caveat.is_some() { "  *" } else { "" }
                );
                if let Some(n) = c.caveat {
                    notes.push((c.language, n));
                }
            }
            if !notes.is_empty() {
                println!("\n  * why these are not full coverage:");
                let mut seen: Vec<&str> = vec![];
                for (lang, note) in notes {
                    if seen.contains(&note) {
                        continue;
                    }
                    seen.push(note);
                    println!("\n    {lang}");
                    for line in textwrap(note, 72) {
                        println!("      {line}");
                    }
                }
            }
        }

        Command::Doctor => {
            let mut problems = 0;

            let docker_ok = match docker::daemon_ready().await {
                Ok(()) => {
                    println!("  \x1b[32mok\x1b[0m    Docker daemon reachable");
                    true
                }
                Err(e) => {
                    println!("  \x1b[31mfail\x1b[0m  {e}\n");
                    problems += 1;
                    false
                }
            };

            let sonar = Sonar::new(&cfg);
            match sonar.status().await {
                Ok(s) if s == "UP" => println!(
                    "  \x1b[32mok\x1b[0m    SonarQube is UP at {}",
                    cfg.sonar_url
                ),
                Ok(s) => {
                    println!("  \x1b[33mwarn\x1b[0m  SonarQube status is {s} — still starting?");
                    problems += 1;
                }
                Err(_) if !docker_ok => {
                    println!(
                        "  \x1b[2m....  SonarQube unreachable at {} — start Docker first\x1b[0m",
                        cfg.sonar_url
                    );
                }
                Err(_) => {
                    println!(
                        "  \x1b[31mfail\x1b[0m  SonarQube unreachable at {} — run `opensast setup`",
                        cfg.sonar_url
                    );
                    problems += 1;
                }
            }

            if cfg.sonar_token.is_some() {
                println!("  \x1b[32mok\x1b[0m    analysis token present");
            } else if docker_ok {
                println!("  \x1b[33mwarn\x1b[0m  no analysis token — run `opensast setup`");
                problems += 1;
            } else {
                // A token is minted against a running SonarQube, which needs
                // Docker, so this is downstream of the real problem.
                println!("  \x1b[2m....  analysis token: comes from `opensast setup`\x1b[0m");
            }

            // Without a daemon there is no way to know which images are
            // present. Reporting them all as missing would be a guess stated
            // as a fact, and the previous build did exactly that.
            if docker_ok {
                for image in [
                    &cfg.images.sonar_scanner,
                    &cfg.images.semgrep,
                    &cfg.images.gitleaks,
                    &cfg.images.trivy,
                ] {
                    if docker::image_present(image).await {
                        println!("  \x1b[32mok\x1b[0m    {image}");
                    } else {
                        println!(
                            "  \x1b[33mwarn\x1b[0m  {image} not downloaded yet (first scan fetches it)"
                        );
                    }
                }
            } else {
                println!("  \x1b[2m....  analyzer images: cannot tell without Docker\x1b[0m");
            }

            if problems == 0 {
                println!("\nEverything OpenSAST needs is in place. Try: opensast scan .");
            } else if !docker_ok {
                println!("\nInstall and start Docker, then run `opensast setup`.");
            } else {
                println!(
                    "\n{problems} thing(s) need attention. `opensast setup` fixes most of them."
                );
            }
        }
    }

    Ok(())
}

fn resolve_engines(chosen: Option<&[String]>, cfg: &Config) -> Result<Vec<EngineId>> {
    let names: Vec<String> = match chosen {
        Some(list) if !list.is_empty() => list.to_vec(),
        _ => cfg.engines.clone(),
    };
    let mut ids = vec![];
    for n in &names {
        match EngineId::parse(n) {
            Some(id) if !ids.contains(&id) => ids.push(id),
            Some(_) => {}
            None => anyhow::bail!(
                "unknown engine `{n}`. Known engines: {}",
                EngineId::all()
                    .iter()
                    .map(|e| e.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
    if ids.is_empty() {
        anyhow::bail!("no engines selected");
    }
    Ok(ids)
}

/// Reads the fingerprints a `--baseline` names: a file `scan --json` or
/// `--sarif` wrote, or else a stored scan id.
async fn load_baseline(store: &Store, spec: &str) -> Result<std::collections::HashSet<String>> {
    let path = std::path::Path::new(spec);
    if path.is_file() {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading baseline {}", path.display()))?;
        let doc: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("baseline {} is not JSON", path.display()))?;
        return baseline_fingerprints(&doc)
            .with_context(|| format!("reading baseline {}", path.display()));
    }
    let findings = store.findings(spec).await?;
    if findings.is_empty() && store.scan(spec).await?.is_none() {
        anyhow::bail!(
            "--baseline {spec:?} is neither a file nor a stored scan id (see `opensast scans`)"
        );
    }
    Ok(findings.into_iter().map(|f| f.fingerprint).collect())
}

/// Fingerprints from a `scan --json` document or a SARIF log.
fn baseline_fingerprints(doc: &serde_json::Value) -> Result<std::collections::HashSet<String>> {
    if let Some(findings) = doc["findings"].as_array() {
        return Ok(findings
            .iter()
            .filter_map(|f| f["fingerprint"].as_str().map(String::from))
            .collect());
    }
    if let Some(runs) = doc["runs"].as_array() {
        return Ok(runs
            .iter()
            .filter_map(|r| r["results"].as_array())
            .flatten()
            .filter_map(|r| r["partialFingerprints"][report::SARIF_FINGERPRINT].as_str())
            .map(String::from)
            .collect());
    }
    anyhow::bail!("expected the output of `opensast scan --json` or a SARIF log")
}

fn print_summary(scan_row: &model::Scan, findings: &[model::Finding]) {
    let c = &scan_row.counts;
    println!(
        "\n{} finding(s): {} critical, {} high, {} medium, {} low, {} info",
        c.total(),
        c.critical,
        c.high,
        c.medium,
        c.low,
        c.info
    );
    let accepted_n = findings.iter().filter(|f| f.suppressed).count();
    if accepted_n > 0 {
        println!(
            "\x1b[2m{accepted_n} accepted finding(s) are listed but not counted above.\x1b[0m"
        );
    }
    if let Some(msg) = &scan_row.message {
        // Every message a finished scan carries is an engine that failed, and
        // a yellow "note" read as advice rather than as missing results.
        println!("\x1b[31mengine failure:\x1b[0m {msg}");
    }

    // Only the top of the list; the full set is in the dashboard and reports.
    let worth_showing: Vec<_> = findings
        .iter()
        .filter(|f| f.severity >= Severity::High)
        .take(20)
        .collect();
    if !worth_showing.is_empty() {
        println!();
        for f in &worth_showing {
            let loc = if f.line > 0 {
                format!("{}:{}", f.file, f.line)
            } else {
                f.file.clone()
            };
            // Accepted findings stay in the list on purpose — the backlog
            // should not vanish — but they were printed exactly like live ones,
            // so the listing showed `critical` rows above a summary reading
            // "0 critical". The counts were right; only the rows looked wrong.
            let accepted = if f.suppressed {
                " \x1b[2m[accepted]\x1b[0m"
            } else {
                ""
            };
            println!(
                "  \x1b[1m{:<8}\x1b[0m {:<10} {}{}\n           {} \x1b[2m({})\x1b[0m",
                f.severity.as_str(),
                f.engine.as_str(),
                truncate(&f.title, 90),
                accepted,
                loc,
                f.rule_id
            );
        }
        let remaining = findings
            .iter()
            .filter(|f| f.severity >= Severity::High)
            .count()
            .saturating_sub(worth_showing.len());
        if remaining > 0 {
            println!("  … and {remaining} more at high or above");
        }
    }

    let plan = fixes::plan(findings);
    let fixable = plan.iter().filter(|u| u.to.is_some()).count();
    if fixable > 0 {
        let settled: usize = plan.iter().map(|u| u.fixes.len()).sum();
        println!(
            "\n{fixable} dependency upgrade(s) would fix {settled} of these: opensast fixes {}",
            scan_row.id
        );
    }

    println!(
        "\nscan id: {}  (opensast report {})",
        scan_row.id, scan_row.id
    );
    if scan_row.status == ScanStatus::Error {
        println!("\x1b[31mthe scan did not complete cleanly\x1b[0m");
    }
}

fn print_fixes(scan_row: &model::Scan, plan: &[fixes::Upgrade]) {
    if plan.is_empty() {
        println!(
            "no dependency findings with package data in scan {} ({})",
            scan_row.id, scan_row.project
        );
        return;
    }
    let fixable: Vec<_> = plan.iter().filter(|u| u.to.is_some()).collect();
    let settled: usize = fixable.iter().map(|u| u.fixes.len()).sum();
    let open: usize = plan.iter().map(|u| u.unfixed.len()).sum();
    println!(
        "{} upgrade(s) fix {} advisor{} in {}{}\n",
        fixable.len(),
        settled,
        if settled == 1 { "y" } else { "ies" },
        scan_row.project,
        if open > 0 {
            format!(
                " — {open} more {} no published fix",
                if open == 1 { "has" } else { "have" }
            )
        } else {
            String::new()
        }
    );
    let name_w = plan
        .iter()
        .map(|u| u.package.len())
        .max()
        .unwrap_or(0)
        .min(28);
    let from_w = plan.iter().map(|u| u.from.len()).max().unwrap_or(0).min(16);
    for u in &fixable {
        let c = &u.counts;
        let mut sev = vec![];
        for (n, label) in [
            (c.critical, "critical"),
            (c.high, "high"),
            (c.medium, "medium"),
            (c.low, "low"),
        ] {
            if n > 0 {
                sev.push(format!("{n} {label}"));
            }
        }
        println!(
            "  \x1b[1m{:<name_w$}\x1b[0m  {:<from_w$} → {:<12} fixes {:>3}  \x1b[2m({})  {}\x1b[0m",
            u.package,
            u.from,
            u.to.as_deref().unwrap_or("?"),
            u.fixes.len(),
            sev.join(", "),
            u.files.join(", "),
        );
    }
    let stuck: Vec<_> = plan.iter().filter(|u| !u.unfixed.is_empty()).collect();
    if !stuck.is_empty() {
        println!("\nno fix published yet — check whether your code reaches these:");
        for u in stuck {
            println!(
                "  {:<name_w$}  {:<from_w$}   {}",
                u.package,
                u.from,
                u.unfixed.join(", ")
            );
        }
    }
    println!(
        "\nVersions are the lowest that the engines report as fixing each advisory on your \
         release line; check the changelog before a major-version jump."
    );
}

/// Wraps a note to a readable width for the terminal.
fn textwrap(s: &str, width: usize) -> Vec<String> {
    let mut out = vec![];
    let mut line = String::new();
    for word in s.split_whitespace() {
        if !line.is_empty() && line.len() + 1 + word.len() > width {
            out.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        out.push(line);
    }
    out
}

fn truncate(s: &str, n: usize) -> String {
    let s = s.replace('\n', " ");
    if s.chars().count() <= n {
        return s;
    }
    let cut: String = s.chars().take(n.saturating_sub(1)).collect();
    format!("{cut}…")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_baseline_reads_json_output_and_sarif_alike() {
        let json = serde_json::json!({
            "scan": {}, "gate": {},
            "findings": [{"fingerprint": "aaaa"}, {"fingerprint": "bbbb"}],
        });
        let fps = baseline_fingerprints(&json).unwrap();
        assert!(fps.contains("aaaa") && fps.contains("bbbb"));

        // Round-trips through the SARIF this binary writes, not a hand-built one.
        let mut f = model::Finding {
            fingerprint: "cccc".into(),
            engine: EngineId::Semgrep,
            also_reported_by: vec![],
            rule_id: "r".into(),
            title: "t".into(),
            description: String::new(),
            severity: Severity::High,
            file: "a.py".into(),
            line: 1,
            end_line: None,
            cwe: vec![],
            owasp: vec![],
            remediation: None,
            snippet: None,
            reference: None,
            suppressed: false,
            category: model::Category::Code,
            deep_link: None,
            package: None,
        };
        f.fingerprint = "cccc".into();
        let scan_row = model::Scan {
            id: "s".into(),
            project: "p".into(),
            path: "/x".into(),
            status: ScanStatus::Passed,
            started_at: String::new(),
            finished_at: None,
            engines: vec![],
            languages: vec![],
            counts: Default::default(),
            message: None,
        };
        let sarif = report::sarif(&scan_row, &[f]);
        let fps = baseline_fingerprints(&sarif).unwrap();
        assert_eq!(
            fps.into_iter().collect::<Vec<_>>(),
            vec!["cccc".to_string()]
        );

        assert!(baseline_fingerprints(&serde_json::json!({"x": 1})).is_err());
    }

    #[test]
    fn resolves_and_dedupes_engines() {
        let cfg = Config::default();
        let ids = resolve_engines(
            Some(&["semgrep".into(), "semgrep".into(), "trivy".into()]),
            &cfg,
        )
        .unwrap();
        assert_eq!(ids, vec![EngineId::Semgrep, EngineId::Trivy]);
    }

    #[test]
    fn falls_back_to_configured_engines() {
        let cfg = Config::default();
        let ids = resolve_engines(None, &cfg).unwrap();
        // Every engine is on by default; one nobody turns on finds nothing.
        assert_eq!(ids.len(), EngineId::all().len());
        assert!(ids.contains(&EngineId::Osv));
        assert!(ids.contains(&EngineId::Checkov));
    }

    #[test]
    fn rejects_unknown_engine_by_name() {
        let cfg = Config::default();
        let err = resolve_engines(Some(&["nope".into()]), &cfg).unwrap_err();
        assert!(err.to_string().contains("unknown engine"));
    }

    #[test]
    fn textwrap_keeps_lines_within_width() {
        let lines = textwrap("the quick brown fox jumps over the lazy dog again", 16);
        assert!(lines.iter().all(|l| l.len() <= 16), "{lines:?}");
        assert_eq!(
            lines.join(" "),
            "the quick brown fox jumps over the lazy dog again"
        );
    }

    #[test]
    fn truncate_is_char_safe() {
        assert_eq!(truncate("abc", 10), "abc");
        assert_eq!(truncate("abcdef", 4), "abc…");
    }

    #[test]
    fn a_container_may_bind_the_only_address_a_published_port_can_reach() {
        let any: SocketAddr = "0.0.0.0:7878".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:7878".parse().unwrap();
        let external: SocketAddr = "10.1.2.3:7878".parse().unwrap();

        // The published image runs exactly this and used to exit immediately.
        assert_eq!(bind_decision(any, false, true), Bind::ContainerDefault);

        // Everything the guard protected before still holds.
        assert_eq!(bind_decision(any, false, false), Bind::Refuse);
        assert_eq!(bind_decision(external, false, true), Bind::Refuse);
        assert_eq!(bind_decision(external, false, false), Bind::Refuse);

        assert_eq!(bind_decision(local, false, false), Bind::Loopback);
        assert_eq!(bind_decision(local, false, true), Bind::Loopback);
        assert_eq!(bind_decision(external, true, false), Bind::Explicit);
    }

    #[test]
    fn sbom_names_the_project_not_the_container_mount() {
        let cyclonedx = r#"{"bomFormat":"CycloneDX","metadata":{"component":{"name":"/src"}},
            "components":[{"name":"Django"}]}"#;
        let out = name_the_project(cyclonedx, "payments-api");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["metadata"]["component"]["name"], "payments-api");
        assert_eq!(v["components"][0]["name"], "Django");

        let spdx = r#"{"spdxVersion":"SPDX-2.3","name":"/src",
            "packages":[{"name":"/src"},{"name":"Django"}]}"#;
        let v: serde_json::Value =
            serde_json::from_str(&name_the_project(spdx, "payments-api")).unwrap();
        assert_eq!(v["name"], "payments-api");
        assert_eq!(v["packages"][0]["name"], "payments-api");
        assert_eq!(v["packages"][1]["name"], "Django");
    }

    #[test]
    fn sbom_rename_leaves_anything_it_does_not_understand_alone() {
        // A name that is not the mount, and a body that is not JSON at all.
        let other = r#"{"metadata":{"component":{"name":"already-named"}}}"#;
        let v: serde_json::Value = serde_json::from_str(&name_the_project(other, "x")).unwrap();
        assert_eq!(v["metadata"]["component"]["name"], "already-named");
        assert_eq!(name_the_project("not json", "x"), "not json");
    }

    /// `setup` maps each enabled engine to the image it needs. That list was
    /// written when there were four engines; Checkov, OSV and Trufflehog were
    /// added in 0.2.0 and defaulted on in #23 without it being updated, so
    /// 1.36 GB of images arrived mid-scan after setup said downloading was
    /// done. Anything added to `default_engines` has to appear there too.
    #[test]
    fn setup_knows_an_image_for_every_engine_that_is_on_by_default() {
        let cfg = config::Config::default();
        for e in &cfg.engines {
            let image = match e.as_str() {
                "sonar" => &cfg.images.sonar_scanner,
                "semgrep" => &cfg.images.semgrep,
                "gitleaks" => &cfg.images.gitleaks,
                "trivy" => &cfg.images.trivy,
                "osv" => &cfg.images.osv,
                "checkov" => &cfg.images.checkov,
                "trufflehog" => &cfg.images.trufflehog,
                other => panic!(
                    "engine {other:?} is on by default but `opensast setup` has no image for it, \
                     so it will be pulled mid-scan instead of during setup"
                ),
            };
            assert!(!image.is_empty(), "no image configured for engine {e:?}");
        }
    }

    /// The scanner reaches the server by the name in `sonar_internal_url`, which
    /// resolves only because the container carries it as a network alias. These
    /// are set in different files, and when they drifted apart the SonarQube
    /// engine — the one this project is named for — analysed nothing on every
    /// scan for three releases, at INFO level, with the gate still passing.
    #[test]
    fn the_scanner_can_resolve_the_server_it_is_pointed_at() {
        let cfg = config::Config::default();
        let host = cfg
            .sonar_internal_url
            .strip_prefix("http://")
            .and_then(|r| r.split(':').next())
            .expect("sonar_internal_url is http://host:port");
        assert_eq!(
            host,
            docker::SONAR_ALIAS,
            "sonar_internal_url points at {host:?} but the container is only \
             reachable as {:?} — the scanner will fail to resolve it",
            docker::SONAR_ALIAS
        );
    }

    #[test]
    fn stack_names_match_what_compose_used_to_create() {
        // Pinned, like every other analyzer image: a moving tag can change the
        // component holding all the scan history without anything here changing.
        // `community` and `latest` are the moving tags worth naming; the real
        // test is that the tag carries a version, which a moving tag does not.
        let tag = docker::SONAR_IMAGE
            .strip_prefix("sonarqube:")
            .expect("the SonarQube image is a sonarqube: tag");
        assert!(
            tag.starts_with(|c: char| c.is_ascii_digit()) && tag.contains('.'),
            "the SonarQube image must be pinned to a version, got {tag:?}"
        );
        assert_eq!(docker::NETWORK, "opensast_default");
        // The scanner joins this network by name to reach the server.
        assert!(docker::VOLUMES.iter().all(|v| v.starts_with("opensast_")));
    }
}
