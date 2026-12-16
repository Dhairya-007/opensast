//! OpenSAST — automated SAST on top of SonarQube Community Edition.

mod config;
mod coverage;
mod detect;
mod docker;
mod engines;
mod model;
mod precommit;
mod preflight;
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

/// The Compose stack is baked into the binary so `opensast up` works from any
/// directory, not just a checkout.
const COMPOSE: &str = include_str!("../docker-compose.yml");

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
    long_about = "Runs SonarQube Community Edition alongside Semgrep, gitleaks and Trivy, \
                  merges their findings into one deduplicated set, and serves a dashboard."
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
        /// Fail at this severity or worse, overriding the configured gate.
        #[arg(long, value_parser = ["critical", "high", "medium", "low"])]
        fail_on: Option<String>,
        /// Exit 0 even when the quality gate fails.
        #[arg(long)]
        no_gate: bool,
        /// Print the result as JSON instead of a human summary.
        #[arg(long)]
        json: bool,
    },
    /// Re-export a stored scan.
    Report {
        scan_id: String,
        #[arg(long, value_parser = ["sarif", "html"], default_value = "html")]
        format: String,
        /// Write here instead of stdout.
        #[arg(long, short)]
        out: Option<PathBuf>,
    },
    /// List the scans on record.
    Scans {
        #[arg(long, default_value_t = 20)]
        limit: u32,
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
            let compose_path = dir.join("sonarqube-compose.yml");
            std::fs::create_dir_all(&dir)?;
            std::fs::write(&compose_path, COMPOSE)?;

            println!("starting SonarQube Community Edition…");
            let out = docker::compose(&compose_path, &["-p", "opensast", "up", "-d"]).await?;
            if !out.ok() {
                anyhow::bail!("`docker compose up` failed:\n{}", out.stderr.trim());
            }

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
            let compose_path = dir.join("sonarqube-compose.yml");
            if !compose_path.exists() {
                std::fs::create_dir_all(&dir)?;
                std::fs::write(&compose_path, COMPOSE)?;
            }
            let mut args = vec!["-p", "opensast", "down"];
            if volumes {
                args.push("--volumes");
                println!("stopping the stack and deleting its volumes…");
            } else {
                println!("stopping the stack (volumes kept)…");
            }
            let out = docker::compose(&compose_path, &args).await?;
            if !out.ok() {
                anyhow::bail!("`docker compose down` failed:\n{}", out.stderr.trim());
            }
            println!("stopped");
        }

        Command::Serve { bind, allow_remote } => {
            let addr: SocketAddr = bind
                .parse()
                .with_context(|| format!("bad address: {bind}"))?;
            if !addr.ip().is_loopback() && !allow_remote {
                anyhow::bail!(
                    "refusing to bind {addr}. The API mounts host directories into containers, so \
                     anyone who can reach it can read any file this process can read. Put it behind \
                     authentication first, then pass --allow-remote."
                );
            }
            if !addr.ip().is_loopback() {
                tracing::warn!(
                    "bound to {addr} with --allow-remote: this API is unauthenticated and can read \
                     any file this process can read"
                );
            }

            let store = Store::open(&dir)?;
            let state = server::AppState {
                store,
                cfg: Arc::new(RwLock::new(cfg)),
                state_dir: dir.clone(),
                slots: Arc::new(Semaphore::new(scan::MAX_CONCURRENT_SCANS)),
            };
            println!("dashboard: http://{addr}");
            server::serve(state, addr).await?;
        }

        Command::Scan {
            path,
            project,
            engines: chosen,
            sarif,
            html,
            fail_on,
            no_gate,
            json,
        } => {
            if let Some(level) = &fail_on {
                cfg.gate = model::Gate::fail_at_or_above(Severity::parse(level));
            }
            let store = Store::open(&dir)?;
            let canonical = path
                .canonicalize()
                .with_context(|| format!("cannot read {}", path.display()))?;
            let project = project.unwrap_or_else(|| {
                canonical
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "project".into())
            });
            let ids = resolve_engines(chosen.as_deref(), &cfg)?;

            if !json {
                println!(
                    "scanning {} with {}",
                    canonical.display(),
                    ids.iter()
                        .map(|e| e.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }

            let req = ScanRequest {
                project: project.clone(),
                path: canonical,
                engines: ids,
            };
            let record = scan::new_scan(&req);
            let scan_id = record.id.clone();
            store.create_scan(&record).await?;

            let findings = scan::run(&store, &cfg, req, &scan_id).await?;
            let scan_row = store
                .scan(&scan_id)
                .await?
                .context("scan vanished from the database")?;

            let gate_result = cfg.gate.evaluate(&scan_row.counts);

            if json {
                // Stable shape for scripts: scan metadata, the gate verdict and
                // every finding, suppressed ones included and flagged.
                let doc = serde_json::json!({
                    "scan": scan_row,
                    "gate": {
                        "passed": gate_result.is_ok(),
                        "reason": gate_result.as_ref().err(),
                    },
                    "findings": findings,
                });
                println!("{}", serde_json::to_string_pretty(&doc)?);
            } else {
                print_summary(&scan_row, &findings);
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
                    "  [{}] {:<9} {}",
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
            let threshold = Severity::parse(&fail_on);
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
            println!("1/3  checking Docker");
            docker::daemon_ready().await?;
            println!("     daemon reachable");

            println!("\n2/3  downloading analyzer images (about 1.5 GB on a fresh machine)");
            for (engine, image) in [
                ("sonar", &cfg.images.sonar_scanner),
                ("semgrep", &cfg.images.semgrep),
                ("gitleaks", &cfg.images.gitleaks),
                ("trivy", &cfg.images.trivy),
            ] {
                if docker::image_present(image).await {
                    println!("     have  {engine}");
                    continue;
                }
                println!("     pull  {engine}  {image}");
                docker::pull(image).await?;
            }

            println!("\n3/3  starting SonarQube Community Edition");
            let compose_path = dir.join("sonarqube-compose.yml");
            std::fs::create_dir_all(&dir)?;
            std::fs::write(&compose_path, COMPOSE)?;
            let out = docker::compose(&compose_path, &["-p", "opensast", "up", "-d"]).await?;
            if !out.ok() {
                anyhow::bail!("`docker compose up` failed:\n{}", out.stderr.trim());
            }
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
            println!("  Dashboard  run `opensast serve`, then open http://127.0.0.1:7878");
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
                "unknown engine `{n}`. Known engines: sonar, semgrep, gitleaks, trivy"
            ),
        }
    }
    if ids.is_empty() {
        anyhow::bail!("no engines selected");
    }
    Ok(ids)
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
    if let Some(msg) = &scan_row.message {
        println!("\x1b[33mnote:\x1b[0m {msg}");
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
            println!(
                "  \x1b[1m{:<8}\x1b[0m {:<9} {}\n           {} \x1b[2m({})\x1b[0m",
                f.severity.as_str(),
                f.engine.as_str(),
                truncate(&f.title, 90),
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

    println!(
        "\nscan id: {}  (opensast report {})",
        scan_row.id, scan_row.id
    );
    if scan_row.status == ScanStatus::Error {
        println!("\x1b[31mthe scan did not complete cleanly\x1b[0m");
    }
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
        assert_eq!(ids.len(), 4);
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
    fn embedded_compose_is_parseable_enough() {
        assert!(COMPOSE.contains("sonarqube:community"));
        assert!(COMPOSE.contains("name: opensast"));
    }
}
