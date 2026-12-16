use anyhow::{anyhow, bail, Context, Result};
use std::path::Path;
use tokio::process::Command;

pub struct Output {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.status == 0
    }
}

async fn exec(program: &str, args: &[String]) -> Result<Output> {
    let out = Command::new(program)
        .args(args)
        .output()
        .await
        .with_context(|| format!("spawning `{program}`"))?;
    Ok(Output {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

pub async fn docker(args: &[String]) -> Result<Output> {
    exec("docker", args).await
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// Is the `docker` command on PATH at all?
pub async fn cli_present() -> bool {
    docker(&argv(&["--version"]))
        .await
        .map(|o| o.ok())
        .unwrap_or(false)
}

/// The CLI being installed is not enough: the daemon has to be reachable, which
/// is the failure people actually hit on a fresh machine. The two cases need
/// different advice, so they are reported separately.
pub async fn daemon_ready() -> Result<()> {
    let installed = cli_present().await;
    if !installed {
        bail!("{}", crate::preflight::docker_missing(false));
    }
    let out = docker(&argv(&["info", "--format", "{{.ServerVersion}}"]))
        .await
        .map_err(|_| anyhow!("{}", crate::preflight::docker_missing(false)))?;
    if !out.ok() || out.stdout.trim().is_empty() {
        bail!("{}", crate::preflight::docker_missing(true));
    }
    Ok(())
}

pub async fn image_present(image: &str) -> bool {
    docker(&argv(&["image", "inspect", image]))
        .await
        .map(|o| o.ok())
        .unwrap_or(false)
}

pub async fn pull(image: &str) -> Result<()> {
    if image_present(image).await {
        return Ok(());
    }
    let out = docker(&["pull".to_string(), image.to_string()]).await?;
    if !out.ok() {
        bail!("could not pull {image}: {}", out.stderr.trim());
    }
    Ok(())
}

/// Runs a scanner over a source tree.
///
/// The repo is mounted read-only so a rule with a bad autofix cannot touch the
/// user's working tree, and a separate writable directory is given for reports.
/// `--network` is caller-controlled: gitleaks and Trivy filesystem scans need
/// none, but Semgrep fetches its rule packs and the Sonar scanner must reach the
/// server.
pub struct ContainerRun<'a> {
    pub image: &'a str,
    pub source: &'a Path,
    pub out_dir: &'a Path,
    pub args: Vec<String>,
    pub network: Option<&'a str>,
    pub env: Vec<(String, String)>,
    /// Values that must not appear in the command line. These are set on the
    /// `docker` process itself and forwarded with `-e NAME`, so the value lives
    /// in /proc/<pid>/environ, which only the owner can read, instead of
    /// /proc/<pid>/cmdline, which is world-readable.
    pub secret_env: Vec<(String, String)>,
}

pub async fn run_scanner(run: ContainerRun<'_>) -> Result<Output> {
    let source = run
        .source
        .canonicalize()
        .with_context(|| format!("resolving {}", run.source.display()))?;
    std::fs::create_dir_all(run.out_dir)?;
    let out_dir = run.out_dir.canonicalize()?;

    let mut args = argv(&["run", "--rm"]);
    // No reason for an analyzer to need extra kernel capabilities.
    args.extend(argv(&[
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
    ]));
    args.push("-v".into());
    args.push(format!("{}:/src:ro", source.display()));
    args.push("-v".into());
    args.push(format!("{}:/out", out_dir.display()));
    args.extend(argv(&["-w", "/src"]));
    match run.network {
        Some(net) => args.extend(argv(&["--network", net])),
        None => args.extend(argv(&["--network", "none"])),
    }
    for (k, v) in &run.env {
        args.push("-e".into());
        args.push(format!("{k}={v}"));
    }
    // Name only: docker reads the value from its own environment.
    for (k, _) in &run.secret_env {
        args.push("-e".into());
        args.push(k.clone());
    }
    args.push(run.image.to_string());
    args.extend(run.args);

    docker_with_env(&args, &run.secret_env).await
}

/// Runs `docker` with extra environment variables that must stay out of argv.
async fn docker_with_env(args: &[String], env: &[(String, String)]) -> Result<Output> {
    let mut cmd = Command::new("docker");
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().await.context("spawning `docker`")?;
    Ok(Output {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

/// `docker compose` (v2 plugin) with v1 `docker-compose` as a fallback.
pub async fn compose(file: &Path, args: &[&str]) -> Result<Output> {
    let mut v2 = argv(&["compose", "-f"]);
    v2.push(file.display().to_string());
    v2.extend(argv(args));
    let out = docker(&v2).await?;
    if out.status == -1 || out.stderr.contains("is not a docker command") {
        let mut v1 = vec!["-f".to_string(), file.display().to_string()];
        v1.extend(argv(args));
        return exec("docker-compose", &v1).await;
    }
    Ok(out)
}
