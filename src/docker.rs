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

/// `pull`, but with Docker's own progress left attached to the terminal.
///
/// `pull` captures stdout and stderr, which silences the progress bars. On a
/// fresh machine that meant one line naming the image and then nothing at all
/// for the 2.4 GB of semgrep — no percentage, no byte count, no heartbeat.
/// There is no way for someone watching to tell a download from a hang, and
/// first-time setup fetches about 7 GB.
///
/// Only for the CLI, where this process owns the terminal. The HTTP API keeps
/// using `pull`, because it has to return the output rather than print it.
pub async fn pull_streaming(image: &str) -> Result<()> {
    if image_present(image).await {
        return Ok(());
    }
    let status = Command::new("docker")
        .args(["pull", image])
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .status()
        .await
        .context("spawning `docker pull`")?;
    if !status.success() {
        bail!("could not pull {image}");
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
    /// Extra read-write mounts as (host, container). Only ever directories in
    /// the state directory — offline databases — never anything from the
    /// tree being scanned, which stays read-only at /src.
    pub mounts: Vec<(std::path::PathBuf, String)>,
}

/// Makes a directory that is mounted into an analyzer writable by the
/// analyzer's own user.
///
/// Semgrep, Trivy and OSV-Scanner run as non-root users inside their images,
/// so a directory this process created (mode 0755, owned by the host user)
/// is read-only to them. Docker Desktop remaps ownership and hides this; on
/// Linux it failed every one of those engines with `permission denied`. The
/// directory is opened up, not its parent: the per-scan scratch directory is
/// 0700 (`private_dir`), so no other user on the host can reach inside it,
/// and a container sees only its own mount.
pub fn analyzer_writable(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o777))
            .with_context(|| format!("opening {} to the analyzer", dir.display()))?;
    }
    Ok(())
}

/// Creates a directory only this user can enter.
pub fn private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting {}", dir.display()))?;
    }
    Ok(())
}

pub async fn run_scanner(run: ContainerRun<'_>) -> Result<Output> {
    let source = run
        .source
        .canonicalize()
        .with_context(|| format!("resolving {}", run.source.display()))?;
    analyzer_writable(run.out_dir)?;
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
    for (host, inside) in &run.mounts {
        analyzer_writable(host)?;
        let host = host.canonicalize()?;
        args.push("-v".into());
        args.push(format!("{}:{inside}", host.display()));
    }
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

// ------------------------------------------------------------------ stack --
//
// SonarQube and its database used to be started with `docker compose`. The
// published image installs the Docker CLI with --no-install-recommends and no
// compose package, so `opensast up` could not work inside OpenSAST's own image;
// plenty of Linux hosts with `docker.io` installed are in the same position.
//
// These names are exactly what `docker compose -p opensast` created, so an
// existing installation keeps its database and its analysis history.

pub const NETWORK: &str = "opensast_default";
pub const SONAR_CONTAINER: &str = "opensast-sonarqube";
/// The name `sonar_internal_url` resolves to on `NETWORK`. The container name
/// is not it: Compose published the service as `sonarqube`, and the scanner
/// still looks for that.
pub const SONAR_ALIAS: &str = "sonarqube";
pub const DB_CONTAINER: &str = "opensast-db";
/// Pinned like every other analyzer image. `sonarqube:community` is a moving
/// tag, so leaving it floating meant the one component holding all the scan
/// history could change under an installation without anything in the project
/// changing — which is the supply-chain problem this repo pins GitHub Actions
/// by SHA to avoid.
pub const SONAR_IMAGE: &str = "sonarqube:26.12.0.136340-community";
pub const DB_IMAGE: &str = "postgres:16-alpine";

/// The database's volume. Named separately because whether it already exists
/// decides which password the database has: Postgres only reads
/// `POSTGRES_PASSWORD` when it initialises an empty data directory, so an
/// existing volume keeps whatever it was built with.
pub const PG_VOLUME: &str = "opensast_pg_data";

/// Volumes, in the order it is safe to delete them.
pub const VOLUMES: [&str; 4] = [
    "opensast_sonar_data",
    "opensast_sonar_logs",
    "opensast_sonar_extensions",
    "opensast_pg_data",
];

/// `running`, `exited`, `created`… or `None` when there is no such container.
async fn container_state(name: &str) -> Option<String> {
    let out = docker(&argv(&["inspect", "-f", "{{.State.Status}}", name]))
        .await
        .ok()?;
    if !out.ok() {
        return None;
    }
    let state = out.stdout.trim().to_string();
    (!state.is_empty()).then_some(state)
}

async fn ensure_network() -> Result<()> {
    if docker(&argv(&["network", "inspect", NETWORK]))
        .await
        .map(|o| o.ok())
        .unwrap_or(false)
    {
        return Ok(());
    }
    let out = docker(&argv(&["network", "create", NETWORK])).await?;
    // A parallel `up` may have won the race, which is not a failure.
    if !out.ok() && !out.stderr.contains("already exists") {
        bail!("creating the {NETWORK} network: {}", out.stderr.trim());
    }
    Ok(())
}

/// Whether a volume is already present. Used to tell a fresh install from an
/// upgrade, since only a fresh one can be given a generated database password.
pub async fn volume_exists(name: &str) -> bool {
    docker(&argv(&["volume", "inspect", name]))
        .await
        .map(|o| o.ok())
        .unwrap_or(false)
}

async fn ensure_volumes() -> Result<()> {
    for name in VOLUMES {
        // `docker volume create` on an existing volume is a no-op.
        let out = docker(&argv(&["volume", "create", name])).await?;
        if !out.ok() {
            bail!("creating the {name} volume: {}", out.stderr.trim());
        }
    }
    Ok(())
}

/// Starts a container, or leaves it alone when it is already up.
async fn ensure_container(name: &str, create: &[String], env: &[(String, String)]) -> Result<()> {
    match container_state(name).await.as_deref() {
        Some("running") => return Ok(()),
        Some(_) => {
            let out = docker(&argv(&["start", name])).await?;
            if out.ok() {
                return Ok(());
            }
            // Started from a container that cannot be revived; recreate it.
            let _ = docker(&argv(&["rm", "-f", name])).await;
        }
        None => {}
    }
    let out = docker_with_env(create, env).await?;
    if !out.ok() {
        bail!("starting {name}: {}", out.stderr.trim());
    }
    Ok(())
}

/// Waits for Docker's own healthcheck to pass. The database has to be accepting
/// connections before SonarQube starts, which is what `depends_on` did.
async fn wait_healthy(name: &str, timeout: std::time::Duration) -> Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let out = docker(&argv(&["inspect", "-f", "{{.State.Health.Status}}", name])).await?;
        match out.stdout.trim() {
            "healthy" => return Ok(()),
            "unhealthy" => bail!("{name} reported itself unhealthy"),
            _ => {}
        }
        if std::time::Instant::now() >= deadline {
            bail!(
                "{name} did not become healthy within {}s",
                timeout.as_secs()
            );
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

/// Brings up the database and SonarQube. Safe to call when they are already up.
/// `db_password` is the database's own password. It used to be the literal
/// `sonar`, compiled in and identical on every installation — a committed
/// credential, which this project's own Trufflehog run reports against
/// `src/docker.rs` and `docker-compose.yml`. It is now generated per install
/// and kept in config.json beside the admin password, which was already
/// generated. Existing installations keep `sonar`: Postgres only reads
/// `POSTGRES_PASSWORD` when it initialises an empty data directory, so changing
/// it against an existing volume would lock the instance out of its own
/// history rather than rotate anything.
///
/// Passed by name, not value. The release protocol's own rule: a credential in
/// argv is readable by every account on the host through `ps` and
/// `/proc/<pid>/cmdline`.
pub async fn stack_up(db_password: &str) -> Result<()> {
    ensure_network().await?;
    ensure_volumes().await?;

    let secret_env = vec![
        ("POSTGRES_PASSWORD".to_string(), db_password.to_string()),
        ("SONAR_JDBC_PASSWORD".to_string(), db_password.to_string()),
    ];

    let mut db = argv(&["run", "-d", "--name", DB_CONTAINER]);
    db.extend(argv(&["--network", NETWORK]));
    // Compose published the service under its service name; SonarQube's JDBC URL
    // still says `db`, so the alias has to stay.
    db.extend(argv(&["--network-alias", "db"]));
    db.extend(argv(&["-e", "POSTGRES_USER=sonar"]));
    // Name only: docker takes the value from its own environment.
    db.extend(argv(&["-e", "POSTGRES_PASSWORD"]));
    db.extend(argv(&["-e", "POSTGRES_DB=sonar"]));
    db.extend(argv(&["-v", "opensast_pg_data:/var/lib/postgresql/data"]));
    db.extend(argv(&["--health-cmd", "pg_isready -U sonar"]));
    db.extend(argv(&["--health-interval", "10s"]));
    db.extend(argv(&["--health-timeout", "5s"]));
    db.extend(argv(&["--health-retries", "10"]));
    db.extend(argv(&["--restart", "unless-stopped"]));
    db.push(DB_IMAGE.to_string());
    ensure_container(DB_CONTAINER, &db, &secret_env).await?;
    wait_healthy(DB_CONTAINER, std::time::Duration::from_secs(120)).await?;

    let mut sonar = argv(&["run", "-d", "--name", SONAR_CONTAINER]);
    sonar.extend(argv(&["--network", NETWORK]));
    // Same reason as the db alias above: Compose published this service as
    // `sonarqube`, and `sonar_internal_url` still says so. Without the alias
    // the scanner container cannot resolve the server at all, and the one
    // engine this project is named for silently analyses nothing.
    sonar.extend(argv(&["--network-alias", SONAR_ALIAS]));
    sonar.extend(argv(&[
        "-e",
        "SONAR_JDBC_URL=jdbc:postgresql://db:5432/sonar",
    ]));
    sonar.extend(argv(&["-e", "SONAR_JDBC_USERNAME=sonar"]));
    sonar.extend(argv(&["-e", "SONAR_JDBC_PASSWORD"]));
    // Elasticsearch refuses to start as root in some environments; this is the
    // documented switch for running SonarQube in a container without tuning the
    // host kernel.
    sonar.extend(argv(&["-e", "SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true"]));
    // Loopback only: the dashboard is not meant to be reachable from the network.
    sonar.extend(argv(&["-p", "127.0.0.1:9000:9000"]));
    sonar.extend(argv(&["-v", "opensast_sonar_data:/opt/sonarqube/data"]));
    sonar.extend(argv(&["-v", "opensast_sonar_logs:/opt/sonarqube/logs"]));
    sonar.extend(argv(&[
        "-v",
        "opensast_sonar_extensions:/opt/sonarqube/extensions",
    ]));
    sonar.extend(argv(&["--ulimit", "nofile=65536:65536"]));
    sonar.extend(argv(&["--restart", "unless-stopped"]));
    sonar.push(SONAR_IMAGE.to_string());
    ensure_container(SONAR_CONTAINER, &sonar, &secret_env).await?;

    Ok(())
}

/// Stops and removes the stack. `volumes` also deletes its data.
pub async fn stack_down(volumes: bool) -> Result<()> {
    for name in [SONAR_CONTAINER, DB_CONTAINER] {
        let out = docker(&argv(&["rm", "-f", name])).await?;
        // Removing something that is not there is the desired end state.
        if !out.ok() && !out.stderr.contains("No such container") {
            bail!("removing {name}: {}", out.stderr.trim());
        }
    }

    let _ = docker(&argv(&["network", "rm", NETWORK])).await;

    if volumes {
        for name in VOLUMES {
            let out = docker(&argv(&["volume", "rm", name])).await?;
            if !out.ok() && !out.stderr.contains("no such volume") {
                bail!("removing the {name} volume: {}", out.stderr.trim());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn analyzers_can_write_their_mount_and_no_one_else_reaches_it() {
        use std::os::unix::fs::PermissionsExt;
        let parent = std::env::temp_dir().join(format!("opensast-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&parent);
        private_dir(&parent).unwrap();
        let mount = parent.join("semgrep");
        analyzer_writable(&mount).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode(&parent),
            0o700,
            "other host users must not enter the scratch dir"
        );
        assert_eq!(
            mode(&mount),
            0o777,
            "a non-root analyzer must be able to write its report"
        );
        let _ = std::fs::remove_dir_all(&parent);
    }
}
