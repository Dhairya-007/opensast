//! SonarQube Community Edition: bring it up, provision it, scan into it and read
//! the issues back out.
//!
//! The provisioning steps exist because a fresh SonarQube refuses to do anything
//! useful until the default `admin/admin` password is changed, and because
//! analysis needs a token rather than a password.

use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use crate::config::Config;
use crate::detect::Survey;
use crate::docker::{self, ContainerRun};
use crate::model::{Category, EngineId, Finding, Severity};

pub struct Sonar {
    base: String,
    token: Option<String>,
    http: reqwest::Client,
}

/// Who a token belongs to.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SonarUser {
    pub login: String,
    pub name: String,
    /// Listing projects server-wide needs admin; without it we fall back to the
    /// projects this user can browse.
    pub is_admin: bool,
}

/// A project as SonarQube knows it. Note there is no source path here —
/// SonarQube stores analysis results, not the code, so OpenSAST has to be told
/// separately where a project's source lives before it can re-scan it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SonarProject {
    pub key: String,
    pub name: String,
    pub last_analysis: Option<String>,
    pub visibility: Option<String>,
}

impl Sonar {
    pub fn new(cfg: &Config) -> Sonar {
        Sonar {
            base: cfg.sonar_url.trim_end_matches('/').to_string(),
            token: cfg.sonar_token.clone(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(60))
                .build()
                .expect("building HTTP client"),
        }
    }

    /// A client for credentials that are not (yet) in the config — used to check
    /// a token before storing it.
    pub fn with(url: &str, token: Option<String>) -> Sonar {
        Sonar {
            base: url.trim_end_matches('/').to_string(),
            token,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(60))
                .build()
                .expect("building HTTP client"),
        }
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        let r = self.http.get(format!("{}{path}", self.base));
        match &self.token {
            // SonarQube accepts a token as the basic-auth username with an
            // empty password.
            Some(t) => r.basic_auth(t, None::<&str>),
            None => r,
        }
    }

    fn post_as(&self, path: &str, user: &str, pass: &str) -> reqwest::RequestBuilder {
        self.http
            .post(format!("{}{path}", self.base))
            .basic_auth(user, Some(pass))
    }

    /// `/api/system/status` is the honest readiness signal: the port accepts
    /// connections long before the server can answer API calls.
    pub async fn status(&self) -> Result<String> {
        let v: Value = self
            .get("/api/system/status")
            .send()
            .await?
            .json()
            .await
            .context("reading system status")?;
        Ok(v["status"].as_str().unwrap_or("UNKNOWN").to_string())
    }

    pub async fn is_up(&self) -> bool {
        matches!(self.status().await.as_deref(), Ok("UP"))
    }

    /// Blocks until SonarQube reports UP. First boot genuinely takes a couple of
    /// minutes while it builds its Elasticsearch indices.
    pub async fn wait_until_up<F: Fn(&str)>(&self, timeout: Duration, log: F) -> Result<()> {
        let start = std::time::Instant::now();
        let mut last = String::new();
        while start.elapsed() < timeout {
            match self.status().await {
                Ok(s) if s == "UP" => {
                    log("SonarQube is up");
                    return Ok(());
                }
                Ok(s) => {
                    if s != last {
                        log(&format!("SonarQube status: {s}"));
                        last = s;
                    }
                }
                Err(_) => {
                    if last != "starting" {
                        log("waiting for SonarQube to accept connections…");
                        last = "starting".into();
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        bail!(
            "SonarQube did not come up within {}s. Check `docker logs opensast-sonarqube` — on Linux \
             it usually means vm.max_map_count is too low for Elasticsearch.",
            timeout.as_secs()
        )
    }

    /// Idempotent: changes the default password if it is still in place, then
    /// mints an analysis token. Safe to call on every `up`.
    pub async fn provision(
        &mut self,
        cfg: &mut Config,
        dir: &Path,
        log: impl Fn(&str),
    ) -> Result<()> {
        if cfg.sonar_token.is_some() && self.token_works().await {
            log("existing analysis token still valid");
            return Ok(());
        }

        let password = match &cfg.sonar_password {
            Some(p) => p.clone(),
            None => {
                let p = random_password();
                // Not "stored in config.json" — that happens below, and only
                // if the change succeeds. Saying it here reads like a promise
                // the failure path does not keep.
                log("generated a new admin password");
                cfg.sonar_password = Some(p.clone());
                p
            }
        };

        // Try the password we think is current; fall back to the factory default.
        let mut admin_pass = password.clone();
        if !self.login_works("admin", &admin_pass).await {
            if self.login_works("admin", "admin").await {
                log("changing the default admin password");
                let res = self
                    .post_as("/api/users/change_password", "admin", "admin")
                    .form(&[
                        ("login", "admin"),
                        ("previousPassword", "admin"),
                        ("password", password.as_str()),
                    ])
                    .send()
                    .await?;
                if !res.status().is_success() {
                    bail!(
                        "could not change the admin password: {}",
                        res.text().await.unwrap_or_default()
                    );
                }
                admin_pass = password.clone();
                // Persist before doing anything else. The password on the
                // server has already changed; if the process stops here without
                // writing it down, the instance is unreachable and has to be
                // rebuilt from scratch.
                cfg.save(dir).context(
                    "the SonarQube admin password was changed but could not be saved to disk",
                )?;
                log("saved the new admin password");
            } else {
                // Name the directory. The common way to reach this is not a
                // hand-set password at all: it is a second state directory.
                // `setup` rotates the admin password into one `config.json`,
                // and a later run that reads a different one tries `admin`
                // and is refused. Blaming the user for something they did not
                // do, and pointing at a file without saying which, left no way
                // forward.
                bail!(
                    "cannot authenticate to SonarQube as admin.\n  \
                     This run read its state from {}\n  \
                     If `opensast setup` ran with a different --home or \
                     $OPENSAST_HOME, the generated password is in that \
                     directory's config.json; point this run at the same one.\n  \
                     If you set the password by hand, put it in {} as \
                     `sonar_password`.",
                    dir.display(),
                    dir.join("config.json").display()
                );
            }
        }

        // Token names must be unique per user, so stamp it.
        let stamp = time::OffsetDateTime::now_utc()
            .format(time::macros::format_description!(
                "[year][month][day][hour][minute][second]"
            ))
            .unwrap_or_else(|_| "0".into());
        let name = format!("opensast-{stamp}");
        let res = self
            .post_as("/api/user_tokens/generate", "admin", &admin_pass)
            .form(&[("name", name.as_str())])
            .send()
            .await?;
        if !res.status().is_success() {
            let status = res.status();
            let body = res.text().await.unwrap_or_default();
            bail!(
                "could not generate an analysis token (HTTP {status}): {}",
                if body.trim().is_empty() {
                    "no detail returned. A 401 here usually means the stored admin password is \
                     out of step with the server; `opensast down --volumes` resets it."
                        .to_string()
                } else {
                    body
                }
            );
        }
        let v: Value = res.json().await?;
        let token = v["token"]
            .as_str()
            .context("SonarQube did not return a token")?
            .to_string();
        log("minted a new analysis token");
        self.token = Some(token.clone());
        cfg.sonar_token = Some(token);
        Ok(())
    }

    /// `/api/authentication/validate` answers **200 with `{"valid": false}`** for
    /// wrong credentials rather than 401, so the status code carries no
    /// information. Only the body does.
    async fn login_works(&self, user: &str, pass: &str) -> bool {
        match self
            .post_as("/api/authentication/validate", user, pass)
            .send()
            .await
        {
            Ok(r) => match r.json::<Value>().await {
                Ok(v) => is_valid(&v),
                Err(_) => false,
            },
            Err(_) => false,
        }
    }

    async fn token_works(&self) -> bool {
        match self.get("/api/authentication/validate").send().await {
            Ok(r) => match r.json::<Value>().await {
                Ok(v) => is_valid(&v),
                Err(_) => false,
            },
            Err(_) => false,
        }
    }

    /// Identifies the token's owner. Unlike `/api/authentication/validate`, this
    /// endpoint answers 401 for a bad token, so it is a reliable sign-in check.
    pub async fn current_user(&self) -> Result<SonarUser> {
        let res = self
            .get("/api/users/current")
            .send()
            .await
            .context("could not reach SonarQube")?;
        if res.status() == reqwest::StatusCode::UNAUTHORIZED {
            bail!("that token was rejected by SonarQube");
        }
        if !res.status().is_success() {
            bail!(
                "SonarQube returned HTTP {} for /api/users/current",
                res.status()
            );
        }
        let v: Value = res.json().await?;
        if !v["isLoggedIn"].as_bool().unwrap_or(false) {
            bail!("that token is not associated with a logged-in user");
        }
        let is_admin = v["permissions"]["global"]
            .as_array()
            .map(|a| a.iter().any(|p| p.as_str() == Some("admin")))
            .unwrap_or(false);
        Ok(SonarUser {
            login: v["login"].as_str().unwrap_or_default().to_string(),
            name: v["name"]
                .as_str()
                .unwrap_or_else(|| v["login"].as_str().unwrap_or("unknown"))
                .to_string(),
            is_admin,
        })
    }

    /// Lists projects. `/api/projects/search` carries the last analysis date but
    /// needs admin, so non-admin tokens fall back to `/api/components/search`,
    /// which any user with browse permission can call.
    pub async fn projects(&self) -> Result<Vec<SonarProject>> {
        let mut out = vec![];
        let mut page = 1;
        let mut endpoint = "/api/projects/search";

        loop {
            let res = self
                .get(&format!("{endpoint}?ps=500&p={page}"))
                .send()
                .await
                .context("could not reach SonarQube")?;

            if res.status() == reqwest::StatusCode::FORBIDDEN && endpoint.contains("projects") {
                // Not an admin: retry with the endpoint that does not need it.
                endpoint = "/api/components/search";
                page = 1;
                out.clear();
                continue;
            }
            if res.status() == reqwest::StatusCode::UNAUTHORIZED {
                bail!("SonarQube rejected the stored token; sign in again");
            }
            if !res.status().is_success() {
                bail!("SonarQube returned HTTP {} listing projects", res.status());
            }

            let v: Value = res.json().await?;
            let items = match v["components"].as_array() {
                Some(a) if !a.is_empty() => a.clone(),
                _ => break,
            };
            for c in &items {
                if c["qualifier"].as_str().unwrap_or("TRK") != "TRK" {
                    continue;
                }
                let key = c["key"].as_str().unwrap_or_default().to_string();
                if key.is_empty() {
                    continue;
                }
                out.push(SonarProject {
                    name: c["name"].as_str().unwrap_or(&key).to_string(),
                    key,
                    last_analysis: c["lastAnalysisDate"].as_str().map(String::from),
                    visibility: c["visibility"].as_str().map(String::from),
                });
            }

            let total = v["paging"]["total"].as_u64().unwrap_or(0);
            if (page as u64) * 500 >= total {
                break;
            }
            page += 1;
        }

        out.sort_by(|a, b| {
            // Most recently analyzed first; never-analyzed last.
            b.last_analysis
                .cmp(&a.last_analysis)
                .then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(out)
    }

    /// SonarQube's own numbers for a project. Best-effort: a project that has
    /// never been analyzed has none, which is not an error.
    pub async fn measures(&self, key: &str) -> BTreeMap<String, String> {
        // Both the legacy metrics and the software-quality ones SonarQube now
        // prefers: which are populated varies by server version, and a metric
        // the server does not know is simply absent from the response.
        const METRICS: &str = "ncloc,lines,files,functions,complexity,cognitive_complexity,\
             comment_lines_density,coverage,duplicated_lines_density,duplicated_blocks,\
             violations,bugs,vulnerabilities,code_smells,security_hotspots,sqale_index,\
             sqale_rating,reliability_rating,security_rating,security_review_rating,\
             software_quality_security_issues,software_quality_reliability_issues,\
             software_quality_maintainability_issues,software_quality_security_rating,\
             software_quality_reliability_rating,software_quality_maintainability_rating,\
             alert_status";
        let mut out = BTreeMap::new();
        let Ok(res) = self
            .get(&format!(
                "/api/measures/component?component={key}&metricKeys={METRICS}"
            ))
            .send()
            .await
        else {
            return out;
        };
        let Ok(v) = res.json::<Value>().await else {
            return out;
        };
        for m in v["component"]["measures"].as_array().into_iter().flatten() {
            if let (Some(k), Some(val)) = (m["metric"].as_str(), m["value"].as_str()) {
                out.insert(k.to_string(), val.to_string());
            }
        }
        out
    }

    /// Where this project lives in the SonarQube web UI.
    pub fn dashboard_url(&self, key: &str) -> String {
        format!("{}/dashboard?id={}", self.base, urlencode(key))
    }

    /// The project's SonarQube quality gate: OK, ERROR, or None when it has
    /// never been analyzed.
    pub async fn quality_gate(&self, key: &str) -> Option<String> {
        let res = self
            .get(&format!(
                "/api/qualitygates/project_status?projectKey={key}"
            ))
            .send()
            .await
            .ok()?;
        let v = res.json::<Value>().await.ok()?;
        v["projectStatus"]["status"].as_str().map(String::from)
    }

    /// Creating a project that already exists is not an error worth surfacing.
    pub async fn ensure_project(&self, key: &str, name: &str) -> Result<()> {
        let token = self.token.clone().context("no analysis token yet")?;
        let res = self
            .http
            .post(format!("{}/api/projects/create", self.base))
            .basic_auth(&token, None::<&str>)
            .form(&[("project", key), ("name", name)])
            .send()
            .await?;
        if res.status().is_success() {
            return Ok(());
        }
        let body = res.text().await.unwrap_or_default();
        if body.contains("key already exists") || body.contains("already exists") {
            return Ok(());
        }
        bail!("could not create project `{key}`: {body}");
    }

    /// Runs `sonar-scanner` in a container joined to the Compose network.
    pub async fn analyze(
        &self,
        cfg: &Config,
        project_key: &str,
        source: &Path,
        out_dir: &Path,
        survey: &Survey,
        log: impl Fn(&str),
    ) -> Result<()> {
        let token = self.token.clone().context("no analysis token yet")?;
        docker::pull(&cfg.images.sonar_scanner).await?;

        let mut args = vec![
            format!("-Dsonar.host.url={}", cfg.sonar_internal_url),
            format!("-Dsonar.projectKey={project_key}"),
            format!("-Dsonar.projectName={project_key}"),
            "-Dsonar.sources=.".to_string(),
            // /src is mounted read-only, so the scanner's scratch space has to
            // live somewhere else.
            "-Dsonar.working.directory=/out/.scannerwork".to_string(),
            "-Dsonar.scm.disabled=true".to_string(),
            "-Dsonar.exclusions=**/node_modules/**,**/target/**,**/dist/**,**/build/**,**/vendor/**,**/*.min.js".to_string(),
        ];

        // Without compiled classes SonarQube aborts on Java instead of doing
        // what it can. Point it at the tree so it uses whatever is already built.
        if survey.languages.contains_key("java") {
            args.push("-Dsonar.java.binaries=.".into());
            log("Java detected: Sonar's Java rules need compiled classes, so build the project first for full results");
        }

        let out = docker::run_scanner(ContainerRun {
            image: &cfg.images.sonar_scanner,
            source,
            out_dir,
            args,
            network: Some(&cfg.sonar_network),
            env: vec![],
            // sonar-scanner reads SONAR_TOKEN natively. Passing it as
            // -Dsonar.token= put the credential in the docker command line,
            // where `ps auxww` and a world-readable /proc/<pid>/cmdline expose
            // it to every other user on the machine.
            secret_env: vec![("SONAR_TOKEN".to_string(), token.clone())],
            mounts: vec![],
        })
        .await?;

        if !out.ok() {
            let detail = if out.stderr.contains("Could not resolve")
                || out.stderr.contains("Connection refused")
            {
                format!(
                    "the scanner could not reach SonarQube at {}. Is the `{}` network correct?",
                    cfg.sonar_internal_url, cfg.sonar_network
                )
            } else {
                out.stderr
                    .lines()
                    .rev()
                    .take(12)
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            bail!("sonar-scanner failed: {detail}");
        }

        // The server indexes the report asynchronously; reading issues before it
        // finishes returns the previous analysis.
        if let Some(task) = parse_task_id(out_dir) {
            self.wait_for_task(&task, &log).await?;
        } else {
            log("could not find the analysis task id; waiting briefly instead");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        Ok(())
    }

    async fn wait_for_task(&self, task_id: &str, log: impl Fn(&str)) -> Result<()> {
        let deadline = std::time::Instant::now() + Duration::from_secs(600);
        loop {
            let v: Value = self
                .get(&format!("/api/ce/task?id={task_id}"))
                .send()
                .await?
                .json()
                .await?;
            match v["task"]["status"].as_str().unwrap_or("PENDING") {
                "SUCCESS" => return Ok(()),
                "FAILED" | "CANCELED" => {
                    bail!(
                        "SonarQube failed to process the analysis report: {}",
                        v["task"]["errorMessage"]
                            .as_str()
                            .unwrap_or("no detail given")
                    )
                }
                s => {
                    if std::time::Instant::now() > deadline {
                        bail!("SonarQube is still processing the report after 10 minutes (status {s})");
                    }
                    log("SonarQube is processing the analysis report…");
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            }
        }
    }

    /// Pulls unresolved issues, following pagination.
    pub async fn issues(&self, cfg: &Config, project_key: &str) -> Result<Vec<Finding>> {
        let mut out = vec![];
        let types = cfg.sonar_types.join(",");
        let mut page = 1;
        loop {
            let v: Value = self
                .get(&format!(
                    "/api/issues/search?componentKeys={project_key}&types={types}\
                     &resolved=false&ps=500&p={page}"
                ))
                .send()
                .await?
                .json()
                .await
                .context("reading issues from SonarQube")?;

            let issues = match v["issues"].as_array() {
                Some(a) if !a.is_empty() => a,
                _ => break,
            };
            for i in issues {
                out.push(issue_to_finding(i, project_key, &self.base));
            }

            let total = v["paging"]["total"].as_u64().unwrap_or(0);
            if (page as u64) * 500 >= total {
                break;
            }
            page += 1;
            // The API caps out at 10k results; past that, narrow the scan.
            if page > 20 {
                break;
            }
        }
        Ok(out)
    }

    /// Security hotspots are a separate API from issues and are exactly the kind
    /// of thing a security review wants to see.
    pub async fn hotspots(&self, project_key: &str) -> Result<Vec<Finding>> {
        let v: Value = match self
            .get(&format!(
                "/api/hotspots/search?projectKey={project_key}&ps=500&status=TO_REVIEW"
            ))
            .send()
            .await
        {
            Ok(r) => r.json().await.unwrap_or(Value::Null),
            // Older versions expose this differently; a missing endpoint should
            // not fail the whole scan.
            Err(_) => return Ok(vec![]),
        };
        let mut out = vec![];
        for h in v["hotspots"].as_array().into_iter().flatten() {
            let mut f = Finding {
                fingerprint: String::new(),
                engine: EngineId::Sonar,
                also_reported_by: vec![],
                rule_id: h["ruleKey"].as_str().unwrap_or("hotspot").to_string(),
                title: h["message"]
                    .as_str()
                    .unwrap_or("Security hotspot")
                    .to_string(),
                description: "SonarQube flagged this as a security hotspot: security-sensitive \
                              code that needs a human to confirm it is used safely."
                    .into(),
                severity: match h["vulnerabilityProbability"].as_str().unwrap_or("LOW") {
                    "HIGH" => Severity::High,
                    "MEDIUM" => Severity::Medium,
                    _ => Severity::Low,
                },
                file: strip_component(h["component"].as_str().unwrap_or_default(), project_key),
                line: h["line"].as_u64().unwrap_or(0) as u32,
                end_line: None,
                cwe: vec![],
                owasp: vec![],
                remediation: None,
                snippet: None,
                reference: None,
                suppressed: false,
                category: Category::Secret,
                deep_link: h["key"].as_str().map(|hk| {
                    format!(
                        "{}/security_hotspots?id={}&hotspots={}",
                        self.base,
                        urlencode(project_key),
                        urlencode(hk)
                    )
                }),
                package: None,
            };
            // A hotspot is security-sensitive code to review, not a credential.
            f.category = Category::Code;
            f.compute_fingerprint();
            out.push(f);
        }
        Ok(out)
    }
}

fn issue_to_finding(i: &Value, project_key: &str, base: &str) -> Finding {
    let text_range = &i["textRange"];
    let mut f = Finding {
        fingerprint: String::new(),
        engine: EngineId::Sonar,
        also_reported_by: vec![],
        rule_id: i["rule"].as_str().unwrap_or("sonar").to_string(),
        title: i["message"]
            .as_str()
            .unwrap_or("SonarQube issue")
            .to_string(),
        description: String::new(),
        severity: sonar_severity(i),
        file: strip_component(i["component"].as_str().unwrap_or_default(), project_key),
        line: i["line"]
            .as_u64()
            .or_else(|| text_range["startLine"].as_u64())
            .unwrap_or(0) as u32,
        end_line: text_range["endLine"].as_u64().map(|x| x as u32),
        cwe: vec![],
        owasp: vec![],
        remediation: None,
        snippet: None,
        reference: None,
        suppressed: false,
        category: categorize(i["rule"].as_str().unwrap_or_default()),
        deep_link: None,
        package: None,
    };
    if let Some(effort) = i["effort"].as_str() {
        f.remediation = Some(format!("SonarQube estimates about {effort} to fix."));
    }
    // Open the issue in SonarQube itself rather than making someone search.
    if let Some(issue_key) = i["key"].as_str() {
        f.deep_link = Some(format!(
            "{base}/project/issues?id={}&open={}",
            urlencode(project_key),
            urlencode(issue_key)
        ));
    }
    if !f.rule_id.is_empty() {
        f.reference = Some(format!(
            "{base}/coding_rules?open={}",
            urlencode(&f.rule_id)
        ));
    }
    f.compute_fingerprint();
    f
}

/// Percent-encodes the characters that actually appear in SonarQube keys and
/// rule ids. Keys allow `:` and `/`, both of which break a query string.
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Newer SonarQube reports per-quality impacts alongside the legacy severity.
/// The impact is the better signal when it is present.
fn sonar_severity(i: &Value) -> Severity {
    if let Some(impacts) = i["impacts"].as_array() {
        if let Some(sec) = impacts
            .iter()
            .find(|im| im["softwareQuality"].as_str() == Some("SECURITY"))
        {
            return Severity::parse(sec["severity"].as_str().unwrap_or("MEDIUM"));
        }
    }
    Severity::parse(i["severity"].as_str().unwrap_or("INFO"))
}

/// SonarQube encodes the rule's domain in its repository prefix.
fn categorize(rule: &str) -> Category {
    match rule.split(':').next().unwrap_or_default() {
        "secrets" => Category::Secret,
        "docker" | "kubernetes" | "terraform" | "cloudformation" | "azureresourcemanager" => {
            Category::Misconfig
        }
        _ => Category::Code,
    }
}

/// Reads the `valid` flag out of an `/api/authentication/validate` response.
/// Absent or non-boolean means not authenticated: this must never default to
/// true, or a wrong password is read as a working one.
fn is_valid(body: &Value) -> bool {
    body["valid"].as_bool().unwrap_or(false)
}

/// Components are reported as `projectKey:path/to/file`.
fn strip_component(component: &str, project_key: &str) -> String {
    component
        .strip_prefix(&format!("{project_key}:"))
        .unwrap_or(component)
        .to_string()
}

/// The scanner records the queued task in `report-task.txt`.
fn parse_task_id(out_dir: &Path) -> Option<String> {
    let path = out_dir.join(".scannerwork").join("report-task.txt");
    let text = std::fs::read_to_string(path).ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix("ceTaskId=").map(|v| v.trim().to_string()))
}

fn random_password() -> String {
    // Not a secret-grade generator by itself, but this only guards a local
    // container and is stored in a 0600 file; uuid v4 is 122 bits of entropy.
    format!("Os-{}", &uuid::Uuid::new_v4().simple().to_string()[..20])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn categorizes_by_rule_repository() {
        assert_eq!(categorize("secrets:S6706"), Category::Secret);
        assert_eq!(categorize("docker:S6470"), Category::Misconfig);
        assert_eq!(categorize("python:S4502"), Category::Code);
        assert_eq!(categorize(""), Category::Code);
    }

    #[test]
    fn validate_response_is_read_from_the_body_not_the_status() {
        // SonarQube answers 200 with valid:false for a wrong password. Treating
        // the 200 as success skipped the password change entirely and then
        // authenticated with a password that was never set.
        assert!(is_valid(&serde_json::json!({ "valid": true })));
        assert!(!is_valid(&serde_json::json!({ "valid": false })));
        // Anything unexpected must read as "not authenticated".
        assert!(!is_valid(&serde_json::json!({})));
        assert!(!is_valid(&serde_json::json!({ "valid": "true" })));
        assert!(!is_valid(&Value::Null));
    }

    #[test]
    fn maps_component_to_relative_path() {
        assert_eq!(strip_component("demo:src/a.py", "demo"), "src/a.py");
        assert_eq!(strip_component("src/a.py", "demo"), "src/a.py");
    }

    #[test]
    fn prefers_security_impact_over_legacy_severity() {
        let i: Value = serde_json::from_str(
            r#"{"severity":"MINOR","impacts":[
                 {"softwareQuality":"MAINTAINABILITY","severity":"LOW"},
                 {"softwareQuality":"SECURITY","severity":"HIGH"}]}"#,
        )
        .unwrap();
        assert_eq!(sonar_severity(&i), Severity::High);
    }

    #[test]
    fn falls_back_to_legacy_severity() {
        let i: Value = serde_json::from_str(r#"{"severity":"BLOCKER"}"#).unwrap();
        assert_eq!(sonar_severity(&i), Severity::Critical);
    }

    #[test]
    fn converts_issue_with_text_range() {
        let i: Value = serde_json::from_str(
            r#"{"key":"AY1","rule":"javasecurity:S3649","message":"SQL injection",
                "severity":"BLOCKER","component":"demo:src/Db.java",
                "textRange":{"startLine":17,"endLine":19},"effort":"30min"}"#,
        )
        .unwrap();
        let f = issue_to_finding(&i, "demo", "http://sonar.test");
        assert_eq!(f.file, "src/Db.java");
        assert_eq!(f.line, 17);
        assert_eq!(f.end_line, Some(19));
        assert_eq!(f.severity, Severity::Critical);
        assert!(!f.fingerprint.is_empty());
        // The reviewer should be able to open it in SonarQube directly.
        assert_eq!(
            f.deep_link.as_deref(),
            Some("http://sonar.test/project/issues?id=demo&open=AY1")
        );
    }

    #[test]
    fn urlencodes_the_separators_in_sonar_keys() {
        // Rule keys contain `:` and project keys can contain anything, both of
        // which would otherwise break the query string.
        assert_eq!(urlencode("javasecurity:S3649"), "javasecurity%3AS3649");
        assert_eq!(urlencode("my-project_1.0"), "my-project_1.0");
        assert_eq!(urlencode("a/b c"), "a%2Fb%20c");
    }
}
