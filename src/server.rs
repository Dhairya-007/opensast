//! HTTP API and the embedded dashboard.
//!
//! Security note: `POST /api/scans` takes a filesystem path and mounts it into a
//! container. Anyone who can reach this API can therefore read any file the
//! daemon can read. That is why the server binds to loopback and refuses any
//! other interface unless the operator opts in explicitly.

use axum::{
    extract::{Path as AxPath, Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use include_dir::{include_dir, Dir};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{RwLock, Semaphore};

use crate::config::Config;
use crate::engines;
use crate::model::{EngineId, ScanStatus};
use crate::report;
use crate::scan::{self, ScanRequest};
use crate::sonar::Sonar;
use crate::store::Store;

static WEB: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/web");

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub cfg: Arc<RwLock<Config>>,
    /// Needed to persist the token on sign-in.
    pub state_dir: PathBuf,
    /// Scans are heavy; queue rather than thrash the machine.
    pub slots: Arc<Semaphore>,
    /// Every `/api/` request must present this, as the session cookie or a
    /// bearer token. See `require_token`.
    pub token: Arc<str>,
}

/// The cookie the dashboard holds once it has presented the token.
pub const SESSION_COOKIE: &str = "opensast_session";

/// Generates an access token: 256 bits from two v4 UUIDs' random bits.
pub fn new_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Equal-length comparison that does not stop at the first differing byte,
/// so response timing says nothing about how much of a guess was right.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// The token a request presents, from `Authorization: Bearer` or the cookie.
fn presented(headers: &axum::http::HeaderMap) -> Option<String> {
    if let Some(v) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        return Some(v.trim().to_string());
    }
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == SESSION_COOKIE)
        .map(|(_, v)| v.to_string())
}

/// Gates the API on the access token.
///
/// The scan endpoint mounts any host path it is given into a container, so
/// "only reachable on loopback" was never enough: any web page the user
/// visits can send requests to 127.0.0.1, and a DNS-rebinding page can read
/// the answers. A token the page cannot know closes both. The cookie is
/// `SameSite=Strict`, so another site's form cannot ride on it either.
///
/// Open without a token: the dashboard's own files, which are public in the
/// binary anyway; `/api/health`, for the container healthcheck; and
/// `/api/session`, which is where the token is presented.
async fn require_token(
    State(st): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = req.uri().path();
    let open = !path.starts_with("/api/") || path == "/api/health" || path == "/api/session";
    if open || presented(req.headers()).is_some_and(|t| same(&t, &st.token)) {
        return next.run(req).await;
    }
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "error": "this dashboard needs its access token: open the link `opensast serve` printed"
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct SessionBody {
    token: String,
}

/// Trades the token for a session cookie, so the dashboard's plain links —
/// report downloads — carry it without the token ever sitting in a URL.
async fn open_session(State(st): State<AppState>, Json(body): Json<SessionBody>) -> Response {
    if !same(body.token.trim(), &st.token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "that is not this dashboard's access token" })),
        )
            .into_response();
    }
    (
        StatusCode::NO_CONTENT,
        [(
            axum::http::header::SET_COOKIE,
            format!(
                "{SESSION_COOKIE}={}; HttpOnly; SameSite=Strict; Path=/",
                st.token
            ),
        )],
    )
        .into_response()
}

/// Converts anyhow errors into JSON the dashboard can display.
pub struct AppError(anyhow::Error);

impl From<anyhow::Error> for AppError {
    fn from(e: anyhow::Error) -> Self {
        AppError(e)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        tracing::error!("request failed: {:#}", self.0);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("{:#}", self.0) })),
        )
            .into_response()
    }
}

type ApiResult<T> = std::result::Result<T, AppError>;

pub fn router(state: AppState) -> Router {
    routes()
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_token,
        ))
        .with_state(state)
}

/// The route table on its own, without state.
///
/// Split out so a test can build it: axum parses every path when the route is registered and
/// panics on a malformed one, which no amount of compiling will catch.
fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/session", post(open_session))
        .route("/api/engines", get(list_engines))
        .route("/api/stack", get(stack_status))
        .route("/api/auth", get(auth_status).post(sign_in).delete(sign_out))
        .route("/api/projects", get(list_projects))
        .route("/api/projects/{key}/path", post(set_project_path))
        .route("/api/projects/{key}/scan", post(scan_project))
        .route("/api/projects/{key}/trend", get(project_trend))
        .route("/api/codebases", post(add_codebase))
        .route("/api/images", get(list_images).post(pull_images))
        .route("/api/languages", get(list_languages))
        .route("/api/scans", get(list_scans).post(create_scan))
        .route("/api/scans/{id}", get(get_scan).delete(delete_scan))
        .route("/api/scans/{id}/findings", get(get_findings))
        .route("/api/scans/{id}/logs", get(get_logs))
        .route("/api/scans/{id}/file", get(get_source))
        .route("/api/scans/{id}/report.sarif", get(get_sarif))
        .route("/api/scans/{id}/report.html", get(get_html))
        .route("/", get(index))
        .route("/{*path}", get(asset))
        .layer(tower_http::trace::TraceLayer::new_for_http())
}

pub async fn serve(state: AppState, addr: SocketAddr) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("dashboard on http://{addr}");
    axum::serve(listener, router(state)).await?;
    Ok(())
}

// ------------------------------------------------------------- dashboard ---

async fn index() -> impl IntoResponse {
    match WEB.get_file("index.html") {
        Some(f) => Html(f.contents_utf8().unwrap_or_default().to_string()).into_response(),
        None => (StatusCode::NOT_FOUND, "dashboard assets missing").into_response(),
    }
}

async fn asset(AxPath(path): AxPath<String>) -> Response {
    // include_dir only exposes files baked in at build time, so a traversal
    // attempt simply misses.
    match WEB.get_file(path.trim_start_matches('/')) {
        Some(f) => {
            let mime = mime_guess::from_path(f.path()).first_or_octet_stream();
            (
                [(header::CONTENT_TYPE, mime.as_ref().to_string())],
                f.contents().to_vec(),
            )
                .into_response()
        }
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

// ------------------------------------------------------------------- API ---

async fn health() -> impl IntoResponse {
    Json(json!({ "ok": true, "version": env!("CARGO_PKG_VERSION") }))
}

async fn list_engines(State(st): State<AppState>) -> impl IntoResponse {
    let cfg = st.cfg.read().await;
    let enabled: Vec<String> = cfg.engines.clone();
    let all: Vec<_> = EngineId::all()
        .into_iter()
        .map(|id| {
            let purpose = match id {
                EngineId::Sonar => {
                    "SonarQube Community Edition: bugs, vulnerabilities and security hotspots."
                }
                other => engines::engine(other).purpose(),
            };
            json!({
                "id": id.as_str(),
                "purpose": purpose,
                "enabled": enabled.iter().any(|e| e == id.as_str()),
            })
        })
        .collect();
    Json(json!({ "engines": all }))
}

async fn stack_status(State(st): State<AppState>) -> impl IntoResponse {
    let cfg = st.cfg.read().await.clone();
    let sonar = Sonar::new(&cfg);
    let status = sonar.status().await.unwrap_or_else(|_| "DOWN".into());
    Json(json!({
        "sonar_url": cfg.sonar_url,
        "sonar_status": status,
        "provisioned": cfg.sonar_token.is_some(),
        "gate": cfg.gate,
    }))
}

// -------------------------------------------------------------- sign-in ---

/// Never returns the token itself: it is write-only from the browser's point of
/// view. Anyone who can read it back could analyze or alter SonarQube directly.
async fn auth_status(State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let cfg = st.cfg.read().await.clone();
    let sonar = Sonar::new(&cfg);
    let (signed_in, user, error) = match cfg.sonar_token {
        None => (false, None, None),
        Some(_) => match sonar.current_user().await {
            Ok(u) => (true, Some(u), None),
            Err(e) => (false, None, Some(format!("{e}"))),
        },
    };
    Ok(Json(json!({
        "signed_in": signed_in,
        "user": user,
        "error": error,
        "sonar_url": cfg.sonar_url,
    })))
}

#[derive(Deserialize)]
struct SignIn {
    token: String,
    /// Lets someone point at an existing SonarQube rather than the bundled one.
    #[serde(default)]
    url: Option<String>,
}

async fn sign_in(
    State(st): State<AppState>,
    Json(body): Json<SignIn>,
) -> ApiResult<impl IntoResponse> {
    let token = body.token.trim().to_string();
    if token.is_empty() {
        return Err(anyhow::anyhow!("no token given").into());
    }

    let current_url = st.cfg.read().await.sonar_url.clone();
    let url = body
        .url
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .filter(|u| !u.is_empty())
        .unwrap_or(current_url);

    // Verify before storing, so a typo cannot lock the dashboard out of a
    // working instance.
    let probe = Sonar::with(&url, Some(token.clone()));
    let user = probe.current_user().await?;

    {
        let mut cfg = st.cfg.write().await;
        cfg.sonar_url = url.clone();
        cfg.sonar_token = Some(token);
        // A user-supplied token is not the generated admin one; forget the
        // password we no longer own.
        cfg.save(&st.state_dir)?;
    }

    Ok(Json(
        json!({ "signed_in": true, "user": user, "sonar_url": url }),
    ))
}

async fn sign_out(State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let mut cfg = st.cfg.write().await;
    cfg.sonar_token = None;
    cfg.save(&st.state_dir)?;
    Ok(Json(json!({ "signed_in": false })))
}

// ------------------------------------------------------------- projects ---

async fn list_projects(State(st): State<AppState>) -> ApiResult<Response> {
    let cfg = st.cfg.read().await.clone();
    if cfg.sonar_token.is_none() {
        return Ok((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "not signed in to SonarQube" })),
        )
            .into_response());
    }

    let sonar = Sonar::new(&cfg);
    let projects = sonar.projects().await?;
    let bindings = st.store.project_paths().await?;

    let mut out = Vec::with_capacity(projects.len());
    for p in projects {
        // SonarQube's own numbers, plus OpenSAST's last run of the same project.
        let measures = sonar.measures(&p.key).await;
        let gate = sonar.quality_gate(&p.key).await;
        let path = bindings.get(&p.key).cloned();
        let last = st.store.latest_scan_for(&p.name).await?;

        out.push(json!({
            "key": p.key,
            "name": p.name,
            "dashboard_url": sonar.dashboard_url(&p.key),
            "last_analysis": p.last_analysis,
            "visibility": p.visibility,
            "sonar_gate": gate,
            "measures": measures,
            // Without a path OpenSAST cannot re-scan: SonarQube does not store
            // the source, only the results.
            "path": path,
            "scannable": path.is_some(),
            "last_opensast_scan": last,
        }));
    }
    Ok(Json(json!({ "projects": out, "sonar_url": cfg.sonar_url })).into_response())
}

#[derive(Deserialize)]
struct SetPath {
    path: String,
}

async fn set_project_path(
    State(st): State<AppState>,
    AxPath(key): AxPath<String>,
    Json(body): Json<SetPath>,
) -> ApiResult<impl IntoResponse> {
    let raw = body.path.trim();
    if raw.is_empty() {
        st.store.forget_project_path(&key).await?;
        return Ok(Json(json!({ "path": null })));
    }
    let path = PathBuf::from(shellexpand_tilde(raw));
    let canonical = path
        .canonicalize()
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
    if !canonical.is_dir() {
        return Err(anyhow::anyhow!("{} is not a directory", canonical.display()).into());
    }
    let shown = canonical.display().to_string();
    st.store.set_project_path(&key, &shown).await?;
    Ok(Json(json!({ "path": shown })))
}

#[derive(Deserialize)]
struct RescanBody {
    #[serde(default)]
    engines: Option<Vec<String>>,
}

/// Re-scans a SonarQube project using its bound path. The scan is recorded under
/// the project's SonarQube name so its history lines up in both tools.
async fn scan_project(
    State(st): State<AppState>,
    AxPath(key): AxPath<String>,
    body: Option<Json<RescanBody>>,
) -> ApiResult<Response> {
    let Some(path) = st.store.project_path(&key).await? else {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "no source path is set for `{key}`. SonarQube stores analysis results, not \
                     code, so OpenSAST needs to be told where this project's source lives."
                )
            })),
        )
            .into_response());
    };

    let canonical = PathBuf::from(&path)
        .canonicalize()
        .map_err(|e| anyhow::anyhow!("the stored path {path} is no longer readable: {e}"))?;

    let cfg = st.cfg.read().await.clone();
    let requested = body
        .and_then(|b| b.0.engines)
        .unwrap_or_else(|| cfg.engines.clone());
    let engine_ids: Vec<EngineId> = requested
        .iter()
        .filter_map(|e| EngineId::parse(e))
        .collect();
    if engine_ids.is_empty() {
        return Err(anyhow::anyhow!("no valid engines selected").into());
    }

    let req = ScanRequest {
        project: key.clone(),
        path: canonical,
        engines: engine_ids,
        baseline: None,
        image: None,
    };
    let record = scan::new_scan(&req);
    let id = record.id.clone();
    st.store.create_scan(&record).await?;
    spawn_scan(st, req, id.clone());

    Ok((StatusCode::ACCEPTED, Json(Created { id })).into_response())
}

// ------------------------------------------------------------ codebases ---

#[derive(Deserialize)]
struct AddCodebase {
    /// A git URL to clone, or a path already on this machine. Exactly one.
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    project: Option<String>,
    /// Start scanning as soon as it is ready.
    #[serde(default)]
    scan: bool,
}

/// Registers a codebase: clones it if given a URL, binds it to a SonarQube
/// project key, and optionally starts the first scan.
async fn add_codebase(
    State(st): State<AppState>,
    Json(body): Json<AddCodebase>,
) -> ApiResult<Response> {
    let (source, derived_name) = match (&body.url, &body.path) {
        (Some(url), None) if !url.trim().is_empty() => {
            let url = url.trim().to_string();
            crate::vcs::validate_url(&url)?;
            let name = crate::vcs::repo_name(&url);
            // Cloning takes long enough that doing it inline would time the
            // request out, so it runs as part of the scan job instead.
            (CodebaseSource::Clone(url), name)
        }
        (None, Some(path)) if !path.trim().is_empty() => {
            let p = PathBuf::from(shellexpand_tilde(path.trim()));
            let canonical = p
                .canonicalize()
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", p.display()))?;
            if !canonical.is_dir() {
                return Err(anyhow::anyhow!("{} is not a directory", canonical.display()).into());
            }
            let name = canonical
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "project".into());
            (CodebaseSource::Local(canonical), name)
        }
        _ => {
            return Err(anyhow::anyhow!("give either a repository URL or a local path").into());
        }
    };

    let project = body
        .project
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .unwrap_or(derived_name);
    let key = scan::project_key(&project);

    match source {
        CodebaseSource::Local(path) => {
            let shown = path.display().to_string();
            st.store.set_project_path(&key, &shown).await?;
            let scan_id = if body.scan {
                Some(start_scan_for(&st, &key, path).await?)
            } else {
                None
            };
            Ok(Json(json!({
                "key": key,
                "project": project,
                "path": shown,
                "scan_id": scan_id,
            }))
            .into_response())
        }
        CodebaseSource::Clone(url) => {
            // Record the scan up front so the browser gets an id and can follow
            // the clone in the same log stream as the analysis.
            let repos = st.state_dir.join("repos");
            let cfg = st.cfg.read().await.clone();
            let engine_ids: Vec<EngineId> = cfg
                .engines
                .iter()
                .filter_map(|e| EngineId::parse(e))
                .collect();

            let placeholder = ScanRequest {
                project: key.clone(),
                path: st.state_dir.clone(),
                engines: engine_ids.clone(),
                baseline: None,
                image: None,
            };
            let record = scan::new_scan(&placeholder);
            let scan_id = record.id.clone();
            st.store.create_scan(&record).await?;
            st.store
                .append_log(&scan_id, &format!("queued clone of {url}"))
                .await?;

            let bg = st.clone();
            let bg_id = scan_id.clone();
            let bg_key = key.clone();
            tokio::spawn(async move {
                let _permit = match bg.slots.clone().acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => return,
                };
                let log_store = bg.store.clone();
                let log_id = bg_id.clone();
                let logger = move |m: &str| {
                    let s = log_store.clone();
                    let i = log_id.clone();
                    let m = m.to_string();
                    tokio::spawn(async move {
                        let _ = s.append_log(&i, &m).await;
                    });
                };

                let dest = match crate::vcs::clone_or_update(&url, &repos, logger).await {
                    Ok(d) => d,
                    Err(e) => {
                        let _ = bg.store.append_log(&bg_id, &format!("{e:#}")).await;
                        let _ = bg
                            .store
                            .set_status(&bg_id, ScanStatus::Error, Some(&format!("{e:#}")))
                            .await;
                        return;
                    }
                };

                let shown = dest.display().to_string();
                let _ = bg.store.set_project_path(&bg_key, &shown).await;
                // Correct the placeholder the scan was created with. The file
                // endpoint reads relative to this, so until it is set the
                // state directory — which holds the SonarQube token — is what
                // gets served.
                let _ = bg.store.set_scan_path(&bg_id, &shown).await;

                // Only now does the repository's `.opensast.toml` exist to read.
                let base = bg.cfg.read().await.clone();
                let cfg = match crate::repo_config::effective(&base, &dest) {
                    Ok((cfg, _)) => cfg,
                    Err(e) => {
                        let _ = bg.store.append_log(&bg_id, &format!("{e:#}")).await;
                        let _ = bg
                            .store
                            .set_status(&bg_id, ScanStatus::Error, Some(&format!("{e:#}")))
                            .await;
                        return;
                    }
                };
                let repo_engines: Vec<EngineId> = cfg
                    .engines
                    .iter()
                    .filter_map(|e| EngineId::parse(e))
                    .collect();
                let engine_ids = if repo_engines != engine_ids {
                    let _ = bg.store.set_engines(&bg_id, &repo_engines).await;
                    repo_engines
                } else {
                    engine_ids
                };

                let req = ScanRequest {
                    project: bg_key,
                    path: dest,
                    engines: engine_ids,
                    baseline: None,
                    image: None,
                };
                if let Err(e) = scan::run(&bg.store, &cfg, req, &bg_id).await {
                    let _ = bg
                        .store
                        .append_log(&bg_id, &format!("scan failed: {e:#}"))
                        .await;
                    let _ = bg
                        .store
                        .set_status(&bg_id, ScanStatus::Error, Some(&format!("{e:#}")))
                        .await;
                }
            });

            Ok((
                StatusCode::ACCEPTED,
                Json(
                    json!({ "key": key, "project": project, "scan_id": scan_id, "cloning": true }),
                ),
            )
                .into_response())
        }
    }
}

enum CodebaseSource {
    Local(PathBuf),
    Clone(String),
}

async fn start_scan_for(st: &AppState, key: &str, path: PathBuf) -> anyhow::Result<String> {
    let cfg = st.cfg.read().await.clone();
    let engine_ids: Vec<EngineId> = cfg
        .engines
        .iter()
        .filter_map(|e| EngineId::parse(e))
        .collect();
    let req = ScanRequest {
        project: key.to_string(),
        path,
        engines: engine_ids,
        baseline: None,
        image: None,
    };
    let record = scan::new_scan(&req);
    let id = record.id.clone();
    st.store.create_scan(&record).await?;
    spawn_scan(st.clone(), req, id.clone());
    Ok(id)
}

// --------------------------------------------------------------- images ---

/// Which analyzer images are already on this machine. A first scan otherwise
/// pulls about a gigabyte with no explanation for the wait.
async fn list_images(State(st): State<AppState>) -> impl IntoResponse {
    let cfg = st.cfg.read().await.clone();
    let mut out = vec![];
    for (engine, image) in images_of(&cfg) {
        out.push(json!({
            "engine": engine,
            "image": image.clone(),
            "present": crate::docker::image_present(&image).await,
        }));
    }
    Json(json!({ "images": out }))
}

async fn pull_images(State(st): State<AppState>) -> ApiResult<impl IntoResponse> {
    let cfg = st.cfg.read().await.clone();
    crate::docker::daemon_ready().await?;

    let mut pulled = vec![];
    let mut failed = vec![];
    for (engine, image) in images_of(&cfg) {
        match crate::docker::pull(&image).await {
            Ok(()) => pulled.push(json!({ "engine": engine, "image": image })),
            Err(e) => {
                failed.push(json!({ "engine": engine, "image": image, "error": format!("{e}") }))
            }
        }
    }
    Ok(Json(json!({ "pulled": pulled, "failed": failed })))
}

/// What OpenSAST can say about each language, so the dashboard can warn before
/// someone reads a thin result as a clean one.
async fn list_languages() -> impl IntoResponse {
    let rows: Vec<_> = crate::coverage::table()
        .into_iter()
        .map(|c| {
            json!({
                "language": c.language,
                "sonar": c.sonar.as_str(),
                "semgrep": c.semgrep.as_str(),
                "caveat": c.caveat,
            })
        })
        .collect();
    Json(json!({
        "languages": rows,
        "always": crate::coverage::always_covered()
            .iter()
            .map(|e| e.as_str())
            .collect::<Vec<_>>(),
    }))
}

fn images_of(cfg: &Config) -> Vec<(&'static str, String)> {
    vec![
        ("sonar", cfg.images.sonar_scanner.clone()),
        ("semgrep", cfg.images.semgrep.clone()),
        ("gitleaks", cfg.images.gitleaks.clone()),
        ("trivy", cfg.images.trivy.clone()),
    ]
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default = "default_limit")]
    limit: u32,
}

fn default_limit() -> u32 {
    50
}

async fn list_scans(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> ApiResult<impl IntoResponse> {
    let scans = st.store.scans(q.limit.clamp(1, 500)).await?;
    Ok(Json(json!({ "scans": scans })))
}

#[derive(Deserialize)]
struct CreateScan {
    path: String,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    engines: Option<Vec<String>>,
}

#[derive(Serialize)]
struct Created {
    id: String,
}

async fn create_scan(
    State(st): State<AppState>,
    Json(body): Json<CreateScan>,
) -> ApiResult<impl IntoResponse> {
    let path = PathBuf::from(shellexpand_tilde(&body.path));
    let canonical = path
        .canonicalize()
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
    if !canonical.is_dir() {
        return Err(anyhow::anyhow!("{} is not a directory", canonical.display()).into());
    }

    // Read here as well as in the scan itself, so a broken `.opensast.toml` is
    // a 400 the form can show rather than a scan that dies in the background.
    let base = st.cfg.read().await.clone();
    let (cfg, _) = crate::repo_config::effective(&base, &canonical)?;
    let project = body.project.unwrap_or_else(|| {
        canonical
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "project".into())
    });
    let requested = body.engines.unwrap_or_else(|| cfg.engines.clone());
    let engine_ids: Vec<EngineId> = requested
        .iter()
        .filter_map(|e| EngineId::parse(e))
        .collect();
    if engine_ids.is_empty() {
        return Err(anyhow::anyhow!("no valid engines selected").into());
    }

    let req = ScanRequest {
        project,
        path: canonical,
        engines: engine_ids,
        baseline: None,
        image: None,
    };
    let record = scan::new_scan(&req);
    let id = record.id.clone();
    st.store.create_scan(&record).await?;

    spawn_scan(st, req, id.clone());

    Ok((StatusCode::ACCEPTED, Json(Created { id })))
}

/// Runs a scan in the background so the dashboard gets an id immediately and can
/// start streaming logs.
fn spawn_scan(st: AppState, req: ScanRequest, id: String) {
    tokio::spawn(async move {
        let _permit = match st.slots.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => return,
        };
        let base = st.cfg.read().await.clone();
        let result = match crate::repo_config::effective(&base, &req.path) {
            Ok((cfg, _)) => scan::run(&st.store, &cfg, req, &id).await.map(|_| ()),
            Err(e) => Err(e),
        };
        if let Err(e) = result {
            let _ = st
                .store
                .append_log(&id, &format!("scan failed: {e:#}"))
                .await;
            let _ = st
                .store
                .set_status(&id, ScanStatus::Error, Some(&format!("{e:#}")))
                .await;
        }
    });
}

async fn get_scan(State(st): State<AppState>, AxPath(id): AxPath<String>) -> ApiResult<Response> {
    match st.store.scan(&id).await? {
        Some(s) => Ok(Json(s).into_response()),
        None => Ok(not_found()),
    }
}

async fn delete_scan(
    State(st): State<AppState>,
    AxPath(id): AxPath<String>,
) -> ApiResult<impl IntoResponse> {
    st.store.delete_scan(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct FindingQuery {
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    engine: Option<String>,
    #[serde(default)]
    q: Option<String>,
}

async fn get_findings(
    State(st): State<AppState>,
    AxPath(id): AxPath<String>,
    Query(f): Query<FindingQuery>,
) -> ApiResult<Response> {
    let Some(scan) = st.store.scan(&id).await? else {
        return Ok(not_found());
    };
    let mut findings = st.store.findings(&id).await?;

    if let Some(sev) = f
        .severity
        .as_deref()
        .filter(|s| !s.is_empty() && *s != "all")
    {
        let want = crate::model::Severity::parse(sev);
        findings.retain(|x| x.severity == want);
    }
    if let Some(engine) = f.engine.as_deref().filter(|s| !s.is_empty() && *s != "all") {
        findings.retain(|x| {
            x.engine.as_str() == engine || x.also_reported_by.iter().any(|e| e.as_str() == engine)
        });
    }
    if let Some(term) = f.q.as_deref().filter(|s| !s.trim().is_empty()) {
        let t = term.to_lowercase();
        findings.retain(|x| {
            x.title.to_lowercase().contains(&t)
                || x.file.to_lowercase().contains(&t)
                || x.rule_id.to_lowercase().contains(&t)
        });
    }

    // Flag what this scan introduced relative to earlier runs of the project,
    // which is what a reviewer actually has to act on.
    let known = st.store.known_fingerprints(&scan.project, &id).await?;
    let enriched: Vec<_> = findings
        .iter()
        .map(|x| {
            let mut v = serde_json::to_value(x).unwrap_or(json!({}));
            v["is_new"] = json!(!known.contains(&x.fingerprint));
            v
        })
        .collect();

    Ok(Json(json!({ "scan": scan, "findings": enriched })).into_response())
}

async fn project_trend(
    State(st): State<AppState>,
    AxPath(key): AxPath<String>,
) -> ApiResult<impl IntoResponse> {
    let points = st.store.trend(&key).await?;
    let fix = st.store.fix_stats(&key).await?;
    Ok(Json(json!({ "points": points, "fix": fix })))
}

#[derive(Deserialize)]
struct FileQuery {
    path: String,
}

/// Serves a source file from the scanned tree so the viewer can show a finding
/// in context. The path is resolved against the scan's own root and refused if
/// it escapes it — see `source::resolve`.
async fn get_source(
    State(st): State<AppState>,
    AxPath(id): AxPath<String>,
    Query(q): Query<FileQuery>,
) -> ApiResult<Response> {
    let Some(scan) = st.store.scan(&id).await? else {
        return Ok(not_found());
    };
    // Belt and braces: whatever a scan row claims, the state directory holds
    // the SonarQube token and admin password and is never a source tree.
    let root = std::path::Path::new(&scan.path);
    // Note the direction: a root *inside* the state directory is fine, because
    // cloned repositories live in state_dir/repos/<name>. What must be refused
    // is a root that IS the state directory, or one that contains it, since
    // either exposes config.json and the database.
    if let (Ok(root_real), Ok(state_real)) = (root.canonicalize(), st.state_dir.canonicalize()) {
        if state_real.starts_with(&root_real) {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "this scan has no source tree to read from yet"
                })),
            )
                .into_response());
        }
    }

    match crate::source::read(root, &q.path) {
        Ok(f) => Ok(Json(json!({
            "path": f.path,
            "lines": f.lines,
            "truncated": f.truncated,
        }))
        .into_response()),
        // A missing or unreadable file is an ordinary outcome here (the tree may
        // have moved since the scan), not a server fault.
        Err(e) => Ok((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("{e}") })),
        )
            .into_response()),
    }
}

#[derive(Deserialize)]
struct LogQuery {
    #[serde(default)]
    after: i64,
}

async fn get_logs(
    State(st): State<AppState>,
    AxPath(id): AxPath<String>,
    Query(q): Query<LogQuery>,
) -> ApiResult<impl IntoResponse> {
    let rows = st.store.logs(&id, q.after).await?;
    let cursor = rows.last().map(|r| r.0).unwrap_or(q.after);
    let lines: Vec<_> = rows
        .into_iter()
        .map(|(_, at, line)| json!({ "at": at, "line": line }))
        .collect();
    Ok(Json(json!({ "cursor": cursor, "lines": lines })))
}

async fn get_sarif(State(st): State<AppState>, AxPath(id): AxPath<String>) -> ApiResult<Response> {
    let Some(scan) = st.store.scan(&id).await? else {
        return Ok(not_found());
    };
    let findings = st.store.findings(&id).await?;
    let body = report::sarif(&scan, &findings);
    Ok((
        [(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"opensast-{id}.sarif\""),
        )],
        Json(body),
    )
        .into_response())
}

async fn get_html(State(st): State<AppState>, AxPath(id): AxPath<String>) -> ApiResult<Response> {
    let Some(scan) = st.store.scan(&id).await? else {
        return Ok(not_found());
    };
    let findings = st.store.findings(&id).await?;
    Ok(Html(report::html(&scan, &findings)).into_response())
}

fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "no such scan" })),
    )
        .into_response()
}

/// Expands a leading `~` so paths typed into the dashboard behave as expected.
fn shellexpand_tilde(path: &str) -> String {
    match path.strip_prefix("~/") {
        Some(rest) => match std::env::var("HOME") {
            Ok(home) => format!("{home}/{rest}"),
            Err(_) => path.to_string(),
        },
        None => path.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real server on an ephemeral port, so the gate is tested as a browser
    /// and a script meet it rather than as a function call.
    async fn running(token: &str) -> (String, tokio::task::JoinHandle<()>) {
        let dir = std::env::temp_dir().join(format!(
            "opensast-auth-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let state = AppState {
            store: Store::open(&dir).unwrap(),
            cfg: Arc::new(RwLock::new(Config::default())),
            state_dir: dir,
            slots: Arc::new(Semaphore::new(1)),
            token: token.into(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let h = tokio::spawn(async move {
            axum::serve(listener, router(state)).await.unwrap();
        });
        (base, h)
    }

    #[tokio::test]
    async fn the_api_wants_the_token_and_the_page_does_not() {
        let (base, h) = running("s3cret-token").await;
        let c = reqwest::Client::new();
        let get = |p: &str| c.get(format!("{base}{p}"));

        // A page on another site can reach loopback; it cannot know this.
        assert_eq!(get("/api/scans").send().await.unwrap().status(), 401);
        assert_eq!(
            get("/api/scans/x/file?path=/etc/passwd")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            get("/api/scans")
                .bearer_auth("wrong")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            get("/api/scans")
                .bearer_auth("s3cret-token")
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        // The dashboard's files and the healthcheck stay open.
        assert_eq!(get("/").send().await.unwrap().status(), 200);
        assert_eq!(get("/app.js").send().await.unwrap().status(), 200);
        assert_eq!(get("/api/health").send().await.unwrap().status(), 200);
        h.abort();
    }

    #[tokio::test]
    async fn presenting_the_token_once_yields_a_strict_cookie() {
        let (base, h) = running("s3cret-token").await;
        let c = reqwest::Client::new();
        let wrong = c
            .post(format!("{base}/api/session"))
            .json(&json!({ "token": "guess" }))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong.status(), 401);
        assert!(wrong.headers().get("set-cookie").is_none());

        let ok = c
            .post(format!("{base}/api/session"))
            .json(&json!({ "token": "s3cret-token" }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), 204);
        let cookie = ok.headers()["set-cookie"].to_str().unwrap().to_string();
        assert!(
            cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"),
            "{cookie}"
        );

        let pair = cookie.split(';').next().unwrap().to_string();
        let with = c
            .get(format!("{base}/api/scans"))
            .header("cookie", format!("theme=dark; {pair}"))
            .send()
            .await
            .unwrap();
        assert_eq!(with.status(), 200);
        h.abort();
    }

    #[test]
    fn tokens_are_long_and_unalike() {
        let (a, b) = (new_token(), new_token());
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert!(same(&a, &a.clone()) && !same(&a, &b) && !same(&a, &a[..63]));
    }

    #[test]
    fn tilde_expands_against_home() {
        std::env::set_var("HOME", "/home/x");
        assert_eq!(shellexpand_tilde("~/code"), "/home/x/code");
        assert_eq!(shellexpand_tilde("/abs/code"), "/abs/code");
        assert_eq!(shellexpand_tilde("rel"), "rel");
    }

    #[test]
    fn every_route_path_is_valid() {
        // axum panics at registration on a bad path, so building the table is the assertion.
        // Without this, the 0.7 to 0.8 upgrade compiled and tested green and then panicked on
        // the first `opensast serve`, because 0.8 renamed `:id` to `{id}`.
        let _ = routes();
    }

    /// Every interactive control in the dashboard must be reachable from the
    /// script, because nothing else in this repository can tell when one is not.
    ///
    /// `Add codebase` shipped in 0.1.0 as valid markup over a working
    /// `/api/codebases` endpoint with no JavaScript between them. `cargo test`
    /// passed, every analyzer passed, and the button did nothing for three
    /// releases until somebody clicked it. The sibling control on the welcome
    /// page *was* wired, which hid it: that page only appears while no scans
    /// exist, so the working entry point vanishes exactly when you start using
    /// the tool.
    ///
    /// Crude on purpose — a literal id search, no parsing. It cannot prove a
    /// handler does the right thing, only that one plausibly exists.
    #[test]
    fn every_interactive_control_is_referenced_by_the_script() {
        let html = WEB
            .get_file("index.html")
            .and_then(|f| f.contents_utf8())
            .expect("index.html is embedded");
        let js = WEB
            .get_file("app.js")
            .and_then(|f| f.contents_utf8())
            .expect("app.js is embedded");

        let code = strip_comments(js);
        let mut unwired = vec![];
        for (idx, _) in html
            .match_indices("<button")
            .chain(html.match_indices("<form"))
        {
            let tag = &html[idx..html[idx..].find('>').map_or(html.len(), |e| idx + e + 1)];
            let Some(id) = attr(tag, "id") else { continue };
            // A control can be driven by a delegated listener on its data
            // attribute rather than by id, which is how the tabs and the theme
            // picker work.
            let by_data = attr(tag, "data-mode").is_some()
                || attr(tag, "data-tab").is_some()
                || attr(tag, "data-theme-set").is_some();
            // Quoted forms only, and against the script with its comments
            // stripped. The first version of this check accepted a bare
            // `#btn-add`, and then passed because the comment explaining the
            // bug mentioned the id — the guard was satisfied by prose.
            let referenced = code.contains(&format!("'{id}'"))
                || code.contains(&format!("\"{id}\""))
                || code.contains(&format!("`{id}`"));
            if !referenced && !by_data {
                unwired.push(id);
            }
        }
        assert!(
            unwired.is_empty(),
            "these controls exist in index.html with no handler in app.js: {unwired:?}"
        );
    }

    /// Drops `//` and block comments so prose about an id cannot stand in for
    /// a handler. Good enough for this check: it does not try to understand
    /// strings containing comment markers.
    fn strip_comments(js: &str) -> String {
        let mut out = String::with_capacity(js.len());
        let b = js.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            } else if b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(b.len());
            } else {
                out.push(b[i] as char);
                i += 1;
            }
        }
        out
    }

    /// Minimal attribute read: enough for the wiring check, not a parser.
    fn attr(tag: &str, name: &str) -> Option<String> {
        let pat = format!("{name}=\"");
        let start = tag.find(&pat)? + pat.len();
        let end = tag[start..].find('"')? + start;
        Some(tag[start..end].to_string())
    }

    #[test]
    fn dashboard_assets_are_embedded() {
        assert!(
            WEB.get_file("index.html").is_some(),
            "web/index.html must be baked into the binary"
        );
    }
}
