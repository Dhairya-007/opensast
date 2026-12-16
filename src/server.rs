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
use crate::scan::{self, ScanRequest, MAX_CONCURRENT_SCANS};
use crate::sonar::Sonar;
use crate::store::Store;

static WEB: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/web");

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub cfg: Arc<RwLock<Config>>,
    pub state_dir: PathBuf,
    /// Scans are heavy; queue rather than thrash the machine.
    pub slots: Arc<Semaphore>,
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
    Router::new()
        .route("/api/health", get(health))
        .route("/api/engines", get(list_engines))
        .route("/api/stack", get(stack_status))
        .route("/api/scans", get(list_scans).post(create_scan))
        .route("/api/scans/:id", get(get_scan).delete(delete_scan))
        .route("/api/scans/:id/findings", get(get_findings))
        .route("/api/scans/:id/logs", get(get_logs))
        .route("/api/scans/:id/report.sarif", get(get_sarif))
        .route("/api/scans/:id/report.html", get(get_html))
        .route("/", get(index))
        .route("/*path", get(asset))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .with_state(state)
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

    let cfg = st.cfg.read().await.clone();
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
    };
    let record = scan::new_scan(&req);
    let id = record.id.clone();
    st.store.create_scan(&record).await?;

    // Run in the background so the dashboard gets an id immediately and can
    // start streaming logs.
    let bg = st.clone();
    let bg_id = id.clone();
    tokio::spawn(async move {
        let _permit = match bg.slots.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => return,
        };
        let cfg = bg.cfg.read().await.clone();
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

    Ok((StatusCode::ACCEPTED, Json(Created { id })))
}

async fn get_scan(
    State(st): State<AppState>,
    AxPath(id): AxPath<String>,
) -> ApiResult<Response> {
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

    if let Some(sev) = f.severity.as_deref().filter(|s| !s.is_empty() && *s != "all") {
        let want = crate::model::Severity::parse(sev);
        findings.retain(|x| x.severity == want);
    }
    if let Some(engine) = f.engine.as_deref().filter(|s| !s.is_empty() && *s != "all") {
        findings.retain(|x| {
            x.engine.as_str() == engine
                || x.also_reported_by.iter().any(|e| e.as_str() == engine)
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

async fn get_sarif(
    State(st): State<AppState>,
    AxPath(id): AxPath<String>,
) -> ApiResult<Response> {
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

async fn get_html(
    State(st): State<AppState>,
    AxPath(id): AxPath<String>,
) -> ApiResult<Response> {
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

    #[test]
    fn tilde_expands_against_home() {
        std::env::set_var("HOME", "/home/x");
        assert_eq!(shellexpand_tilde("~/code"), "/home/x/code");
        assert_eq!(shellexpand_tilde("/abs/code"), "/abs/code");
        assert_eq!(shellexpand_tilde("rel"), "rel");
    }

    #[test]
    fn dashboard_assets_are_embedded() {
        assert!(WEB.get_file("index.html").is_some(), "web/index.html must be baked into the binary");
    }
}
