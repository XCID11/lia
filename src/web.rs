use std::{fs::File, io::Read, path::PathBuf, sync::Arc};

use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{Path, Query, Request, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{self, CONTENT_TYPE},
        uri::Authority,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::Semaphore, task::spawn_blocking};

const INDEX: &str = include_str!("../web/index.html");
const STYLE: &str = include_str!("../web/style.css");
const SCRIPT: &str = include_str!("../web/app.js");
const GRAPH_STYLE: &str = include_str!("../web/graph.css");
const GRAPH_SCRIPT: &str = include_str!("../web/graph.js");

pub type LogReader = Arc<dyn Fn(&str, &WebQuery) -> Result<Value> + Send + Sync>;
pub type CancelScan = Arc<dyn Fn() + Send + Sync>;

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct WebQuery {
    pub q: Option<String>,
    pub source: Option<i64>,
    pub id: Option<i64>,
    pub group: Option<String>,
    pub day: Option<chrono::NaiveDate>,
    pub offset: usize,
    pub limit: usize,
    pub timeline: Option<bool>,
    pub after_id: Option<i64>,
    pub snapshot: Option<String>,
}

impl Default for WebQuery {
    fn default() -> Self {
        Self {
            q: None,
            source: None,
            id: None,
            group: None,
            day: None,
            offset: 0,
            limit: 40,
            timeline: None,
            after_id: None,
            snapshot: None,
        }
    }
}

#[derive(Clone)]
struct WebState {
    workspace: PathBuf,
    logs: LogReader,
    log_slot: Arc<Semaphore>,
    evidence_slot: Arc<Semaphore>,
    cancel: Option<CancelScan>,
}

pub async fn serve(
    workspace: PathBuf,
    listener: TcpListener,
    logs: LogReader,
    cancel: Option<CancelScan>,
) -> Result<()> {
    ensure!(
        listener.local_addr()?.ip().is_loopback(),
        "Dashboard requires a loopback listener"
    );
    axum::serve(listener, router(workspace, logs, cancel))
        .await
        .context("Serve dashboard")
}

fn router(workspace: PathBuf, logs: LogReader, cancel: Option<CancelScan>) -> Router {
    Router::new()
        .route(
            "/",
            get(|| async { asset("text/html; charset=utf-8", INDEX) }),
        )
        .route("/favicon.ico", get(|| async { StatusCode::NO_CONTENT }))
        .route(
            "/style.css",
            get(|| async { asset("text/css; charset=utf-8", STYLE) }),
        )
        .route(
            "/app.js",
            get(|| async { asset("text/javascript; charset=utf-8", SCRIPT) }),
        )
        .route(
            "/graph.css",
            get(|| async { asset("text/css; charset=utf-8", GRAPH_STYLE) }),
        )
        .route(
            "/graph.js",
            get(|| async { asset("text/javascript; charset=utf-8", GRAPH_SCRIPT) }),
        )
        .route("/api/state", get(investigation_state))
        .route("/api/findings", get(findings))
        .route("/api/case/{resource}", get(case_page))
        .route("/api/logs/{resource}", get(log_data))
        .route("/api/scan/cancel", post(cancel_scan))
        .layer(middleware::from_fn(local_only))
        .with_state(WebState {
            workspace,
            logs,
            log_slot: Arc::new(Semaphore::new(1)),
            evidence_slot: Arc::new(Semaphore::new(1)),
            cancel,
        })
}

fn asset(content_type: &'static str, content: &'static str) -> impl IntoResponse {
    ([(CONTENT_TYPE, content_type)], content)
}

async fn local_only(request: Request, next: Next) -> Response {
    let local_host = request
        .headers()
        .get(header::HOST)
        .and_then(|header| header.to_str().ok())
        .and_then(|header| header.parse::<Authority>().ok())
        .is_some_and(|authority| matches!(authority.host(), "127.0.0.1" | "[::1]" | "localhost"));
    if !local_host {
        return StatusCode::FORBIDDEN.into_response();
    }

    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; style-src 'self';              connect-src 'self'; img-src 'self'; base-uri 'none';              frame-ancestors 'none'; form-action 'self'",
        ),
    );
    response
}

async fn investigation_state(State(state): State<WebState>) -> Response {
    let result = spawn_blocking(move || {
        let database = state.workspace.join("investigation.sqlite");
        let mut snapshot = crate::state::State::open_read_only(&database)?.dashboard_snapshot()?;
        snapshot["workspace"] = json!(
            state
                .workspace
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("Workspace")
        );
        if let Some(status) = runtime_status(&state.workspace) {
            snapshot["runtime_status"] = json!(status);
            snapshot["can_cancel_scan"] = json!(status == "scanning" && state.cancel.is_some());
        }
        Ok(snapshot)
    })
    .await;
    data_response(result)
}

#[derive(Deserialize)]
struct FindingsQuery {
    id: Option<i64>,
    limit: Option<usize>,
    offset: Option<usize>,
    before: Option<i64>,
}

async fn findings(State(state): State<WebState>, Query(query): Query<FindingsQuery>) -> Response {
    let offset = query.offset.unwrap_or_default();
    let limit = query.limit.unwrap_or(40);
    if query
        .id
        .is_some_and(|id| id < 1 || offset > 0 || query.before.is_some())
        || query.before.is_some_and(|id| id < 1 || offset > 0)
        || offset > 1_000_000
        || !(1..=100).contains(&limit)
    {
        return error(StatusCode::BAD_REQUEST, "Invalid finding filters.");
    }
    let result = spawn_blocking(move || {
        let database = state.workspace.join("investigation.sqlite");
        let state = crate::state::State::open_read_only(&database)?;
        if let Some(id) = query.id {
            state.finding_page_by_id(id)
        } else {
            state.findings(None, limit, offset, query.before)
        }
    })
    .await;
    data_response(result)
}

#[derive(Deserialize)]
struct CasePage {
    id: Option<i64>,
    status: Option<String>,
    limit: Option<usize>,
    before: Option<i64>,
}

async fn case_page(
    State(state): State<WebState>,
    Path(resource): Path<String>,
    Query(query): Query<CasePage>,
) -> Response {
    if !matches!(resource.as_str(), "todos" | "todo-history" | "reports") {
        return error(StatusCode::NOT_FOUND, "Unknown case resource.");
    }
    let limit = query.limit.unwrap_or(40);
    if query.id.is_some_and(|id| id < 1)
        || query.before.is_some_and(|id| id < 1)
        || !(1..=100).contains(&limit)
        || query.status.as_deref().is_some_and(|status| {
            resource != "todos"
                || query.id.is_some()
                || !matches!(
                    status,
                    "open" | "pending" | "in_progress" | "completed" | "skipped"
                )
        })
        || (resource == "todo-history" && query.id.is_none())
        || (resource != "todo-history" && query.id.is_some() && query.before.is_some())
    {
        return error(StatusCode::BAD_REQUEST, "Invalid case filters.");
    }

    let result = spawn_blocking(move || {
        let database = state.workspace.join("investigation.sqlite");
        let state = crate::state::State::open_read_only(&database)?;
        match (resource.as_str(), query.id) {
            ("todos", id) => state.todo_page(id, query.status.as_deref(), limit, query.before),
            ("todo-history", Some(id)) => state.todo_history(id, limit, query.before),
            ("reports", Some(id)) => state.report_by_id(id),
            ("reports", None) => state.report_page(limit, query.before),
            _ => unreachable!("case page was validated"),
        }
    })
    .await;
    data_response(result)
}

fn runtime_status(workspace: &std::path::Path) -> Option<&'static str> {
    let path = workspace.join(".lia-web-status");
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let mut status = String::new();
    File::open(path)
        .ok()?
        .take(32)
        .read_to_string(&mut status)
        .ok()?;
    match status.trim() {
        "scanning" => Some("scanning"),
        "ready" => Some("ready"),
        "failed" => Some("failed"),
        "cancelled" => Some("cancelled"),
        "partial" => Some("partial"),
        _ => None,
    }
}

async fn cancel_scan(State(state): State<WebState>, headers: HeaderMap) -> Response {
    // The host has already been checked by local_only. The action header also
    // forces a cross-origin browser request to preflight, which has no CORS grant.
    let origin_ok = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .zip(headers.get(header::ORIGIN))
        .is_some_and(|(host, origin)| origin.as_bytes() == format!("http://{host}").as_bytes());
    if !origin_ok
        || headers
            .get("x-lia-action")
            .is_none_or(|value| value != "cancel-scan")
    {
        return error(
            StatusCode::FORBIDDEN,
            "Scan cancellation requires a same-origin request.",
        );
    }
    let Some(cancel) = state.cancel else {
        return error(StatusCode::CONFLICT, "There is no active scan.");
    };
    let result = spawn_blocking(move || {
        if runtime_status(&state.workspace) != Some("scanning") {
            return false;
        }
        cancel();
        true
    })
    .await;
    match result {
        Ok(true) => StatusCode::ACCEPTED.into_response(),
        Ok(false) => error(StatusCode::CONFLICT, "There is no active scan."),
        Err(_) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not cancel the scan.",
        ),
    }
}

async fn log_data(
    State(state): State<WebState>,
    Path(resource): Path<String>,
    Query(mut query): Query<WebQuery>,
) -> Response {
    if !matches!(
        resource.as_str(),
        "overview" | "inventory" | "sources" | "groups" | "records" | "evidence" | "coverage"
    ) {
        return error(StatusCode::NOT_FOUND, "Unknown data resource.");
    }
    if query.q.as_ref().is_some_and(|q| q.len() > 512)
        || query.source.is_some_and(|id| id < 1)
        || query.id.is_some_and(|id| id < 1)
        || query
            .after_id
            .is_some_and(|id| id < 1 || resource != "records" || query.offset != 0)
        || query
            .snapshot
            .as_ref()
            .is_some_and(|token| resource != "evidence" || token.is_empty() || token.len() > 128)
        || query.group.as_ref().is_some_and(|group| {
            group.len() != 64 || !group.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        || query.offset
            > if resource == "evidence" {
                crate::ingest::MAX_RECORD_BYTES
            } else {
                1_000_000
            }
        || (resource == "evidence" && query.id.is_none())
    {
        return error(StatusCode::BAD_REQUEST, "Invalid log filters.");
    }
    query.limit = query.limit.clamp(1, 100);

    let lane = if resource == "evidence" {
        state.evidence_slot
    } else {
        state.log_slot
    };
    let Ok(slot) = lane.try_acquire_owned() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Log store is busy. Try again shortly.",
        );
    };
    let result = spawn_blocking(move || {
        let _slot = slot;
        (state.logs)(&resource, &query)
    })
    .await;
    data_response(result)
}

fn data_response(result: std::result::Result<Result<Value>, tokio::task::JoinError>) -> Response {
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(err))
            if err.chain().any(|cause| {
                cause
                    .to_string()
                    .contains(crate::query::CONTENT_UNAVAILABLE)
            }) =>
        {
            error(
                StatusCode::CONFLICT,
                "A source referenced by this search is missing or has changed.",
            )
        }
        Ok(Err(err)) => {
            if let Some(missing) = err.downcast_ref::<crate::state::StateItemNotFound>() {
                return error(StatusCode::NOT_FOUND, &missing.to_string());
            }
            if let Some(evidence) = err.downcast_ref::<crate::runtime::EvidencePageError>() {
                let status = match evidence {
                    crate::runtime::EvidencePageError::SnapshotExpired => StatusCode::CONFLICT,
                    crate::runtime::EvidencePageError::InvalidOffset => StatusCode::BAD_REQUEST,
                };
                return (status, Json(evidence.response())).into_response();
            }
            eprintln!("Dashboard request: {err:#}");
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not load workspace data.",
            )
        }
        Err(err) => {
            eprintln!("Dashboard request task: {err}");
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Workspace request failed.",
            )
        }
    }
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}
