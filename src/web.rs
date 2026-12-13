use std::{fs::File, io::Read, path::PathBuf, sync::Arc};

use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, Request, State, rejection::JsonRejection},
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
use tokio::{
    net::TcpListener,
    sync::{Notify, Semaphore},
    task::spawn_blocking,
};

use crate::{query::RecordOrder, web_timeline::TimeBasis};

const INDEX: &str = include_str!("../web/index.html");
const STYLE: &str = include_str!("../web/style.css");
const SCRIPT: &str = include_str!("../web/app.js");
const ICON_SCRIPT: &str = include_str!("../web/icons.js");
const GRAPH_STYLE: &str = include_str!("../web/graph.css");
const GRAPH_SCRIPT: &str = include_str!("../web/graph.js");
const FILES_STYLE: &str = include_str!("../web/files.css");
const FILES_SCRIPT: &str = include_str!("../web/files.js");
const TIMELINE_STYLE: &str = include_str!("../web/timeline.css");
const TIMELINE_SCRIPT: &str = include_str!("../web/timeline.js");
const ACTIVITY_SCRIPT: &str = include_str!("../web/activity.js");
const GROUPS_SCRIPT: &str = include_str!("../web/groups.js");

pub type LogReader = Arc<dyn Fn(&str, &WebQuery) -> Result<Value> + Send + Sync>;

#[derive(Clone)]
pub struct ViewStop {
    interrupt: Arc<dyn Fn() + Send + Sync>,
    notified: Arc<Notify>,
}

impl ViewStop {
    pub fn new(interrupt: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self {
            interrupt,
            notified: Arc::new(Notify::new()),
        }
    }
}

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
    pub(crate) sort: Option<RecordOrder>,
    pub(crate) time_basis: TimeBasis,
    pub after_id: Option<i64>,
    pub snapshot: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub(crate) local_from: Option<String>,
    pub(crate) local_to: Option<String>,
    #[serde(rename = "where")]
    pub predicate: Option<String>,
    pub field: Option<String>,
    pub value_json: Option<String>,
    pub classification: Option<String>,
    pub interval: Option<String>,
    pub within: Option<String>,
    pub fields: Option<String>,
    pub scope_offset: usize,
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
            sort: None,
            time_basis: TimeBasis::Utc,
            after_id: None,
            snapshot: None,
            from: None,
            to: None,
            local_from: None,
            local_to: None,
            predicate: None,
            field: None,
            value_json: None,
            classification: None,
            interval: None,
            within: None,
            fields: None,
            scope_offset: 0,
        }
    }
}

#[derive(Debug)]
pub(crate) struct InvalidLogFilters(pub String);

impl From<anyhow::Error> for InvalidLogFilters {
    fn from(error: anyhow::Error) -> Self {
        Self(error.to_string())
    }
}

impl std::fmt::Display for InvalidLogFilters {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for InvalidLogFilters {}

#[derive(Clone)]
struct WebState {
    workspace: PathBuf,
    logs: LogReader,
    log_slot: Arc<Semaphore>,
    evidence_slot: Arc<Semaphore>,
    stop_view: Option<ViewStop>,
    core: Option<Arc<crate::core::Api>>,
    access: Access,
}

#[derive(Clone)]
pub struct Access {
    port: u16,
    token: String,
}

impl Access {
    pub fn new(port: u16, token: String) -> Self {
        Self { port, token }
    }
}

pub async fn serve(
    workspace: PathBuf,
    listener: TcpListener,
    logs: LogReader,
    core: Option<Arc<crate::core::Api>>,
    access: Access,
    stop_view: Option<ViewStop>,
) -> Result<()> {
    ensure!(
        listener.local_addr()?.ip().is_loopback(),
        "Dashboard requires a loopback listener"
    );
    let stopping = stop_view.clone();
    axum::serve(
        listener,
        router(WebState {
            workspace,
            logs,
            log_slot: Arc::new(Semaphore::new(1)),
            evidence_slot: Arc::new(Semaphore::new(1)),
            stop_view,
            core,
            access,
        }),
    )
    .with_graceful_shutdown(async move {
        if let Some(view) = stopping {
            view.notified.notified().await;
        } else {
            std::future::pending::<()>().await;
        }
    })
    .await
    .context("Serve dashboard")
}

fn router(state: WebState) -> Router {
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
            "/icons.js",
            get(|| async { asset("text/javascript; charset=utf-8", ICON_SCRIPT) }),
        )
        .route(
            "/graph.css",
            get(|| async { asset("text/css; charset=utf-8", GRAPH_STYLE) }),
        )
        .route(
            "/graph.js",
            get(|| async { asset("text/javascript; charset=utf-8", GRAPH_SCRIPT) }),
        )
        .route(
            "/files.css",
            get(|| async { asset("text/css; charset=utf-8", FILES_STYLE) }),
        )
        .route(
            "/files.js",
            get(|| async { asset("text/javascript; charset=utf-8", FILES_SCRIPT) }),
        )
        .route(
            "/timeline.css",
            get(|| async { asset("text/css; charset=utf-8", TIMELINE_STYLE) }),
        )
        .route(
            "/timeline.js",
            get(|| async { asset("text/javascript; charset=utf-8", TIMELINE_SCRIPT) }),
        )
        .route(
            "/activity.js",
            get(|| async { asset("text/javascript; charset=utf-8", ACTIVITY_SCRIPT) }),
        )
        .route(
            "/groups.js",
            get(|| async { asset("text/javascript; charset=utf-8", GROUPS_SCRIPT) }),
        )
        .route("/api/state", get(investigation_state))
        .route(
            "/api/dashboard/ready",
            get(|| async { StatusCode::NO_CONTENT }),
        )
        .route("/api/findings", get(findings))
        .route("/api/case/{resource}", get(case_page))
        .route("/api/logs/{resource}", get(log_data))
        .route("/api/dashboard/stop", post(stop_view))
        .route("/api/core/info", get(core_info))
        .route("/api/core/tool", post(core_call))
        .route("/api/core/outcome", post(core_outcome))
        .route("/api/core/trace", post(core_trace))
        .route("/api/core/operations/{id}", get(core_lookup))
        .route("/api/core/operations/{id}/cancel", post(core_cancel))
        .route("/api/operation/{id}/cancel", post(dashboard_cancel))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(state.clone(), local_only))
        .with_state(state)
}

fn asset(content_type: &'static str, content: &'static str) -> impl IntoResponse {
    ([(CONTENT_TYPE, content_type)], content)
}

async fn local_only(State(state): State<WebState>, request: Request, next: Next) -> Response {
    let local_host = request
        .headers()
        .get(header::HOST)
        .and_then(|header| header.to_str().ok())
        .and_then(|header| header.parse::<Authority>().ok())
        .is_some_and(|authority| {
            matches!(authority.host(), "127.0.0.1" | "localhost")
                && authority.port_u16().unwrap_or(80) == state.access.port
        });
    if !local_host {
        return StatusCode::FORBIDDEN.into_response();
    }

    let path = request.uri().path();
    let headers = request.headers();
    if headers.contains_key(header::ORIGIN) && !same_origin(headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let authorized = if path.starts_with("/api/core/") {
        state.core.as_ref().is_some_and(|core| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|h| h.to_str().ok())
                .and_then(|value| value.strip_prefix("Bearer "))
                .is_some_and(|token| core.authenticates(token))
        })
    } else if path.starts_with("/api/") {
        headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Lia "))
            .is_some_and(|token| crate::core::matches_secret(&state.access.token, token))
    } else {
        true
    };
    if !authorized {
        return error(
            StatusCode::UNAUTHORIZED,
            "Open the dashboard link printed by LIA.",
        );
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

fn same_origin(headers: &HeaderMap) -> bool {
    headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .zip(headers.get(header::ORIGIN))
        .is_some_and(|(host, origin)| origin.as_bytes() == format!("http://{host}").as_bytes())
}

async fn core_info(State(state): State<WebState>) -> Response {
    match state.core {
        Some(core) => Json(core.info()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn core_call(
    State(state): State<WebState>,
    request: std::result::Result<Json<crate::core::ToolRequest>, JsonRejection>,
) -> Response {
    let (Some(core), Ok(Json(request))) = (state.core, request) else {
        return error(
            StatusCode::BAD_REQUEST,
            "Expected a bounded JSON tool request.",
        );
    };
    match core.call(request).await {
        Ok(value) => Json(value).into_response(),
        Err(err) => data_response(Ok(Err(err))),
    }
}

async fn core_outcome(
    State(state): State<WebState>,
    Json(outcome): Json<crate::core::PiOutcome>,
) -> Response {
    match state.core {
        Some(core) if core.settle(outcome) => {
            Json(serde_json::json!({"accepted": true})).into_response()
        }
        _ => error(StatusCode::CONFLICT, "No pending investigation outcome."),
    }
}

async fn core_trace(
    State(state): State<WebState>,
    request: std::result::Result<Json<crate::core::TraceRequest>, JsonRejection>,
) -> Response {
    let (Some(core), Ok(Json(request))) = (state.core, request) else {
        return error(
            StatusCode::BAD_REQUEST,
            "Expected bounded Pi trace metadata.",
        );
    };
    data_response(spawn_blocking(move || core.trace(request)).await)
}

async fn core_lookup(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    let Some(core) = state.core else {
        return StatusCode::NOT_FOUND.into_response();
    };
    data_response(spawn_blocking(move || core.lookup(&id)).await)
}

async fn core_cancel(State(state): State<WebState>, Path(id): Path<String>) -> Response {
    if state.core.is_some_and(|core| core.cancel(&id)) {
        return StatusCode::ACCEPTED.into_response();
    }
    error(
        StatusCode::CONFLICT,
        "The operation has already stopped or is unknown.",
    )
}

async fn dashboard_cancel(
    state: State<WebState>,
    id: Path<String>,
    headers: HeaderMap,
) -> Response {
    if !same_origin(&headers)
        || headers
            .get("x-lia-action")
            .is_none_or(|value| value != "cancel-operation")
    {
        return error(
            StatusCode::FORBIDDEN,
            "Operation cancellation requires a same-origin request.",
        );
    }
    core_cancel(state, id).await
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
        }
        if let Some(core) = state.core {
            snapshot["core_operation"] = core.progress();
        }
        snapshot["can_stop_view"] = json!(state.stop_view.is_some());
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
    actor: Option<crate::state::ActivityFilter>,
    limit: Option<usize>,
    before: Option<i64>,
    after: Option<i64>,
}

async fn case_page(
    State(state): State<WebState>,
    Path(resource): Path<String>,
    Query(query): Query<CasePage>,
) -> Response {
    if !matches!(
        resource.as_str(),
        "todos"
            | "todo-history"
            | "reports"
            | "report-evidence"
            | "activity"
            | "traces"
            | "graph"
            | "classifications"
            | "saved-queries"
    ) {
        return error(StatusCode::NOT_FOUND, "Unknown case resource.");
    }
    let limit = query.limit.unwrap_or(40);
    if query.id.is_some_and(|id| id < 1)
        || query.before.is_some_and(|id| id < 1)
        || query
            .after
            .is_some_and(|seq| seq < 1 || resource != "traces" || query.id.is_none())
        || (query.actor.is_some() && resource != "activity")
        || !(1..=100).contains(&limit)
        || query.status.as_deref().is_some_and(|status| {
            resource != "todos"
                || query.id.is_some()
                || !matches!(
                    status,
                    "open" | "pending" | "in_progress" | "completed" | "skipped"
                )
        })
        || (matches!(
            resource.as_str(),
            "todo-history" | "report-evidence" | "saved-queries"
        ) && query.id.is_none())
        || (matches!(resource.as_str(), "activity" | "graph" | "classifications")
            && query.id.is_some())
        || (resource == "graph" && query.before.is_some())
        || (resource != "todo-history" && query.id.is_some() && query.before.is_some())
    {
        return error(StatusCode::BAD_REQUEST, "Invalid case filters.");
    }

    let result = spawn_blocking(move || {
        if resource == "traces" {
            return crate::trace::dashboard::page(
                &state.workspace.join(crate::trace::FILE_NAME),
                query.id,
                query.before,
                query.after,
                limit,
            );
        }
        let database = state.workspace.join("investigation.sqlite");
        let state = crate::state::State::open_read_only(&database)?;
        match (resource.as_str(), query.id) {
            ("todos", id) => state.todo_page(id, query.status.as_deref(), limit, query.before),
            ("todo-history", Some(id)) => state.todo_history(id, limit, query.before),
            ("reports", Some(id)) => {
                let mut report = state.report_by_id(id)?;
                let markdown = report["markdown"]
                    .as_str()
                    .context("Missing report Markdown")?;
                let citations = crate::report::view_links(markdown);
                let metadata = crate::report::evidence_metadata(markdown);
                report["markdown"] = json!(crate::report::published_markdown(markdown));
                report["citations"] = json!(citations);
                report["evidence_available"] = json!(metadata.is_some());
                if let Some(scope) = metadata
                    .as_ref()
                    .and_then(|item| item.get("verification_scope"))
                {
                    report["verification_scope"] = scope.clone();
                }
                Ok(report)
            }
            ("reports", None) => state.report_page(limit, query.before),
            ("report-evidence", Some(id)) => {
                let report = state.report_by_id(id)?;
                let markdown = report["markdown"]
                    .as_str()
                    .context("Missing report Markdown")?;
                Ok(crate::report::report_evidence(&state, markdown)?.unwrap_or(Value::Null))
            }
            ("saved-queries", Some(id)) => state.saved_query(id),
            ("activity", None) => {
                state.activity_page_filtered(limit, query.before, query.actor.unwrap_or_default())
            }
            ("graph", None) => state.dashboard_graph(),
            ("classifications", None) => state.classification_page(limit, query.before),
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
        "investigating" => Some("investigating"),
        "ready" => Some("ready"),
        "partial" => Some("partial"),
        _ => None,
    }
}

async fn stop_view(State(state): State<WebState>, headers: HeaderMap) -> Response {
    if !same_origin(&headers)
        || headers
            .get("x-lia-action")
            .is_none_or(|value| value != "stop-view")
    {
        return error(
            StatusCode::FORBIDDEN,
            "Stopping a view requires a same-origin request.",
        );
    }
    let Some(view) = state.stop_view else {
        return error(
            StatusCode::CONFLICT,
            "Only a standalone view can be stopped here.",
        );
    };
    (view.interrupt)();
    view.notified.notify_one();
    StatusCode::ACCEPTED.into_response()
}

async fn log_data(
    State(state): State<WebState>,
    Path(resource): Path<String>,
    Query(mut query): Query<WebQuery>,
) -> Response {
    if !matches!(
        resource.as_str(),
        "overview"
            | "assets"
            | "sources"
            | "groups"
            | "records"
            | "evidence"
            | "coverage"
            | "files"
            | "file"
            | "timeline"
    ) {
        return error(StatusCode::NOT_FOUND, "Unknown data resource.");
    }
    if query.q.as_ref().is_some_and(|q| q.len() > 512)
        || query.source.is_some_and(|id| id < 1)
        || query.id.is_some_and(|id| id < 1)
        || query.from.as_ref().is_some_and(|from| from.len() > 64)
        || query.to.as_ref().is_some_and(|to| to.len() > 64)
        || query
            .local_from
            .as_ref()
            .is_some_and(|from| from.len() > 29)
        || query.local_to.as_ref().is_some_and(|to| to.len() > 29)
        || query.sort.is_some() && resource != "records"
        || (query.time_basis.is_local() || query.local_from.is_some() || query.local_to.is_some())
            && !matches!(resource.as_str(), "records" | "timeline" | "groups")
        || query.day.is_some() && (query.from.is_some() || query.to.is_some())
        || query
            .predicate
            .as_ref()
            .is_some_and(|filter| filter.len() > 8192)
        || query
            .field
            .as_ref()
            .is_some_and(|field| field.is_empty() || field.len() > 256)
        || query
            .value_json
            .as_ref()
            .is_some_and(|value| value.len() > 4096)
        || query.field.is_some() != query.value_json.is_some()
        || query
            .within
            .as_ref()
            .is_some_and(|within| within.len() > 16_384)
        || query
            .classification
            .as_ref()
            .is_some_and(|statuses| statuses.len() > 64)
        || query
            .interval
            .as_ref()
            .is_some_and(|interval| interval.len() > 16)
        || query
            .fields
            .as_ref()
            .is_some_and(|fields| fields.len() > 1024)
        || query.scope_offset > 1_000_000
        || (resource == "file" && (query.id.is_some() == query.source.is_some()))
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
            if let Some(filters) = err.downcast_ref::<InvalidLogFilters>() {
                return error(StatusCode::BAD_REQUEST, &filters.0);
            }
            if let Some(missing) = err.downcast_ref::<crate::web_files::FileNotFound>() {
                return error(StatusCode::NOT_FOUND, &missing.to_string());
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn standalone_view_stop_requires_dashboard_access_and_same_origin() -> Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};

        let case = tempfile::tempdir()?;
        crate::state::State::open(&case.path().join("investigation.sqlite"))?;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let base = format!("http://{address}");
        let credential = format!("Lia {}", "a".repeat(64));
        let root = case.path().to_owned();
        let interrupted = Arc::new(AtomicBool::new(false));
        let stop = ViewStop::new(Arc::new({
            let interrupted = interrupted.clone();
            move || interrupted.store(true, Ordering::Relaxed)
        }));
        let service = tokio::spawn(serve(
            root,
            listener,
            Arc::new(|_, _| Ok(json!({}))),
            None,
            Access::new(address.port(), "a".repeat(64)),
            Some(stop),
        ));
        let client = reqwest::Client::builder().no_proxy().build()?;
        let target = format!("{base}/api/dashboard/stop");
        assert_eq!(
            client.post(&target).send().await?.status(),
            StatusCode::UNAUTHORIZED
        );
        let stop_request = || {
            client
                .post(&target)
                .header(header::AUTHORIZATION, &credential)
                .header("X-LIA-Action", "stop-view")
        };
        assert_eq!(
            stop_request()
                .header(header::ORIGIN, "http://example.invalid")
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
        assert!(!interrupted.load(Ordering::Relaxed));
        let info: Value = client
            .get(format!("{base}/api/state"))
            .header(header::AUTHORIZATION, &credential)
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(info["can_stop_view"], true);
        assert_eq!(
            stop_request()
                .header(header::ORIGIN, &base)
                .send()
                .await?
                .status(),
            StatusCode::ACCEPTED
        );
        tokio::time::timeout(std::time::Duration::from_secs(3), service).await???;
        assert!(interrupted.load(Ordering::Relaxed));
        Ok(())
    }

    #[tokio::test]
    async fn dashboard_and_extension_credentials_have_separate_scope() -> Result<()> {
        let case = tempfile::tempdir()?;
        let store = crate::state::State::open(&case.path().join("investigation.sqlite"))?;
        let query = store.save_query(
            "count",
            chrono::Utc::now(),
            4,
            false,
            &json!({"selector":{"source":1},"revision":{"max_batch_id":1},"measurement":{
                "records":4,"with_utc_timestamp":3,"without_utc_timestamp":1,"complete":false,
            }}),
        )?;
        let body = format!("# Synthetic report\n\nSee [Q{query}].");
        let receipt = json!({
            "version":crate::report::FOOTER_VERSION,"citations":{"evidence":[],"findings":[],"queries":[query]},
            "evidence_file":"synthetic.evidence.json","evidence":[],"scope":{"note":"ledger fixture"},
        });
        let report = store.record_report(
            "Synthetic report",
            &format!(
                "{body}{}{receipt}{}",
                crate::report::FOOTER_PREFIX,
                crate::report::FOOTER_SUFFIX
            ),
        )?;
        let manual = store.record_report("Manual report", "# Manual report\n")?;
        drop(store);
        let core = Arc::new(crate::core::Api::new(
            "case-fixture".to_owned(),
            case.path().join(crate::trace::FILE_NAME),
            json!([{"name":"overview"}]),
            |request, _| Ok(json!({"status":"completed", "operation_id":request.operation_id})),
            |_| Ok(None),
            || {},
        )?);
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let base = format!("http://{address}");
        let token = crate::core::secret()?;
        let access = Access::new(address.port(), token.clone());
        let root = case.path().to_owned();
        let service_core = core.clone();
        let service = tokio::spawn(async move {
            serve(
                root,
                listener,
                Arc::new(|_, _| Ok(json!({}))),
                Some(service_core),
                access,
                None,
            )
            .await
        });
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let state = format!("{base}/api/state");
        let info = format!("{base}/api/core/info");
        assert_eq!(
            client.get(&state).send().await?.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .get(&state)
                .bearer_auth(core.token())
                .send()
                .await?
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let credential = format!("Lia {token}");
        let traces = format!("{base}/api/case/traces");
        assert_eq!(
            client
                .get(&traces)
                .bearer_auth(core.token())
                .send()
                .await?
                .status(),
            StatusCode::UNAUTHORIZED
        );
        for filters in [
            "?after=1",
            "?id=0",
            "?id=1&before=1",
            "?id=2&after=0",
            "?limit=101",
        ] {
            assert_eq!(
                client
                    .get(format!("{traces}{filters}"))
                    .header(header::AUTHORIZATION, &credential)
                    .send()
                    .await?
                    .status(),
                StatusCode::BAD_REQUEST
            );
        }
        let entry = client.get(&base).send().await?;
        assert_eq!(entry.status(), StatusCode::OK);
        assert!(!entry.headers().contains_key(header::SET_COOKIE));
        let saved_query = format!("{base}/api/case/saved-queries?id={query}");
        assert_eq!(
            client
                .get(&saved_query)
                .bearer_auth(core.token())
                .send()
                .await?
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let saved: Value = client
            .get(&saved_query)
            .header(header::AUTHORIZATION, &credential)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(saved["id"], query);
        assert_eq!(saved["result_count"], 4);
        assert_eq!(saved["complete"], false);
        assert_eq!(saved["payload"]["selector"]["source"], 1);
        let report_evidence = format!("{base}/api/case/report-evidence?id={report}");
        assert_eq!(
            client.get(&report_evidence).send().await?.status(),
            StatusCode::UNAUTHORIZED
        );
        let get_case = |resource: &str, id| {
            client
                .get(format!("{base}/api/case/{resource}?id={id}"))
                .header(header::AUTHORIZATION, &credential)
        };
        let shown: Value = get_case("reports", report)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let published = shown["markdown"]
            .as_str()
            .context("Missing published Markdown")?;
        assert!(published.starts_with(&body));
        assert!(published.contains("synthetic.evidence.json"));
        assert!(!published.contains("ledger fixture"));
        assert_eq!(shown["citations"][0]["kind"], "query");
        assert_eq!(shown["evidence_available"], true);
        let evidence: Value = get_case("report-evidence", report)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(evidence, receipt);
        let evidence: Value = get_case("report-evidence", manual)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert!(evidence.is_null());
        assert_eq!(
            client
                .post(format!("{base}/api/dashboard/stop"))
                .header(header::AUTHORIZATION, &credential)
                .header(header::ORIGIN, &base)
                .header("X-LIA-Action", "stop-view")
                .send()
                .await?
                .status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            client
                .get(&state)
                .header(header::AUTHORIZATION, &credential)
                .send()
                .await?
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .get(&info)
                .header(header::AUTHORIZATION, &credential)
                .send()
                .await?
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let response = client
            .get(&info)
            .bearer_auth(core.token())
            .send()
            .await?
            .json::<Value>()
            .await?;
        assert_eq!(response["case_id"], "case-fixture");
        assert_eq!(
            client
                .get(&info)
                .bearer_auth(core.token())
                .header(header::ORIGIN, "http://example.invalid")
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .get(&state)
                .header(header::AUTHORIZATION, credential)
                .header(header::HOST, "example.invalid")
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
        service.abort();
        Ok(())
    }
}
