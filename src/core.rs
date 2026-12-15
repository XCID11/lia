use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::sync::Notify;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRequest {
    pub operation_id: String,
    pub tool: String,
    pub arguments: Value,
    pub session: String,
    #[serde(default)]
    pub(crate) actor: ToolActor,
    // Supplied by the bundled extension after checking the active user journal.
    pub(crate) timestamp_offset_message_id: Option<String>,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ToolActor {
    #[default]
    Model,
    Runtime,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceRequest {
    session: String,
    run_id: Option<i64>,
    event: String,
    data: Value,
    body: Option<String>,
}

type Execute = dyn Fn(ToolRequest, &AtomicBool) -> Result<Value> + Send + Sync;
type Lookup = dyn Fn(&str) -> Result<Option<Value>> + Send + Sync;
type Interrupt = dyn Fn() + Send + Sync;

pub struct Api {
    token: String,
    id: String,
    tools: Value,
    execute: Box<Execute>,
    lookup: Box<Lookup>,
    interrupt: Box<Interrupt>,
    lane: Mutex<Lane>,
    released: Notify,
    outcome: OnceLock<PiOutcome>,
    traces: Mutex<Traces>,
}

struct Traces {
    path: PathBuf,
    active: BTreeMap<i64, ActiveTrace>,
    expected_report: Option<(PathBuf, Option<i64>)>,
    secrets: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum PiOutcome {
    Completed,
    OutputLimit,
    NoVisibleResponse,
    Failed,
    Cancelled,
}

struct ActiveTrace {
    session: String,
    run: crate::trace::TraceRun,
    request_bytes: usize,
    completion_bytes: usize,
}

const MAX_TRACE_EVENT_BODY: usize = 128 * 1024;
// Reserve half of the 2 MiB run budget for each direction so repeated large
// prompts cannot crowd out later model responses.
const MAX_TRACE_DIRECTION_BYTES: usize = 1024 * 1024;

#[derive(Default)]
struct Lane {
    operation: Option<Operation>,
    stopped: bool,
}

#[derive(Clone)]
struct Operation {
    id: String,
    name: String,
    started_at: chrono::DateTime<chrono::Utc>,
    cancelled: Arc<AtomicBool>,
}

struct Lease(Arc<Api>);

impl Drop for Lease {
    fn drop(&mut self) {
        if let Ok(mut lane) = self.0.lane.lock() {
            lane.operation = None;
        }
        self.0.released.notify_waiters();
    }
}

impl Api {
    pub fn new(
        id: String,
        trace_path: PathBuf,
        tools: Value,
        execute: impl Fn(ToolRequest, &AtomicBool) -> Result<Value> + Send + Sync + 'static,
        lookup: impl Fn(&str) -> Result<Option<Value>> + Send + Sync + 'static,
        interrupt: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self> {
        let token = secret()?;
        let mut secrets: Vec<String> = std::env::vars_os()
            .filter_map(|(name, value)| {
                name.to_str()
                    .is_some_and(|name| name.starts_with("LIA_PI_KEY_"))
                    .then(|| value.into_string().ok())
                    .flatten()
            })
            .filter(|value| (8..=4096).contains(&value.len()))
            .collect();
        secrets.push(token.clone());
        secrets.sort_unstable_by_key(|value| std::cmp::Reverse(value.len()));
        secrets.dedup();
        Ok(Self {
            token,
            id,
            tools,
            execute: Box::new(execute),
            lookup: Box::new(lookup),
            interrupt: Box::new(interrupt),
            lane: Mutex::new(Lane::default()),
            released: Notify::new(),
            outcome: OnceLock::new(),
            traces: Mutex::new(Traces {
                path: trace_path,
                active: BTreeMap::new(),
                expected_report: None,
                secrets,
            }),
        })
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn authenticates(&self, token: &str) -> bool {
        matches_secret(&self.token, token)
    }

    pub(crate) fn expect_report(
        &self,
        state_path: PathBuf,
        previous_report: Option<i64>,
    ) -> Result<()> {
        self.traces
            .lock()
            .map_err(|_| anyhow!("Core trace lock poisoned"))?
            .expected_report = Some((state_path, previous_report));
        Ok(())
    }

    pub fn info(&self) -> Value {
        json!({"api_version": 1, "case_id": self.id, "tools": self.tools})
    }

    pub fn progress(&self) -> Value {
        self.active().map_or(Value::Null, |operation| {
            json!({"operation_id": operation.id, "tool": operation.name,
                "started_at": operation.started_at,
                "cancellation_requested": operation.cancelled.load(Ordering::Relaxed)})
        })
    }

    pub async fn call(self: Arc<Self>, request: ToolRequest) -> Result<Value> {
        let id = request.operation_id.clone();
        if !valid_id(&id)
            || !valid_id(&request.session)
            || !request.arguments.is_object()
            || (request.actor == ToolActor::Runtime && request.tool != "case_state")
            || request
                .timestamp_offset_message_id
                .as_deref()
                .is_some_and(|message_id| {
                    !matches!(request.tool.as_str(), "preview_import" | "index_source")
                        || !valid_id(message_id)
                })
            || !self.tools.as_array().is_some_and(|tools| {
                tools
                    .iter()
                    .any(|tool| tool["name"].as_str() == Some(&request.tool))
            })
        {
            return Ok(failure(
                "failed",
                &id,
                "Invalid tool, session, operation ID, or arguments.",
            ));
        }
        let operation = Operation {
            id: id.clone(),
            name: request.tool.clone(),
            started_at: chrono::Utc::now(),
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let lease = {
            let mut lane = self
                .lane
                .lock()
                .map_err(|_| anyhow!("Core operation lock poisoned"))?;
            if lane.stopped {
                return Ok(failure("busy", &id, "The case Core is stopping."));
            }
            if let Some(active) = &lane.operation {
                if active.id == id {
                    return Ok(failure(
                        "in_progress",
                        &id,
                        "This operation is still running. Check its status before retrying.",
                    ));
                }
                return Ok(failure(
                    "busy",
                    &id,
                    "Another operation is running. This request has not started.",
                ));
            }
            lane.operation = Some(operation.clone());
            Lease(self.clone())
        };
        tokio::task::spawn_blocking(move || {
            let _lease = lease;
            match (self.execute)(request, &operation.cancelled) {
                Ok(mut value) => {
                    if value["status"] == "in_progress" {
                        value["status"] = json!("uncertain");
                        value["error"] = json!("The previous attempt may have changed the case. Verify its outcome before issuing another operation.");
                    }
                    Ok(with_failure_code(value))
                }
                Err(error) => {
                    if let Some(classification) = error.downcast_ref::<crate::core_tools::ClassificationDiagnosticFailure>() {
                        let mut reply = failure("failed", &id, &bounded_error(&error));
                        reply["field_diagnostics"] = classification.fields.clone();
                        return Ok(reply);
                    }
                    if let Some(citation) = error.downcast_ref::<crate::report::InvalidCitation>() {
                        let mut reply = failure("failed", &id, &bounded_error(&error));
                        reply["code"] = json!("invalid_report_citation");
                        reply["citation"] = serde_json::to_value(citation)?;
                        return Ok(reply);
                    }
                    if let Some(page) = error.downcast_ref::<crate::runtime::EvidencePageError>() {
                        let mut reply = page.response();
                        reply["status"] = json!("failed");
                        reply["operation_id"] = json!(id);
                        return Ok(reply);
                    }
                    if let Some(read) = error.downcast_ref::<crate::case_files::WorkReadError>() {
                        let mut reply = read.response();
                        reply["status"] = json!("failed");
                        reply["operation_id"] = json!(id);
                        return Ok(reply);
                    }
                    let status = if error.downcast_ref::<crate::state::OperationUncertain>().is_some() { "uncertain" }
                        else if error.downcast_ref::<crate::state::OperationConflict>().is_some() { "conflict" }
                        else { "failed" };
                    let mut reply = failure(status, &id, &bounded_error(&error));
                    if error.downcast_ref::<serde_json::Error>().is_some_and(serde_json::Error::is_data) {
                        reply["code"] = json!("invalid_arguments");
                    }
                    Ok(reply)
                }
            }
        })
        .await?
    }

    pub fn lookup(&self, id: &str) -> Result<Value> {
        if !valid_id(id) {
            return Ok(failure("failed", id, "Invalid operation ID."));
        }
        if self.active().is_some_and(|operation| operation.id == id) {
            return Ok(failure(
                "in_progress",
                id,
                "The operation is still running.",
            ));
        }
        if let Some(mut value) = (self.lookup)(id)? {
            if value["status"] == "in_progress" {
                value["status"] = json!("uncertain");
                value["error"] = json!(
                    "The case has an unfinalized operation. Verify its outcome before issuing another operation."
                );
            }
            return Ok(with_failure_code(value));
        }
        Ok(failure(
            "unknown",
            id,
            "There is no durable receipt for this operation.",
        ))
    }

    pub fn cancel(&self, id: &str) -> bool {
        let Ok(lane) = self.lane.lock() else {
            return false;
        };
        let Some(operation) = lane
            .operation
            .as_ref()
            .filter(|operation| operation.id == id)
        else {
            return false;
        };
        operation.cancelled.store(true, Ordering::Relaxed);
        (self.interrupt)();
        true
    }

    pub fn trace(&self, mut request: TraceRequest) -> Result<Value> {
        ensure!(valid_id(&request.session), "Invalid trace session");
        ensure!(
            request.data.is_object() && serde_json::to_vec(&request.data)?.len() <= 32 * 1024,
            "Trace metadata must be a JSON object of at most 32 KiB"
        );
        let mut traces = self
            .traces
            .lock()
            .map_err(|_| anyhow!("Core trace lock poisoned"))?;
        redact_trace(&mut request.data, &traces.secrets);
        let mut body = None;
        if let Some(capture) = request.body {
            ensure!(
                matches!(
                    request.event.as_str(),
                    "provider.request" | "provider.completion"
                ),
                "Only provider requests and completions can include a trace body"
            );
            if capture.len() > MAX_TRACE_EVENT_BODY {
                request.data["body_omitted_reason"] = json!("event_byte_limit");
            } else if let Ok(mut value) = serde_json::from_str::<Value>(&capture)
                && value.is_object()
            {
                redact_trace(&mut value, &traces.secrets);
                let bytes = serde_json::to_vec(&value)?;
                if bytes.len() <= MAX_TRACE_EVENT_BODY {
                    body = Some(bytes);
                } else {
                    request.data["body_omitted_reason"] = json!("event_byte_limit");
                }
            } else {
                request.data["body_omitted_reason"] = json!("invalid_structured_body");
            }
        }
        match (request.event.as_str(), request.run_id) {
            ("start", None) => {
                ensure!(traces.active.len() < 8, "Too many in-progress Pi traces");
                ensure!(
                    !traces
                        .active
                        .values()
                        .any(|trace| trace.session == request.session),
                    "The Pi session already has an in-progress trace"
                );
                request.data["runtime"] = json!("pi");
                if traces.expected_report.is_some() {
                    request.data["mode"] = json!("investigate");
                }
                let run =
                    crate::trace::TraceRun::start(&traces.path, &request.session, &request.data)?;
                let id = run.id();
                traces.active.insert(
                    id,
                    ActiveTrace {
                        session: request.session,
                        run,
                        request_bytes: 0,
                        completion_bytes: 0,
                    },
                );
                Ok(json!({"run_id": id}))
            }
            (event, Some(id))
                if matches!(
                    event,
                    "provider.request"
                        | "provider.response"
                        | "provider.completion"
                        | "skill.read"
                        | "session.compacted"
                        | "session.compaction_failed"
                        | "tool.status"
                        | "finish"
                ) =>
            {
                let Traces {
                    active,
                    expected_report,
                    ..
                } = &mut *traces;
                let trace = active
                    .get_mut(&id)
                    .filter(|trace| trace.session == request.session)
                    .context("The Pi trace is not active in this session")?;
                if event == "finish" {
                    let status = request.data["status"]
                        .as_str()
                        .context("Invalid Pi terminal trace status")?;
                    ensure!(
                        matches!(status, "completed" | "incomplete" | "failed" | "cancelled"),
                        "Invalid Pi terminal trace status"
                    );
                    let completed = status == "completed";
                    let mut saved_status = status.to_owned();
                    if let Some((state_path, previous_report)) = expected_report {
                        let latest = crate::state::State::open_read_only(state_path)
                            .and_then(|state| state.report_page(1, None))
                            .map(|page| page["items"][0]["id"].as_i64());
                        request.data["agent_status"] = json!(status);
                        match latest {
                            Ok(Some(report_id)) if Some(report_id) != *previous_report => {
                                request.data["report_status"] = json!("finalized");
                                request.data["report_id"] = json!(report_id);
                            }
                            checked => {
                                request.data["report_status"] = if checked.is_ok() {
                                    json!("missing")
                                } else {
                                    json!("unavailable")
                                };
                                if completed {
                                    saved_status = "incomplete".to_owned();
                                }
                            }
                        }
                        request.data["status"] = json!(saved_status);
                    }
                    let result = trace.run.finish_with_data(&saved_status, &request.data);
                    active.remove(&id);
                    result?;
                } else {
                    let round = request.data["request"]
                        .as_u64()
                        .and_then(|ordinal| usize::try_from(ordinal).ok());
                    if let Some(bytes) = body {
                        let used = if event == "provider.request" {
                            &mut trace.request_bytes
                        } else {
                            &mut trace.completion_bytes
                        };
                        if *used + bytes.len() <= MAX_TRACE_DIRECTION_BYTES {
                            request.data["captured_body_bytes"] = json!(bytes.len());
                            trace.run.record_with_body(
                                event,
                                round,
                                None,
                                &request.data,
                                &bytes,
                                "application/json",
                            )?;
                            *used += bytes.len();
                            return Ok(json!({"run_id": id}));
                        }
                        request.data["body_omitted_reason"] = json!("run_byte_limit");
                    }
                    let call_id = request.data["provider_call_sha256"].as_str();
                    trace.run.record(event, round, call_id, &request.data)?;
                }
                Ok(json!({"run_id": id}))
            }
            _ => anyhow::bail!("Invalid Pi trace event"),
        }
    }

    // Automatic mode runs a single turn. Diagnostic storage is best-effort
    // and must never determine whether the CLI reports success.
    pub(crate) fn settle(&self, outcome: PiOutcome) -> bool {
        self.outcome.set(outcome).is_ok()
    }

    pub(crate) fn pi_outcome(&self) -> Option<PiOutcome> {
        self.outcome.get().copied()
    }

    pub async fn close(&self) {
        loop {
            let released = self.released.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            {
                let Ok(mut lane) = self.lane.lock() else {
                    return;
                };
                lane.stopped = true;
                let Some(operation) = &lane.operation else {
                    break;
                };
                operation.cancelled.store(true, Ordering::Relaxed);
                (self.interrupt)();
            }
            released.await;
        }
        if let Ok(mut traces) = self.traces.lock() {
            for (_, ActiveTrace { run, .. }) in std::mem::take(&mut traces.active) {
                if let Err(error) = run.finish_with_data(
                    "interrupted",
                    &json!({"reason":"Pi exited before the turn settled"}),
                ) {
                    eprintln!("Close Pi trace {}: {error}", run.id());
                }
            }
        }
    }

    fn active(&self) -> Option<Operation> {
        self.lane.lock().ok()?.operation.clone()
    }
}

fn redact_trace(value: &mut Value, secrets: &[String]) {
    match value {
        Value::String(text) => {
            for secret in secrets {
                if text.contains(secret) {
                    *text = text.replace(secret, "[REDACTED]");
                }
            }
        }
        Value::Object(fields) => {
            fields.retain(|name, _| {
                !secrets.iter().any(|secret| name.contains(secret))
                    && !matches!(
                        name.to_ascii_lowercase().as_str(),
                        "authorization"
                            | "api_key"
                            | "apikey"
                            | "headers"
                            | "access_token"
                            | "token"
                    )
            });
            for value in fields.values_mut() {
                redact_trace(value, secrets);
            }
        }
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| redact_trace(item, secrets)),
        _ => {}
    }
}

fn bounded_error(error: &anyhow::Error) -> String {
    format!("{error:#}").chars().take(2048).collect()
}

pub(crate) fn tool_arguments<T: DeserializeOwned>(value: Value) -> Result<T> {
    serde_path_to_error::deserialize(value).map_err(|error| {
        let path = error.path().to_string();
        let path = safe_argument_name(&path).filter(|name| *name != ".");
        let reason = error.inner().to_string();
        let (error_kind, expectation) = reason
            .rsplit_once(", expected ")
            .filter(|(_, expected)| {
                expected.len() <= 240
                    && expected
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b" ,`_-".contains(&byte))
            })
            .map_or((reason.as_str(), None), |(kind, expected)| {
                (kind, Some(expected))
            });
        let description = if let Some(field) = error_kind
            .strip_prefix("missing field ")
            .and_then(quoted_argument_name)
        {
            format!("Missing field `{field}`. Supply it using the tool schema.")
        } else if let Some(field) = error_kind
            .strip_prefix("unknown field ")
            .and_then(quoted_argument_name)
        {
            format!("Unknown field `{field}`. Remove it or use a field from the tool schema.")
        } else if error_kind.starts_with("unknown variant ")
            && let Some(expected) = expectation
        {
            format!("Choose {expected}.")
        } else if (error_kind.starts_with("invalid type: ")
            || error_kind.starts_with("invalid value: "))
            && let Some(expected) = expectation
        {
            format!("Use {expected}.")
        } else {
            "Check the field names, values and types in the tool schema.".to_owned()
        };
        if let Some(path) = path
            && path.split('.').any(|key| key == "where")
        {
            return anyhow!(
                "Invalid arguments: `{path}`. {description} Use op=field with field or path and value for exact equality. For whole records use op=text with text or op=regex with pattern. and/or take terms. op=not takes term (one child predicate)."
            );
        }
        match path {
            Some(path) => anyhow!("Invalid arguments: `{path}`. {description}"),
            None => anyhow!("Invalid arguments: {description}"),
        }
    })
}

fn quoted_argument_name(text: &str) -> Option<&str> {
    safe_argument_name(text.strip_prefix('`')?.strip_suffix('`')?)
}

fn safe_argument_name(text: &str) -> Option<&str> {
    (text.len() <= 96
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-[]".contains(&byte)))
    .then_some(text)
}

fn failure(status: &str, id: &str, message: &str) -> Value {
    with_failure_code(json!({"status": status, "operation_id": id, "error": message}))
}

fn with_failure_code(mut reply: Value) -> Value {
    if let Some(status) = reply["status"].as_str()
        && status != "completed"
        && reply["code"].is_null()
    {
        reply["code"] = json!(if status == "failed" {
            let error = reply["error"].as_str().unwrap_or_default();
            if error.starts_with("Invalid arguments: ") {
                "invalid_arguments"
            } else if error.starts_with("Invalid report citation ") {
                "invalid_report_citation"
            } else if error.starts_with("Timestamp format conflict: ") {
                "timestamp_format_conflict"
            } else if crate::architecture::enabled("timestamps")
                && error.starts_with("Timestamp coverage loss: ")
            {
                "timestamp_coverage_loss"
            } else {
                "tool_failed"
            }
        } else {
            status
        });
    }
    reply
}

pub fn valid_id(id: &str) -> bool {
    (1..=160).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

pub fn secret() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| anyhow!("Generate Core access key: {error}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

pub fn matches_secret(expected: &str, provided: &str) -> bool {
    expected.len() == provided.len()
        && expected
            .bytes()
            .zip(provided.bytes())
            .fold(0, |difference, (a, b)| difference | (a ^ b))
            == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argument_errors_include_nested_path_and_repair_without_values() {
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Order {
            First,
            Last,
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Filter {
            #[serde(rename = "before")]
            _before: usize,
            #[serde(rename = "order")]
            _order: Order,
        }

        #[derive(Deserialize)]
        struct Search {
            #[serde(rename = "selector")]
            _selector: Filter,
        }

        let body = "private report text with €—…".repeat(1000);
        for (input, hint) in [
            (
                json!({"order":"first","before":body}),
                "`selector.before`. Use usize",
            ),
            (json!({"order":body,"before":2}), "Choose `first` or `last`"),
            (json!({"order":"last"}), "Missing field `before`"),
            (
                json!({"order":"last","before":2,"extra":body}),
                "Unknown field `extra`",
            ),
        ] {
            let error = tool_arguments::<Search>(json!({"selector":input}))
                .err()
                .unwrap();
            let message = error.to_string();
            assert!(message.contains(hint), "{message}");
            assert!(!message.contains("private report"));
            assert_eq!(
                failure("failed", "fixture", &message)["code"],
                "invalid_arguments"
            );
        }
    }

    #[test]
    fn malformed_nested_predicates_explain_the_shape_without_echoing_values() {
        #[derive(Deserialize)]
        struct Selector {
            #[serde(rename = "where")]
            _filter: crate::query::Predicate,
        }
        for term in [
            json!({"op":"not","field":"unit","value":"private"}),
            json!({"op":"field","field":"unit","pattern":"private"}),
            json!({"op":"text","field":"unit","text":"private"}),
        ] {
            let error = tool_arguments::<Selector>(json!({"where":{"op":"and","terms":[term]}}))
                .err()
                .unwrap()
                .to_string();
            assert!(
                error.contains("op=not takes term") && error.contains("whole records"),
                "{error}"
            );
            assert!(!error.contains("private"));
        }
    }

    #[tokio::test]
    async fn evidence_paging_failures_never_return_a_success_result() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let api = Arc::new(Api::new(
            "fixture".to_owned(),
            directory.path().join(crate::trace::FILE_NAME),
            json!([{"name":"read"}]),
            |request, _| match request.arguments["offset"].as_u64() {
                Some(0) => Ok(json!({"status":"completed","result":{"record_id":1}})),
                Some(1) => Err(crate::runtime::EvidencePageError::SnapshotExpired.into()),
                _ => Err(crate::runtime::EvidencePageError::InvalidOffset.into()),
            },
            |_| Ok(None),
            || {},
        )?);
        for (offset, code) in [
            (1, "evidence_snapshot_expired"),
            (2, "invalid_evidence_offset"),
        ] {
            let reply = api
                .clone()
                .call(ToolRequest {
                    session: "fixture-session".into(),
                    operation_id: format!("read-{offset}"),
                    tool: "read".into(),
                    arguments: json!({"offset":offset}),
                    actor: ToolActor::Model,
                    timestamp_offset_message_id: None,
                })
                .await?;
            assert_eq!(reply["status"], "failed");
            assert_eq!(reply["code"], code);
            assert_eq!(reply["restart_offset"], 0);
            assert!(reply.get("result").is_none());
        }
        let reply = api
            .clone()
            .call(ToolRequest {
                session: "fixture-session".into(),
                operation_id: "read-0".into(),
                tool: "read".into(),
                arguments: json!({"offset":0}),
                actor: ToolActor::Model,
                timestamp_offset_message_id: None,
            })
            .await?;
        assert_eq!(reply["status"], "completed");
        assert_eq!(reply["result"]["record_id"], 1);
        assert!(reply.get("code").is_none());
        let attempted = serde_json::from_value(json!({
            "session":"fixture-session", "operation_id":"read-runtime", "tool":"read",
            "arguments":{"offset":0}, "actor":"runtime",
        }))?;
        let reply = api.call(attempted).await?;
        assert_eq!(reply["status"], "failed");
        assert!(reply.get("result").is_none());
        Ok(())
    }

    #[tokio::test]
    async fn work_read_recovery_returns_copyable_arguments_in_the_failure_envelope() -> Result<()> {
        use crate::case_files::{CaseFiles, WorkReadTarget};
        let directory = tempfile::tempdir()?;
        let files = CaseFiles::new(directory.path(), None)?;
        let unprotected = |_: &std::path::Path, _: bool| Ok(false);
        files.write_work("draft.md", "ab€—…", None, false, &unprotected)?;
        let api = Arc::new(Api::new(
            "fixture".to_owned(),
            directory.path().join(crate::trace::FILE_NAME),
            json!([{"name":"work_read"}]),
            move |request, _| {
                let args = request.arguments;
                let page = files.read_work(
                    args["path"].as_str().context("Missing work path")?,
                    WorkReadTarget::Offset(args["offset"].as_u64().unwrap_or_default()),
                    args["limit"].as_u64().unwrap_or(4) as usize,
                    args["expected_sha256"].as_str(),
                    &unprotected,
                )?;
                Ok(json!({"status":"completed","result":page}))
            },
            |_| Ok(None),
            || {},
        )?);
        let request = |id: &str, arguments: Value| ToolRequest {
            session: "fixture-session".into(),
            operation_id: id.into(),
            tool: "work_read".into(),
            arguments,
            actor: ToolActor::Model,
            timestamp_offset_message_id: None,
        };
        let failed = api
            .clone()
            .call(request(
                "bad-offset",
                json!({"path":"draft.md","offset":3,"limit":4}),
            ))
            .await?;
        assert_eq!(failed["status"], "failed");
        assert_eq!(failed["code"], "invalid_work_offset");
        assert_eq!(failed["operation_id"], "bad-offset");
        assert!(failed.get("result").is_none());
        let malformed = api
            .clone()
            .call(request(
                "bad-hash",
                json!({"path":"draft.md","offset":2,"limit":4,"expected_sha256":"abc"}),
            ))
            .await?;
        assert_eq!(malformed["status"], "failed");
        assert_eq!(malformed["code"], "work_revision_invalid");
        assert_eq!(
            malformed["restart_args"],
            json!({"path":"draft.md","offset":0,"limit":4})
        );
        assert!(malformed.get("result").is_none());
        let restarted = api
            .clone()
            .call(request("restart", malformed["restart_args"].clone()))
            .await?;
        let first = api
            .clone()
            .call(request("first", failed["restart_args"].clone()))
            .await?;
        assert_eq!(restarted["result"], first["result"]);
        assert_eq!(first["result"]["text"], "ab");
        let next = api
            .call(request("next", first["result"]["next_args"].clone()))
            .await?;
        assert_eq!(next["result"]["text"], "€");
        assert_eq!(next["result"]["sha256"], first["result"]["sha256"]);
        Ok(())
    }

    #[test]
    fn trace_captures_bounded_structured_provider_bodies_without_core_credentials() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join(crate::trace::FILE_NAME);
        let api = Api::new(
            "fixture".to_owned(),
            path.clone(),
            json!([]),
            |_, _| Ok(Value::Null),
            |_| Ok(None),
            || {},
        )?;
        let session = "fixture-session".to_owned();
        let id = api.trace(TraceRequest {
            session: session.clone(),
            run_id: None,
            event: "start".to_owned(),
            data: json!({}),
            body: None,
        })?["run_id"]
            .as_i64()
            .unwrap();
        for (event, body) in [
            (
                "provider.request",
                json!({"prompt":"Synthetic prompt", "messages":[{"text":format!("Echo {}", api.token())}], "headers":{"Authorization":"ignored-secret"}}),
            ),
            (
                "provider.completion",
                json!({"text":"a".repeat(MAX_TRACE_EVENT_BODY)}),
            ),
        ] {
            api.trace(TraceRequest {
                session: session.clone(),
                run_id: Some(id),
                event: event.to_owned(),
                data: json!({}),
                body: Some(body.to_string()),
            })?;
        }
        let mut output = Vec::new();
        crate::trace::export(&path, id, &mut output)?;
        let output = String::from_utf8(output)?;
        assert!(output.contains("Synthetic prompt") && output.contains("[REDACTED]"));
        assert!(output.contains("event_byte_limit"));
        assert!(!output.contains(api.token()) && !output.contains("ignored-secret"));
        Ok(())
    }

    #[test]
    fn exhausted_request_budget_preserves_completions_and_does_not_settle_pi() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join(crate::trace::FILE_NAME);
        let api = Api::new(
            "fixture".to_owned(),
            path.clone(),
            json!([]),
            |_, _| Ok(Value::Null),
            |_| Ok(None),
            || {},
        )?;
        let record = |id: Option<i64>, event: &str, data: Value, body: Option<String>| {
            api.trace(TraceRequest {
                session: "budget".into(),
                run_id: id,
                event: event.into(),
                data,
                body,
            })
        };
        let id = record(None, "start", json!({}), None)?["run_id"]
            .as_i64()
            .unwrap();
        let prompt = json!({"text":"x".repeat(MAX_TRACE_EVENT_BODY - 32)}).to_string();
        for _ in 0..=MAX_TRACE_DIRECTION_BYTES / MAX_TRACE_EVENT_BODY {
            record(
                Some(id),
                "provider.request",
                json!({}),
                Some(prompt.clone()),
            )?;
        }
        let completion = json!({"completion":{"content":[{"type":"text","text":"last answer"}]}});
        record(
            Some(id),
            "provider.completion",
            json!({}),
            Some(completion.to_string()),
        )?;
        record(Some(id), "finish", json!({"status":"completed"}), None)?;
        let mut output = Vec::new();
        crate::trace::export(&path, id, &mut output)?;
        assert!(String::from_utf8(output)?.contains("run_byte_limit"));
        let page = crate::trace::dashboard::page(&path, Some(id), None, None, 10)?;
        assert_eq!(page["items"][0]["text"], "last answer");
        assert_eq!(api.pi_outcome(), None);
        assert!(api.settle(PiOutcome::OutputLimit));
        assert!(!api.settle(PiOutcome::Completed));
        assert_eq!(api.pi_outcome(), Some(PiOutcome::OutputLimit));
        Ok(())
    }
}
