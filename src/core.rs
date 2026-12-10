use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::{Context, Result, anyhow, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Notify;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRequest {
    pub operation_id: String,
    pub tool: String,
    pub arguments: Value,
    pub session: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceRequest {
    session: String,
    run_id: Option<i64>,
    event: String,
    data: Value,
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
    traces: Mutex<Traces>,
}

struct Traces {
    path: PathBuf,
    active: BTreeMap<i64, (String, crate::trace::TraceRun)>,
    secrets: Vec<String>,
}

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
            .filter(|value| !value.is_empty())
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
            traces: Mutex::new(Traces {
                path: trace_path,
                active: BTreeMap::new(),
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
                    Ok(value)
                }
                Err(error) => {
                    let status = if error.downcast_ref::<crate::state::OperationUncertain>().is_some() { "uncertain" }
                        else if error.downcast_ref::<crate::state::OperationConflict>().is_some() { "conflict" }
                        else { "failed" };
                    Ok(failure(status, &id, &bounded_error(&error)))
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
            return Ok(value);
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
        match (request.event.as_str(), request.run_id) {
            ("start", None) => {
                ensure!(traces.active.len() < 8, "Too many in-progress Pi traces");
                ensure!(
                    !traces
                        .active
                        .values()
                        .any(|(session, _)| session == &request.session),
                    "The Pi session already has an in-progress trace"
                );
                request.data["runtime"] = json!("pi");
                let run =
                    crate::trace::TraceRun::start(&traces.path, &request.session, &request.data)?;
                let id = run.id();
                traces.active.insert(id, (request.session, run));
                Ok(json!({"run_id": id}))
            }
            (event, Some(id))
                if matches!(
                    event,
                    "provider.request"
                        | "provider.response"
                        | "provider.completion"
                        | "skill.read"
                        | "tool.status"
                        | "finish"
                ) =>
            {
                let (_, run) = traces
                    .active
                    .get(&id)
                    .filter(|(session, _)| session == &request.session)
                    .context("The Pi trace is not active in this session")?;
                if event == "finish" {
                    let status = request.data["status"]
                        .as_str()
                        .filter(|status| matches!(*status, "completed" | "failed" | "cancelled"))
                        .context("Invalid Pi terminal trace status")?;
                    run.finish_with_data(status, &request.data)?;
                    traces.active.remove(&id);
                } else {
                    run.record(event, None, None, &request.data)?;
                }
                Ok(json!({"run_id": id}))
            }
            _ => anyhow::bail!("Invalid Pi trace event"),
        }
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
            for (_, (_, run)) in std::mem::take(&mut traces.active) {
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
                !matches!(
                    name.to_ascii_lowercase().as_str(),
                    "authorization" | "api_key" | "apikey" | "headers" | "access_token" | "token"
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

fn failure(status: &str, id: &str, message: &str) -> Value {
    json!({"status": status, "operation_id": id, "error": message})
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
