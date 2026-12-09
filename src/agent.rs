use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, Response, Url};
use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::time::{self, Instant};

use crate::trace::TraceRun;

#[derive(Debug, Clone)]
pub struct AgentConfig {
    /// OpenAI-compatible base URL (ending in /v1) or full chat completions URL.
    pub endpoint: String,
    pub model: String,
    pub api_key_env: Option<String>,
    pub allow_external: bool,
    pub temperature: Option<f64>,
    pub limits: Limits,
}

#[derive(Debug, Clone, Serialize)]
pub struct Limits {
    pub deadline: Duration,
    pub max_rounds: usize,
    pub max_tool_calls: usize,
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
    pub max_tool_result_bytes: usize,
    pub max_output_tokens: usize,
    pub max_tokens_per_response: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            deadline: Duration::from_secs(180),
            max_rounds: 8,
            max_tool_calls: 12,
            max_request_bytes: 128 * 1024,
            max_response_bytes: 256 * 1024,
            max_tool_result_bytes: 16 * 1024,
            max_output_tokens: 16_384,
            max_tokens_per_response: 2_048,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Tool {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

pub struct Agent {
    config: AgentConfig,
    endpoint: Url,
    client: Client,
}

impl Agent {
    pub fn new(config: AgentConfig) -> Result<Self> {
        ensure!(!config.model.trim().is_empty(), "model is required");
        ensure!(
            config
                .temperature
                .is_none_or(|value| (0.0..=2.0).contains(&value)),
            "temperature must be between 0 and 2"
        );
        let limits = &config.limits;
        ensure!(
            !limits.deadline.is_zero()
                && limits.deadline <= Duration::from_secs(3600)
                && (1..=100).contains(&limits.max_rounds)
                && limits.max_tool_calls <= 1000
                && (1024..=4 * 1024 * 1024).contains(&limits.max_request_bytes)
                && (1024..=4 * 1024 * 1024).contains(&limits.max_response_bytes)
                && (128..=limits.max_request_bytes).contains(&limits.max_tool_result_bytes)
                && limits.max_output_tokens > 0
                && limits.max_tokens_per_response > 0,
            "invalid model execution limits"
        );
        let endpoint = validate_endpoint(&config.endpoint, config.allow_external)?;
        let mut builder = Client::builder().redirect(reqwest::redirect::Policy::none());
        if is_loopback(&endpoint) {
            builder = builder
                .no_proxy()
                .resolve("localhost", SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0));
        }
        Ok(Self {
            config,
            endpoint,
            client: builder.build().map_err(reqwest::Error::without_url)?,
        })
    }

    /// Persist the user prompt, assistant messages, and tool results on each turn.
    /// The executor supplies only local investigation operations.
    #[allow(clippy::too_many_arguments)]
    pub async fn run(
        &self,
        history_db: &Path,
        session: &str,
        system: &str,
        trace_context: &Value,
        prompt: &str,
        tools: &[Tool],
        cancelled: &AtomicBool,
        mut execute: impl FnMut(&str, Value) -> Result<Value>,
        mut on_delta: impl FnMut(&str),
    ) -> Result<String> {
        ensure!(
            (1..=128).contains(&session.len()),
            "invalid model session name"
        );
        let started = Instant::now();
        let stop_at = started + self.config.limits.deadline;
        let key = model_key(self.config.api_key_env.as_deref());
        let redact = Redact::new(
            &self.config.endpoint,
            &self.endpoint,
            key.as_ref().ok().and_then(|key| key.as_deref()),
        );
        let safe_session = redact.text(session);
        let run = TraceRun::start(
            &history_db.with_file_name(crate::trace::FILE_NAME),
            &safe_session,
            &redact.value(&json!({
                "lia_version": env!("CARGO_PKG_VERSION"),
                "model": self.config.model,
                "endpoint_origin": self.endpoint.origin().ascii_serialization(),
                "temperature": self.config.temperature,
                "allow_external": self.config.allow_external,
                "authentication_configured": self.config.api_key_env.is_some(),
                "limits": self.config.limits,
                "system_sha256": format!("{:x}", Sha256::digest(system.as_bytes())),
            })),
        )?;
        let audit = Audit { run, redact };
        let mut messages = vec![json!({"role": "user", "content": prompt})];
        let mut remaining_tokens = self.config.limits.max_output_tokens;
        let mut remaining_tools = self.config.limits.max_tool_calls;
        let mut history_turn = None;
        let result = async {
            audit.body(
                "run.context",
                None,
                None,
                json!({}),
                &serde_json::to_vec(&json!({
                    "system_prompt": system,
                    "user_prompt": prompt,
                    "context": trace_context,
                    "tool_declarations": tools,
                }))?,
                "application/json",
            )?;
            ensure!(!prompt.trim().is_empty(), "investigation prompt is empty");
            check_running(stop_at, cancelled)?;
            let key = key?;
            let allowed = validate_tools(tools)?;
            let history = History::open(history_db)?;
            let mut prior = history.recent(&safe_session, self.config.limits.max_request_bytes)?;
            let turn = history.start(
                &safe_session,
                &audit.redact.text(system),
                &audit.messages(&messages),
            )?;
            history_turn = Some((history, turn));
            let (history, turn) = history_turn.as_ref().context("missing model transcript")?;
            audit.record(
                "run.transcript",
                None,
                None,
                &json!({"history_turn_id": turn}),
            )?;
            for step in 0..self.config.limits.max_rounds {
                let round = step + 1;
                check_running(stop_at, cancelled)?;
                let max_tokens = remaining_tokens.min(self.config.limits.max_tokens_per_response);
                let candidates = prior.turn_ids();
                let request = self.request(system, tools, &mut prior.turns, &messages, max_tokens);
                audit.record(
                    "context",
                    Some(round),
                    None,
                    &json!({
                        "completed_history_turns": prior.completed,
                        "candidate_turn_ids": candidates,
                        "retained_turn_ids": prior.turn_ids(),
                        "current_message_count": messages.len(),
                        "request_bytes": request.as_ref().ok().map(Vec::len),
                        "request_byte_limit": self.config.limits.max_request_bytes,
                        "remaining_output_tokens": remaining_tokens,
                        "remaining_tool_calls": remaining_tools,
                    }),
                )?;
                let request = request?;
                audit.body(
                    "model.request",
                    Some(round),
                    None,
                    json!({"max_tokens":max_tokens}),
                    &request,
                    "application/json",
                )?;

                let (message, calls, answer, output_tokens) = self
                    .model_round(
                        &audit,
                        round,
                        request,
                        key.as_deref(),
                        stop_at,
                        cancelled,
                        &mut on_delta,
                    )
                    .await?;
                if output_tokens.is_some_and(|tokens| tokens > max_tokens) {
                    return Err(RunStop::Limited("model exceeded its output token limit").into());
                }
                remaining_tokens -= output_tokens.unwrap_or(max_tokens);
                messages.push(message);
                history.update(*turn, &audit.messages(&messages), "running", None)?;
                if calls.is_empty() {
                    ensure!(!answer.trim().is_empty(), "model returned an empty answer");
                    return Ok(answer);
                }

                if calls.len() > remaining_tools {
                    return Err(RunStop::Limited("model tool-call budget exhausted").into());
                }
                if round == self.config.limits.max_rounds || remaining_tokens == 0 {
                    return Err(RunStop::Limited(
                        "model round or token budget exhausted before tool execution",
                    )
                    .into());
                }
                for call in &calls {
                    if !allowed.contains(call.name.as_str()) {
                        let reason = "model requested a tool outside the declared allowlist";
                        audit.record(
                            "tool.rejected",
                            Some(round),
                            Some(&call.id),
                            &json!({
                                "name": call.name,
                                "reason": reason,
                            }),
                        )?;
                        bail!(reason);
                    }
                }
                for call in calls {
                    check_running(stop_at, cancelled)?;
                    let content = self.execute_tool(&audit, round, &mut execute, call)?;
                    messages.push(json!({
                        "role": "tool",
                        "tool_call_id": content.0,
                        "content": content.1
                    }));
                    history.update(*turn, &audit.messages(&messages), "running", None)?;
                    remaining_tools -= 1;
                    check_running(stop_at, cancelled)?;
                }
            }
            Err(RunStop::Limited("model round budget exhausted").into())
        }
        .await;
        let error = result.as_ref().err().map(|error| format!("{error:#}"));
        if let Some((history, turn)) = history_turn {
            let safe_error = error.as_deref().map(|text| audit.redact.text(text));
            if let Err(history_error) = history.update(
                turn,
                &audit.messages(&messages),
                if result.is_ok() { "complete" } else { "failed" },
                safe_error.as_deref(),
            ) {
                audit.finish(
                    "failed",
                    elapsed_ms(started),
                    Some(&history_error.to_string()),
                )?;
                return Err(history_error);
            }
        }
        audit.finish(
            result.as_ref().err().map_or("completed", exit_status),
            elapsed_ms(started),
            error.as_deref(),
        )?;
        result
    }

    fn request(
        &self,
        system: &str,
        tools: &[Tool],
        prior: &mut Vec<PriorTurn>,
        current: &[Value],
        max_tokens: usize,
    ) -> Result<Vec<u8>> {
        let declarations: Vec<_> = tools
            .iter()
            .map(|tool| json!({"type": "function", "function": tool}))
            .collect();
        loop {
            let mut messages = vec![json!({"role": "system", "content": system})];
            messages.extend(
                prior
                    .iter()
                    .rev()
                    .flat_map(|turn| turn.messages.iter().cloned()),
            );
            messages.extend_from_slice(current);
            let mut payload = json!({
                "model": self.config.model,
                "messages": messages,
                "stream": true,
                "max_tokens": max_tokens,
            });
            if !declarations.is_empty() {
                payload["tools"] = json!(declarations);
            }
            if let Some(temperature) = self.config.temperature {
                payload["temperature"] = json!(temperature);
            }
            let bytes = serde_json::to_vec(&payload)?;
            if bytes.len() <= self.config.limits.max_request_bytes {
                return Ok(bytes);
            }
            if prior.pop().is_none() {
                return Err(RunStop::Limited(
                    "current messages and tool declarations exceed the request byte limit",
                )
                .into());
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn model_round(
        &self,
        audit: &Audit,
        round: usize,
        request: Vec<u8>,
        key: Option<&str>,
        stop_at: Instant,
        cancelled: &AtomicBool,
        on_delta: &mut impl FnMut(&str),
    ) -> Result<(Value, Vec<Call>, String, Option<usize>)> {
        let mut capture = ProviderCapture::new();
        let exchange = tokio::select! {
            _ = wait_for_cancel(cancelled) => Err(RunStop::Cancelled.into()),
            response = time::timeout_at(stop_at, self.complete(request, key, &mut capture, on_delta)) => {
                response.unwrap_or_else(|_| Err(RunStop::Limited("model execution deadline exceeded").into()))
            }
        };
        let output_tokens = capture.completion.output_tokens;
        let partial = capture.completion.trace_snapshot();
        let outcome = exchange.and_then(|()| std::mem::take(&mut capture.completion).finish());
        let status = outcome.as_ref().err().map_or("completed", exit_status);
        let data = json!({
            "status": status,
            "http_status": capture.http_status,
            "content_type": capture.content_type,
            "duration_ms": elapsed_ms(capture.started),
            "headers_after_ms": capture.headers_after_ms,
            "first_body_after_ms": capture.first_body_after_ms,
            "outbound_started": capture.outbound_started,
            "received_byte_count": capture.received_byte_count,
            "body_complete": capture.body_complete,
            "body_truncated": capture.body_truncated,
            "stream_done": capture.stream_done,
            "error": outcome.as_ref().err().map(|error| format!("{error:#}")),
        });
        let content_type = match capture.media_type() {
            "application/json" => "application/json",
            "text/event-stream" => "text/event-stream",
            _ => "application/octet-stream",
        };
        audit.body(
            "model.response",
            Some(round),
            None,
            data,
            &capture.body,
            content_type,
        )?;
        let decoded = json!({
            "message": outcome.as_ref().ok().map(|(message, _, _)| message),
            "partial": partial,
        });
        audit.body(
            "model.completion",
            Some(round),
            None,
            json!({
                "status":status,
                "output_tokens": output_tokens,
                "finish_reason": partial["finish_reason"],
                "tool_call_count": partial["tool_calls"].as_array().map(Vec::len),
            }),
            &serde_json::to_vec(&decoded)?,
            "application/json",
        )?;
        let (message, calls, answer) = outcome?;
        check_running(stop_at, cancelled)?;
        Ok((message, calls, answer, output_tokens))
    }

    fn execute_tool(
        &self,
        audit: &Audit,
        round: usize,
        execute: &mut impl FnMut(&str, Value) -> Result<Value>,
        call: Call,
    ) -> Result<(String, String)> {
        audit.body(
            "tool.start",
            Some(round),
            Some(&call.id),
            json!({
                "name": call.name,
            }),
            &serde_json::to_vec(&call.arguments)?,
            "application/json",
        )?;
        let started = Instant::now();
        let outcome = execute(&call.name, call.arguments);
        let duration_ms = elapsed_ms(started);
        let error = outcome.as_ref().err().map(|error| format!("{error:#}"));
        let result = outcome.unwrap_or_else(|error| json!({"error": error.to_string()}));
        let body = serde_json::to_string(&result)?;
        let truncated = body.len() > self.config.limits.max_tool_result_bytes;
        audit.body(
            "tool.finish",
            Some(round),
            Some(&call.id),
            json!({
                "name": call.name,
                "status": if error.is_some() { "failed" } else { "completed" },
                "duration_ms": duration_ms,
                "error": error,
                "outbound_truncated": truncated,
            }),
            body.as_bytes(),
            "application/json",
        )?;
        let content = if truncated {
            json!({
                "error": "Tool result exceeded the byte limit. Request a narrower result.",
                "truncated": true
            })
            .to_string()
        } else {
            body
        };
        Ok((call.id, content))
    }

    async fn complete(
        &self,
        request: Vec<u8>,
        key: Option<&str>,
        capture: &mut ProviderCapture,
        on_delta: &mut impl FnMut(&str),
    ) -> Result<()> {
        let mut outgoing = self
            .client
            .post(self.endpoint.clone())
            .header("Content-Type", "application/json")
            .header("Accept", "text/event-stream, application/json")
            .body(request);
        if let Some(key) = key {
            outgoing = outgoing.bearer_auth(key);
        }
        capture.outbound_started = true;
        let response = outgoing.send().await.map_err(reqwest::Error::without_url)?;
        receive(
            response,
            self.config.limits.max_response_bytes,
            capture,
            on_delta,
        )
        .await
    }
}

fn model_key(var: Option<&str>) -> Result<Option<String>> {
    var.map(|var| {
        let key = std::env::var(var).with_context(|| format!("{var} is required"))?;
        ensure!(!key.trim().is_empty(), "{var} is empty");
        Ok(key)
    })
    .transpose()
}

struct Audit {
    run: TraceRun,
    redact: Redact,
}

impl Audit {
    fn record(
        &self,
        kind: &str,
        round: Option<usize>,
        call_id: Option<&str>,
        data: &Value,
    ) -> Result<()> {
        let call_id = call_id.map(|id| self.redact.text(id));
        self.run
            .record(kind, round, call_id.as_deref(), &self.redact.value(data))
    }

    fn body(
        &self,
        kind: &str,
        round: Option<usize>,
        call_id: Option<&str>,
        mut data: Value,
        body: &[u8],
        format: &str,
    ) -> Result<()> {
        let safe_body = self.redact.bytes(body);
        data["captured_byte_count"] = json!(body.len());
        data["stored_byte_count"] = json!(safe_body.len());
        data["body_redacted"] = json!(matches!(safe_body, Cow::Owned(_)));
        let call_id = call_id.map(|id| self.redact.text(id));
        self.run.record_with_body(
            kind,
            round,
            call_id.as_deref(),
            &self.redact.value(&data),
            &safe_body,
            format,
        )
    }

    fn finish(&self, status: &str, duration_ms: u64, error: Option<&str>) -> Result<()> {
        self.run.finish_with_data(
            status,
            &self
                .redact
                .value(&json!({"duration_ms": duration_ms, "error": error})),
        )
    }

    fn messages(&self, messages: &[Value]) -> Vec<Value> {
        messages
            .iter()
            .map(|message| self.redact.value(message))
            .collect()
    }
}

struct Redact {
    values: Vec<String>,
    encoded: Vec<String>,
}

impl Redact {
    fn new(endpoint_config: &str, endpoint: &Url, key: Option<&str>) -> Self {
        let mut values = vec![endpoint.as_str().to_owned()];
        let endpoint_config = endpoint_config.trim();
        if endpoint_config.trim_end_matches('/') != endpoint.origin().ascii_serialization() {
            values.push(endpoint_config.to_owned());
        }
        if let Some(key) = key {
            values.push(key.to_owned());
        }
        values.sort_unstable_by_key(|value| std::cmp::Reverse(value.len()));
        values.dedup();
        let encoded = values
            .iter()
            .filter_map(|value| {
                let quoted = serde_json::to_string(value).ok()?;
                let encoded = &quoted[1..quoted.len() - 1];
                (encoded != value).then(|| encoded.to_owned())
            })
            .collect();
        Self { values, encoded }
    }

    fn text<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let mut result = Cow::Borrowed(text);
        for secret in &self.values {
            if result.contains(secret) {
                result = Cow::Owned(result.replace(secret, "[REDACTED]"));
            }
        }
        result
    }

    fn value(&self, value: &Value) -> Value {
        if value.is_string() {
            return json!(self.text(value.as_str().unwrap()));
        }
        match value {
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| self.value(item)).collect())
            }
            Value::Object(items) => Value::Object(
                items
                    .iter()
                    .map(|(name, value)| (self.text(name).into_owned(), self.value(value)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    fn bytes<'a>(&self, body: &'a [u8]) -> Cow<'a, [u8]> {
        let mut result = Cow::Borrowed(body);
        for secret in self.encoded.iter().chain(&self.values) {
            let needle = secret.as_bytes();
            let mut remaining = result.as_ref();
            let Some(mut offset) = remaining
                .windows(needle.len())
                .position(|window| window == needle)
            else {
                continue;
            };
            let mut out = Vec::new();
            loop {
                out.extend_from_slice(&remaining[..offset]);
                out.extend_from_slice(b"[REDACTED]");
                remaining = &remaining[offset + needle.len()..];
                let Some(next) = remaining
                    .windows(needle.len())
                    .position(|window| window == needle)
                else {
                    break;
                };
                offset = next;
            }
            out.extend_from_slice(remaining);
            result = Cow::Owned(out);
        }
        result
    }
}

fn validate_endpoint(raw: &str, allow_external: bool) -> Result<Url> {
    let mut url = Url::parse(raw.trim()).context("invalid model endpoint URL")?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "use an HTTP(S) model URL without user information, query, or fragment"
    );
    if !is_loopback(&url) {
        ensure!(
            allow_external && url.scheme() == "https",
            "an external model requires HTTPS and explicit permission to send investigation data"
        );
    }
    let mut path = url.path().trim_end_matches('/').to_owned();
    if !path.ends_with("/chat/completions") {
        if path.is_empty() {
            path += "/v1";
        }
        path += "/chat/completions";
    }
    url.set_path(&path);
    Ok(url)
}

fn is_loopback(url: &Url) -> bool {
    let host = url.host_str().unwrap_or_default();
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn validate_tools(tools: &[Tool]) -> Result<HashSet<&str>> {
    let mut allowed = HashSet::new();
    for tool in tools {
        ensure!(
            (1..=64).contains(&tool.name.len())
                && tool
                    .name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                && tool.parameters.is_object(),
            "invalid model tool declaration"
        );
        ensure!(
            allowed.insert(tool.name.as_str()),
            "duplicate model tool name"
        );
    }
    Ok(allowed)
}

#[derive(Debug)]
enum RunStop {
    Cancelled,
    Limited(&'static str),
}

impl fmt::Display for RunStop {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => out.write_str("model run cancelled"),
            Self::Limited(reason) => out.write_str(reason),
        }
    }
}

impl std::error::Error for RunStop {}

fn exit_status(error: &anyhow::Error) -> &'static str {
    match error.downcast_ref::<RunStop>() {
        Some(RunStop::Cancelled) => "cancelled",
        Some(RunStop::Limited(_)) => "limited",
        None => "failed",
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn check_running(stop_at: Instant, cancelled: &AtomicBool) -> Result<()> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(RunStop::Cancelled.into());
    }
    if Instant::now() >= stop_at {
        return Err(RunStop::Limited("model execution deadline exceeded").into());
    }
    Ok(())
}

async fn wait_for_cancel(cancelled: &AtomicBool) {
    while !cancelled.load(Ordering::Relaxed) {
        time::sleep(Duration::from_millis(25)).await;
    }
}

struct History(Connection);

struct PriorTurn {
    id: i64,
    messages: Vec<Value>,
}

struct PriorHistory {
    completed: i64,
    turns: Vec<PriorTurn>,
}

impl PriorHistory {
    fn turn_ids(&self) -> Vec<i64> {
        self.turns.iter().map(|turn| turn.id).collect()
    }
}

impl History {
    fn open(path: &Path) -> Result<Self> {
        let connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(3))?;
        connection.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS agent_turns (
                 id INTEGER PRIMARY KEY,
                 session TEXT NOT NULL,
                 started_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                 updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                 system_prompt TEXT NOT NULL,
                 system_sha256 TEXT NOT NULL,
                 messages TEXT NOT NULL,
                 status TEXT NOT NULL CHECK (status IN ('running', 'complete', 'failed')),
                 error TEXT
             );
             CREATE INDEX IF NOT EXISTS agent_turns_session_id ON agent_turns(session, id);",
        )?;
        Ok(Self(connection))
    }

    fn recent(&self, session: &str, max_bytes: usize) -> Result<PriorHistory> {
        let completed = self.0.query_row(
            "SELECT count(*) FROM agent_turns WHERE session = ? AND status = 'complete'",
            [session],
            |row| row.get::<_, i64>(0),
        )?;
        let mut statement = self.0.prepare(
            "SELECT id, messages FROM agent_turns WHERE session = ? AND status = 'complete'
               AND length(CAST(messages AS BLOB)) <= ?
             ORDER BY id DESC LIMIT 32",
        )?;
        let entries = statement.query_map(params![session, max_bytes as i64], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut turns = Vec::new();
        let mut bytes = 0;
        for entry in entries {
            let (id, entry) = entry?;
            bytes += entry.len();
            if bytes > max_bytes {
                break;
            }
            turns.push(PriorTurn {
                id,
                messages: serde_json::from_str(&entry)?,
            });
        }
        Ok(PriorHistory { completed, turns })
    }

    fn start(&self, session: &str, system: &str, messages: &[Value]) -> Result<i64> {
        self.0.execute(
            "INSERT INTO agent_turns (session, system_prompt, system_sha256, messages, status)
             VALUES (?, ?, ?, ?, 'running')",
            params![
                session,
                system,
                format!("{:x}", Sha256::digest(system.as_bytes())),
                serde_json::to_string(messages)?
            ],
        )?;
        Ok(self.0.last_insert_rowid())
    }

    fn update(&self, id: i64, messages: &[Value], status: &str, error: Option<&str>) -> Result<()> {
        self.0.execute(
            "UPDATE agent_turns SET messages = ?, status = ?, error = ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?",
            params![serde_json::to_string(messages)?, status, error, id],
        )?;
        Ok(())
    }
}

#[derive(Default)]
struct Completion {
    content: String,
    fragments: BTreeMap<u64, Fragments>,
    finish_reason: Option<String>,
    output_tokens: Option<usize>,
}

#[derive(Default)]
struct Fragments {
    id: String,
    name: String,
    arguments: String,
}

struct Call {
    id: String,
    name: String,
    arguments: Value,
}

impl Completion {
    fn trace_snapshot(&self) -> Value {
        let tools: Vec<_> = self
            .fragments
            .iter()
            .map(|(position, call)| {
                json!({
                    "index": position,
                    "id": call.id,
                    "name": call.name,
                    "arguments": call.arguments,
                })
            })
            .collect();
        json!({
            "content": self.content,
            "finish_reason": self.finish_reason,
            "tool_calls": tools,
            "output_tokens": self.output_tokens,
        })
    }

    fn consume(&mut self, envelope: Value, on_delta: &mut impl FnMut(&str)) -> Result<()> {
        ensure!(
            envelope.get("error").is_none(),
            "model stream reported an error"
        );
        if let Some(tokens) = envelope["usage"]["completion_tokens"].as_u64() {
            self.output_tokens = usize::try_from(tokens).ok();
        }
        let choices = envelope["choices"]
            .as_array()
            .context("model response omitted choices")?;
        ensure!(choices.len() <= 1, "expected only one model choice");
        let Some(choice) = choices.first() else {
            return Ok(());
        };
        ensure!(
            self.finish_reason.is_none(),
            "model sent another choice after finishing"
        );
        let streaming = choice.get("delta").is_some();
        let delta = if streaming {
            &choice["delta"]
        } else {
            &choice["message"]
        };
        if let Some(text) = delta["content"].as_str() {
            self.content.push_str(text);
            on_delta(text);
        }
        if let Some(calls) = delta["tool_calls"].as_array() {
            for (position, item) in calls.iter().enumerate() {
                let index = if streaming {
                    item["index"].as_u64().context("missing tool-call index")?
                } else {
                    position as u64
                };
                ensure!(
                    item["type"].as_str().is_none_or(|kind| kind == "function"),
                    "unsupported model tool-call type"
                );
                let call = self.fragments.entry(index).or_default();
                append(&mut call.id, &item["id"]);
                append(&mut call.name, &item["function"]["name"]);
                append(&mut call.arguments, &item["function"]["arguments"]);
            }
        }
        if let Some(reason) = choice["finish_reason"].as_str() {
            self.finish_reason = Some(reason.to_owned());
        }
        Ok(())
    }

    fn finish(self) -> Result<(Value, Vec<Call>, String)> {
        ensure!(
            matches!(self.finish_reason.as_deref(), Some("stop" | "tool_calls")),
            "model did not complete its response"
        );
        ensure!(
            self.finish_reason.as_deref() != Some("tool_calls") || !self.fragments.is_empty(),
            "model response declared tool calls but supplied none"
        );
        let mut calls = Vec::new();
        let mut serialized_calls = Vec::new();
        let mut ids = HashSet::new();
        for (index, (position, fragments)) in self.fragments.into_iter().enumerate() {
            ensure!(
                position == index as u64
                    && !fragments.id.is_empty()
                    && ids.insert(fragments.id.clone())
                    && !fragments.name.is_empty(),
                "model returned an invalid or duplicate tool-call identity"
            );
            let arguments = serde_json::from_str::<Value>(&fragments.arguments)
                .context("model tool arguments are not valid JSON")?;
            ensure!(
                arguments.is_object(),
                "model tool arguments must be an object"
            );
            serialized_calls.push(json!({
                "id": fragments.id,
                "type": "function",
                "function": {"name": fragments.name, "arguments": fragments.arguments}
            }));
            calls.push(Call {
                id: fragments.id,
                name: fragments.name,
                arguments,
            });
        }
        let mut message = json!({"role": "assistant", "content": self.content});
        if !serialized_calls.is_empty() {
            message["tool_calls"] = json!(serialized_calls);
        }
        Ok((message, calls, self.content))
    }
}

fn append(target: &mut String, value: &Value) {
    if let Some(part) = value.as_str() {
        target.push_str(part);
    }
}

struct ProviderCapture {
    started: Instant,
    outbound_started: bool,
    http_status: Option<u16>,
    content_type: Option<String>,
    headers_after_ms: Option<u64>,
    first_body_after_ms: Option<u64>,
    received_byte_count: usize,
    body: Vec<u8>,
    body_complete: bool,
    body_truncated: bool,
    stream_done: bool,
    completion: Completion,
}

impl ProviderCapture {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            outbound_started: false,
            http_status: None,
            content_type: None,
            headers_after_ms: None,
            first_body_after_ms: None,
            received_byte_count: 0,
            body: Vec::new(),
            body_complete: false,
            body_truncated: false,
            stream_done: false,
            completion: Completion::default(),
        }
    }

    fn media_type(&self) -> &str {
        self.content_type
            .as_deref()
            .unwrap_or_default()
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
    }
}

async fn receive(
    mut response: Response,
    max_bytes: usize,
    capture: &mut ProviderCapture,
    on_delta: &mut impl FnMut(&str),
) -> Result<()> {
    let status = response.status();
    capture.http_status = Some(status.as_u16());
    capture.headers_after_ms = Some(elapsed_ms(capture.started));
    capture.content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let sse = capture
        .media_type()
        .eq_ignore_ascii_case("text/event-stream");
    let mut stream = EventStream::default();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        capture
            .first_body_after_ms
            .get_or_insert_with(|| elapsed_ms(capture.started));
        capture.received_byte_count += chunk.len();
        let take = chunk.len().min(max_bytes - capture.body.len());
        capture.body.extend_from_slice(&chunk[..take]);
        if take < chunk.len() {
            capture.body_truncated = true;
            if status.is_success() {
                return Err(RunStop::Limited("model response exceeded the byte limit").into());
            }
            break;
        }
        if status.is_success() && sse && stream.push(&chunk, &mut capture.completion, on_delta)? {
            capture.stream_done = true;
            return Ok(());
        }
    }
    capture.body_complete = !capture.body_truncated;
    ensure!(status.is_success(), "model endpoint returned HTTP {status}");
    if sse {
        capture.stream_done = stream.push(b"\n\n", &mut capture.completion, on_delta)?;
    } else {
        capture
            .completion
            .consume(serde_json::from_slice(&capture.body)?, on_delta)?;
    }
    Ok(())
}

#[derive(Default)]
struct EventStream {
    line: Vec<u8>,
    data: Vec<u8>,
}

impl EventStream {
    fn push(
        &mut self,
        chunk: &[u8],
        completion: &mut Completion,
        on_delta: &mut impl FnMut(&str),
    ) -> Result<bool> {
        for line in chunk.split_inclusive(|byte| *byte == b'\n') {
            self.line.extend_from_slice(line);
            if !self.line.ends_with(b"\n") {
                continue;
            }
            let line = self
                .line
                .strip_suffix(b"\r\n")
                .unwrap_or(&self.line[..self.line.len() - 1]);
            if line.is_empty() && !self.data.is_empty() {
                if self.data == b"[DONE]" {
                    return Ok(true);
                }
                completion.consume(serde_json::from_slice(&self.data)?, on_delta)?;
                self.data.clear();
            } else if let Some(data) = line.strip_prefix(b"data:") {
                if !self.data.is_empty() {
                    self.data.push(b'\n');
                }
                self.data
                    .extend_from_slice(data.strip_prefix(b" ").unwrap_or(data));
            }
            self.line.clear();
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_requires_consent_and_does_not_accept_embedded_credentials() {
        assert!(validate_endpoint("https://model.example/v1", false).is_err());
        assert!(validate_endpoint("http://model.example/v1", true).is_err());
        assert!(validate_endpoint("https://key@model.example/v1", true).is_err());
        assert_eq!(
            validate_endpoint("http://127.0.0.1:11434/v1/", false)
                .unwrap()
                .as_str(),
            "http://127.0.0.1:11434/v1/chat/completions"
        );
        assert_eq!(
            validate_endpoint("https://model.example/custom/chat/completions", true)
                .unwrap()
                .as_str(),
            "https://model.example/custom/chat/completions"
        );
    }

    #[test]
    fn streaming_tool_calls_coalesce_fragments_and_ignore_reasoning() {
        let wire = [
            r#"data: {"choices":[{"delta":{"reasoning_content":"hidden"}}]}"#,
            r#"data: {"choices":[{"delta":{"content":"Checking π","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"que","arguments":"{\"q\":"}}]}}]}"#,
            r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"ry","arguments":"\"status\"}"}}]},"finish_reason":"tool_calls"}]}"#,
            r#"data: {"choices":[],"usage":{"completion_tokens":5}}"#,
            "data: [DONE]",
        ]
        .join("\r\n\r\n") + "\r\n\r\n";
        let mut sse = EventStream::default();
        let mut completion = Completion::default();
        let mut displayed = String::new();
        for chunk in wire.as_bytes().chunks(3) {
            sse.push(chunk, &mut completion, &mut |delta| {
                displayed.push_str(delta)
            })
            .unwrap();
        }
        assert_eq!(completion.output_tokens, Some(5));
        let (message, calls, _) = completion.finish().unwrap();
        assert_eq!(displayed, "Checking π");
        assert_eq!(message["content"], "Checking π");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].name, "query");
        assert_eq!(calls[0].arguments, json!({"q": "status"}));
    }

    #[test]
    fn resume_uses_completed_turns_within_byte_budget() {
        let history = History::open(Path::new(":memory:")).unwrap();
        let first = vec![json!({"role":"user","content":"first"})];
        let second = vec![json!({"role":"user","content":"second"})];
        let id = history.start("session", "system v1", &first).unwrap();
        history.update(id, &first, "complete", None).unwrap();
        history.start("session", "system v2", &second).unwrap();
        let recent = history.recent("session", 1000).unwrap();
        assert_eq!(recent.completed, 1);
        assert_eq!(recent.turns[0].messages, first);
        assert!(history.recent("session", 1).unwrap().turns.is_empty());
        assert!(history.recent("other", 1000).unwrap().turns.is_empty());
    }

    #[tokio::test]
    async fn model_loop_passes_structured_tool_results_and_persists_the_turn() {
        use axum::{Json, Router, extract::State, routing::post};
        use std::sync::{Arc, Mutex};

        async fn reply(
            State(requests): State<Arc<Mutex<Vec<Value>>>>,
            Json(request): Json<Value>,
        ) -> Json<Value> {
            let mut requests = requests.lock().unwrap();
            requests.push(request);
            if requests.len() == 1 {
                Json(json!({"choices": [{
                    "message": {
                        "content": null,
                        "tool_calls": [{
                            "type": "function",
                            "id": "call-local-query",
                            "function": {"name": "query", "arguments": "{\"text\":\"error\"}"}
                        }]
                    },
                    "finish_reason": "tool_calls"
                }]}))
            } else {
                Json(json!({"choices": [{
                    "message": {"content": "The matching record is #42."},
                    "finish_reason": "stop"
                }]}))
            }
        }

        let requests = Arc::new(Mutex::new(Vec::new()));
        let mock = Router::new()
            .route("/v1/chat/completions", post(reply))
            .with_state(requests.clone());
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

        let agent = Agent::new(AgentConfig {
            endpoint,
            model: "fixture".into(),
            api_key_env: None,
            allow_external: false,
            temperature: None,
            limits: Limits::default(),
        })
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("investigation.sqlite");
        let tools = [Tool {
            name: "query".into(),
            description: "Read matching records".into(),
            parameters: json!({"type":"object"}),
        }];
        let mut calls = 0;
        let mut deltas = String::new();
        let answer = agent
            .run(
                &database,
                "fixture",
                "Analyze local evidence.",
                &json!({"skill_catalog":[{"name":"querying"}]}),
                "Find errors.",
                &tools,
                &AtomicBool::new(false),
                |name, arguments| {
                    calls += 1;
                    assert_eq!(name, "query");
                    assert_eq!(arguments, json!({"text":"error"}));
                    Ok(json!({"items":[{"id":42}]}))
                },
                |delta| deltas.push_str(delta),
            )
            .await
            .unwrap();
        server.abort();

        assert_eq!(calls, 1);
        assert_eq!(deltas, answer);
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0]["model"], "fixture");
        assert_eq!(requests[0]["stream"], true);
        assert_eq!(
            requests[1]["messages"][3]["tool_call_id"],
            "call-local-query"
        );
        let result: Value =
            serde_json::from_str(requests[1]["messages"][3]["content"].as_str().unwrap()).unwrap();
        assert_eq!(result["items"][0]["id"], 42);

        let history = History::open(&database).unwrap();
        let turns = history.recent("fixture", 10_000).unwrap();
        assert_eq!(turns.turns.len(), 1);
        assert_eq!(turns.turns[0].messages[3]["content"], answer);
        let system: String = history
            .0
            .query_row(
                "SELECT system_prompt FROM agent_turns WHERE session = 'fixture'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(system, "Analyze local evidence.");

        let events = trace_events(&database);
        let context = event(&events, "run.context");
        assert_eq!(
            event_json(context)["context"]["skill_catalog"][0]["name"],
            "querying"
        );
        assert_eq!(event_json(event(&events, "model.request")), requests[0]);
        let tool_finish = event(&events, "tool.finish");
        assert_eq!(tool_finish["call_id"], "call-local-query");
        assert_eq!(tool_finish["data"]["status"], "completed");
        assert_eq!(event_json(tool_finish), json!({"items":[{"id":42}]}));
        assert_eq!(events[0]["run"]["status"], "completed");
    }

    #[tokio::test]
    async fn trace_preserves_http_errors_and_malformed_streams() {
        use axum::{Router, http::StatusCode, routing::post};

        let server_endpoint = "/private-fixture-path/chat/completions";
        for (http_status, content_type, wire, message) in [
            (
                StatusCode::BAD_REQUEST,
                "application/json",
                r#"{"detail":"fixture error"}"#,
                "HTTP 400",
            ),
            (
                StatusCode::OK,
                "text/event-stream",
                "data: broken-json\n\n",
                "expected value",
            ),
        ] {
            let router = Router::new().route(
                server_endpoint,
                post(move || async move { (http_status, [("content-type", content_type)], wire) }),
            );
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            let agent = Agent::new(AgentConfig {
                endpoint: format!("{origin}{server_endpoint}"),
                model: "fixture".into(),
                api_key_env: None,
                allow_external: false,
                temperature: None,
                limits: Limits::default(),
            })
            .unwrap();
            let dir = tempfile::tempdir().unwrap();
            let database = dir.path().join("investigation.sqlite");
            let error = agent
                .run(
                    &database,
                    "fixture",
                    "System",
                    &Value::Null,
                    "Prompt",
                    &[],
                    &AtomicBool::new(false),
                    |_, _| unreachable!(),
                    |_| {},
                )
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains(message));
            server.abort();
            let events = trace_events(&database);
            assert_eq!(events[0]["run"]["status"], "failed");
            assert_eq!(events[0]["run"]["metadata"]["endpoint_origin"], origin);
            assert!(
                !events
                    .iter()
                    .any(|event| event.to_string().contains(server_endpoint))
            );
            let response = event(&events, "model.response");
            assert_eq!(response["data"]["http_status"], http_status.as_u16());
            assert_eq!(response["data"]["status"], "failed");
            assert_eq!(response["body"]["content"], wire);
        }
    }

    #[tokio::test]
    async fn trace_preserves_the_prefix_received_before_cancellation() {
        use std::io::{Read, Write};

        const WIRE: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"trace prefix\"}}]}\n\n";
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (stop, server_stopped) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            connection
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut request = [0; 4096];
            assert!(connection.read(&mut request).unwrap() > 0);
            write!(connection,
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{WIRE}\r\n",
                WIRE.len()
            ).unwrap();
            let _ = server_stopped.recv_timeout(Duration::from_secs(3));
        });
        let agent = Agent::new(AgentConfig {
            endpoint,
            model: "fixture".into(),
            api_key_env: None,
            allow_external: false,
            temperature: None,
            limits: Limits {
                deadline: Duration::from_secs(2),
                ..Limits::default()
            },
        })
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("investigation.sqlite");
        let cancelled = AtomicBool::new(false);
        let error = agent
            .run(
                &database,
                "fixture",
                "System",
                &Value::Null,
                "Prompt",
                &[],
                &cancelled,
                |_, _| unreachable!(),
                |_| cancelled.store(true, Ordering::Relaxed),
            )
            .await
            .unwrap_err();
        let _ = stop.send(());
        server.join().unwrap();
        assert_eq!(exit_status(&error), "cancelled");
        let events = trace_events(&database);
        assert_eq!(events[0]["run"]["status"], "cancelled");
        let response = event(&events, "model.response");
        assert_eq!(response["data"]["status"], "cancelled");
        assert_eq!(response["data"]["http_status"], 200);
        assert_eq!(response["data"]["body_complete"], false);
        assert_eq!(response["body"]["content"], WIRE);
    }

    #[test]
    fn trace_masks_known_credentials_even_in_non_utf8_response_prefixes() {
        let endpoint = "https://model.example/private-fixture-path/chat/completions";
        let key = "fixture\\key";
        let redact = Redact::new(endpoint, &Url::parse(endpoint).unwrap(), Some(key));
        let payload = json!({"api":endpoint,"result":key});
        let redacted = redact.value(&payload);
        assert_eq!(redacted, json!({"api":"[REDACTED]","result":"[REDACTED]"}));
        let mut binary = serde_json::to_vec(&payload).unwrap();
        binary.push(0xff);
        let cleansed = redact.bytes(&binary);
        assert_eq!(
            &cleansed[..cleansed.len() - 1],
            serde_json::to_vec(&redacted).unwrap()
        );
        assert_eq!(cleansed.last(), Some(&0xff));
    }

    fn trace_events(history_path: &Path) -> Vec<Value> {
        let mut bytes = Vec::new();
        crate::trace::export(
            &history_path.with_file_name(crate::trace::FILE_NAME),
            1,
            &mut bytes,
        )
        .unwrap();
        std::str::from_utf8(&bytes)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn event<'a>(events: &'a [Value], kind: &str) -> &'a Value {
        events.iter().find(|event| event["kind"] == kind).unwrap()
    }

    fn event_json(event: &Value) -> Value {
        serde_json::from_str(event["body"]["content"].as_str().unwrap()).unwrap()
    }
}
