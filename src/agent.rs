use std::collections::{BTreeMap, HashSet};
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

#[derive(Debug, Clone)]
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
        ensure!(!prompt.trim().is_empty(), "investigation prompt is empty");
        let started = Instant::now();
        let stop_at = started + self.config.limits.deadline;
        check_running(stop_at, cancelled)?;
        let allowed = validate_tools(tools)?;
        let history = History::open(history_db)?;
        let mut prior = history.recent(session, self.config.limits.max_request_bytes)?;
        let mut messages = vec![json!({"role": "user", "content": prompt})];
        let mut remaining_tokens = self.config.limits.max_output_tokens;
        let mut remaining_tools = self.config.limits.max_tool_calls;
        let turn = history.start(session, system, &messages)?;
        let result = async {
            for step in 0..self.config.limits.max_rounds {
                check_running(stop_at, cancelled)?;
                let max_tokens = remaining_tokens.min(self.config.limits.max_tokens_per_response);
                let request = self.request(system, tools, &mut prior, &messages, max_tokens)?;
                let completion = tokio::select! {
                    _ = wait_for_cancel(cancelled) => bail!("model run cancelled"),
                    response = time::timeout_at(stop_at, self.complete(request, &mut on_delta)) => {
                        response.context("model execution deadline exceeded")??
                    }
                };
                check_running(stop_at, cancelled)?;
                let output_tokens = completion.output_tokens.unwrap_or(max_tokens);
                ensure!(output_tokens <= max_tokens, "model exceeded its output token limit");
                remaining_tokens -= output_tokens;
                let (message, calls, answer) = completion.finish()?;
                messages.push(message);
                history.update(turn, &messages, "running", None)?;
                if calls.is_empty() {
                    ensure!(!answer.trim().is_empty(), "model returned an empty answer");
                    return Ok(answer);
                }

                ensure!(
                    calls.len() <= remaining_tools,
                    "model tool-call budget exhausted"
                );
                ensure!(
                    step + 1 < self.config.limits.max_rounds && remaining_tokens > 0,
                    "model round or token budget exhausted before tool execution"
                );
                for call in &calls {
                    ensure!(
                        allowed.contains(call.name.as_str()),
                        "model requested a tool outside the declared allowlist"
                    );
                }
                for call in calls {
                    check_running(stop_at, cancelled)?;
                    let result = execute(&call.name, call.arguments)
                        .unwrap_or_else(|error| json!({"error": error.to_string()}));
                    let mut content = serde_json::to_string(&result)?;
                    if content.len() > self.config.limits.max_tool_result_bytes {
                        content = json!({
                            "error": "Tool result exceeded the byte limit. Request a narrower result.",
                            "truncated": true
                        })
                        .to_string();
                    }
                    messages.push(json!({
                        "role": "tool",
                        "tool_call_id": call.id,
                        "content": content
                    }));
                    history.update(turn, &messages, "running", None)?;
                    remaining_tools -= 1;
                    check_running(stop_at, cancelled)?;
                }
            }
            bail!("model round budget exhausted")
        }
        .await;
        match result {
            Ok(answer) => {
                history.update(turn, &messages, "complete", None)?;
                Ok(answer)
            }
            Err(error) => {
                let reason = error.to_string();
                history.update(turn, &messages, "failed", Some(&reason))?;
                Err(error)
            }
        }
    }

    fn request(
        &self,
        system: &str,
        tools: &[Tool],
        prior: &mut Vec<Vec<Value>>,
        current: &[Value],
        max_tokens: usize,
    ) -> Result<Vec<u8>> {
        let declarations: Vec<_> = tools
            .iter()
            .map(|tool| json!({"type": "function", "function": tool}))
            .collect();
        loop {
            let mut messages = vec![json!({"role": "system", "content": system})];
            messages.extend(prior.iter().rev().flatten().cloned());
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
            ensure!(
                prior.pop().is_some(),
                "current messages and tool declarations exceed the request byte limit"
            );
        }
    }

    async fn complete(
        &self,
        request: Vec<u8>,
        on_delta: &mut impl FnMut(&str),
    ) -> Result<Completion> {
        let mut outgoing = self
            .client
            .post(self.endpoint.clone())
            .header("Content-Type", "application/json")
            .header("Accept", "text/event-stream, application/json")
            .body(request);
        if let Some(var) = &self.config.api_key_env {
            let key = std::env::var(var).with_context(|| format!("{var} is required"))?;
            ensure!(!key.trim().is_empty(), "{var} is empty");
            outgoing = outgoing.bearer_auth(key);
        }
        let response = outgoing.send().await.map_err(reqwest::Error::without_url)?;
        ensure!(
            response.status().is_success(),
            "model endpoint returned HTTP {}",
            response.status()
        );
        receive(response, self.config.limits.max_response_bytes, on_delta).await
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

fn check_running(stop_at: Instant, cancelled: &AtomicBool) -> Result<()> {
    ensure!(!cancelled.load(Ordering::Relaxed), "model run cancelled");
    ensure!(
        Instant::now() < stop_at,
        "model execution deadline exceeded"
    );
    Ok(())
}

async fn wait_for_cancel(cancelled: &AtomicBool) {
    while !cancelled.load(Ordering::Relaxed) {
        time::sleep(Duration::from_millis(25)).await;
    }
}

struct History(Connection);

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

    fn recent(&self, session: &str, max_bytes: usize) -> Result<Vec<Vec<Value>>> {
        let mut statement = self.0.prepare(
            "SELECT messages FROM agent_turns WHERE session = ? AND status = 'complete'
               AND length(CAST(messages AS BLOB)) <= ?
             ORDER BY id DESC LIMIT 32",
        )?;
        let entries = statement.query_map(params![session, max_bytes as i64], |row| {
            row.get::<_, String>(0)
        })?;
        let mut turns = Vec::new();
        let mut bytes = 0;
        for entry in entries {
            let entry = entry?;
            bytes += entry.len();
            if bytes > max_bytes {
                break;
            }
            turns.push(serde_json::from_str(&entry)?);
        }
        Ok(turns)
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

async fn receive(
    mut response: Response,
    max_bytes: usize,
    on_delta: &mut impl FnMut(&str),
) -> Result<Completion> {
    let sse = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/event-stream"));
    let mut bytes = 0;
    let mut json_body = Vec::new();
    let mut stream = EventStream::default();
    let mut completion = Completion::default();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        bytes += chunk.len();
        ensure!(bytes <= max_bytes, "model response exceeded the byte limit");
        if sse {
            if stream.push(&chunk, &mut completion, on_delta)? {
                return Ok(completion);
            }
        } else {
            json_body.extend_from_slice(&chunk);
        }
    }
    if sse {
        stream.push(b"\n\n", &mut completion, on_delta)?;
    } else {
        completion.consume(serde_json::from_slice(&json_body)?, on_delta)?;
    }
    Ok(completion)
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
        assert_eq!(history.recent("session", 1000).unwrap(), vec![first]);
        assert!(history.recent("session", 1).unwrap().is_empty());
        assert!(history.recent("other", 1000).unwrap().is_empty());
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
        assert_eq!(turns.len(), 1);
        assert_eq!(turns[0][3]["content"], answer);
        let system: String = history
            .0
            .query_row(
                "SELECT system_prompt FROM agent_turns WHERE session = 'fixture'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(system, "Analyze local evidence.");
    }
}
