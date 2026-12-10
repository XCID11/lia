use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, Response, Url};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::time::{self, Instant};

use crate::trace::TraceRun;

const TRACE_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_SSE_EVENT_BYTES: usize = 256 * 1024;
const MAX_SSE_WIRE_BYTES: usize = 16 * 1024 * 1024;
const REDACTED: &str = "[REDACTED]";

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
    pub max_rounds: usize,
    pub max_tool_calls: usize,
    pub max_request_bytes: usize,
    /// Bounds the assembled assistant content and tool calls, or a JSON response.
    pub max_response_bytes: usize,
    pub max_tool_result_bytes: usize,
    pub max_output_tokens: usize,
    pub max_tokens_per_response: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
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
    #[serde(skip)]
    pub mutating: bool,
}

pub struct Agent {
    config: AgentConfig,
    endpoint: Url,
    client: Client,
}

#[derive(Debug)]
pub struct ScanAnswer {
    pub answer: String,
    pub turn_id: i64,
    /// The trace that first produced the final answer.
    pub source_trace_id: i64,
}

#[derive(Clone, Copy)]
enum RunMode {
    Chat,
    Scan,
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
            (1..=100).contains(&limits.max_rounds)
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

    pub(crate) fn audit_redactor(&self) -> impl Fn(&Value) -> Value + use<> {
        let key = model_key(self.config.api_key_env.as_deref()).ok().flatten();
        let redact = self.redactor(key.as_deref());
        move |value| redact.value(value)
    }

    fn redactor(&self, key: Option<&str>) -> Redact {
        Redact::new(&self.config.endpoint, &self.endpoint, key)
    }

    /// Resume the latest unfinished turn that matches the session and prompt.
    /// The executor supplies only local investigation operations.
    #[allow(clippy::too_many_arguments)]
    pub async fn run(
        &self,
        history_db: &Path,
        session: &str,
        system: &str,
        trace_context: &Value,
        prompt: &str,
        resume_objective_sha256: Option<&str>,
        tools: &[Tool],
        cancelled: &AtomicBool,
        execute: impl FnMut(&str, Value) -> Result<Value>,
        on_delta: impl FnMut(&str),
    ) -> Result<String> {
        self.run_answer(
            RunMode::Chat,
            history_db,
            session,
            system,
            trace_context,
            prompt,
            resume_objective_sha256,
            tools,
            cancelled,
            execute,
            on_delta,
        )
        .await
        .map(|answer| answer.answer)
    }

    /// Retain the final answer as an unfinished turn until its report is committed.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_for_scan(
        &self,
        history_db: &Path,
        session: &str,
        system: &str,
        trace_context: &Value,
        prompt: &str,
        resume_objective_sha256: Option<&str>,
        tools: &[Tool],
        cancelled: &AtomicBool,
        execute: impl FnMut(&str, Value) -> Result<Value>,
        on_delta: impl FnMut(&str),
    ) -> Result<ScanAnswer> {
        self.run_answer(
            RunMode::Scan,
            history_db,
            session,
            system,
            trace_context,
            prompt,
            resume_objective_sha256,
            tools,
            cancelled,
            execute,
            on_delta,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_answer(
        &self,
        mode: RunMode,
        history_db: &Path,
        session: &str,
        system: &str,
        trace_context: &Value,
        prompt: &str,
        resume_objective_sha256: Option<&str>,
        tools: &[Tool],
        cancelled: &AtomicBool,
        mut execute: impl FnMut(&str, Value) -> Result<Value>,
        mut on_delta: impl FnMut(&str),
    ) -> Result<ScanAnswer> {
        ensure!(
            (1..=128).contains(&session.len()),
            "invalid model session name"
        );
        let started = Instant::now();
        let key = model_key(self.config.api_key_env.as_deref());
        let redact = self.redactor(key.as_ref().ok().and_then(|key| key.as_deref()));
        let safe_session = redact.text(session);
        let safe_prompt = redact.text(prompt);
        let objective = match resume_objective_sha256 {
            Some(digest) => {
                ensure!(
                    digest.len() == 64
                        && digest
                            .bytes()
                            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
                    "invalid model objective identifier"
                );
                Cow::Borrowed(digest)
            }
            None => Cow::Owned(objective_sha256(prompt)),
        };
        let trace_path = history_db.with_file_name(crate::trace::FILE_NAME);
        let run = TraceRun::start(
            &trace_path,
            &safe_session,
            &redact.value(&json!({
                "lia_version": env!("CARGO_PKG_VERSION"),
                "model": self.config.model,
                "endpoint_origin": self.endpoint.origin().ascii_serialization(),
                "temperature": self.config.temperature,
                "allow_external": self.config.allow_external,
                "authentication_configured": self.config.api_key_env.is_some(),
                "limits": self.config.limits,
                "stream_limits": {
                    "trace_body_bytes": TRACE_RESPONSE_BYTES,
                    "wire_bytes": MAX_SSE_WIRE_BYTES,
                    "event_bytes": MAX_SSE_EVENT_BYTES,
                },
                "system_sha256": digest(system),
                "objective_sha256": objective,
            })),
        )?;
        let audit = Audit { run, redact };
        let mut display = StreamRedactor::new(&audit.redact);
        let mut active = None;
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
                    "mutating_tools": tools.iter().filter(|tool| tool.mutating)
                        .map(|tool| &tool.name).collect::<Vec<_>>(),
                }))?,
                "application/json",
            )?;
            ensure!(!prompt.trim().is_empty(), "investigation prompt is empty");
            check_cancelled(cancelled)?;
            let history = History::open(history_db)?;
            let pending = history.pending_with_recovery(&safe_session, &objective, &trace_path)?;
            let (turn, mut prior, resume) = match pending {
                Some(mut turn) => {
                    ensure!(
                        !turn.checkpoint.scan_report_pending || matches!(mode, RunMode::Scan),
                        "this answer is waiting for a scan report. Resume the investigation with lia scan"
                    );
                    let prior = history.selected(&safe_session, &turn.checkpoint.prior_turn_ids)?;
                    let previous = turn.checkpoint.trace_id;
                    audit.record(
                        "run.resume",
                        None,
                        None,
                        &json!({
                            "previous_trace_id": previous,
                            "history_turn_id": turn.id,
                            "checkpoint_round": turn.checkpoint.round,
                            "message_count": turn.messages.len(),
                            "pending_tool_count": turn.outstanding_calls()?.len(),
                            "prior_turn_ids": turn.checkpoint.prior_turn_ids,
                        }),
                    )?;
                    turn.checkpoint.trace_id = audit.run.id();
                    history.save(&turn, &audit, "running", None)?;
                    (turn, prior, Some(previous))
                }
                None => {
                    ensure!(
                        resume_objective_sha256.is_none(),
                        "this session no longer has an unfinished turn for the selected objective"
                    );
                    let prior =
                        history.recent(&safe_session, self.config.limits.max_request_bytes)?;
                    let turn = history.begin(
                        &safe_session,
                        &audit.redact.text(system),
                        &safe_prompt,
                        &objective,
                        prior.turn_ids(),
                        audit.run.id(),
                    )?;
                    (turn, prior, None)
                }
            };
            audit.record(
                "run.transcript",
                None,
                None,
                &json!({"history_turn_id": turn.id, "previous_trace_id": resume}),
            )?;
            active = Some((history, turn));
            let (history, turn) = active.as_mut().context("missing model transcript")?;

            if let Some(answer) = turn.completed_answer() {
                let answer = audit.redact.text(answer).into_owned();
                let source_trace_id = turn.checkpoint.scan_answer_trace_id
                    .or(resume)
                    .unwrap_or(audit.run.id());
                let saved = turn.prepare_answer(mode, answer, source_trace_id);
                display.push(&saved.answer, &mut on_delta);
                return Ok(saved);
            }
            ensure!(
                !turn.checkpoint.scan_report_pending,
                "the pending scan report is missing its recorded model answer"
            );
            let key = key?;
            let allowed = validate_tools(tools)?;

            let mut rounds = 0;
            let mut remaining_tokens = self.config.limits.max_output_tokens;
            let mut remaining_tools = self.config.limits.max_tool_calls;
            loop {
                check_cancelled(cancelled)?;
                let calls = turn.outstanding_calls()?;
                // Finish a saved tool batch before requiring another model response.
                if !calls.is_empty() {
                    for call in calls {
                        check_cancelled(cancelled)?;
                        if remaining_tools == 0 {
                            return Err(RunStop::Limited("model tool-call budget exhausted").into());
                        }
                        self.run_tool(history, turn, &audit, &allowed, call, &mut execute)?;
                        remaining_tools -= 1;
                    }
                }
                if rounds == self.config.limits.max_rounds || remaining_tokens == 0 {
                    return Err(
                        RunStop::Limited("model round or output token budget exhausted").into(),
                    );
                }

                let round = turn.checkpoint.round + 1;
                let max_tokens = remaining_tokens.min(self.config.limits.max_tokens_per_response);
                let candidates = prior.turn_ids();
                let mut skipped_messages = 0;
                let request = self.request(
                    system,
                    tools,
                    &mut prior.turns,
                    &turn.messages,
                    max_tokens,
                    &mut skipped_messages,
                );
                audit.record(
                    "context",
                    Some(round),
                    None,
                    &json!({
                        "completed_history_turns": prior.completed,
                        "candidate_turn_ids": candidates,
                        "retained_turn_ids": prior.turn_ids(),
                        "current_message_count": turn.messages.len(),
                        "omitted_current_messages": skipped_messages,
                        "request_bytes": request.as_ref().ok().map(Vec::len),
                        "request_byte_limit": self.config.limits.max_request_bytes,
                        "remaining_output_tokens": remaining_tokens,
                        "remaining_tool_calls": remaining_tools,
                    }),
                )?;
                let request = request?;
                // Persist the chosen history slice before issuing the request.
                turn.checkpoint.prior_turn_ids = prior.turn_ids();
                history.save(turn, &audit, "running", None)?;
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
                        cancelled,
                        &mut |fragment| display.push(fragment, &mut on_delta),
                    )
                    .await?;
                if output_tokens.is_some_and(|tokens| tokens > max_tokens) {
                    return Err(RunStop::Limited("model exceeded its output token limit").into());
                }
                rounds += 1;
                remaining_tokens -= output_tokens.unwrap_or(max_tokens);
                if calls.is_empty() {
                    ensure!(!answer.trim().is_empty(), "model returned an empty answer");
                }
                let redacted_tool_arguments = audit.redacted_tool_arguments(&message);
                let redacted_tool_count = redacted_tool_arguments.len();
                turn.messages.push(message);
                turn.checkpoint.round = round;
                turn.checkpoint.redacted_tool_arguments = Some(redacted_tool_arguments);
                turn.restored_arguments = false;
                let completed = calls.is_empty().then(|| turn.prepare_answer(mode, answer, audit.run.id()));
                history.save(turn, &audit, "running", None)?;
                audit.record(
                    "run.checkpoint",
                    Some(round),
                    None,
                    &json!({
                        "history_turn_id": turn.id,
                        "message_count": turn.messages.len(),
                        "pending_tool_count": calls.len(),
                        "redacted_tool_argument_count": redacted_tool_count,
                        "scan_report_pending": turn.checkpoint.scan_report_pending,
                    }),
                )?;
                if let Some(answer) = completed {
                    return Ok(answer);
                }
            }
        }
        .await;
        let error = result.as_ref().err().map(|error| format!("{error:#}"));
        if let Some((history, turn)) = active
            && let Err(history_error) = history.save(
                &turn,
                &audit,
                if turn.checkpoint.scan_report_pending {
                    "running"
                } else if result.is_ok() {
                    "complete"
                } else {
                    "failed"
                },
                error.as_deref(),
            )
        {
            audit.finish(
                "failed",
                elapsed_ms(started),
                Some(&history_error.to_string()),
            )?;
            return Err(history_error);
        }
        audit.finish(
            result.as_ref().err().map_or("completed", exit_status),
            elapsed_ms(started),
            error.as_deref(),
        )?;
        if result.is_ok() {
            display.finish(&mut on_delta);
        }
        result
    }

    fn run_tool(
        &self,
        history: &History,
        turn: &mut PendingTurn,
        audit: &Audit,
        allowed: &BTreeMap<&str, bool>,
        call: Call,
        execute: &mut impl FnMut(&str, Value) -> Result<Value>,
    ) -> Result<()> {
        let round = turn.checkpoint.round;
        let invocation = ToolInvocation {
            turn_id: turn.id,
            round,
            call_id: audit.redact.text(&call.id).into_owned(),
        };
        let declared = allowed.get(call.name.as_str());
        let (content, diagnostic, execution) = if let Some(pending) = &turn.checkpoint.in_flight {
            let matches = match pending {
                InFlightMutation::Invocation(saved) => saved == &invocation,
                InFlightMutation::LegacyDigest(saved) => {
                    let args = audit.redact.value(&call.arguments);
                    saved == &digest(&json!([call.name, args]).to_string())
                }
            };
            ensure!(
                matches,
                "model checkpoint has an unmatched pending mutation"
            );
            let result = json!({
                "error": "The previous tool execution was interrupted. Its outcome is unknown; inspect the workspace before attempting it again.",
                "outcome": "unknown",
            });
            (
                result.to_string(),
                Some((
                    "tool.resumed",
                    json!({"name":call.name,"outcome":"uncertain"}),
                )),
                None,
            )
        } else if let Some(mutating) = declared
            && !call.arguments_withheld
        {
            if *mutating {
                turn.checkpoint.in_flight = Some(InFlightMutation::Invocation(invocation));
                history.save(turn, audit, "running", None)?;
            }
            let execution = self.execute_tool(audit, round, execute, &call)?;
            (execution.outbound.clone(), None, Some(execution))
        } else {
            let (code, error, reason) = if declared.is_some() {
                (
                    "tool_arguments_unavailable",
                    "The saved tool arguments were redacted. The tool was skipped. Reissue the call with exact arguments or report the limitation.",
                    "restored tool arguments were redacted in the checkpoint",
                )
            } else {
                (
                    "tool_unavailable",
                    "The requested tool is unavailable. Use a tool declared in this request.",
                    "model requested a tool outside the declared allowlist",
                )
            };
            let result = json!({"code":code,"error":error});
            (
                result.to_string(),
                Some((
                    "tool.rejected",
                    json!({"name":call.name,"code":code,"reason":reason}),
                )),
                None,
            )
        };

        // Keep the result and the cleared marker in the same durable checkpoint.
        turn.checkpoint.in_flight = None;
        turn.messages
            .push(json!({"role": "tool", "tool_call_id": call.id, "content": content}));
        history.save(turn, audit, "running", None)?;
        if let Some(execution) = execution {
            execution.record(audit, round, &call)?;
        } else if let Some((kind, data)) = diagnostic {
            audit.record(kind, Some(round), Some(&call.id), &data)?;
        }
        audit.record(
            "run.checkpoint",
            Some(round),
            Some(&call.id),
            &json!({
                "history_turn_id": turn.id,
                "message_count": turn.messages.len(),
                "pending_tool_count": turn.outstanding_calls()?.len(),
            }),
        )
    }

    fn request(
        &self,
        system: &str,
        tools: &[Tool],
        prior: &mut Vec<PriorTurn>,
        current: &[Value],
        max_tokens: usize,
        skipped_messages: &mut usize,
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
            messages.push(current[0].clone());
            messages.extend_from_slice(&current[1 + *skipped_messages..]);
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
            if prior.pop().is_some() {
                continue;
            }
            // Omit older exchanges without hiding the result of the last tool call.
            let old = 1 + *skipped_messages;
            if old >= current.len() {
                return Err(RunStop::Limited(
                    "the system prompt, objective and tool declarations exceed the request byte limit. Increase --max-context-bytes and resume",
                )
                .into());
            }
            let Some(position) = current[old + 1..]
                .iter()
                .position(|message| message["role"] == "assistant")
            else {
                return Err(RunStop::Limited(
                    "the latest tool exchange does not fit in the model context. Increase --max-context-bytes and resume",
                )
                .into());
            };
            *skipped_messages = old + position;
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn model_round(
        &self,
        audit: &Audit,
        round: usize,
        request: Vec<u8>,
        key: Option<&str>,
        cancelled: &AtomicBool,
        on_delta: &mut impl FnMut(&str),
    ) -> Result<(Value, Vec<Call>, String, Option<usize>)> {
        let mut capture = ProviderCapture::new();
        let exchange = tokio::select! {
            _ = wait_for_cancel(cancelled) => Err(RunStop::Cancelled.into()),
            response = self.complete(request, key, &mut capture, on_delta) => response,
        };
        let output_tokens = capture.completion.output_tokens;
        let partial = capture.completion.trace_snapshot();
        // A raw SSE prefix can disclose sensitive text across separate JSON
        // deltas even when no individual fragment contains the whole value.
        let wire_withheld_sensitive_fragments = capture
            .media_type()
            .eq_ignore_ascii_case("text/event-stream")
            && !capture.body.is_empty()
            && audit.redact.value(&partial) != partial;
        let outcome = exchange.and_then(|()| std::mem::take(&mut capture.completion).finish());
        let status = outcome.as_ref().err().map_or("completed", exit_status);
        let mut data = json!({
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
            "wire_withheld_sensitive_fragments": wire_withheld_sensitive_fragments,
            "error": outcome.as_ref().err().map(|error| format!("{error:#}")),
        });
        let content_type = match capture.media_type() {
            "application/json" => "application/json",
            "text/event-stream" => "text/event-stream",
            _ => "application/octet-stream",
        };
        if wire_withheld_sensitive_fragments {
            data["captured_byte_count"] = json!(capture.body.len());
            data["stored_byte_count"] = json!(0);
            data["body_redacted"] = json!(true);
            audit.record("model.response", Some(round), None, &data)?;
        } else {
            audit.body(
                "model.response",
                Some(round),
                None,
                data,
                &capture.body,
                content_type,
            )?;
        }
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
        let (mut message, calls, answer) = outcome?;
        let answer = audit.redact.text(&answer).into_owned();
        message["content"] = json!(answer);
        Ok((message, calls, answer, output_tokens))
    }

    fn execute_tool(
        &self,
        audit: &Audit,
        round: usize,
        execute: &mut impl FnMut(&str, Value) -> Result<Value>,
        call: &Call,
    ) -> Result<ToolExecution> {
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
        let outcome = execute(&call.name, call.arguments.clone());
        let duration_ms = elapsed_ms(started);
        let error = outcome.as_ref().err().map(|error| format!("{error:#}"));
        let result = outcome.unwrap_or_else(|error| json!({"error": error.to_string()}));
        let body = serde_json::to_string(&result)?;
        let truncated = body.len() > self.config.limits.max_tool_result_bytes;
        let outbound = if truncated {
            json!({
                "error": "Tool result exceeded the byte limit. Request a narrower result.",
                "truncated": true
            })
            .to_string()
        } else {
            body.clone()
        };
        Ok(ToolExecution {
            body,
            outbound,
            error,
            duration_ms,
            truncated,
        })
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

struct ToolExecution {
    body: String,
    outbound: String,
    error: Option<String>,
    duration_ms: u64,
    truncated: bool,
}

impl ToolExecution {
    fn record(self, audit: &Audit, round: usize, call: &Call) -> Result<()> {
        audit.body(
            "tool.finish",
            Some(round),
            Some(&call.id),
            json!({
                "name": call.name,
                "status": if self.error.is_some() { "failed" } else { "completed" },
                "duration_ms": self.duration_ms,
                "error": self.error,
                "outbound_truncated": self.truncated,
            }),
            self.body.as_bytes(),
            "application/json",
        )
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

    fn redacted_tool_arguments(&self, message: &Value) -> Vec<usize> {
        message["tool_calls"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
            .filter_map(|(index, call)| {
                let arguments = call["function"]["arguments"].as_str()?;
                (self.redact.text(arguments) != arguments).then_some(index)
            })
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

    fn patterns(&self) -> impl Iterator<Item = &str> {
        self.encoded.iter().chain(&self.values).map(String::as_str)
    }

    fn text<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let mut result = Cow::Borrowed(text);
        for secret in self.patterns() {
            if result.contains(secret) {
                result = Cow::Owned(result.replace(secret, REDACTED));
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
        for secret in self.patterns() {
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
                out.extend_from_slice(REDACTED.as_bytes());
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

// A provider can split any string across deltas. Retain only a suffix that
// could start a sensitive value, including across rounds in the same run.
struct StreamRedactor<'a> {
    redact: &'a Redact,
    pending: String,
}

impl<'a> StreamRedactor<'a> {
    fn new(redact: &'a Redact) -> Self {
        Self {
            redact,
            pending: String::new(),
        }
    }

    fn push(&mut self, fragment: &str, display: &mut impl FnMut(&str)) {
        self.pending.push_str(fragment);
        let bytes = self.pending.as_bytes();
        let hold = self
            .redact
            .patterns()
            .filter_map(|pattern| {
                let longest = bytes.len().min(pattern.len().saturating_sub(1));
                (1..=longest).rev().find(|&length| {
                    pattern
                        .as_bytes()
                        .starts_with(&bytes[bytes.len() - length..])
                })
            })
            .max()
            .unwrap_or_default();
        self.emit(bytes.len() - hold, display);
    }

    fn finish(&mut self, display: &mut impl FnMut(&str)) {
        self.emit(self.pending.len(), display);
    }

    fn emit(&mut self, settled: usize, display: &mut impl FnMut(&str)) {
        let mut output = String::new();
        let mut consumed = 0;
        while consumed < settled {
            let remaining = &self.pending[consumed..];
            let next_match = self
                .redact
                .patterns()
                .filter_map(|pattern| remaining.find(pattern).map(|at| (at, pattern.len())))
                .min_by_key(|&(at, size)| (at, std::cmp::Reverse(size)));
            match next_match {
                Some((at, size)) if consumed + at < settled => {
                    output.push_str(&remaining[..at]);
                    output.push_str(REDACTED);
                    consumed += at + size;
                }
                _ => {
                    output.push_str(&self.pending[consumed..settled]);
                    consumed = settled;
                }
            }
        }
        self.pending.drain(..consumed);
        if !output.is_empty() {
            display(&output);
        }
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

fn validate_tools(tools: &[Tool]) -> Result<BTreeMap<&str, bool>> {
    let mut allowed = BTreeMap::new();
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
            allowed.insert(tool.name.as_str(), tool.mutating).is_none(),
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

fn check_cancelled(cancelled: &AtomicBool) -> Result<()> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(RunStop::Cancelled.into());
    }
    Ok(())
}

fn digest(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

pub fn objective_sha256(prompt: &str) -> String {
    digest(prompt)
}

async fn wait_for_cancel(cancelled: &AtomicBool) {
    while !cancelled.load(Ordering::Relaxed) {
        time::sleep(Duration::from_millis(25)).await;
    }
}

struct History(Connection);

pub struct PendingObjective {
    pub prompt: String,
    pub objective_sha256: String,
}

/// Read the objective for the most recently attempted unfinished turn in this session.
pub fn pending_prompt(history_db: &Path, session: &str) -> Result<Option<PendingObjective>> {
    if !history_db.try_exists()? {
        return Ok(None);
    }
    History::open(history_db)?
        .pending_prompt(session, &history_db.with_file_name(crate::trace::FILE_NAME))
}

struct PendingObjectiveCandidate {
    turn_id: i64,
    prompt: String,
    objective_sha256: String,
    trace_id: Option<i64>,
}

impl PendingObjectiveCandidate {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            turn_id: row.get(0)?,
            prompt: row.get(1)?,
            objective_sha256: row.get(2)?,
            trace_id: row.get(3)?,
        })
    }
}

const PENDING_OBJECTIVES_SQL: &str = "
    SELECT t.id, json_extract(t.messages, '$[0].content'), c.objective_sha256,
           CASE WHEN json_valid(c.checkpoint) THEN CAST(json_extract(c.checkpoint, '$.trace_id') AS INTEGER) END
    FROM agent_turns t JOIN agent_checkpoints c ON c.turn_id = t.id
    WHERE t.session = ?1 AND t.status <> 'complete'";

#[derive(Deserialize, Serialize)]
struct Checkpoint {
    trace_id: i64,
    round: usize,
    prior_turn_ids: Vec<i64>,
    in_flight: Option<InFlightMutation>,
    // Ordinals within the assistant message at `round`. None is a pre-mask checkpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    redacted_tool_arguments: Option<Vec<usize>>,
    #[serde(default)]
    scan_report_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scan_answer_trace_id: Option<i64>,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum InFlightMutation {
    Invocation(ToolInvocation),
    // Earlier checkpoints journaled the argument digest of the pending call.
    LegacyDigest(String),
}

#[derive(Deserialize, PartialEq, Serialize)]
struct ToolInvocation {
    turn_id: i64,
    round: usize,
    call_id: String,
}

struct PendingTurn {
    id: i64,
    messages: Vec<Value>,
    checkpoint: Checkpoint,
    restored_arguments: bool,
}

impl PendingTurn {
    fn outstanding_calls(&self) -> Result<Vec<Call>> {
        let Some(index) = self
            .messages
            .iter()
            .rposition(|value| value["role"] == "assistant")
        else {
            return Ok(Vec::new());
        };
        let tools = self.messages[index]["tool_calls"].as_array();
        let mut calls = tools
            .into_iter()
            .flatten()
            .enumerate()
            .map(|(index, call)| {
                let withheld = self.restored_arguments
                    && match &self.checkpoint.redacted_tool_arguments {
                        Some(positions) => positions.contains(&index),
                        None => call["function"]["arguments"]
                            .as_str()
                            .is_some_and(|arguments| arguments.contains(REDACTED)),
                    };
                Call::from_checkpoint(call, withheld)
            })
            .collect::<Result<Vec<_>>>()?;
        let responses = &self.messages[index + 1..];
        ensure!(
            responses.len() <= calls.len()
                && responses.iter().zip(&calls).all(|(response, call)| {
                    response["role"] == "tool" && response["tool_call_id"] == call.id
                }),
            "model checkpoint has an inconsistent tool batch"
        );
        Ok(calls.split_off(responses.len()))
    }

    fn completed_answer(&self) -> Option<&str> {
        let message = self.messages.last()?;
        if message["role"] != "assistant" || !message["tool_calls"].is_null() {
            return None;
        }
        message["content"]
            .as_str()
            .filter(|text| !text.trim().is_empty())
    }

    fn prepare_answer(
        &mut self,
        mode: RunMode,
        answer: String,
        source_trace_id: i64,
    ) -> ScanAnswer {
        if matches!(mode, RunMode::Scan) {
            self.checkpoint.scan_report_pending = true;
            self.checkpoint.scan_answer_trace_id = Some(source_trace_id);
        }
        ScanAnswer {
            answer,
            turn_id: self.id,
            source_trace_id,
        }
    }
}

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
             CREATE INDEX IF NOT EXISTS agent_turns_session_id ON agent_turns(session, id);
             CREATE TABLE IF NOT EXISTS agent_checkpoints (
                 turn_id INTEGER PRIMARY KEY REFERENCES agent_turns(id),
                 objective_sha256 TEXT NOT NULL,
                 checkpoint TEXT NOT NULL
             );",
        )?;
        Ok(Self(connection))
    }

    fn recent(&self, session: &str, max_bytes: usize) -> Result<PriorHistory> {
        let completed = self.completed_count(session)?;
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

    fn completed_count(&self, session: &str) -> Result<i64> {
        Ok(self.0.query_row(
            "SELECT count(*) FROM agent_turns WHERE session = ? AND status = 'complete'",
            [session],
            |row| row.get::<_, i64>(0),
        )?)
    }

    fn selected(&self, session: &str, ids: &[i64]) -> Result<PriorHistory> {
        let completed = self.completed_count(session)?;
        let mut statement = self.0.prepare(
            "SELECT messages FROM agent_turns
             WHERE session = ? AND id = ? AND status = 'complete'",
        )?;
        let mut turns = Vec::with_capacity(ids.len());
        for &id in ids {
            let messages =
                statement.query_row(params![session, id], |row| row.get::<_, String>(0))?;
            turns.push(PriorTurn {
                id,
                messages: serde_json::from_str(&messages)?,
            });
        }
        Ok(PriorHistory { completed, turns })
    }

    fn pending_prompt(&self, session: &str, trace_path: &Path) -> Result<Option<PendingObjective>> {
        let sql = format!("{PENDING_OBJECTIVES_SQL} ORDER BY t.updated_at DESC, t.id DESC LIMIT 1");
        let candidate = self
            .0
            .query_row(&sql, [session], PendingObjectiveCandidate::from_row)
            .optional()?;
        let Some(candidate) = candidate else {
            return Ok(None);
        };
        let recovered = self.recover_legacy_objective(session, trace_path, &candidate, None)?;
        Ok(Some(PendingObjective {
            prompt: candidate.prompt,
            objective_sha256: recovered.unwrap_or(candidate.objective_sha256),
        }))
    }

    fn pending_with_recovery(
        &self,
        session: &str,
        objective_sha256: &str,
        trace_path: &Path,
    ) -> Result<Option<PendingTurn>> {
        let exact = self.pending(session, objective_sha256)?;
        if exact.is_some() {
            return Ok(exact);
        }

        let candidates = {
            let sql = format!(
                "{PENDING_OBJECTIVES_SQL}
                 AND instr(json_extract(t.messages, '$[0].content'), ?2) > 0 ORDER BY t.id DESC"
            );
            let mut statement = self.0.prepare(&sql)?;
            statement
                .query_map(
                    params![session, REDACTED],
                    PendingObjectiveCandidate::from_row,
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        for candidate in candidates {
            if self
                .recover_legacy_objective(session, trace_path, &candidate, Some(objective_sha256))?
                .is_some()
            {
                return self.pending(session, objective_sha256);
            }
        }
        Ok(None)
    }

    fn recover_legacy_objective(
        &self,
        session: &str,
        trace_path: &Path,
        candidate: &PendingObjectiveCandidate,
        requested: Option<&str>,
    ) -> Result<Option<String>> {
        if !candidate.prompt.contains(REDACTED)
            || objective_sha256(&candidate.prompt) != candidate.objective_sha256
        {
            return Ok(None);
        }
        let Some(trace_id) = candidate.trace_id else {
            return Ok(None);
        };
        let proof =
            crate::trace::original_inventory_objective_sha256(trace_path, trace_id, session)
                .ok()
                .flatten();
        let Some(proof) = proof.filter(|proof| {
            proof != &candidate.objective_sha256 && requested.is_none_or(|digest| digest == proof)
        }) else {
            return Ok(None);
        };
        let changed = self.0.execute(
            "UPDATE agent_checkpoints SET objective_sha256=?1
             WHERE turn_id=?2 AND objective_sha256=?3 AND json_extract(checkpoint,'$.trace_id')=?5
             AND EXISTS (SELECT 1 FROM agent_turns t
                         WHERE t.id=?2 AND t.session=?4 AND t.status <> 'complete')
             AND NOT EXISTS (
                SELECT 1 FROM agent_turns t JOIN agent_checkpoints c ON t.id=c.turn_id
                WHERE t.session=?4 AND t.status <> 'complete' AND c.objective_sha256=?1
             )",
            params![
                proof,
                candidate.turn_id,
                candidate.objective_sha256,
                session,
                trace_id
            ],
        )?;
        Ok((changed == 1).then_some(proof))
    }

    fn pending(&self, session: &str, objective_sha256: &str) -> Result<Option<PendingTurn>> {
        let row: Option<(i64, String, String)> = self
            .0
            .query_row(
                "SELECT t.id, t.messages, c.checkpoint
             FROM agent_turns t JOIN agent_checkpoints c ON c.turn_id = t.id
             WHERE t.session = ? AND c.objective_sha256 = ? AND t.status <> 'complete'
             ORDER BY t.id DESC LIMIT 1",
                params![session, objective_sha256],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        row.map(|(id, messages, checkpoint)| {
            Ok(PendingTurn {
                id,
                messages: serde_json::from_str(&messages)?,
                checkpoint: serde_json::from_str(&checkpoint)?,
                restored_arguments: true,
            })
        })
        .transpose()
    }

    fn begin(
        &self,
        session: &str,
        system: &str,
        prompt: &str,
        objective_sha256: &str,
        prior_turn_ids: Vec<i64>,
        trace_id: i64,
    ) -> Result<PendingTurn> {
        let messages = vec![json!({"role": "user", "content": prompt})];
        let checkpoint = Checkpoint {
            trace_id,
            round: 0,
            prior_turn_ids,
            in_flight: None,
            redacted_tool_arguments: None,
            scan_report_pending: false,
            scan_answer_trace_id: None,
        };
        let transaction = self.0.unchecked_transaction()?;
        let id = self.start(session, system, &messages)?;
        transaction.execute(
            "INSERT INTO agent_checkpoints(turn_id, objective_sha256, checkpoint)
             VALUES(?, ?, ?)",
            params![id, objective_sha256, serde_json::to_string(&checkpoint)?],
        )?;
        transaction.commit()?;
        Ok(PendingTurn {
            id,
            messages,
            checkpoint,
            restored_arguments: false,
        })
    }

    fn save(
        &self,
        turn: &PendingTurn,
        audit: &Audit,
        status: &str,
        error: Option<&str>,
    ) -> Result<()> {
        let transaction = self.0.unchecked_transaction()?;
        let error = error.map(|error| audit.redact.text(error));
        self.update(
            turn.id,
            &audit.messages(&turn.messages),
            status,
            error.as_deref(),
        )?;
        transaction.execute(
            "UPDATE agent_checkpoints SET checkpoint = ? WHERE turn_id = ?",
            params![serde_json::to_string(&turn.checkpoint)?, turn.id],
        )?;
        transaction.commit()?;
        Ok(())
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
    semantic_bytes: usize,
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
    arguments_withheld: bool,
}

impl Call {
    fn from_checkpoint(value: &Value, arguments_withheld: bool) -> Result<Self> {
        let id = value["id"]
            .as_str()
            .context("checkpoint tool call is missing its ID")?;
        let name = value["function"]["name"]
            .as_str()
            .context("checkpoint tool call is missing its name")?;
        let arguments = value["function"]["arguments"]
            .as_str()
            .context("checkpoint tool call is missing its arguments")?;
        let arguments = match serde_json::from_str(arguments) {
            Ok(arguments) => arguments,
            // Redaction can make the retained string invalid JSON. Never dispatch it.
            Err(_) if arguments_withheld => Value::Null,
            Err(error) => {
                return Err(error).context("checkpoint tool arguments are not valid JSON");
            }
        };
        Ok(Self {
            id: id.into(),
            name: name.into(),
            arguments,
            arguments_withheld,
        })
    }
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

    fn consume(
        &mut self,
        envelope: Value,
        semantic_limit: usize,
        on_delta: &mut impl FnMut(&str),
    ) -> Result<()> {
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
            self.charge(text.len(), semantic_limit)?;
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
                let id = item["id"].as_str().unwrap_or_default();
                let name = item["function"]["name"].as_str().unwrap_or_default();
                let arguments = item["function"]["arguments"].as_str().unwrap_or_default();
                let new_call = !self.fragments.contains_key(&index);
                let overhead = if new_call {
                    std::mem::size_of::<Fragments>()
                } else {
                    0
                };
                self.charge(
                    id.len() + name.len() + arguments.len() + overhead,
                    semantic_limit,
                )?;
                let call = self.fragments.entry(index).or_default();
                call.id.push_str(id);
                call.name.push_str(name);
                call.arguments.push_str(arguments);
            }
        }
        if let Some(reason) = choice["finish_reason"].as_str() {
            self.charge(reason.len(), semantic_limit)?;
            self.finish_reason = Some(reason.to_owned());
        }
        Ok(())
    }

    fn charge(&mut self, bytes: usize, limit: usize) -> Result<()> {
        if bytes > limit.saturating_sub(self.semantic_bytes) {
            return Err(
                RunStop::Limited("model response exceeded the assembled byte limit").into(),
            );
        }
        self.semantic_bytes += bytes;
        Ok(())
    }

    fn finish(self) -> Result<(Value, Vec<Call>, String)> {
        match self.finish_reason.as_deref() {
            Some("stop" | "tool_calls") => {}
            Some("length") => {
                return Err(RunStop::Limited("model reached its response token limit").into());
            }
            Some("content_filter") => {
                bail!("model provider filtered the response before completion")
            }
            _ => bail!("model did not complete its response"),
        }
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
                    && fragments.id.len() <= 4096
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
                arguments_withheld: false,
            });
        }
        let mut message = json!({"role": "assistant", "content": self.content});
        if !serialized_calls.is_empty() {
            message["tool_calls"] = json!(serialized_calls);
        }
        Ok((message, calls, self.content))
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
    semantic_limit: usize,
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
    let mut json_body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        capture
            .first_body_after_ms
            .get_or_insert_with(|| elapsed_ms(capture.started));
        capture.received_byte_count += chunk.len();
        let take = chunk.len().min(TRACE_RESPONSE_BYTES - capture.body.len());
        capture.body.extend_from_slice(&chunk[..take]);
        capture.body_truncated |= take < chunk.len();
        if !status.is_success() {
            ensure!(
                !capture.body_truncated,
                "model endpoint returned HTTP {status}"
            );
            continue;
        }
        if sse {
            if capture.received_byte_count > MAX_SSE_WIRE_BYTES {
                return Err(RunStop::Limited("model stream exceeded the wire byte limit").into());
            }
            if stream.push(&chunk, &mut capture.completion, semantic_limit, on_delta)? {
                capture.stream_done = true;
                return Ok(());
            }
        } else {
            if capture.received_byte_count > semantic_limit {
                return Err(RunStop::Limited("model JSON response exceeded the byte limit").into());
            }
            json_body.extend_from_slice(&chunk);
        }
    }
    capture.body_complete = true;
    ensure!(status.is_success(), "model endpoint returned HTTP {status}");
    if sse {
        capture.stream_done =
            stream.push(b"\n\n", &mut capture.completion, semantic_limit, on_delta)?;
    } else {
        capture.completion.consume(
            serde_json::from_slice(&json_body)?,
            semantic_limit,
            on_delta,
        )?;
    }
    Ok(())
}

#[derive(Default)]
struct EventStream {
    line: Vec<u8>,
    data: Vec<u8>,
    event_bytes: usize,
}

impl EventStream {
    fn push(
        &mut self,
        chunk: &[u8],
        completion: &mut Completion,
        semantic_limit: usize,
        on_delta: &mut impl FnMut(&str),
    ) -> Result<bool> {
        for line in chunk.split_inclusive(|byte| *byte == b'\n') {
            self.event_bytes += line.len();
            if self.event_bytes > MAX_SSE_EVENT_BYTES {
                return Err(RunStop::Limited("model SSE event exceeded the byte limit").into());
            }
            self.line.extend_from_slice(line);
            if !self.line.ends_with(b"\n") {
                continue;
            }
            let line = self
                .line
                .strip_suffix(b"\r\n")
                .unwrap_or(&self.line[..self.line.len() - 1]);
            if line.is_empty() {
                self.event_bytes = 0;
                if self.data == b"[DONE]" {
                    return Ok(true);
                }
                if !self.data.is_empty() {
                    completion.consume(
                        serde_json::from_slice(&self.data)?,
                        semantic_limit,
                        on_delta,
                    )?;
                    self.data.clear();
                }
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
            sse.push(chunk, &mut completion, 262_144, &mut |delta| {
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
    fn stream_bounds_each_event_and_the_assembled_completion() {
        let mut sse = EventStream::default();
        let mut completion = Completion::default();
        let error = sse
            .push(
                &vec![b'a'; MAX_SSE_EVENT_BYTES + 1],
                &mut completion,
                1024,
                &mut |_| {},
            )
            .unwrap_err();
        assert_eq!(exit_status(&error), "limited");
        assert!(error.to_string().contains("SSE event"));

        let mut sse = EventStream::default();
        let delta = b"data: {\"choices\":[{\"delta\":{\"content\":\"abcdef\"}}]}\n\n";
        assert!(!sse.push(delta, &mut completion, 10, &mut |_| {}).unwrap());
        let error = sse
            .push(delta, &mut completion, 10, &mut |_| {})
            .unwrap_err();
        assert_eq!(exit_status(&error), "limited");
        assert!(error.to_string().contains("assembled byte limit"));
        assert_eq!(completion.content, "abcdef");
    }

    #[tokio::test]
    async fn valid_reasoning_stream_can_exceed_the_trace_prefix() {
        assert_stream_capture(false).await;
    }

    #[tokio::test]
    async fn sensitive_stream_retains_only_the_redacted_completion() {
        assert_stream_capture(true).await;
    }

    async fn assert_stream_capture(sensitive: bool) {
        use axum::{Router, routing::post};

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
        let (left, right) = endpoint.split_at(endpoint.len() / 2);
        let chunk = json!({
            "id": "chatcmpl-fixture",
            "object": "chat.completion.chunk",
            "model": "qwen-fixture",
            "system_fingerprint": "local-model-fixture",
            "choices": [{"index": 0, "delta": {"reasoning_content": " next"},
                         "logprobs": null, "finish_reason": null}]
        });
        let mut wire = if sensitive {
            let first = json!({
                "choices": [{"index": 0, "delta": {"content": format!("Reviewed {left}")}}]
            });
            format!("data: {first}\n\n")
        } else {
            format!("data: {chunk}\n\n").repeat(1_250)
        };
        let final_text = if sensitive {
            format!("{right} fixture.")
        } else {
            "Reviewed fixture.".to_owned()
        };
        let final_event = json!({
            "choices": [{"index": 0, "delta": {"content": final_text}, "finish_reason": "stop"}]
        });
        wire.push_str(&format!("data: {final_event}\n\n"));
        wire.push_str("data: {\"choices\":[],\"usage\":{\"completion_tokens\":1258}}\n\n");
        wire.push_str("data: [DONE]\n\n");
        let wire_len = wire.len();
        let router = Router::new().route(
            "/v1/chat/completions",
            post(move || {
                let wire = wire.clone();
                async move { ([("content-type", "text/event-stream")], wire) }
            }),
        );
        let agent = Agent::new(AgentConfig {
            endpoint,
            model: "qwen-fixture".into(),
            api_key_env: None,
            allow_external: false,
            temperature: None,
            limits: Limits::default(),
        })
        .unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("investigation.sqlite");
        let mut displayed = String::new();
        let answer = agent
            .run(
                &database,
                "fixture",
                "System",
                &Value::Null,
                "Review fixture",
                None,
                &[],
                &AtomicBool::new(false),
                |_, _| unreachable!(),
                |chunk| displayed.push_str(chunk),
            )
            .await
            .unwrap();
        server.abort();
        let expected = if sensitive {
            "Reviewed [REDACTED] fixture."
        } else {
            "Reviewed fixture."
        };
        assert_eq!(answer, expected);
        assert_eq!(displayed, answer);
        let events = trace_events(&database);
        let response = event(&events, "model.response");
        assert_eq!(response["data"]["stream_done"], true);
        assert_eq!(response["data"]["received_byte_count"], wire_len);
        assert_eq!(
            response["data"]["wire_withheld_sensitive_fragments"],
            sensitive
        );
        if sensitive {
            assert!(response["body"].is_null());
            assert_eq!(response["data"]["captured_byte_count"], wire_len);
            assert_eq!(response["data"]["stored_byte_count"], 0);
        } else {
            assert_eq!(response["data"]["body_truncated"], true);
            assert_eq!(response["body"]["byte_count"], TRACE_RESPONSE_BYTES);
        }
        let completion = event(&events, "model.completion");
        assert_eq!(event_json(completion)["message"]["content"], expected);
        assert_eq!(completion["data"]["output_tokens"], 1258);
    }

    #[tokio::test]
    async fn provider_stop_reasons_do_not_checkpoint_partial_streamed_calls() {
        use axum::{Router, routing::post};

        for (reason, status, error_text) in [
            ("length", "limited", "response token limit"),
            ("content_filter", "failed", "provider filtered the response"),
        ] {
            let mut call = fixture_call("blocked");
            call["index"] = json!(0);
            let prefix = json!({"choices":[{
                "index":0,"delta":{"content":"Partial fixture.","tool_calls":[call]},
                "finish_reason": null
            }]});
            let terminal = json!({"choices":[{
                "index":0,"delta":{},"finish_reason":reason
            }]});
            let wire = format!("data: {prefix}\n\ndata: {terminal}\n\ndata: [DONE]\n\n");
            let mock = Router::new().route(
                "/v1/chat/completions",
                post(move || {
                    let wire = wire.clone();
                    async move { ([("content-type", "text/event-stream")], wire) }
                }),
            );
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let agent = Agent::new(AgentConfig {
                endpoint: format!("http://{}", listener.local_addr().unwrap()),
                model: "fixture".into(),
                api_key_env: None,
                allow_external: false,
                temperature: None,
                limits: Limits::default(),
            })
            .unwrap();
            let server = tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });
            let directory = tempfile::tempdir().unwrap();
            let database = directory.path().join("investigation.sqlite");
            let mut displayed = String::new();
            let error = agent
                .run(
                    &database,
                    "fixture",
                    "System",
                    &Value::Null,
                    "Review fixture",
                    None,
                    &[fixture_tool()],
                    &AtomicBool::new(false),
                    |_, _| {
                        panic!("an incomplete provider response must not execute its buffered call")
                    },
                    |chunk| displayed.push_str(chunk),
                )
                .await
                .unwrap_err();
            server.abort();
            assert!(error.to_string().contains(error_text));
            assert_eq!(displayed, "Partial fixture.");
            let events = trace_events(&database);
            assert_eq!(events[0]["run"]["status"], status);
            let response = event(&events, "model.response");
            assert_eq!(response["data"]["stream_done"], true);
            assert_eq!(response["data"]["status"], status);
            assert_eq!(
                event(&events, "model.completion")["data"]["finish_reason"],
                reason
            );
            assert!(!events.iter().any(|event| event["kind"] == "run.checkpoint"));
            assert!(pending_prompt(&database, "fixture").unwrap().is_some());
        }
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

    #[test]
    fn legacy_recovery_preserves_the_original_pending_turn_for_both_resume_paths() -> Result<()> {
        for implicit in [false, true] {
            let directory = tempfile::tempdir()?;
            let database = directory.path().join("investigation.sqlite");
            let trace_path = database.with_file_name(crate::trace::FILE_NAME);
            let history = History::open(&database)?;
            let original = objective_sha256("Inspect evidence for the configured endpoint.");
            let prompt = "Inspect evidence for [REDACTED].";
            let masked = objective_sha256(prompt);
            let trace_id = fixture_objective_trace(&trace_path, "fixture", &original)?;
            let turn = history.begin("fixture", "System", prompt, &masked, vec![], trace_id)?;
            if implicit {
                let pending = pending_prompt(&database, "fixture")?.unwrap();
                assert_eq!(pending.prompt, prompt);
                assert_eq!(pending.objective_sha256, original);
            }
            let recovered = history
                .pending_with_recovery("fixture", &original, &trace_path)?
                .unwrap();
            assert_eq!(recovered.id, turn.id);
            assert_eq!(recovered.checkpoint.trace_id, trace_id);
            assert_eq!(recovered.messages[0]["content"], prompt);
            assert!(history.pending("fixture", &masked)?.is_none());
        }
        Ok(())
    }

    #[test]
    fn legacy_recovery_requires_trace_proof_for_the_same_explicit_objective() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("investigation.sqlite");
        let trace_path = database.with_file_name(crate::trace::FILE_NAME);
        let history = History::open(&database)?;
        let prompt = "Inspect evidence for [REDACTED].";
        let masked = objective_sha256(prompt);
        let original = objective_sha256("Inspect evidence for the first endpoint.");
        let alternate = objective_sha256("Inspect evidence for another endpoint.");
        let turn = history.begin("fixture", "System", prompt, &masked, vec![], 1)?;

        // A broken trace store is also equivalent to unavailable proof.
        for _ in 0..2 {
            assert!(
                history
                    .pending_with_recovery("fixture", &original, &trace_path)?
                    .is_none()
            );
            let pending = pending_prompt(&database, "fixture")?.unwrap();
            assert_eq!(pending.objective_sha256, masked);
            std::fs::write(&trace_path, b"invalid trace fixture")?;
        }
        std::fs::remove_file(&trace_path)?;
        assert_eq!(
            fixture_objective_trace(&trace_path, "fixture", &original)?,
            1
        );
        assert!(
            history
                .pending_with_recovery("fixture", &alternate, &trace_path)?
                .is_none()
        );
        assert_eq!(history.pending("fixture", &masked)?.unwrap().id, turn.id);

        let literal = history.begin("fixture-literal", "System", prompt, &masked, vec![], 2)?;
        assert_eq!(
            fixture_objective_trace(&trace_path, "fixture-literal", &masked)?,
            2
        );
        let pending = pending_prompt(&database, "fixture-literal")?.unwrap();
        assert_eq!(pending.objective_sha256, masked);
        assert_eq!(
            history.pending("fixture-literal", &masked)?.unwrap().id,
            literal.id
        );
        Ok(())
    }

    fn fixture_objective_trace(path: &Path, session: &str, hash: &str) -> Result<i64> {
        let trace = TraceRun::start(path, session, &Value::Null)?;
        trace.record_with_body(
            "run.context",
            None,
            None,
            &Value::Null,
            &serde_json::to_vec(&json!({
                "context": {"inventory": {"review_scope": {
                    "session": session,
                    "objective_sha256": hash,
                }}}
            }))?,
            "application/json",
        )?;
        trace.finish_with_data("partial", &Value::Null)?;
        Ok(trace.id())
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
            mutating: false,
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
                None,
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
                    None,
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

        const WIRE: &str =
            "data: {\"choices\":[{\"delta\":{\"content\":\"trace prefix http://127.0.0.\"}}]}\n\n";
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
            limits: Limits::default(),
        })
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("investigation.sqlite");
        let cancelled = AtomicBool::new(false);
        let mut displayed = String::new();
        let error = agent
            .run(
                &database,
                "fixture",
                "System",
                &Value::Null,
                "Prompt",
                None,
                &[],
                &cancelled,
                |_, _| unreachable!(),
                |chunk| {
                    displayed.push_str(chunk);
                    cancelled.store(true, Ordering::Relaxed);
                },
            )
            .await
            .unwrap_err();
        let _ = stop.send(());
        server.join().unwrap();
        assert_eq!(exit_status(&error), "cancelled");
        assert_eq!(displayed, "trace prefix ");
        let events = trace_events(&database);
        assert_eq!(events[0]["run"]["status"], "cancelled");
        let response = event(&events, "model.response");
        assert_eq!(response["data"]["status"], "cancelled");
        assert_eq!(response["data"]["http_status"], 200);
        assert_eq!(response["data"]["body_complete"], false);
        assert_eq!(response["body"]["content"], WIRE);
    }

    #[tokio::test]
    async fn resume_finishes_a_saved_tool_batch_without_repeating_a_mutation() {
        use axum::{Json, Router, extract::State, routing::post};
        use std::sync::{Arc, Mutex};

        async fn reply(
            State(requests): State<Arc<Mutex<Vec<Value>>>>,
            Json(request): Json<Value>,
        ) -> Json<Value> {
            let mut requests = requests.lock().unwrap();
            requests.push(request);
            if requests.len() == 1 {
                Json(json!({"choices":[{
                    "message":{"tool_calls":[fixture_call("first"), fixture_call("second")]},
                    "finish_reason":"tool_calls"
                }]}))
            } else {
                Json(json!({"choices":[{
                    "message":{"content":"Both observations recorded."},
                    "finish_reason":"stop"
                }]}))
            }
        }

        let requests = Arc::new(Mutex::new(Vec::new()));
        let router = Router::new()
            .route("/v1/chat/completions", post(reply))
            .with_state(requests.clone());
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
        let objective = format!("Review the fixture for {endpoint}.");
        let agent = Agent::new(AgentConfig {
            endpoint,
            model: "fixture".into(),
            api_key_env: None,
            allow_external: false,
            temperature: None,
            limits: Limits {
                max_tool_calls: 1,
                ..Limits::default()
            },
        })
        .unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("investigation.sqlite");
        let tools = [fixture_tool()];
        let mut ran = Vec::new();
        let mut execute = |_: &str, args: Value| {
            ran.push(args["note"].as_str().unwrap().to_owned());
            Ok(json!({"saved": args["note"]}))
        };
        let cancelled = AtomicBool::new(false);
        let error = agent
            .run(
                &database,
                "fixture",
                "System",
                &Value::Null,
                &objective,
                None,
                &tools,
                &cancelled,
                &mut execute,
                |_| {},
            )
            .await
            .unwrap_err();
        assert_eq!(exit_status(&error), "limited");
        let pending = pending_prompt(&database, "fixture").unwrap().unwrap();
        assert_eq!(pending.prompt, "Review the fixture for [REDACTED].");
        assert_eq!(pending.objective_sha256, objective_sha256(&objective));

        let answer = agent
            .run(
                &database,
                "fixture",
                "System",
                &Value::Null,
                &pending.prompt,
                Some(&pending.objective_sha256),
                &tools,
                &cancelled,
                &mut execute,
                |_| {},
            )
            .await
            .unwrap();
        server.abort();
        assert_eq!(answer, "Both observations recorded.");
        assert_eq!(ran, ["first", "second"]);
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        let resumed_messages = requests[1]["messages"].as_array().unwrap();
        assert_eq!(resumed_messages.len(), 5);
        assert_eq!(
            event_json_content(&resumed_messages[3]),
            json!({"saved":"first"})
        );
        assert_eq!(
            event_json_content(&resumed_messages[4]),
            json!({"saved":"second"})
        );
        assert!(pending_prompt(&database, "fixture").unwrap().is_none());
        let resumed_trace = trace_events_for(&database, 2);
        assert_eq!(
            event(&resumed_trace, "run.resume")["data"]["previous_trace_id"],
            1
        );
        assert_eq!(event(&resumed_trace, "tool.start")["call_id"], "second");
        assert_eq!(
            resumed_trace[0]["run"]["metadata"]["objective_sha256"],
            pending.objective_sha256
        );
    }

    #[tokio::test]
    async fn ambiguous_mutation_is_reported_without_redispatching_it() {
        assert_ambiguous_mutation_is_not_redispatched(false).await;
    }

    #[tokio::test]
    async fn legacy_mutation_checkpoint_is_reported_without_redispatching_it() {
        assert_ambiguous_mutation_is_not_redispatched(true).await;
    }

    async fn assert_ambiguous_mutation_is_not_redispatched(legacy: bool) {
        use axum::{Json, Router, routing::post};

        async fn reply(Json(request): Json<Value>) -> Json<Value> {
            let messages = request["messages"].as_array().unwrap();
            assert_eq!(messages[1]["content"], "Objective");
            assert_eq!(messages[3]["tool_call_id"], "first");
            assert_eq!(event_json_content(&messages[3])["outcome"], "unknown");
            Json(json!({"choices":[{
                "message":{"content":"Inspect the uncertain observation."},
                "finish_reason":"stop"
            }]}))
        }

        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("investigation.sqlite");
        let history = History::open(&database).unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let agent = Agent::new(AgentConfig {
            endpoint: endpoint.clone(),
            model: "fixture".into(),
            api_key_env: None,
            allow_external: false,
            temperature: None,
            limits: Limits::default(),
        })
        .unwrap();
        let trace = TraceRun::start(
            &database.with_file_name(crate::trace::FILE_NAME),
            "fixture",
            &Value::Null,
        )
        .unwrap();
        let audit = Audit {
            run: trace,
            redact: Redact::new(&endpoint, &agent.endpoint, None),
        };
        let earlier = history
            .begin(
                "fixture",
                "System",
                "Objective",
                &objective_sha256("Objective"),
                vec![],
                audit.run.id(),
            )
            .unwrap();
        assert!(
            history
                .pending("fixture", &objective_sha256("Different objective"))
                .unwrap()
                .is_none()
        );
        let mut interrupted = earlier;
        interrupted.messages.push(json!({
            "role": "assistant",
            "content": "",
            "tool_calls": [fixture_call("first")]
        }));
        interrupted.checkpoint.round = 1;
        interrupted.checkpoint.in_flight = Some(if legacy {
            InFlightMutation::LegacyDigest(digest(
                &json!(["finding", {"note":"first"}]).to_string(),
            ))
        } else {
            InFlightMutation::Invocation(ToolInvocation {
                turn_id: interrupted.id,
                round: 1,
                call_id: "first".to_owned(),
            })
        });
        if !legacy {
            interrupted.checkpoint.redacted_tool_arguments = Some(vec![0]);
        }
        history.save(&interrupted, &audit, "running", None).unwrap();
        if legacy {
            let mut old_state = serde_json::to_value(&interrupted.checkpoint).unwrap();
            old_state["mutations"] = json!({"prior-digest":"{\"id\":12}"});
            history
                .0
                .execute(
                    "UPDATE agent_checkpoints SET checkpoint = ? WHERE turn_id = ?",
                    params![old_state.to_string(), interrupted.id],
                )
                .unwrap();
        }
        drop(audit);
        drop(history);

        let router = Router::new().route("/v1/chat/completions", post(reply));
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let answer = agent
            .run(
                &database,
                "fixture",
                "System",
                &Value::Null,
                "Objective",
                None,
                &[fixture_tool()],
                &AtomicBool::new(false),
                |_, _| panic!("uncertain mutation must not be run again"),
                |_| {},
            )
            .await
            .unwrap();
        server.abort();
        assert_eq!(answer, "Inspect the uncertain observation.");
        assert_eq!(
            event(&trace_events_for(&database, 2), "tool.resumed")["data"]["outcome"],
            "uncertain"
        );
    }

    #[tokio::test]
    async fn an_index_request_with_the_same_arguments_can_run_after_resume() {
        use axum::{Json, Router, extract::State, routing::post};
        use std::sync::{Arc, Mutex};

        async fn reply(
            State(requests): State<Arc<Mutex<Vec<Value>>>>,
            Json(request): Json<Value>,
        ) -> Json<Value> {
            let mut requests = requests.lock().unwrap();
            requests.push(request);
            if requests.len() <= 3 {
                Json(json!({"choices":[{
                    "message":{"tool_calls":[{
                        "id":"index", "type":"function",
                        "function":{"name":"index_source","arguments":"{\"id\":1}"}
                    }]},
                    "finish_reason":"tool_calls"
                }]}))
            } else {
                Json(json!({"choices":[{
                    "message":{"content":"Indexed the latest revision."},
                    "finish_reason":"stop"
                }]}))
            }
        }

        let requests = Arc::new(Mutex::new(Vec::new()));
        let router = Router::new()
            .route("/v1/chat/completions", post(reply))
            .with_state(requests.clone());
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let agent = Agent::new(AgentConfig {
            endpoint: format!("http://{}", listener.local_addr().unwrap()),
            model: "fixture".into(),
            api_key_env: None,
            allow_external: false,
            temperature: None,
            limits: Limits {
                max_rounds: 1,
                ..Limits::default()
            },
        })
        .unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("investigation.sqlite");
        let tools = [Tool {
            name: "index_source".into(),
            description: "Index a source".into(),
            parameters: json!({"type":"object"}),
            mutating: true,
        }];
        let mut invocations = 0;
        let mut execute = |name: &str, args: Value| {
            assert_eq!(name, "index_source");
            assert_eq!(args, json!({"id":1}));
            invocations += 1;
            match invocations {
                1 => Ok(json!({"source_id": 10})),
                2 => bail!("fixture temporarily unavailable"),
                3 => Ok(json!({"source_id": 20})),
                _ => panic!("unexpected fixture request"),
            }
        };
        for attempt in 1..=4 {
            let result = agent
                .run(
                    &database,
                    "fixture",
                    "System",
                    &Value::Null,
                    "Objective",
                    None,
                    &tools,
                    &AtomicBool::new(false),
                    &mut execute,
                    |_| {},
                )
                .await;
            if attempt < 4 {
                assert_eq!(exit_status(&result.unwrap_err()), "limited");
                let trace = trace_events_for(&database, attempt);
                assert_eq!(event(&trace, "tool.start")["round"], attempt);
                assert_eq!(
                    event(&trace, "tool.finish")["data"]["status"],
                    if attempt == 2 { "failed" } else { "completed" }
                );
            } else {
                assert_eq!(result.unwrap(), "Indexed the latest revision.");
            }
        }
        server.abort();
        assert_eq!(invocations, 3);
        let requests = requests.lock().unwrap();
        let outputs: Vec<_> = requests.last().unwrap()["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|message| message["role"] == "tool")
            .map(event_json_content)
            .collect();
        assert_eq!(
            outputs,
            [
                json!({"source_id":10}),
                json!({"error":"fixture temporarily unavailable"}),
                json!({"source_id":20}),
            ]
        );
    }

    #[tokio::test]
    async fn tight_context_pauses_without_redispatching_the_latest_finding() {
        use axum::{Json, Router, extract::State, routing::post};
        use std::sync::{Arc, Mutex};

        async fn reply(
            State(requests): State<Arc<Mutex<Vec<Value>>>>,
            Json(request): Json<Value>,
        ) -> Json<Value> {
            let tool_result = request["messages"]
                .as_array()
                .unwrap()
                .iter()
                .find(|message| message["role"] == "tool");
            let choice = if let Some(result) = tool_result {
                assert_eq!(result["tool_call_id"], "record");
                assert_eq!(event_json_content(result), json!({"id": 42}));
                json!({"message":{"content":"Recorded the finding."},"finish_reason":"stop"})
            } else {
                json!({"message":{"tool_calls":[fixture_call("record")]},"finish_reason":"tool_calls"})
            };
            requests.lock().unwrap().push(request);
            Json(json!({"choices":[choice]}))
        }

        let requests = Arc::new(Mutex::new(Vec::new()));
        let router = Router::new()
            .route("/v1/chat/completions", post(reply))
            .with_state(requests.clone());
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let mut config = AgentConfig {
            endpoint: format!("http://{}", listener.local_addr().unwrap()),
            model: "fixture".into(),
            api_key_env: None,
            allow_external: false,
            temperature: None,
            limits: Limits::default(),
        };
        let agent = Agent::new(config.clone()).unwrap();
        let tools = [fixture_tool()];
        let objective = "Record the supported observation once.";
        let system = "Cite record evidence in every finding. ".repeat(420);
        let first_request = agent
            .request(
                &system,
                &tools,
                &mut Vec::new(),
                &[json!({"role":"user","content":objective})],
                agent.config.limits.max_tokens_per_response,
                &mut 0,
            )
            .unwrap();
        config.limits.max_request_bytes = first_request.len() + 32;
        let capped = Agent::new(config).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("investigation.sqlite");
        let mut writes = 0;
        let mut execute = |name: &str, arguments: Value| {
            assert_eq!(name, "finding");
            assert_eq!(arguments, json!({"note":"record"}));
            writes += 1;
            Ok(json!({"id": 42}))
        };
        let cancelled = AtomicBool::new(false);
        for trace_id in 1..=2 {
            let error = capped
                .run(
                    &database,
                    "fixture",
                    &system,
                    &Value::Null,
                    objective,
                    None,
                    &tools,
                    &cancelled,
                    &mut execute,
                    |_| {},
                )
                .await
                .unwrap_err();
            assert_eq!(exit_status(&error), "limited");
            assert!(error.to_string().contains("--max-context-bytes"));
            assert_eq!(requests.lock().unwrap().len(), 1);
            let trace = trace_events_for(&database, trace_id);
            assert_eq!(
                trace
                    .iter()
                    .filter(|event| event["kind"] == "tool.finish")
                    .count(),
                usize::from(trace_id == 1)
            );
        }
        let pending = pending_prompt(&database, "fixture").unwrap().unwrap();
        let answer = agent
            .run(
                &database,
                "fixture",
                &system,
                &Value::Null,
                &pending.prompt,
                Some(&pending.objective_sha256),
                &tools,
                &cancelled,
                &mut execute,
                |_| {},
            )
            .await
            .unwrap();
        server.abort();
        assert_eq!(answer, "Recorded the finding.");
        assert_eq!(requests.lock().unwrap().len(), 2);
        assert_eq!(writes, 1);
        assert!(pending_prompt(&database, "fixture").unwrap().is_none());
    }

    #[tokio::test]
    async fn unsupported_call_returns_a_durable_error_without_dispatching() {
        use axum::{Json, Router, extract::State, routing::post};
        use std::sync::{Arc, Mutex};

        async fn reply(
            State(requests): State<Arc<Mutex<Vec<Value>>>>,
            Json(request): Json<Value>,
        ) -> Json<Value> {
            let mut requests = requests.lock().unwrap();
            requests.push(request);
            if requests.len() == 1 {
                let mut unsupported = fixture_call("mistaken-tool");
                unsupported["function"]["name"] = json!("summarize_case");
                Json(json!({"choices":[{
                    "message":{"tool_calls":[unsupported,fixture_call("supported-tool")]},
                    "finish_reason":"tool_calls"
                }]}))
            } else {
                let request = requests.last().unwrap();
                let results: Vec<_> = request["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|message| message["role"] == "tool")
                    .collect();
                assert_eq!(results.len(), 2);
                assert_eq!(results[0]["tool_call_id"], "mistaken-tool");
                assert_eq!(event_json_content(results[0])["code"], "tool_unavailable");
                assert_eq!(results[1]["tool_call_id"], "supported-tool");
                assert_eq!(event_json_content(results[1]), json!({"id":42}));
                Json(json!({"choices":[{
                    "message":{"content":"Recovered from the unavailable tool."},
                    "finish_reason":"stop"
                }]}))
            }
        }

        let requests = Arc::new(Mutex::new(Vec::new()));
        let router = Router::new()
            .route("/v1/chat/completions", post(reply))
            .with_state(requests.clone());
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let agent = Agent::new(AgentConfig {
            endpoint: format!("http://{}", listener.local_addr().unwrap()),
            model: "fixture".into(),
            api_key_env: None,
            allow_external: false,
            temperature: None,
            limits: Limits {
                max_rounds: 1,
                ..Limits::default()
            },
        })
        .unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("investigation.sqlite");
        let tools = [fixture_tool()];
        let mut executions = 0;
        let mut execute = |name: &str, arguments: Value| {
            assert_eq!(name, "finding");
            assert_eq!(arguments, json!({"note":"supported-tool"}));
            executions += 1;
            Ok(json!({"id":42}))
        };
        let cancelled = AtomicBool::new(false);
        let error = agent
            .run(
                &database,
                "fixture",
                "System",
                &Value::Null,
                "Review fixture",
                None,
                &tools,
                &cancelled,
                &mut execute,
                |_| {},
            )
            .await
            .unwrap_err();
        assert_eq!(exit_status(&error), "limited");
        let trace = trace_events(&database);
        assert_eq!(event(&trace, "tool.rejected")["call_id"], "mistaken-tool");
        let starts: Vec<_> = trace
            .iter()
            .filter(|event| event["kind"] == "tool.start")
            .collect();
        assert_eq!(starts.len(), 1);
        assert_eq!(starts[0]["call_id"], "supported-tool");

        let pending = pending_prompt(&database, "fixture").unwrap().unwrap();
        let answer = agent
            .run(
                &database,
                "fixture",
                "System",
                &Value::Null,
                &pending.prompt,
                Some(&pending.objective_sha256),
                &tools,
                &cancelled,
                &mut execute,
                |_| {},
            )
            .await
            .unwrap();
        server.abort();
        assert_eq!(answer, "Recovered from the unavailable tool.");
        assert_eq!(requests.lock().unwrap().len(), 2);
        assert_eq!(executions, 1);
    }

    #[tokio::test]
    async fn resumed_call_with_redacted_arguments_is_rejected_instead_of_rewritten() {
        use axum::{Json, Router, extract::State, routing::post};
        use std::sync::{Arc, Mutex};

        async fn reply(
            State((endpoint, results)): State<(String, Arc<Mutex<Vec<Value>>>)>,
            Json(request): Json<Value>,
        ) -> Json<Value> {
            let tool_results: Vec<_> = request["messages"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|message| message["role"] == "tool")
                .collect();
            if tool_results.is_empty() {
                let mut second = fixture_call("endpoint-search");
                second["function"]["arguments"] = json!(json!({"note":endpoint}).to_string());
                Json(json!({"choices":[{
                    "message":{"tool_calls":[fixture_call("setup"), second]},
                    "finish_reason":"tool_calls"
                }]}))
            } else {
                assert_eq!(tool_results[1]["tool_call_id"], "endpoint-search");
                results
                    .lock()
                    .unwrap()
                    .push(event_json_content(tool_results[1]));
                Json(json!({"choices":[{
                    "message":{"content":"Finished the fixture."},
                    "finish_reason":"stop"
                }]}))
            }
        }

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
        let results = Arc::new(Mutex::new(Vec::new()));
        let router = Router::new()
            .route("/v1/chat/completions", post(reply))
            .with_state((endpoint.clone(), results.clone()));
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let mut config = AgentConfig {
            endpoint: endpoint.clone(),
            model: "fixture".into(),
            api_key_env: None,
            allow_external: false,
            temperature: None,
            limits: Limits::default(),
        };
        let uninterrupted = Agent::new(config.clone()).unwrap();
        config.limits.max_tool_calls = 1;
        let resumable = Agent::new(config).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let primary = directory.path().join("uninterrupted");
        let resumed = directory.path().join("resumed");
        std::fs::create_dir_all(&primary).unwrap();
        std::fs::create_dir_all(&resumed).unwrap();
        let primary_db = primary.join("investigation.sqlite");
        let resumed_db = resumed.join("investigation.sqlite");
        let tools = [fixture_tool()];
        let cancelled = AtomicBool::new(false);
        let mut original_args = Vec::new();
        let answer = uninterrupted
            .run(
                &primary_db,
                "fixture",
                "System",
                &Value::Null,
                "Review fixture",
                None,
                &tools,
                &cancelled,
                |_, args| {
                    original_args.push(args["note"].as_str().unwrap().to_owned());
                    Ok(json!({"matched":1}))
                },
                |_| {},
            )
            .await
            .unwrap();
        assert_eq!(answer, "Finished the fixture.");
        assert_eq!(original_args, vec!["setup".to_owned(), endpoint.clone()]);

        let paused = resumable
            .run(
                &resumed_db,
                "fixture",
                "System",
                &Value::Null,
                "Review fixture",
                None,
                &tools,
                &cancelled,
                |_, args| {
                    assert_eq!(args, json!({"note":"setup"}));
                    Ok(json!({"ready":true}))
                },
                |_| {},
            )
            .await
            .unwrap_err();
        assert_eq!(exit_status(&paused), "limited");
        let history = History::open(&resumed_db).unwrap();
        let (messages, checkpoint): (String,String) = history.0.query_row(
            "SELECT t.messages,c.checkpoint FROM agent_turns t JOIN agent_checkpoints c ON t.id=c.turn_id",
            [], |row| Ok((row.get(0)?,row.get(1)?)),
        ).unwrap();
        assert!(!messages.contains(&endpoint));
        assert!(!checkpoint.contains(&endpoint));
        let checkpoint: Value = serde_json::from_str(&checkpoint).unwrap();
        assert_eq!(checkpoint["redacted_tool_arguments"], json!([1]));
        let pending = pending_prompt(&resumed_db, "fixture").unwrap().unwrap();
        let answer = resumable
            .run(
                &resumed_db,
                "fixture",
                "System",
                &Value::Null,
                &pending.prompt,
                Some(&pending.objective_sha256),
                &tools,
                &cancelled,
                |_, _| panic!("the restored call must not execute with changed arguments"),
                |_| {},
            )
            .await
            .unwrap();
        server.abort();
        assert_eq!(answer, "Finished the fixture.");
        let results = results.lock().unwrap();
        assert_eq!(results[0], json!({"matched":1}));
        assert_eq!(results[1]["code"], "tool_arguments_unavailable");
        let trace = trace_events_for(&resumed_db, 2);
        let rejected = event(&trace, "tool.rejected");
        assert_eq!(rejected["call_id"], "endpoint-search");
        assert_eq!(rejected["data"]["code"], "tool_arguments_unavailable");
        assert!(!trace.iter().any(|event| event["kind"] == "tool.start"));
    }

    #[test]
    fn literal_redaction_marker_is_only_ambiguous_in_old_checkpoints() {
        let mut call = fixture_call("literal-placeholder");
        call["function"]["arguments"] = json!(json!({"note":REDACTED}).to_string());
        let mut turn = PendingTurn {
            id: 1,
            messages: vec![
                json!({"role":"user","content":"Find redacted records."}),
                json!({"role":"assistant","content":"","tool_calls":[call]}),
            ],
            checkpoint: Checkpoint {
                trace_id: 1,
                round: 1,
                prior_turn_ids: Vec::new(),
                in_flight: None,
                redacted_tool_arguments: None,
                scan_report_pending: false,
                scan_answer_trace_id: None,
            },
            restored_arguments: true,
        };
        assert!(turn.outstanding_calls().unwrap()[0].arguments_withheld);
        turn.checkpoint.redacted_tool_arguments = Some(Vec::new());
        let calls = turn.outstanding_calls().unwrap();
        assert!(!calls[0].arguments_withheld);
        assert_eq!(calls[0].arguments, json!({"note":REDACTED}));
    }

    #[tokio::test]
    async fn unfinished_scan_report_reuses_final_answer_without_provider_or_tool_calls() {
        use axum::{Json, Router, extract::State, routing::post};
        use std::sync::{Arc, Mutex};

        async fn reply(
            State(requests): State<Arc<Mutex<Vec<Value>>>>,
            Json(request): Json<Value>,
        ) -> Json<Value> {
            let mut requests = requests.lock().unwrap();
            requests.push(request);
            let choice = if requests.len() == 1 {
                json!({"message":{"tool_calls":[fixture_call("saved-finding")]},"finish_reason":"tool_calls"})
            } else {
                json!({"message":{"content":"Review complete."},"finish_reason":"stop"})
            };
            Json(json!({"choices":[choice]}))
        }

        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("investigation.sqlite");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let router = Router::new()
            .route("/v1/chat/completions", post(reply))
            .with_state(requests.clone());
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let mut config = AgentConfig {
            endpoint: format!("http://{}", listener.local_addr().unwrap()),
            model: "fixture".into(),
            api_key_env: None,
            allow_external: false,
            temperature: None,
            limits: Limits::default(),
        };
        let online = Agent::new(config.clone()).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let cancelled = AtomicBool::new(false);
        let tools = [fixture_tool()];
        let mut observed = 0;
        let prepared = online
            .run_for_scan(
                &database,
                "fixture",
                "System",
                &Value::Null,
                "Review fixture",
                None,
                &tools,
                &cancelled,
                |name, args| {
                    assert_eq!(name, "finding");
                    assert_eq!(args, json!({"note":"saved-finding"}));
                    observed += 1;
                    Ok(json!({"id":42}))
                },
                |_| {},
            )
            .await
            .unwrap();
        assert_eq!(prepared.answer, "Review complete.");
        assert_eq!(prepared.source_trace_id, 1);
        assert_eq!(observed, 1);
        assert_eq!(requests.lock().unwrap().len(), 2);
        server.abort();

        // Leave the prepared answer unacknowledged, as when inserting its report fails.
        let pending = pending_prompt(&database, "fixture").unwrap().unwrap();
        config.api_key_env = Some("LIA_AGENT_FIXTURE_MISSING_REPORT_RETRY_KEY".into());
        let offline = Agent::new(config).unwrap();
        let rejected_chat = offline
            .run(
                &database,
                "fixture",
                "System",
                &Value::Null,
                &pending.prompt,
                Some(&pending.objective_sha256),
                &tools,
                &cancelled,
                |_, _| panic!("chat cannot publish a pending scan report"),
                |_| {},
            )
            .await
            .unwrap_err();
        assert!(
            rejected_chat
                .to_string()
                .contains("waiting for a scan report")
        );
        for _ in 0..2 {
            let retry = offline
                .run_for_scan(
                    &database,
                    "fixture",
                    "System",
                    &Value::Null,
                    &pending.prompt,
                    Some(&pending.objective_sha256),
                    &tools,
                    &cancelled,
                    |_, _| panic!("scan already has a final answer"),
                    |_| {},
                )
                .await
                .unwrap();
            assert_eq!(retry.answer, prepared.answer);
            assert_eq!(retry.turn_id, prepared.turn_id);
            assert_eq!(retry.source_trace_id, prepared.source_trace_id);
        }

        let history = History::open(&database).unwrap();
        let (status, checkpoint): (String, String) = history
            .0
            .query_row(
                "SELECT t.status,c.checkpoint FROM agent_turns t
             JOIN agent_checkpoints c ON c.turn_id=t.id WHERE t.id=?1",
                [prepared.turn_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let checkpoint: Checkpoint = serde_json::from_str(&checkpoint).unwrap();
        assert_eq!(status, "running");
        assert!(checkpoint.scan_report_pending);
        assert_eq!(
            checkpoint.scan_answer_trace_id,
            Some(prepared.source_trace_id)
        );
        assert_eq!(checkpoint.trace_id, 4);
    }

    fn fixture_tool() -> Tool {
        Tool {
            name: "finding".into(),
            description: "Record an observation".into(),
            parameters: json!({"type":"object"}),
            mutating: true,
        }
    }

    fn fixture_call(id: &str) -> Value {
        json!({
            "id": id,
            "type": "function",
            "function": {"name": "finding", "arguments": json!({"note": id}).to_string()}
        })
    }

    fn event_json_content(message: &Value) -> Value {
        serde_json::from_str(message["content"].as_str().unwrap()).unwrap()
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
        trace_events_for(history_path, 1)
    }

    fn trace_events_for(history_path: &Path, run_id: i64) -> Vec<Value> {
        let mut bytes = Vec::new();
        crate::trace::export(
            &history_path.with_file_name(crate::trace::FILE_NAME),
            run_id,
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
