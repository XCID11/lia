mod agent;
mod conversation;
mod coverage;
mod ingest;
mod inventory;
mod materialize;
mod query;
mod reference;
mod runtime;
mod skills;
mod state;
mod trace;
mod web;

use agent::{Agent, AgentConfig, Limits};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, NaiveDate, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use conversation::{chat_loop, model_turn, terminal_text};
use ingest::{ImportOptions, LogFormat};
use query::{GroupMode, GroupScope, Search};
use runtime::{Workspace, audited};
use serde::Deserialize;
use serde_json::{Value, json};
use skills::SkillCatalog;
use state::{MAX_REPORT_BYTES, State};
use std::{
    fs,
    io::{self, Write},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Directory containing investigation databases.
    #[arg(short, long, global = true, default_value = ".lia")]
    workspace: PathBuf,
    /// Directory containing trusted prompt and skill overrides.
    #[arg(long, global = true)]
    skill_dir: Option<PathBuf>,
    /// DuckDB memory limit, e.g. 512MB or 2GB.
    #[arg(long, global = true, default_value = "512MB")]
    memory: String,
    #[arg(long, global = true, default_value_t = 2)]
    threads: i64,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sample explicit source files or directories before ingestion.
    Inspect(Input),
    /// Import a source revision with its original evidence coordinates.
    Import(Input),
    /// Persist log text for a selected time window without changing evidence IDs.
    Materialize {
        #[command(flatten)]
        window: MaterializeArgs,
        /// Maximum new cached text bytes for this operation.
        #[arg(long, default_value_t = 268_435_456)]
        max_bytes: u64,
        /// Maximum total cached text bytes in this workspace.
        #[arg(long, default_value_t = 1_073_741_824)]
        max_total_bytes: u64,
    },
    /// Evict cached text for a window with a verified original.
    Unmaterialize(MaterializeArgs),
    /// List discovered files without reading or indexing their content.
    Inventory {
        #[command(flatten)]
        page: Page,
        /// Filter by a case-insensitive literal path fragment.
        #[arg(long)]
        path: Option<String>,
        #[arg(long, requires = "objective")]
        session: Option<String>,
        #[arg(long, requires = "session")]
        objective: Option<String>,
    },
    /// Read and fingerprint a small file selected by inventory ID.
    InspectSource { inventory_id: i64 },
    /// Index a selected inventoried file or refresh its revision.
    IndexSource { inventory_id: i64 },
    /// Exclude or restore an indexed source from the current investigation.
    Source {
        #[command(subcommand)]
        command: SourceCommand,
    },
    /// Search imported records, optionally in known timestamp order.
    Query {
        #[command(flatten)]
        search: SearchArgs,
        #[command(flatten)]
        page: Page,
        #[arg(long)]
        timeline: bool,
        /// Continue with the returned record ID in the same sort order and filter scope.
        #[arg(long)]
        after_id: Option<i64>,
    },
    /// Aggregate matching records by message, field, or regex match.
    Group {
        #[command(flatten)]
        search: SearchArgs,
        #[command(flatten)]
        page: Page,
    },
    /// List imported sources and parsing counters.
    Sources(Page),
    /// Resolve evidence records and verify each original source once.
    Read {
        #[arg(required = true, num_args = 1..=16)]
        ids: Vec<i64>,
        /// Include up to this many nearby imported records on each side.
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=20))]
        context: u8,
    },
    /// Record, revise, or undo an evidence-backed classification.
    Classify {
        #[command(subcommand)]
        command: Classify,
    },
    /// Record an evidence-backed fact, hypothesis, finding, or evidence node.
    Finding(Node),
    /// List persisted findings, optionally by evidence source ID.
    Findings {
        #[arg(long)]
        source: Option<i64>,
        #[command(flatten)]
        page: Page,
        /// Continue after the previous page's final finding in newest-first order.
        #[arg(long)]
        before: Option<i64>,
    },
    /// Confirm, dismiss, or reopen a persisted finding with a recorded reason.
    ReviewFinding {
        finding_id: i64,
        #[arg(value_enum)]
        action: FindingReview,
        #[arg(long)]
        reason: String,
        #[arg(long, default_value = "analyst")]
        actor: String,
    },
    /// Read the review decisions for a finding, newest first.
    FindingReviews {
        finding_id: i64,
        #[command(flatten)]
        page: Page,
    },
    /// Record an entity with supporting records.
    Entity(Node),
    /// Link two finding or entity nodes.
    Relate {
        from_id: i64,
        to_id: i64,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        basis: String,
        #[arg(long, default_value = "")]
        note: String,
        #[arg(long, value_delimiter = ',')]
        evidence: Vec<i64>,
    },
    /// Add, update, or browse investigation tasks.
    Todo {
        #[command(subcommand)]
        command: Todo,
    },
    /// Compute effective classification counts for the current log snapshot.
    Coverage,
    /// Show persisted investigation state and recent activity.
    State,
    /// Save a Markdown report from an explicitly selected file.
    Report { title: String, file: PathBuf },
    /// List saved report IDs and titles, newest first.
    Reports(CursorPage),
    /// Write a saved Markdown report to stdout.
    ExportReport { id: i64 },
    /// List model runs and export diagnostic traces.
    Trace {
        #[command(subcommand)]
        command: TraceCommand,
    },
    /// Inventory logs and save a triage report, optionally assisted by a model.
    Scan {
        #[command(flatten)]
        input: Input,
        #[command(flatten)]
        model: Model,
        #[arg(long)]
        objective: Option<String>,
        #[arg(long)]
        web: bool,
        #[arg(long, default_value_t = 3000)]
        port: u16,
    },
    /// Investigate interactively, with commands available offline.
    Chat {
        /// Files or directories to inventory before opening the session.
        paths: Vec<PathBuf>,
        #[command(flatten)]
        model: Model,
    },
    /// Serve the workspace dashboard on localhost.
    View {
        /// Workspace path. Defaults to the global --workspace option.
        path: Option<PathBuf>,
        #[arg(long, default_value_t = 3000)]
        port: u16,
    },
    /// List or read available Markdown skills.
    Skill { name: Option<String> },
    /// Export the built-in Markdown prompts and skills without overwriting files.
    Init { directory: PathBuf },
}

#[derive(Subcommand)]
enum SourceCommand {
    /// Exclude a source from broad search while preserving evidence references.
    Archive { source_id: i64 },
    /// Restore a previously archived current source.
    Restore { source_id: i64 },
}

#[derive(Subcommand)]
enum TraceCommand {
    /// List recorded model runs, including failed and incomplete runs.
    List,
    /// Write one run as versioned JSON Lines to stdout.
    Export { run_id: i64 },
}

#[derive(Args)]
struct Input {
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    #[arg(long)]
    format: Option<LogFormat>,
    #[arg(long)]
    filename_contains: Option<String>,
    #[arg(long)]
    contains: Option<String>,
    #[arg(long)]
    regex: Option<String>,
    /// Inclusive RFC3339 lower bound.
    #[arg(long)]
    since: Option<DateTime<Utc>>,
    /// Exclusive RFC3339 upper bound.
    #[arg(long)]
    until: Option<DateTime<Utc>>,
    /// Explicit JSON parser definition.
    #[arg(long)]
    parser: Option<PathBuf>,
    #[arg(long, default_value_t = 1_048_576)]
    max_record_bytes: usize,
    /// Precompute normalized group keys for the indexed records.
    #[arg(long)]
    group_index: bool,
}

impl Input {
    fn options(&self, excluded_directory: Option<PathBuf>) -> Result<ImportOptions> {
        Ok(ImportOptions {
            format: self.format,
            filename_contains: self.filename_contains.clone(),
            contains: self.contains.clone(),
            regex: self.regex.clone(),
            since: self.since,
            until: self.until,
            parser: self
                .parser
                .as_deref()
                .map(|path| {
                    serde_json::from_str(&read_text(path, 131_072)?)
                        .with_context(|| format!("Parse definition {}", path.display()))
                })
                .transpose()?,
            max_record_bytes: self.max_record_bytes,
            group_index: self.group_index,
            excluded_directory,
        })
    }
}

#[derive(Args)]
struct MaterializeArgs {
    source_id: i64,
    /// Calendar day in UTC, formatted as YYYY-MM-DD.
    #[arg(long, conflicts_with_all = ["from", "to"], required_unless_present = "from")]
    day: Option<NaiveDate>,
    /// Inclusive RFC3339 start of the selected window.
    #[arg(long, requires = "to")]
    from: Option<DateTime<Utc>>,
    /// Exclusive RFC3339 end of the selected window.
    #[arg(long, requires = "from")]
    to: Option<DateTime<Utc>>,
}

impl MaterializeArgs {
    fn window(&self) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
        if let Some(day) = self.day {
            return runtime::utc_day_window(day);
        }
        let (from, to) = self
            .from
            .zip(self.to)
            .context("select --day or use --from and --to")?;
        ensure!(from < to, "--from must precede --to");
        Ok((from, to))
    }
}

#[derive(Args, Default)]
struct SearchArgs {
    #[arg(long)]
    text: Option<String>,
    #[arg(long)]
    source: Option<i64>,
    #[arg(long)]
    id: Option<i64>,
    #[arg(long)]
    from: Option<String>,
    #[arg(long)]
    to: Option<String>,
    /// SHA-256 group key from the group command.
    #[arg(long)]
    group: Option<String>,
    #[arg(long, conflicts_with_all = ["field", "pattern"])]
    exact: bool,
    #[arg(long, conflicts_with = "pattern")]
    field: Option<String>,
    #[arg(long)]
    pattern: Option<String>,
}

impl SearchArgs {
    fn mode(&self) -> GroupMode {
        if let Some(field) = &self.field {
            GroupMode::Field {
                field: field.clone(),
            }
        } else if let Some(pattern) = &self.pattern {
            GroupMode::Pattern {
                pattern: pattern.clone(),
            }
        } else if self.exact {
            GroupMode::Exact
        } else {
            GroupMode::Normalized
        }
    }

    fn filter(&self) -> Search {
        Search {
            text: self.text.clone(),
            source: self.source,
            id: self.id,
            from: self.from.clone(),
            to: self.to.clone(),
            group: self.group.as_ref().map(|digest| GroupScope {
                mode: self.mode(),
                key_sha256: digest.clone(),
            }),
        }
    }

    fn selector(&self) -> Result<Search> {
        ensure!(
            self.group.is_some() || matches!(self.mode(), GroupMode::Normalized),
            "--exact, --field and --pattern select the grouping mode; provide --group to filter records"
        );
        Ok(self.filter())
    }
}

#[derive(Args)]
struct Page {
    #[arg(long, default_value_t = 25)]
    limit: usize,
    #[arg(long, default_value_t = 0)]
    offset: usize,
}

#[derive(Args)]
struct CursorPage {
    #[arg(long, default_value_t = 25)]
    limit: usize,
    /// Continue with IDs older than the returned next_before value.
    #[arg(long)]
    before: Option<i64>,
}

#[derive(Clone, Copy, ValueEnum)]
enum FindingReview {
    Confirm,
    Dismiss,
    Reopen,
}

impl FindingReview {
    fn as_str(self) -> &'static str {
        match self {
            Self::Confirm => "confirm",
            Self::Dismiss => "dismiss",
            Self::Reopen => "reopen",
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Judgment {
    Benign,
    Suspicious,
    Undetermined,
}

impl Judgment {
    fn as_str(self) -> &'static str {
        match self {
            Self::Benign => "benign",
            Self::Suspicious => "suspicious",
            Self::Undetermined => "undetermined",
        }
    }
}

#[derive(Args)]
struct Decision {
    #[arg(value_enum)]
    status: Judgment,
    #[arg(long)]
    reason: String,
    #[arg(long, value_delimiter = ',', required = true)]
    evidence: Vec<i64>,
    #[arg(long, default_value = "analyst")]
    actor: String,
}

#[derive(Subcommand)]
enum Classify {
    Set {
        #[command(flatten)]
        decision: Decision,
        #[command(flatten)]
        search: SearchArgs,
        /// Intentionally classify every record in the current import snapshot.
        #[arg(long)]
        all: bool,
    },
    Revise {
        classification_id: i64,
        #[command(flatten)]
        decision: Decision,
    },
    Undo {
        classification_id: i64,
        #[arg(long, default_value = "analyst")]
        actor: String,
    },
    List,
}

#[derive(Args)]
struct Node {
    kind: String,
    title: String,
    #[arg(long, default_value = "")]
    body: String,
    #[arg(long, value_delimiter = ',', required = true)]
    evidence: Vec<i64>,
}

#[derive(Subcommand)]
enum Todo {
    Add {
        title: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long)]
        finding: Option<i64>,
    },
    Set {
        id: i64,
        status: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// List tasks, optionally restricted to a status.
    List {
        /// Open tasks include pending and in_progress.
        #[arg(long, value_parser = ["open", "pending", "in_progress", "completed", "skipped"])]
        status: Option<String>,
        #[command(flatten)]
        page: CursorPage,
    },
    /// Read one task and its current details.
    Show { id: i64 },
    /// Read saved status changes for one task, newest first.
    History {
        id: i64,
        #[command(flatten)]
        page: CursorPage,
    },
}

#[derive(Args)]
struct Model {
    /// OpenAI-compatible API base URL or chat completions URL.
    #[arg(long, env = "LIA_MODEL_ENDPOINT", requires = "model")]
    endpoint: Option<String>,
    /// Model ID exposed by the serving runtime.
    #[arg(long, env = "LIA_MODEL_ID", requires = "endpoint")]
    model: Option<String>,
    /// Name of the environment variable containing an optional API key.
    #[arg(long, env = "LIA_MODEL_KEY_ENV")]
    key_env: Option<String>,
    /// Consent to sending selected local log excerpts to the configured HTTPS server.
    #[arg(long)]
    allow_external: bool,
    #[arg(long)]
    temperature: Option<f64>,
    #[arg(long, default_value = "default")]
    session: String,
    #[arg(long, default_value_t = 12)]
    max_tool_calls: usize,
    #[arg(long, default_value_t = 8)]
    max_rounds: usize,
    /// Upper bound on serialized API request bytes, including session context.
    #[arg(long, default_value_t = 131_072)]
    max_context_bytes: usize,
    #[arg(long, default_value_t = 16_384)]
    max_output_tokens: usize,
}

impl Model {
    fn connect(&self) -> Result<Option<Agent>> {
        let Some((endpoint, model)) = self.endpoint.as_ref().zip(self.model.as_ref()) else {
            return Ok(None);
        };
        Ok(Some(Agent::new(AgentConfig {
            endpoint: endpoint.clone(),
            model: model.clone(),
            api_key_env: self.key_env.clone(),
            allow_external: self.allow_external,
            temperature: self.temperature,
            limits: Limits {
                max_tool_calls: self.max_tool_calls,
                max_rounds: self.max_rounds,
                max_request_bytes: self.max_context_bytes,
                max_output_tokens: self.max_output_tokens,
                ..Limits::default()
            },
        })?))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let Cli {
        workspace,
        skill_dir,
        memory,
        threads,
        command,
    } = Cli::parse();
    match &command {
        Command::Init { directory } => {
            return output(&serde_json::to_value(skills::export_defaults(directory)?)?);
        }
        Command::Skill { name } => {
            let catalog = SkillCatalog::new(skill_dir.as_deref())?;
            return output(&match name {
                Some(name) => serde_json::to_value(catalog.load(name)?)?,
                None => serde_json::to_value(catalog.list())?,
            });
        }
        Command::Trace { command } => {
            let path = workspace.join(trace::FILE_NAME);
            return match command {
                TraceCommand::List => output(&trace::list(&path)?),
                TraceCommand::Export { run_id } => {
                    let mut out = io::BufWriter::new(io::stdout().lock());
                    trace::export(&path, *run_id, &mut out)?;
                    out.flush()?;
                    Ok(())
                }
            };
        }
        Command::Inspect(input) => {
            let options = input.options(workspace.canonicalize().ok())?;
            return output(&serde_json::to_value(ingest::inspect(
                &input.paths,
                &options,
            )?)?);
        }
        Command::State => {
            return output(&open_workspace_state(&workspace, true)?.snapshot()?);
        }
        Command::Findings {
            source: None,
            page,
            before,
        } => {
            let state = open_workspace_state(&workspace, true)?;
            return output(&state.findings(None, page.limit, page.offset, *before)?);
        }
        Command::ReviewFinding {
            finding_id,
            action,
            reason,
            actor,
        } => {
            let state = open_workspace_state(&workspace, false)?;
            return output(&state.review_finding(*finding_id, action.as_str(), actor, reason)?);
        }
        Command::FindingReviews { finding_id, page } => {
            let state = open_workspace_state(&workspace, true)?;
            return output(&state.finding_reviews(*finding_id, page.limit, page.offset)?);
        }
        Command::Classify {
            command: Classify::List,
        } => {
            let state = open_workspace_state(&workspace, true)?;
            return output(&serde_json::to_value(state.classifications()?)?);
        }
        Command::Classify {
            command:
                Classify::Undo {
                    classification_id,
                    actor,
                },
        } => {
            let state = open_workspace_state(&workspace, false)?;
            let result = audited(
                &state,
                "undo_classification",
                &json!({"id": classification_id}),
                || {
                    state.undo_classification(*classification_id, actor)?;
                    Ok(json!({"id": classification_id, "revoked": true}))
                },
            )?;
            return output(&result);
        }
        Command::Todo { command } => {
            let read_only = matches!(
                command,
                Todo::List { .. } | Todo::Show { .. } | Todo::History { .. }
            );
            let state = open_workspace_state(&workspace, read_only)?;
            let result = match command {
                Todo::Add {
                    title,
                    description,
                    finding,
                } => {
                    json!({"id": state.record_todo(title, description, *finding)?})
                }
                Todo::Set { id, status, reason } => {
                    state.set_todo_status(*id, status, reason.as_deref())?;
                    json!({"id": id, "status": status})
                }
                Todo::List { status, page } => {
                    state.todo_page(None, status.as_deref(), page.limit, page.before)?
                }
                Todo::Show { id } => state.todo_page(Some(*id), None, 1, None)?["items"][0].take(),
                Todo::History { id, page } => state.todo_history(*id, page.limit, page.before)?,
            };
            return output(&result);
        }
        Command::Report { title, file } => {
            let state = open_workspace_state(&workspace, false)?;
            return output(
                &json!({"id": state.record_report(title, &read_text(file, MAX_REPORT_BYTES)?)?}),
            );
        }
        Command::Reports(page) => {
            let state = open_workspace_state(&workspace, true)?;
            return output(&state.report_page(page.limit, page.before)?);
        }
        Command::ExportReport { id } => {
            let state = open_workspace_state(&workspace, true)?;
            io::stdout().write_all(state.report_markdown(*id)?.as_bytes())?;
            return Ok(());
        }
        Command::View { path, port } => {
            return view(
                path.as_deref().unwrap_or(&workspace),
                *port,
                &memory,
                threads,
            )
            .await;
        }
        _ => {}
    }
    let create = matches!(
        command,
        Command::Import(_) | Command::Scan { .. } | Command::Chat { .. }
    );
    let (workspace, read_only_logs) = match Workspace::acquire(&workspace, create)? {
        Some(workspace) => (workspace, false),
        None if command_uses_read_only_logs(&command) => {
            (Workspace::state_reader(&workspace)?, true)
        }
        None => anyhow::bail!("workspace is busy; use lia view to access a running dashboard"),
    };
    let mut conn = workspace.connect(read_only_logs, &memory, threads)?;
    let state_path = workspace.state_path();
    let state = State::open(&state_path)?;
    let cancelled = Arc::new(AtomicBool::new(false));
    let signal = cancelled.clone();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_signal = shutdown.clone();
    let interrupt = conn.interrupt_handle();
    let stopping = Arc::new(tokio::sync::Notify::new());
    let signal_event = stopping.clone();
    ctrlc::set_handler(move || {
        shutdown_signal.store(true, Ordering::Relaxed);
        signal.store(true, Ordering::Relaxed);
        reference::interrupt();
        interrupt.interrupt();
        signal_event.notify_waiters();
    })?;
    let result = match command {
        Command::Import(input) => import_logs(&mut conn, &state, &input, &workspace, &cancelled)?,
        Command::Materialize {
            window,
            max_bytes,
            max_total_bytes,
        } => {
            let (from, to) = window.window()?;
            audited(
                &state,
                "materialize",
                &json!({"source_id": window.source_id, "from": from, "to": to,
                    "max_bytes": max_bytes, "max_total_bytes": max_total_bytes}),
                || {
                    materialize::materialize(
                        &mut conn,
                        window.source_id,
                        from,
                        to,
                        max_bytes,
                        max_total_bytes,
                        &cancelled,
                    )
                },
            )?
        }
        Command::Unmaterialize(window) => {
            let (from, to) = window.window()?;
            audited(
                &state,
                "unmaterialize",
                &json!({"source_id": window.source_id, "from": from, "to": to}),
                || materialize::unmaterialize(&mut conn, window.source_id, from, to, &cancelled),
            )?
        }
        Command::Inventory {
            page,
            path,
            session,
            objective,
        } => {
            let digest = objective.as_deref().map(agent::objective_sha256);
            let scope =
                session
                    .as_deref()
                    .zip(digest.as_deref())
                    .map(|(session, objective_sha256)| inventory::ReviewScope {
                        session,
                        objective_sha256,
                    });
            inventory::search(
                &conn,
                page.limit,
                page.offset,
                path.as_deref(),
                scope.as_ref(),
            )?
        }
        Command::InspectSource { inventory_id } => audited(
            &state,
            "inspect_source",
            &json!({"inventory_id": inventory_id}),
            || inventory::inspect_small(&conn, inventory_id),
        )?,
        Command::IndexSource { inventory_id } => audited(
            &state,
            "index_source",
            &json!({"inventory_id": inventory_id}),
            || inventory::index(&conn, inventory_id, &cancelled),
        )?,
        Command::Source { command } => {
            let (source_id, active) = match command {
                SourceCommand::Archive { source_id } => (source_id, false),
                SourceCommand::Restore { source_id } => (source_id, true),
            };
            audited(
                &state,
                "source_visibility",
                &json!({"source_id":source_id,"active":active}),
                || {
                    if active {
                        ingest::restore_source(&conn, source_id)?;
                    } else {
                        ingest::archive_source(&conn, source_id)?;
                    }
                    Ok(json!({"source_id":source_id,"active":active}))
                },
            )?
        }
        Command::Query {
            search,
            page,
            timeline,
            after_id,
        } => {
            let search = search.selector()?;
            audited(
                &state,
                "query",
                &json!({"scope": search, "limit": page.limit, "offset": page.offset, "timeline": timeline, "after_id": after_id}),
                || {
                    runtime::with_inventory_coverage(
                        &conn,
                        &search,
                        query::records_page(
                            &conn,
                            &search,
                            page.limit,
                            page.offset,
                            timeline,
                            after_id,
                        )?,
                    )
                },
            )?
        }
        Command::Group { search, page } => {
            let mode = search.mode();
            let mut search = search.filter();
            if let Some(scope) = &mut search.group {
                scope.mode = GroupMode::Normalized;
            }
            audited(
                &state,
                "group",
                &json!({"scope": search, "grouping": mode, "limit": page.limit, "offset": page.offset}),
                || {
                    runtime::with_inventory_coverage(
                        &conn,
                        &search,
                        query::groups(&conn, &search, &mode, page.limit, page.offset)?,
                    )
                },
            )?
        }
        Command::Sources(page) => query::sources(&conn, page.limit, page.offset)?,
        Command::Read { ids, context } => audited(
            &state,
            "read",
            &json!({"ids": ids, "context": context}),
            || {
                if let [id] = ids.as_slice() {
                    if context == 0 {
                        return Ok(serde_json::to_value(ingest::read_evidence_with_cancel(
                            &conn, *id, &cancelled,
                        )?)?);
                    }
                    let neighbors = query::neighbor_ids(&conn, *id, i64::from(context))?;
                    let (evidence, neighbors) =
                        ingest::read_evidence_with_neighbors(&conn, *id, &neighbors, &cancelled)?;
                    let mut result = serde_json::to_value(evidence)?;
                    let mut previews = Vec::with_capacity(neighbors.len());
                    for item in neighbors {
                        let (raw, clipped) = runtime::evidence_excerpt(
                            &item.raw_message,
                            0,
                            ingest::NEIGHBOR_PREVIEW_CHARS,
                        )?;
                        previews.push(json!({
                            "id": item.record_id, "start_line": item.start_line, "end_line": item.end_line,
                            "raw": item.payload_available.then_some(raw),
                            "raw_available": item.payload_available,
                            "raw_truncated": item.payload_available && (item.truncated || clipped.is_some()),
                            "original_status": item.original_status,
                            "sha256": item.verified_byte_size.map(|_| item.sha256),
                        }));
                    }
                    result["neighbors"] = json!(previews);
                    return Ok(result);
                }
                ensure!(context == 0, "--context requires one record ID");
                Ok(json!({"items":ingest::read_evidence_many(&conn, &ids, &cancelled)?}))
            },
        )?,
        Command::Classify { command } => classify(&conn, &state, command)?,
        Command::Finding(node) => record_node(&conn, &state, node, true)?,
        Command::Findings {
            source: Some(source),
            page,
            before,
        } => {
            let evidence = runtime::finding_scope(&conn, &state, Some(source))?;
            state.findings(evidence.as_deref(), page.limit, page.offset, before)?
        }
        Command::Entity(node) => record_node(&conn, &state, node, false)?,
        Command::Relate {
            from_id,
            to_id,
            kind,
            basis,
            note,
            evidence,
        } => {
            query::validate_evidence(&conn, &evidence)?;
            json!({"id": state.record_relation(from_id, to_id, &kind, &basis, &note, &evidence)?})
        }
        Command::Coverage => coverage::summary(&conn, &state)?,
        Command::Scan {
            input,
            model,
            objective,
            web,
            port,
        } => {
            let catalog = SkillCatalog::new(skill_dir.as_deref())?;
            let agent = model.connect()?;
            let pending = if agent.is_some() && objective.is_none() {
                agent::pending_prompt(&state_path, &model.session)?
            } else {
                None
            };
            let question = objective.as_deref().or(pending.as_ref().map(|pending| pending.prompt.as_str())).unwrap_or(
                "Triage the inventoried log sources. Inspect small sources in full and index only selected sources when needed. Record findings as they are supported and identify unexamined scope."
            );
            let resume_sha256 = pending
                .as_ref()
                .map(|pending| pending.objective_sha256.as_str());
            let objective_sha256 =
                resume_sha256.map_or_else(|| agent::objective_sha256(question), str::to_owned);
            let scope = agent.as_ref().map(|_| inventory::ReviewScope {
                session: &model.session,
                objective_sha256: &objective_sha256,
            });
            let dashboard = if web {
                let cancelled = cancelled.clone();
                let interrupt = conn.interrupt_handle();
                let cancel: web::CancelScan = Arc::new(move || {
                    cancelled.store(true, Ordering::Relaxed);
                    reference::interrupt();
                    interrupt.interrupt();
                });
                let review = scope
                    .as_ref()
                    .map(|scope| (scope.session.to_owned(), scope.objective_sha256.to_owned()));
                Some(
                    Dashboard::start(&workspace, port, conn.try_clone()?, Some(cancel), review)
                        .await?,
                )
            } else {
                None
            };
            let triage = async {
                let options = input.options(Some(workspace.root.clone()))?;
                let discovery = audited(&state, "inventory", &json!({"paths": input.paths, "options": options}), || {
                    inventory::refresh(&conn, &input.paths, &options, &cancelled)
                });
                let (discovered, inventory_error) = match discovery {
                    Ok(result) => (Some(result), None),
                    Err(error) if cancelled.load(Ordering::Relaxed) => {
                        (None, Some(terminal_text(&format!("{error:#}"))))
                    }
                    Err(error) => return Err(error),
                };
                let mut status = if cancelled.load(Ordering::Relaxed) { "cancelled" } else { "completed" };
                let mut answer = None;
                let mut model_error = None;
                if status == "completed" && let Some(agent) = &agent {
                    match model_turn(agent, &state_path, &model.session, &catalog, question, resume_sha256, &conn, &state, &cancelled, true).await {
                        Ok(response) => answer = response,
                        Err(error) => {
                            status = if cancelled.load(Ordering::Relaxed) { "cancelled" } else { "partial" };
                            model_error = Some(terminal_text(&format!("{error:#}")));
                        }
                    }
                } else if status == "completed" && let Some(objective) = objective.as_deref() {
                    state.record_todo("Investigation objective", objective, None)?;
                }
                let inventory = inventory::live_stats(&conn, scope.as_ref())?;
                let overview = query::overview(&conn)?;
                let progress = state.shortlist(None)?;
                let mut report = triage_report(&inventory, &overview, &progress);
                if let Some(answer) = &answer {
                    report.push_str("\n## Model-assisted investigation\n\n");
                    report.push_str(&answer.answer);
                }
                if let Some(error) = &inventory_error {
                    eprintln!("Inventory stopped: {error}");
                    report.push_str("\n## Partial result\n\nFile discovery was interrupted. Counts and findings reflect the last committed workspace state.\n");
                } else if let Some(error) = &model_error {
                    eprintln!("Model step paused: {error}");
                    report.push_str("\n## Partial result\n\nThe model step ended before a final answer. The workspace contains saved findings and diagnostic traces.\n");
                } else if status == "cancelled" {
                    report.push_str("\n## Partial result\n\nThe scan stopped after updating the file inventory. The workspace contains its committed state.\n");
                }
                let report_truncated = fit_generated_report(
                    &mut report,
                    answer.as_ref().map(|answer| answer.source_trace_id),
                );
                let report_id = if let Some(answer) = answer {
                    state.record_scan_report(answer.turn_id, "Log triage", &report)?
                } else {
                    state.record_report("Log triage", &report)?
                };
                Ok::<Value, anyhow::Error>(json!({
                    "status": status, "discovered": discovered, "inventory": inventory,
                    "overview": overview, "progress": progress, "report_id": report_id,
                    "report_truncated": report_truncated,
                    "inventory_error": inventory_error, "model_error": model_error
                }))
            }.await;
            if let Some(mut dashboard) = dashboard {
                let status = match &triage {
                    Ok(result) => {
                        output(result)?;
                        match result["status"].as_str() {
                            Some("cancelled") => "cancelled",
                            Some("partial") => "partial",
                            _ => "ready",
                        }
                    }
                    Err(error) => {
                        eprintln!("Scan stopped: {}", terminal_text(&format!("{error:#}")));
                        if cancelled.load(Ordering::Relaxed) {
                            "cancelled"
                        } else {
                            "failed"
                        }
                    }
                };
                if !shutdown.load(Ordering::Relaxed) {
                    dashboard.switch_to_read_only(conn, &workspace, &memory, threads)?;
                    dashboard.set_status(status)?;
                    dashboard.wait(&stopping, &shutdown).await?;
                }
                return triage.map(|_| ());
            }
            triage?
        }
        Command::Chat { paths, model } => {
            let catalog = SkillCatalog::new(skill_dir.as_deref())?;
            let agent = model.connect()?;
            if !paths.is_empty() {
                let options = ImportOptions {
                    excluded_directory: Some(workspace.root.clone()),
                    ..Default::default()
                };
                let discovered = audited(&state, "inventory", &json!({"paths": paths}), || {
                    inventory::refresh(&conn, &paths, &options, &cancelled)
                })?;
                output(&discovered)?;
            }
            return chat_loop(
                &conn,
                &state,
                &state_path,
                &catalog,
                agent.as_ref(),
                &model.session,
                &cancelled,
                &stopping,
            )
            .await;
        }
        _ => unreachable!("workspace-independent commands were handled above"),
    };
    output(&result)
}

// SQLite-only commands should stay usable while a scan owns the DuckDB writer.
fn open_workspace_state(workspace: &Path, read_only: bool) -> Result<State> {
    let path = Workspace::state_reader(workspace)?.state_path();
    if read_only && path.try_exists()? {
        State::open_read_only(&path)
    } else {
        State::open(&path)
    }
}

fn command_uses_read_only_logs(command: &Command) -> bool {
    matches!(
        command,
        Command::Finding(_)
            | Command::Findings {
                source: Some(_),
                ..
            }
            | Command::Entity(_)
            | Command::Relate { .. }
            | Command::Classify {
                command: Classify::Set { .. } | Classify::Revise { .. }
            }
            | Command::Coverage
            | Command::Inventory { .. }
            | Command::Sources(_)
            | Command::Read { .. }
            | Command::Query { .. }
            | Command::Group { .. }
    )
}

fn import_logs(
    conn: &mut duckdb::Connection,
    state: &State,
    input: &Input,
    workspace: &Workspace,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let options = input.options(Some(workspace.root.clone()))?;
    audited(
        state,
        "import",
        &json!({"paths": input.paths, "options": options}),
        || {
            Ok(serde_json::to_value(ingest::import_with_cancel(
                conn,
                &input.paths,
                &options,
                cancelled,
            )?)?)
        },
    )
}

fn classify(conn: &duckdb::Connection, state: &State, command: Classify) -> Result<Value> {
    match command {
        Classify::Set {
            decision,
            search,
            all,
        } => {
            query::validate_evidence(conn, &decision.evidence)?;
            let search = search.selector()?;
            let mut scope = serde_json::to_value(&search)?;
            audited(
                state,
                "classify",
                &json!({"scope": scope, "status": decision.status.as_str(), "allow_all": all}),
                || {
                    let selection = query::classification_scope(conn, &search, all)?;
                    scope["selection_coverage"] = selection.coverage.clone();
                    let id = state.record_classification(
                        &scope,
                        selection.max_batch_id,
                        selection.records,
                        decision.status.as_str(),
                        &decision.reason,
                        &decision.evidence,
                        &decision.actor,
                        &selection.members,
                    )?;
                    Ok(json!({
                        "id": id,
                        "max_batch_id": selection.max_batch_id,
                        "records": selection.records,
                        "selection_coverage": selection.coverage,
                    }))
                },
            )
        }
        Classify::Revise {
            classification_id,
            decision,
        } => {
            query::validate_evidence(conn, &decision.evidence)?;
            audited(
                state,
                "revise_classification",
                &json!({"id": classification_id, "status": decision.status.as_str()}),
                || {
                    Ok(
                        json!({"id": state.revise_classification(classification_id, decision.status.as_str(), &decision.reason, &decision.evidence, &decision.actor)?}),
                    )
                },
            )
        }
        Classify::Undo { .. } | Classify::List => unreachable!(),
    }
}

fn record_node(
    conn: &duckdb::Connection,
    state: &State,
    node: Node,
    finding: bool,
) -> Result<Value> {
    query::validate_evidence(conn, &node.evidence)?;
    let id = if finding {
        state.record_finding(&node.kind, &node.title, &node.body, &node.evidence)?
    } else {
        state.record_entity(&node.kind, &node.title, &node.body, &node.evidence)?
    };
    Ok(json!({"id": id}))
}

fn triage_report(inventory: &Value, overview: &Value, progress: &Value) -> String {
    let mut report = format!(
        "# Log triage\n\nThe inventory records {} present files. {} are indexed and {} need indexing,
including {} with a stale index. It records {} missing files, {} unavailable files and {} archive exclusions.
{} files have a current no-finding review. {} files have reviews for earlier content awaiting recheck.
The current index holds {} records across {} sources.\n",
        inventory["present"],
        inventory["indexed"],
        inventory["unindexed"],
        inventory["stale"],
        inventory["missing"],
        inventory["unavailable"],
        inventory["archived_excluded"],
        inventory["reviewed_no_finding"],
        inventory["stale_reviews"],
        overview["records"],
        overview["sources"],
    );
    let findings = progress["findings"]["items"].as_array();
    if let Some(findings) = findings.filter(|findings| !findings.is_empty()) {
        report.push_str("\n## Saved findings\n\n");
        for finding in findings {
            report.push_str(&format!(
                "- {} ({})\n",
                finding["title"].as_str().unwrap_or("Untitled"),
                finding["review_status"].as_str().unwrap_or("unknown")
            ));
        }
    }
    report
}

fn fit_generated_report(report: &mut String, run_id: Option<i64>) -> bool {
    if report.len() <= MAX_REPORT_BYTES {
        return false;
    }
    let mut suffix = String::from(
        "\n\n## Report shortened\n\nThe model answer exceeded the saved report size limit.",
    );
    if let Some(run_id) = run_id {
        suffix.push_str(&format!(
            " See the model completion in trace run {run_id} (`lia trace export {run_id}`)."
        ));
    } else {
        suffix.push_str(" See the workspace model traces for diagnostics.");
    }
    suffix.push('\n');
    let mut end = MAX_REPORT_BYTES - suffix.len();
    while !report.is_char_boundary(end) {
        end -= 1;
    }
    report.truncate(end);
    report.push_str(&suffix);
    true
}

struct Dashboard {
    active: PathBuf,
    task: tokio::task::JoinHandle<Result<()>>,
    status: PathBuf,
    cancelled: Arc<AtomicBool>,
    interrupt: Arc<duckdb::InterruptHandle>,
    logs: Arc<RwLock<Option<web::LogReader>>>,
    pager: Arc<Mutex<runtime::EvidencePager>>,
    review: Option<(String, String)>,
}

impl Dashboard {
    async fn start(
        workspace: &Workspace,
        port: u16,
        conn: duckdb::Connection,
        cancel: Option<web::CancelScan>,
        review: Option<(String, String)>,
    ) -> Result<Self> {
        let initial_status = if cancel.is_some() {
            "scanning"
        } else {
            "ready"
        };
        let evidence_conn = conn.try_clone()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .with_context(|| format!("bind dashboard to 127.0.0.1:{port}"))?;
        let addr = listener.local_addr()?;
        let active = workspace.root.join(".lia-web.json");
        match fs::remove_file(&active) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let mut descriptor = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&active)?;
        write!(descriptor, "{}", json!({"port": addr.port()}))?;
        let root = workspace.root.clone();
        let state_path = workspace.state_path();
        let cancelled = Arc::new(AtomicBool::new(false));
        let interrupt = conn.interrupt_handle();
        let pager = Arc::new(Mutex::new(runtime::EvidencePager::default()));
        let logs = Arc::new(RwLock::new(Some(runtime::web_reader(
            conn,
            evidence_conn,
            pager.clone(),
            state_path,
            cancelled.clone(),
            review.clone(),
        ))));
        let log_reader = logs.clone();
        let reader: web::LogReader = Arc::new(move |resource, input| {
            let reader = log_reader
                .read()
                .map_err(|_| anyhow::anyhow!("dashboard reader lock poisoned"))?;
            reader
                .as_ref()
                .context("dashboard log reader is unavailable")?(resource, input)
        });
        let task = tokio::spawn(async move { web::serve(root, listener, reader, cancel).await });
        eprintln!("Dashboard: http://{addr}");
        let dashboard = Self {
            active,
            task,
            status: workspace.root.join(".lia-web-status"),
            cancelled,
            interrupt,
            logs,
            pager,
            review,
        };
        dashboard.set_status(initial_status)?;
        Ok(dashboard)
    }

    fn switch_to_read_only(
        &mut self,
        writer: duckdb::Connection,
        workspace: &Workspace,
        memory: &str,
        threads: i64,
    ) -> Result<()> {
        self.cancelled.store(true, Ordering::Relaxed);
        self.interrupt.interrupt();
        reference::interrupt();
        let mut logs = self
            .logs
            .write()
            .map_err(|_| anyhow::anyhow!("dashboard reader lock poisoned"))?;
        // DuckDB permits independent read-only processes once every writer is closed.
        drop(logs.take());
        drop(writer);
        let conn = workspace.connect(true, memory, threads)?;
        let evidence_conn = conn.try_clone()?;
        self.interrupt = conn.interrupt_handle();
        self.cancelled = Arc::new(AtomicBool::new(false));
        *logs = Some(runtime::web_reader(
            conn,
            evidence_conn,
            self.pager.clone(),
            workspace.state_path(),
            self.cancelled.clone(),
            self.review.clone(),
        ));
        Ok(())
    }

    fn set_status(&self, status: &str) -> Result<()> {
        match fs::remove_file(&self.status) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.status)?;
        file.write_all(status.as_bytes())?;
        Ok(())
    }

    async fn wait(mut self, stopping: &tokio::sync::Notify, cancelled: &AtomicBool) -> Result<()> {
        let signaled = stopping.notified();
        tokio::pin!(signaled);
        signaled.as_mut().enable();
        if cancelled.load(Ordering::Relaxed) {
            return Ok(());
        }
        tokio::select! {
            result = &mut self.task => result?,
            _ = &mut signaled => Ok(()),
        }
    }
}

impl Drop for Dashboard {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
        reference::interrupt();
        self.interrupt.interrupt();
        self.task.abort();
        let _ = fs::remove_file(&self.active);
        let _ = fs::remove_file(&self.status);
    }
}

async fn view(path: &Path, port: u16, memory: &str, threads: i64) -> Result<()> {
    if let Some(workspace) = Workspace::acquire(path, false)? {
        let connection = workspace.connect(true, memory, threads)?;
        State::open_read_only(&workspace.state_path())?;
        let dashboard = Dashboard::start(&workspace, port, connection, None, None).await?;
        let stopping = tokio::sync::Notify::new();
        let cancelled = AtomicBool::new(false);
        tokio::select! {
            result = dashboard.wait(&stopping, &cancelled) => result,
            result = tokio::signal::ctrl_c() => Ok(result?),
        }
    } else {
        let active = read_text(&path.join(".lia-web.json"), 256)
            .context("workspace is busy and has no running dashboard; start the scan with --web")?;
        #[derive(Deserialize)]
        struct Descriptor {
            port: u16,
        }
        let descriptor: Descriptor = serde_json::from_str(&active)?;
        let url = format!("http://127.0.0.1:{}", descriptor.port);
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(3))
            .build()?
            .get(format!("{url}/api/state"))
            .send()
            .await?
            .error_for_status()?;
        println!("{url}");
        Ok(())
    }
}

fn read_text(path: &Path, limit: usize) -> Result<String> {
    use std::io::Read;
    let file = fs::File::open(path).with_context(|| format!("Read {}", path.display()))?;
    ensure!(file.metadata()?.is_file(), "expected a regular file");
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "file exceeds {limit} bytes");
    Ok(String::from_utf8(bytes)?)
}

fn output(value: &Value) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value)?;
    writeln!(out)?;
    Ok(())
}
