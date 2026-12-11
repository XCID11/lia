mod case_files;
mod core;
mod core_tools;
mod coverage;
mod ingest;
mod inventory;
mod materialize;
mod pi_runtime;
mod projection;
mod query;
mod reference;
mod report;
mod report_measurement;
mod report_receipt;
mod report_review;
mod runtime;
mod skills;
mod state;
mod trace;
mod web;
mod web_files;
mod web_timeline;

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, NaiveDate, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use ingest::{ImportOptions, LogFormat};
use query::{
    BucketSelection, GroupMode, GroupScope, RecordOrder, RecordStatus, Search, TimeInterval,
};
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
    process::{ExitCode, ExitStatus},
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
        #[arg(long, default_value_t = materialize::DEFAULT_MAX_BYTES)]
        max_bytes: u64,
        /// Maximum total cached text bytes in this workspace.
        #[arg(long, default_value_t = materialize::DEFAULT_MAX_TOTAL_BYTES)]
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
    IndexSource {
        inventory_id: i64,
        /// Replace the active index instead of adding a compatible scope.
        #[arg(long)]
        replace_scope: bool,
    },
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
        /// Order by one indexed source's recorded local clock. Requires --source or its inherited bucket.
        #[arg(long, conflicts_with = "timeline")]
        local_timeline: bool,
        /// Continue with the returned record ID in the same sort order and filter scope.
        #[arg(long)]
        after_id: Option<i64>,
    },
    /// Aggregate matching records by message, fields, regex match, or time.
    Group {
        #[command(flatten)]
        search: SearchArgs,
        #[command(flatten)]
        page: Page,
    },
    /// List imported sources and parsing counters.
    Sources {
        /// Show the saved import scopes for this indexed source ID.
        #[arg(long)]
        source: Option<i64>,
        /// Summarize one indexed source's local and UTC clocks in source byte order.
        #[arg(long, requires = "source")]
        timeline: bool,
        #[command(flatten)]
        page: Page,
    },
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
    /// List case operations and their stored outcomes, newest first.
    Activity(CursorPage),
    /// Save a Markdown report from an explicitly selected file.
    Report { title: String, file: PathBuf },
    /// List saved report IDs and titles, newest first.
    Reports(CursorPage),
    /// Write a saved Markdown report to stdout.
    ExportReport {
        id: i64,
        /// Export the report's evidence receipt as JSON.
        #[arg(long)]
        evidence: bool,
    },
    /// List model runs and export diagnostic traces.
    Trace {
        #[command(subcommand)]
        command: TraceCommand,
    },
    /// Register logs without a model; optionally build a selected index and serve the dashboard.
    Scan {
        #[command(flatten)]
        input: Input,
        /// Index the selected inputs using the active import filters.
        #[arg(long)]
        index: bool,
        #[arg(long)]
        web: bool,
        #[arg(long, default_value_t = 3000)]
        port: u16,
    },
    /// Open an investigation with the bundled Pi terminal interface.
    Chat(PiInput),
    /// Run a prompt through bundled Pi and save an investigation report.
    Investigate {
        #[command(flatten)]
        input: PiInput,
        /// Investigation objective for Pi.
        #[arg(long)]
        prompt: String,
        /// Offer the dashboard during investigation and keep it open afterward.
        #[arg(long)]
        web: bool,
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

#[derive(Args)]
struct PiInput {
    /// Files or directories to inventory before opening the session.
    paths: Vec<PathBuf>,
    /// Existing directory for Markdown reports. Defaults to reports within the case.
    #[arg(long)]
    report_dir: Option<PathBuf>,
    /// Local dashboard port. Zero selects an available port.
    #[arg(long, default_value_t = 0)]
    port: u16,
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
    /// Replace the active index instead of adding a compatible scope.
    #[arg(long)]
    replace_scope: bool,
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
            replace_scope: self.replace_scope,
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
    /// Inclusive offsetless local bound (YYYY-MM-DDTHH:MM:SS[.fraction]). Requires --source.
    #[arg(long, conflicts_with_all = ["from", "to"])]
    local_from: Option<String>,
    /// Exclusive offsetless local bound. Requires --source.
    #[arg(long, conflicts_with_all = ["from", "to"])]
    local_to: Option<String>,
    /// Structured Boolean predicate as JSON.
    #[arg(long = "where", value_name = "JSON", value_parser = parse_search_predicate)]
    predicate: Option<Box<query::Predicate>>,
    /// Include records with any of these effective classification states.
    #[arg(long, value_delimiter = ',')]
    classification: Vec<RecordStatus>,
    /// SHA-256 group key from the group command.
    #[arg(long)]
    group: Option<String>,
    /// A group result's bucket_scope with its row's key_sha256 added, as JSON.
    #[arg(
        long,
        value_name = "JSON",
        value_parser = parse_bucket_selection,
        conflicts_with_all = ["text", "source", "id", "from", "to", "local_from", "local_to", "group"]
    )]
    within: Option<Box<BucketSelection>>,
    #[arg(long, conflicts_with_all = ["field", "fields", "pattern", "interval"])]
    exact: bool,
    #[arg(long, conflicts_with_all = ["fields", "pattern", "interval"])]
    field: Option<String>,
    /// Group by a tuple of two to four comma-separated field names.
    #[arg(long, value_delimiter = ',', conflicts_with_all = ["pattern", "interval"])]
    fields: Vec<String>,
    #[arg(long, conflicts_with = "interval")]
    pattern: Option<String>,
    /// Group by UTC minute, hour, or day.
    #[arg(long, value_name = "minute|hour|day")]
    interval: Option<TimeInterval>,
    /// Group one indexed source by its local clock, with no UTC bounds.
    #[arg(long, value_name = "minute|hour|day", conflicts_with_all = ["exact", "field", "fields", "pattern", "interval", "from", "to"])]
    local_interval: Option<TimeInterval>,
}

fn parse_search_predicate(text: &str) -> Result<Box<query::Predicate>, serde_json::Error> {
    serde_json::from_str(text).map(Box::new)
}

fn parse_bucket_selection(text: &str) -> Result<Box<BucketSelection>, serde_json::Error> {
    serde_json::from_str(text).map(Box::new)
}

impl SearchArgs {
    fn mode(&self) -> GroupMode {
        if let Some(field) = &self.field {
            GroupMode::Field {
                field: field.clone(),
            }
        } else if !self.fields.is_empty() {
            GroupMode::Fields {
                fields: self.fields.clone(),
            }
        } else if let Some(pattern) = &self.pattern {
            GroupMode::Pattern {
                pattern: pattern.clone(),
            }
        } else if let Some(interval) = self.interval {
            GroupMode::Time { interval }
        } else if let Some(interval) = self.local_interval {
            GroupMode::LocalTime { interval }
        } else if self.exact {
            GroupMode::Exact
        } else {
            GroupMode::Normalized
        }
    }

    fn filter(self, legacy_mode: GroupMode) -> Result<Search> {
        let predicate = self.predicate.map(|value| *value);
        let mut search = if let Some(within) = self.within {
            within.selector(predicate)?
        } else {
            Search {
                text: self.text,
                source: self.source,
                id: self.id,
                from: self.from,
                to: self.to,
                local_from: self.local_from,
                local_to: self.local_to,
                group: self.group.map(|digest| GroupScope {
                    mode: legacy_mode,
                    key_sha256: digest,
                }),
                predicate,
                ..Search::default()
            }
        };
        if !self.classification.is_empty() {
            search.restrict_classification(Some(self.classification))?;
        }
        Ok(search)
    }

    fn selector(self) -> Result<Search> {
        let mode = self.mode();
        ensure!(
            self.group.is_some() || matches!(mode, GroupMode::Normalized),
            "grouping flags require --group when selecting individual records"
        );
        self.filter(mode)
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
        search: Box<SearchArgs>,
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

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error:?}");
            match error.downcast_ref::<InvestigationExit>() {
                Some(
                    InvestigationExit::Incomplete
                    | InvestigationExit::OutputLimit
                    | InvestigationExit::NoVisibleResponse,
                ) => ExitCode::from(2),
                Some(InvestigationExit::Cancelled) => ExitCode::from(130),
                None => ExitCode::FAILURE,
            }
        }
    }
}

#[derive(Debug)]
enum InvestigationExit {
    Incomplete,
    OutputLimit,
    NoVisibleResponse,
    Cancelled,
}

impl std::fmt::Display for InvestigationExit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Incomplete => {
                "Pi finished without saving a new report. Committed investigation state is available in the case."
            }
            Self::OutputLimit => {
                "The model reached its output token limit. Committed investigation state is available in the case."
            }
            Self::NoVisibleResponse => {
                "The model stopped without a visible response or tool call. Committed state is available in the case. Resume with lia chat and the same case workspace."
            }
            Self::Cancelled => {
                "Investigation cancelled. Committed investigation state is available in the case."
            }
        })
    }
}

impl std::error::Error for InvestigationExit {}

async fn run() -> Result<()> {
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
            ensure!(!input.replace_scope, "--replace-scope requires indexing");
            let options = input.options(workspace.canonicalize().ok())?;
            return output(&serde_json::to_value(ingest::inspect(
                &input.paths,
                &options,
            )?)?);
        }
        Command::State => {
            let (_owner, state) = open_workspace_state(&workspace, true)?;
            return output(&state.snapshot()?);
        }
        Command::Activity(page) => {
            let (_owner, state) = open_workspace_state(&workspace, true)?;
            return output(&state.activity_page(page.limit, page.before)?);
        }
        Command::Findings {
            source: None,
            page,
            before,
        } => {
            let (_owner, state) = open_workspace_state(&workspace, true)?;
            return output(&state.findings(None, page.limit, page.offset, *before)?);
        }
        Command::ReviewFinding {
            finding_id,
            action,
            reason,
            actor,
        } => {
            let (_owner, state) = open_workspace_state(&workspace, false)?;
            return output(&state.review_finding(*finding_id, action.as_str(), actor, reason)?);
        }
        Command::FindingReviews { finding_id, page } => {
            let (_owner, state) = open_workspace_state(&workspace, true)?;
            return output(&state.finding_reviews(*finding_id, page.limit, page.offset)?);
        }
        Command::Classify {
            command: Classify::List,
        } => {
            let (_owner, state) = open_workspace_state(&workspace, true)?;
            return output(&serde_json::to_value(state.classifications()?)?);
        }
        Command::Classify {
            command:
                Classify::Undo {
                    classification_id,
                    actor,
                },
        } => {
            let (_owner, state) = open_workspace_state(&workspace, false)?;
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
            let (_owner, state) = open_workspace_state(&workspace, read_only)?;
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
            let (_owner, state) = open_workspace_state(&workspace, false)?;
            return output(
                &json!({"id": state.record_report(title, &read_text(file, MAX_REPORT_BYTES)?)?}),
            );
        }
        Command::Reports(page) => {
            let (_owner, state) = open_workspace_state(&workspace, true)?;
            return output(&state.report_page(page.limit, page.before)?);
        }
        Command::ExportReport { id, evidence } => {
            let (_owner, state) = open_workspace_state(&workspace, true)?;
            let markdown = state.report_markdown(*id)?;
            if *evidence {
                return output(&report::report_evidence(&state, &markdown)?.unwrap_or(Value::Null));
            }
            io::stdout().write_all(report::published_markdown(&markdown).as_bytes())?;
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
        Command::Import(_) | Command::Scan { .. } | Command::Chat(_) | Command::Investigate { .. }
    );
    let workspace = Arc::new(
        Workspace::acquire(&workspace, create)?
            .context("The case is already open. Use lia view to inspect the active Core.")?,
    );
    let mut conn = workspace.connect(false, &memory, threads)?;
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

    let pi = match &command {
        Command::Chat(input) => Some((input, None, false)),
        Command::Investigate { input, prompt, web } => {
            ensure!(!prompt.trim().is_empty(), "Investigation prompt is empty");
            Some((input, Some(prompt.as_str()), *web))
        }
        _ => None,
    };
    if let Some((input, prompt, keep_web)) = pi {
        if !input.paths.is_empty() {
            let options = ImportOptions {
                excluded_directory: Some(workspace.root.clone()),
                ..Default::default()
            };
            let discovered = audited(&state, "inventory", &json!({"paths": input.paths}), || {
                inventory::refresh(&conn, &input.paths, &options, &cancelled)
            });
            if prompt.is_some() && shutdown.load(Ordering::Relaxed) {
                return Err(InvestigationExit::Cancelled.into());
            }
            let discovered = discovered?;
            eprintln!("{}", terminal_text(&discovered.to_string()));
        }
        let previous_report = if prompt.is_some() {
            state.report_page(1, None)?["items"][0]["id"].as_i64()
        } else {
            None
        };
        let api = case_api(
            workspace.clone(),
            conn.try_clone()?,
            input.report_dir.as_deref(),
        )?;
        if prompt.is_some() {
            api.expect_report(state_path.clone(), previous_report)?;
        }
        let dashboard = Dashboard::start(
            workspace.clone(),
            input.port,
            conn.try_clone()?,
            None,
            Some(api.clone()),
            false,
        )
        .await?;
        if prompt.is_none() || keep_web {
            dashboard.print_link();
        }
        if prompt.is_some() {
            dashboard.set_status("investigating")?;
        }
        let result = launch_pi(
            &workspace,
            &dashboard,
            &api,
            skill_dir.as_deref(),
            &stopping,
            &shutdown,
            prompt,
        )
        .await;
        api.close().await;
        // Capture the investigation outcome before waiting for the dashboard
        // to close. A later terminal interrupt only stops viewing.
        let result = result.and_then(|exit| {
            if prompt.is_some() {
                match exit {
                    PiExit::Cancelled => return Err(InvestigationExit::Cancelled.into()),
                    PiExit::OutputLimit => return Err(InvestigationExit::OutputLimit.into()),
                    PiExit::NoVisibleResponse => {
                        return Err(InvestigationExit::NoVisibleResponse.into());
                    }
                    PiExit::Completed => {}
                }
                let saved = state.report_page(1, None)?["items"][0]["id"]
                    .as_i64()
                    .filter(|id| Some(*id) != previous_report)
                    .ok_or(InvestigationExit::Incomplete)?;
                eprintln!("Saved report #{saved}");
            }
            Ok(())
        });
        if keep_web && !shutdown.load(Ordering::Relaxed) {
            dashboard.set_status(if result.is_ok() { "ready" } else { "partial" })?;
            if let Err(error) = &result {
                eprintln!("{}", terminal_text(&format!("{error:#}")));
            }
            dashboard.wait(&stopping, &shutdown).await?;
        }
        return result;
    }
    let result = match command {
        Command::Import(input) => {
            let options = input.options(Some(workspace.root.clone()))?;
            import_logs(&mut conn, &state, &input.paths, &options, &cancelled)?
        }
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
            let digest = objective.as_deref().map(inventory::objective_sha256);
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
        Command::IndexSource {
            inventory_id,
            replace_scope,
        } => audited(
            &state,
            "index_source",
            &json!({"inventory_id": inventory_id,"replace_scope":replace_scope}),
            || inventory::index_with_options(&conn, inventory_id, None, replace_scope, &cancelled),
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
            local_timeline,
            after_id,
        } => {
            let mut search = search.selector()?;
            let sort = if local_timeline {
                RecordOrder::Local
            } else if timeline {
                RecordOrder::Utc
            } else {
                RecordOrder::Id
            };
            audited(
                &state,
                "query",
                &json!({"scope": search.audit_scope()?, "limit": page.limit, "offset": page.offset, "timeline": timeline, "local_timeline": local_timeline, "after_id": after_id}),
                || {
                    let _filter = coverage::prepare_filter(&conn, &state, &mut search)?;
                    runtime::with_inventory_coverage(
                        &conn,
                        &search,
                        query::records_page_projected(
                            &conn,
                            &search,
                            page.limit,
                            page.offset,
                            sort,
                            after_id,
                            None,
                        )?,
                    )
                },
            )?
        }
        Command::Group { search, page } => {
            let mode = search.mode();
            let mut search = search.filter(GroupMode::Normalized)?;
            audited(
                &state,
                "group",
                &json!({"scope": search.audit_scope()?, "grouping": mode, "limit": page.limit, "offset": page.offset}),
                || {
                    let _filter = coverage::prepare_filter(&conn, &state, &mut search)?;
                    runtime::with_inventory_coverage(
                        &conn,
                        &search,
                        query::groups(&conn, &search, &mode, page.limit, page.offset)?,
                    )
                },
            )?
        }
        Command::Sources {
            source: Some(source),
            timeline: true,
            ..
        } => query::source_clock_stats(&conn, source)?,
        Command::Sources { source, page, .. } => match source {
            Some(source) => {
                ingest::source_import_scope_details(&conn, source, page.limit.min(20), page.offset)?
            }
            None => query::sources(&conn, page.limit, page.offset)?,
        },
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
            index,
            web,
            port,
        } => {
            ensure!(
                index || !input.replace_scope,
                "--replace-scope requires scan --index"
            );
            let dashboard = if web {
                let flag = cancelled.clone();
                let interrupt = conn.interrupt_handle();
                let cancel: web::CancelScan = Arc::new(move || {
                    flag.store(true, Ordering::Relaxed);
                    reference::interrupt();
                    interrupt.interrupt();
                });
                let dashboard = Dashboard::start(
                    workspace.clone(),
                    port,
                    conn.try_clone()?,
                    Some(cancel),
                    None,
                    false,
                )
                .await?;
                dashboard.print_link();
                Some(dashboard)
            } else {
                None
            };
            let working_case = workspace.clone();
            let signal = cancelled.clone();
            let (conn, triage) = tokio::task::spawn_blocking(move || {
                let result = scan_logs(&mut conn, &state, &input, &working_case, index, &signal);
                (conn, result)
            })
            .await?;
            let partial_error = triage.as_ref().ok().and_then(|result| {
                (result["status"] == "partial")
                    .then(|| {
                        result["scan_error"]
                            .as_str()
                            .unwrap_or("Scan finished with incomplete indexing")
                    })
                    .map(str::to_owned)
            });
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
                        "failed"
                    }
                };
                if !shutdown.load(Ordering::Relaxed) {
                    dashboard.switch_to_read_only(conn, &workspace, &memory, threads)?;
                    dashboard.set_status(status)?;
                    dashboard.wait(&stopping, &shutdown).await?;
                }
                if let Some(error) = partial_error {
                    anyhow::bail!("{error}");
                }
                return triage.map(|_| ());
            }
            let result = triage?;
            if let Some(error) = partial_error {
                output(&result)?;
                anyhow::bail!("{error}");
            }
            result
        }
        _ => unreachable!("workspace-independent commands were handled above"),
    };
    output(&result)
}

fn open_workspace_state(workspace: &Path, read_only: bool) -> Result<(Workspace, State)> {
    let owner = Workspace::acquire(workspace, false)?
        .context("The case is already open. Use lia view to inspect the active Core.")?;
    let path = owner.state_path();
    let state = if read_only && path.try_exists()? {
        State::open_read_only(&path)?
    } else {
        State::open(&path)?
    };
    Ok((owner, state))
}

fn scan_logs(
    conn: &mut duckdb::Connection,
    state: &State,
    input: &Input,
    workspace: &Workspace,
    index: bool,
    cancelled: &AtomicBool,
) -> Result<Value> {
    let options = input.options(Some(workspace.root.clone()))?;
    let mut files = Vec::new();
    let mut skipped_before_index = Vec::new();
    let discovery = audited(
        state,
        "inventory",
        &json!({"paths": input.paths, "options": options}),
        || {
            let inventory = inventory::refresh_for_scan(conn, &input.paths, &options, cancelled)?;
            if index {
                files = inventory.files;
                skipped_before_index = inventory.skipped_inputs;
            }
            Ok(inventory.summary)
        },
    );
    let (discovered, imported, error, partial) = match discovery {
        Ok(discovered) if index && !cancelled.load(Ordering::Relaxed) => {
            let indexed = scan_index_files(conn, state, &files, &options, cancelled)?;
            let partial = indexed.failed_files > 0
                || indexed.missing_files > 0
                || indexed.audit_error.is_some();
            let error = indexed.error();
            (
                Some(discovered),
                Some(indexed.summary(files.len())?),
                error,
                partial,
            )
        }
        Ok(discovered) => (Some(discovered), None, None, false),
        Err(error) if cancelled.load(Ordering::Relaxed) => {
            (None, None, Some(error.to_string()), false)
        }
        Err(error) => return Err(error),
    };
    let status = if cancelled.load(Ordering::Relaxed) {
        "cancelled"
    } else if partial {
        "partial"
    } else {
        "completed"
    };
    Ok(json!({
        "status": status, "discovered": discovered, "imported": imported,
        "skipped_before_index": skipped_before_index,
        "inventory": inventory::live_stats(conn, None)?, "overview": query::overview(conn)?,
        "progress": state.shortlist(None)?, "scan_error": error,
    }))
}

const SCAN_ERROR_SAMPLES: usize = 20;
const SCAN_ARCHIVED_SAMPLES: usize = 100;

#[derive(Default)]
struct ScanIndex {
    total: ingest::ImportSummary,
    completed_files: usize,
    failed_files: usize,
    missing_files: usize,
    fingerprint_skips: usize,
    archived_total: usize,
    scope_replacements_total: usize,
    committed_batches: usize,
    failures: Vec<Value>,
    cancelled_error: Option<String>,
    audit_error: Option<String>,
}

impl ScanIndex {
    fn complete(&mut self, summary: ingest::ImportSummary, fingerprint_skipped: bool) {
        self.completed_files += 1;
        self.fingerprint_skips += usize::from(fingerprint_skipped);
        self.archived_total += summary.archived_sources.len();
        self.scope_replacements_total += summary.scope_replacements.len();
        if let Some(batch) = summary.batch_id {
            self.committed_batches += 1;
            self.total.batch_id = Some(batch);
        }
        let remaining = SCAN_ARCHIVED_SAMPLES - self.total.archived_sources.len();
        self.total
            .archived_sources
            .extend(summary.archived_sources.into_iter().take(remaining));
        let remaining = SCAN_ARCHIVED_SAMPLES - self.total.scope_replacements.len();
        self.total
            .scope_replacements
            .extend(summary.scope_replacements.into_iter().take(remaining));
        self.total.sources += summary.sources;
        self.total.skipped_sources += summary.skipped_sources;
        self.total.refreshed_sources += summary.refreshed_sources;
        self.total.appended_sources += summary.appended_sources;
        self.total.extended_sources += summary.extended_sources;
        self.total.retained_records += summary.retained_records;
        self.total.overlapping_records += summary.overlapping_records;
        self.total.replaced_sources += summary.replaced_sources;
        self.total.relocated_sources += summary.relocated_sources;
        self.total.backfilled_group_keys += summary.backfilled_group_keys;
        self.total.records += summary.records;
        self.total.reference_records += summary.reference_records;
        self.total.filtered += summary.filtered;
        self.total.parse_failures += summary.parse_failures;
        self.total.unknown_timestamps += summary.unknown_timestamps;
        self.total.oversized_records += summary.oversized_records;
    }

    fn failure(&mut self, path: &Path, kind: &str, error: &str) {
        if self.failures.len() < SCAN_ERROR_SAMPLES {
            let detail: String = error.chars().take(512).collect();
            self.failures
                .push(json!({"path":path,"kind":kind,"error":detail}));
        }
    }

    fn error(&self) -> Option<String> {
        self.audit_error
            .clone()
            .or_else(|| self.cancelled_error.clone())
            .or_else(|| {
                let first = self.failures.first()?;
                Some(format!(
                    "{} file(s) failed, {} became unavailable before indexing. {}",
                    self.failed_files,
                    self.missing_files,
                    first["error"].as_str().unwrap_or_default()
                ))
            })
    }

    fn summary(self, selected_files: usize) -> Result<Value> {
        let mut result = serde_json::to_value(self.total)?;
        let pending =
            selected_files - self.completed_files - self.failed_files - self.missing_files;
        result["selected_files"] = json!(selected_files);
        result["completed_files"] = json!(self.completed_files);
        result["failed_files"] = json!(self.failed_files);
        result["missing_files"] = json!(self.missing_files);
        result["pending_files"] = json!(pending);
        result["committed_batches"] = json!(self.committed_batches);
        result["unchanged_fingerprint_skips"] = json!(self.fingerprint_skips);
        result["archived_sources_total"] = json!(self.archived_total);
        result["scope_replacements_total"] = json!(self.scope_replacements_total);
        result["failures"] = json!(self.failures);
        result["failures_truncated"] =
            json!(self.failed_files + self.missing_files > SCAN_ERROR_SAMPLES);
        Ok(result)
    }
}

fn scan_index_files(
    conn: &mut duckdb::Connection,
    state: &State,
    files: &[PathBuf],
    options: &ImportOptions,
    cancelled: &AtomicBool,
) -> Result<ScanIndex> {
    ingest::validate_import_options(options)?;
    let mut progress = ScanIndex::default();
    for path in files {
        if cancelled.load(Ordering::Relaxed) {
            break;
        }
        if let Err(error) = fs::symlink_metadata(path)
            && matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            )
        {
            progress.missing_files += 1;
            progress.failure(
                path,
                "missing",
                "Original disappeared after inventory discovery",
            );
            continue;
        }
        let mut completed = None;
        let indexed = audited(
            state,
            "import",
            &json!({"paths":[path],"options":options,"replace_scope":options.replace_scope}),
            || {
                let (summary, fingerprint) =
                    ingest::import_discovered_file(conn, path, options, cancelled)?;
                let result = serde_json::to_value(&summary);
                completed = Some((summary, fingerprint));
                Ok(result?)
            },
        );
        if let Some((summary, fingerprint)) = completed {
            progress.complete(summary, fingerprint);
            if let Err(error) = indexed {
                progress.audit_error = Some(format!(
                    "The index transaction committed before activity recording failed for {}: {error:#}",
                    path.display()
                ));
                break;
            }
        } else if let Err(error) = indexed {
            let detail = format!("{error:#}");
            if cancelled.load(Ordering::Relaxed) {
                progress.cancelled_error = Some(detail);
                break;
            }
            progress.failed_files += 1;
            progress.failure(path, "failed", &detail);
        }
    }
    Ok(progress)
}

fn import_logs(
    conn: &mut duckdb::Connection,
    state: &State,
    paths: &[PathBuf],
    options: &ImportOptions,
    cancelled: &AtomicBool,
) -> Result<Value> {
    audited(
        state,
        "import",
        &json!({"paths": paths, "options": options,"replace_scope":options.replace_scope}),
        || {
            Ok(serde_json::to_value(ingest::import_with_cancel(
                conn, paths, options, cancelled,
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
            let mut search = search.selector()?;
            let mut scope = search.audit_scope()?;
            audited(
                state,
                "classify",
                &json!({"scope": scope, "status": decision.status.as_str(), "allow_all": all,
                    "reason": decision.reason, "evidence": decision.evidence}),
                || {
                    let _filter = coverage::prepare_filter(conn, state, &mut search)?;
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

fn case_api(
    workspace: Arc<Workspace>,
    conn: duckdb::Connection,
    report_dir: Option<&Path>,
) -> Result<Arc<core::Api>> {
    let tools = core_tools::tools();
    let catalog = serde_json::to_value(&tools)?;
    let state_path = workspace.state_path();
    let receipt_path = state_path.clone();
    let state = State::open(&state_path)?;
    let files = case_files::CaseFiles::new(&workspace.root, report_dir)?;
    let case_id = workspace.case_id()?;
    let interrupt = conn.interrupt_handle();
    let worker = Mutex::new((
        conn,
        state,
        runtime::EvidencePager::default(),
        core_tools::GroupPager::default(),
        report_receipt::Reviews::default(),
        files,
    ));
    Ok(Arc::new(core::Api::new(
        case_id.clone(),
        workspace.root.join(trace::FILE_NAME),
        catalog,
        move |request, cancelled| {
            let _owner = &workspace;
            let mut worker = worker
                .lock()
                .map_err(|_| anyhow::anyhow!("Core database lock poisoned"))?;
            let (conn, state, evidence, groups, reviews, files) = &mut *worker;
            let objective = inventory::objective_sha256(&format!("pi session {}", request.session));
            let scope = inventory::ReviewScope {
                session: &request.session,
                objective_sha256: &objective,
            };
            let mut context = core_tools::Context {
                conn,
                state,
                scope: &scope,
                cancelled,
                evidence,
                groups,
                reviews,
                files,
                case_id: &case_id,
            };
            let mut audit = request.arguments.clone();
            audit["_lia_session"] = json!(request.session);
            let actor = match request.actor {
                core::ToolActor::Model => state::ActivityActor::Model,
                core::ToolActor::Runtime => state::ActivityActor::Runtime,
            };
            let execute = || {
                ensure!(
                    !cancelled.load(Ordering::Relaxed),
                    "Operation cancelled before execution"
                );
                let value = context.execute(&request.tool, &request.arguments)?;
                ensure!(
                    serde_json::to_vec(&value)?.len() <= 256 * 1024,
                    "Tool result exceeds the response budget. Narrow the scope or retrieve a shorter page."
                );
                Ok(value)
            };
            let tool = tools
                .iter()
                .find(|tool| tool.name == request.tool)
                .context("Unknown case tool")?;
            if tool.mutates(&request.arguments) {
                let kind = if core_tools::sqlite_mutation(&request.tool) {
                    state::OperationKind::Sqlite
                } else {
                    state::OperationKind::External
                };
                let receipt = state.run_operation_as(
                    &request.operation_id,
                    &request.tool,
                    &audit,
                    actor,
                    kind,
                    execute,
                )?;
                Ok(serde_json::to_value(receipt)?)
            } else {
                let result = runtime::audited_as(state, &request.tool, &audit, actor, execute)?;
                Ok(
                    json!({"status":"completed", "operation_id":request.operation_id, "result":result}),
                )
            }
        },
        move |id| {
            State::open_read_only(&receipt_path)?
                .operation(id)?
                .map(serde_json::to_value)
                .transpose()
                .map_err(Into::into)
        },
        move || {
            interrupt.interrupt();
            reference::interrupt();
        },
    )?))
}

async fn launch_pi(
    workspace: &Workspace,
    dashboard: &Dashboard,
    api: &core::Api,
    skill_dir: Option<&Path>,
    stopping: &tokio::sync::Notify,
    shutdown: &AtomicBool,
    prompt: Option<&str>,
) -> Result<PiExit> {
    let signaled = stopping.notified();
    tokio::pin!(signaled);
    signaled.as_mut().enable();
    if shutdown.load(Ordering::Relaxed) {
        return Ok(PiExit::Cancelled);
    }
    let launch = pi_runtime::Launch::new(
        &workspace.root,
        &dashboard.address.base(),
        api.token(),
        skill_dir,
    )?;
    if shutdown.load(Ordering::Relaxed) {
        return Ok(PiExit::Cancelled);
    }
    eprintln!("Pi profile {}", launch.profile_dir().display());
    let mut command = launch.command();
    if let Some(prompt) = prompt {
        command.arg("--print").arg(format!(
            "Investigate the user's objective below. Read the reporting skill before drafting. Save a Markdown draft with lia_work_write, complete report_review in lia_case_state, then publish with lia_finalize_report and the review_token. \
             Cite records as [E42], findings as [F12], and saved searches or aggregates as [Q3] using their actual IDs. Record an explicit no-findings result when appropriate. \
             Include remaining scope and limitations.\n\nInvestigation objective\n{prompt}"
        ));
        command.stdin(std::process::Stdio::null());
    }
    let mut child = command
        .kill_on_drop(true)
        .spawn()
        .context("Start bundled Pi")?;
    let status = tokio::select! {
        biased;
        _ = &mut signaled => {
            dashboard.interrupt.interrupt();
            match tokio::time::timeout(Duration::from_secs(2), child.wait()).await {
                Ok(waited) => { waited.context("Wait for bundled Pi after interruption")?; }
                Err(_) => child.kill().await.context("Stop bundled Pi")?,
            }
            return Ok(PiExit::Cancelled);
        }
        status = child.wait() => status.context("Wait for bundled Pi")?,
    };
    if shutdown.load(Ordering::Relaxed) || interrupted_pi(status) {
        return Ok(PiExit::Cancelled);
    }
    if prompt.is_some() {
        match api.pi_outcome()? {
            Some(core::PiOutcome::Cancelled) => return Ok(PiExit::Cancelled),
            Some(core::PiOutcome::OutputLimit) => return Ok(PiExit::OutputLimit),
            Some(core::PiOutcome::NoVisibleResponse) => return Ok(PiExit::NoVisibleResponse),
            Some(core::PiOutcome::Failed) if status.success() => {
                anyhow::bail!("The model investigation failed. See the case trace for details.");
            }
            _ => {}
        }
    }
    ensure!(status.success(), "Bundled Pi exited with {status}");
    Ok(PiExit::Completed)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PiExit {
    Completed,
    OutputLimit,
    NoVisibleResponse,
    Cancelled,
}

fn interrupted_pi(status: ExitStatus) -> bool {
    if status.code() == Some(130) {
        return true;
    }
    #[cfg(unix)]
    {
        // SIGINT can reach the Pi child before the parent's signal handler runs.
        std::os::unix::process::ExitStatusExt::signal(&status) == Some(2)
    }
    #[cfg(windows)]
    {
        // STATUS_CONTROL_C_EXIT if Windows interrupts the child directly.
        status.code() == Some(-1_073_741_510)
    }
}

struct Dashboard {
    active: PathBuf,
    address: DashboardAddress,
    task: tokio::task::JoinHandle<Result<()>>,
    status: PathBuf,
    cancelled: Arc<AtomicBool>,
    interrupt: Arc<duckdb::InterruptHandle>,
    logs: Arc<RwLock<Option<web::LogReader>>>,
    pager: Arc<Mutex<runtime::EvidencePager>>,
}

#[derive(Deserialize, serde::Serialize)]
struct DashboardAddress {
    port: u16,
    token: String,
}

impl DashboardAddress {
    fn base(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn entry(&self) -> String {
        format!("{}/#access={}", self.base(), self.token)
    }
}

impl Dashboard {
    async fn start(
        workspace: Arc<Workspace>,
        port: u16,
        conn: duckdb::Connection,
        cancel: Option<web::CancelScan>,
        core: Option<Arc<core::Api>>,
        standalone: bool,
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
        let address = DashboardAddress {
            port: listener.local_addr()?.port(),
            token: core::secret()?,
        };
        let access = web::Access::new(address.port, address.token.clone());
        let active = workspace.root.join(".lia-web.json");
        match fs::remove_file(&active) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut descriptor = options.open(&active)?;
        serde_json::to_writer(&mut descriptor, &address)?;
        let root = workspace.root.clone();
        let state_path = workspace.state_path();
        let cancelled = Arc::new(AtomicBool::new(false));
        let interrupt = conn.interrupt_handle();
        let stop_view = standalone.then(|| {
            let cancelled = cancelled.clone();
            let interrupt = interrupt.clone();
            web::ViewStop::new(Arc::new(move || {
                cancelled.store(true, Ordering::Relaxed);
                reference::interrupt();
                interrupt.interrupt();
            }))
        });
        let pager = Arc::new(Mutex::new(runtime::EvidencePager::default()));
        let logs = Arc::new(RwLock::new(Some(runtime::web_reader(
            conn,
            evidence_conn,
            pager.clone(),
            state_path,
            cancelled.clone(),
            None,
        ))));
        let log_reader = logs.clone();
        let owner = workspace.clone();
        let reader: web::LogReader = Arc::new(move |resource, input| {
            let _owner = &owner;
            let reader = log_reader
                .read()
                .map_err(|_| anyhow::anyhow!("dashboard reader lock poisoned"))?;
            reader
                .as_ref()
                .context("dashboard log reader is unavailable")?(resource, input)
        });
        let task = tokio::spawn(async move {
            web::serve(root, listener, reader, cancel, core, access, stop_view).await
        });
        let dashboard = Self {
            active,
            address,
            task,
            status: workspace.root.join(".lia-web-status"),
            cancelled,
            interrupt,
            logs,
            pager,
        };
        dashboard.set_status(initial_status)?;
        Ok(dashboard)
    }

    fn print_link(&self) {
        eprintln!("Dashboard {}", self.address.entry());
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
        // Keep the browser and evidence snapshot while closing the completed scan's writer.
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
            None,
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
        let dashboard =
            Dashboard::start(Arc::new(workspace), port, connection, None, None, true).await?;
        dashboard.print_link();
        let stopping = Arc::new(tokio::sync::Notify::new());
        let cancelled = Arc::new(AtomicBool::new(false));
        let notified = stopping.clone();
        let received = cancelled.clone();
        ctrlc::set_handler(move || {
            received.store(true, Ordering::Relaxed);
            notified.notify_waiters();
        })?;
        dashboard.wait(&stopping, &cancelled).await
    } else {
        let active = read_text(&path.join(".lia-web.json"), 256)
            .context("The case is busy and has no active dashboard. Start the scan with --web.")?;
        let descriptor: DashboardAddress = serde_json::from_str(&active)?;
        ensure!(
            descriptor.port != 0
                && descriptor.token.len() == 64
                && descriptor
                    .token
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit()),
            "Invalid case dashboard descriptor"
        );
        let response = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(3))
            .build()?
            .get(format!("{}/api/dashboard/ready", descriptor.base()))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Lia {}", descriptor.token),
            )
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("The active case dashboard could not be reached"))?;
        ensure!(
            response.status() == reqwest::StatusCode::NO_CONTENT,
            "The active case dashboard refused the saved link"
        );
        println!("{}", descriptor.entry());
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

fn terminal_text(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}
